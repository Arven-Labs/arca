//! MEDIÇÃO, NÃO CONTRATO (P-45 (1b), rodada 16). NÃO MESCLAR.
//!
//! Mede o que `Engine::heads()` (que chama `load`) custa em tempo e em memória quando a época
//! tem uma cadeia de `N` manifests de `F` entradas cada: `load` lê, verifica o hash, decifra e
//! interpreta TODOS os manifests e devolve o grafo inteiro em memória (`Loaded.readable`).
//!
//! O teste termina com um `panic!` de propósito, para a tabela aparecer no log do CI (a mesma
//! técnica do arca#329). É build de TESTE (debug), não release: os tempos absolutos são os de
//! código sem otimização (sha2 e chacha20poly1305 incluídos) e valem como ordem de grandeza e
//! como forma da curva, não como o tempo do binário que o Warden entrega.
//!
//! A cadeia é forjada com a API pública (`Manifest::seal` + `DiskStore::put`) em vez de ser
//! montada por `snapshot` repetido: cada `snapshot` já chama `load`, então montar N manifests
//! por `snapshot` custaria O(N²) aberturas e esconderia o que se quer medir. Os blobs que as
//! entradas citam NÃO são gravados (`heads` não lê blob).
//!
//! Fases (só API pública), medidas numa 2ª passada sobre os mesmos manifests, depois do
//! `heads()` cronometrado: `list`, `get` (leitura do arquivo), SHA-256 (o que `verified_get`
//! recalcula), `open` (só decifrar, XChaCha20-Poly1305), `Manifest::from_slice` (JSON do serde +
//! `validate`, juntos: a API pública não os separa; o `zeroize` do texto claro entra aqui) e
//! `tips`. É o mesmo trabalho de `Manifest::open`, que é `open` + `from_slice` + conferir a época.
//! A soma das fases serve de conferência do tempo do `heads()`.
//!
//! Memória: `VmRSS` antes do `heads()` e `VmHWM` depois, de `/proc/self/status` (Linux). O pico é
//! zerado antes com `echo 5 > /proc/self/clear_refs`; se isso falhar a tabela diz "n/d".
//! O teste é o único deste binário, então o processo é só ele.
//!
//! O tempo total é limitado: antes de cada caso, se `taxa do caso anterior × entradas × 1,5`
//! passa do que resta de `BUDGET`, o caso fica "não medido (orçamento)".

use arca_core::disk::DiskStore;
use arca_core::engine::Engine;
use arca_core::heads::tips;
use arca_core::manifest::{Class, FileEntry, Hash32, Manifest};
use arca_core::store::BlobStore;
use arca_core::{open, EpochKeys, ObjectId, ObjectKind, VaultKey, FORMAT_VERSION};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Orçamento de relógio para todos os casos juntos.
const BUDGET: Duration = Duration::from_secs(900);

/// `(N manifests, F entradas)`, do menor para o maior número de entradas totais.
const CASES: [(usize, usize); 8] = [
    (10, 100),
    (100, 100),
    (10, 5000),
    (500, 100),
    (1000, 100),
    (100, 5000),
    (500, 5000),
    (1000, 5000),
];

/// Pasta única em `temp_dir()`, removida no `Drop`.
struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("arca-it-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Tmp(path)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn keys() -> EpochKeys {
    EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1)
}

/// 32 bytes distintos para cada `(a, b)`: serve de `blob` e de `sha256` das entradas forjadas.
fn hash_of(a: u64, b: u64) -> Hash32 {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&a.to_le_bytes());
    out[8..16].copy_from_slice(&b.to_le_bytes());
    for (i, byte) in out[16..].iter_mut().enumerate() {
        *byte = (a.wrapping_mul(31).wrapping_add(b).wrapping_add(i as u64) % 251) as u8;
    }
    Hash32(out)
}

/// A entrada `f` na versão `version` (a versão muda `blob` e `sha256`). Os caminhos crescem
/// com `f` (`pasta-{f/100}` antes de `arquivo-{f}`), como o manifest exige.
fn entry(f: usize, version: u64) -> FileEntry {
    FileEntry {
        path: format!("notas/pasta-{:03}/arquivo-{f:05}.md", f / 100),
        class: Class::Vault,
        blob: hash_of(f as u64, version),
        size: 1000 + f as u64,
        sha256: hash_of(f as u64 + 1_000_000, version),
    }
}

/// Um campo `kB` de `/proc/self/status` (`VmRSS`, `VmHWM`), em kB. `None` fora do Linux.
fn status_kb(field: &str) -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Zera o pico `VmHWM` do processo (Linux ≥ 4.0). `false` se o kernel não deixou.
fn reset_peak() -> bool {
    fs::write("/proc/self/clear_refs", "5").is_ok()
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn mib(kb: Option<u64>) -> String {
    kb.map_or("n/d".to_string(), |kb| format!("{:.0}", kb as f64 / 1024.0))
}

struct Row {
    chain: usize,
    files: usize,
    manifest_bytes: usize,
    object_bytes_total: usize,
    setup: Duration,
    heads: Duration,
    list: Duration,
    read: Duration,
    sha: Duration,
    decrypt: Duration,
    parse: Duration,
    tips: Duration,
    rss_before_kb: Option<u64>,
    peak_kb: Option<u64>,
    peak_reset: bool,
    /// Tempo de relógio do caso inteiro (setup, `heads`, fases), para estimar o próximo.
    total: Duration,
}

impl Row {
    fn line(&self) -> String {
        let delta = match (self.peak_kb, self.rss_before_kb) {
            (Some(peak), Some(before)) if self.peak_reset => {
                format!("{:.0}", (peak as f64 - before as f64) / 1024.0)
            }
            _ => "n/d".to_string(),
        };
        let phases = self.list + self.read + self.sha + self.decrypt + self.parse + self.tips;
        format!(
            "{:>5} {:>5} {:>9} {:>8.2} {:>8.1} {:>9.0} {:>8.1} {:>8.0} {:>8.0} {:>10.0} {:>9.0} {:>8.0} {:>9.0} {:>9} {:>9} {:>10}",
            self.chain,
            self.files,
            self.chain * self.files,
            self.manifest_bytes as f64 / (1024.0 * 1024.0),
            self.setup.as_secs_f64(),
            ms(self.heads),
            ms(self.list),
            ms(self.read),
            ms(self.sha),
            ms(self.decrypt),
            ms(self.parse),
            ms(self.tips),
            ms(phases),
            mib(self.rss_before_kb),
            mib(self.peak_kb),
            delta,
        )
    }
}

const HEADER: &str = "    N     F  entradas MiB/manif  setup_s  heads_ms  list_ms   get_ms   sha_ms decrypt_ms parse_ms  tips_ms  fases_ms  rss_antes pico_MiB pico-antes";

async fn run_case(chain: usize, files: usize) -> Row {
    let started = Instant::now();
    let tmp = Tmp::new();
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let engine = Engine::new(store.clone(), keys(), "medicao").unwrap();

    // 1. a cadeia: cada manifest cita o anterior e muda uma entrada
    let sealing = keys();
    let t = Instant::now();
    let mut entries: Vec<FileEntry> = (0..files).map(|f| entry(f, 0)).collect();
    let mut prev: Option<ObjectId> = None;
    let mut manifest_bytes = 0;
    let mut object_bytes_total = 0;
    for k in 1..=chain {
        if k > 1 {
            let at = (k * 7919) % files;
            entries[at] = entry(at, k as u64);
        }
        let manifest = Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: 1,
            base_version: prev.map(|id| Hash32(id.hash)),
            merged_from: Vec::new(),
            counter: k as u64,
            device: "medicao".to_string(),
            created_at: k as u64,
            files: entries.clone(),
        };
        let sealed = manifest.seal(&sealing).unwrap();
        manifest_bytes = sealed.bytes.len();
        object_bytes_total += sealed.bytes.len();
        store.put(&sealed.id, &sealed.bytes).await.unwrap();
        prev = Some(sealed.id);
    }
    let setup = t.elapsed();
    let last = prev.unwrap();

    // 2. `heads()`: tempo e memória
    let peak_reset = reset_peak();
    let rss_before_kb = status_kb("VmRSS");
    let t = Instant::now();
    let heads = engine.heads().await.unwrap();
    let heads_time = t.elapsed();
    let peak_kb = status_kb("VmHWM");
    // a premissa da medição: a cadeia inteira foi lida e a ponta é a última
    assert!(
        heads.rejected.is_empty() && heads.superseded.is_empty(),
        "PREMISSA: nada rejeitado nem superado"
    );
    assert_eq!(heads.tips.len(), 1, "PREMISSA: uma ponta só");
    assert_eq!(heads.tips[0].id, last, "PREMISSA: a ponta é o último");
    assert_eq!(heads.tips[0].manifest.counter, chain as u64);
    assert_eq!(heads.tips[0].manifest.files.len(), files);
    drop(heads);

    // 3. as fases, sobre os mesmos objetos
    let t = Instant::now();
    let ids = store.list(ObjectKind::Manifest).await.unwrap();
    let list = t.elapsed();
    assert_eq!(ids.len(), chain, "PREMISSA: o armazenamento lista a cadeia");
    let (mut read, mut sha) = (Duration::ZERO, Duration::ZERO);
    let (mut decrypt, mut parse) = (Duration::ZERO, Duration::ZERO);
    let mut graph = Vec::with_capacity(ids.len());
    for id in ids {
        let t = Instant::now();
        let bytes = store.get(&id).await.unwrap().unwrap();
        read += t.elapsed();
        let t = Instant::now();
        let same = ObjectId::of(id.kind, &bytes).hash == id.hash;
        sha += t.elapsed();
        assert!(same, "PREMISSA: o objeto bate com o id");
        let t = Instant::now();
        let json = open(&sealing, ObjectKind::Manifest, &bytes).unwrap();
        decrypt += t.elapsed();
        let t = Instant::now();
        let manifest = Manifest::from_slice(&json).unwrap();
        drop(json);
        parse += t.elapsed();
        graph.push((id, manifest));
    }
    let t = Instant::now();
    let found = tips(graph);
    let tips_time = t.elapsed();
    assert_eq!(found.len(), 1, "PREMISSA: `tips` acha uma ponta");

    Row {
        chain,
        files,
        manifest_bytes,
        object_bytes_total,
        setup,
        heads: heads_time,
        list,
        read,
        sha,
        decrypt,
        parse,
        tips: tips_time,
        rss_before_kb,
        peak_kb,
        peak_reset,
        total: started.elapsed(),
    }
}

#[tokio::test]
async fn measure_heads_over_a_long_chain() {
    let started = Instant::now();
    let mut lines = vec![HEADER.to_string()];
    let mut notes = Vec::new();
    let mut rate_per_entry: Option<f64> = None;
    for (chain, files) in CASES {
        let entries = (chain * files) as f64;
        let left = BUDGET.saturating_sub(started.elapsed()).as_secs_f64();
        if let Some(rate) = rate_per_entry {
            let predicted = rate * entries * 1.5;
            if predicted > left {
                lines.push(format!(
                    "{chain:>5} {files:>5} {:>9}  nao medido (orcamento: previsto {predicted:.0} s, restam {left:.0} s)",
                    chain * files
                ));
                continue;
            }
        }
        let row = run_case(chain, files).await;
        rate_per_entry = Some(row.total.as_secs_f64() / entries);
        println!("{HEADER}\n{}", row.line());
        notes.push(format!(
            "N={chain} F={files}: objeto cifrado de {} bytes cada, {} bytes no total; pico zerado: {}",
            row.manifest_bytes, row.object_bytes_total, row.peak_reset
        ));
        lines.push(row.line());
    }
    panic!(
        "MEDICAO (falha de proposito, build de teste/debug, Linux, tempos em ms salvo setup_s):\n{}\n{}\ntempo total da medicao: {:.0} s",
        lines.join("\n"),
        notes.join("\n"),
        started.elapsed().as_secs_f64()
    );
}
