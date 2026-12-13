//! MEDIÇÃO DESCARTÁVEL, NÃO MESCLAR (P-45 item 3: o `snapshot` grava um manifest acima do teto?).
//!
//! Hipótese (lida no código, nunca reproduzida): `Manifest::to_vec`, `seal` e `DiskStore::put` não
//! têm teto de tamanho; só `from_slice` e `DiskStore::get` têm (`MAX_MANIFEST_JSON_BYTES` = 64 MiB).
//! PREVISÃO: (1) o 1º `snapshot` devolve `Created`; (2) `heads()` traz 0 pontas e 1 `rejected`
//! (o `get` recusa o objeto acima de `MAX_MANIFEST_OBJECT_BYTES`); (3) o 2º `snapshot` devolve
//! `Err(Diverged { tips: 0, rejected: 1 })`. Se (1) já recusar, ou (3) passar, não era bug.
//!
//! Árvore: cadeia de 2.040 pastas `a` (4.080 bytes) e N pastas-folha hex com um arquivo `f` de
//! 1 byte; caminho do arquivo ~4.086 bytes. Pelo #466 cada entrada do JSON custa ~189 bytes além
//! do caminho, então N = 17.000 dá ~72,7 MB contra o teto de 67.108.864 (hipótese até a rodada
//! imprimir o tamanho real do objeto). Só Linux. Termina com `panic!` carregando a tabela (o
//! `cargo test` captura a saída de um teste verde); um relógio de 12 min no teste devolve a
//! tabela parcial se o cenário travar.
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, Roots};
use arca_core::manifest::MAX_MANIFEST_JSON_BYTES;
use arca_core::{EpochKeys, VaultKey};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CHAIN: usize = 2_040;
const LEAVES: usize = 17_000;

fn temp_root() -> PathBuf {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).unwrap();
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("arca-measure-cap-{hex}"));
    fs::create_dir_all(&path).unwrap();
    path
}

/// Cadeia `a/a/...` e, no fim, `LEAVES` pastas hex com 1 arquivo `f`; tudo por `chdir` e nomes
/// relativos (um `create_dir_all` do caminho inteiro estouraria).
fn build(vault: &Path) {
    std::env::set_current_dir(vault).unwrap();
    for _ in 0..CHAIN {
        fs::create_dir("a").unwrap();
        std::env::set_current_dir("a").unwrap();
    }
    for i in 0..LEAVES {
        let name = format!("{i:x}");
        fs::create_dir(&name).unwrap();
        fs::write(Path::new(&name).join("f"), b"1").unwrap();
    }
    std::env::set_current_dir(vault).unwrap();
}

fn manifest_sizes(store_root: &Path) -> Vec<u64> {
    let mut sizes: Vec<u64> = fs::read_dir(store_root.join("manifest"))
        .map(|dir| {
            dir.filter_map(|e| e.ok())
                .filter_map(|e| e.metadata().ok())
                .map(|m| m.len())
                .collect()
        })
        .unwrap_or_default();
    sizes.sort_unstable();
    sizes
}

fn scenario(log: Arc<Mutex<String>>) {
    let say = |line: String| {
        log.lock().unwrap().push_str(&format!("{line}\n"));
    };
    let root = temp_root();
    let (vault, config, store_dir) = (root.join("vault"), root.join("config"), root.join("store"));
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&config).unwrap();
    let t = Instant::now();
    build(&vault);
    say(format!(
        "montar a árvore: {:.1} s ({CHAIN} níveis, {LEAVES} folhas)",
        t.elapsed().as_secs_f64()
    ));
    let store = DiskStore::open(&store_dir).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    let engine = Engine::new(store, keys, "medicao").unwrap();
    let roots = Roots {
        vault: Some(vault.clone()),
        config: Some(config),
        secret: None,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let t = Instant::now();
    let first = rt.block_on(engine.snapshot(&roots, 1_000));
    let first_text = match &first {
        Ok(arca_core::engine::Snapshot::Created {
            manifest,
            new_blobs,
            skipped,
            ..
        }) => format!(
            "Created, {} arquivos no manifest, {new_blobs} blobs novos, {} skipped",
            manifest.files.len(),
            skipped.len()
        ),
        Ok(other) => format!("Ok, outra variante: {:?}", std::mem::discriminant(other)),
        Err(e) => format!("Err({e:?})"),
    };
    say(format!(
        "(1) 1º snapshot: {first_text} em {:.1} s",
        t.elapsed().as_secs_f64()
    ));
    let sizes = manifest_sizes(&store_dir);
    say(format!(
        "(4) objetos `manifest` no armazenamento (bytes): {sizes:?}; teto de leitura = {}",
        MAX_MANIFEST_JSON_BYTES as u64 + 1024
    ));
    let t = Instant::now();
    let heads = rt.block_on(engine.heads());
    let heads_text = match &heads {
        Ok(h) => format!(
            "tips={} rejected={} superseded={} rejected[0]={:?}",
            h.tips.len(),
            h.rejected.len(),
            h.superseded.len(),
            h.rejected.first().map(|r| format!("{:?}", r.error))
        ),
        Err(e) => format!("Err({e:?})"),
    };
    say(format!(
        "(2) heads(): {heads_text} em {:.1} s",
        t.elapsed().as_secs_f64()
    ));
    let t = Instant::now();
    let second = rt.block_on(engine.snapshot(&roots, 2_000));
    let second_text = match &second {
        Ok(_) => "Ok(..)".to_string(),
        Err(e) => format!("Err({e:?})"),
    };
    say(format!(
        "(3) 2º snapshot: {second_text} em {:.1} s",
        t.elapsed().as_secs_f64()
    ));
}

#[test]
fn snapshot_writes_a_manifest_the_next_read_refuses() {
    let log = Arc::new(Mutex::new(String::new()));
    let (done_tx, done_rx) = mpsc::channel();
    let worker_log = Arc::clone(&log);
    std::thread::spawn(move || {
        scenario(worker_log);
        let _ = done_tx.send(());
    });
    let finished = done_rx.recv_timeout(Duration::from_secs(12 * 60)).is_ok();
    let table = log.lock().unwrap().clone();
    panic!("MEDICAO (terminou: {finished}; teto do JSON = {MAX_MANIFEST_JSON_BYTES} B)\n{table}");
}
