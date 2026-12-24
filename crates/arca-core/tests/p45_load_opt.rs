//! Medição descartável (P-45 (1b), NÃO MESCLAR): custo de `Engine::heads()` com o perfil de
//! teste otimizado (`[profile.test] opt-level = 3`, no `Cargo.toml` da raiz), para o mesmo
//! cenário medido em debug na Sessão 172 (arca#370): uma cadeia de N manifests com F entradas
//! cada, forjada com `Manifest::seal` + `DiskStore::put` (sem blobs, sem fusão).
//!
//! Mede também o clone do grafo (`Vec<(ObjectId, Manifest)>::clone`), que é o custo de
//! `tips(readable.clone())` em `snapshot`/`merge`/`begin_epoch`. O teste termina em `panic!`
//! com a tabela (o job `rust / Test` cai de propósito no passo Test).

use arca_core::disk::DiskStore;
use arca_core::engine::Engine;
use arca_core::manifest::{Class, FileEntry, Hash32, Manifest};
use arca_core::store::BlobStore;
use arca_core::{EpochKeys, ObjectId, VaultKey, FORMAT_VERSION};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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

fn ms(duration: Duration) -> String {
    format!("{:.1} ms", duration.as_secs_f64() * 1000.0)
}

async fn case(n: usize, f: usize) -> String {
    let tmp = Tmp::new();
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let k = keys();
    let mut sealed_bytes: u64 = 0;
    let mut manifests: Vec<(ObjectId, Manifest)> = Vec::with_capacity(n);
    let mut prev: Option<Hash32> = None;
    let mut json_first = 0usize;
    for i in 0..n {
        let files: Vec<FileEntry> = (0..f)
            .map(|j| FileEntry {
                path: format!("f{j:06}.md"),
                class: Class::Vault,
                blob: Hash32([(i + j) as u8; 32]),
                size: 1,
                sha256: Hash32([j as u8; 32]),
            })
            .collect();
        let manifest = Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: k.epoch(),
            base_version: prev,
            merged_from: vec![],
            counter: i as u64 + 1,
            device: "pc".to_string(),
            created_at: i as u64,
            files,
        };
        let sealed = manifest.seal(&k).unwrap();
        sealed_bytes += sealed.bytes.len() as u64;
        if i == 0 {
            json_first = manifest.to_vec().unwrap().len();
        }
        store.put(&sealed.id, &sealed.bytes).await.unwrap();
        prev = Some(Hash32(sealed.id.hash));
        manifests.push((sealed.id, manifest));
    }

    let clone_start = Instant::now();
    let cloned = manifests.clone();
    let clone_time = clone_start.elapsed();
    drop(cloned);

    let engine = Engine::new(store.clone(), keys(), "pc").unwrap();
    let heads_start = Instant::now();
    let heads = engine.heads().await.unwrap();
    let heads_time = heads_start.elapsed();
    assert_eq!(heads.tips.len(), 1, "premissa: a cadeia tem uma ponta");
    assert!(heads.rejected.is_empty(), "premissa: nenhum rejeitado");

    format!(
        "N={n:>5} F={f:>5} entradas={:>9} sealed={sealed_bytes:>10} B json/manifest={json_first:>8} B | heads={:>10} | clone do grafo={:>10}",
        n * f,
        ms(heads_time),
        ms(clone_time),
    )
}

#[tokio::test]
async fn p45_heads_load_optimized() {
    let mut lines = vec![format!(
        "threads={} profile.test=opt-level 3 (debug assertions/overflow checks ligados; não é release puro)",
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0)
    )];
    for (n, f) in [(10usize, 100usize), (1000, 100), (500, 5000)] {
        lines.push(case(n, f).await);
    }
    panic!(
        "\nP45 MEDICAO heads() em build otimizado (opt-level=3)\n{}\n",
        lines.join("\n")
    );
}
