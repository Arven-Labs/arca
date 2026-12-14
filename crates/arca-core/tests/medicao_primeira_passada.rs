//! MEDIÇÃO DESCARTÁVEL (P-45 (3), item (f)); NÃO MESCLAR. Mede o custo da 1ª passada do `snapshot`
//! (lê e calcula sha256 de TODO candidato) num vault com `MAX_FILES + 1` arquivos, que o passo 3b
//! recusa só depois dela. O teste termina em `panic!` com a tabela (o `cargo test` captura a saída
//! de teste verde): o job fica vermelho de propósito.
//!
//! Condição: build de teste com `opt-level = 3` (perfil só desta branch), ubuntu-24.04 do CI,
//! disco local do runner, arquivos recém-escritos (cache de página quente). Não mede disco frio.

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, Roots};
use arca_core::manifest::{Class, MAX_FILES};
use arca_core::scan::scan_class;
use arca_core::store::{BlobStore, Capabilities, StoreError};
use arca_core::{EpochKeys, ObjectId, ObjectKind, VaultKey};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("arca-it-medicao-f-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Tmp(path)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct FailingPut {
    inner: DiskStore,
    puts: Arc<AtomicUsize>,
}

impl BlobStore for FailingPut {
    async fn put(&self, _id: &ObjectId, _bytes: &[u8]) -> Result<(), StoreError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        Err(StoreError::Unavailable(std::io::ErrorKind::Other))
    }
    async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(id).await
    }
    async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
        self.inner.has(id).await
    }
    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
        self.inner.list(kind).await
    }
    async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
        self.inner.delete(id).await
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
}

async fn scenario(name: &str, files: usize, bytes_each: usize) -> String {
    let tmp = Tmp::new();
    let (vault, store_dir) = (tmp.0.join("vault"), tmp.0.join("store"));
    fs::create_dir_all(&vault).unwrap();
    // conteúdo não nulo e variado por arquivo não importa para o sha256; um buffer só
    let buf = vec![0x5au8; bytes_each];
    let t = Instant::now();
    for i in 0..files {
        fs::write(vault.join(format!("{i:06}.md")), &buf).unwrap();
    }
    let create = t.elapsed();
    // premissas do cenário
    let on_disk = fs::read_dir(&vault).unwrap().count();
    assert_eq!(on_disk, files);

    // o que sobraria se a recusa viesse logo depois do scan
    let t = Instant::now();
    let scan = scan_class(Class::Vault, &vault).unwrap();
    let scan_only = t.elapsed();
    let (candidates, skipped) = (scan.candidates.len(), scan.skipped.len());
    drop(scan);

    let puts = Arc::new(AtomicUsize::new(0));
    let store = FailingPut {
        inner: DiskStore::open(&store_dir).unwrap(),
        puts: Arc::clone(&puts),
    };
    let engine = Engine::new(
        store,
        EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1),
        "disp-a",
    )
    .unwrap();
    let roots = Roots {
        vault: Some(vault),
        config: None,
        secret: None,
    };
    let t = Instant::now();
    let outcome = engine.snapshot(&roots, 1_000).await.map(|_| ());
    let snapshot = t.elapsed();
    let total_mib = (files * bytes_each) as f64 / (1024.0 * 1024.0);
    let first_pass = snapshot.saturating_sub(scan_only);
    format!(
        "{name}: files={files} bytes_each={bytes_each} total_mib={total_mib:.0} on_disk={on_disk} \
         candidates={candidates} skipped={skipped} puts={} outcome={outcome:?} | criar={create:?} \
         scan_so={scan_only:?} snapshot_inteiro={snapshot:?} (snapshot-scan={first_pass:?}, \
         inclui a recusa; em C inclui cifrar o 1º arquivo) | MiB/s da 1a passada={:.0}",
        puts.load(Ordering::SeqCst),
        total_mib / first_pass.as_secs_f64().max(1e-9),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn measure_first_pass() {
    let rows = [
        scenario("A 1 B x 100001", MAX_FILES + 1, 1).await,
        scenario("B 16 KiB x 100001", MAX_FILES + 1, 16 * 1024).await,
        scenario("C 64 MiB x 8 (cabe, chega ao put)", 8, 64 * 1024 * 1024).await,
    ];
    panic!("MEDICAO (job vermelho de proposito):\n{}", rows.join("\n"));
}
