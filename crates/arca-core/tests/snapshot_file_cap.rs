//! P-45 (3), limite (3) da Sessão 183: um `snapshot` com mais de `MAX_FILES` (100.000) arquivos
//! recusa ANTES de gravar qualquer blob. A pré-checagem do passo 3b (`ensure_fits`) só olhava o
//! tamanho do JSON; com 100.001 arquivos pequenos o JSON fica abaixo do teto, o laço cifrava e
//! gravava cada blob novo e só o `seal` do manifest recusava ("too many files"), a cada ciclo do
//! Warden: blobs órfãos sem fim.
//!
//! A loja `FailingPut` conta os `put` e falha o primeiro. Assim a rodada sem a correção não
//! grava 100 mil blobs (~30 min em debug): cai logo, por asserção ("o `snapshot` chegou ao
//! `put`"). O controle com exatamente `MAX_FILES` arquivos prova que o teste de recusa não passa
//! só porque nada é gravado: ali o 3b deixa passar e o `snapshot` chega ao `put` que falha.

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Roots};
use arca_core::manifest::MAX_FILES;
use arca_core::store::{BlobStore, Capabilities, StoreError};
use arca_core::{EpochKeys, Error, ObjectId, ObjectKind, VaultKey};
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
        let path = std::env::temp_dir().join(format!("arca-it-filecap-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Tmp(path)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Um `DiskStore` que conta os `put` e falha o primeiro (`Unavailable`).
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

/// Roda um `snapshot` de um Vault com `files` arquivos de 1 byte (nomes curtos, numa pasta só) e
/// devolve o resultado e quantos `put` a loja viu.
async fn snapshot_of(files: usize) -> (Result<(), EngineError>, usize) {
    let tmp = Tmp::new();
    let (vault, config, store_dir) = (
        tmp.0.join("vault"),
        tmp.0.join("config"),
        tmp.0.join("store"),
    );
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&config).unwrap();
    let started = Instant::now();
    for i in 0..files {
        fs::write(vault.join(format!("{i:06}.md")), b"1").unwrap();
    }
    // premissa do cenário: a pasta tem mesmo `files` arquivos
    assert_eq!(fs::read_dir(&vault).unwrap().count(), files);
    eprintln!("criou {files} arquivos em {:?}", started.elapsed());

    let puts = Arc::new(AtomicUsize::new(0));
    let store = FailingPut {
        inner: DiskStore::open(&store_dir).unwrap(),
        puts: Arc::clone(&puts),
    };
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    let engine = Engine::new(store, keys, "disp-a").unwrap();
    let roots = Roots {
        vault: Some(vault),
        config: Some(config),
        secret: None,
    };
    let started = Instant::now();
    let outcome = engine.snapshot(&roots, 1_000).await.map(|_| ());
    eprintln!("snapshot em {:?}", started.elapsed());
    (outcome, puts.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "current_thread")]
async fn a_snapshot_with_more_than_max_files_refuses_before_any_put() {
    let (outcome, puts) = snapshot_of(MAX_FILES + 1).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Object(Error::InvalidManifest(
            "too many files"
        ))),
        "o snapshot deveria recusar pela contagem"
    );
    assert_eq!(puts, 0, "put chamado antes da recusa");
}

#[tokio::test(flavor = "current_thread")]
async fn a_snapshot_with_exactly_max_files_gets_past_the_precheck_and_reaches_the_put() {
    let (outcome, puts) = snapshot_of(MAX_FILES).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Store(StoreError::Unavailable(
            std::io::ErrorKind::Other
        ))),
        "com o limite exato o snapshot deveria chegar ao put (que falha)"
    );
    assert_eq!(puts, 1, "o primeiro put falha e o laço para");
}
