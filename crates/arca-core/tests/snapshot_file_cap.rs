//! P-45 (3), limite (3) da Sessão 183: um `snapshot` com mais de `MAX_FILES` (100.000) arquivos
//! recusa ANTES de gravar qualquer blob. A pré-checagem do passo 3b (`ensure_fits`) só olhava o
//! tamanho do JSON; com 100.001 arquivos pequenos o JSON fica abaixo do teto, o laço cifrava e
//! gravava cada blob novo e só o `seal` do manifest recusava ("too many files"), a cada ciclo do
//! Warden: blobs órfãos sem fim.
//!
//! A loja `FailingPut` conta os `put` e falha o primeiro. Assim a rodada sem a correção não
//! grava 100 mil blobs (~30 min em debug): cai logo, por asserção ("o `snapshot` chegou ao
//! `put`"). O controle com exatamente `MAX_FILES` arquivos prova que o limite é `>` e que o
//! cenário chega ao `put` quando cabe (o teste de recusa não passa só porque nada é gravado).
//! **Desde o (f) (Sessão 188) a recusa por contagem vem do passo 2b, antes de qualquer leitura:**
//! os testes de recusa daqui provam o 2b, e a conferência de contagem do 3b (`ensure_fits`) ficou
//! como rede, coberta só pelo unitário de `manifest.rs`. Os bytes do 3b têm o teste próprio
//! (`snapshot_manifest_cap.rs`).
//! Os testes com `carried_config` provam que a contagem inclui as entradas das classes
//! desligadas, que o manifest final também leva.
//!
//! (f) (Sessão 188): a contagem também é conferida logo depois do scan, ANTES da 1ª passada (que lê
//! e calcula o sha256 de todo candidato, 3 a 5 s com 100.001 arquivos, arca#502). O `put` já era
//! zero, então a contagem de `put` não vê isso: os testes `*_unreadable_*` põem um arquivo sem
//! permissão de leitura, que só a 1ª passada abre (`Io(PermissionDenied)`).

#![cfg(unix)]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Roots, Snapshot};
use arca_core::manifest::MAX_FILES;
use arca_core::store::{BlobStore, Capabilities, StoreError};
use arca_core::{EpochKeys, Error, ObjectId, ObjectKind, VaultKey};
use std::fs;
use std::os::unix::fs::PermissionsExt;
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
/// devolve o resultado e quantos `put` a loja viu. Com `carried_config`, outro dispositivo (`p`)
/// publicou antes uma ponta com 1 arquivo de Config, e este dispositivo não tem pasta de Config
/// (classe desligada): a entrada da ponta é levada (`carried`) e conta na lista final.
async fn snapshot_of(files: usize, carried_config: bool) -> (Result<(), EngineError>, usize) {
    snapshot_with(files, carried_config, false, &[]).await
}

/// Como `snapshot_of`; com `unreadable`, o 1º arquivo do Vault perde a permissão de leitura
/// depois do scan poder listá-lo (o scan só lê metadados). Só a 1ª passada do `snapshot` o abre:
/// o `Io(PermissionDenied)` dela é o sinal de que a leitura rodou. `extra` são nomes a mais no
/// Vault (além dos `files`), por exemplo um par que só difere pela caixa.
async fn snapshot_with(
    files: usize,
    carried_config: bool,
    unreadable: bool,
    extra: &[&str],
) -> (Result<(), EngineError>, usize) {
    let tmp = Tmp::new();
    let (vault, config, store_dir) = (
        tmp.0.join("vault"),
        tmp.0.join("config"),
        tmp.0.join("store"),
    );
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&config).unwrap();
    if carried_config {
        let p_config = tmp.0.join("p-config");
        fs::create_dir_all(&p_config).unwrap();
        fs::write(p_config.join("settings.json"), b"{}").unwrap();
        let publisher = Engine::new(
            DiskStore::open(&store_dir).unwrap(),
            EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1),
            "disp-p",
        )
        .unwrap();
        let p_roots = Roots {
            vault: None,
            config: Some(p_config),
            secret: None,
        };
        let published = publisher.snapshot(&p_roots, 1).await.unwrap();
        // premissa: a ponta existe (o snapshot de `p` gravou o manifest)
        assert!(
            matches!(published, Snapshot::Created { .. }),
            "{published:?}"
        );
    }
    let started = Instant::now();
    for i in 0..files {
        fs::write(vault.join(format!("{i:06}.md")), b"1").unwrap();
    }
    for name in extra {
        fs::write(vault.join(name), b"1").unwrap();
    }
    // premissa do cenário: a pasta tem mesmo `files` arquivos, mais os `extra`
    assert_eq!(fs::read_dir(&vault).unwrap().count(), files + extra.len());
    eprintln!("criou {files} arquivos em {:?}", started.elapsed());
    if unreadable {
        let victim = vault.join("000000.md");
        let mut mode = fs::metadata(&victim).unwrap().permissions();
        mode.set_mode(0o000);
        fs::set_permissions(&victim, mode).unwrap();
        // premissa: o arquivo está mesmo ilegível (como root o teste não prova nada)
        assert_eq!(
            fs::File::open(&victim).err().map(|e| e.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
    }

    let puts = Arc::new(AtomicUsize::new(0));
    let store = FailingPut {
        inner: DiskStore::open(&store_dir).unwrap(),
        puts: Arc::clone(&puts),
    };
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    let engine = Engine::new(store, keys, "disp-a").unwrap();
    let roots = Roots {
        vault: Some(vault),
        // classe desligada = sem pasta (uma pasta vazia ligaria a classe e o piso `ClassEmptied`
        // recusaria: a 1ª versão deste teste caiu nisso, no CI de `b4f082e`)
        config: if carried_config { None } else { Some(config) },
        secret: None,
    };
    let started = Instant::now();
    let outcome = engine.snapshot(&roots, 1_000).await.map(|_| ());
    eprintln!("snapshot em {:?}", started.elapsed());
    (outcome, puts.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "current_thread")]
async fn a_snapshot_with_more_than_max_files_refuses_before_any_put() {
    let (outcome, puts) = snapshot_of(MAX_FILES + 1, false).await;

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
    let (outcome, puts) = snapshot_of(MAX_FILES, false).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Store(StoreError::Unavailable(
            std::io::ErrorKind::Other
        ))),
        "com o limite exato o snapshot deveria chegar ao put (que falha)"
    );
    assert_eq!(puts, 1, "o primeiro put falha e o laço para");
}

/// A entrada de Config da ponta (classe desligada neste dispositivo) entra na lista final: 100.000
/// arquivos de Vault + 1 carregada passam do teto. Só a lista dos arquivos lidos teria 100.000.
#[tokio::test(flavor = "current_thread")]
async fn the_count_includes_the_entries_of_disabled_classes_carried_from_the_tip() {
    let (outcome, puts) = snapshot_of(MAX_FILES, true).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Object(Error::InvalidManifest(
            "too many files"
        ))),
        "a entrada carregada tem de contar"
    );
    assert_eq!(puts, 0, "put chamado antes da recusa");
}

/// Controle do anterior: com a entrada carregada e um arquivo a menos (100.000 no total) o
/// `snapshot` chega ao `put`; a recusa acima não vem de a ponta de outro dispositivo recusar tudo.
#[tokio::test(flavor = "current_thread")]
async fn with_the_carried_entry_included_exactly_max_files_still_reaches_the_put() {
    let (outcome, puts) = snapshot_of(MAX_FILES - 1, true).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Store(StoreError::Unavailable(
            std::io::ErrorKind::Other
        ))),
        "com 100.000 no total o snapshot deveria chegar ao put (que falha)"
    );
    assert_eq!(puts, 1, "o primeiro put falha e o laço para");
}

/// (f): com 100.001 arquivos, um deles ilegível, a recusa por contagem vem do scan e a 1ª passada
/// nem roda (o arquivo ilegível nunca é aberto).
#[tokio::test(flavor = "current_thread")]
async fn over_max_files_with_an_unreadable_file_refuses_by_count_without_reading() {
    let (outcome, puts) = snapshot_with(MAX_FILES + 1, false, true, &[]).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Object(Error::InvalidManifest(
            "too many files"
        ))),
        "a contagem tem de recusar antes da 1ª passada (que daria Io)"
    );
    assert_eq!(puts, 0, "put chamado antes da recusa");
}

/// Controle do anterior: com exatamente `MAX_FILES` o mesmo arquivo ilegível chega à 1ª passada e
/// dá `Io(PermissionDenied)`; a recusa acima não vem de "qualquer ilegível recusa".
#[tokio::test(flavor = "current_thread")]
async fn exactly_max_files_with_an_unreadable_file_reaches_the_first_pass() {
    let (outcome, puts) = snapshot_with(MAX_FILES, false, true, &[]).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Io(std::io::ErrorKind::PermissionDenied)),
        "com o limite exato a 1ª passada roda e falha no arquivo ilegível"
    );
    assert_eq!(puts, 0, "a 1ª passada falha antes de qualquer put");
}

/// (f) com a entrada carregada (Config desligada, publicada por outro dispositivo): 100.000 de
/// Vault + 1 carregada passam do teto, e a recusa vem antes da 1ª passada.
#[tokio::test(flavor = "current_thread")]
async fn the_early_count_includes_the_carried_entries() {
    let (outcome, puts) = snapshot_with(MAX_FILES, true, true, &[]).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Object(Error::InvalidManifest(
            "too many files"
        ))),
        "a entrada carregada tem de contar na recusa antecipada"
    );
    assert_eq!(puts, 0, "put chamado antes da recusa");
}

/// Controle do anterior: 99.999 de Vault + 1 carregada = 100.000 no total chega à 1ª passada.
#[tokio::test(flavor = "current_thread")]
async fn exactly_max_files_counting_the_carried_entry_reaches_the_first_pass() {
    let (outcome, puts) = snapshot_with(MAX_FILES - 1, true, true, &[]).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Io(std::io::ErrorKind::PermissionDenied)),
        "com 100.000 no total a 1ª passada roda e falha no arquivo ilegível"
    );
    assert_eq!(puts, 0, "a 1ª passada falha antes de qualquer put");
}

/// A contagem do passo 2b é a dos candidatos DEPOIS do `dedupe`: 99.999 arquivos + `X.md` e `x.md`
/// são 100.001 nomes no disco (Linux distingue a caixa), mas o manifest só leva um dos dois, então
/// são 100.000 e a 1ª passada roda (`Io`, pelo ilegível). Caracterização do que o código já faz;
/// só a mutação "contar antes do `dedupe`" a prova (revisor, Sessão 188).
#[tokio::test(flavor = "current_thread")]
async fn the_early_count_is_taken_after_the_case_collisions_are_dropped() {
    let (outcome, puts) = snapshot_with(MAX_FILES - 1, false, true, &["X.md", "x.md"]).await;

    assert_eq!(
        outcome.err(),
        Some(EngineError::Io(std::io::ErrorKind::PermissionDenied)),
        "com 100.000 depois do dedupe a 1ª passada roda e falha no arquivo ilegível"
    );
    assert_eq!(puts, 0, "a 1ª passada falha antes de qualquer put");
}
