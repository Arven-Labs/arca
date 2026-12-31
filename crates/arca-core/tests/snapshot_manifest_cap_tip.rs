//! P-45 (6)(7): a projeção do passo 3b (`ensure_fits`) tem o MESMO tamanho do manifest final
//! quando o `snapshot` tem ponta (`prev`) e uma classe desligada (`carried`). O manifest final
//! montado por `snapshot_manifest` leva o `base_version` (64 hex) da ponta e a entrada de
//! `Config` que só é carregada. Sem esses dois pedaços a projeção fica menor, passa do teto e o
//! `snapshot` grava blobs antes de o `seal` recusar (o laço de órfãos do arca#470).
//!
//! O teste calibra o JSON do manifest final em `MAX_MANIFEST_JSON_BYTES` exato e depois em
//! `+ 1` byte (um byte a mais no nome de um arquivo), com uma ponta de outro dispositivo (1
//! arquivo de `Config`, classe desligada neste) e ~16,6 mil arquivos de `Vault` de caminho
//! ~3,75 KiB:
//! - no teto exato, o `snapshot` passa pela projeção e tenta o primeiro `put` (a loja
//!   `FailingPut` falha): a projeção não conta bytes a mais;
//! - 1 byte acima, recusa com `ManifestTooLarge` e ZERO `put`: a projeção não conta bytes a
//!   menos. Sem o `carried` (a entrada de Config, 200 B + vírgula) ou com `prev = None`
//!   (`"base_version":"<64 hex>"` vira `null`, 62 B a menos), a projeção caberia no teto e
//!   tentaria gravar o primeiro blob.
//!
//! As duas premissas (a contribuição exata do `base_version` e do `carried`, e a conta do JSON)
//! são conferidas aqui. O manifest final não chega a ser selado neste teste (os dois cenários
//! param antes do `seal`, no primeiro `put` e na projeção): a igualdade com ele é estrutural
//! (mesmo `snapshot_manifest` e mesmas entradas) e a lista final com `carried` fica coberta em
//! `snapshot_file_cap.rs`; o que este teste fixa é o teto da projeção em `MAX` e `MAX + 1`.
//! É caracterização do código atual (o código de produção não muda): as duas mutações são a
//! prova vermelha. O caminho absoluto assume `temp_dir` curto no Linux (o teto do `PATH_MAX`,
//! 4096 B com o NUL, é conferido antes de criar a árvore).
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Roots, Snapshot};
use arca_core::manifest::{
    validate_path, Class, FileEntry, Hash32, Manifest, MAX_FILES, MAX_MANIFEST_JSON_BYTES,
    MAX_PATH_BYTES,
};
use arca_core::store::{BlobStore, Capabilities, StoreError};
use arca_core::{EpochKeys, Error, ObjectId, ObjectKind, VaultKey, FORMAT_VERSION};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const NOW: u64 = 1_000;
const DEVICE: &str = "disp-a";
/// 15 componentes de 255 bytes + separadores = 3.840 bytes de prefixo relativo; o nome do
/// arquivo (6 ou 7 bytes, só os primeiros `rest` recebem o byte extra) deixa o caminho do
/// manifest abaixo de `MAX_PATH_BYTES` e o absoluto (raiz curta de `temp_dir`) também abaixo do
/// `PATH_MAX` do Linux.
const PREFIX_COMPONENTS: usize = 15;
const PREFIX_COMPONENT_BYTES: usize = 255;
const FILENAME_HEX: usize = 6;
const SNAPSHOT_TEXT: &str = "too large: this vault has more files or longer relative paths than one manifest can hold; remove files or use shorter relative paths";

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("arca-it-snaptip-{hex}"));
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

fn objects(store_root: &Path, kind: &str) -> usize {
    fs::read_dir(store_root.join(kind)).map_or(0, |dir| dir.filter_map(|e| e.ok()).count())
}

/// Um `DiskStore` que conta os `put` e falha o primeiro (`Unavailable`), como em
/// `snapshot_file_cap.rs`: no caso 1 byte acima do teto, com a projeção certa zero `put` é
/// chamado; com a projeção menor a recusa vira erro da loja no 1º `put`, sem gravar ~16,6 mil
/// blobs. No teto exato o `put` é chamado de propósito (a projeção deixa passar).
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

#[tokio::test(flavor = "current_thread")]
async fn the_precheck_projection_matches_the_final_manifest_with_a_tip_and_a_carried_class() {
    let tmp = Tmp::new();
    let (vault, config, store_dir) = (
        tmp.0.join("vault"),
        tmp.0.join("config"),
        tmp.0.join("store"),
    );
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&config).unwrap();
    fs::write(config.join("settings.json"), b"x").unwrap();

    // 1. ponta de outro dispositivo: 1 entrada de Config (classe desligada no snapshot abaixo)
    let publisher = Engine::new(DiskStore::open(&store_dir).unwrap(), keys(), "disp-p").unwrap();
    let published = publisher
        .snapshot(
            &Roots {
                vault: None,
                config: Some(config),
                secret: None,
            },
            1,
        )
        .await
        .unwrap();
    let tip = match published {
        Snapshot::Created { manifest, .. } => manifest,
        other => panic!("o publisher deveria criar a ponta: {other:?}"),
    };
    assert_eq!(tip.files.len(), 1, "premissa: ponta com uma entrada");
    assert_eq!(tip.files[0].class, Class::Config);
    assert_eq!(tip.files[0].path, "settings.json");
    assert_eq!(tip.counter, 1);
    let carried = tip.files[0].clone();
    let carried_len = serde_json::to_vec(&carried).unwrap().len();

    // 2. pasta de Vault com prefixo compartilhado de 15x255 bytes e ~16,6 mil nomes de 6 hex
    let prefix_dir = (0..PREFIX_COMPONENTS).fold(vault.clone(), |p, _| {
        p.join("a".repeat(PREFIX_COMPONENT_BYTES))
    });
    let prefix_rel = format!("{}/", "a".repeat(PREFIX_COMPONENT_BYTES)).repeat(PREFIX_COMPONENTS);
    let prefix_rel_len = prefix_rel.len();
    assert_eq!(
        prefix_rel_len,
        PREFIX_COMPONENTS * (PREFIX_COMPONENT_BYTES + 1)
    );

    // tamanho de uma entrada de Vault no JSON, em função do tamanho do caminho (ASCII, sem
    // escape do `serde_json`): confere que a conta cresce 1 por byte e que o exemplo real de
    // `serde_json::to_vec` bate com o tamanho calculado.
    let entry_len_for = |path_bytes: usize, class: Class, size: u64| {
        let entry = FileEntry {
            path: "a".repeat(path_bytes),
            class,
            blob: Hash32([0u8; 32]),
            size,
            sha256: Hash32([0u8; 32]),
        };
        serde_json::to_vec(&entry).unwrap().len()
    };
    let k = entry_len_for(4, Class::Vault, 1) - 4;
    assert_eq!(entry_len_for(9, Class::Vault, 1) - 9, k);

    // cabeçalho do manifest final (sem `files`): com o `base_version` da ponta (Some) e o
    // contador seguinte; e o mesmo sem ponta (None, contador 1) para medir os 62 bytes.
    let header = |base_version: Option<Hash32>, counter: u64| {
        serde_json::to_vec(&Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: keys().epoch(),
            base_version,
            merged_from: Vec::new(),
            counter,
            device: DEVICE.to_string(),
            created_at: NOW,
            files: Vec::new(),
        })
        .unwrap()
        .len()
    };
    let header_with_prev = header(Some(Hash32([0u8; 32])), tip.counter + 1);
    let header_without_prev = header(None, 1);
    let prev_delta = header_with_prev - header_without_prev;
    assert_eq!(prev_delta, 62, "hash de 64 hex + aspas no lugar de null");

    // 3. calibra o total de entradas para o JSON do manifest final (header + carried + N
    //    entradas de Vault + vírgulas) dar exatamente MAX_MANIFEST_JSON_BYTES.
    let target = MAX_MANIFEST_JSON_BYTES;
    let fixed = header_with_prev + carried_len;
    assert!(target > fixed, "o cabeçalho e o carried cabem no teto");
    let per_entry_with_comma = k + prefix_rel_len + FILENAME_HEX + 1;
    let n = (target - fixed) / per_entry_with_comma;
    let rest = target - fixed - n * per_entry_with_comma;
    let base_extra = rest / n;
    let extra_files = rest % n;
    assert!(
        base_extra + usize::from(extra_files > 0) <= 255 - FILENAME_HEX,
        "o ajuste do nome cabe no componente"
    );
    assert!(
        n < MAX_FILES,
        "premissa: contagem (N + 1) abaixo de MAX_FILES"
    );
    let mut names = Vec::with_capacity(n);
    let mut vault_entries_len = 0;
    for i in 0..n {
        let extra = base_extra + usize::from(i < extra_files);
        let name = format!("{i:06x}{}", "a".repeat(extra));
        vault_entries_len += k + prefix_rel_len + name.len();
        names.push(name);
    }
    let total_entries = n + 1;
    let total_json = header_with_prev + carried_len + vault_entries_len + (total_entries - 1);
    assert_eq!(
        total_json, target,
        "premissa: o JSON do manifest final tem exatamente o teto"
    );
    // margem das mutações no cenário de +1 byte: sem o carried a projeção cai para
    // `target - carried_len` (200 B abaixo) e com `prev = None` para `target + 1 - 62`, ambas
    // abaixo do teto; por isso passariam da recusa do 3b e cairiam no primeiro `put`.

    // caminhos do manifest e absolutos (fs) dentro dos tetos, antes de criar a árvore
    let first_rel = format!("{prefix_rel}{}", names[0]);
    let last_rel = format!("{prefix_rel}{}", names[n - 1]);
    assert_eq!(validate_path(&first_rel), Ok(()));
    assert_eq!(validate_path(&last_rel), Ok(()));
    assert!(first_rel.len() <= MAX_PATH_BYTES);
    let first_abs = prefix_dir.join(&names[0]);
    assert!(
        first_abs.to_str().unwrap().len() < MAX_PATH_BYTES,
        "premissa: o caminho absoluto cabe no PATH_MAX do Linux (4096 B com o NUL; temp_dir curto)"
    );

    fs::create_dir_all(&prefix_dir).unwrap();
    for name in &names {
        fs::write(prefix_dir.join(name), b"1").unwrap();
    }
    assert_eq!(fs::read_dir(&prefix_dir).unwrap().count(), n);

    let before_blobs = objects(&store_dir, "blob");
    let before_manifests = objects(&store_dir, "manifest");

    // 4. no teto exato: a projeção passa (não conta a mais) e o snapshot chega ao 1º `put`,
    //    que a loja de teste falha.
    let puts = Arc::new(AtomicUsize::new(0));
    let store = FailingPut {
        inner: DiskStore::open(&store_dir).unwrap(),
        puts: Arc::clone(&puts),
    };
    let engine = Engine::new(store, keys(), DEVICE).unwrap();
    let roots = Roots {
        vault: Some(vault),
        config: None,
        secret: None,
    };
    let outcome = engine.snapshot(&roots, NOW).await;
    assert_eq!(
        outcome.err(),
        Some(EngineError::Store(StoreError::Unavailable(
            std::io::ErrorKind::Other
        ))),
        "no teto exato a projeção deveria deixar o snapshot chegar ao primeiro put"
    );
    assert_eq!(
        puts.load(Ordering::SeqCst),
        1,
        "o primeiro put falha e o laço para"
    );
    assert_eq!(objects(&store_dir, "blob"), before_blobs);
    assert_eq!(objects(&store_dir, "manifest"), before_manifests);

    // 5. 1 byte acima do teto: renomeia um arquivo com 1 byte a mais no nome; o manifest final
    //    passa a ter MAX + 1 e a projeção do 3b tem de recusar antes de qualquer `put`.
    let old_name = names[0].clone();
    let new_name = format!("{old_name}a");
    assert!(new_name.len() <= 255);
    assert!(!prefix_dir.join(&new_name).exists());
    fs::rename(prefix_dir.join(&old_name), prefix_dir.join(&new_name)).unwrap();

    let puts = Arc::new(AtomicUsize::new(0));
    let store = FailingPut {
        inner: DiskStore::open(&store_dir).unwrap(),
        puts: Arc::clone(&puts),
    };
    let engine = Engine::new(store, keys(), DEVICE).unwrap();
    let outcome = engine.snapshot(&roots, NOW).await;
    assert_eq!(
        outcome.as_ref().err(),
        Some(&EngineError::Object(Error::ManifestTooLarge)),
        "1 byte acima do teto a projeção tem de recusar antes de gravar blob"
    );
    assert_eq!(
        outcome.as_ref().err().map(ToString::to_string),
        Some(format!("invalid object: invalid manifest: {SNAPSHOT_TEXT}")),
        "o texto da recusa é o aprovado (o que o Warden mostra)"
    );
    assert_eq!(
        puts.load(Ordering::SeqCst),
        0,
        "nenhum put antes da recusa do 3b"
    );
    assert_eq!(objects(&store_dir, "blob"), before_blobs);
    assert_eq!(objects(&store_dir, "manifest"), before_manifests);
}
