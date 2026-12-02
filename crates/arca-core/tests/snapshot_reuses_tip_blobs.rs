//! Contrato do reaproveitamento de blob da ponta em `snapshot` (P-45 (1)). O `build_snapshot`
//! procura, para cada arquivo lido, a entrada da ponta com a mesma classe, o mesmo caminho, o
//! mesmo `sha256` e o mesmo tamanho; se acha, não envia blob novo. Hoje a busca é linear por
//! arquivo (O(N×M)); a troca por um mapa não pode mudar **quem** é reaproveitado.
//!
//! Estes testes caracterizam o comportamento: passam antes e depois da troca. O ganho de tempo
//! foi medido à parte (arca#329, descartado), porque teste de tempo é instável no CI.

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, Roots, Snapshot};
use arca_core::manifest::{Class, Hash32, Manifest};
use arca_core::store::BlobStore;
use arca_core::{EpochKeys, ObjectId, VaultKey};
use std::fs;
use std::path::PathBuf;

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

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(&path).unwrap();
        path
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

struct Lab {
    _tmp: Tmp,
    store: DiskStore,
    engine: Engine<DiskStore>,
    vault: PathBuf,
    config: PathBuf,
}

impl Lab {
    fn new() -> Lab {
        let tmp = Tmp::new();
        let store = DiskStore::open(tmp.0.join("store")).unwrap();
        let engine = Engine::new(store.clone(), keys(), "p").unwrap();
        let (vault, config) = (tmp.dir("vault"), tmp.dir("config"));
        Lab {
            _tmp: tmp,
            store,
            engine,
            vault,
            config,
        }
    }

    fn roots(&self) -> Roots {
        Roots {
            vault: Some(self.vault.clone()),
            config: Some(self.config.clone()),
            secret: None,
        }
    }

    /// Um `snapshot` que tem de criar manifest: devolve (id, manifest, blobs novos).
    async fn created(&self, now_ms: u64) -> (ObjectId, Manifest, usize) {
        match self.engine.snapshot(&self.roots(), now_ms).await.unwrap() {
            Snapshot::Created {
                id,
                manifest,
                new_blobs,
                ..
            } => (id, manifest, new_blobs),
            other => panic!("esperava Created, veio {other:?}"),
        }
    }

    /// Grava, como filho da ponta `tip`, um manifest igual ao dela com `edit` aplicado: é a
    /// ponta que o próximo `snapshot` compara (um manifest de outro dispositivo, ou antigo).
    async fn forge_child(&self, tip: &(ObjectId, Manifest, usize), edit: impl Fn(&mut Manifest)) {
        let mut forged = tip.1.clone();
        forged.base_version = Some(Hash32(tip.0.hash));
        forged.counter += 1;
        forged.created_at += 1;
        edit(&mut forged);
        let sealed = forged.seal(&keys()).unwrap();
        self.store.put(&sealed.id, &sealed.bytes).await.unwrap();
    }
}

fn blob_of(manifest: &Manifest, class: Class, path: &str) -> Hash32 {
    manifest
        .files
        .iter()
        .find(|f| f.class == class && f.path == path)
        .unwrap_or_else(|| panic!("{class:?}:{path} não está no manifest"))
        .blob
}

/// Escreve `n` arquivos `f000.md`.. no Vault, cada um com texto próprio.
fn fill_vault(lab: &Lab, n: usize) {
    for i in 0..n {
        fs::write(lab.vault.join(format!("f{i:03}.md")), format!("texto {i}")).unwrap();
    }
}

#[tokio::test]
async fn a_changed_file_among_many_is_the_only_new_blob() {
    let lab = Lab::new();
    fill_vault(&lab, 50);
    let first = lab.created(1).await;
    assert_eq!(first.2, 50, "premissa: o 1º snapshot envia os 50 blobs");

    fs::write(lab.vault.join("f025.md"), "texto mudado").unwrap();
    let second = lab.created(2).await;

    assert_eq!(second.2, 1, "só f025.md é blob novo");
    let wrong: Vec<String> = (0..50)
        .map(|i| format!("f{i:03}.md"))
        .filter(|p| {
            let same = blob_of(&first.1, Class::Vault, p) == blob_of(&second.1, Class::Vault, p);
            same != (p != "f025.md")
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "reaproveitou o blob errado (ou deixou de reaproveitar): {wrong:?}"
    );
}

#[tokio::test]
async fn the_same_path_in_two_classes_reuses_its_own_blob() {
    let lab = Lab::new();
    fs::write(lab.vault.join("same.json"), "do vault").unwrap();
    fs::write(lab.config.join("same.json"), "da config").unwrap();
    let first = lab.created(1).await;
    assert_eq!(first.2, 2, "premissa: dois blobs, um por classe");
    assert_ne!(
        blob_of(&first.1, Class::Vault, "same.json"),
        blob_of(&first.1, Class::Config, "same.json"),
        "premissa: conteúdos diferentes dão blobs diferentes"
    );

    fs::write(lab.config.join("same.json"), "da config, mudada").unwrap();
    let second = lab.created(2).await;

    assert_eq!(second.2, 1, "só o da Config é blob novo");
    assert_eq!(
        blob_of(&second.1, Class::Vault, "same.json"),
        blob_of(&first.1, Class::Vault, "same.json"),
        "o do Vault reaproveita o próprio blob, não o da Config"
    );
    assert_ne!(
        blob_of(&second.1, Class::Config, "same.json"),
        blob_of(&first.1, Class::Config, "same.json")
    );
}

/// O espelho do anterior: muda só o do Vault. Um índice que erra de classe cai num dos dois
/// testes, conforme a entrada de qual classe vence a colisão.
#[tokio::test]
async fn the_same_path_in_two_classes_reuses_its_own_blob_when_only_the_vault_one_changes() {
    let lab = Lab::new();
    fs::write(lab.vault.join("same.json"), "do vault").unwrap();
    fs::write(lab.config.join("same.json"), "da config").unwrap();
    let first = lab.created(1).await;
    assert_eq!(first.2, 2, "premissa: dois blobs, um por classe");

    fs::write(lab.vault.join("same.json"), "do vault, mudado").unwrap();
    let second = lab.created(2).await;

    assert_eq!(second.2, 1, "só o do Vault é blob novo");
    assert_eq!(
        blob_of(&second.1, Class::Config, "same.json"),
        blob_of(&first.1, Class::Config, "same.json"),
        "o da Config reaproveita o próprio blob, não o do Vault"
    );
    assert_ne!(
        blob_of(&second.1, Class::Vault, "same.json"),
        blob_of(&first.1, Class::Vault, "same.json")
    );
}

#[tokio::test]
async fn a_tip_entry_with_another_size_is_not_reused() {
    let lab = Lab::new();
    fill_vault(&lab, 3);
    let first = lab.created(1).await;
    let real_size = first.1.files[0].size;

    // a ponta passa a dizer que f000.md tem outro tamanho (mesmo sha256 e mesmo blob)
    lab.forge_child(&first, |m| m.files[0].size = real_size + 1)
        .await;
    let second = lab.created(2).await;

    assert_eq!(second.2, 1, "a entrada com tamanho diferente não vale");
    assert_eq!(
        second.1.files[0].size, real_size,
        "a entrada nova descreve o texto enviado"
    );
}

#[tokio::test]
async fn a_tip_entry_with_another_sha256_is_not_reused() {
    let lab = Lab::new();
    fill_vault(&lab, 3);
    let first = lab.created(1).await;
    let real_sha = first.1.files[0].sha256;

    // a ponta passa a dizer que f000.md tem outro sha256 (mesmo tamanho e mesmo blob)
    lab.forge_child(&first, |m| m.files[0].sha256 = Hash32([9u8; 32]))
        .await;
    let second = lab.created(2).await;

    assert_eq!(second.2, 1, "a entrada com sha256 diferente não vale");
    assert_eq!(second.1.files[0].sha256, real_sha);
}

#[tokio::test]
async fn nothing_changed_since_the_tip_is_unchanged() {
    let lab = Lab::new();
    fill_vault(&lab, 50);
    let first = lab.created(1).await;

    match lab.engine.snapshot(&lab.roots(), 2).await.unwrap() {
        Snapshot::Unchanged { head, .. } => assert_eq!(head, first.0),
        other => panic!("esperava Unchanged, veio {other:?}"),
    }
}
