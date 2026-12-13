//! P-45 (3): um `snapshot` cujo manifest passaria de `MAX_MANIFEST_JSON_BYTES` (64 MiB) recusa
//! ANTES de gravar qualquer blob. Sem a pré-checagem o `build_snapshot` cifrava e gravava cada
//! arquivo novo (nonce aleatório, id novo a cada tentativa) e só o `seal` do manifest recusava,
//! e o laço do Warden (a cada ~5 min) repetia isso: blobs órfãos sem fim (achado do auditor e do
//! revisor no arca#470). Medido no arca#469 (run `49046104169`): 17.000 arquivos de caminho de
//! ~4.087 bytes dão um JSON de 72.636.797 B contra o teto de 67.108.864.
//!
//! O cenário é barato COM a pré-checagem (só varre e lê 17 mil arquivos de 1 byte, sem cifrar nem
//! gravar); sem ela, grava 17 mil blobs (~290 s em debug) e só então cai na asserção.
//! Só Linux: monta uma cadeia de 2.040 pastas por `chdir`, porque um caminho absoluto desse
//! tamanho passa do `PATH_MAX`.
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Roots};
use arca_core::{EpochKeys, Error, VaultKey};
use std::fs;
use std::path::{Path, PathBuf};

const CHAIN: usize = 2_040;
const LEAVES: usize = 17_000;
const SNAPSHOT_TEXT: &str = "too large: this vault has more files or longer relative paths than one manifest can hold; remove files or use shorter relative paths";

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("arca-it-snapcap-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Tmp(path)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        // `remove_dir_all` do caminho fundo falha por `PATH_MAX`: entra por `chdir` e apaga a raiz
        let _ = std::env::set_current_dir(&self.0);
        let _ = fs::remove_dir_all(self.0.join("store"));
        let _ = fs::remove_dir_all(self.0.join("config"));
        let _ = std::process::Command::new("rm")
            .arg("-rf")
            .arg(&self.0)
            .status();
    }
}

/// Cadeia `a/a/...` e, no fim, `LEAVES` pastas hex com 1 arquivo `f`; tudo por `chdir` e nomes
/// relativos.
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

/// Quantos arquivos o armazenamento tem sob `kind` (`blob` ou `manifest`); 0 se a pasta não existe.
fn objects(store_root: &Path, kind: &str) -> usize {
    fs::read_dir(store_root.join(kind)).map_or(0, |dir| dir.filter_map(|e| e.ok()).count())
}

#[tokio::test(flavor = "current_thread")]
async fn a_snapshot_over_the_json_ceiling_refuses_before_writing_any_blob() {
    let tmp = Tmp::new();
    let (vault, config, store_dir) = (
        tmp.0.join("vault"),
        tmp.0.join("config"),
        tmp.0.join("store"),
    );
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&config).unwrap();
    build(&vault);
    let store = DiskStore::open(&store_dir).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    let engine = Engine::new(store, keys, "disp-a").unwrap();
    let roots = Roots {
        vault: Some(vault),
        config: Some(config),
        secret: None,
    };

    let outcome = engine.snapshot(&roots, 1_000).await;

    assert_eq!(
        outcome.as_ref().err(),
        Some(&EngineError::Object(Error::ManifestTooLarge)),
        "o snapshot deveria recusar por tamanho"
    );
    // o texto que a pessoa vê (o Warden o mostra a cada ciclo) é o de antes da variante tipada
    assert_eq!(
        outcome.as_ref().err().map(ToString::to_string),
        Some(format!("invalid object: invalid manifest: {SNAPSHOT_TEXT}"))
    );
    // nada foi gravado: nem blob (o que a pré-checagem evita), nem manifest
    assert_eq!(objects(&store_dir, "blob"), 0, "blobs gravados");
    assert_eq!(objects(&store_dir, "manifest"), 0, "manifests gravados");
}
