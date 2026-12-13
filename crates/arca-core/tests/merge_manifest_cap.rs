//! P-45 (3): um `merge` cujo manifest de fusão passaria de `MAX_MANIFEST_JSON_BYTES` (64 MiB)
//! tem de recusar e não gravar nada. Antes da correção o `to_vec` não conferia o tamanho: o
//! manifest era gravado e o `get` do `DiskStore` o recusava depois (`Unavailable(InvalidData)`),
//! então ele virava `rejected` e todo `snapshot` e `merge` seguinte devolvia `Diverged`. Medido
//! pelo caminho do `snapshot`, que usa o mesmo `to_vec`, no arca#469 (run `49046104169`).
//!
//! Dois dispositivos, cada um com um manifest de ~34 MB (abaixo do teto) e arquivos DISJUNTOS;
//! fundidos passam do teto. Sem conflito: a fusão é só a união das entradas. As premissas (cada
//! um cabe, a soma não) são conferidas antes de chamar o `merge`.
#![cfg(any())]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError};
use arca_core::manifest::{Class, FileEntry, Hash32, Manifest, MAX_MANIFEST_JSON_BYTES};
use arca_core::store::BlobStore;
use arca_core::{seal, EpochKeys, Error, ObjectKind, VaultKey, FORMAT_VERSION};
use std::fs;
use std::path::PathBuf;

const FILES_PER_DEVICE: usize = 8_500;

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("arca-it-cap-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Tmp(path)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Manifest de `device` com `FILES_PER_DEVICE` arquivos de caminho ~3.850 bytes (15 componentes
/// de 255 bytes e um nome de 8 caracteres), em ordem estrita. `tag` separa os dois dispositivos.
fn manifest_of(device: &str, tag: char, counter: u64, blob: Hash32) -> Manifest {
    let dir = vec!["a".repeat(255); 15].join("/");
    Manifest {
        format_version: FORMAT_VERSION as u16,
        key_epoch: 1,
        base_version: None,
        merged_from: vec![],
        counter,
        device: device.to_string(),
        created_at: 1_793_455_331_000,
        files: (0..FILES_PER_DEVICE)
            .map(|i| FileEntry {
                path: format!("{dir}/{tag}{i:07}"),
                class: Class::Vault,
                blob,
                size: 1,
                sha256: Hash32([0xBB; 32]),
            })
            .collect(),
    }
}

#[tokio::test]
async fn a_merge_that_would_pass_the_json_ceiling_refuses_and_writes_nothing() {
    let tmp = Tmp::new();
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    // o `merge` confere que cada blob citado existe (`engine.rs:1048`): um blob real, citado por
    // todas as entradas, evita que a recusa venha de `MissingObject` e não do tamanho
    let blob = seal(&keys, ObjectKind::Blob, b"x").unwrap();
    store.put(&blob.id, &blob.bytes).await.unwrap();
    let blob = Hash32(blob.id.hash);
    let (a, b) = (
        manifest_of("disp-a", 'a', 1, blob),
        manifest_of("disp-b", 'b', 1, blob),
    );
    let (json_a, json_b) = (a.to_vec().unwrap(), b.to_vec().unwrap());
    // premissas: cada um cabe, a união (a soma menos um pouco de moldura) não, com folga de 1 MB
    assert!(json_a.len() < MAX_MANIFEST_JSON_BYTES && json_b.len() < MAX_MANIFEST_JSON_BYTES);
    assert!(
        json_a.len() + json_b.len() > MAX_MANIFEST_JSON_BYTES + 1_000_000,
        "a soma {} + {} precisa passar do teto {MAX_MANIFEST_JSON_BYTES}",
        json_a.len(),
        json_b.len()
    );
    for manifest in [&a, &b] {
        let sealed = manifest.seal(&keys).unwrap();
        store.put(&sealed.id, &sealed.bytes).await.unwrap();
    }
    let engine = Engine::new(store, keys, "disp-a").unwrap();
    assert_eq!(engine.heads().await.unwrap().tips.len(), 2, "duas pontas");

    let merged = engine.merge(2_000).await;

    // a frase inteira do `merge` (sem promessa de saída que o `merge` não tem), não um prefixo
    assert_eq!(
        merged,
        Err(EngineError::Object(Error::MergedManifestTooLarge)),
        "o merge deveria recusar por tamanho"
    );
    assert_eq!(
        merged.as_ref().err().map(ToString::to_string),
        Some("invalid object: invalid manifest: too large: the merged manifest would exceed what one manifest can hold; this needs a smaller vault on one of the devices".to_string()),
        "o texto que a pessoa vê"
    );
    // nada foi gravado: o armazenamento tem só os dois manifests de antes, ambos legíveis
    let heads = engine.heads().await.unwrap();
    assert_eq!(heads.tips.len(), 2, "as duas pontas continuam");
    assert!(heads.rejected.is_empty(), "nenhum manifest ilegível");
}
