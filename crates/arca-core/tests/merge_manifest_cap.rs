//! P-45 (3): um `merge` cujo manifest de fusão passaria de `MAX_MANIFEST_JSON_BYTES` (64 MiB)
//! tem de recusar e não gravar nada. Antes da correção o `to_vec` não conferia o tamanho: o
//! manifest era gravado e o `get` do `DiskStore` o recusava depois (`Unavailable(InvalidData)`),
//! então ele virava `rejected` e todo `snapshot` e `merge` seguinte devolvia `Diverged`. Medido
//! pelo caminho do `snapshot`, que usa o mesmo `to_vec`, no arca#469 (run `49046104169`).
//!
//! Dois dispositivos, cada um com um manifest de ~34 MB (abaixo do teto) e arquivos DISJUNTOS;
//! fundidos passam do teto. Um `settings.toml` de `config` diverge entre eles (conflito com
//! perdedor de texto), e o `merge_with_losers` não pode gravar esse perdedor quando recusa por
//! tamanho. As premissas (cada um cabe, a soma não, há conflito com perdedor) são conferidas
//! antes de chamar o `merge`.
use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Roots};
use arca_core::manifest::{Class, FileEntry, Hash32, Manifest, MAX_MANIFEST_JSON_BYTES};
use arca_core::merge::{merge_files, Conflict, Side};
use arca_core::store::BlobStore;
use arca_core::{seal, EpochKeys, Error, ObjectKind, VaultKey, FORMAT_VERSION};
use sha2::{Digest, Sha256};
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

/// Prova que o conflito do cenário tem um perdedor que `save_conflict_losers` de fato gravaria
/// (blob presente, `size`/`sha256` conferem, raiz da classe ligada), numa pasta de prova que não
/// é a que a recusa precisa deixar vazia.
async fn assert_loser_is_writable(
    engine: &Engine<DiskStore>,
    conflicts: &[Conflict],
    roots: &Roots,
    tmp: &Tmp,
    probe_name: &str,
) {
    let probe = tmp.0.join(probe_name);
    let would = engine
        .save_conflict_losers(conflicts, &probe, roots)
        .await
        .unwrap();
    assert_eq!(
        (would.saved, would.already),
        (1, 0),
        "o perdedor do cenário precisa poder ser gravado"
    );
}

/// Manifest de `device` com `FILES_PER_DEVICE` arquivos de caminho ~3.850 bytes (15 componentes
/// de 255 bytes e um nome de 8 caracteres), em ordem estrita, mais um `settings.toml` da classe
/// `config` que diverge entre os dois (mesmo caminho, `sha256` e blob diferentes). `tag` separa
/// os dois dispositivos.
fn manifest_of(
    device: &str,
    tag: char,
    counter: u64,
    blob: Hash32,
    config_blob: Hash32,
    config_sha: Hash32,
) -> Manifest {
    let dir = vec!["a".repeat(255); 15].join("/");
    let mut files: Vec<FileEntry> = (0..FILES_PER_DEVICE)
        .map(|i| FileEntry {
            path: format!("{dir}/{tag}{i:07}"),
            class: Class::Vault,
            blob,
            size: 1,
            sha256: Hash32([0xBB; 32]),
        })
        .collect();
    // `Vault < Config`: a entrada de config vai depois das entradas da classe vault
    files.push(FileEntry {
        path: "settings.toml".to_string(),
        class: Class::Config,
        blob: config_blob,
        size: 6,
        sha256: config_sha,
    });
    Manifest {
        format_version: FORMAT_VERSION as u16,
        key_epoch: 1,
        base_version: None,
        merged_from: vec![],
        counter,
        device: device.to_string(),
        created_at: 1_793_455_331_000,
        files,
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
    // dois textos diferentes para `settings.toml`: a fusão tem um conflito `BothEdited` de
    // config com perdedor, que o `merge_with_losers` gravaria no disco se a recusa viesse tarde
    let config_a = seal(&keys, ObjectKind::Blob, b"from-a").unwrap();
    let config_b = seal(&keys, ObjectKind::Blob, b"from-b").unwrap();
    assert_ne!(config_a.id, config_b.id);
    store.put(&config_a.id, &config_a.bytes).await.unwrap();
    store.put(&config_b.id, &config_b.bytes).await.unwrap();
    let config_sha = |bytes: &[u8]| Hash32(Sha256::digest(bytes).into());
    let (a, b) = (
        manifest_of(
            "disp-a",
            'a',
            1,
            blob,
            Hash32(config_a.id.hash),
            config_sha(b"from-a"),
        ),
        manifest_of(
            "disp-b",
            'b',
            1,
            blob,
            Hash32(config_b.id.hash),
            config_sha(b"from-b"),
        ),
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
    let sealed_a = a.seal(&keys).unwrap();
    let sealed_b = b.seal(&keys).unwrap();
    let (id_a, id_b) = (sealed_a.id, sealed_b.id);
    for sealed in [&sealed_a, &sealed_b] {
        store.put(&sealed.id, &sealed.bytes).await.unwrap();
    }
    // premissa: a fusão tem um conflito de config com perdedor de texto (o que
    // `save_conflict_losers` gravaria se chegasse a rodar)
    let computed = merge_files(
        &[],
        Side {
            id: id_a,
            manifest: &a,
        },
        Side {
            id: id_b,
            manifest: &b,
        },
    )
    .unwrap();
    assert_eq!(
        computed.conflicts.len(),
        1,
        "o cenário precisa de um conflito de config"
    );
    assert_eq!(computed.conflicts[0].class, Class::Config);
    assert!(
        computed.conflicts[0].loser.is_some(),
        "o conflito precisa de um perdedor com texto"
    );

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

    // e o `merge_with_losers` recusa com o mesmo erro sem gravar o perdedor de config
    let config_root = tmp.0.join("config-vivo");
    fs::create_dir_all(&config_root).unwrap();
    let roots = Roots {
        config: Some(config_root),
        ..Roots::default()
    };
    let conflicts_dir = tmp.0.join("conflitos");
    fs::create_dir_all(&conflicts_dir).unwrap();
    assert_loser_is_writable(
        &engine,
        &computed.conflicts,
        &roots,
        &tmp,
        "conflitos-prova",
    )
    .await;
    let saved = engine
        .merge_with_losers(2_000, &conflicts_dir, &roots)
        .await;
    assert_eq!(
        saved,
        Err(EngineError::Object(Error::MergedManifestTooLarge)),
        "o merge_with_losers deveria recusar pelo mesmo tamanho"
    );
    assert_eq!(
        saved.as_ref().err().map(ToString::to_string),
        merged.as_ref().err().map(ToString::to_string),
        "o merge_with_losers mostra o mesmo erro do merge"
    );
    let written: Vec<_> = fs::read_dir(&conflicts_dir).unwrap().collect();
    assert!(
        written.is_empty(),
        "a fusão recusada não pode deixar cópia de perdedor: {written:?}"
    );
    let heads = engine.heads().await.unwrap();
    assert_eq!(heads.tips.len(), 2, "as duas pontas continuam");
    assert!(heads.rejected.is_empty(), "nenhum manifest ilegível");
}

/// Uma fusão que não passa na validação do `seal` (aqui, caminhos que só diferem por caixa:
/// `A.md` de um lado, `a.md` do outro) também é recusada antes de gravar o perdedor de `config`.
#[tokio::test]
async fn a_merge_with_paths_differing_only_by_case_refuses_before_saving_the_loser() {
    let tmp = Tmp::new();
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([4u8; 32]), 1);
    let vault_blob = seal(&keys, ObjectKind::Blob, b"v").unwrap();
    let config_a = seal(&keys, ObjectKind::Blob, b"from-a").unwrap();
    let config_b = seal(&keys, ObjectKind::Blob, b"from-b").unwrap();
    for blob in [&vault_blob, &config_a, &config_b] {
        store.put(&blob.id, &blob.bytes).await.unwrap();
    }
    let vault = Hash32(vault_blob.id.hash);
    let config_entry = |blob: &arca_core::Sealed, data: &[u8]| FileEntry {
        path: "settings.toml".to_string(),
        class: Class::Config,
        blob: Hash32(blob.id.hash),
        size: data.len() as u64,
        sha256: Hash32(Sha256::digest(data).into()),
    };
    let manifest = |device: &str, vault_path: &str, config: FileEntry| Manifest {
        format_version: FORMAT_VERSION as u16,
        key_epoch: 1,
        base_version: None,
        merged_from: vec![],
        counter: 1,
        device: device.to_string(),
        created_at: 1_793_455_331_000,
        files: vec![
            FileEntry {
                path: vault_path.to_string(),
                class: Class::Vault,
                blob: vault,
                size: 1,
                sha256: Hash32(Sha256::digest(b"v").into()),
            },
            config,
        ],
    };
    let (a, b) = (
        manifest("disp-a", "A.md", config_entry(&config_a, b"from-a")),
        manifest("disp-b", "a.md", config_entry(&config_b, b"from-b")),
    );
    let sealed_a = a.seal(&keys).unwrap();
    let sealed_b = b.seal(&keys).unwrap();
    let (id_a, id_b) = (sealed_a.id, sealed_b.id);
    store.put(&sealed_a.id, &sealed_a.bytes).await.unwrap();
    store.put(&sealed_b.id, &sealed_b.bytes).await.unwrap();
    let computed = merge_files(
        &[],
        Side {
            id: id_a,
            manifest: &a,
        },
        Side {
            id: id_b,
            manifest: &b,
        },
    )
    .unwrap();
    assert_eq!(
        computed.conflicts.len(),
        1,
        "precisa de um conflito de config"
    );

    let engine = Engine::new(store, keys, "disp-a").unwrap();
    assert_eq!(engine.heads().await.unwrap().tips.len(), 2, "duas pontas");
    let roots = Roots {
        config: Some(tmp.0.join("config-vivo")),
        ..Roots::default()
    };
    let conflicts_dir = tmp.0.join("conflitos");
    fs::create_dir_all(&conflicts_dir).unwrap();
    assert_loser_is_writable(
        &engine,
        &computed.conflicts,
        &roots,
        &tmp,
        "conflitos-prova",
    )
    .await;
    let result = engine
        .merge_with_losers(2_000, &conflicts_dir, &roots)
        .await;
    assert_eq!(
        result,
        Err(EngineError::Object(Error::InvalidManifest(
            "paths differ only by case"
        ))),
        "o merge_with_losers deveria recusar na validação do manifest"
    );
    let written: Vec<_> = fs::read_dir(&conflicts_dir).unwrap().collect();
    assert!(
        written.is_empty(),
        "a fusão recusada não pode deixar cópia de perdedor: {written:?}"
    );
    let heads = engine.heads().await.unwrap();
    assert_eq!(heads.tips.len(), 2, "as duas pontas continuam");
}
