//! Teste de integração que só usa a API **pública** do `arca-core`: `Engine::with_pull_object_limit`
//! e repetir o `pull` no mesmo `Engine` (P-45).
//!
//! Comportamento novo (teto de contagem de objetos por rodada no `pull`), provado pela porta
//! pública (que é por onde o consumidor, o Warden, chega). Os unitários de `replicate.rs` cobrem
//! as bordas. Limite: o binário de integração não roda na rodada vermelha do PR principal
//! (`cargo test` para no `lib`, que falha antes); o vermelho dele foi medido em separado no PR
//! descartável `mut/medicao-pull-object-public`.

use arca_core::backend::Backend;
use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, Roots, Snapshot};
use arca_core::store::BlobStore;
use arca_core::{EpochKeys, ObjectKind, VaultKey};
use std::fs;
use std::path::{Path, PathBuf};

/// Pasta única em `temp_dir()`, removida no `Drop` (o `testutil` do crate não é visível aqui).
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

struct Device {
    engine: Engine<Backend>,
    local: Backend,
    roots: Roots,
    vault: PathBuf,
}

fn store(base: &Path, name: &str) -> Backend {
    Backend::Disk(DiskStore::open(base.join(name)).unwrap())
}

fn device(base: &Path, name: &str) -> Device {
    let local = store(base, &format!("{name}-store"));
    let vault = base.join(format!("{name}-vault"));
    fs::create_dir_all(&vault).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    Device {
        engine: Engine::new(local.clone(), keys, name).unwrap(),
        local,
        roots: Roots {
            vault: Some(vault.clone()),
            config: None,
            secret: None,
        },
        vault,
    }
}

/// Tamanho de cada objeto guardado em `remote` (blobs e manifests), como o `pull` o conta.
async fn stored_lens(remote: &Backend) -> Vec<usize> {
    let mut lens = Vec::new();
    for kind in [ObjectKind::Blob, ObjectKind::Manifest] {
        for id in remote.list(kind).await.unwrap() {
            lens.push(remote.get(&id).await.unwrap().unwrap().len());
        }
    }
    lens
}

#[tokio::test]
async fn repeating_the_pull_on_the_same_engine_goes_on_from_where_the_object_limit_stopped() {
    let tmp = Tmp::new();
    let remote = store(&tmp.0, "remoto");
    let (a, mut b) = (device(&tmp.0, "a"), device(&tmp.0, "b"));

    // quatro arquivos de tamanho parecido: quatro blobs e um manifest no remoto
    for n in 0..4 {
        fs::write(
            a.vault.join(format!("arquivo-{n}.md")),
            vec![b'a' + n; 1000],
        )
        .unwrap();
    }
    let base = match a.engine.snapshot(&a.roots, 1).await.unwrap() {
        Snapshot::Created { id, .. } => id,
        other => panic!("esperava Created, veio {other:?}"),
    };
    a.engine.push(&remote).await.unwrap();
    let lens = stored_lens(&remote).await;
    let (objects, total) = (lens.len(), lens.iter().sum::<usize>());
    assert_eq!(objects, 5, "{lens:?}");

    // dois objetos por rodada: quatro blobs + um manifest levam três rodadas
    b.engine = b.engine.with_pull_object_limit(2);

    let first = b.engine.pull(&remote).await.unwrap();
    assert!(
        first.object_limit_reached && first.manifests_withheld,
        "{first:?}"
    );
    assert!(!first.byte_limit_reached, "{first:?}");
    assert!(first.copied >= 1 && first.copied < objects, "{first:?}");
    assert!(b.engine.heads().await.unwrap().tips.is_empty());

    // repetir no MESMO engine continua: cada rodada grava só o que o destino ainda não tem
    let mut copied = first.copied;
    let mut rounds = 1;
    loop {
        let round = b.engine.pull(&remote).await.unwrap();
        rounds += 1;
        assert!(round.copied > 0, "uma rodada sem progresso: {round:?}");
        assert!(!round.byte_limit_reached, "{round:?}");
        copied += round.copied;
        if !round.object_limit_reached {
            assert!(!round.manifests_withheld, "{round:?}");
            break;
        }
        assert!(rounds < 20, "não acaba: {round:?}");
    }
    assert_eq!(rounds, 3, "{rounds} rodadas");
    assert_eq!(copied, objects);
    assert_eq!(stored_lens(&b.local).await.iter().sum::<usize>(), total);
    let heads = b.engine.heads().await.unwrap();
    assert_eq!(
        heads.tips.iter().map(|tip| tip.id).collect::<Vec<_>>(),
        vec![base]
    );
}
