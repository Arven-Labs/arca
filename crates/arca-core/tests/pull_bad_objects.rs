//! O teto de bytes de uma rodada de `Engine::pull` conta também o que é **lido e descartado**:
//! objeto que falha no hash (corrupto), que não é um envelope do tipo do id (malformado), manifest
//! da época do dispositivo que não abre (forjado) e manifest de outra época. Antes, só os bytes
//! gravados gastavam o teto, e o hub podia fazer cada rodada baixar uma lista inteira de objetos
//! ruins sem que `byte_limit_reached` ligasse.
//!
//! Só usa a API pública, com um hub falso que o teste controla: ele serve o que lhe mandam
//! (inclusive bytes que não têm o hash do id), lista numa ordem fixa e conta quantas vezes cada id
//! foi lido (`get`). A premissa de cada teste é o número exato de leituras por id, e não só o flag.
//!
//! O limite que o teto **não** cobre continua valendo: ele limita a banda **por rodada** (o teto
//! mais o objeto que o estoura), e não impede que a rodada seguinte leia de novo os mesmos objetos
//! ruins.

use arca_core::backend::Backend;
use arca_core::disk::DiskStore;
use arca_core::engine::Engine;
use arca_core::replicate::ReplicateReport;
use arca_core::store::{BlobStore, Capabilities, StoreError};
use arca_core::{
    Alg, EpochKeys, Header, ObjectId, ObjectKind, VaultKey, FORMAT_VERSION, HEADER_LEN, NONCE_LEN,
};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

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

/// Um objeto do hub falso: o id que ele lista e os bytes que serve sob esse id.
#[derive(Clone)]
struct Obj {
    id: ObjectId,
    served: Vec<u8>,
}

/// Hub falso, só de leitura: lista numa ordem fixa, serve o que `served` tem e conta os `get`.
struct Hub {
    order: Vec<ObjectId>,
    served: Mutex<HashMap<ObjectId, Vec<u8>>>,
    reads: Mutex<HashMap<ObjectId, usize>>,
}

impl Hub {
    fn new(objects: &[Obj]) -> Hub {
        Hub {
            order: objects.iter().map(|o| o.id).collect(),
            served: Mutex::new(objects.iter().map(|o| (o.id, o.served.clone())).collect()),
            reads: Mutex::new(HashMap::new()),
        }
    }

    /// Passa a servir `bytes` sob `id` (o hub "se cura").
    fn serve(&self, id: ObjectId, bytes: Vec<u8>) {
        self.served.lock().unwrap().insert(id, bytes);
    }

    /// Quantas vezes cada id foi pedido em `get`, na ordem dada.
    fn reads_of(&self, objects: &[Obj]) -> Vec<usize> {
        let reads = self.reads.lock().unwrap();
        objects
            .iter()
            .map(|o| reads.get(&o.id).copied().unwrap_or(0))
            .collect()
    }
}

impl BlobStore for Hub {
    async fn put(&self, _id: &ObjectId, _bytes: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }
    async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
        *self.reads.lock().unwrap().entry(*id).or_default() += 1;
        Ok(self.served.lock().unwrap().get(id).cloned())
    }
    async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
        Ok(self.served.lock().unwrap().contains_key(id))
    }
    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
        Ok(self
            .order
            .iter()
            .copied()
            .filter(|id| id.kind == kind)
            .collect())
    }
    async fn delete(&self, _id: &ObjectId) -> Result<(), StoreError> {
        Ok(())
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(true)
    }
}

fn keys() -> EpochKeys {
    EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1)
}

fn local(base: &Tmp, name: &str) -> Backend {
    Backend::Disk(DiskStore::open(base.0.join(name)).unwrap())
}

/// Cabeçalho de envelope válido, na época dada, mais `body`.
fn envelope(kind: ObjectKind, epoch: u32, body: &[u8]) -> Vec<u8> {
    let header = Header {
        format_version: FORMAT_VERSION as u16,
        alg: Alg::XChaCha20Poly1305,
        kind,
        key_epoch: epoch,
        nonce: [7u8; NONCE_LEN],
    };
    let mut bytes = header.encode().to_vec();
    bytes.extend_from_slice(body);
    bytes
}

/// Blob legítimo (envelope válido, hash certo) com `total` bytes. O `pull` não abre blob.
fn good_blob(n: u8, total: usize) -> Obj {
    let bytes = envelope(ObjectKind::Blob, 1, &vec![n; total - HEADER_LEN]);
    Obj {
        id: ObjectId::of(ObjectKind::Blob, &bytes),
        served: bytes,
    }
}

#[derive(Debug, Clone, Copy)]
enum Class {
    /// Blob cujo id não bate com os bytes servidos (`StoreError::Corrupt`).
    Corrupt,
    /// Blob com o hash certo e sem envelope (`report.malformed`).
    Malformed,
    /// Manifest da época 1 (a do dispositivo) com envelope válido e corpo que não abre
    /// (`Verdict::Forged`, `report.forged`).
    Forged,
    /// Manifest de outra época (`Verdict::Foreign`, `report.foreign_epochs`).
    Foreign,
}

const CLASSES: [Class; 4] = [
    Class::Corrupt,
    Class::Malformed,
    Class::Forged,
    Class::Foreign,
];

/// Objeto ruim da classe dada com `total` bytes servidos; `n` o torna distinto dos outros.
fn bad(class: Class, n: u8, total: usize) -> Obj {
    match class {
        Class::Corrupt => Obj {
            // o id é o de outros bytes: o `verified_get` recusa o que o hub serve
            id: ObjectId::of(ObjectKind::Blob, &envelope(ObjectKind::Blob, 1, &[0xC0, n])),
            served: vec![n; total],
        },
        Class::Malformed => {
            let bytes = vec![n; total];
            Obj {
                id: ObjectId::of(ObjectKind::Blob, &bytes),
                served: bytes,
            }
        }
        Class::Forged | Class::Foreign => {
            let epoch = if matches!(class, Class::Forged) { 1 } else { 2 };
            let bytes = envelope(ObjectKind::Manifest, epoch, &vec![n; total - HEADER_LEN]);
            Obj {
                id: ObjectId::of(ObjectKind::Manifest, &bytes),
                served: bytes,
            }
        }
    }
}

/// Quantos objetos da classe o relatório da rodada acusou.
fn reported(class: Class, report: &ReplicateReport) -> usize {
    match class {
        Class::Corrupt => report.corrupt.len(),
        Class::Malformed => report.malformed.len(),
        Class::Forged => report.forged.len(),
        Class::Foreign => report.foreign_epochs.len(),
    }
}

async fn stored(local: &Backend) -> usize {
    local.list(ObjectKind::Blob).await.unwrap().len()
        + local.list(ObjectKind::Manifest).await.unwrap().len()
}

#[tokio::test]
async fn bad_objects_of_every_class_spend_the_round_byte_limit() {
    const TOTAL: usize = 100;
    // o teto cabe 2 objetos e meio: o 3º leva a soma a 300 e encerra a rodada
    const LIMIT: u64 = 250;
    let tmp = Tmp::new();
    let mut wrong = Vec::new();
    for (n, class) in CLASSES.into_iter().enumerate() {
        let objects: Vec<Obj> = (1..=6u8).map(|i| bad(class, i, TOTAL)).collect();
        // premissa: seis objetos de 100 bytes (600 no total) e distintos, todos listados
        let hub = Hub::new(&objects);
        let kind = objects[0].id.kind;
        if hub.list(kind).await.unwrap().len() != 6 {
            wrong.push(format!("{class:?}: o hub não lista 6 objetos distintos"));
        }

        let dest = local(&tmp, &format!("local-{n}"));
        let engine = Engine::new(dest.clone(), keys(), "b")
            .unwrap()
            .with_pull_limit(LIMIT);
        let report = engine.pull(&hub).await.unwrap();

        let got = (
            hub.reads_of(&objects),
            report.byte_limit_reached,
            report.manifests_withheld,
            report.copied,
            reported(class, &report),
        );
        let expected = (vec![1, 1, 1, 0, 0, 0], true, true, 0, 3);
        if got != expected {
            wrong.push(format!("{class:?}: veio {got:?}, esperado {expected:?}"));
        }
        let kept = stored(&dest).await;
        if kept != 0 {
            wrong.push(format!("{class:?}: {kept} objetos gravados"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn small_bad_objects_mixed_with_good_blobs_stop_the_round_only_when_summed() {
    let tmp = Tmp::new();
    // 3 blobs bons de 60 bytes (180) e 8 ruins de 20 bytes (160), alternando corrupto e
    // malformado: nenhum dos dois grupos sozinho chega ao teto de 250, a soma (340) passa
    let good: Vec<Obj> = (1..=3u8).map(|i| good_blob(i, 60)).collect();
    let small: Vec<Obj> = (0..8u8)
        .map(|i| {
            let class = if i % 2 == 0 {
                Class::Corrupt
            } else {
                Class::Malformed
            };
            bad(class, 10 + i, 20)
        })
        .collect();
    // g0 b0 b1 b2 g1 b3 b4 b5 g2 b6 b7: acumulado 60 80 100 120 180 200 220 240 e o g2 (300) não cabe
    let objects = vec![
        good[0].clone(),
        small[0].clone(),
        small[1].clone(),
        small[2].clone(),
        good[1].clone(),
        small[3].clone(),
        small[4].clone(),
        small[5].clone(),
        good[2].clone(),
        small[6].clone(),
        small[7].clone(),
    ];
    let limit = 250u64;
    assert!(good.iter().map(|o| o.served.len() as u64).sum::<u64>() < limit);
    assert!(small.iter().map(|o| o.served.len() as u64).sum::<u64>() < limit);
    assert!(objects.iter().map(|o| o.served.len() as u64).sum::<u64>() > limit);

    let hub = Hub::new(&objects);
    let dest = local(&tmp, "destino");
    let engine = Engine::new(dest.clone(), keys(), "b")
        .unwrap()
        .with_pull_limit(limit);
    let report = engine.pull(&hub).await.unwrap();

    // lidos: os 9 primeiros, uma vez cada; o g2 foi lido e não coube; b6 e b7 nem foram lidos
    assert_eq!(
        hub.reads_of(&objects),
        vec![1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
        "{report:?}"
    );
    assert!(
        report.byte_limit_reached && report.manifests_withheld,
        "{report:?}"
    );
    // só os dois primeiros blobs bons foram gravados
    assert_eq!(report.copied, 2, "{report:?}");
    assert_eq!(stored(&dest).await, 2);
    assert!(dest.has(&good[0].id).await.unwrap() && dest.has(&good[1].id).await.unwrap());
    assert!(!dest.has(&good[2].id).await.unwrap());
}

#[tokio::test]
async fn once_the_hub_serves_healthy_objects_the_next_round_copies_them() {
    let tmp = Tmp::new();
    // 4 blobs que o hub serve corrompidos (100 bytes cada) e 2 bons; os 6, íntegros, somam 240
    let real: Vec<Obj> = (1..=6u8).map(|i| good_blob(i, 40)).collect();
    let mut served = real.clone();
    for obj in &mut served[..4] {
        obj.served = vec![0xEE; 100];
    }
    let limit = 250u64;
    assert!(real.iter().map(|o| o.served.len() as u64).sum::<u64>() <= limit);

    let hub = Hub::new(&served);
    let dest = local(&tmp, "destino");
    let engine = Engine::new(dest.clone(), keys(), "b")
        .unwrap()
        .with_pull_limit(limit);

    // rodada 1: 100 + 100 + 100 passa de 250 no 3º corrompido; nada é lido depois dele
    let first = engine.pull(&hub).await.unwrap();
    assert_eq!(hub.reads_of(&real), vec![1, 1, 1, 0, 0, 0], "{first:?}");
    assert!(
        first.byte_limit_reached && first.manifests_withheld,
        "{first:?}"
    );
    assert_eq!((first.copied, first.corrupt.len()), (0, 3), "{first:?}");
    assert_eq!(stored(&dest).await, 0);

    // o hub se cura: a rodada seguinte, no mesmo `Engine`, lê tudo e grava os 6
    for obj in &real[..4] {
        hub.serve(obj.id, obj.served.clone());
    }
    let second = engine.pull(&hub).await.unwrap();
    assert_eq!(hub.reads_of(&real), vec![2, 2, 2, 1, 1, 1], "{second:?}");
    assert!(
        !second.byte_limit_reached && !second.manifests_withheld,
        "{second:?}"
    );
    assert_eq!((second.copied, second.corrupt.len()), (6, 0), "{second:?}");
    assert_eq!(stored(&dest).await, 6);
}

#[tokio::test]
async fn the_limit_still_holds_for_good_objects() {
    let tmp = Tmp::new();
    // 6 blobs bons de 60 bytes e teto de 150: cabem 2 (120); o 3º (180) é lido e não cabe
    let objects: Vec<Obj> = (1..=6u8).map(|i| good_blob(i, 60)).collect();
    let hub = Hub::new(&objects);
    let dest = local(&tmp, "destino");
    let engine = Engine::new(dest.clone(), keys(), "b")
        .unwrap()
        .with_pull_limit(150);
    let report = engine.pull(&hub).await.unwrap();

    assert_eq!(hub.reads_of(&objects), vec![1, 1, 1, 0, 0, 0], "{report:?}");
    assert!(
        report.byte_limit_reached && report.manifests_withheld,
        "{report:?}"
    );
    assert_eq!(report.copied, 2, "{report:?}");
    assert_eq!(stored(&dest).await, 2);
}
