//! O teto de bytes de uma rodada de `Engine::pull` conta os bytes **lidos** da origem, inclusive
//! os descartados sem gravar: blob ou manifest malformado, manifest forjado, manifest de outra
//! época e manifest corrompido (o hash não bate). O blob corrompido já gastava desde o arca#392.
//! Antes, só os bytes gravados (mais o blob corrompido) gastavam o teto, e o hub podia fazer
//! cada rodada baixar lixo sem teto agregado (P-45).
//!
//! **Custo aceito** (fixado por `a_corrupt_blob_prefix_over_the_limit_keeps_good_blobs_out` e
//! `discarded_objects_spend_the_round_byte_limit_and_end_the_round`): um lixo persistente cuja
//! soma passa do teto impede a gravação dos objetos bons listados depois dele naquela rodada
//! (o corrompido, em toda rodada enquanto o hub o servir assim; o forjado e o malformado, até o
//! mesmo `Engine` os ter rejeitado, P-56); os manifests já estavam retidos por qualquer blob
//! pulado ou pelo próprio teto.
//!
//! O que o teto **não** cobre: `missing` e `unreadable` (não há contagem de bytes, inclusive
//! quando o erro vem depois de leitura parcial), `Err(StoreError::Corrupt)` de backend de
//! terceiros, o objeto que não coube (já foi lido; cada fase passa do seu orçamento por no máximo
//! um objeto, e a rodada com os manifests retidos tem gravação e classificação com um orçamento
//! de `max_bytes` cada) e a repetição entre rodadas (a seguinte lê de novo o corrompido; o
//! forjado e o malformado o mesmo `Engine` não lê de novo, P-56).

use arca_core::backend::Backend;
use arca_core::disk::DiskStore;
use arca_core::engine::Engine;
use arca_core::manifest::Manifest;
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

impl Obj {
    fn len(&self) -> u64 {
        self.served.len() as u64
    }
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

/// Manifest legítimo, selado com as chaves do dispositivo: o `classify` do `pull` o aceita.
fn good_manifest(n: u64) -> Obj {
    let manifest = Manifest {
        format_version: 1,
        key_epoch: 1,
        base_version: None,
        merged_from: Vec::new(),
        counter: n,
        device: "a".to_string(),
        created_at: n,
        files: Vec::new(),
    };
    let sealed = manifest.seal(&keys()).unwrap();
    Obj {
        id: sealed.id,
        served: sealed.bytes,
    }
}

#[derive(Debug, Clone, Copy)]
enum Class {
    /// Blob cujo id não bate com os bytes servidos (`StoreError::Corrupt`): retém os manifests.
    CorruptBlob,
    /// Manifest cujo id não bate com os bytes servidos: só vai para `corrupt`, não retém nada.
    CorruptManifest,
    /// Blob com o hash certo e sem envelope (`report.malformed`).
    Malformed,
    /// Manifest da época 1 (a do dispositivo) com envelope válido e corpo que não abre
    /// (`Verdict::Forged`, `report.forged`).
    Forged,
    /// Manifest de outra época (`Verdict::Foreign`, `report.foreign_epochs`).
    Foreign,
}

/// As classes que gastam o teto de bytes como qualquer objeto lido e descartado.
const DISCARDED: [Class; 4] = [
    Class::CorruptManifest,
    Class::Malformed,
    Class::Forged,
    Class::Foreign,
];

/// Objeto ruim da classe dada com `total` bytes servidos; `n` o torna distinto dos outros.
fn bad(class: Class, n: u8, total: usize) -> Obj {
    match class {
        Class::CorruptBlob | Class::CorruptManifest => {
            let kind = if matches!(class, Class::CorruptBlob) {
                ObjectKind::Blob
            } else {
                ObjectKind::Manifest
            };
            Obj {
                // o id é o de outros bytes: o `verified_get` recusa o que o hub serve
                id: ObjectId::of(kind, &envelope(kind, 1, &[0xC0, n])),
                served: vec![n; total],
            }
        }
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
        Class::CorruptBlob | Class::CorruptManifest => report.corrupt.len(),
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
async fn corrupt_blobs_spend_the_round_byte_limit() {
    const TOTAL: usize = 100;
    // o teto cabe 2 blobs e meio: o 3º leva a soma a 300 e encerra a rodada
    const LIMIT: u64 = 250;
    let tmp = Tmp::new();
    let objects: Vec<Obj> = (1..=6u8)
        .map(|i| bad(Class::CorruptBlob, i, TOTAL))
        .collect();
    // premissa: seis blobs distintos de 100 bytes (600 no total), todos listados
    let hub = Hub::new(&objects);
    assert_eq!(hub.list(ObjectKind::Blob).await.unwrap().len(), 6);
    assert!(objects.iter().map(Obj::len).sum::<u64>() > LIMIT);

    let dest = local(&tmp, "destino");
    let engine = Engine::new(dest.clone(), keys(), "b")
        .unwrap()
        .with_pull_limit(LIMIT);
    let report = engine.pull(&hub).await.unwrap();

    assert_eq!(hub.reads_of(&objects), vec![1, 1, 1, 0, 0, 0], "{report:?}");
    assert!(
        report.byte_limit_reached && report.manifests_withheld,
        "{report:?}"
    );
    // o que estoura também é acusado: 3 lidos, 3 em `corrupt`
    assert_eq!((report.copied, report.corrupt.len()), (0, 3), "{report:?}");
    assert_eq!(stored(&dest).await, 0);
}

#[tokio::test]
async fn small_corrupt_blobs_mixed_with_good_blobs_stop_the_round_only_when_summed() {
    let tmp = Tmp::new();
    // 3 blobs bons de 60 bytes (180) e 8 corrompidos de 20 bytes (160): nenhum dos dois grupos
    // sozinho chega ao teto de 250, a soma (340) passa
    let good: Vec<Obj> = (1..=3u8).map(|i| good_blob(i, 60)).collect();
    let small: Vec<Obj> = (0..8u8)
        .map(|i| bad(Class::CorruptBlob, 10 + i, 20))
        .collect();
    // g0 b0 b1 b2 g1 b3 b4 b5 g2 b6 b7: acumulado 60 80 100 120 180 200 220 240, e o g2 estoura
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
    assert!(good.iter().map(Obj::len).sum::<u64>() < limit);
    assert!(small.iter().map(Obj::len).sum::<u64>() < limit);
    assert!(objects.iter().map(Obj::len).sum::<u64>() > limit);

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
async fn once_the_hub_serves_healthy_blobs_the_next_round_copies_them() {
    let tmp = Tmp::new();
    // 4 blobs que o hub serve corrompidos (100 bytes cada) e 2 bons; os 6, íntegros, somam 240
    let real: Vec<Obj> = (1..=6u8).map(|i| good_blob(i, 40)).collect();
    let mut served = real.clone();
    for obj in &mut served[..4] {
        obj.served = vec![0xEE; 100];
    }
    let limit = 250u64;
    assert!(real.iter().map(Obj::len).sum::<u64>() <= limit);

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

/// A consequência aceita de contar o blob corrompido: um prefixo de blobs corrompidos que soma
/// mais que o teto encerra a fase dos blobs, e os bons listados depois dele não são copiados. Os
/// bons caberiam folgados (120 de 250): só o prefixo os impede. Na `main` eles eram copiados.
#[tokio::test]
async fn a_corrupt_blob_prefix_over_the_limit_keeps_good_blobs_out() {
    let tmp = Tmp::new();
    let limit = 250u64;
    let corrupt: Vec<Obj> = (1..=4u8).map(|i| bad(Class::CorruptBlob, i, 100)).collect();
    let good: Vec<Obj> = (1..=3u8).map(|i| good_blob(i, 40)).collect();
    let objects: Vec<Obj> = corrupt.iter().chain(&good).cloned().collect();
    // premissa: o prefixo sozinho passa do teto, e os bons sozinhos cabem nele
    assert!(corrupt.iter().map(Obj::len).sum::<u64>() >= limit);
    assert!(good.iter().map(Obj::len).sum::<u64>() < limit);

    let hub = Hub::new(&objects);
    let dest = local(&tmp, "destino");
    let engine = Engine::new(dest.clone(), keys(), "b")
        .unwrap()
        .with_pull_limit(limit);

    // as duas rodadas, no mesmo `Engine`, terminam igual: o hub não mudou
    let mut wrong = Vec::new();
    for round in 1..=2usize {
        let report = engine.pull(&hub).await.unwrap();
        let got = (
            hub.reads_of(&objects),
            report.byte_limit_reached,
            report.manifests_withheld,
            report.copied,
            stored(&dest).await,
        );
        // 100 + 100 + 100 passa de 250 no 3º corrompido; o 4º e os bons nem são lidos
        let expected = ([round, round, round, 0, 0, 0, 0].to_vec(), true, true, 0, 0);
        if got != expected {
            wrong.push(format!(
                "rodada {round}: veio {got:?}, esperado {expected:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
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

/// Custo aceito do teto de bytes que paga o descartado: seis objetos ruins de 100 bytes (600,
/// bem mais que o teto) listados ANTES dos bons gastam o teto; a rodada lê até o primeiro que
/// não cabe e para ali, sem copiar os bons. Antes do P-45 o lixo não gastava nada e os bons eram
/// copiados no byte exato.
#[tokio::test]
async fn discarded_objects_spend_the_round_byte_limit_and_end_the_round() {
    const BAD_TOTAL: usize = 100;
    let tmp = Tmp::new();
    let mut wrong = Vec::new();
    for (n, class) in DISCARDED.into_iter().enumerate() {
        let bads: Vec<Obj> = (1..=6u8).map(|i| bad(class, i, BAD_TOTAL)).collect();
        // os bons do mesmo tipo do lixo, listados depois dele
        let goods: Vec<Obj> = match class {
            Class::Malformed => (1..=2u8).map(|i| good_blob(i, 60)).collect(),
            _ => vec![good_manifest(1)],
        };
        let limit: u64 = goods.iter().map(Obj::len).sum();
        // premissa: o lixo sozinho passa do teto, e entre 1 e 5 objetos de lixo cabem nele
        assert!(bads.iter().map(Obj::len).sum::<u64>() > limit, "{class:?}");
        let fits = (limit / BAD_TOTAL as u64) as usize;
        assert!((1..6).contains(&fits), "{class:?}: cabem {fits}");
        let objects: Vec<Obj> = bads.iter().chain(&goods).cloned().collect();

        let hub = Hub::new(&objects);
        let dest = local(&tmp, &format!("destino-{n}"));
        let engine = Engine::new(dest.clone(), keys(), "b")
            .unwrap()
            .with_pull_limit(limit);
        let report = engine.pull(&hub).await.unwrap();

        // os `fits` primeiros gastam dentro do teto; o seguinte é lido, reportado e encerra
        let read = fits + 1;
        let mut expected_reads = vec![0usize; objects.len()];
        expected_reads[..read].fill(1);
        let got = (
            hub.reads_of(&objects),
            report.byte_limit_reached,
            report.manifests_withheld,
            report.copied,
            stored(&dest).await,
            reported(class, &report),
        );
        let expected = (expected_reads, true, true, 0, 0, read);
        if got != expected {
            wrong.push(format!("{class:?}: veio {got:?}, esperado {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
