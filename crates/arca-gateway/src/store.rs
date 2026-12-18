//! `QuotaStore<S>`: wrapper `BlobStore` que reserva a cota antes do `PUT` no store interno
//! (ADR 0019 item 6, P-50 fatia 3b). É construído por requisição com o `label` da conta, a
//! `cota` da claim do token verificado e o store já prefixado da conta; não há mapa global de
//! stores. `put` pega o `flock` compartilhado da conta, consulta o tombstone (conta excluída →
//! `StoreError::AccountGone` → `410`, ADR 0019 item 9), reserva (`QuotaExceeded` → `507`;
//! `InFlight`/erro técnico → `Unavailable`; `WouldBlock` no lock com tombstone → `AccountGone`,
//! sem tombstone → `Unavailable`) → chama `inner.put` → confirma ou libera, soltando o lock só
//! no fim. `get`/`has`/`list` passam sem consultar tombstone; `delete` é
//! `Unavailable(Unsupported)`; `capabilities` delega ao interno.
//!
//! Se o `confirm` falhar depois de um `inner.put` que deu `Ok`, ou se um `PUT` que deu `Err`
//! deixar uma linha `pending` (porque `has` também falhou, ou porque o `confirm`/`release`
//! seguinte falhou), a linha fica contada e o mesmo id responde `503` até a reconciliação da
//! próxima subida (conservador: nada é perdido da cota). Num `inner.put` com erro, o store
//! consulta `inner.has` antes de decidir: `true` confirma (o objeto pode ter sido gravado apesar
//! do erro de resposta), `false` libera, e erro em `has` mantém `pending`.

use crate::account::AccountLabel;
use crate::ledger::{cost_bytes, ledger_to_store, Check, Ledger, ReconcileReport, Reserve};
use arca_core::object::ObjectId;
use arca_core::store::{BlobStore, Capabilities, StoreError};
use std::io;

/// `BlobStore` com cota por conta. Não é `Clone` de propósito: é construído por requisição
/// para não reusar o `label`/a `cota` de um token noutra requisição.
pub struct QuotaStore<S> {
    ledger: Ledger,
    label: AccountLabel,
    cota: u64,
    inner: S,
}

impl<S> QuotaStore<S> {
    /// Monta o wrapper para uma requisição da conta `label` com a `cota` em bytes do token. O
    /// `inner` precisa estar escopado ao prefixo da mesma conta (o chamador deriva os dois do
    /// mesmo `Entitlement`).
    pub fn new(ledger: Ledger, label: AccountLabel, cota: u64, inner: S) -> QuotaStore<S> {
        QuotaStore {
            ledger,
            label,
            cota,
            inner,
        }
    }

    /// Pré-checagem antes de ler o corpo (o host 3c chama com o id do alvo e o
    /// `Content-Length`): `Ok(())` para reserva nova admissível ou id já `committed`;
    /// `QuotaExceeded` para cota/teto (`507`); `AccountGone` para conta tumbada (`410`);
    /// `Unavailable(WouldBlock)` para id `pending` (`503`); `Unavailable(Other)` para falha
    /// técnica do ledger (`503`). Não insere linha.
    pub fn check(&self, id: &ObjectId, size: u64) -> Result<(), StoreError> {
        let cost = cost_bytes(size);
        match self
            .ledger
            .check(&self.label, id, cost, self.cota)
            .map_err(ledger_to_store)?
        {
            Check::Admit | Check::AlreadyConfirmed => Ok(()),
            Check::InFlight => Err(StoreError::Unavailable(io::ErrorKind::WouldBlock)),
            Check::QuotaExceeded => Err(StoreError::QuotaExceeded),
            Check::Gone => Err(StoreError::AccountGone),
        }
    }
}

impl<S: BlobStore + Sync> QuotaStore<S> {
    /// Reconciliação da subida para o `label` deste store: ver `Ledger::reconcile`.
    pub async fn reconcile(&self) -> Result<ReconcileReport, StoreError> {
        self.ledger.reconcile(&self.label, &self.inner).await
    }
}

impl<S: BlobStore + Sync> BlobStore for QuotaStore<S> {
    async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let cost = cost_bytes(size);
        // ADR 0019 item 9: cada `PUT` abre o seu próprio fd de `flock` compartilhado (não
        // bloqueante) e o segura até o fim, inclusive no caminho `AlreadyConfirmed`. O purge
        // grava `purging` antes de pedir o exclusivo; aqui a consulta do tombstone vem antes do
        // `reserve`, que consulta de novo na transação (fecha a corrida com o commit do purge).
        let _lock = match self
            .ledger
            .try_lock_shared(&self.label)
            .map_err(ledger_to_store)?
        {
            Some(lock) => lock,
            None => {
                let gone = self
                    .ledger
                    .is_tombstoned(&self.label)
                    .map_err(ledger_to_store)?;
                return if gone {
                    Err(StoreError::AccountGone)
                } else {
                    Err(StoreError::Unavailable(io::ErrorKind::Other))
                };
            }
        };
        if self
            .ledger
            .is_tombstoned(&self.label)
            .map_err(ledger_to_store)?
        {
            return Err(StoreError::AccountGone);
        }
        match self
            .ledger
            .reserve(&self.label, id, cost, self.cota)
            .map_err(ledger_to_store)?
        {
            Reserve::QuotaExceeded => Err(StoreError::QuotaExceeded),
            Reserve::InFlight => Err(StoreError::Unavailable(io::ErrorKind::WouldBlock)),
            Reserve::Gone => Err(StoreError::AccountGone),
            Reserve::AlreadyConfirmed => self.inner.put(id, bytes).await,
            Reserve::Reserved(owner) => match self.inner.put(id, bytes).await {
                Ok(()) => {
                    if self.ledger.confirm(owner).map_err(ledger_to_store)? {
                        Ok(())
                    } else {
                        Err(StoreError::Unavailable(io::ErrorKind::Other))
                    }
                }
                Err(error) => {
                    // O backend pode ter gravado o objeto e ainda devolver erro (resposta
                    // perdida/timeout/5xx). Só libera se o objeto não existe; `has` com erro
                    // deixa `pending` contado para a reconciliação da subida decidir.
                    match self.inner.has(id).await {
                        Ok(true) => {
                            let _ = self.ledger.confirm(owner);
                        }
                        Ok(false) => {
                            let _ = self.ledger.release(owner);
                        }
                        Err(_) => {}
                    }
                    Err(error)
                }
            },
        }
    }

    async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(id).await
    }

    async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
        self.inner.has(id).await
    }

    async fn list(&self, kind: arca_core::object::ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
        self.inner.list(kind).await
    }

    /// A v1 não apaga (ADR 0011), como o hub e o S3: `Unavailable(Unsupported)`, sem chamar o
    /// store interno.
    async fn delete(&self, _id: &ObjectId) -> Result<(), StoreError> {
        std::future::ready(()).await;
        Err(StoreError::Unavailable(io::ErrorKind::Unsupported))
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{Ledger, Reserve};
    use crate::testutil::{label_a, label_b, obj, TempDir};
    use arca_core::disk::DiskStore;
    use arca_core::object::{ObjectId, ObjectKind};
    use arca_core::server;
    use arca_core::store::{BlobStore, Capabilities, StoreError};
    use rusqlite::Connection;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct FakeState {
        objects: HashMap<ObjectId, Vec<u8>>,
        puts: usize,
        deletes: usize,
        put_error: Option<StoreError>,
        put_error_after_store: Option<StoreError>,
        has_error: Option<StoreError>,
    }

    #[derive(Clone)]
    struct FakeStore {
        state: Arc<Mutex<FakeState>>,
        consistent_list: bool,
    }

    impl Default for FakeStore {
        fn default() -> FakeStore {
            FakeStore::new()
        }
    }

    impl FakeStore {
        fn new() -> FakeStore {
            FakeStore {
                state: Arc::new(Mutex::new(FakeState::default())),
                consistent_list: true,
            }
        }

        fn with_consistent_list(mut self, value: bool) -> FakeStore {
            self.consistent_list = value;
            self
        }

        fn fail_next_put(&self, error: StoreError) {
            self.state.lock().unwrap().put_error = Some(error);
        }

        fn fail_next_put_after_storing(&self, error: StoreError) {
            self.state.lock().unwrap().put_error_after_store = Some(error);
        }

        fn fail_next_has(&self, error: StoreError) {
            self.state.lock().unwrap().has_error = Some(error);
        }

        fn puts(&self) -> usize {
            self.state.lock().unwrap().puts
        }

        fn deletes(&self) -> usize {
            self.state.lock().unwrap().deletes
        }

        fn has_object(&self, id: &ObjectId) -> bool {
            self.state.lock().unwrap().objects.contains_key(id)
        }
    }

    impl BlobStore for FakeStore {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            let mut state = self.state.lock().unwrap();
            state.puts += 1;
            if let Some(error) = state.put_error.take() {
                return Err(error);
            }
            state.objects.insert(*id, bytes.to_vec());
            if let Some(error) = state.put_error_after_store.take() {
                return Err(error);
            }
            Ok(())
        }

        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(self.state.lock().unwrap().objects.get(id).cloned())
        }

        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            let mut state = self.state.lock().unwrap();
            if let Some(error) = state.has_error.take() {
                return Err(error);
            }
            Ok(state.objects.contains_key(id))
        }

        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            let state = self.state.lock().unwrap();
            Ok(state
                .objects
                .keys()
                .filter(|id| id.kind == kind)
                .copied()
                .collect())
        }

        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            let mut state = self.state.lock().unwrap();
            state.deletes += 1;
            state.objects.remove(id);
            Ok(())
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::new(self.consistent_list)
        }
    }

    fn url(id: &ObjectId) -> String {
        format!("/arca/v1/objects/{id}")
    }

    fn open_ledger(dir: &TempDir) -> Ledger {
        Ledger::open(dir.path().join("ledger.sqlite")).unwrap()
    }

    #[tokio::test]
    async fn put_within_quota_stores_the_object_and_confirms_the_row() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let inner = DiskStore::open(dir.path().join("store")).unwrap();
        let store = QuotaStore::new(ledger.clone(), label.clone(), 100_000, inner.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"conteudo");

        let reply = server::handle(&store, "PUT", &url(&id), &bytes).await;
        assert_eq!(reply.status, 204);
        assert_eq!(inner.get(&id).await.unwrap(), Some(bytes));
        assert_eq!(
            ledger.state_for_test(&label, &id).unwrap().as_deref(),
            Some("committed")
        );
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (4096, 1));
    }

    #[tokio::test]
    async fn put_over_quota_returns_507_and_never_writes_to_the_inner_store() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        let store = QuotaStore::new(ledger.clone(), label.clone(), 0, fake.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"x");

        let reply = server::handle(&store, "PUT", &url(&id), &bytes).await;
        assert_eq!(reply.status, 507);
        assert_eq!(fake.puts(), 0);
        assert_eq!(ledger.state_for_test(&label, &id).unwrap(), None);
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn put_of_a_committed_id_cures_the_object_and_does_not_charge_again() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        let first = QuotaStore::new(ledger.clone(), label.clone(), 4096, fake.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        assert_eq!(
            server::handle(&first, "PUT", &url(&id), &bytes)
                .await
                .status,
            204
        );

        let second = QuotaStore::new(ledger.clone(), label.clone(), 0, fake.clone());
        assert_eq!(
            server::handle(&second, "PUT", &url(&id), &bytes)
                .await
                .status,
            204
        );
        assert_eq!(fake.puts(), 2);
        assert_eq!(
            ledger.state_for_test(&label, &id).unwrap().as_deref(),
            Some("committed")
        );
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (4096, 1));
    }

    #[tokio::test]
    async fn put_of_a_pending_id_returns_503_and_never_writes_to_the_inner_store() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        assert!(matches!(
            ledger.reserve(&label, &id, 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        let fake = FakeStore::new();
        let store = QuotaStore::new(ledger.clone(), label.clone(), 100_000, fake.clone());

        assert_eq!(
            store.put(&id, &bytes).await,
            Err(StoreError::Unavailable(io::ErrorKind::WouldBlock))
        );
        let reply = server::handle(&store, "PUT", &url(&id), &bytes).await;
        assert_eq!(reply.status, 503);
        assert_eq!(fake.puts(), 0);
        assert_eq!(
            ledger.state_for_test(&label, &id).unwrap().as_deref(),
            Some("pending")
        );
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (4096, 1));
    }

    #[tokio::test]
    async fn inner_put_failure_releases_the_reservation_and_frees_the_quota() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        fake.fail_next_put(StoreError::Unavailable(io::ErrorKind::Other));
        let store = QuotaStore::new(ledger.clone(), label.clone(), 4096, fake.clone());
        let (id1, bytes1) = obj(ObjectKind::Blob, b"um");
        let (id2, bytes2) = obj(ObjectKind::Blob, b"dois");

        assert_eq!(
            store.put(&id1, &bytes1).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other))
        );
        assert_eq!(ledger.state_for_test(&label, &id1).unwrap(), None);
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (0, 0));

        let reply = server::handle(&store, "PUT", &url(&id2), &bytes2).await;
        assert_eq!(reply.status, 204);
        assert_eq!(fake.puts(), 2);
        assert_eq!(
            ledger.state_for_test(&label, &id2).unwrap().as_deref(),
            Some("committed")
        );
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (4096, 1));
    }

    #[tokio::test]
    async fn put_charges_more_than_one_block_for_a_large_envelope() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        let (id, bytes) = obj(ObjectKind::Blob, &vec![7u8; 5000]);
        assert!(bytes.len() > 4096);

        let small = QuotaStore::new(ledger.clone(), label.clone(), 4096, fake.clone());
        let reply = server::handle(&small, "PUT", &url(&id), &bytes).await;
        assert_eq!(reply.status, 507);
        assert_eq!(fake.puts(), 0);
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (0, 0));

        let large = QuotaStore::new(ledger.clone(), label.clone(), 8192, fake.clone());
        let reply = server::handle(&large, "PUT", &url(&id), &bytes).await;
        assert_eq!(reply.status, 204);
        assert_eq!(fake.puts(), 1);
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (8192, 1));
    }

    #[tokio::test]
    async fn inner_put_error_after_storing_confirms_the_reservation() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        fake.fail_next_put_after_storing(StoreError::Unavailable(io::ErrorKind::Other));
        let store = QuotaStore::new(ledger.clone(), label.clone(), 4096, fake.clone());
        let (id1, bytes1) = obj(ObjectKind::Blob, b"um");
        let (id2, bytes2) = obj(ObjectKind::Blob, b"dois");

        assert_eq!(
            store.put(&id1, &bytes1).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other))
        );
        assert!(fake.has_object(&id1));
        assert_eq!(
            ledger.state_for_test(&label, &id1).unwrap().as_deref(),
            Some("committed")
        );
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (4096, 1));
        let reply = server::handle(&store, "PUT", &url(&id2), &bytes2).await;
        assert_eq!(reply.status, 507);
        assert_eq!(fake.puts(), 1);
    }

    #[tokio::test]
    async fn inner_put_error_with_a_failing_has_keeps_the_reservation_pending() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        fake.fail_next_put(StoreError::Unavailable(io::ErrorKind::Other));
        fake.fail_next_has(StoreError::Unavailable(io::ErrorKind::Other));
        let store = QuotaStore::new(ledger.clone(), label.clone(), 4096, fake.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"um");

        assert_eq!(
            store.put(&id, &bytes).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other))
        );
        assert_eq!(
            ledger.state_for_test(&label, &id).unwrap().as_deref(),
            Some("pending")
        );
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (4096, 1));
        assert_eq!(
            store.put(&id, &bytes).await,
            Err(StoreError::Unavailable(io::ErrorKind::WouldBlock))
        );
        assert_eq!(fake.puts(), 1);
    }

    #[tokio::test]
    async fn precheck_matches_reserve_without_mutating_the_ledger() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        let store = QuotaStore::new(ledger.clone(), label.clone(), 8192, fake.clone());
        let (id1, _bytes1) = obj(ObjectKind::Blob, b"a");
        let (id2, _bytes2) = obj(ObjectKind::Blob, b"b");

        assert_eq!(store.check(&id1, 4096), Ok(()));
        assert_eq!(store.check(&id1, 4098), Ok(()));
        assert_eq!(store.check(&id1, 8193), Err(StoreError::QuotaExceeded));
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (0, 0));
        assert_eq!(fake.puts(), 0);

        let Reserve::Reserved(owner) = ledger.reserve(&label, &id1, 4096, 8192).unwrap() else {
            panic!("esperava Reserved");
        };
        assert_eq!(
            store.check(&id1, 37),
            Err(StoreError::Unavailable(io::ErrorKind::WouldBlock))
        );
        assert!(ledger.confirm(owner).unwrap());
        assert_eq!(store.check(&id1, 37), Ok(()));
        let zero_quota = QuotaStore::new(ledger.clone(), label.clone(), 0, fake.clone());
        assert_eq!(zero_quota.check(&id1, 37), Ok(()));

        assert_eq!(store.check(&id2, 4096), Ok(()));
        let low_quota = QuotaStore::new(ledger.clone(), label.clone(), 8191, fake.clone());
        assert_eq!(low_quota.check(&id2, 4096), Err(StoreError::QuotaExceeded));
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (4096, 1));
    }

    #[tokio::test]
    async fn failed_technical_reservation_returns_unavailable_503_without_writing() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let ledger = Ledger::open(&path).unwrap();
        ledger.set_busy_timeout_for_test(25);
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let label = label_a();
        let fake = FakeStore::new();
        let store = QuotaStore::new(ledger.clone(), label.clone(), 100_000, fake.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"x");

        assert_eq!(
            store.put(&id, &bytes).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other))
        );
        let reply = server::handle(&store, "PUT", &url(&id), &bytes).await;
        assert_eq!(reply.status, 503);
        assert_eq!(fake.puts(), 0);

        other.execute_batch("ROLLBACK").unwrap();
        let reply = server::handle(&store, "PUT", &url(&id), &bytes).await;
        assert_eq!(reply.status, 204);
        assert_eq!(
            ledger.state_for_test(&label, &id).unwrap().as_deref(),
            Some("committed")
        );
    }

    #[tokio::test]
    async fn quota_is_per_account_label_in_the_shared_ledger() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let a = label_a();
        let b = label_b();
        let fake_a = FakeStore::new();
        let fake_b = FakeStore::new();
        let store_a = QuotaStore::new(ledger.clone(), a.clone(), 4096, fake_a.clone());
        let store_b = QuotaStore::new(ledger.clone(), b.clone(), 4096, fake_b.clone());
        let (id1, bytes1) = obj(ObjectKind::Blob, b"um");
        let (id2, bytes2) = obj(ObjectKind::Blob, b"dois");

        assert_eq!(
            server::handle(&store_a, "PUT", &url(&id1), &bytes1)
                .await
                .status,
            204
        );
        assert_eq!(
            server::handle(&store_a, "PUT", &url(&id2), &bytes2)
                .await
                .status,
            507
        );
        assert_eq!(
            server::handle(&store_b, "PUT", &url(&id2), &bytes2)
                .await
                .status,
            204
        );
        assert_eq!(fake_a.puts(), 1);
        assert_eq!(fake_b.puts(), 1);
        assert_eq!(ledger.usage_for_test(&a).unwrap(), (4096, 1));
        assert_eq!(ledger.usage_for_test(&b).unwrap(), (4096, 1));
        assert_eq!(ledger.state_for_test(&a, &id2).unwrap(), None);
    }

    #[tokio::test]
    async fn quota_store_passes_get_has_list_and_capabilities_and_refuses_delete() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new().with_consistent_list(false);
        let store = QuotaStore::new(ledger.clone(), label.clone(), 100_000, fake.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        assert_eq!(
            server::handle(&store, "PUT", &url(&id), &bytes)
                .await
                .status,
            204
        );

        let reply = server::handle(&store, "GET", &url(&id), b"").await;
        assert_eq!((reply.status, reply.body), (200, bytes));
        let head = server::handle(&store, "HEAD", &url(&id), b"").await;
        assert_eq!((head.status, head.body.len()), (200, 0));
        let list = server::handle(&store, "GET", "/arca/v1/objects?kind=blob", b"").await;
        assert_eq!(list.status, 200);
        let json: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
        let expected_hex = id.to_string().split_once('/').unwrap().1.to_string();
        assert_eq!(json["ids"], serde_json::json!([expected_hex]));

        assert!(store.has(&id).await.unwrap());
        let missing = ObjectId::of(ObjectKind::Blob, b"outro");
        assert!(!store.has(&missing).await.unwrap());
        assert_eq!(store.get(&missing).await.unwrap(), None);

        assert_eq!(
            store.delete(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::Unsupported))
        );
        assert_eq!(fake.deletes(), 0);
        assert!(fake.has_object(&id));
        let reply = server::handle(&store, "DELETE", &url(&id), b"").await;
        assert_eq!(reply.status, 405);
        assert_eq!(fake.puts(), 1);
        assert!(!store.capabilities().consistent_list);
        let other = QuotaStore::new(ledger, label, 0, FakeStore::new());
        assert!(other.capabilities().consistent_list);
    }

    #[tokio::test]
    async fn put_refuses_tombstoned_account_after_precheck_without_touching_s3() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        let store = QuotaStore::new(ledger.clone(), label.clone(), 100_000, fake.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        assert_eq!(store.check(&id, bytes.len() as u64), Ok(()));
        ledger.mark_purging(&label).unwrap();

        assert_eq!(store.put(&id, &bytes).await, Err(StoreError::AccountGone));
        assert_eq!(fake.puts(), 0);
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (0, 0));
        let reply = server::handle(&store, "PUT", &url(&id), &bytes).await;
        assert_eq!(reply.status, 410);
        assert_eq!(reply.body.as_slice(), b"account gone");
    }

    #[tokio::test]
    async fn put_would_block_lock_is_503_without_tombstone_and_410_with_tombstone() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        let store = QuotaStore::new(ledger.clone(), label.clone(), 100_000, fake.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        let lock_path = ledger.lock_path(&label);
        let exclusive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .unwrap();
        assert!(exclusive.try_lock().is_ok());

        assert_eq!(
            store.put(&id, &bytes).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other)),
            "sem tombstone, WouldBlock no lock é erro técnico"
        );
        assert_eq!(fake.puts(), 0);
        ledger.mark_purging(&label).unwrap();
        assert_eq!(
            store.put(&id, &bytes).await,
            Err(StoreError::AccountGone),
            "com tombstone, WouldBlock no lock é 410"
        );
        assert_eq!(fake.puts(), 0);
        drop(exclusive);
        assert_eq!(store.put(&id, &bytes).await, Err(StoreError::AccountGone));
        assert_eq!(fake.puts(), 0);
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn put_lock_open_failure_is_503_and_does_not_write() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let fake = FakeStore::new();
        let store = QuotaStore::new(ledger.clone(), label.clone(), 100_000, fake.clone());
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        assert_eq!(store.check(&id, bytes.len() as u64), Ok(()));
        let lock_path = ledger.lock_path(&label);
        std::fs::create_dir(&lock_path).unwrap();
        assert_eq!(
            store.put(&id, &bytes).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other))
        );
        assert_eq!(fake.puts(), 0);
        assert_eq!(ledger.usage_for_test(&label).unwrap(), (0, 0));
    }

    type Gate = (
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    );
    type Gates = Arc<Mutex<Vec<Gate>>>;

    struct GatedStore {
        gates: Gates,
    }

    impl BlobStore for GatedStore {
        async fn put(&self, _id: &ObjectId, _bytes: &[u8]) -> Result<(), StoreError> {
            let (entered, release) = {
                let mut gates = self.gates.lock().unwrap();
                gates.pop().expect("gate")
            };
            let _ = entered.send(());
            let _ = release.await;
            Ok(())
        }

        async fn get(&self, _id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(None)
        }

        async fn has(&self, _id: &ObjectId) -> Result<bool, StoreError> {
            Ok(false)
        }

        async fn list(&self, _kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            Ok(Vec::new())
        }

        async fn delete(&self, _id: &ObjectId) -> Result<(), StoreError> {
            Err(StoreError::Unavailable(io::ErrorKind::Unsupported))
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::new(true)
        }
    }

    #[tokio::test]
    async fn two_concurrent_puts_keep_independent_shared_locks() {
        let dir = TempDir::new();
        let ledger = open_ledger(&dir);
        let label = label_a();
        let (entered1, entered1_rx) = tokio::sync::oneshot::channel();
        let (release1_tx, release1_rx) = tokio::sync::oneshot::channel();
        let gate1 = GatedStore {
            gates: Arc::new(Mutex::new(vec![(entered1, release1_rx)])),
        };
        let (entered2, entered2_rx) = tokio::sync::oneshot::channel();
        let (release2_tx, release2_rx) = tokio::sync::oneshot::channel();
        let gate2 = GatedStore {
            gates: Arc::new(Mutex::new(vec![(entered2, release2_rx)])),
        };
        let (id1, bytes1) = obj(ObjectKind::Blob, b"um");
        let (id2, bytes2) = obj(ObjectKind::Blob, b"dois");

        let store1 = QuotaStore::new(ledger.clone(), label.clone(), 100_000, gate1);
        let store2 = QuotaStore::new(ledger.clone(), label.clone(), 100_000, gate2);
        let task1 = tokio::spawn(async move { store1.put(&id1, &bytes1).await });
        assert!(entered1_rx.await.is_ok());
        let task2 = tokio::spawn(async move { store2.put(&id2, &bytes2).await });
        assert!(entered2_rx.await.is_ok());

        let lock_path = ledger.lock_path(&label);
        let exclusive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(matches!(
            exclusive.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        let _ = release1_tx.send(());
        task1.await.unwrap().unwrap();
        assert!(matches!(
            exclusive.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        let _ = release2_tx.send(());
        task2.await.unwrap().unwrap();
        assert!(exclusive.try_lock().is_ok());
    }
}
