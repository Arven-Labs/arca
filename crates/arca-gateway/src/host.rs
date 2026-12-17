//! Admissão e fluxo por requisição do `arca-gateway` (fatia 3c).

use crate::account::AccountLabel;
use crate::config::Cidr;
use crate::http::{Answer, BodyError, HeadOutcome};
use crate::ledger::Ledger;
use crate::token::Verifier;
use arca_core::store::StoreError;
use std::fmt;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptRule {
    pub max_attempts: u32,
    pub window: Duration,
    pub lockout: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountRule {
    pub max_requests: u32,
    pub window: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub head_timeout: Duration,
    pub io_idle_timeout: Duration,
    pub wrong_token_delay: Duration,
    pub auth_attempts: AttemptRule,
    pub account_requests: AccountRule,
    pub max_concurrent_requests: usize,
    pub max_connections: usize,
    pub max_per_account: usize,
    pub retry_after_secs: u64,
    pub min_upload_rate: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            head_timeout: Duration::from_secs(10),
            io_idle_timeout: Duration::from_secs(10),
            wrong_token_delay: Duration::from_secs(1),
            auth_attempts: AttemptRule {
                max_attempts: 20,
                window: Duration::from_secs(60),
                lockout: Duration::from_secs(60),
            },
            account_requests: AccountRule {
                max_requests: 120,
                window: Duration::from_secs(60),
            },
            max_concurrent_requests: 16,
            max_connections: 64,
            max_per_account: 4,
            retry_after_secs: crate::http::DEFAULT_RETRY_AFTER_SECS,
            min_upload_rate: crate::http::MIN_UPLOAD_RATE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StartupError {
    #[error("ledger operation failed during startup reconciliation")]
    Ledger,
    #[error("storage operation failed during startup reconciliation")]
    Storage,
}

type ClockFn = dyn Fn() -> u64 + Send + Sync;
type LoggerFn = dyn Fn(&str) + Send + Sync;
type FactoryResult<S> = Result<S, StoreError>;

pub struct Gateway<F> {
    limits: Limits,
    _factory: PhantomData<F>,
    _verifier: Verifier,
    ledger: Ledger,
    _trusted_proxies: Vec<Cidr>,
    _clock: Arc<ClockFn>,
    _logger: Arc<LoggerFn>,
    _global: Arc<tokio::sync::Semaphore>,
    _connections: Arc<tokio::sync::Semaphore>,
}

impl<F> fmt::Debug for Gateway<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway").finish_non_exhaustive()
    }
}

impl<F> Gateway<F> {
    pub fn new(
        verifier: Verifier,
        ledger: Ledger,
        _factory: F,
        trusted_proxies: Vec<Cidr>,
    ) -> Gateway<F> {
        let limits = Limits::default();
        Gateway {
            ledger,
            limits: limits.clone(),
            _factory: PhantomData,
            _verifier: verifier,
            _trusted_proxies: trusted_proxies,
            _clock: Arc::new(|| 0),
            _logger: Arc::new(|_| {}),
            _global: Arc::new(tokio::sync::Semaphore::new(limits.max_concurrent_requests)),
            _connections: Arc::new(tokio::sync::Semaphore::new(limits.max_connections)),
        }
    }

    pub fn with_limits(mut self, limits: Limits) -> Gateway<F> {
        self._global = Arc::new(tokio::sync::Semaphore::new(limits.max_concurrent_requests));
        self._connections = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
        self.limits = limits;
        self
    }

    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Gateway<F> {
        self._clock = Arc::new(clock);
        self
    }

    pub fn with_logger(mut self, logger: impl Fn(&str) + Send + Sync + 'static) -> Gateway<F> {
        self._logger = Arc::new(logger);
        self
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub async fn reconcile_startup(&self) -> Result<(), StartupError> {
        Ok(())
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        loop {
            let (mut stream, _) = listener.accept().await?;
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    }
}

impl<F> Gateway<F> {
    #[allow(dead_code)]
    pub(crate) fn _assert_body_error(_e: BodyError, _h: HeadOutcome, _a: Answer) {}
    #[allow(dead_code)]
    pub(crate) fn _assert_factory<S>(
        _: FactoryResult<S>,
        _: TcpStream,
        _: IpAddr,
        _: AccountLabel,
    ) {
    }
    #[allow(dead_code)]
    pub(crate) fn _assert_future<T: Future>() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountLabel;
    use crate::http::MIN_UPLOAD_RATE;
    use crate::ledger::{Ledger, Reserve};
    use crate::testutil::{label_a, label_b, obj, TempDir, SUB_A, SUB_B};
    use crate::token::{Verifier, TOKEN_TYP};
    use arca_core::object::{ObjectId, ObjectKind};
    use arca_core::store::{BlobStore, Capabilities, StoreError};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde_json::{json, Value};
    use std::collections::{HashMap, HashSet};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const AUD: &str = "arca-backup-staging";
    const ISS: &str = "https://arven.example";
    const NOW: u64 = 1_800_000_000;
    const PRIV1: &str = "302e020100300506032b657004220420cc80ae07ef9d56c87caf2235b2237c955fe0a18cfa6604693bee201d2e73aadc";
    const PUB1: &str = "a1037dc94fb551c60fe40fb77c4b8f92c554f952026e9339094c5819024c3192";
    const PRIV2: &str = "302e020100300506032b657004220420852ce8644f426132a8c7505de92676e968dc09ac720cec1f87093118e997e6e3";

    fn unhex(text: &str) -> Vec<u8> {
        let digit = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("hex inválido"),
        };
        text.as_bytes()
            .chunks(2)
            .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
            .collect()
    }

    fn key32(hex: &str) -> [u8; 32] {
        unhex(hex).try_into().expect("32 bytes")
    }

    fn verifier() -> Verifier {
        Verifier::new(AUD, ISS, [("k1".to_string(), key32(PUB1))]).unwrap()
    }

    fn sign(claims: &Value, priv_hex: &str) -> String {
        use jsonwebtoken::{Algorithm, EncodingKey};
        let header = json!({"alg":"EdDSA","typ":TOKEN_TYP,"kid":"k1"});
        let h = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let input = format!("{h}.{p}");
        let key = EncodingKey::from_ed_der(&unhex(priv_hex));
        let sig = jsonwebtoken::crypto::sign(input.as_bytes(), &key, Algorithm::EdDSA).unwrap();
        format!("{input}.{sig}")
    }

    fn token_for(sub: &str, scope: &str, cota: u64, exp: u64) -> String {
        sign(
            &json!({
                "iss": ISS,
                "aud": AUD,
                "sub": sub,
                "exp": exp,
                "nbf": NOW,
                "iat": NOW,
                "scope": scope,
                "cota": cota,
            }),
            PRIV1,
        )
    }

    fn rw_token(sub: &str, cota: u64) -> String {
        token_for(sub, "backup:rw", cota, NOW + 1800)
    }

    fn ro_token(sub: &str, cota: u64) -> String {
        token_for(sub, "backup:ro", cota, NOW + 1800)
    }

    #[derive(Clone, Default)]
    struct FakeBackend {
        state: Arc<Mutex<FakeState>>,
    }

    #[derive(Default)]
    struct FakeState {
        objects: HashMap<(AccountLabel, ObjectId), Vec<u8>>,
        puts: usize,
        labels: Vec<AccountLabel>,
        fail_has: HashSet<AccountLabel>,
    }

    impl FakeBackend {
        fn new() -> FakeBackend {
            FakeBackend::default()
        }
        fn put_object(&self, label: &AccountLabel, id: &ObjectId, bytes: &[u8]) {
            self.state
                .lock()
                .unwrap()
                .objects
                .insert((label.clone(), *id), bytes.to_vec());
        }
        fn has_object(&self, label: &AccountLabel, id: &ObjectId) -> bool {
            self.state
                .lock()
                .unwrap()
                .objects
                .contains_key(&(label.clone(), *id))
        }
        fn count_for(&self, label: &AccountLabel) -> usize {
            self.state
                .lock()
                .unwrap()
                .objects
                .keys()
                .filter(|(l, _)| l == label)
                .count()
        }
        fn puts(&self) -> usize {
            self.state.lock().unwrap().puts
        }
        fn labels(&self) -> Vec<AccountLabel> {
            self.state.lock().unwrap().labels.clone()
        }
        fn fail_has(&self, label: &AccountLabel) {
            self.state.lock().unwrap().fail_has.insert(label.clone());
        }
    }

    #[derive(Clone)]
    struct ScopedFake {
        backend: FakeBackend,
        label: AccountLabel,
    }

    impl BlobStore for ScopedFake {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            let mut state = self.backend.state.lock().unwrap();
            state
                .objects
                .insert((self.label.clone(), *id), bytes.to_vec());
            state.puts += 1;
            Ok(())
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(self
                .backend
                .state
                .lock()
                .unwrap()
                .objects
                .get(&(self.label.clone(), *id))
                .cloned())
        }
        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            let state = self.backend.state.lock().unwrap();
            if state.fail_has.contains(&self.label) {
                return Err(StoreError::Unavailable(io::ErrorKind::Other));
            }
            Ok(state.objects.contains_key(&(self.label.clone(), *id)))
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            Ok(self
                .backend
                .state
                .lock()
                .unwrap()
                .objects
                .keys()
                .filter(|(l, id)| *l == self.label && id.kind == kind)
                .map(|(_, id)| *id)
                .collect())
        }
        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            self.backend
                .state
                .lock()
                .unwrap()
                .objects
                .remove(&(self.label.clone(), *id));
            Ok(())
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::new(true)
        }
    }

    type Logs = Arc<Mutex<Vec<String>>>;

    struct Setup {
        _dir: TempDir,
        backend: FakeBackend,
        ledger: Ledger,
        logs: Logs,
        clock: Arc<AtomicU64>,
    }

    impl Setup {
        fn new() -> Setup {
            let dir = TempDir::new();
            let ledger = Ledger::open(dir.path().join("ledger.sqlite")).unwrap();
            Setup {
                _dir: dir,
                backend: FakeBackend::new(),
                ledger,
                logs: Arc::new(Mutex::new(Vec::new())),
                clock: Arc::new(AtomicU64::new(NOW)),
            }
        }

        fn gateway(
            &self,
            limits: Limits,
            proxies: Vec<Cidr>,
        ) -> Arc<
            Gateway<
                impl Fn(&AccountLabel) -> Result<ScopedFake, StoreError> + Send + Sync + 'static,
            >,
        > {
            let backend = self.backend.clone();
            let factory = move |label: &AccountLabel| -> Result<ScopedFake, StoreError> {
                backend.state.lock().unwrap().labels.push(label.clone());
                Ok(ScopedFake {
                    backend: backend.clone(),
                    label: label.clone(),
                })
            };
            let clock = self.clock.clone();
            let logs = self.logs.clone();
            let gateway = Gateway::new(verifier(), self.ledger.clone(), factory, proxies)
                .with_limits(limits)
                .with_clock(move || clock.load(Ordering::SeqCst))
                .with_logger(move |line: &str| logs.lock().unwrap().push(line.to_string()));
            Arc::new(gateway)
        }
    }

    fn test_limits() -> Limits {
        Limits {
            wrong_token_delay: Duration::ZERO,
            head_timeout: Duration::from_secs(1),
            io_idle_timeout: Duration::from_secs(1),
            ..Limits::default()
        }
    }

    async fn serve<F, S>(gateway: Arc<Gateway<F>>) -> SocketAddr
    where
        F: Fn(&AccountLabel) -> Result<S, StoreError> + Send + Sync + 'static,
        S: BlobStore + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _ = tokio::spawn(async move {
            let _ = gateway.serve(listener).await;
        });
        addr
    }

    fn url(id: &ObjectId) -> String {
        format!("/arca/v1/objects/{id}")
    }

    fn request(method: &str, target: &str, token: Option<&str>, body: &[u8]) -> Vec<u8> {
        let mut text =
            format!("{method} {target} HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n");
        if let Some(token) = token {
            text.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if !body.is_empty() || method == "PUT" {
            text.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        text.push_str("\r\n");
        let mut bytes = text.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    #[derive(Debug)]
    struct Response {
        status: u16,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    fn parse_response(raw: &[u8]) -> Result<Response, String> {
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "response without head".to_string())?;
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| "head not utf8".to_string())?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().ok_or_else(|| "empty response".to_string())?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| format!("bad status line: {status_line:?}"))?
            .parse()
            .map_err(|_| format!("bad status line: {status_line:?}"))?;
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        Ok(Response {
            status,
            headers,
            body: raw[split + 4..].to_vec(),
        })
    }

    async fn read_response(stream: &mut TcpStream) -> Result<Response, String> {
        let mut raw = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut raw))
            .await
            .map_err(|_| "timeout reading response".to_string())?
            .map_err(|e| format!("read error: {e}"))?;
        if read == 0 {
            return Err("connection closed without response".to_string());
        }
        parse_response(&raw)
    }

    async fn send(addr: SocketAddr, raw: &[u8]) -> Result<Response, String> {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        stream
            .write_all(raw)
            .await
            .map_err(|e| format!("write: {e}"))?;
        stream
            .shutdown()
            .await
            .map_err(|e| format!("shutdown: {e}"))?;
        read_response(&mut stream).await
    }

    async fn send_ok(addr: SocketAddr, raw: &[u8]) -> Response {
        send(addr, raw).await.expect("resposta HTTP")
    }

    #[tokio::test]
    async fn reconcile_startup_confirms_present_and_releases_missing() {
        let setup = Setup::new();
        let (id_a, _) = obj(ObjectKind::Blob, b"presente");
        let (id_b, _) = obj(ObjectKind::Blob, b"ausente");
        let la = label_a();
        let lb = label_b();
        assert!(matches!(
            setup.ledger.reserve(&la, &id_a, 4096, 1_000_000).unwrap(),
            Reserve::Reserved(_)
        ));
        assert!(matches!(
            setup.ledger.reserve(&lb, &id_b, 4096, 1_000_000).unwrap(),
            Reserve::Reserved(_)
        ));
        setup.backend.put_object(&la, &id_a, b"x");
        setup.backend.fail_has(&lb);
        let gateway = setup.gateway(test_limits(), vec![]);

        // Erro de `has` na B aborta a subida e mantém as duas linhas como estavam.
        assert_eq!(
            gateway.reconcile_startup().await,
            Err(StartupError::Storage)
        );
        assert_eq!(
            setup.ledger.state_for_test(&la, &id_a).unwrap().as_deref(),
            Some("pending")
        );
        assert_eq!(
            setup.ledger.state_for_test(&lb, &id_b).unwrap().as_deref(),
            Some("pending")
        );

        setup.backend.state.lock().unwrap().fail_has.clear();
        gateway.reconcile_startup().await.unwrap();
        assert_eq!(
            setup.ledger.state_for_test(&la, &id_a).unwrap().as_deref(),
            Some("committed")
        );
        assert_eq!(setup.ledger.state_for_test(&lb, &id_b).unwrap(), None);
        assert_eq!(setup.ledger.usage_for_test(&la).unwrap(), (4096, 1));
        assert_eq!(setup.ledger.usage_for_test(&lb).unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn startup_failure_leaves_the_ledger_in_startup_and_does_not_serve() {
        let setup = Setup::new();
        let (id, _) = obj(ObjectKind::Blob, b"x");
        let la = label_a();
        assert!(matches!(
            setup.ledger.reserve(&la, &id, 4096, 1_000_000).unwrap(),
            Reserve::Reserved(_)
        ));
        setup.backend.fail_has(&la);
        let gateway = setup.gateway(test_limits(), vec![]);
        assert!(gateway.reconcile_startup().await.is_err());
        // A fase voltou a Startup (o guard): reconciliar de novo ainda é permitido.
        setup.backend.state.lock().unwrap().fail_has.clear();
        gateway.reconcile_startup().await.unwrap();
        assert_eq!(
            setup.ledger.state_for_test(&la, &id).unwrap().as_deref(),
            Some("committed")
        );
    }

    #[tokio::test]
    async fn missing_or_bad_token_is_401_after_delay_and_logs_no_secret() {
        let setup = Setup::new();
        let limits = Limits {
            wrong_token_delay: Duration::from_millis(40),
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway).await;
        let (id, body) = obj(ObjectKind::Blob, b"x");
        let marker = "TOKEN-SECRETO-NAO-LOGAR";

        let start = Instant::now();
        let resp = send_ok(addr, &request("PUT", &url(&id), None, &body)).await;
        assert_eq!(resp.status, 401);
        assert!(start.elapsed() >= Duration::from_millis(30));

        // Token com assinatura inválida (assinado com outra chave) e token malformado.
        let bad = sign(
            &json!({
                "iss": ISS, "aud": AUD, "sub": SUB_A,
                "exp": NOW + 1800, "nbf": NOW, "iat": NOW,
                "scope": "backup:rw", "cota": 1000
            }),
            PRIV2,
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&bad), &[]))
                .await
                .status,
            401
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(marker), &[]))
                .await
                .status,
            401
        );
        let logs = setup.logs.lock().unwrap().join("\n");
        for forbidden in [marker, SUB_A, "Authorization", "Bearer", bad.as_str()] {
            assert!(!logs.contains(forbidden), "log vazou {forbidden:?}: {logs}");
        }
        assert_eq!(setup.backend.puts(), 0);
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn scope_ro_cannot_put_but_can_read_and_list() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let (id, body) = obj(ObjectKind::Blob, b"oi");
        let ro = ro_token(SUB_A, 1_000_000);

        let resp = send_ok(addr, &request("PUT", &url(&id), Some(&ro), &body)).await;
        assert_eq!(resp.status, 403);
        assert_eq!(setup.backend.puts(), 0);
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (0, 0));

        // Objeto já existente da conta (gravado por fora): leitura e listagem com backup:ro.
        setup.backend.put_object(&label_a(), &id, &body);
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&ro), &[]))
                .await
                .status,
            200
        );
        assert_eq!(
            send_ok(addr, &request("HEAD", &url(&id), Some(&ro), &[]))
                .await
                .status,
            200
        );
        let list = send_ok(
            addr,
            &request("GET", "/arca/v1/objects?kind=blob", Some(&ro), &[]),
        )
        .await;
        assert_eq!(list.status, 200);
        let json: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(json["ids"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn put_get_head_list_and_idempotent_reput_charge_the_ledger_once() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let (id, body) = obj(ObjectKind::Blob, b"conteudo");
        let rw = rw_token(SUB_A, 1_000_000);

        assert_eq!(
            send_ok(addr, &request("PUT", &url(&id), Some(&rw), &body))
                .await
                .status,
            204
        );
        assert_eq!(
            setup
                .ledger
                .state_for_test(&label_a(), &id)
                .unwrap()
                .as_deref(),
            Some("committed")
        );
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (4096, 1));
        assert!(setup.backend.has_object(&label_a(), &id));

        let got = send_ok(addr, &request("GET", &url(&id), Some(&rw), &[])).await;
        assert_eq!(got.status, 200);
        assert_eq!(got.body, body);
        assert_eq!(
            send_ok(addr, &request("HEAD", &url(&id), Some(&rw), &[]))
                .await
                .status,
            200
        );
        assert_eq!(
            send_ok(addr, &request("DELETE", &url(&id), Some(&rw), &[]))
                .await
                .status,
            405
        );

        // Re-PUT do id já committed: regrava (cura) e não cobra de novo.
        assert_eq!(
            send_ok(addr, &request("PUT", &url(&id), Some(&rw), &body))
                .await
                .status,
            204
        );
        assert_eq!(setup.backend.puts(), 2);
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (4096, 1));
    }

    #[tokio::test]
    async fn accounts_are_isolated_by_label_and_raw_sub_is_not_used_as_prefix() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let (id, body) = obj(ObjectKind::Blob, b"da conta A");
        let rw_a = rw_token(SUB_A, 1_000_000);
        let rw_b = rw_token(SUB_B, 1_000_000);
        assert_eq!(
            send_ok(addr, &request("PUT", &url(&id), Some(&rw_a), &body))
                .await
                .status,
            204
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&rw_b), &[]))
                .await
                .status,
            404
        );
        assert_eq!(
            send_ok(addr, &request("HEAD", &url(&id), Some(&rw_b), &[]))
                .await
                .status,
            404
        );
        let list_b = send_ok(
            addr,
            &request("GET", "/arca/v1/objects?kind=blob", Some(&rw_b), &[]),
        )
        .await;
        assert_eq!(list_b.status, 200);
        let json: Value = serde_json::from_slice(&list_b.body).unwrap();
        assert_eq!(json["ids"].as_array().unwrap().len(), 0);
        let labels = setup.backend.labels();
        assert!(labels.contains(&label_a()));
        assert!(labels.contains(&label_b()));
        assert!(labels
            .iter()
            .all(|l| !l.as_str().contains(SUB_A) && !l.as_str().contains(SUB_B)));
        assert_eq!(setup.backend.count_for(&label_a()), 1);
        assert_eq!(setup.backend.count_for(&label_b()), 0);
    }

    #[tokio::test]
    async fn quota_precheck_happens_before_size_and_bad_ids_go_to_the_handle() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"x");

        // Cota zero + Content-Length acima do teto de manifest: 507 antes de 413, sem corpo.
        let rw_zero = rw_token(SUB_A, 0);
        let oversized = arca_core::server::MAX_MANIFEST_OBJECT_BYTES + 1;
        let head = format!(
            "PUT /arca/v1/objects/manifest/{} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw_zero}\r\nContent-Length: {oversized}\r\n\r\n",
            "a".repeat(64)
        );
        let resp = send_ok(addr, head.as_bytes()).await;
        assert_eq!(resp.status, 507);
        assert_eq!(
            resp.headers.get("retry-after").map(String::as_str),
            Some("1")
        );

        // Dentro da cota, acima do teto: 413, sem corpo, sem linha no ledger.
        let rw = rw_token(SUB_A, 100_000_000);
        let head = format!(
            "PUT /arca/v1/objects/manifest/{} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw}\r\nContent-Length: {oversized}\r\n\r\n",
            "b".repeat(64)
        );
        let resp = send_ok(addr, head.as_bytes()).await;
        assert_eq!(resp.status, 413);
        assert_eq!(setup.backend.puts(), 0);

        // Id inválido com cota zero: 400 do handle, não 507/413.
        let bad_id = "/arca/v1/objects/blob/nothex";
        let req = request("PUT", bad_id, Some(&rw_zero), b"");
        let resp = send_ok(addr, &req).await;
        assert_eq!(resp.status, 400);

        // Sem Content-Length num PUT de objeto válido: 411 antes da cota.
        let no_len = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw_zero}\r\n\r\n",
            url(&id)
        );
        assert_eq!(send_ok(addr, no_len.as_bytes()).await.status, 411);

        // CL duplicado e não numérico: 400.
        let dup = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n",
            url(&id)
        );
        assert_eq!(send_ok(addr, dup.as_bytes()).await.status, 400);
        let bad = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw}\r\nContent-Length: 2x\r\n\r\n",
            url(&id)
        );
        assert_eq!(send_ok(addr, bad.as_bytes()).await.status, 400);

        // Transfer-Encoding recusado; GET com corpo recusado; PUT na listagem é 405 do handle.
        let chunked = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            url(&id)
        );
        assert_eq!(send_ok(addr, chunked.as_bytes()).await.status, 400);
        let get_body = format!(
            "GET {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw}\r\nContent-Length: 1\r\n\r\nx",
            url(&id)
        );
        assert_eq!(send_ok(addr, get_body.as_bytes()).await.status, 400);
        let put_list = request("PUT", "/arca/v1/objects?kind=blob", Some(&rw), b"x");
        assert_eq!(send_ok(addr, &put_list).await.status, 405);
        let unknown = request("GET", "/nope", Some(&rw), &[]);
        assert_eq!(send_ok(addr, &unknown).await.status, 404);

        // Nada foi gravado nem cobrado pelos casos de recusa acima.
        assert_eq!(setup.backend.puts(), 0);
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn pending_same_id_and_over_quota_return_503_or_507_with_retry_after() {
        let setup = Setup::new();
        let (id_pending, _) = obj(ObjectKind::Blob, b"pendente");
        let (id_quota, body) = obj(ObjectKind::Blob, b"cota");
        let la = label_a();
        assert!(matches!(
            setup
                .ledger
                .reserve(&la, &id_pending, 4096, 1_000_000)
                .unwrap(),
            Reserve::Reserved(_)
        ));
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;

        let rw = rw_token(SUB_A, 1_000_000);
        let r1 = send_ok(addr, &request("PUT", &url(&id_pending), Some(&rw), b"")).await;
        assert_eq!(r1.status, 503);
        assert_eq!(r1.headers.get("retry-after").map(String::as_str), Some("1"));
        assert_eq!(setup.backend.puts(), 0);

        let rw0 = rw_token(SUB_A, 0);
        let r2 = send_ok(addr, &request("PUT", &url(&id_quota), Some(&rw0), &body)).await;
        assert_eq!(r2.status, 507);
        assert_eq!(r2.headers.get("retry-after").map(String::as_str), Some("1"));
        assert_eq!(setup.backend.puts(), 0);
    }

    #[tokio::test]
    async fn exp_is_rechecked_at_admission_but_not_after_the_body() {
        // Primeiro caso: relógio salta para o vencimento entre o verify e a admissão.
        let setup = Setup::new();
        let (id, body) = obj(ObjectKind::Blob, b"x");
        let token = token_for(SUB_A, "backup:rw", 1_000_000, NOW + 100);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = calls.clone();
        let backend = setup.backend.clone();
        let factory = move |label: &AccountLabel| -> Result<ScopedFake, StoreError> {
            Ok(ScopedFake {
                backend: backend.clone(),
                label: label.clone(),
            })
        };
        let gateway = Arc::new(
            Gateway::new(verifier(), setup.ledger.clone(), factory, vec![])
                .with_limits(test_limits())
                .with_clock(move || {
                    if calls2.fetch_add(1, Ordering::SeqCst) == 0 {
                        NOW
                    } else {
                        NOW + 100
                    }
                }),
        );
        let addr = serve(gateway).await;
        let resp = send_ok(addr, &request("PUT", &url(&id), Some(&token), &body)).await;
        assert_eq!(resp.status, 401);
        assert!(calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(setup.backend.puts(), 0);
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (0, 0));

        // Segundo caso: a admissão vê o token válido; a 3ª leitura do relógio (que não deve
        // acontecer) já estaria vencida — o PUT tem de terminar 204.
        let setup = Setup::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = calls.clone();
        let backend = setup.backend.clone();
        let factory = move |label: &AccountLabel| -> Result<ScopedFake, StoreError> {
            Ok(ScopedFake {
                backend: backend.clone(),
                label: label.clone(),
            })
        };
        let gateway = Arc::new(
            Gateway::new(verifier(), setup.ledger.clone(), factory, vec![])
                .with_limits(test_limits())
                .with_clock(move || {
                    let n = calls2.fetch_add(1, Ordering::SeqCst);
                    if n < 2 {
                        NOW
                    } else {
                        NOW + 100
                    }
                }),
        );
        let addr = serve(gateway).await;
        let resp = send_ok(addr, &request("PUT", &url(&id), Some(&token), &body)).await;
        assert_eq!(resp.status, 204);
        assert_eq!(setup.backend.puts(), 1);
    }

    #[tokio::test]
    async fn raw_target_is_not_decoded_and_absolute_form_is_not_routed() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let rw = rw_token(SUB_A, 1_000_000);
        let (id, body) = obj(ObjectKind::Blob, b"x");
        let hex = id
            .hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        // `%62lob` não pode virar `blob`.
        let target = format!("/arca/v1/objects/%62lob/{hex}");
        let resp = send_ok(addr, &request("PUT", &target, Some(&rw), &body)).await;
        assert_eq!(resp.status, 400);
        let absolute = "http://gateway/arca/v1/objects?kind=blob";
        let resp = send_ok(addr, &request("GET", absolute, Some(&rw), &[])).await;
        assert_eq!(resp.status, 404);
        assert_eq!(setup.backend.puts(), 0);
    }

    #[tokio::test]
    async fn oversized_target_head_and_bad_syntax_are_refused_before_auth() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let long_target = format!("/{}", "a".repeat(600));
        let long_req = format!("GET {long_target} HTTP/1.1\r\nHost: x\r\n\r\n");
        let resp = send_ok(addr, long_req.as_bytes()).await;
        assert_eq!(resp.status, 414);

        let mut many = "GET /arca/v1/objects?kind=blob HTTP/1.1\r\nHost: x\r\n".to_string();
        for i in 0..=64 {
            many.push_str(&format!("X-{i}: y\r\n"));
        }
        many.push_str("\r\n");
        assert_eq!(send_ok(addr, many.as_bytes()).await.status, 431);

        assert_eq!(send_ok(addr, b"GARBAGE\r\n\r\n").await.status, 400);
    }

    #[tokio::test]
    async fn slow_body_times_out_with_408_and_changes_nothing() {
        let setup = Setup::new();
        let limits = Limits {
            io_idle_timeout: Duration::from_millis(30),
            min_upload_rate: MIN_UPLOAD_RATE,
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"1234567890");
        let rw = rw_token(SUB_A, 1_000_000);
        let head = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw}\r\nContent-Length: 10\r\n\r\n1",
            url(&id)
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        let resp = read_response(&mut stream).await.expect("resposta 408");
        assert_eq!(resp.status, 408);
        assert_eq!(setup.backend.puts(), 0);
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn per_account_concurrency_limit_returns_503_and_other_account_still_enters() {
        let setup = Setup::new();
        let limits = Limits {
            max_per_account: 1,
            max_concurrent_requests: 4,
            io_idle_timeout: Duration::from_secs(1),
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"12345");
        let (other_id, _) = obj(ObjectKind::Blob, b"outro");
        let rw_a = rw_token(SUB_A, 1_000_000);
        let rw_b = rw_token(SUB_B, 1_000_000);
        let head_a = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw_a}\r\nContent-Length: 5\r\n\r\n1",
            url(&id)
        );
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(head_a.as_bytes()).await.unwrap();
        // Espera o primeiro segurar o permit enquanto espera o corpo.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let second = send_ok(addr, &request("GET", &url(&other_id), Some(&rw_a), &[])).await;
        assert_eq!(second.status, 503);
        assert_eq!(
            second.headers.get("retry-after").map(String::as_str),
            Some("1")
        );

        // Outra conta não divide o semáforo da A.
        let other = send_ok(addr, &request("GET", &url(&other_id), Some(&rw_b), &[])).await;
        assert_eq!(other.status, 404);

        // Termina o corpo do primeiro: 204 e o permit volta.
        first.write_all(b"2345").await.unwrap();
        first.shutdown().await.unwrap();
        let done = read_response(&mut first).await.expect("204");
        assert_eq!(done.status, 204);
        let after = send_ok(addr, &request("GET", &url(&other_id), Some(&rw_a), &[])).await;
        assert_eq!(after.status, 404);
    }

    #[tokio::test]
    async fn global_concurrency_limit_returns_503_to_another_account() {
        let setup = Setup::new();
        let limits = Limits {
            max_concurrent_requests: 1,
            max_per_account: 4,
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"12345");
        let (other_id, _) = obj(ObjectKind::Blob, b"outro");
        let rw_a = rw_token(SUB_A, 1_000_000);
        let rw_b = rw_token(SUB_B, 1_000_000);
        let head_a = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw_a}\r\nContent-Length: 5\r\n\r\n1",
            url(&id)
        );
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(head_a.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let blocked = send_ok(addr, &request("GET", &url(&other_id), Some(&rw_b), &[])).await;
        assert_eq!(blocked.status, 503);
        assert_eq!(
            blocked.headers.get("retry-after").map(String::as_str),
            Some("1")
        );
        first.write_all(b"2345").await.unwrap();
        first.shutdown().await.unwrap();
        assert_eq!(read_response(&mut first).await.unwrap().status, 204);
    }

    #[tokio::test]
    async fn connection_cap_refuses_extra_connection() {
        let setup = Setup::new();
        let limits = Limits {
            max_connections: 1,
            head_timeout: Duration::from_secs(1),
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway).await;
        let mut held = TcpStream::connect(addr).await.unwrap();
        held.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut second = TcpStream::connect(addr).await.unwrap();
        let _ = second.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let mut buf = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_millis(500), second.read_to_end(&mut buf)).await;
        let closed_or_empty = match read {
            Ok(Ok(0)) => true,
            Ok(Err(_)) => true,
            _ => false,
        };
        assert!(
            closed_or_empty,
            "segunda conexão deveria ser recusada; leu {:?}",
            String::from_utf8_lossy(&buf)
        );
        drop(held);
    }

    #[tokio::test]
    async fn auth_attempts_are_limited_by_socket_ip_or_trusted_xff() {
        // Sem proxy confiável: X-Forwarded-For é ignorado e o 3º 401 vira 429.
        let setup = Setup::new();
        let limits = Limits {
            auth_attempts: AttemptRule {
                max_attempts: 2,
                window: Duration::from_secs(60),
                lockout: Duration::from_secs(60),
            },
            ..test_limits()
        };
        let gateway = setup.gateway(limits.clone(), vec![]);
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"x");
        let raw = format!(
            "GET {} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.1\r\nAuthorization: Bearer bad\r\n\r\n",
            url(&id)
        );
        assert_eq!(send_ok(addr, raw.as_bytes()).await.status, 401);
        let raw2 = raw.replace("203.0.113.1", "203.0.113.2");
        assert_eq!(send_ok(addr, raw2.as_bytes()).await.status, 401);
        let raw3 = raw.replace("203.0.113.1", "203.0.113.3");
        let limited = send_ok(addr, raw3.as_bytes()).await;
        assert_eq!(limited.status, 429);
        assert_eq!(
            limited.headers.get("retry-after").map(String::as_str),
            Some("60")
        );

        // Com 127.0.0.1/32 confiável, cada XFF tem contador próprio.
        let setup = Setup::new();
        let gateway = setup.gateway(limits, vec![Cidr::parse("127.0.0.1/32").unwrap()]);
        let addr = serve(gateway).await;
        let mut statuses = Vec::new();
        for i in 1..=4 {
            let raw = format!(
                "GET {} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.{i}\r\nAuthorization: Bearer bad\r\n\r\n",
                url(&id)
            );
            statuses.push(send_ok(addr, raw.as_bytes()).await.status);
        }
        assert_eq!(statuses, vec![401, 401, 401, 401]);
    }

    #[tokio::test]
    async fn account_limit_counts_expired_signed_tokens_but_not_bad_signatures() {
        let setup = Setup::new();
        let limits = Limits {
            account_requests: AccountRule {
                max_requests: 2,
                window: Duration::from_secs(60),
            },
            auth_attempts: AttemptRule {
                max_attempts: 20,
                window: Duration::from_secs(60),
                lockout: Duration::from_secs(60),
            },
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"x");
        let expired = token_for(SUB_A, "backup:rw", 1000, NOW - 1);
        let bad_sig = sign(
            &json!({
                "iss": ISS, "aud": AUD, "sub": SUB_A,
                "exp": NOW + 1800, "nbf": NOW, "iat": NOW,
                "scope": "backup:rw", "cota": 1000
            }),
            PRIV2,
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&expired), &[]))
                .await
                .status,
            401
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&bad_sig), &[]))
                .await
                .status,
            401
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&expired), &[]))
                .await
                .status,
            401
        );
        let blocked = send_ok(addr, &request("GET", &url(&id), Some(&expired), &[])).await;
        assert_eq!(blocked.status, 429);
        assert!(blocked.headers.contains_key("retry-after"));
    }

    #[tokio::test]
    async fn account_limit_refuses_requests_after_max_with_429() {
        let setup = Setup::new();
        let limits = Limits {
            account_requests: AccountRule {
                max_requests: 2,
                window: Duration::from_secs(60),
            },
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"x");
        let rw = rw_token(SUB_A, 1_000_000);
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&rw), &[]))
                .await
                .status,
            404
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&rw), &[]))
                .await
                .status,
            404
        );
        let blocked = send_ok(addr, &request("GET", &url(&id), Some(&rw), &[])).await;
        assert_eq!(blocked.status, 429);
        assert!(blocked.headers.get("retry-after").is_some());
    }

    #[tokio::test]
    async fn wrong_token_delay_is_skipped_when_zero_and_401_closes_the_connection() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let start = Instant::now();
        let resp = send_ok(
            addr,
            b"GET /arca/v1/objects?kind=blob HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        .await;
        assert_eq!(resp.status, 401);
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(
            resp.headers.get("connection").map(String::as_str),
            Some("close")
        );
    }
}
