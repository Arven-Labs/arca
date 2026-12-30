//! Admissão e fluxo por requisição do `arca-gateway` (fatia 3c).

use crate::account::AccountLabel;
use crate::config::Cidr;
use crate::http::{self, Answer, BodyError, HeadOutcome, RequestHead, MAX_TARGET_BYTES};
use crate::ledger::Ledger;
use crate::store::QuotaStore;
use crate::token::{Recusa, Verifier};
use arca_core::object::ObjectId;
use arca_core::s3::S3Store;
use arca_core::server;
use arca_core::store::{BlobStore, StoreError};
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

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
            retry_after_secs: http::DEFAULT_RETRY_AFTER_SECS,
            min_upload_rate: http::MIN_UPLOAD_RATE,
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

struct AuthEntry {
    attempts: u32,
    window_start: Instant,
    blocked_until: Option<Instant>,
}

#[derive(Clone)]
struct AuthLimiter {
    rule: AttemptRule,
    entries: Arc<Mutex<HashMap<IpAddr, AuthEntry>>>,
}

impl AuthLimiter {
    fn new(rule: AttemptRule) -> AuthLimiter {
        AuthLimiter {
            rule,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn reserve(&self, ip: IpAddr) -> Option<AuthTicket> {
        let now = Instant::now();
        let bucket = ip_bucket(ip);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries.len() > 1024 {
            let window = self.rule.window;
            entries.retain(|_, entry| {
                entry.blocked_until.is_some_and(|until| until > now)
                    || now.duration_since(entry.window_start) < window
            });
        }
        let entry = entries.entry(bucket).or_insert(AuthEntry {
            attempts: 0,
            window_start: now,
            blocked_until: None,
        });
        match entry.blocked_until {
            Some(until) if until > now => return None,
            Some(_) => {
                *entry = AuthEntry {
                    attempts: 0,
                    window_start: now,
                    blocked_until: None,
                };
            }
            None => {}
        }
        if now.duration_since(entry.window_start) >= self.rule.window {
            *entry = AuthEntry {
                attempts: 0,
                window_start: now,
                blocked_until: None,
            };
        }
        if entry.attempts >= self.rule.max_attempts {
            entry.blocked_until = Some(now + self.rule.lockout);
            return None;
        }
        entry.attempts += 1;
        Some(AuthTicket {
            limiter: self.clone(),
            bucket,
        })
    }

    fn forgive(&self, bucket: IpAddr) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&bucket) {
            entry.attempts = entry.attempts.saturating_sub(1);
        }
    }
}

struct AuthTicket {
    limiter: AuthLimiter,
    bucket: IpAddr,
}

impl AuthTicket {
    fn release(self) {
        self.limiter.forgive(self.bucket);
    }
}

struct AccountEntry {
    count: u32,
    window_start: Instant,
}

#[derive(Clone)]
struct AccountLimiter {
    rule: AccountRule,
    entries: Arc<Mutex<HashMap<AccountLabel, AccountEntry>>>,
}

impl AccountLimiter {
    fn new(rule: AccountRule) -> AccountLimiter {
        AccountLimiter {
            rule,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Conta mais um pedido se ainda houver espaço; `Err`: quanto falta para a janela virar.
    fn try_request(&self, label: &AccountLabel) -> Result<(), Duration> {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries.len() > 1024 {
            let window = self.rule.window;
            entries.retain(|_, entry| now.duration_since(entry.window_start) < window);
        }
        let entry = entries.entry(label.clone()).or_insert(AccountEntry {
            count: 0,
            window_start: now,
        });
        if now.duration_since(entry.window_start) >= self.rule.window {
            *entry = AccountEntry {
                count: 0,
                window_start: now,
            };
        }
        if entry.count >= self.rule.max_requests {
            return Err(self
                .rule
                .window
                .checked_sub(now.duration_since(entry.window_start))
                .unwrap_or(Duration::ZERO));
        }
        entry.count += 1;
        Ok(())
    }
}

/// IPv4-mapped IPv6 vira IPv4; um IPv6 é agrupado pelo /64 (como no Warden): um cliente
/// controla o /64 inteiro, então contar por endereço dar-lhe-ia um contador novo a cada palpite.
fn ip_bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let bits = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(bits))
        }
        v4 => v4,
    }
}

/// Fábrica de store por conta: o host pede um store já escopado ao rótulo e nunca reusa o de
/// outra conta. No binário, `with_prefix`; nos testes, um fake por rótulo.
pub trait StoreFactory: Send + Sync + 'static {
    type Store: BlobStore + Send + Sync + 'static;
    fn for_account(&self, label: &AccountLabel) -> Result<Self::Store, StoreError>;
}

/// Fábrica do binário: um `S3Store::with_prefix` por conta sobre o mesmo bucket base.
pub struct S3Factory {
    base: S3Store,
}

impl S3Factory {
    pub fn new(base: S3Store) -> S3Factory {
        S3Factory { base }
    }
}

impl StoreFactory for S3Factory {
    type Store = S3Store;
    fn for_account(&self, label: &AccountLabel) -> Result<S3Store, StoreError> {
        self.base
            .clone()
            .with_prefix(label.as_str())
            .map_err(|_| StoreError::Unavailable(io::ErrorKind::Other))
    }
}

struct Served {
    answer: Answer,
    #[allow(dead_code)]
    _permits: Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
    /// Tamanho do corpo recusado a descartar depois de responder; 0: fecha sem drenar.
    discard: u64,
}

impl Served {
    fn new(answer: Answer) -> Served {
        Served {
            answer,
            _permits: None,
            discard: 0,
        }
    }

    fn text(status: u16, message: &'static str) -> Served {
        Served::new(Answer::text(status, message))
    }
}

pub struct Gateway<F: StoreFactory> {
    verifier: Verifier,
    ledger: Ledger,
    factory: Arc<F>,
    trusted_proxies: Vec<Cidr>,
    limits: Limits,
    clock: Arc<ClockFn>,
    logger: Arc<LoggerFn>,
    global: Arc<Semaphore>,
    accounts: Arc<Mutex<HashMap<AccountLabel, Weak<Semaphore>>>>,
    connections: Arc<Semaphore>,
    auth_limiter: AuthLimiter,
    account_limiter: AccountLimiter,
}

impl<F: StoreFactory> fmt::Debug for Gateway<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway").finish_non_exhaustive()
    }
}

impl<F: StoreFactory> Gateway<F> {
    pub fn new(
        verifier: Verifier,
        ledger: Ledger,
        factory: F,
        trusted_proxies: Vec<Cidr>,
    ) -> Gateway<F> {
        let limits = Limits::default();
        Gateway {
            verifier,
            ledger,
            factory: Arc::new(factory),
            trusted_proxies,
            auth_limiter: AuthLimiter::new(limits.auth_attempts),
            account_limiter: AccountLimiter::new(limits.account_requests),
            global: Arc::new(Semaphore::new(limits.max_concurrent_requests)),
            accounts: Arc::new(Mutex::new(HashMap::new())),
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            clock: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            }),
            logger: Arc::new(|line: &str| eprintln!("{line}")),
            limits,
        }
    }

    pub fn with_limits(mut self, limits: Limits) -> Gateway<F> {
        self.auth_limiter = AuthLimiter::new(limits.auth_attempts);
        self.account_limiter = AccountLimiter::new(limits.account_requests);
        self.global = Arc::new(Semaphore::new(limits.max_concurrent_requests));
        self.accounts = Arc::new(Mutex::new(HashMap::new()));
        self.connections = Arc::new(Semaphore::new(limits.max_connections));
        self.limits = limits;
        self
    }

    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Gateway<F> {
        self.clock = Arc::new(clock);
        self
    }

    pub fn with_logger(mut self, logger: impl Fn(&str) + Send + Sync + 'static) -> Gateway<F> {
        self.logger = Arc::new(logger);
        self
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub async fn reconcile_startup(&self) -> Result<(), StartupError> {
        let labels = self
            .ledger
            .pending_labels()
            .map_err(|_| StartupError::Ledger)?;
        for label in labels {
            let store = self
                .factory
                .for_account(&label)
                .map_err(|_| StartupError::Storage)?;
            let report = self
                .ledger
                .reconcile(&label, &store)
                .await
                .map_err(|_| StartupError::Storage)?;
            (self.logger)(&format!(
                "arca-gateway: reconciled {} confirmed={} released={}",
                label.as_str(),
                report.confirmed,
                report.released
            ));
        }
        Ok(())
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue
                }
                Err(error) => return Err(error),
            };
            let Ok(permit) = self.connections.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let _ = stream.set_nodelay(true);
            let gateway = Arc::clone(&self);
            let peer_ip = Some(peer.ip());
            drop(tokio::spawn(async move {
                gateway.handle_connection(stream, peer_ip).await;
                drop(permit);
            }));
        }
    }

    async fn handle_connection<S>(self: Arc<Self>, mut stream: S, peer: Option<IpAddr>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let head = match http::read_head(&mut stream, self.limits.head_timeout).await {
            HeadOutcome::Complete(head) => head,
            HeadOutcome::TooLarge => {
                let answer = Answer::text(431, "the request head is too large");
                let _ =
                    http::write_response(&mut stream, false, &answer, self.limits.io_idle_timeout)
                        .await;
                return;
            }
            HeadOutcome::Malformed => {
                let answer = Answer::text(400, "malformed request");
                let _ =
                    http::write_response(&mut stream, false, &answer, self.limits.io_idle_timeout)
                        .await;
                return;
            }
            HeadOutcome::TimedOut => {
                let answer = Answer::text(408, "the request head timed out");
                let _ =
                    http::write_response(&mut stream, false, &answer, self.limits.io_idle_timeout)
                        .await;
                return;
            }
            HeadOutcome::Closed => return,
        };
        let head_only = head.method == "HEAD";
        let served = self.process(&mut stream, &head, peer).await;
        let written = http::write_response(
            &mut stream,
            head_only,
            &served.answer,
            self.limits.io_idle_timeout,
        )
        .await;
        if written.is_ok() && served.discard > 0 {
            http::discard_body(
                &mut stream,
                &head,
                served.discard,
                self.limits.io_idle_timeout,
                self.limits.min_upload_rate,
                http::DISCARD_MAX_TOTAL,
            )
            .await;
        }
        drop(served);
    }

    async fn process<A: AsyncRead + Unpin>(
        &self,
        stream: &mut A,
        head: &RequestHead,
        peer: Option<IpAddr>,
    ) -> Served {
        let method = head.method.as_str();
        let target = head.target.as_str();
        if target.len() > MAX_TARGET_BYTES {
            return Served::text(414, "the target is too long");
        }

        let client_ip = self.client_ip(head, peer);
        let Some(ticket) = self.auth_limiter.reserve(client_ip) else {
            return Served::new(
                Answer::text(429, "too many failed attempts at once")
                    .with_retry_after(http::retry_after_seconds(self.limits.auth_attempts.lockout)),
            );
        };
        let Some(token) = bearer_token(head) else {
            self.log_auth_refused(None);
            self.delay_401().await;
            return Served::text(401, "missing or invalid token");
        };
        let (account, verdict) = self.verifier.verify_claiming(token, (self.clock)());
        if let Some(account) = &account {
            let label = AccountLabel::of(account);
            if let Err(wait) = self.account_limiter.try_request(&label) {
                if verdict.is_ok() {
                    // Token autêntico acima do limite da própria conta não é palpite de chave:
                    // não consome tentativa do IP (que atrás do proxy é o proxy inteiro).
                    ticket.release();
                }
                let mut served = Served::new(
                    Answer::text(429, "this account is sending requests too fast")
                        .with_retry_after(http::retry_after_seconds(wait)),
                );
                if let Ok(entitlement) = &verdict {
                    if entitlement.exp > (self.clock)() {
                        // Token de leitura não ocupa vaga: não limitaria o descarte e poderia tirar
                        // vaga de leituras da própria conta e de outras (P-58).
                        if entitlement.scope.can_write() {
                            self.discard_refused_upload(&mut served, &label, head);
                        } else {
                            self.discard_without_permits(&mut served, head);
                        }
                    }
                }
                return served;
            }
        }
        let entitlement = match verdict {
            Ok(entitlement) => {
                ticket.release();
                entitlement
            }
            Err(recusa) => {
                self.log_auth_refused(Some(&recusa));
                self.delay_401().await;
                return Served::text(401, "invalid token");
            }
        };

        if method == "PUT" && !entitlement.scope.can_write() {
            let mut served = Served::text(403, "this token cannot write");
            if entitlement.exp > (self.clock)() {
                self.discard_without_permits(&mut served, head);
            }
            return served;
        }
        let label = AccountLabel::of(&entitlement.account_id);
        let Some(global_permit) = self.global.clone().try_acquire_owned().ok() else {
            let mut served = Served::new(
                Answer::text(503, "too many requests at once")
                    .with_retry_after(self.limits.retry_after_secs),
            );
            if entitlement.scope.can_write() && entitlement.exp > (self.clock)() {
                self.discard_without_permits(&mut served, head);
            }
            return served;
        };
        let account_semaphore = self.account_semaphore(&label);
        let Some(account_permit) = account_semaphore.try_acquire_owned().ok() else {
            drop(global_permit);
            let mut served = Served::new(
                Answer::text(503, "too many requests at once")
                    .with_retry_after(self.limits.retry_after_secs),
            );
            if entitlement.scope.can_write() && entitlement.exp > (self.clock)() {
                self.discard_without_permits(&mut served, head);
            }
            return served;
        };
        let mut served = Served {
            answer: Answer::text(500, "the request failed"),
            _permits: Some((global_permit, account_permit)),
            discard: 0,
        };

        if entitlement.exp <= (self.clock)() {
            served._permits = None;
            self.log_auth_refused(Some(&Recusa::Expired));
            self.delay_401().await;
            served.answer = Answer::text(401, "token has expired");
            return served;
        }

        if head.headers_named("transfer-encoding").next().is_some() {
            served.answer = Answer::text(400, "Transfer-Encoding is not supported");
            return served;
        }
        if head.headers_named("content-length").count() > 1 {
            served.answer = Answer::text(400, "duplicate Content-Length");
            return served;
        }
        if matches!(method, "GET" | "HEAD") && has_body(head) {
            served.answer = Answer::text(400, "this call takes no body");
            return served;
        }

        let limit = server::body_limit(method, target);
        if limit > 0 {
            let length = match declared_length(head) {
                Ok(length) => length,
                Err(answer) => {
                    served.answer = answer;
                    return served;
                }
            };
            if method == "PUT" {
                let Some(id) = put_object_id(target) else {
                    served.answer = Answer::text(400, "bad object id");
                    return served;
                };
                let precheck = self.precheck(&label, &id, length, entitlement.cota).await;
                if let Err(error) = precheck {
                    self.discard_on_store_refusal(&mut served, head, &error);
                    served.answer = store_error_answer(error, self.limits.retry_after_secs);
                    return served;
                }
                if length > limit {
                    served.answer = Answer::text(413, "object too large");
                    return served;
                }
            } else if length > limit {
                // Lote de manifests (`POST /arca/v1/manifests/batch`, ADR 0020): leitura, sem
                // cota nem reserva; o corpo pequeno tem o mesmo teto declarado do `server`.
                served.answer = Answer::text(413, "batch too large");
                return served;
            }
            let body = match http::read_body(
                stream,
                head,
                length,
                self.limits.io_idle_timeout,
                self.limits.min_upload_rate,
            )
            .await
            {
                Ok(body) => body,
                Err(BodyError::TooSlow) => {
                    served.answer = Answer::text(408, "the body is arriving too slowly");
                    return served;
                }
                Err(BodyError::Closed) => {
                    served.answer =
                        Answer::text(400, "the connection closed before the whole body arrived");
                    return served;
                }
                Err(BodyError::Unavailable) => {
                    served.answer = Answer::text(503, "storage unavailable")
                        .with_retry_after(self.limits.retry_after_secs);
                    return served;
                }
            };
            let store = match self.store_for(&label, entitlement.cota) {
                Ok(store) => store,
                Err(error) => {
                    // O corpo já foi lido: não há o que drenar.
                    served.answer = store_error_answer(error, self.limits.retry_after_secs);
                    return served;
                }
            };
            served.answer = run_handle(
                store,
                method.to_string(),
                target.to_string(),
                body,
                self.limits.retry_after_secs,
            )
            .await;
            return served;
        }

        let store = match self.store_for(&label, entitlement.cota) {
            Ok(store) => store,
            Err(error) => {
                served.answer = store_error_answer(error, self.limits.retry_after_secs);
                return served;
            }
        };
        served.answer = run_handle(
            store,
            method.to_string(),
            target.to_string(),
            Vec::new(),
            self.limits.retry_after_secs,
        )
        .await;
        served
    }

    fn store_for(
        &self,
        label: &AccountLabel,
        cota: u64,
    ) -> Result<QuotaStore<F::Store>, StoreError> {
        let inner = self.factory.for_account(label)?;
        Ok(QuotaStore::new(
            self.ledger.clone(),
            label.clone(),
            cota,
            inner,
        ))
    }

    async fn precheck(
        &self,
        label: &AccountLabel,
        id: &ObjectId,
        length: u64,
        cota: u64,
    ) -> Result<(), StoreError> {
        let store = self.store_for(label, cota)?;
        let id = *id;
        match tokio::task::spawn_blocking(move || store.check(&id, length)).await {
            Ok(result) => result,
            Err(_) => Err(StoreError::Unavailable(io::ErrorKind::Other)),
        }
    }

    /// Envio com token de escrita recusado pelo limite de pedidos da própria conta: marca o
    /// corpo para descarte, senão o cliente que ainda envia não lê o `429` (P-53). Segura as
    /// mesmas vagas de um envio aceito se as duas estiverem livres; sem vaga livre, marca sem
    /// segurar (o descarte fica no teto de conexões e no prazo total). Sem corpo plausível,
    /// fecha sem drenar.
    fn discard_refused_upload(
        &self,
        served: &mut Served,
        label: &AccountLabel,
        head: &RequestHead,
    ) {
        let Some(length) = discardable_upload_length(head) else {
            return;
        };
        let permits = self
            .global
            .clone()
            .try_acquire_owned()
            .ok()
            .and_then(|global| {
                self.account_semaphore(label)
                    .try_acquire_owned()
                    .ok()
                    .map(|account| (global, account))
            });
        if let Some(permits) = permits {
            served._permits = Some(permits);
        }
        served.discard = length;
    }

    /// Recusa da pré-checagem, antes de ler o corpo e já com as vagas do pedido nas mãos:
    /// `503`/`507`/`410` marcam o corpo para descarte para a resposta não se perder.
    fn discard_on_store_refusal(
        &self,
        served: &mut Served,
        head: &RequestHead,
        error: &StoreError,
    ) {
        if matches!(
            error,
            StoreError::QuotaExceeded | StoreError::Unavailable(_) | StoreError::AccountGone
        ) {
            debug_assert!(
                served._permits.is_some(),
                "a pré-checagem roda com as vagas do pedido"
            );
            self.discard_without_permits(served, head);
        }
    }

    /// Marca o descarte sem adquirir nem soltar vaga: usado no `503` de vagas (não pode
    /// readquirir uma vaga recém-liberada), na pré-checagem, que já segura as vagas do pedido,
    /// e nas recusas do token de leitura (`403` e `429`, P-58).
    fn discard_without_permits(&self, served: &mut Served, head: &RequestHead) {
        if let Some(length) = discardable_upload_length(head) {
            served.discard = length;
        }
    }

    fn account_semaphore(&self, label: &AccountLabel) -> Arc<Semaphore> {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accounts.len() > 1024 {
            accounts.retain(|_, weak| weak.strong_count() > 0);
        }
        if let Some(semaphore) = accounts.get(label).and_then(Weak::upgrade) {
            return semaphore;
        }
        let semaphore = Arc::new(Semaphore::new(self.limits.max_per_account));
        accounts.insert(label.clone(), Arc::downgrade(&semaphore));
        semaphore
    }

    fn client_ip(&self, head: &RequestHead, peer: Option<IpAddr>) -> IpAddr {
        let socket_ip = peer.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        if !self
            .trusted_proxies
            .iter()
            .any(|cidr| cidr.contains(socket_ip))
        {
            return socket_ip;
        }
        let mut headers = head.headers_named("x-forwarded-for");
        let Some(first) = headers.next() else {
            return socket_ip;
        };
        if headers.next().is_some() {
            return socket_ip;
        }
        let Ok(value) = std::str::from_utf8(&first.value) else {
            return socket_ip;
        };
        // Da direita para a esquerda: o primeiro endereço fora dos proxies confiáveis é o
        // cliente. Lixo à esquerda dele (inclusive um XFF forjado antes de o proxy acrescentar
        // o dele) não pode jogar a requisição no bucket do proxy.
        for part in value.split(',').rev() {
            match part.trim().parse::<IpAddr>() {
                Ok(ip) => {
                    if !self.trusted_proxies.iter().any(|cidr| cidr.contains(ip)) {
                        return ip;
                    }
                }
                Err(_) => return socket_ip,
            }
        }
        socket_ip
    }

    fn log_auth_refused(&self, recusa: Option<&Recusa>) {
        let line = match recusa {
            Some(recusa) => format!("arca-gateway: auth refused: {recusa}"),
            None => "arca-gateway: auth refused: missing or invalid token".to_string(),
        };
        (self.logger)(&line);
    }

    async fn delay_401(&self) {
        if !self.limits.wrong_token_delay.is_zero() {
            tokio::time::sleep(self.limits.wrong_token_delay).await;
        }
    }
}

fn bearer_token(head: &RequestHead) -> Option<&str> {
    let mut headers = head.headers_named("authorization");
    let header = headers.next()?;
    if headers.next().is_some() {
        return None;
    }
    let value = std::str::from_utf8(&header.value).ok()?;
    let (scheme, rest) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return None;
    }
    Some(token)
}

fn has_body(head: &RequestHead) -> bool {
    head.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("content-length")
            && match std::str::from_utf8(&h.value) {
                Ok(value) => value.trim() != "0",
                Err(_) => true,
            }
    })
}

/// Tamanho do corpo que vale descartar numa recusa: `PUT` de objeto ou lote de manifests, sem
/// `Transfer-Encoding`, um `Content-Length` numérico e `0 < length <=` teto da rota.
fn discardable_upload_length(head: &RequestHead) -> Option<u64> {
    let limit = server::body_limit(&head.method, &head.target);
    if head.headers_named("transfer-encoding").next().is_some()
        || head.headers_named("content-length").count() > 1
    {
        return None;
    }
    let length = declared_length(head).ok()?;
    (length > 0 && length <= limit).then_some(length)
}

fn declared_length(head: &RequestHead) -> Result<u64, Answer> {
    let Some(header) = head.headers_named("content-length").next() else {
        return Err(Answer::text(411, "Content-Length is required"));
    };
    let Ok(text) = std::str::from_utf8(&header.value) else {
        return Err(Answer::text(400, "Content-Length is not a number"));
    };
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Answer::text(400, "Content-Length is not a number"));
    }
    text.parse::<u64>()
        .map_err(|_| Answer::text(400, "Content-Length is not a number"))
}

fn put_object_id(target: &str) -> Option<ObjectId> {
    target.strip_prefix("/arca/v1/objects/")?.parse().ok()
}

fn store_error_answer(error: StoreError, retry_after_secs: u64) -> Answer {
    match error {
        StoreError::QuotaExceeded => {
            Answer::text(507, "quota exceeded").with_retry_after(retry_after_secs)
        }
        StoreError::Unavailable(_) => {
            Answer::text(503, "storage unavailable").with_retry_after(retry_after_secs)
        }
        StoreError::Corrupt | StoreError::IdMismatch => Answer::text(500, "storage inconsistent"),
        StoreError::AccountGone => Answer::text(410, server::ACCOUNT_GONE_BODY),
    }
}

async fn run_handle<S: BlobStore + Send + Sync + 'static>(
    store: QuotaStore<S>,
    method: String,
    target: String,
    body: Vec<u8>,
    retry_after_secs: u64,
) -> Answer {
    let handle = tokio::runtime::Handle::current();
    let worked = tokio::task::spawn_blocking(move || {
        handle.block_on(server::handle(&store, &method, &target, &body))
    })
    .await;
    match worked {
        Ok(reply) => Answer::from_reply_with_retry(reply, retry_after_secs),
        Err(_) => Answer::text(500, "the request failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{AccountId, AccountLabel};
    use crate::http::MIN_UPLOAD_RATE;
    use crate::ledger::{Ledger, Reserve};
    use crate::testutil::{label_a, label_b, obj, TempDir, SUB_A, SUB_B};
    use crate::token::{Verifier, TOKEN_TYP};
    use arca_core::object::{ObjectId, ObjectKind};
    use arca_core::s3::S3Config;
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
    use zeroize::Zeroizing;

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
                .filter(|key| key.0 == *label)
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
                .filter(|key| key.0 == self.label && key.1.kind == kind)
                .map(|key| key.1)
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
    struct TestFactory {
        backend: FakeBackend,
    }

    impl StoreFactory for TestFactory {
        type Store = ScopedFake;
        fn for_account(&self, label: &AccountLabel) -> Result<ScopedFake, StoreError> {
            self.backend
                .state
                .lock()
                .unwrap()
                .labels
                .push(label.clone());
            Ok(ScopedFake {
                backend: self.backend.clone(),
                label: label.clone(),
            })
        }
    }

    struct Setup {
        #[allow(dead_code)]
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

        fn gateway(&self, limits: Limits, proxies: Vec<Cidr>) -> Arc<Gateway<TestFactory>> {
            let clock = self.clock.clone();
            let logs = self.logs.clone();
            let factory = TestFactory {
                backend: self.backend.clone(),
            };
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

    async fn serve<F: StoreFactory>(gateway: Arc<Gateway<F>>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(tokio::spawn(async move {
            let _ = gateway.serve(listener).await;
        }));
        addr
    }

    fn real_s3_base() -> Option<S3Store> {
        let var = |key: &str| std::env::var(key).ok();
        let config = (|| {
            Some(S3Config {
                endpoint: var("ARCA_S3_TEST_ENDPOINT")?,
                region: var("ARCA_S3_TEST_REGION").unwrap_or_else(|| "garage".to_string()),
                bucket: var("ARCA_S3_TEST_BUCKET")?,
                access_key_id: var("ARCA_S3_TEST_KEY")?,
                secret_access_key: Zeroizing::new(var("ARCA_S3_TEST_SECRET")?),
                allow_http: true,
                consistent_list: false,
            })
        })();
        // o job `s3-garage` exige o servidor: sem as variáveis o teste falha, não passa vazio
        assert!(
            config.is_some() || std::env::var_os("ARCA_S3_TEST_REQUIRED").is_none(),
            "ARCA_S3_TEST_REQUIRED está definida mas faltam variáveis ARCA_S3_TEST_*"
        );
        Some(S3Store::new(&config?).unwrap())
    }

    fn unique_sub() -> String {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).unwrap();
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let mut hex = String::with_capacity(32);
        for byte in bytes {
            hex.push_str(&format!("{byte:02x}"));
        }
        let mut sub = String::with_capacity(36);
        sub.push_str(&hex[..8]);
        sub.push('-');
        sub.push_str(&hex[8..12]);
        sub.push('-');
        sub.push_str(&hex[12..16]);
        sub.push('-');
        sub.push_str(&hex[16..20]);
        sub.push('-');
        sub.push_str(&hex[20..]);
        sub
    }

    fn label_for_sub(sub: &str) -> AccountLabel {
        AccountLabel::of(&AccountId::parse(sub).unwrap())
    }

    fn url(id: &ObjectId) -> String {
        format!("/arca/v1/objects/{id}")
    }

    fn id_hex(id: &ObjectId) -> String {
        id.to_string().split_once('/').unwrap().1.to_string()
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

    async fn read_response<S: tokio::io::AsyncRead + Unpin>(
        stream: &mut S,
    ) -> Result<Response, String> {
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
        let mut setup = Setup::new();
        let (id_a, _) = obj(ObjectKind::Blob, b"presente");
        let (id_b, _) = obj(ObjectKind::Blob, b"ausente");
        let la = label_a();
        let lb = label_b();
        // Linhas pendentes vêm de uma instância anterior (o reinício é a subida).
        {
            let seed = Ledger::open(setup._dir.path().join("ledger.sqlite")).unwrap();
            assert!(matches!(
                seed.reserve(&la, &id_a, 4096, 1_000_000).unwrap(),
                Reserve::Reserved(_)
            ));
            assert!(matches!(
                seed.reserve(&lb, &id_b, 4096, 1_000_000).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        setup.ledger = Ledger::open(setup._dir.path().join("ledger.sqlite")).unwrap();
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
        let mut setup = Setup::new();
        let (id, _) = obj(ObjectKind::Blob, b"x");
        let la = label_a();
        {
            let seed = Ledger::open(setup._dir.path().join("ledger.sqlite")).unwrap();
            assert!(matches!(
                seed.reserve(&la, &id, 4096, 1_000_000).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        setup.ledger = Ledger::open(setup._dir.path().join("ledger.sqlite")).unwrap();
        setup.backend.put_object(&la, &id, b"x");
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
    async fn batch_route_serves_manifests_with_read_token_and_no_quota() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        let (b, b_bytes) = obj(ObjectKind::Manifest, b"b");
        setup.backend.put_object(&label_a(), &a, &a_bytes);
        setup.backend.put_object(&label_a(), &b, &b_bytes);
        let ro = ro_token(SUB_A, 0);
        let payload = serde_json::json!({ "ids": [id_hex(&b), id_hex(&a)] }).to_string();
        let resp = send_ok(
            addr,
            &request(
                "POST",
                "/arca/v1/manifests/batch",
                Some(&ro),
                payload.as_bytes(),
            ),
        )
        .await;
        assert_eq!(
            resp.status,
            200,
            "{:?}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(
            resp.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        let json: Value = serde_json::from_slice(&resp.body).unwrap();
        let results = json["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["id"], id_hex(&b));
        assert_eq!(unhex(results[0]["hex"].as_str().unwrap()), b_bytes);
        assert_eq!(results[1]["id"], id_hex(&a));
        assert_eq!(unhex(results[1]["hex"].as_str().unwrap()), a_bytes);
        assert_eq!(setup.backend.puts(), 0);
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (0, 0));

        // Token de escrita com cota zero também lê o lote sem reservar cota.
        let rw_zero = rw_token(SUB_A, 0);
        let with_rw = send_ok(
            addr,
            &request(
                "POST",
                "/arca/v1/manifests/batch",
                Some(&rw_zero),
                payload.as_bytes(),
            ),
        )
        .await;
        assert_eq!(with_rw.status, 200);
        assert_eq!(setup.ledger.usage_for_test(&label_a()).unwrap(), (0, 0));

        // Leitura não consulta o tombstone (como o GET): conta em exclusão ainda lê pelo lote.
        setup.ledger.mark_purging(&label_a()).unwrap();
        let gone_but_reads = send_ok(
            addr,
            &request(
                "POST",
                "/arca/v1/manifests/batch",
                Some(&ro),
                payload.as_bytes(),
            ),
        )
        .await;
        assert_eq!(gone_but_reads.status, 200);
    }

    #[tokio::test]
    async fn batch_route_checks_framing_size_and_method() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let ro = ro_token(SUB_A, 0);
        let no_length = format!(
            "POST /arca/v1/manifests/batch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ro}\r\n\r\n"
        );
        assert_eq!(send_ok(addr, no_length.as_bytes()).await.status, 411);
        let oversized = format!(
            "POST /arca/v1/manifests/batch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ro}\r\nContent-Length: {}\r\n\r\n",
            arca_core::server::MAX_BATCH_REQUEST_BYTES + 1
        );
        assert_eq!(send_ok(addr, oversized.as_bytes()).await.status, 413);
        let empty = format!(
            "POST /arca/v1/manifests/batch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ro}\r\nContent-Length: 0\r\n\r\n"
        );
        assert_eq!(send_ok(addr, empty.as_bytes()).await.status, 400);
        let wrong_method =
            format!("GET /arca/v1/manifests/batch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ro}\r\n\r\n");
        assert_eq!(send_ok(addr, wrong_method.as_bytes()).await.status, 405);

        let id = "0".repeat(64);
        let base = serde_json::json!({ "ids": [id] }).to_string();
        let mut exact = base[..base.len() - 1].to_string();
        exact.push_str(
            &" ".repeat(arca_core::server::MAX_BATCH_REQUEST_BYTES as usize - base.len()),
        );
        exact.push('}');
        assert_eq!(
            exact.len(),
            arca_core::server::MAX_BATCH_REQUEST_BYTES as usize
        );
        let at_cap = send_ok(
            addr,
            &request(
                "POST",
                "/arca/v1/manifests/batch",
                Some(&ro),
                exact.as_bytes(),
            ),
        )
        .await;
        assert_eq!(
            at_cap.status,
            200,
            "{:?}",
            String::from_utf8_lossy(&at_cap.body)
        );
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
    async fn real_s3_gateway_put_get_head_list_and_isolation_against_garage() {
        let Some(base) = real_s3_base() else {
            return;
        };
        let setup = Setup::new();
        let clock = setup.clock.clone();
        let logs = setup.logs.clone();
        let gateway = Arc::new(
            Gateway::new(
                verifier(),
                setup.ledger.clone(),
                S3Factory::new(base),
                vec![],
            )
            .with_limits(test_limits())
            .with_clock(move || clock.load(Ordering::SeqCst))
            .with_logger(move |line: &str| logs.lock().unwrap().push(line.to_string())),
        );
        let addr = serve(gateway).await;
        let sub_a = unique_sub();
        let sub_b = unique_sub();
        let rw_a = rw_token(&sub_a, 1_000_000);
        let rw_b = rw_token(&sub_b, 1_000_000);
        let ro_a = token_for(&sub_a, "backup:ro", 0, NOW + 1800);
        let (id, body) = obj(ObjectKind::Blob, format!("{sub_a}-conteudo").as_bytes());
        let label_a = label_for_sub(&sub_a);

        assert_eq!(
            send_ok(addr, &request("PUT", &url(&id), Some(&rw_a), &body))
                .await
                .status,
            204
        );
        assert_eq!(
            setup
                .ledger
                .state_for_test(&label_a, &id)
                .unwrap()
                .as_deref(),
            Some("committed")
        );
        assert_eq!(setup.ledger.usage_for_test(&label_a).unwrap(), (4096, 1));

        let got = send_ok(addr, &request("GET", &url(&id), Some(&rw_a), &[])).await;
        assert_eq!(got.status, 200);
        assert_eq!(got.body, body);
        assert_eq!(
            send_ok(addr, &request("HEAD", &url(&id), Some(&rw_a), &[]))
                .await
                .status,
            200
        );
        let list = send_ok(
            addr,
            &request("GET", "/arca/v1/objects?kind=blob", Some(&rw_a), &[]),
        )
        .await;
        assert_eq!(list.status, 200);
        let json: Value = serde_json::from_slice(&list.body).unwrap();
        let ids = json["ids"].as_array().unwrap();
        let expected_hex: String = id.hash.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].as_str(), Some(expected_hex.as_str()));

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
        let json_b: Value = serde_json::from_slice(&list_b.body).unwrap();
        assert!(json_b["ids"].as_array().unwrap().is_empty());

        let (id_denied, body_denied) = obj(ObjectKind::Blob, format!("{sub_a}-negado").as_bytes());
        assert_eq!(
            send_ok(
                addr,
                &request("PUT", &url(&id_denied), Some(&ro_a), &body_denied)
            )
            .await
            .status,
            403
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(&ro_a), &[]))
                .await
                .status,
            200
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id_denied), Some(&rw_a), &[]))
                .await
                .status,
            404
        );

        let rw_zero = rw_token(&sub_a, 0);
        assert_eq!(
            send_ok(
                addr,
                &request("PUT", &url(&id_denied), Some(&rw_zero), &body_denied)
            )
            .await
            .status,
            507
        );
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id_denied), Some(&rw_a), &[]))
                .await
                .status,
            404
        );
        assert_eq!(setup.ledger.usage_for_test(&label_a).unwrap(), (4096, 1));
        assert_eq!(
            setup.ledger.state_for_test(&label_a, &id_denied).unwrap(),
            None
        );

        let marker = "TOKEN-SECRETO-NAO-LOGAR";
        assert_eq!(
            send_ok(addr, &request("GET", &url(&id), Some(marker), &[]))
                .await
                .status,
            401
        );
        let logs = setup.logs.lock().unwrap().join("\n");
        assert!(!logs.is_empty(), "esperava log de recusa de auth");
        for (index, forbidden) in [
            marker,
            sub_a.as_str(),
            sub_b.as_str(),
            rw_a.as_str(),
            rw_b.as_str(),
            ro_a.as_str(),
            rw_zero.as_str(),
            "Authorization",
            "Bearer",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(!logs.contains(forbidden), "log vazou o caso {index}");
        }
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
        let resp = send_ok(addr, dup.as_bytes()).await;
        assert_eq!(resp.status, 400);
        assert_eq!(
            String::from_utf8(resp.body).unwrap(),
            "duplicate Content-Length"
        );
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
    async fn tombstoned_account_put_is_410_after_framing_and_before_quota_and_size() {
        let setup = Setup::new();
        let gateway = setup.gateway(test_limits(), vec![]);
        let addr = serve(gateway).await;
        let la = label_a();
        let lb = label_b();
        setup.ledger.mark_purging(&la).unwrap();
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        let rw_a = rw_token(SUB_A, 1_000_000);
        let ro_a = ro_token(SUB_A, 1_000_000);
        let rw_zero = rw_token(SUB_A, 0);

        let resp = send_ok(addr, &request("PUT", &url(&id), Some(&rw_a), &bytes)).await;
        assert_eq!(resp.status, 410);
        assert_eq!(resp.body.as_slice(), b"account gone");
        assert!(!resp.headers.contains_key("retry-after"));
        assert_eq!(
            resp.headers.get("connection").map(String::as_str),
            Some("close")
        );

        let resp = send_ok(addr, &request("PUT", &url(&id), Some(&ro_a), &bytes)).await;
        assert_eq!(resp.status, 403);

        let no_len = format!(
            "PUT {} HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {rw_a}\r\n\r\n",
            url(&id)
        );
        assert_eq!(send_ok(addr, no_len.as_bytes()).await.status, 411);
        let bad = request("PUT", "/arca/v1/objects/blob/nothex", Some(&rw_a), b"x");
        assert_eq!(send_ok(addr, &bad).await.status, 400);

        let oversized = arca_core::server::MAX_MANIFEST_OBJECT_BYTES + 1;
        let head = format!(
            "PUT /arca/v1/objects/manifest/{} HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {rw_zero}\r\nContent-Length: {oversized}\r\n\r\n",
            "a".repeat(64)
        );
        let resp = send_ok(addr, head.as_bytes()).await;
        assert_eq!(resp.status, 410);
        assert!(!resp.headers.contains_key("retry-after"));

        let get = send_ok(addr, &request("GET", &url(&id), Some(&rw_a), &[])).await;
        assert_eq!(get.status, 404);
        let head = send_ok(addr, &request("HEAD", &url(&id), Some(&rw_a), &[])).await;
        assert_eq!(head.status, 404);
        let list = send_ok(
            addr,
            &request("GET", "/arca/v1/objects?kind=blob", Some(&rw_a), &[]),
        )
        .await;
        assert_eq!(list.status, 200);

        let (id_b, bytes_b) = obj(ObjectKind::Blob, b"b");
        let rw_b = rw_token(SUB_B, 1_000_000);
        let resp = send_ok(addr, &request("PUT", &url(&id_b), Some(&rw_b), &bytes_b)).await;
        assert_eq!(resp.status, 204);
        assert_eq!(setup.backend.puts(), 1);
        assert_eq!(setup.backend.count_for(&la), 0);
        assert_eq!(setup.backend.count_for(&lb), 1);
        assert_eq!(setup.ledger.usage_for_test(&la).unwrap(), (0, 0));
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
        let factory = TestFactory {
            backend: setup.backend.clone(),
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
        let factory = TestFactory {
            backend: setup.backend.clone(),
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
        // 512 bytes ainda passam (cai na falta de token = 401); 513 não.
        let max_target = format!("/{}", "a".repeat(511));
        assert_eq!(max_target.len(), 512);
        let at_limit = format!("GET {max_target} HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(send_ok(addr, at_limit.as_bytes()).await.status, 401);
        let over_limit = format!("/{}", "a".repeat(512));
        let over_req = format!("GET {over_limit} HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(send_ok(addr, over_req.as_bytes()).await.status, 414);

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
        let (id, body) = obj(ObjectKind::Blob, b"1234567890");
        let rw = rw_token(SUB_A, 1_000_000);
        let head = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw}\r\nContent-Length: {}\r\n\r\n",
            url(&id),
            body.len()
        );
        let sent = [head.as_bytes(), &body[..1]].concat();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&sent).await.unwrap();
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
        let (id, body) = obj(ObjectKind::Blob, b"12345");
        let (other_id, _) = obj(ObjectKind::Blob, b"outro");
        let rw_a = rw_token(SUB_A, 1_000_000);
        let rw_b = rw_token(SUB_B, 1_000_000);
        let head_a = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw_a}\r\nContent-Length: {}\r\n\r\n",
            url(&id),
            body.len()
        );
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(head_a.as_bytes()).await.unwrap();
        first.write_all(&body[..1]).await.unwrap();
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
        first.write_all(&body[1..]).await.unwrap();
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
        let (id, body) = obj(ObjectKind::Blob, b"12345");
        let (other_id, _) = obj(ObjectKind::Blob, b"outro");
        let rw_a = rw_token(SUB_A, 1_000_000);
        let rw_b = rw_token(SUB_B, 1_000_000);
        let head_a = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {rw_a}\r\nContent-Length: {}\r\n\r\n",
            url(&id),
            body.len()
        );
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(head_a.as_bytes()).await.unwrap();
        first.write_all(&body[..1]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let blocked = send_ok(addr, &request("GET", &url(&other_id), Some(&rw_b), &[])).await;
        assert_eq!(blocked.status, 503);
        assert_eq!(
            blocked.headers.get("retry-after").map(String::as_str),
            Some("1")
        );
        first.write_all(&body[1..]).await.unwrap();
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
        let closed_or_empty = matches!(read, Ok(Ok(0)) | Ok(Err(_)));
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

    /// O `HubStore` real contra o gateway com 2 pedidos por janela de 3 s. O gateway roda em outra
    /// thread, com runtime próprio: na mesma thread do cliente a resposta a um envio recusado nunca
    /// se perde, e o teste não diria nada sobre o que acontece entre dois processos.
    fn limited_hub_client(setup: &Setup) -> (arca_core::hub::HubStore, SocketAddr) {
        let limits = Limits {
            account_requests: AccountRule {
                max_requests: 2,
                window: Duration::from_secs(3),
            },
            ..test_limits()
        };
        let addr = serve_on_own_thread(setup.gateway(limits, vec![]));
        let store =
            arca_core::hub::HubStore::new(&format!("http://{addr}"), &rw_token(SUB_A, 100_000_000))
                .unwrap();
        (store, addr)
    }

    fn serve_on_own_thread(gateway: Arc<Gateway<TestFactory>>) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        drop(std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let _ = gateway
                    .serve(TcpListener::from_std(listener).unwrap())
                    .await;
            });
        }));
        addr
    }

    /// Premissa: a janela da conta está mesmo esgotada (pedido acima do limite não a consome).
    async fn assert_account_is_limited(addr: SocketAddr) {
        let (id, _) = obj(ObjectKind::Blob, b"premissa");
        let rw = rw_token(SUB_A, 100_000_000);
        let refused = send_ok(addr, &request("GET", &url(&id), Some(&rw), &[])).await;
        assert_eq!(refused.status, 429);
    }

    #[tokio::test]
    async fn hub_client_waits_out_the_account_limit_and_finishes() {
        use arca_core::store::BlobStore;
        let setup = Setup::new();
        let (store, addr) = limited_hub_client(&setup);
        let objects = [
            obj(ObjectKind::Blob, b"um"),
            obj(ObjectKind::Blob, b"dois"),
            obj(ObjectKind::Blob, b"tres"),
        ];
        for (index, (id, bytes)) in objects.iter().enumerate() {
            if index == 2 {
                assert_account_is_limited(addr).await;
            }
            let started = std::time::Instant::now();
            assert_eq!(store.put(id, bytes).await, Ok(()));
            if index == 2 {
                // o `Retry-After` nunca é menor que 1 s: quem viu o `429` esperou
                assert!(started.elapsed() >= Duration::from_secs(1));
            }
        }
        for (id, bytes) in &objects {
            assert_eq!(store.get(id).await, Ok(Some(bytes.clone())));
        }
    }

    /// O cliente precisa enxergar o `429` de um envio grande recusado, e não só uma conexão
    /// cortada: por isso o gateway descarta o corpo.
    #[tokio::test]
    async fn hub_client_waits_out_the_account_limit_on_a_large_upload() {
        use arca_core::store::BlobStore;
        let setup = Setup::new();
        let (store, addr) = limited_hub_client(&setup);
        let (first, first_bytes) = obj(ObjectKind::Blob, b"um");
        let (second, second_bytes) = obj(ObjectKind::Blob, b"dois");
        let (large, large_bytes) = obj(ObjectKind::Blob, &vec![7u8; 4 * 1024 * 1024]);
        assert_eq!(store.put(&first, &first_bytes).await, Ok(()));
        assert_eq!(store.put(&second, &second_bytes).await, Ok(()));
        assert_account_is_limited(addr).await;
        let started = std::time::Instant::now();
        assert_eq!(store.put(&large, &large_bytes).await, Ok(()));
        // o `Retry-After` nunca é menor que 1 s: quem viu o `429` esperou
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    /// Gateway que recusa todo pedido autenticado pelo limite da conta, para olhar as vagas.
    async fn always_limited(setup: &Setup) -> (Arc<Gateway<TestFactory>>, SocketAddr) {
        let limits = Limits {
            account_requests: AccountRule {
                max_requests: 0,
                window: Duration::from_secs(60),
            },
            io_idle_timeout: Duration::from_secs(5),
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway.clone()).await;
        (gateway, addr)
    }

    /// Manda só o cabeçalho (sem meio fechamento) e lê a resposta até o gateway fechar a escrita.
    async fn refused_head(
        addr: SocketAddr,
        method: &str,
        token: &str,
        content_length: u64,
    ) -> TcpStream {
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let head = format!(
            "{method} {} HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {token}\r\n\
             Content-Length: {content_length}\r\n\r\n",
            url(&id)
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        let response = read_response(&mut stream).await.unwrap();
        assert_eq!(response.status, 429);
        stream
    }

    /// Manda só o cabeçalho de um `PUT` com `Content-Length` e lê a resposta, sem enviar o corpo.
    async fn put_head(
        addr: SocketAddr,
        token: &str,
        id: &ObjectId,
        content_length: u64,
    ) -> (TcpStream, Response) {
        let head = format!(
            "PUT {} HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {token}\r\n\
             Content-Length: {content_length}\r\n\r\n",
            url(id)
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        let response = read_response(&mut stream).await.unwrap();
        (stream, response)
    }

    /// Limites dos testes de dreno em tempo real: 5 s de ociosidade dão folga de CI (com o
    /// corpo inteiro o descarte termina no tamanho declarado, não no prazo).
    fn drain_limits() -> Limits {
        Limits {
            io_idle_timeout: Duration::from_secs(5),
            ..test_limits()
        }
    }

    /// Espera todas as vagas globais voltarem; `false` se passar de `limit`.
    async fn permits_return_within(gateway: &Gateway<TestFactory>, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        while gateway.global.available_permits() < gateway.limits.max_concurrent_requests {
            if tokio::time::Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        true
    }

    #[tokio::test]
    async fn a_refused_upload_is_discarded_up_to_its_length_and_releases_the_permits() {
        let setup = Setup::new();
        let (gateway, addr) = always_limited(&setup).await;
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let rw = rw_token(SUB_A, 1_000_000);
        // o começo do corpo vai junto do cabeçalho e conta no tamanho
        let mut raw = format!(
            "PUT {} HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {rw}\r\n\
             Content-Length: 100000\r\n\r\n",
            url(&id)
        )
        .into_bytes();
        raw.extend_from_slice(&[0u8; 1000]);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&raw).await.unwrap();
        assert_eq!(read_response(&mut stream).await.unwrap().status, 429);
        stream.write_all(&vec![0u8; 98_999]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.global.available_permits(), 15, "falta um byte");
        stream.write_all(&[0u8]).await.unwrap();
        // sem fechar o nosso lado: o descarte para no tamanho declarado, antes do prazo de 5 s
        assert!(permits_return_within(&gateway, Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn the_discard_is_marked_for_a_plausible_body_with_or_without_free_permits() {
        let setup = Setup::new();
        let limits = Limits {
            max_concurrent_requests: 1,
            max_per_account: 1,
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let target = url(&id);
        let limit = arca_core::server::MAX_BLOB_OBJECT_BYTES;
        let head = |headers: &[(&str, String)]| RequestHead {
            method: "PUT".to_string(),
            target: target.clone(),
            headers: headers
                .iter()
                .map(|(name, value)| crate::http::Header {
                    name: name.to_string(),
                    value: value.clone().into_bytes(),
                })
                .collect(),
            raw: Vec::new(),
            body_start: 0,
        };
        let marked = |headers: &[(&str, String)], label: &AccountLabel| {
            let mut served = Served::text(429, "recusado");
            gateway.discard_refused_upload(&mut served, label, &head(headers));
            served
        };
        let length = |n: u64| [("content-length", n.to_string())];

        for n in [100, limit] {
            let served = marked(&length(n), &label_a());
            assert_eq!(served.discard, n);
            assert_eq!(gateway.global.available_permits(), 0);
            assert_eq!(gateway.account_semaphore(&label_a()).available_permits(), 0);
        }
        for headers in [
            length(0).to_vec(),
            length(limit + 1).to_vec(),
            vec![("content-length", "dez".to_string())],
            vec![
                ("content-length", "100".to_string()),
                ("content-length", "100".to_string()),
            ],
            vec![
                ("content-length", "100".to_string()),
                ("transfer-encoding", "chunked".to_string()),
            ],
        ] {
            // o `served` fica vivo na asserção: é ele que seguraria a vaga
            let served = marked(&headers, &label_a());
            assert_eq!(served.discard, 0, "{headers:?}");
            assert_eq!(gateway.global.available_permits(), 1, "{headers:?}");
        }

        let account_busy = gateway
            .account_semaphore(&label_a())
            .try_acquire_owned()
            .unwrap();
        assert_eq!(marked(&length(100), &label_a()).discard, 100);
        assert_eq!(
            gateway.global.available_permits(),
            1,
            "sem a vaga da conta, nem a global fica"
        );
        assert_eq!(gateway.account_semaphore(&label_a()).available_permits(), 0);
        drop(account_busy);

        let held = marked(&length(100), &label_a());
        assert_eq!(held.discard, 100);
        assert_eq!(gateway.global.available_permits(), 0);
        assert_eq!(
            marked(&length(100), &label_b()).discard,
            100,
            "marca mesmo sem vaga global"
        );
    }

    #[tokio::test]
    async fn quota_refusal_drains_the_declared_upload_and_holds_the_permits() {
        let setup = Setup::new();
        let gateway = setup.gateway(drain_limits(), vec![]);
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let rw_zero = rw_token(SUB_A, 0);
        let length = 100_000u64;
        let (mut stream, response) = put_head(addr, &rw_zero, &id, length).await;
        assert_eq!(response.status, 507);
        assert_eq!(
            response.headers.get("retry-after").map(String::as_str),
            Some("1")
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.global.available_permits(), 15, "drenando");
        stream
            .write_all(&vec![0u8; (length - 1) as usize])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.global.available_permits(), 15, "falta um byte");
        stream.write_all(&[0u8]).await.unwrap();
        assert!(permits_return_within(&gateway, Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn tombstoned_account_refusal_drains_the_declared_upload() {
        let setup = Setup::new();
        setup.ledger.mark_purging(&label_a()).unwrap();
        let gateway = setup.gateway(drain_limits(), vec![]);
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let rw = rw_token(SUB_A, 1_000_000);
        let length = 100_000u64;
        let (mut stream, response) = put_head(addr, &rw, &id, length).await;
        assert_eq!(response.status, 410);
        assert_eq!(response.body.as_slice(), b"account gone");
        assert!(!response.headers.contains_key("retry-after"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.global.available_permits(), 15, "drenando");
        stream
            .write_all(&vec![0u8; (length - 1) as usize])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.global.available_permits(), 15, "falta um byte");
        stream.write_all(&[0u8]).await.unwrap();
        assert!(permits_return_within(&gateway, Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn pending_object_503_drains_the_declared_upload() {
        let setup = Setup::new();
        let (id, _) = obj(ObjectKind::Blob, b"pendente");
        assert!(matches!(
            setup
                .ledger
                .reserve(&label_a(), &id, 4096, 1_000_000)
                .unwrap(),
            Reserve::Reserved(_)
        ));
        let gateway = setup.gateway(drain_limits(), vec![]);
        let addr = serve(gateway.clone()).await;
        let rw = rw_token(SUB_A, 1_000_000);
        let length = 100_000u64;
        let (mut stream, response) = put_head(addr, &rw, &id, length).await;
        assert_eq!(response.status, 503);
        assert_eq!(
            response.headers.get("retry-after").map(String::as_str),
            Some("1")
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.global.available_permits(), 15, "drenando");
        stream
            .write_all(&vec![0u8; (length - 1) as usize])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.global.available_permits(), 15, "falta um byte");
        stream.write_all(&[0u8]).await.unwrap();
        assert!(permits_return_within(&gateway, Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn global_slot_503_drains_the_upload_without_holding_a_permit() {
        let setup = Setup::new();
        let limits = Limits {
            max_concurrent_requests: 1,
            max_per_account: 1,
            ..drain_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway.clone()).await;
        let busy = gateway.global.clone().try_acquire_owned().unwrap();
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let rw = rw_token(SUB_A, 1_000_000);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &rw, &id, declared).await;
        assert_eq!(response.status, 503);
        assert_eq!(
            response.headers.get("retry-after").map(String::as_str),
            Some("1")
        );
        assert_eq!(gateway.global.available_permits(), 0);
        assert_eq!(
            gateway.account_semaphore(&label_a()).available_permits(),
            1,
            "sem vaga global, não segura a da conta"
        );
        stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .expect("o gateway drena o corpo recusado");
        assert_eq!(gateway.global.available_permits(), 0);
        assert_eq!(gateway.account_semaphore(&label_a()).available_permits(), 1);
        drop(busy);
    }

    #[tokio::test]
    async fn account_slot_503_drains_the_upload_without_holding_a_permit() {
        let setup = Setup::new();
        let limits = Limits {
            max_concurrent_requests: 2,
            max_per_account: 1,
            ..drain_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway.clone()).await;
        let busy = gateway
            .account_semaphore(&label_a())
            .try_acquire_owned()
            .unwrap();
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let rw = rw_token(SUB_A, 1_000_000);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &rw, &id, declared).await;
        assert_eq!(response.status, 503);
        assert_eq!(
            response.headers.get("retry-after").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            gateway.global.available_permits(),
            2,
            "a vaga global não fica presa"
        );
        assert_eq!(
            gateway.account_semaphore(&label_a()).available_permits(),
            0,
            "a vaga da conta é só a que o teste segura"
        );
        stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .expect("o gateway drena o corpo recusado");
        assert_eq!(gateway.global.available_permits(), 2);
        assert_eq!(gateway.account_semaphore(&label_a()).available_permits(), 0);
        drop(busy);
    }

    #[tokio::test]
    async fn account_429_without_a_free_slot_drains_the_upload() {
        let setup = Setup::new();
        let limits = Limits {
            account_requests: AccountRule {
                max_requests: 0,
                window: Duration::from_secs(60),
            },
            max_concurrent_requests: 1,
            max_per_account: 1,
            ..drain_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway.clone()).await;
        let busy = gateway.global.clone().try_acquire_owned().unwrap();
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let rw = rw_token(SUB_A, 1_000_000);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &rw, &id, declared).await;
        assert_eq!(response.status, 429);
        assert!(response.headers.contains_key("retry-after"));
        assert_eq!(gateway.global.available_permits(), 0);
        assert_eq!(
            gateway.account_semaphore(&label_a()).available_permits(),
            1,
            "sem vaga global, não adquire a da conta"
        );
        stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .expect("o gateway drena o corpo recusado");
        assert_eq!(gateway.global.available_permits(), 0);
        assert_eq!(gateway.account_semaphore(&label_a()).available_permits(), 1);
        drop(busy);
    }

    #[tokio::test]
    async fn expired_token_429_does_not_drain_the_upload() {
        let setup = Setup::new();
        let limits = Limits {
            account_requests: AccountRule {
                max_requests: 0,
                window: Duration::from_secs(60),
            },
            ..drain_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let expired = token_for(SUB_A, "backup:rw", 1_000_000, NOW - 1);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &expired, &id, declared).await;
        assert_eq!(response.status, 429);
        assert!(stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .is_err());
        assert_eq!(gateway.global.available_permits(), 16);
    }

    /// O relógio salta para o vencimento entre o `verify` (primeira leitura) e o limite da conta
    /// (segunda): o `429` não pode virar descarte (`entitlement.exp > clock` no ramo do limite).
    #[tokio::test]
    async fn expired_at_the_account_limit_does_not_drain_the_upload() {
        let setup = Setup::new();
        let limits = Limits {
            account_requests: AccountRule {
                max_requests: 0,
                window: Duration::from_secs(60),
            },
            ..drain_limits()
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = calls.clone();
        let factory = TestFactory {
            backend: setup.backend.clone(),
        };
        let gateway = Arc::new(
            Gateway::new(verifier(), setup.ledger.clone(), factory, vec![])
                .with_limits(limits)
                .with_clock(move || {
                    if calls2.fetch_add(1, Ordering::SeqCst) == 0 {
                        NOW
                    } else {
                        NOW + 1_800
                    }
                }),
        );
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let token = token_for(SUB_A, "backup:rw", 1_000_000, NOW + 1_800);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &token, &id, declared).await;
        assert_eq!(response.status, 429);
        assert!(stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .is_err());
        assert!(calls.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn expired_token_401_does_not_drain_the_upload() {
        let setup = Setup::new();
        let gateway = setup.gateway(drain_limits(), vec![]);
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let expired = token_for(SUB_A, "backup:rw", 1_000_000, NOW - 1);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &expired, &id, declared).await;
        assert_eq!(response.status, 401);
        assert!(stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .is_err());
        assert_eq!(gateway.global.available_permits(), 16);
        assert_eq!(gateway.account_semaphore(&label_a()).available_permits(), 4);
    }

    #[tokio::test]
    async fn auth_ip_block_429_does_not_drain_the_upload() {
        let setup = Setup::new();
        let limits = Limits {
            auth_attempts: AttemptRule {
                max_attempts: 1,
                window: Duration::from_secs(60),
                lockout: Duration::from_secs(60),
            },
            ..drain_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway.clone()).await;
        let first = send_ok(
            addr,
            &request("GET", "/arca/v1/objects?kind=blob", None, &[]),
        )
        .await;
        assert_eq!(first.status, 401);
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let rw = rw_token(SUB_A, 1_000_000);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &rw, &id, declared).await;
        assert_eq!(response.status, 429);
        assert!(stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .is_err());
        assert_eq!(gateway.global.available_permits(), 16);
    }

    /// Espera todas as conexões voltarem ao teto; `false` se passar de `limit`.
    async fn connections_return_within(gateway: &Gateway<TestFactory>, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        while gateway.connections.available_permits() < gateway.limits.max_connections {
            if tokio::time::Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        true
    }

    /// Token de leitura não ocupa vaga de requisição durante o descarte: só a conexão.
    fn assert_no_slot_taken(gateway: &Gateway<TestFactory>) {
        assert_eq!(gateway.global.available_permits(), 16);
        assert_eq!(gateway.account_semaphore(&label_a()).available_permits(), 4);
    }

    #[tokio::test]
    async fn read_only_put_is_discarded_up_to_its_length_without_taking_a_slot() {
        let setup = Setup::new();
        let gateway = setup.gateway(drain_limits(), vec![]);
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let ro = ro_token(SUB_A, 1_000_000);
        let length = 100_000u64;
        let (mut stream, response) = put_head(addr, &ro, &id, length).await;
        assert_eq!(response.status, 403);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.connections.available_permits(), 63, "drenando");
        assert_no_slot_taken(&gateway);
        stream
            .write_all(&vec![0u8; (length - 1) as usize])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(gateway.connections.available_permits(), 63, "falta um byte");
        stream.write_all(&[0u8]).await.unwrap();
        assert!(connections_return_within(&gateway, Duration::from_secs(2)).await);
    }

    /// O cliente real enxerga o `403` num envio grande, e não uma conexão cortada. O gateway
    /// roda em outra thread pelo motivo dito em `limited_hub_client`.
    #[tokio::test]
    async fn hub_client_sees_the_scope_refusal_on_a_large_upload() {
        let setup = Setup::new();
        let addr = serve_on_own_thread(setup.gateway(drain_limits(), vec![]));
        let store =
            arca_core::hub::HubStore::new(&format!("http://{addr}"), &ro_token(SUB_A, 100_000_000))
                .unwrap();
        let (id, bytes) = obj(ObjectKind::Blob, &vec![7u8; 4 * 1024 * 1024]);
        assert_eq!(
            store.put(&id, &bytes).await,
            Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))
        );
        assert_eq!(setup.backend.puts(), 0);
    }

    #[tokio::test]
    async fn read_only_large_put_is_refused_with_403_and_drained() {
        let setup = Setup::new();
        let gateway = setup.gateway(drain_limits(), vec![]);
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let declared = 8 * 1024 * 1024;
        let ro = ro_token(SUB_A, 1_000_000);
        let (mut stream, response) = put_head(addr, &ro, &id, declared).await;
        assert_eq!(response.status, 403);
        stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .expect("o gateway drena o corpo recusado");
        assert_eq!(setup.backend.puts(), 0);
    }

    #[tokio::test]
    async fn read_only_put_without_a_free_slot_drains_the_upload() {
        let setup = Setup::new();
        let limits = Limits {
            max_concurrent_requests: 1,
            max_per_account: 1,
            ..drain_limits()
        };
        let gateway = setup.gateway(limits, vec![]);
        let addr = serve(gateway.clone()).await;
        let busy = gateway.global.clone().try_acquire_owned().unwrap();
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let ro = ro_token(SUB_A, 1_000_000);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &ro, &id, declared).await;
        assert_eq!(response.status, 403);
        assert_eq!(
            gateway.account_semaphore(&label_a()).available_permits(),
            1,
            "o 403 não toma a vaga da conta"
        );
        stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .expect("o gateway drena o corpo recusado");
        drop(busy);
    }

    #[tokio::test]
    async fn read_only_put_over_the_account_limit_drains_without_taking_a_slot() {
        let setup = Setup::new();
        let (gateway, addr) = always_limited(&setup).await;
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let ro = ro_token(SUB_A, 1_000_000);
        let declared = 8 * 1024 * 1024;
        let (mut stream, response) = put_head(addr, &ro, &id, declared).await;
        assert_eq!(response.status, 429);
        assert_eq!(gateway.connections.available_permits(), 63, "drenando");
        assert_no_slot_taken(&gateway);
        stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .expect("o gateway drena o corpo recusado");
        assert!(connections_return_within(&gateway, Duration::from_secs(2)).await);
    }

    /// O relógio chega a `exp` entre o `verify` (primeira leitura) e a recusa de escopo
    /// (segunda): o `403` não pode virar descarte.
    #[tokio::test]
    async fn read_only_token_expiring_at_the_scope_refusal_is_not_drained() {
        let setup = Setup::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = calls.clone();
        let factory = TestFactory {
            backend: setup.backend.clone(),
        };
        let gateway = Arc::new(
            Gateway::new(verifier(), setup.ledger.clone(), factory, vec![])
                .with_limits(drain_limits())
                .with_clock(move || {
                    if calls2.fetch_add(1, Ordering::SeqCst) == 0 {
                        NOW
                    } else {
                        NOW + 1_800
                    }
                }),
        );
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let declared = 8 * 1024 * 1024;
        let ro = ro_token(SUB_A, 1_000_000);
        let (mut stream, response) = put_head(addr, &ro, &id, declared).await;
        assert_eq!(response.status, 403);
        assert!(stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .is_err());
        assert!(calls.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn read_only_put_above_the_object_cap_is_not_drained() {
        let setup = Setup::new();
        let gateway = setup.gateway(drain_limits(), vec![]);
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let ro = ro_token(SUB_A, 1_000_000);
        let oversized = arca_core::server::MAX_BLOB_OBJECT_BYTES + 1;
        let (mut stream, response) = put_head(addr, &ro, &id, oversized).await;
        assert_eq!(response.status, 403);
        assert!(stream.write_all(&vec![0u8; 8 * 1024 * 1024]).await.is_err());
    }

    #[tokio::test]
    async fn too_large_put_does_not_drain_the_upload() {
        let setup = Setup::new();
        let gateway = setup.gateway(drain_limits(), vec![]);
        let addr = serve(gateway.clone()).await;
        let (id, _) = obj(ObjectKind::Blob, b"grande");
        let declared = 8 * 1024 * 1024;
        let rw = rw_token(SUB_A, i64::MAX as u64);
        let oversized = arca_core::server::MAX_BLOB_OBJECT_BYTES + 1;
        let (mut stream, response) = put_head(addr, &rw, &id, oversized).await;
        assert_eq!(response.status, 413);
        assert!(stream
            .write_all(&vec![0u8; declared as usize])
            .await
            .is_err());
        assert_eq!(gateway.global.available_permits(), 16);
    }

    #[tokio::test]
    async fn a_refused_upload_that_never_arrives_is_abandoned_at_the_idle_deadline() {
        let setup = Setup::new();
        let (gateway, addr) = always_limited(&setup).await;
        let _stream = refused_head(addr, "PUT", &rw_token(SUB_A, 1_000_000), 100_000).await;
        assert_eq!(gateway.global.available_permits(), 15, "drenando");
        assert!(permits_return_within(&gateway, Duration::from_secs(8)).await);
    }

    #[tokio::test]
    async fn refused_calls_that_must_not_be_discarded_take_no_permit() {
        let setup = Setup::new();
        let (gateway, addr) = always_limited(&setup).await;
        let rw = rw_token(SUB_A, 1_000_000);
        let too_large = arca_core::server::MAX_BLOB_OBJECT_BYTES + 1;
        for (method, token, length) in [("PUT", &rw, too_large), ("GET", &rw, 100_000)] {
            let _stream = refused_head(addr, method, token, length).await;
            assert_eq!(gateway.global.available_permits(), 16, "{method} {length}");
        }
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
        assert!(blocked.headers.contains_key("retry-after"));
    }

    #[tokio::test]
    async fn valid_token_over_account_limit_does_not_consume_an_auth_attempt() {
        let setup = Setup::new();
        let limits = Limits {
            auth_attempts: AttemptRule {
                max_attempts: 1,
                window: Duration::from_secs(60),
                lockout: Duration::from_secs(60),
            },
            account_requests: AccountRule {
                max_requests: 1,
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
        let second = send_ok(addr, &request("GET", &url(&id), Some(&rw), &[])).await;
        assert_eq!(second.status, 429);
        let third = send_ok(addr, &request("GET", &url(&id), Some(&rw), &[])).await;
        assert_eq!(third.status, 429);
        assert_eq!(
            String::from_utf8(third.body).unwrap(),
            "this account is sending requests too fast"
        );
    }

    #[tokio::test]
    async fn malformed_xff_on_the_left_of_the_client_does_not_bucket_the_proxy() {
        let setup = Setup::new();
        let limits = Limits {
            auth_attempts: AttemptRule {
                max_attempts: 2,
                window: Duration::from_secs(60),
                lockout: Duration::from_secs(60),
            },
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![Cidr::parse("127.0.0.1/32").unwrap()]);
        let addr = serve(gateway).await;
        let (id, _) = obj(ObjectKind::Blob, b"x");
        let request_for = |xff: &str| {
            format!(
                "GET {} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {xff}\r\nAuthorization: Bearer bad\r\n\r\n",
                url(&id)
            )
        };
        for _ in 0..2 {
            let raw = request_for("lixo, 203.0.113.5");
            assert_eq!(send_ok(addr, raw.as_bytes()).await.status, 401);
        }
        let other = request_for("lixo, 203.0.113.6");
        assert_eq!(send_ok(addr, other.as_bytes()).await.status, 401);
        let same = request_for("lixo, 203.0.113.5");
        assert_eq!(send_ok(addr, same.as_bytes()).await.status, 429);

        // XFF malformado à direita (junto ao proxy) cai no bucket do socket.
        let setup = Setup::new();
        let limits = Limits {
            auth_attempts: AttemptRule {
                max_attempts: 1,
                window: Duration::from_secs(60),
                lockout: Duration::from_secs(60),
            },
            ..test_limits()
        };
        let gateway = setup.gateway(limits, vec![Cidr::parse("127.0.0.1/32").unwrap()]);
        let addr = serve(gateway).await;
        let raw = request_for("203.0.113.5, lixo");
        assert_eq!(send_ok(addr, raw.as_bytes()).await.status, 401);
        assert_eq!(send_ok(addr, raw.as_bytes()).await.status, 429);
    }

    /// Manda o cabeçalho de um `PUT` com `Content-Length` por um stream qualquer e lê a resposta.
    async fn send_put_head<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        client: &mut S,
        token: &str,
        id: &ObjectId,
        content_length: u64,
    ) -> Response {
        let head = format!(
            "PUT {} HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {token}\r\n\
             Content-Length: {content_length}\r\n\r\n",
            url(id)
        );
        client.write_all(head.as_bytes()).await.unwrap();
        read_response(client).await.unwrap()
    }

    /// Limites para o teste do descarte: toda requisição autenticada cai no `429` da conta.
    fn always_limited_limits(io_idle_timeout: Duration, min_upload_rate: u64) -> Limits {
        Limits {
            account_requests: AccountRule {
                max_requests: 0,
                window: Duration::from_secs(60),
            },
            io_idle_timeout,
            min_upload_rate,
            ..test_limits()
        }
    }

    /// Em tempo virtual: o `host` passa para o `discard_body` o `io_idle_timeout` do `Limits`.
    #[tokio::test(start_paused = true)]
    async fn host_discard_uses_the_limits_idle_timeout() {
        let setup = Setup::new();
        let gateway = setup.gateway(
            always_limited_limits(Duration::from_secs(3), 64 * 1024),
            vec![],
        );
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(gateway.clone().handle_connection(server, None));
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let rw = rw_token(SUB_A, 1_000_000);
        let response = send_put_head(&mut client, &rw, &id, 100_000).await;
        assert_eq!(response.status, 429);
        assert_eq!(gateway.global.available_permits(), 15, "drenando");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            gateway.global.available_permits(),
            15,
            "io_idle de 3 s ainda prende em t=2 s"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            gateway.global.available_permits(),
            16,
            "soltou no io_idle de 3 s"
        );
        task.abort();
    }

    /// Em tempo virtual: o `host` passa para o `discard_body` o `min_upload_rate` do `Limits`.
    #[tokio::test(start_paused = true)]
    async fn host_discard_uses_the_limits_upload_rate() {
        let setup = Setup::new();
        let gateway = setup.gateway(always_limited_limits(Duration::from_secs(1), 1), vec![]);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(gateway.clone().handle_connection(server, None));
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let rw = rw_token(SUB_A, 1_000_000);
        let response = send_put_head(&mut client, &rw, &id, 10).await;
        assert_eq!(response.status, 429);
        client.write_all(&[0u8; 5]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(
            gateway.global.available_permits(),
            15,
            "1 B/s dá 1 s + 5 s de prazo: ainda preso em t=5 s"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            gateway.global.available_permits(),
            16,
            "soltou no prazo de 6 s"
        );
        task.abort();
    }

    /// Em tempo virtual: o `host` passa o teto total de 30 s ao `discard_body`, e um gotejo
    /// dentro do `io_idle` não renova o teto.
    #[tokio::test(start_paused = true)]
    async fn host_discard_stops_at_the_total_cap() {
        let setup = Setup::new();
        let gateway = setup.gateway(always_limited_limits(Duration::from_secs(2), 1), vec![]);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(gateway.clone().handle_connection(server, None));
        let (id, _) = obj(ObjectKind::Blob, b"recusado");
        let rw = rw_token(SUB_A, 1_000_000);
        let response = send_put_head(&mut client, &rw, &id, 1000).await;
        assert_eq!(response.status, 429);
        assert_eq!(gateway.global.available_permits(), 15, "drenando");
        let writer = tokio::spawn(async move {
            for _ in 0..500 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if client.write_all(&[0u8; 2]).await.is_err() {
                    break;
                }
            }
        });
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert_eq!(
            gateway.global.available_permits(),
            15,
            "em t=29 s ainda prende"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            gateway.global.available_permits(),
            16,
            "soltou no teto de 30 s"
        );
        writer.abort();
        task.abort();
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
