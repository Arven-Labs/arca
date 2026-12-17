//! Ferramenta de exclusão definitiva de uma conta (`arca-gateway-purge`, P-50 fatia 3d).
//!
//! O alvo é sempre uma conta identificada pelo `account_id` canônico (UUID v7); o prefixo
//! `acct-<sha256>/` é derivado por `AccountLabel::of`. A exclusão faz duas passadas de
//! listagem sob o prefixo da conta: a primeira valida todas as chaves sem apagar nada; a
//! segunda relê a listagem e revalida cada chave antes de cada `delete`. Qualquer chave fora
//! do padrão `acct-<64 hex>/(blob|manifest)/<64 hex>` aborta a operação. Só depois da segunda
//! passada completa o ledger SQLite tem as linhas daquela conta apagadas. Uma execução
//! interrompida pode ser repetida: chaves já ausentes são consideradas apagadas e o
//! `DELETE` no SQLite é idempotente.
//!
//! A credencial S3 de exclusão é lida só de variáveis próprias (`ARCA_GATEWAY_PURGE_*`), nunca
//! das variáveis do gateway, e `Debug` da configuração não mostra segredo. O gateway continua
//! sem permissão de apagar.

use crate::account::{AccountId, AccountLabel};
use futures_util::{Stream, StreamExt};
use object_store::aws::AmazonS3Builder;
use object_store::path::Path;
use object_store::{ClientOptions, ObjectStore, ObjectStoreExt, RetryConfig};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const PURGE_ENV_LEDGER_PATH: &str = "ARCA_GATEWAY_PURGE_LEDGER_PATH";
pub const PURGE_ENV_S3_ENDPOINT: &str = "ARCA_GATEWAY_PURGE_S3_ENDPOINT";
pub const PURGE_ENV_S3_REGION: &str = "ARCA_GATEWAY_PURGE_S3_REGION";
pub const PURGE_ENV_S3_BUCKET: &str = "ARCA_GATEWAY_PURGE_S3_BUCKET";
pub const PURGE_ENV_S3_ACCESS_KEY_ID: &str = "ARCA_GATEWAY_PURGE_S3_ACCESS_KEY_ID";
pub const PURGE_ENV_S3_SECRET_ACCESS_KEY: &str = "ARCA_GATEWAY_PURGE_S3_SECRET_ACCESS_KEY";
pub const PURGE_ENV_S3_ALLOW_HTTP: &str = "ARCA_GATEWAY_PURGE_S3_ALLOW_HTTP";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RETRIES: usize = 3;
const RETRY_TIMEOUT: Duration = Duration::from_secs(60);

/// Erro de configuração do `arca-gateway-purge`: texto fixo, nunca carrega valor do ambiente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PurgeConfigError {
    #[error("missing or invalid environment setting")]
    InvalidSetting,
    #[error("invalid S3 configuration")]
    InvalidS3Config,
}

/// Configuração própria do `arca-gateway-purge` (sem ler as variáveis do gateway). `Debug`
/// redigido: não mostra endpoint, bucket, credencial nem caminho.
pub struct PurgeConfig {
    pub ledger_path: PathBuf,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub allow_http: bool,
}

impl fmt::Debug for PurgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PurgeConfig")
            .field("allow_http", &self.allow_http)
            .finish_non_exhaustive()
    }
}

/// Erro da ferramenta de exclusão. Texto fixo: nunca carrega chave, caminho, credencial nem
/// texto do `object_store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PurgeError {
    #[error("object key is outside the account pattern")]
    InvalidKey,
    #[error("storage operation failed")]
    Storage,
    #[error("ledger operation failed")]
    Ledger,
    #[error("purge was not confirmed; nothing was deleted")]
    NotConfirmed,
}

/// Contagem da exclusão.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeReport {
    pub scanned: u64,
    pub deleted: u64,
    pub ledger_rows: u64,
}

/// Acesso mínimo a um store S3: listar sob o prefixo da conta e apagar uma chave validada.
/// Implementado pelo `object_store` direto no binário e por um fake nos testes.
pub trait PurgeStore {
    fn list_keys<'a>(
        &'a self,
        label: &'a AccountLabel,
    ) -> Pin<Box<dyn Stream<Item = Result<String, PurgeError>> + Send + 'a>>;

    fn delete_key<'a>(
        &'a self,
        key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), PurgeError>> + Send + 'a>>;
}

/// Adaptador do `object_store` direto (ADR 0019 item 7: a ferramenta usa o cliente S3 sem
/// passar pelo `S3Store::delete`, que continua `Unsupported`).
pub struct ObjectStorePurge {
    store: Arc<dyn ObjectStore>,
}

impl ObjectStorePurge {
    pub fn new(store: Arc<dyn ObjectStore>) -> ObjectStorePurge {
        ObjectStorePurge { store }
    }
}

impl PurgeStore for ObjectStorePurge {
    fn list_keys<'a>(
        &'a self,
        label: &'a AccountLabel,
    ) -> Pin<Box<dyn Stream<Item = Result<String, PurgeError>> + Send + 'a>> {
        let prefix = Path::from(label.as_str().trim_end_matches('/'));
        let stream = self.store.list(Some(&prefix));
        Box::pin(stream.map(|item| match item {
            Ok(meta) => Ok(meta.location.as_ref().to_string()),
            Err(_) => Err(PurgeError::Storage),
        }))
    }

    fn delete_key<'a>(
        &'a self,
        key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), PurgeError>> + Send + 'a>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            let path = Path::parse(key).map_err(|_| PurgeError::Storage)?;
            match store.delete(&path).await {
                Ok(()) => Ok(()),
                Err(object_store::Error::NotFound { .. }) => Ok(()),
                Err(_) => Err(PurgeError::Storage),
            }
        })
    }
}

/// Só `acct-<64 hex>/` do alvo + `(blob|manifest)/` + 64 hex minúsculos, exatamente.
pub fn is_valid_key(key: &str, label: &AccountLabel) -> bool {
    let Some(rest) = key.strip_prefix(label.as_str()) else {
        return false;
    };
    let Some((kind, hash)) = rest.split_once('/') else {
        return false;
    };
    matches!(kind, "blob" | "manifest")
        && hash.len() == 64
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// Deriva o rótulo da conta alvo do `account_id` canônico (UUID v7); qualquer outra forma é
/// recusada sem normalização.
pub fn label_from_account_id(text: &str) -> Option<AccountLabel> {
    AccountId::parse(text).map(|id| AccountLabel::of(&id))
}

/// A linha digitada na confirmação precisa ser exatamente o `account_id`, tolerando só o
/// fim de linha (`\n`/`\r\n`) que o terminal acrescenta.
pub fn confirmation_matches(line: &str, account_id: &str) -> bool {
    line.trim_end_matches(|c| c == '\r' || c == '\n') == account_id
}

/// Primeira passada: lista e valida todas as chaves sob o prefixo da conta, sem apagar nada.
pub async fn scan_account<S: PurgeStore + ?Sized>(
    store: &S,
    label: &AccountLabel,
) -> Result<u64, PurgeError> {
    let mut stream = store.list_keys(label);
    let mut scanned = 0u64;
    while let Some(item) = stream.next().await {
        let key = item?;
        if !is_valid_key(&key, label) {
            return Err(PurgeError::InvalidKey);
        }
        scanned += 1;
    }
    Ok(scanned)
}

/// Fluxo completo: primeira passada valida e conta, `confirm(scanned)` decide se segue,
/// segunda passada revalida cada chave antes do `delete`, e só então `cleanup` apaga as
/// linhas do ledger (S3 → SQLite).
pub async fn purge_account<S: PurgeStore + ?Sized, F, C>(
    store: &S,
    label: &AccountLabel,
    confirm: F,
    cleanup: C,
) -> Result<PurgeReport, PurgeError>
where
    F: FnOnce(u64) -> bool,
    C: FnOnce() -> Result<u64, PurgeError>,
{
    let scanned = scan_account(store, label).await?;
    if !confirm(scanned) {
        return Err(PurgeError::NotConfirmed);
    }
    let mut deleted = 0u64;
    {
        let mut stream = store.list_keys(label);
        while let Some(item) = stream.next().await {
            let key = item?;
            if !is_valid_key(&key, label) {
                return Err(PurgeError::InvalidKey);
            }
            store.delete_key(&key).await?;
            deleted += 1;
        }
    }
    let ledger_rows = cleanup()?;
    Ok(PurgeReport {
        scanned,
        deleted,
        ledger_rows,
    })
}

fn required<F: Fn(&str) -> Option<String>>(
    lookup: &F,
    key: &str,
) -> Result<String, PurgeConfigError> {
    let value = lookup(key).ok_or(PurgeConfigError::InvalidSetting)?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(PurgeConfigError::InvalidSetting);
    }
    Ok(value)
}

fn optional_bool<F: Fn(&str) -> Option<String>>(
    lookup: &F,
    key: &str,
) -> Result<bool, PurgeConfigError> {
    match lookup(key).as_deref() {
        None => Ok(false),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(PurgeConfigError::InvalidSetting),
    }
}

fn plain(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}

fn valid_endpoint(endpoint: &str, allow_http: bool) -> bool {
    let (rest, plain_http) = if let Some(rest) = endpoint.strip_prefix("https://") {
        (rest, false)
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        (rest, true)
    } else {
        return false;
    };
    if !plain(rest) || rest.chars().any(|c| c.is_whitespace() || c == '@') {
        return false;
    }
    !(plain_http && !allow_http)
}

impl PurgeConfig {
    pub fn from_env() -> Result<PurgeConfig, PurgeConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<PurgeConfig, PurgeConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let ledger_path = PathBuf::from(required(&lookup, PURGE_ENV_LEDGER_PATH)?);
        let endpoint = required(&lookup, PURGE_ENV_S3_ENDPOINT)?;
        let region = required(&lookup, PURGE_ENV_S3_REGION)?;
        let bucket = required(&lookup, PURGE_ENV_S3_BUCKET)?;
        let access_key_id = required(&lookup, PURGE_ENV_S3_ACCESS_KEY_ID)?;
        let secret_access_key = Zeroizing::new(required(&lookup, PURGE_ENV_S3_SECRET_ACCESS_KEY)?);
        let allow_http = optional_bool(&lookup, PURGE_ENV_S3_ALLOW_HTTP)?;
        if !valid_endpoint(&endpoint, allow_http) {
            return Err(PurgeConfigError::InvalidS3Config);
        }
        Ok(PurgeConfig {
            ledger_path,
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            allow_http,
        })
    }

    pub fn build_store(&self) -> Result<Arc<dyn ObjectStore>, PurgeConfigError> {
        let retry = RetryConfig {
            max_retries: MAX_RETRIES,
            retry_timeout: RETRY_TIMEOUT,
            ..RetryConfig::default()
        };
        let options = ClientOptions::new()
            .with_allow_http(self.allow_http)
            .with_timeout(REQUEST_TIMEOUT)
            .with_connect_timeout(CONNECT_TIMEOUT);
        let store = AmazonS3Builder::new()
            .with_endpoint(self.endpoint.clone())
            .with_region(self.region.clone())
            .with_bucket_name(self.bucket.clone())
            .with_access_key_id(self.access_key_id.clone())
            .with_secret_access_key(self.secret_access_key.as_str())
            .with_virtual_hosted_style_request(false)
            .with_retry(retry)
            .with_client_options(options)
            .build()
            .map_err(|_| PurgeConfigError::InvalidS3Config)?;
        let store: Arc<dyn ObjectStore> = Arc::new(store);
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountId;
    use crate::ledger::{cost_bytes, Ledger, Reserve};
    use crate::testutil::{label_a, label_b, TempDir};
    use arca_core::object::{ObjectId, ObjectKind};
    use futures_util::stream;
    use object_store::memory::InMemory;
    use object_store::path::Path;
    use object_store::{ObjectStoreExt, PutPayload};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    const VALID_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn valid_key(label: &AccountLabel, kind: &str, hex: &str) -> String {
        format!("{}{kind}/{hex}", label.as_str())
    }

    fn hex_of(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    async fn raw_put(mem: &InMemory, key: &str, data: &[u8]) {
        mem.put(&Path::parse(key).unwrap(), PutPayload::from(data.to_vec()))
            .await
            .unwrap();
    }

    async fn raw_exists(mem: &InMemory, key: &str) -> bool {
        mem.head(&Path::parse(key).unwrap()).await.is_ok()
    }

    fn key_for(label: &AccountLabel, kind: ObjectKind, data: &[u8]) -> (String, ObjectId) {
        let id = ObjectId::of(kind, data);
        (format!("{}{}", label.as_str(), id), id)
    }

    struct FakeStore {
        state: Arc<Mutex<FakeState>>,
    }

    struct FakeState {
        lists: Vec<Vec<Result<String, PurgeError>>>,
        list_call: usize,
        deleted: Vec<String>,
        fail_key: Option<String>,
    }

    impl FakeStore {
        fn with_passes(lists: Vec<Vec<Result<String, PurgeError>>>) -> FakeStore {
            FakeStore {
                state: Arc::new(Mutex::new(FakeState {
                    lists,
                    list_call: 0,
                    deleted: Vec::new(),
                    fail_key: None,
                })),
            }
        }

        fn with_fail_key(lists: Vec<Vec<Result<String, PurgeError>>>, key: &str) -> FakeStore {
            let store = FakeStore::with_passes(lists);
            store.state.lock().unwrap().fail_key = Some(key.to_string());
            store
        }

        fn deleted(&self) -> Vec<String> {
            self.state.lock().unwrap().deleted.clone()
        }
    }

    impl PurgeStore for FakeStore {
        fn list_keys<'a>(
            &'a self,
            _label: &'a AccountLabel,
        ) -> Pin<Box<dyn Stream<Item = Result<String, PurgeError>> + Send + 'a>> {
            let mut state = self.state.lock().unwrap();
            let index = state.list_call;
            state.list_call += 1;
            let items = state.lists.get(index).cloned().unwrap_or_default();
            Box::pin(stream::iter(items))
        }

        fn delete_key<'a>(
            &'a self,
            key: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), PurgeError>> + Send + 'a>> {
            let mut state = self.state.lock().unwrap();
            if state.fail_key.as_deref() == Some(key) {
                return Box::pin(std::future::ready(Err(PurgeError::Storage)));
            }
            state.deleted.push(key.to_string());
            Box::pin(std::future::ready(Ok(())))
        }
    }

    #[test]
    fn key_validation_accepts_only_exact_target_account_pattern() {
        let a = label_a();
        let b = label_b();
        let valid = [
            valid_key(&a, "blob", VALID_HEX),
            valid_key(&a, "manifest", &hex_of(0)),
            valid_key(&a, "blob", &hex_of(0xff)),
        ];
        let mut rejects: Vec<String> = vec![
            String::new(),
            format!("blob/{VALID_HEX}"),
            valid_key(&b, "blob", VALID_HEX),
            format!("{}{}/{}", a.as_str(), "blob", VALID_HEX.to_uppercase()),
            format!("{}blob/{}", a.as_str(), &VALID_HEX[..63]),
            format!("{}blob/{}0", a.as_str(), VALID_HEX),
            format!("{}blob/{}", a.as_str(), "g".repeat(64)),
            format!("{}blobs/{VALID_HEX}", a.as_str()),
            format!("{}BLOB/{VALID_HEX}", a.as_str()),
            format!("{}blob//{VALID_HEX}", a.as_str()),
            format!("{}blob/{VALID_HEX}/extra", a.as_str()),
            format!("{}blob/{VALID_HEX} ", a.as_str()),
            format!("{}../blob/{VALID_HEX}", a.as_str()),
            format!("{}blob/{}", a.as_str().trim_end_matches('/'), VALID_HEX),
        ];
        rejects.push(format!("{}blob/{}", a.as_str(), "a".repeat(64)).to_uppercase());
        let errados: Vec<String> = valid
            .iter()
            .filter(|key| !is_valid_key(key, &a))
            .map(|key| format!("recusou válida: {key}"))
            .chain(
                rejects
                    .iter()
                    .filter(|key| is_valid_key(key, &a))
                    .map(|key| format!("aceitou inválida: {key}")),
            )
            .collect();
        assert!(errados.is_empty(), "{errados:#?}");
    }

    #[test]
    fn label_from_account_id_accepts_only_canonical_uuid_v7() {
        let account = "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90";
        let expected = AccountLabel::of(&AccountId::parse(account).unwrap());
        assert_eq!(label_from_account_id(account), Some(expected));
        let ruins = [
            "",
            " 0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90",
            "0190f3a2-7c1b-4d2e-8a3f-4b5c6d7e8f90",
            "0190F3A2-7C1B-7D2E-8A3F-4B5C6D7E8F90",
            "acct-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/",
        ];
        let aceitos: Vec<&str> = ruins
            .iter()
            .copied()
            .filter(|text| label_from_account_id(text).is_some())
            .collect();
        assert!(aceitos.is_empty(), "aceitos: {aceitos:#?}");
    }

    #[test]
    fn confirmation_requires_exact_account_id_with_optional_line_ending() {
        let account = "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90";
        assert!(confirmation_matches(&format!("{account}\n"), account));
        assert!(confirmation_matches(&format!("{account}\r\n"), account));
        assert!(confirmation_matches(account, account));
        let ruins = [
            format!("{account} \n"),
            format!(" {account}\n"),
            format!("{account}x\n"),
            "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f91\n".to_string(),
            String::new(),
            "\n".to_string(),
        ];
        let aceitos: Vec<String> = ruins
            .iter()
            .filter(|line| confirmation_matches(line, account))
            .cloned()
            .collect();
        assert!(aceitos.is_empty(), "aceitos: {aceitos:#?}");
    }

    #[test]
    fn scan_account_counts_valid_keys_and_refuses_invalid_without_delete() {
        let a = label_a();
        let good1 = valid_key(&a, "blob", &hex_of(1));
        let good2 = valid_key(&a, "manifest", &hex_of(2));
        let bad = valid_key(&a, "blob", "NOTHEX");
        let store = FakeStore::with_passes(vec![vec![Ok(good1.clone()), Ok(bad.clone())]]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let first = runtime.block_on(scan_account(&store, &a));
        assert_eq!(first, Err(PurgeError::InvalidKey));
        assert!(store.deleted().is_empty());

        let store = FakeStore::with_passes(vec![vec![Ok(good1), Ok(good2)]]);
        let count = runtime.block_on(scan_account(&store, &a)).unwrap();
        assert_eq!(count, 2);
        assert!(store.deleted().is_empty());
    }

    #[test]
    fn purge_refuses_when_confirmation_is_denied_without_touching_anything() {
        let a = label_a();
        let good = valid_key(&a, "blob", &hex_of(3));
        let store = FakeStore::with_passes(vec![vec![Ok(good)]]);
        let cleaned = AtomicBool::new(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(purge_account(
            &store,
            &a,
            |_| false,
            || {
                cleaned.store(true, Ordering::SeqCst);
                Ok(0)
            },
        ));
        assert_eq!(result, Err(PurgeError::NotConfirmed));
        assert!(store.deleted().is_empty());
        assert!(!cleaned.load(Ordering::SeqCst));
    }

    #[test]
    fn second_pass_revalidates_each_key_before_delete_and_keeps_ledger() {
        let a = label_a();
        let good = valid_key(&a, "blob", &hex_of(4));
        let invalid = format!("{}blob/not-hex", a.as_str());
        let store = FakeStore::with_passes(vec![
            vec![Ok(good.clone())],
            vec![Ok(good.clone()), Ok(invalid.clone())],
        ]);
        let cleaned = AtomicBool::new(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(purge_account(
            &store,
            &a,
            |_| true,
            || {
                cleaned.store(true, Ordering::SeqCst);
                Ok(0)
            },
        ));
        assert_eq!(result, Err(PurgeError::InvalidKey));
        assert_eq!(store.deleted(), vec![good]);
        assert!(!cleaned.load(Ordering::SeqCst));
        assert!(!store.deleted().contains(&invalid));
    }

    #[test]
    fn delete_failure_keeps_ledger_untouched() {
        let a = label_a();
        let good1 = valid_key(&a, "blob", &hex_of(5));
        let good2 = valid_key(&a, "blob", &hex_of(6));
        let good3 = valid_key(&a, "manifest", &hex_of(7));
        let list = vec![Ok(good1.clone()), Ok(good2.clone()), Ok(good3)];
        let store = FakeStore::with_fail_key(vec![list.clone(), list], &good2);
        let cleaned = AtomicBool::new(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(purge_account(
            &store,
            &a,
            |_| true,
            || {
                cleaned.store(true, Ordering::SeqCst);
                Ok(0)
            },
        ));
        assert_eq!(result, Err(PurgeError::Storage));
        assert_eq!(store.deleted(), vec![good1]);
        assert!(!cleaned.load(Ordering::SeqCst));
    }

    #[test]
    fn delete_of_absent_key_in_object_store_is_treated_as_already_gone() {
        let a = label_a();
        let (key, _) = key_for(&a, ObjectKind::Blob, b"ausente");
        let mem = Arc::new(InMemory::new());
        let adapter = ObjectStorePurge::new(mem);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(adapter.delete_key(&key));
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn purge_deletes_only_target_account_and_clears_its_ledger_rows() {
        let a = label_a();
        let b = label_b();
        let dir = TempDir::new();
        let ledger = Ledger::open(dir.path().join("ledger.sqlite")).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mem = Arc::new(InMemory::new());
        let adapter = ObjectStorePurge::new(mem.clone());

        let (key_a1, id_a1) = key_for(&a, ObjectKind::Blob, b"a1");
        let (key_a2, id_a2) = key_for(&a, ObjectKind::Manifest, b"a2");
        let (key_b, id_b) = key_for(&b, ObjectKind::Blob, b"b1");
        let id_root = ObjectId::of(ObjectKind::Blob, b"root");
        let key_root = id_root.to_string();
        runtime.block_on(async {
            raw_put(&mem, &key_a1, b"a1").await;
            raw_put(&mem, &key_a2, b"a2").await;
            raw_put(&mem, &key_b, b"b1").await;
            raw_put(&mem, &key_root, b"root").await;
        });

        let Reserve::Reserved(owner_a1) = ledger
            .reserve(&a, &id_a1, cost_bytes(2), 1_000_000)
            .unwrap()
        else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner_a1).unwrap();
        let _pending_a2 = ledger
            .reserve(&a, &id_a2, cost_bytes(2), 1_000_000)
            .unwrap();
        let Reserve::Reserved(owner_b) =
            ledger.reserve(&b, &id_b, cost_bytes(2), 1_000_000).unwrap()
        else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner_b).unwrap();

        let report = runtime
            .block_on(purge_account(
                &adapter,
                &a,
                |scanned| scanned == 2,
                || ledger.purge_account(&a).map_err(|_| PurgeError::Ledger),
            ))
            .unwrap();
        assert_eq!(
            report,
            PurgeReport {
                scanned: 2,
                deleted: 2,
                ledger_rows: 2,
            }
        );
        runtime.block_on(async {
            assert!(!raw_exists(&mem, &key_a1).await);
            assert!(!raw_exists(&mem, &key_a2).await);
            assert!(raw_exists(&mem, &key_b).await);
            assert!(raw_exists(&mem, &key_root).await);
        });
        assert_eq!(ledger.usage_for_test(&a).unwrap(), (0, 0));
        assert_eq!(
            ledger.usage_for_test(&b).unwrap(),
            (cost_bytes(2) as i64, 1)
        );
    }

    #[test]
    fn ledger_failure_after_s3_success_is_repeatable() {
        let a = label_a();
        let (key, _) = key_for(&a, ObjectKind::Blob, b"x");
        let mem = Arc::new(InMemory::new());
        let adapter = ObjectStorePurge::new(mem.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(raw_put(&mem, &key, b"x"));

        let first = runtime.block_on(purge_account(
            &adapter,
            &a,
            |_| true,
            || Err(PurgeError::Ledger),
        ));
        assert_eq!(first, Err(PurgeError::Ledger));
        assert!(!runtime.block_on(raw_exists(&mem, &key)));

        let second = runtime
            .block_on(purge_account(&adapter, &a, |_| true, || Ok(0)))
            .unwrap();
        assert_eq!(
            second,
            PurgeReport {
                scanned: 0,
                deleted: 0,
                ledger_rows: 0,
            }
        );
    }

    #[test]
    fn running_the_same_purge_twice_is_idempotent() {
        let a = label_a();
        let (key1, id1) = key_for(&a, ObjectKind::Blob, b"y1");
        let (key2, id2) = key_for(&a, ObjectKind::Manifest, b"y2");
        let dir = TempDir::new();
        let ledger = Ledger::open(dir.path().join("ledger.sqlite")).unwrap();
        ledger.reserve(&a, &id1, cost_bytes(2), 1_000_000).unwrap();
        let Reserve::Reserved(owner) = ledger.reserve(&a, &id2, cost_bytes(2), 1_000_000).unwrap()
        else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner).unwrap();
        let mem = Arc::new(InMemory::new());
        let adapter = ObjectStorePurge::new(mem.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            raw_put(&mem, &key1, b"y1").await;
            raw_put(&mem, &key2, b"y2").await;
        });

        let first = runtime
            .block_on(purge_account(
                &adapter,
                &a,
                |_| true,
                || ledger.purge_account(&a).map_err(|_| PurgeError::Ledger),
            ))
            .unwrap();
        assert_eq!(
            first,
            PurgeReport {
                scanned: 2,
                deleted: 2,
                ledger_rows: 2,
            }
        );
        let second = runtime
            .block_on(purge_account(
                &adapter,
                &a,
                |_| true,
                || ledger.purge_account(&a).map_err(|_| PurgeError::Ledger),
            ))
            .unwrap();
        assert_eq!(second, PurgeReport::default());
        assert_eq!(ledger.usage_for_test(&a).unwrap(), (0, 0));
    }

    fn valid_env() -> HashMap<String, String> {
        HashMap::from([
            (
                PURGE_ENV_LEDGER_PATH.to_string(),
                "/tmp/arca-ledger.sqlite".to_string(),
            ),
            (
                PURGE_ENV_S3_ENDPOINT.to_string(),
                "https://s3.example".to_string(),
            ),
            (PURGE_ENV_S3_REGION.to_string(), "us-west-004".to_string()),
            (PURGE_ENV_S3_BUCKET.to_string(), "arca-backup".to_string()),
            (PURGE_ENV_S3_ACCESS_KEY_ID.to_string(), "id".to_string()),
            (
                PURGE_ENV_S3_SECRET_ACCESS_KEY.to_string(),
                "segredo-muito-secreto".to_string(),
            ),
        ])
    }

    #[test]
    fn config_parses_own_env_and_redacts_debug() {
        let map = valid_env();
        let config = PurgeConfig::from_lookup(|name| map.get(name).cloned()).unwrap();
        assert_eq!(
            config.ledger_path,
            std::path::PathBuf::from("/tmp/arca-ledger.sqlite")
        );
        assert_eq!(config.endpoint, "https://s3.example");
        assert_eq!(config.secret_access_key.as_str(), "segredo-muito-secreto");
        assert!(!config.allow_http);
        let debug = format!("{config:?}");
        assert!(!debug.contains("segredo-muito-secreto"), "{debug}");
        assert!(!debug.contains("s3.example"), "{debug}");
        assert!(!debug.contains("id\""), "{debug}");
    }

    #[test]
    fn config_rejects_missing_or_invalid_settings_without_echoing_values() {
        let keys = [
            PURGE_ENV_LEDGER_PATH,
            PURGE_ENV_S3_ENDPOINT,
            PURGE_ENV_S3_REGION,
            PURGE_ENV_S3_BUCKET,
            PURGE_ENV_S3_ACCESS_KEY_ID,
            PURGE_ENV_S3_SECRET_ACCESS_KEY,
        ];
        let mut failures = Vec::new();
        for missing in keys {
            let mut map = valid_env();
            map.remove(missing);
            let result = PurgeConfig::from_lookup(|name| map.get(name).cloned());
            if result.is_ok() {
                failures.push(format!("aceitou sem {missing}"));
            }
        }
        let mut http = valid_env();
        http.insert(
            PURGE_ENV_S3_ENDPOINT.to_string(),
            "http://s3.example".to_string(),
        );
        if PurgeConfig::from_lookup(|name| http.get(name).cloned()).is_ok() {
            failures.push("aceitou http sem allow_http".to_string());
        }
        let mut bad_bool = valid_env();
        bad_bool.insert(PURGE_ENV_S3_ALLOW_HTTP.to_string(), "sim".to_string());
        if PurgeConfig::from_lookup(|name| bad_bool.get(name).cloned()).is_ok() {
            failures.push("aceitou bool inválido".to_string());
        }
        let mut control = valid_env();
        control.insert(
            PURGE_ENV_S3_SECRET_ACCESS_KEY.to_string(),
            "segredo\ncom-controle".to_string(),
        );
        let err = PurgeConfig::from_lookup(|name| control.get(name).cloned()).unwrap_err();
        let text = format!("{err} {err:?}");
        if text.contains("segredo") || text.contains("controle") {
            failures.push(format!("erro vazou valor: {text}"));
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
