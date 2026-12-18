//! Ferramenta de exclusão definitiva de uma conta (`arca-gateway-purge`, P-50 fatia 3d).
//!
//! O alvo é sempre uma conta identificada pelo `account_id` canônico (UUID v7); o prefixo
//! `acct-<sha256>/` é derivado por `AccountLabel::of`. A exclusão faz duas passadas de
//! listagem sob o prefixo da conta: a primeira valida todas as chaves sem apagar nada; a
//! segunda relê a listagem e revalida cada chave antes de cada `delete`; uma listagem final
//! confirma que o prefixo ficou vazio (depende da consistência do `list` do provedor; em
//! listagem eventualmente consistente a recusa é conservadora, e o comportamento não foi
//! medido em S3/Garage/B2 reais). Qualquer chave fora do padrão
//! `acct-<64 hex>/(blob|manifest)/<64 hex>` aborta a operação. Só depois da listagem final
//! vazia o ledger SQLite tem as linhas daquela conta apagadas. Uma execução interrompida pode
//! ser repetida: chaves já ausentes são consideradas apagadas e o `DELETE` no SQLite é
//! idempotente.
//!
//! A credencial S3 de exclusão é lida só de variáveis próprias (`ARCA_GATEWAY_PURGE_*`), nunca
//! das variáveis do gateway, e `Debug` da configuração não mostra segredo. O gateway continua
//! sem permissão de apagar.
//!
//! Coordenação com o gateway (ADR 0019 item 9): o fluxo do binário é [`purge_account_guarded`]:
//! depois da confirmação, o callback `begin` abre/cria o lock da conta, commita o tombstone
//! `purging` e espera o `flock` exclusivo dos `PUT` em voo; o `cleanup` apaga as linhas da conta
//! e marca `purged` na mesma transação. Enquanto `purging`/`purged`, o gateway recusa `PUT` com
//! `410` (a leitura `GET`/`HEAD`/`LIST` não consulta o tombstone). Falhar ao abrir/criar o lock
//! ou ao commitar `purging` aborta sem tombstone; falha depois no `flock` exclusivo deixa a conta
//! tumbada (`purging`) sem nada apagado, e o operador repete o purge para concluir. Chave fora
//! do padrão que só apareça na segunda passada aborta depois de apagar as anteriores e precisa
//! ser removida manualmente. `deleted` conta chaves processadas, inclusive as que já não
//! existiam (tratadas como já apagadas).
//!
//! Limites operacionais: `flock` consultivo e só Unix (fora dele o purge recusa rodar), mesmo
//! caminho/volume canonicalizado do ledger para gateway e purge (o arquivo de lock não pode ser
//! apagado/reposto durante a operação), instância única do gateway; `begin_purge` espera o lock
//! exclusivo sem prazo próprio (o teto é o prazo/retry de cada `PUT` em voo no S3); um gateway
//! anterior ao item 9 não respeita o tombstone; se o gateway morrer no meio de um `PUT` já
//! entregue ao S3, é preciso repetir o purge; o `DELETE` de até 900 mil linhas pode passar do
//! `busy_timeout` de 5 s e dar `503` a outra conta. Versionamento/Object Lock, logs externos e
//! cópias do bucket não são apagados por esta ferramenta.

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
    #[error("objects remain under the account prefix after delete")]
    Incomplete,
    #[error("ledger operation failed")]
    Ledger,
    #[error("purge was not confirmed; nothing was deleted")]
    NotConfirmed,
    #[error("account lock failed")]
    Lock,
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
        label: &'a AccountLabel,
        key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), PurgeError>> + Send + 'a>>;
}

fn map_list_item(
    item: Result<object_store::ObjectMeta, object_store::Error>,
) -> Result<String, PurgeError> {
    match item {
        Ok(meta) => Ok(meta.location.as_ref().to_string()),
        Err(_) => Err(PurgeError::Storage),
    }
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
        // `Path` normaliza a barra final; a listagem é por segmento e `is_valid_key` confere o
        // prefixo completo em cada chave antes de qualquer uso.
        let prefix = Path::from(label.as_str().trim_end_matches('/'));
        let stream = self.store.list(Some(&prefix));
        Box::pin(stream.map(map_list_item))
    }

    fn delete_key<'a>(
        &'a self,
        label: &'a AccountLabel,
        key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), PurgeError>> + Send + 'a>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            if !is_valid_key(key, label) {
                return Err(PurgeError::InvalidKey);
            }
            let path = Path::parse(key).map_err(|_| PurgeError::Storage)?;
            map_delete_result(store.delete(&path).await)
        })
    }
}

fn map_delete_result(result: Result<(), object_store::Error>) -> Result<(), PurgeError> {
    match result {
        Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
        Err(_) => Err(PurgeError::Storage),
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
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    line == account_id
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

/// Fluxo completo para os testes: como [`purge_account_guarded`] com um `begin` vazio (o
/// binário usa sempre o guardado, que grava o tombstone e toma o lock exclusivo).
#[cfg(test)]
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
    purge_account_guarded(store, label, confirm, || Ok(()), cleanup).await
}

/// Chama `begin` depois da confirmação e mantém o guarda devolvido até o fim (o purge do
/// binário grava `purging` e toma o `flock` exclusivo ali; ADR 0019 item 9). A variante sem
/// guarda fica só para os testes.
pub async fn purge_account_guarded<S: PurgeStore + ?Sized, F, B, G, C>(
    store: &S,
    label: &AccountLabel,
    confirm: F,
    begin: B,
    cleanup: C,
) -> Result<PurgeReport, PurgeError>
where
    F: FnOnce(u64) -> bool,
    B: FnOnce() -> Result<G, PurgeError>,
    C: FnOnce() -> Result<u64, PurgeError>,
{
    let scanned = scan_account(store, label).await?;
    // O guarda (lock exclusivo da conta) fica vivo até o fim, inclusive depois da listagem
    // final e do cleanup do ledger; o `begin` já gravou `purging` antes de esperar o lock.
    let _guard = begin()?;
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
            store.delete_key(label, &key).await?;
            deleted += 1;
        }
    }
    // Listagem final: se um provedor de listagem paginada pular chaves ao apagar durante a
    // paginação, ou se alguma chave sobreviver ao delete, o ledger não é limpo.
    {
        let mut stream = store.list_keys(label);
        if let Some(item) = stream.next().await {
            let key = item?;
            if !is_valid_key(&key, label) {
                return Err(PurgeError::InvalidKey);
            }
            return Err(PurgeError::Incomplete);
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
        // Revalida o que os campos públicos poderiam ter contornado (mesmas regras de
        // `S3Store::new`; duplicadas para não expor um cliente com delete pelo `arca-core`).
        if !plain(&self.region)
            || !plain(&self.bucket)
            || !plain(&self.access_key_id)
            || !plain(self.secret_access_key.as_str())
            || !valid_endpoint(&self.endpoint, self.allow_http)
        {
            return Err(PurgeConfigError::InvalidS3Config);
        }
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
    use crate::ledger::{cost_bytes, Ledger, Reserve, Tombstone};
    use crate::testutil::{label_a, label_b, TempDir};
    use arca_core::object::{ObjectId, ObjectKind};
    use futures_util::stream;
    use object_store::memory::InMemory;
    use object_store::path::Path;
    use object_store::{ObjectStoreExt, PutPayload};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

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

    #[derive(Clone)]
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
            _label: &'a AccountLabel,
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
            format!("{account}\n\n"),
            format!("{account}\r\r"),
            format!("{account}\r"),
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
    fn purge_with_invalid_key_in_first_pass_does_not_confirm_or_delete() {
        let a = label_a();
        let invalid = format!("{}blob/not-hex", a.as_str());
        let store = FakeStore::with_passes(vec![vec![Ok(invalid)]]);
        let confirmed = AtomicBool::new(false);
        let cleaned = AtomicBool::new(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(purge_account(
            &store,
            &a,
            |_| {
                confirmed.store(true, Ordering::SeqCst);
                true
            },
            || {
                cleaned.store(true, Ordering::SeqCst);
                Ok(0)
            },
        ));
        assert_eq!(result, Err(PurgeError::InvalidKey));
        assert!(!confirmed.load(Ordering::SeqCst));
        assert!(store.deleted().is_empty());
        assert!(!cleaned.load(Ordering::SeqCst));
    }

    #[test]
    fn list_error_in_first_pass_does_not_confirm_delete_or_clean() {
        let a = label_a();
        let good = valid_key(&a, "blob", &hex_of(9));
        let store = FakeStore::with_passes(vec![vec![Ok(good), Err(PurgeError::Storage)]]);
        let confirmed = AtomicBool::new(false);
        let cleaned = AtomicBool::new(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(purge_account(
            &store,
            &a,
            |_| {
                confirmed.store(true, Ordering::SeqCst);
                true
            },
            || {
                cleaned.store(true, Ordering::SeqCst);
                Ok(0)
            },
        ));
        assert_eq!(result, Err(PurgeError::Storage));
        assert!(!confirmed.load(Ordering::SeqCst));
        assert!(store.deleted().is_empty());
        assert!(!cleaned.load(Ordering::SeqCst));
    }

    #[test]
    fn list_error_in_second_pass_keeps_ledger_and_deletes_nothing() {
        let a = label_a();
        let good = valid_key(&a, "blob", &hex_of(8));
        let store = FakeStore::with_passes(vec![vec![Ok(good)], vec![Err(PurgeError::Storage)]]);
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
        assert!(store.deleted().is_empty());
        assert!(!cleaned.load(Ordering::SeqCst));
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
        let result = runtime.block_on(adapter.delete_key(&a, &key));
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn adapter_refuses_key_outside_label_without_touching_the_store() {
        let a = label_a();
        let b = label_b();
        let (key_b, _) = key_for(&b, ObjectKind::Blob, b"de-outra-conta");
        let mem = Arc::new(InMemory::new());
        let adapter = ObjectStorePurge::new(mem.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(raw_put(&mem, &key_b, b"de-outra-conta"));
        let result = runtime.block_on(adapter.delete_key(&a, &key_b));
        assert_eq!(result, Err(PurgeError::InvalidKey));
        assert!(runtime.block_on(raw_exists(&mem, &key_b)));
    }

    #[test]
    fn list_error_in_final_pass_keeps_ledger_and_fails() {
        let a = label_a();
        let good = valid_key(&a, "blob", &hex_of(11));
        let store = FakeStore::with_passes(vec![
            vec![Ok(good.clone())],
            vec![Ok(good.clone())],
            vec![Err(PurgeError::Storage)],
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
        assert_eq!(result, Err(PurgeError::Storage));
        assert_eq!(store.deleted(), vec![good]);
        assert!(!cleaned.load(Ordering::SeqCst));
    }

    #[test]
    fn leftover_after_delete_keeps_ledger_and_fails() {
        let a = label_a();
        let good = valid_key(&a, "blob", &hex_of(10));
        let store = FakeStore::with_passes(vec![
            vec![Ok(good.clone())],
            vec![Ok(good.clone())],
            vec![Ok(good.clone())],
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
        assert_eq!(result, Err(PurgeError::Incomplete));
        assert_eq!(store.deleted(), vec![good]);
        assert!(!cleaned.load(Ordering::SeqCst));
    }

    #[test]
    fn delete_result_treats_not_found_as_gone_and_other_errors_as_storage() {
        assert_eq!(map_delete_result(Ok(())), Ok(()));
        let not_found = object_store::Error::NotFound {
            path: "x".to_string(),
            source: Box::new(std::io::Error::other("x")),
        };
        assert_eq!(map_delete_result(Err(not_found)), Ok(()));
        let unsupported = object_store::Error::NotSupported {
            source: Box::new(std::io::Error::other("x")),
        };
        assert_eq!(
            map_delete_result(Err(unsupported)),
            Err(PurgeError::Storage)
        );
        let list_error = object_store::Error::NotSupported {
            source: Box::new(std::io::Error::other("x")),
        };
        assert_eq!(map_list_item(Err(list_error)), Err(PurgeError::Storage));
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
    fn lock_error_text_is_fixed() {
        assert_eq!(PurgeError::Lock.to_string(), "account lock failed");
    }

    #[test]
    fn purge_guarded_calls_begin_after_confirm_and_before_cleanup() {
        let a = label_a();
        let key = valid_key(&a, "blob", VALID_HEX);
        let fake = FakeStore::with_passes(vec![vec![Ok(key.clone())], vec![Ok(key)]]);
        let order = Arc::new(Mutex::new(Vec::new()));
        let begin_order = Arc::clone(&order);
        let cleanup_order = Arc::clone(&order);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let report = runtime
            .block_on(purge_account_guarded(
                &fake,
                &a,
                |scanned| scanned == 1,
                move || {
                    begin_order.lock().unwrap().push("begin");
                    Ok(())
                },
                move || {
                    cleanup_order.lock().unwrap().push("cleanup");
                    Ok(1)
                },
            ))
            .unwrap();
        assert_eq!(
            *order.lock().unwrap(),
            vec!["begin", "cleanup"],
            "relatório {report:?}"
        );
    }

    #[test]
    fn purge_guarded_does_not_call_begin_when_confirmation_denied_or_first_pass_invalid() {
        let a = label_a();
        let good = valid_key(&a, "blob", VALID_HEX);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let denied = FakeStore::with_passes(vec![vec![Ok(good.clone())]]);
        let begin_denied = AtomicBool::new(false);
        let result = runtime.block_on(purge_account_guarded(
            &denied,
            &a,
            |_| false,
            || {
                begin_denied.store(true, Ordering::SeqCst);
                Ok(())
            },
            || Ok(0),
        ));
        assert_eq!(result, Err(PurgeError::NotConfirmed));
        assert!(!begin_denied.load(Ordering::SeqCst));
        assert!(denied.deleted().is_empty());

        let invalid = FakeStore::with_passes(vec![vec![Ok(format!("{}blob/not-hex", a.as_str()))]]);
        let begin_invalid = AtomicBool::new(false);
        let result = runtime.block_on(purge_account_guarded(
            &invalid,
            &a,
            |_| true,
            || {
                begin_invalid.store(true, Ordering::SeqCst);
                Ok(())
            },
            || Ok(0),
        ));
        assert_eq!(result, Err(PurgeError::InvalidKey));
        assert!(!begin_invalid.load(Ordering::SeqCst));
        assert!(invalid.deleted().is_empty());
    }

    #[test]
    fn purge_waits_for_in_flight_put_then_deletes_and_marks_purged() {
        let a = label_a();
        let (key, id) = key_for(&a, ObjectKind::Blob, b"wait");
        let dir = TempDir::new();
        let ledger = Ledger::open(dir.path().join("ledger.sqlite")).unwrap();
        let Reserve::Reserved(owner) = ledger.reserve(&a, &id, cost_bytes(4), 1_000_000).unwrap()
        else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner).unwrap();
        let fake = FakeStore::with_passes(vec![vec![Ok(key.clone())], vec![Ok(key.clone())]]);
        let shared = ledger
            .try_lock_shared(&a)
            .unwrap()
            .expect("lock compartilhado livre");
        let ledger_thread = ledger.clone();
        let fake_thread = fake.clone();
        let label = a.clone();
        let handle = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(purge_account_guarded(
                &fake_thread,
                &label,
                |scanned| scanned == 1,
                || {
                    ledger_thread
                        .begin_purge(&label)
                        .map_err(|_| PurgeError::Lock)
                },
                || {
                    ledger_thread
                        .purge_account(&label)
                        .map_err(|_| PurgeError::Ledger)
                },
            ))
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if ledger.tombstone_state(&a).unwrap() == Some(Tombstone::Purging) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "purge não gravou purging antes de esperar o lock"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !handle.is_finished(),
            "purge não deve concluir com PUT em voo"
        );
        assert!(fake.deleted().is_empty());
        drop(shared);
        let report = handle.join().unwrap().unwrap();
        assert_eq!(
            report,
            PurgeReport {
                scanned: 1,
                deleted: 1,
                ledger_rows: 1,
            }
        );
        assert_eq!(ledger.tombstone_state(&a).unwrap(), Some(Tombstone::Purged));
        assert_eq!(ledger.usage_for_test(&a).unwrap(), (0, 0));
        assert_eq!(fake.deleted(), vec![key]);
    }

    #[test]
    fn purge_failure_after_tombstone_keeps_purging_and_retry_ends_purged() {
        let a = label_a();
        let (key, id) = key_for(&a, ObjectKind::Blob, b"retry");
        let dir = TempDir::new();
        let ledger = Ledger::open(dir.path().join("ledger.sqlite")).unwrap();
        let Reserve::Reserved(owner) = ledger.reserve(&a, &id, cost_bytes(5), 1_000_000).unwrap()
        else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let failing =
            FakeStore::with_fail_key(vec![vec![Ok(key.clone())], vec![Ok(key.clone())]], &key);
        let first = runtime.block_on(purge_account_guarded(
            &failing,
            &a,
            |_| true,
            || ledger.begin_purge(&a).map_err(|_| PurgeError::Lock),
            || ledger.purge_account(&a).map_err(|_| PurgeError::Ledger),
        ));
        assert_eq!(first, Err(PurgeError::Storage));
        assert_eq!(
            ledger.tombstone_state(&a).unwrap(),
            Some(Tombstone::Purging)
        );
        assert_eq!(ledger.usage_for_test(&a).unwrap(), (4096, 1));

        let working = FakeStore::with_passes(vec![vec![Ok(key.clone())], vec![Ok(key)]]);
        let second = runtime
            .block_on(purge_account_guarded(
                &working,
                &a,
                |_| true,
                || ledger.begin_purge(&a).map_err(|_| PurgeError::Lock),
                || ledger.purge_account(&a).map_err(|_| PurgeError::Ledger),
            ))
            .unwrap();
        assert_eq!(
            second,
            PurgeReport {
                scanned: 1,
                deleted: 1,
                ledger_rows: 1,
            }
        );
        assert_eq!(ledger.tombstone_state(&a).unwrap(), Some(Tombstone::Purged));

        let empty = FakeStore::with_passes(Vec::new());
        let third = runtime
            .block_on(purge_account_guarded(
                &empty,
                &a,
                |_| true,
                || ledger.begin_purge(&a).map_err(|_| PurgeError::Lock),
                || ledger.purge_account(&a).map_err(|_| PurgeError::Ledger),
            ))
            .unwrap();
        assert_eq!(third, PurgeReport::default());
        assert_eq!(ledger.tombstone_state(&a).unwrap(), Some(Tombstone::Purged));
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
    fn empty_bucket_still_cleans_the_ledger_rows() {
        let a = label_a();
        let (_, id1) = key_for(&a, ObjectKind::Blob, b"z1");
        let (_, id2) = key_for(&a, ObjectKind::Manifest, b"z2");
        let dir = TempDir::new();
        let ledger = Ledger::open(dir.path().join("ledger.sqlite")).unwrap();
        let Reserve::Reserved(owner1) = ledger.reserve(&a, &id1, cost_bytes(2), 1_000_000).unwrap()
        else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner1).unwrap();
        let _pending = ledger.reserve(&a, &id2, cost_bytes(2), 1_000_000).unwrap();
        let mem = Arc::new(InMemory::new());
        let adapter = ObjectStorePurge::new(mem);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let report = runtime
            .block_on(purge_account(
                &adapter,
                &a,
                |scanned| scanned == 0,
                || ledger.purge_account(&a).map_err(|_| PurgeError::Ledger),
            ))
            .unwrap();
        assert_eq!(
            report,
            PurgeReport {
                scanned: 0,
                deleted: 0,
                ledger_rows: 2,
            }
        );
        assert_eq!(ledger.usage_for_test(&a).unwrap(), (0, 0));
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

    // ---- integração com um S3 de verdade (Garage no CI) ----
    //
    // Só rodam com as variáveis `ARCA_S3_TEST_*` (o job `s3-garage` as define); sem elas,
    // passam sem fazer nada, para o `cargo test` comum não precisar de servidor. O bucket é
    // compartilhado com os testes de `arca-core`: as chaves aqui ficam sob o prefixo das
    // contas (`acct-<sha256>/`) e são únicas por execução.

    fn integration_store() -> Option<Arc<dyn ObjectStore>> {
        let var = |key: &str| std::env::var(key).ok();
        let settings = (|| {
            Some((
                var("ARCA_S3_TEST_ENDPOINT")?,
                var("ARCA_S3_TEST_REGION").unwrap_or_else(|| "garage".to_string()),
                var("ARCA_S3_TEST_BUCKET")?,
                var("ARCA_S3_TEST_KEY")?,
                var("ARCA_S3_TEST_SECRET")?,
            ))
        })();
        // o job `s3-garage` exige o servidor: sem as variáveis o teste falha, não passa vazio
        assert!(
            settings.is_some() || std::env::var_os("ARCA_S3_TEST_REQUIRED").is_none(),
            "ARCA_S3_TEST_REQUIRED está definida mas faltam variáveis ARCA_S3_TEST_*"
        );
        let (endpoint, region, bucket, key_id, secret) = settings?;
        let store = AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_region(region)
            .with_bucket_name(bucket)
            .with_access_key_id(key_id)
            .with_secret_access_key(secret)
            .with_virtual_hosted_style_request(false)
            .with_client_options(ClientOptions::new().with_allow_http(true))
            .build()
            .unwrap();
        Some(Arc::new(store))
    }

    fn unique_nonce() -> String {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let mut hex = String::with_capacity(32);
        for byte in random {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    }

    async fn store_put(store: &dyn ObjectStore, key: &str, data: &[u8]) {
        store
            .put(&Path::parse(key).unwrap(), PutPayload::from(data.to_vec()))
            .await
            .unwrap();
    }

    async fn store_exists(store: &dyn ObjectStore, key: &str) -> bool {
        store.head(&Path::parse(key).unwrap()).await.is_ok()
    }

    async fn store_delete(store: &dyn ObjectStore, key: &str) {
        store.delete(&Path::parse(key).unwrap()).await.unwrap();
    }

    #[tokio::test]
    async fn real_s3_purge_deletes_only_target_account_and_clears_ledger() {
        let Some(store) = integration_store() else {
            return;
        };
        let adapter = ObjectStorePurge::new(Arc::clone(&store));
        let a = label_a();
        let b = label_b();
        let nonce = unique_nonce();
        let data_a1 = format!("{nonce}-a1").into_bytes();
        let data_a2 = format!("{nonce}-a2").into_bytes();
        let data_b = format!("{nonce}-b").into_bytes();
        let (key_a1, id_a1) = key_for(&a, ObjectKind::Blob, &data_a1);
        let (key_a2, id_a2) = key_for(&a, ObjectKind::Manifest, &data_a2);
        let (key_b, id_b) = key_for(&b, ObjectKind::Blob, &data_b);
        let data_root = format!("{nonce}-root").into_bytes();
        let key_root = ObjectId::of(ObjectKind::Blob, &data_root).to_string();
        for (key, data) in [
            (&key_a1, &data_a1),
            (&key_a2, &data_a2),
            (&key_b, &data_b),
            (&key_root, &data_root),
        ] {
            store_put(store.as_ref(), key, data).await;
        }

        let dir = TempDir::new();
        let ledger = Ledger::open(dir.path().join("ledger.sqlite")).unwrap();
        let Reserve::Reserved(owner_a1) = ledger
            .reserve(&a, &id_a1, cost_bytes(data_a1.len() as u64), 1_000_000)
            .unwrap()
        else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner_a1).unwrap();
        let _pending_a2 = ledger
            .reserve(&a, &id_a2, cost_bytes(data_a2.len() as u64), 1_000_000)
            .unwrap();
        let Reserve::Reserved(owner_b) = ledger
            .reserve(&b, &id_b, cost_bytes(data_b.len() as u64), 1_000_000)
            .unwrap()
        else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner_b).unwrap();

        let report = purge_account(
            &adapter,
            &a,
            |scanned| scanned == 2,
            || ledger.purge_account(&a).map_err(|_| PurgeError::Ledger),
        )
        .await
        .unwrap();
        assert_eq!(
            report,
            PurgeReport {
                scanned: 2,
                deleted: 2,
                ledger_rows: 2,
            }
        );
        assert!(!store_exists(store.as_ref(), &key_a1).await);
        assert!(!store_exists(store.as_ref(), &key_a2).await);
        assert!(store_exists(store.as_ref(), &key_b).await);
        assert!(store_exists(store.as_ref(), &key_root).await);
        assert_eq!(ledger.usage_for_test(&a).unwrap(), (0, 0));
        assert_eq!(
            ledger.usage_for_test(&b).unwrap(),
            (cost_bytes(data_b.len() as u64) as i64, 1)
        );
        store_delete(store.as_ref(), &key_b).await;
        store_delete(store.as_ref(), &key_root).await;
    }

    #[tokio::test]
    async fn real_s3_purge_paginates_past_one_thousand_objects_and_confirms_empty() {
        let Some(store) = integration_store() else {
            return;
        };
        let adapter = ObjectStorePurge::new(Arc::clone(&store));
        // Contas próprias desta execução: os dois testes `real_s3_purge_*` rodam em paralelo
        // no mesmo bucket e não podem enxergar as chaves um do outro.
        let a =
            AccountLabel::of(&AccountId::parse("0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f92").unwrap());
        let b =
            AccountLabel::of(&AccountId::parse("0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f93").unwrap());
        let nonce = unique_nonce();
        let total = 1_100usize;
        for index in 0..total {
            let data = format!("{nonce}-{index}").into_bytes();
            let (key, _) = key_for(&a, ObjectKind::Blob, &data);
            store_put(store.as_ref(), &key, &data).await;
        }
        let data_b = format!("{nonce}-b").into_bytes();
        let (key_b, _) = key_for(&b, ObjectKind::Blob, &data_b);
        store_put(store.as_ref(), &key_b, &data_b).await;

        let report = purge_account(&adapter, &a, |scanned| scanned == total as u64, || Ok(0))
            .await
            .unwrap();
        assert_eq!(
            report,
            PurgeReport {
                scanned: total as u64,
                deleted: total as u64,
                ledger_rows: 0,
            }
        );
        let mut remaining = Vec::new();
        let mut keys = adapter.list_keys(&a);
        while let Some(item) = keys.next().await {
            remaining.push(item.unwrap());
        }
        assert!(
            remaining.is_empty(),
            "sobraram {} chaves após apagar {}",
            remaining.len(),
            total
        );
        assert!(store_exists(store.as_ref(), &key_b).await);
        store_delete(store.as_ref(), &key_b).await;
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
            (
                PURGE_ENV_S3_ACCESS_KEY_ID.to_string(),
                "id-unico".to_string(),
            ),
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
        for forbidden in [
            "segredo-muito-secreto",
            "s3.example",
            "arca-backup",
            "us-west-004",
            "arca-ledger.sqlite",
            "id-unico",
        ] {
            assert!(!debug.contains(forbidden), "{forbidden} em {debug}");
        }
    }

    #[test]
    fn build_store_revalidates_public_fields() {
        let map = valid_env();
        let mut config = PurgeConfig::from_lookup(|name| map.get(name).cloned()).unwrap();
        config.endpoint = "http://s3.example".to_string();
        config.allow_http = false;
        assert_eq!(
            config.build_store().err(),
            Some(PurgeConfigError::InvalidS3Config)
        );
        let mut config = PurgeConfig::from_lookup(|name| map.get(name).cloned()).unwrap();
        config.region = String::new();
        assert_eq!(
            config.build_store().err(),
            Some(PurgeConfigError::InvalidS3Config)
        );
    }

    #[test]
    fn config_accepts_http_only_with_allow_http_and_parses_explicit_booleans() {
        let mut map = valid_env();
        map.insert(
            PURGE_ENV_S3_ENDPOINT.to_string(),
            "http://127.0.0.1:3900".to_string(),
        );
        map.insert(PURGE_ENV_S3_ALLOW_HTTP.to_string(), "true".to_string());
        let config = PurgeConfig::from_lookup(|name| map.get(name).cloned()).unwrap();
        assert!(config.allow_http);

        map.insert(
            PURGE_ENV_S3_ENDPOINT.to_string(),
            "https://s3.example".to_string(),
        );
        map.insert(PURGE_ENV_S3_ALLOW_HTTP.to_string(), "false".to_string());
        let config = PurgeConfig::from_lookup(|name| map.get(name).cloned()).unwrap();
        assert!(!config.allow_http);
    }

    #[test]
    fn purge_config_does_not_fall_back_to_gateway_env_names() {
        let pairs = [
            (PURGE_ENV_LEDGER_PATH, "ARCA_GATEWAY_LEDGER_PATH"),
            (PURGE_ENV_S3_ENDPOINT, "ARCA_GATEWAY_S3_ENDPOINT"),
            (PURGE_ENV_S3_REGION, "ARCA_GATEWAY_S3_REGION"),
            (PURGE_ENV_S3_BUCKET, "ARCA_GATEWAY_S3_BUCKET"),
            (PURGE_ENV_S3_ACCESS_KEY_ID, "ARCA_GATEWAY_S3_ACCESS_KEY_ID"),
            (
                PURGE_ENV_S3_SECRET_ACCESS_KEY,
                "ARCA_GATEWAY_S3_SECRET_ACCESS_KEY",
            ),
        ];
        let mut failures = Vec::new();
        for (purge_key, gateway_key) in pairs {
            let mut map = valid_env();
            let value = map.remove(purge_key).unwrap();
            map.insert(gateway_key.to_string(), value);
            if PurgeConfig::from_lookup(|name| map.get(name).cloned()).is_ok() {
                failures.push(format!("aceitou {gateway_key} no lugar de {purge_key}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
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
            let mut empty = valid_env();
            empty.insert(missing.to_string(), String::new());
            if PurgeConfig::from_lookup(|name| empty.get(name).cloned()).is_ok() {
                failures.push(format!("aceitou vazio em {missing}"));
            }
        }
        for endpoint in [
            "https://",
            "ftp://s3.example",
            "https://a b",
            "https://s3.example@x",
        ] {
            let mut map = valid_env();
            map.insert(PURGE_ENV_S3_ENDPOINT.to_string(), endpoint.to_string());
            if PurgeConfig::from_lookup(|name| map.get(name).cloned()).is_ok() {
                failures.push(format!("aceitou endpoint inválido {endpoint}"));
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
