//! Backend S3-compatível (Fase 3, `SPEC-TECNICA.md` §4, ADR 0007 e 0008): o `BlobStore` sobre
//! `object_store`. A chave do objeto é `<tipo>/<hex>`, a mesma do disco.
//!
//! O backend não é confiável para integridade: a leitura segue por `verified_get`, e o `put`
//! recusa bytes que não têm o hash do id antes de ir à rede. Nenhum erro carrega o texto do
//! `object_store` (traz caminho e, às vezes, endpoint), só o tipo (`io::ErrorKind`).
//!
//! `delete` é `Unsupported` como no hub: apagar um backup é irreversível e a v1 não tem coleta
//! de lixo (ADR 0011, retenção P-05).
//!
//! Limites conhecidos: o `object_store` não distingue timeout de recusa de conexão no erro que
//! devolve, então os dois viram `Other`; e o `reqwest` dele honra `HTTP_PROXY`/`HTTPS_PROXY` do
//! ambiente (a requisição é assinada e o corpo já é cifrado, ao contrário do token do hub).

use crate::object::{ObjectId, ObjectKind};
use crate::server::{MAX_BLOB_OBJECT_BYTES, MAX_MANIFEST_OBJECT_BYTES};
use crate::store::{BlobStore, Capabilities, StoreError};
use futures_util::StreamExt;
use object_store::aws::AmazonS3Builder;
use object_store::path::Path;
use object_store::prefix::PrefixStore;
use object_store::{ClientOptions, ObjectStore, ObjectStoreExt, PutPayload, RetryConfig};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Como falar com o bucket. `Debug` não mostra endpoint, bucket nem credenciais.
#[derive(Clone)]
pub struct S3Config {
    /// `https://s3.us-west-004.backblazeb2.com`, `http://127.0.0.1:3900` (só com `allow_http`).
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    /// Aceita `http` em qualquer host. Padrão `false`: a requisição é assinada, mas o objeto
    /// (cifrado) e os nomes andariam em claro.
    pub allow_http: bool,
    /// O que o provedor garante para `list` (ver `Capabilities`). Padrão `false`: só ligue
    /// para um provedor que você sabe que lista o que acabou de gravar.
    pub consistent_list: bool,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("consistent_list", &self.consistent_list)
            .finish_non_exhaustive()
    }
}

/// Configuração recusada antes de qualquer rede. Sem o valor recusado (pode ser um segredo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum S3Error {
    #[error("invalid S3 configuration")]
    InvalidConfig,
    #[error("plain http endpoint requires allow_http")]
    InsecureEndpoint,
    /// O prefixo de conta não é `acct-<64 hex minúsculos>/` (ADR 0019 item 3, P-50 S1).
    #[error("invalid account prefix")]
    InvalidPrefix,
}

/// O bucket como um `BlobStore`.
#[derive(Clone)]
pub struct S3Store {
    store: Arc<dyn ObjectStore>,
    consistent_list: bool,
    /// Teto de bytes por objeto; `None` = o padrão do tipo (`MAX_*_OBJECT_BYTES`).
    max_object_bytes: Option<u64>,
    max_list_ids: usize,
}

impl std::fmt::Debug for S3Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Store").finish_non_exhaustive()
    }
}

/// Ids que uma listagem inteira pode somar antes de o cliente desistir (o mesmo do hub).
pub const MAX_LIST_IDS: usize = 1_000_000;

/// A partir de quantos por cento de `max_list_ids` o `count_near_cap` avisa (`>=`). Valor de
/// partida, palpite não medido: ninguém mediu quanto de folga o uso real precisa até o teto.
const NEAR_CAP_PERCENT: usize = 80;

/// Prazo de uma requisição inteira (um blob grande numa linha lenta) e da conexão.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Retentativas por requisição e o tempo máximo delas (o padrão do `object_store` é mais longo).
const MAX_RETRIES: usize = 3;
const RETRY_TIMEOUT: Duration = Duration::from_secs(60);

/// Um texto de configuração: não vazio e sem caracteres de controle (vira cabeçalho ou caminho).
fn plain(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(char::is_control)
}

impl S3Store {
    pub fn new(config: &S3Config) -> Result<S3Store, S3Error> {
        // só `esquema://host[:porta]`: sem credenciais embutidas, espaço nem controle
        let (rest, plain_http) = if let Some(rest) = config.endpoint.strip_prefix("https://") {
            (rest, false)
        } else if let Some(rest) = config.endpoint.strip_prefix("http://") {
            (rest, true)
        } else {
            return Err(S3Error::InvalidConfig);
        };
        if !plain(rest) || rest.chars().any(|c| c.is_whitespace() || c == '@') {
            return Err(S3Error::InvalidConfig);
        }
        if !plain(&config.region)
            || !plain(&config.bucket)
            || !plain(&config.access_key_id)
            || !plain(&config.secret_access_key)
        {
            return Err(S3Error::InvalidConfig);
        }
        if plain_http && !config.allow_http {
            return Err(S3Error::InsecureEndpoint);
        }
        let retry = RetryConfig {
            max_retries: MAX_RETRIES,
            retry_timeout: RETRY_TIMEOUT,
            ..RetryConfig::default()
        };
        let options = ClientOptions::new()
            .with_allow_http(config.allow_http)
            .with_timeout(REQUEST_TIMEOUT)
            .with_connect_timeout(CONNECT_TIMEOUT);
        let store = AmazonS3Builder::new()
            .with_endpoint(config.endpoint.clone())
            .with_region(config.region.clone())
            .with_bucket_name(config.bucket.clone())
            .with_access_key_id(config.access_key_id.clone())
            .with_secret_access_key(config.secret_access_key.as_str())
            // `endpoint/bucket/chave`: Garage e MinIO não aceitam `bucket.endpoint`
            .with_virtual_hosted_style_request(false)
            .with_retry(retry)
            .with_client_options(options)
            .build()
            .map_err(|_| S3Error::InvalidConfig)?;
        Ok(S3Store::from_object_store(
            Arc::new(store),
            config.consistent_list,
        ))
    }

    /// Restringe o store a um prefixo de conta `acct-<64 hex minúsculos>/` (ADR 0019 item 3,
    /// P-50 S1). Outro prefixo é `S3Error::InvalidPrefix`. Aplique sobre um store ainda sem
    /// prefixo: chamar de novo empilha o prefixo novo por dentro do anterior.
    pub fn with_prefix(self, prefix: &str) -> Result<S3Store, S3Error> {
        if !valid_account_prefix(prefix) {
            return Err(S3Error::InvalidPrefix);
        }
        Ok(S3Store {
            store: Arc::new(PrefixStore::new(self.store, Path::from(prefix))),
            ..self
        })
    }

    /// Sobre qualquer `ObjectStore` (os testes usam `InMemory`).
    pub(crate) fn from_object_store(store: Arc<dyn ObjectStore>, consistent_list: bool) -> S3Store {
        S3Store {
            store,
            consistent_list,
            max_object_bytes: None,
            max_list_ids: MAX_LIST_IDS,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(mut self, max_object_bytes: u64, max_list_ids: usize) -> S3Store {
        self.max_object_bytes = Some(max_object_bytes);
        self.max_list_ids = max_list_ids;
        self
    }

    fn cap(&self, kind: ObjectKind) -> u64 {
        self.max_object_bytes.unwrap_or(match kind {
            ObjectKind::Blob => MAX_BLOB_OBJECT_BYTES,
            ObjectKind::Manifest => MAX_MANIFEST_OBJECT_BYTES,
        })
    }

    /// Conta o que o bucket devolve para `kind` (a mesma contagem que o teto do `list`, sem
    /// acumular ids) e diz se já passou do limiar de aviso (`NEAR_CAP_PERCENT` do teto).
    /// Acima do teto devolve o mesmo erro do `list`, sem mascará-lo.
    ///
    /// Custo: percorre o prefixo inteiro a cada chamada, ou seja, uma requisição de listagem por
    /// página (com o teto padrão, de 1.000.000, são ~1.000 páginas se o servidor devolver 1.000
    /// por página; tamanho de página não verificado aqui). Chame sob demanda ou guarde o
    /// resultado, não a cada ciclo de sync.
    ///
    /// O aviso não some sozinho: a v1 não apaga (ADR 0011), então `near_cap` só volta a `false`
    /// se alguém tirar objetos do bucket por fora do arca ou se passar a usar outro bucket.
    ///
    /// Vale só para o `kind` passado (cada tipo tem o seu teto): `near_cap: false` para blobs
    /// não diz nada sobre manifests. Chame uma vez por tipo.
    pub async fn count_near_cap(&self, kind: ObjectKind) -> Result<ListCount, StoreError> {
        let total = self.walk(kind, |_| {}).await?;
        Ok(ListCount {
            total,
            near_cap: total.saturating_mul(100)
                >= self.max_list_ids.saturating_mul(NEAR_CAP_PERCENT),
        })
    }

    /// Percorre a listagem do tipo, chama `on_id` para cada nome que é um id do tipo e devolve
    /// quantos objetos o bucket devolveu no total. Falha acima de `max_list_ids` (compartilhado
    /// por `list` e `count_near_cap`).
    async fn walk(
        &self,
        kind: ObjectKind,
        mut on_id: impl FnMut(ObjectId),
    ) -> Result<usize, StoreError> {
        let prefix = Path::from(kind.as_str());
        let mut stream = self.store.list(Some(&prefix));
        let mut seen = 0usize;
        let mut first_err = None;
        while let Some(item) = stream.next().await {
            let meta = match item {
                Ok(meta) => meta,
                Err(e) => {
                    first_err = Some(map_error(&e));
                    continue;
                }
            };
            // o teto conta tudo o que o bucket devolve, não só o que vira id: um bucket
            // compartilhado com milhões de arquivos de outro uso não pode prender o cliente
            seen += 1;
            if seen > self.max_list_ids {
                return Err(unavailable(io::ErrorKind::InvalidData));
            }
            // o nome vem do bucket (entrada não confiável): só `<tipo>/<64 hex minúsculos>`
            if let Ok(id) = meta.location.as_ref().parse::<ObjectId>() {
                if id.kind == kind {
                    on_id(id);
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(seen)
    }
}

/// Resultado de `S3Store::count_near_cap`. `total` e `near_cap` valem só para o que o bucket
/// devolve sob `<tipo>/` (o `kind` passado), não para o bucket inteiro nem para o outro tipo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListCount {
    /// Objetos que o bucket devolveu sob o prefixo do tipo, inclusive os que não são ids.
    pub total: usize,
    /// `total` já está no limiar de aviso ou acima dele.
    pub near_cap: bool,
}

/// Só `acct-<64 hex minúsculos>/` (ADR 0019 item 3, P-50 S1).
fn valid_account_prefix(prefix: &str) -> bool {
    let Some(rest) = prefix.strip_prefix("acct-") else {
        return false;
    };
    let Some(hex) = rest.strip_suffix('/') else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A chave do objeto: `<tipo>/<hex>`.
fn path_of(id: &ObjectId) -> Path {
    Path::from(id.to_string().as_str())
}

fn unavailable(kind: io::ErrorKind) -> StoreError {
    StoreError::Unavailable(kind)
}

/// Só o tipo do erro: o texto do `object_store` traz o caminho e, às vezes, o endpoint.
fn map_error(e: &object_store::Error) -> StoreError {
    use object_store::Error as E;
    unavailable(match e {
        E::Unauthenticated { .. } | E::PermissionDenied { .. } => io::ErrorKind::PermissionDenied,
        E::NotSupported { .. } | E::NotImplemented { .. } => io::ErrorKind::Unsupported,
        E::InvalidPath { .. } => io::ErrorKind::InvalidData,
        // `Error` é `non_exhaustive`; o resto (rede, 5xx, quota, ...) é "tente de novo ou use outro"
        _ => io::ErrorKind::Other,
    })
}

impl BlobStore for S3Store {
    async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
        if ObjectId::of(id.kind, bytes).hash != id.hash {
            return Err(StoreError::IdMismatch);
        }
        if bytes.len() as u64 > self.cap(id.kind) {
            return Err(unavailable(io::ErrorKind::InvalidInput));
        }
        self.store
            .put(&path_of(id), PutPayload::from(bytes.to_vec()))
            .await
            .map_err(|e| map_error(&e))?;
        Ok(())
    }

    async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
        let cap = self.cap(id.kind);
        match self.store.get(&path_of(id)).await {
            Ok(result) => {
                // o tamanho declarado vem do servidor (não confiável): não ler o que passa do teto
                if result.meta.size > cap {
                    return Err(unavailable(io::ErrorKind::InvalidData));
                }
                let bytes = result.bytes().await.map_err(|e| map_error(&e))?;
                if bytes.len() as u64 > cap {
                    return Err(unavailable(io::ErrorKind::InvalidData));
                }
                Ok(Some(bytes.to_vec()))
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(map_error(&e)),
        }
    }

    async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
        match self.store.head(&path_of(id)).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(map_error(&e)),
        }
    }

    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
        let mut ids = Vec::new();
        self.walk(kind, |id| ids.push(id)).await?;
        Ok(ids)
    }

    /// A v1 não apaga (ADR 0011), como o hub: `Unavailable(Unsupported)`, sem ir à rede.
    async fn delete(&self, _id: &ObjectId) -> Result<(), StoreError> {
        Err(unavailable(io::ErrorKind::Unsupported))
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            consistent_list: self.consistent_list,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream::BoxStream;
    use object_store::memory::InMemory;
    use object_store::path::Path;
    use object_store::{ObjectMeta, ObjectStoreExt, PutPayload};
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn mem_store(consistent_list: bool) -> (S3Store, Arc<InMemory>) {
        let mem = Arc::new(InMemory::new());
        (
            S3Store::from_object_store(mem.clone(), consistent_list),
            mem,
        )
    }

    fn obj(kind: ObjectKind, data: &[u8]) -> (ObjectId, Vec<u8>) {
        (ObjectId::of(kind, data), data.to_vec())
    }

    /// Grava direto no `InMemory`, sem passar pelo `S3Store` (monta o cenário do teste).
    async fn raw_put(mem: &InMemory, key: &str, data: &[u8]) {
        mem.put(&Path::parse(key).unwrap(), PutPayload::from(data.to_vec()))
            .await
            .unwrap();
    }

    async fn raw_exists(mem: &InMemory, key: &str) -> bool {
        mem.head(&Path::parse(key).unwrap()).await.is_ok()
    }

    async fn sorted_list(s: &S3Store, kind: ObjectKind) -> Vec<String> {
        let mut v: Vec<String> = s
            .list(kind)
            .await
            .unwrap()
            .iter()
            .map(|i| i.to_string())
            .collect();
        v.sort();
        v
    }

    fn config() -> S3Config {
        S3Config {
            endpoint: "https://s3.example.com".to_string(),
            region: "us-east-1".to_string(),
            bucket: "meu-bucket".to_string(),
            access_key_id: "AKIDEXEMPLO".to_string(),
            secret_access_key: Zeroizing::new("segredo-de-teste".to_string()),
            allow_http: false,
            consistent_list: false,
        }
    }

    // ---- contrato do BlobStore (InMemory) ----

    #[tokio::test]
    async fn put_then_get_returns_the_same_bytes_under_kind_slash_hex() {
        let (s, mem) = mem_store(false);
        let (id, bytes) = obj(ObjectKind::Blob, b"cifrado");
        s.put(&id, &bytes).await.unwrap();
        assert_eq!(s.get(&id).await, Ok(Some(bytes.clone())));
        // a chave no bucket é `blob/<64 hex>`, a mesma do disco
        assert!(raw_exists(&mem, &id.to_string()).await);
        assert!(id.to_string().starts_with("blob/"));
    }

    #[tokio::test]
    async fn put_is_idempotent() {
        let (s, _mem) = mem_store(false);
        let (id, bytes) = obj(ObjectKind::Manifest, b"manifest cifrado");
        s.put(&id, &bytes).await.unwrap();
        s.put(&id, &bytes).await.unwrap();
        assert_eq!(s.get(&id).await, Ok(Some(bytes)));
        assert_eq!(sorted_list(&s, ObjectKind::Manifest).await.len(), 1);
    }

    #[tokio::test]
    async fn put_with_bytes_that_do_not_match_the_id_is_refused_and_stores_nothing() {
        let (s, mem) = mem_store(false);
        let (id, _) = obj(ObjectKind::Blob, b"a");
        assert_eq!(s.put(&id, b"b").await, Err(StoreError::IdMismatch));
        assert!(!raw_exists(&mem, &id.to_string()).await);
    }

    #[tokio::test]
    async fn absent_object_is_none_and_false() {
        let (s, _mem) = mem_store(false);
        let (id, _) = obj(ObjectKind::Blob, b"nunca gravado");
        assert_eq!(s.get(&id).await, Ok(None));
        assert_eq!(s.has(&id).await, Ok(false));
    }

    #[tokio::test]
    async fn has_is_true_after_put() {
        let (s, _mem) = mem_store(false);
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        s.put(&id, &bytes).await.unwrap();
        assert_eq!(s.has(&id).await, Ok(true));
    }

    #[tokio::test]
    async fn empty_and_five_megabyte_objects_round_trip() {
        let (s, _mem) = mem_store(false);
        let big = vec![0xABu8; 5 * 1024 * 1024];
        for data in [Vec::new(), big] {
            let (id, bytes) = obj(ObjectKind::Blob, &data);
            s.put(&id, &bytes).await.unwrap();
            assert_eq!(s.get(&id).await, Ok(Some(data)));
        }
    }

    #[tokio::test]
    async fn the_same_bytes_as_blob_and_as_manifest_are_two_objects() {
        let (s, mem) = mem_store(false);
        let (blob, bytes) = obj(ObjectKind::Blob, b"mesmos bytes");
        let (manifest, _) = obj(ObjectKind::Manifest, b"mesmos bytes");
        s.put(&blob, &bytes).await.unwrap();
        s.put(&manifest, &bytes).await.unwrap();
        assert!(raw_exists(&mem, &blob.to_string()).await);
        assert!(raw_exists(&mem, &manifest.to_string()).await);
        assert_eq!(sorted_list(&s, ObjectKind::Blob).await, [blob.to_string()]);
        assert_eq!(
            sorted_list(&s, ObjectKind::Manifest).await,
            [manifest.to_string()]
        );
    }

    #[tokio::test]
    async fn put_over_the_size_cap_is_refused_before_the_network() {
        let (s, mem) = mem_store(false);
        let s = s.with_limits(10, 100);
        let (id, bytes) = obj(ObjectKind::Blob, b"12345678901"); // 11 bytes
        assert_eq!(
            s.put(&id, &bytes).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidInput))
        );
        assert!(!raw_exists(&mem, &id.to_string()).await);
    }

    #[tokio::test]
    async fn get_of_an_object_over_the_cap_is_refused() {
        let (s, mem) = mem_store(false);
        let (id, bytes) = obj(ObjectKind::Blob, b"12345678901"); // 11 bytes
        raw_put(&mem, &id.to_string(), &bytes).await;
        let s = s.with_limits(10, 100);
        assert_eq!(
            s.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
    }

    // ---- list ----

    #[tokio::test]
    async fn list_returns_every_object_of_the_kind_past_one_thousand() {
        let (s, mem) = mem_store(false);
        let mut expected = Vec::new();
        for i in 0..1500 {
            let id = ObjectId::of(ObjectKind::Blob, format!("objeto {i}").as_bytes());
            raw_put(&mem, &id.to_string(), b"x").await;
            expected.push(id.to_string());
        }
        let (manifest, _) = obj(ObjectKind::Manifest, b"outro tipo");
        raw_put(&mem, &manifest.to_string(), b"x").await;
        expected.sort();
        assert_eq!(sorted_list(&s, ObjectKind::Blob).await, expected);
    }

    #[tokio::test]
    async fn list_ignores_names_that_are_not_kind_slash_lowercase_hex() {
        let (s, mem) = mem_store(false);
        let (good, _) = obj(ObjectKind::Blob, b"bom");
        let hex = good.to_string().split_once('/').unwrap().1.to_string();
        raw_put(&mem, &good.to_string(), b"x").await;
        raw_put(&mem, "blob/README.txt", b"x").await;
        raw_put(&mem, &format!("blob/{}", hex.to_uppercase()), b"x").await;
        raw_put(&mem, &format!("blob/{}", &hex[..63]), b"x").await;
        raw_put(&mem, &format!("blob/sub/{hex}"), b"x").await;
        raw_put(&mem, &format!("outro/{hex}"), b"x").await;
        assert_eq!(sorted_list(&s, ObjectKind::Blob).await, [good.to_string()]);
    }

    #[tokio::test]
    async fn list_over_the_id_cap_is_refused_and_at_the_cap_is_accepted() {
        let (s, mem) = mem_store(false);
        for i in 0..4 {
            let id = ObjectId::of(ObjectKind::Blob, format!("c{i}").as_bytes());
            raw_put(&mem, &id.to_string(), b"x").await;
        }
        let at_cap = s.clone().with_limits(1024, 4);
        assert_eq!(at_cap.list(ObjectKind::Blob).await.unwrap().len(), 4);
        let over = s.with_limits(1024, 3);
        assert_eq!(
            over.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
    }

    // ---- count_near_cap ----

    /// Monta um bucket com `valid` blobs de verdade, `junk` nomes sob `blob/` que não são id
    /// (contam para o teto, não viram id) e `other_kind` manifests (outro prefixo: não contam).
    async fn bucket_with(valid: usize, junk: usize, other_kind: usize) -> S3Store {
        let (s, mem) = mem_store(false);
        for i in 0..valid {
            let id = ObjectId::of(ObjectKind::Blob, format!("valido {i}").as_bytes());
            raw_put(&mem, &id.to_string(), b"x").await;
        }
        for i in 0..junk {
            raw_put(&mem, &format!("blob/lixo-{i}.txt"), b"x").await;
        }
        for i in 0..other_kind {
            let id = ObjectId::of(ObjectKind::Manifest, format!("manifest {i}").as_bytes());
            raw_put(&mem, &id.to_string(), b"x").await;
        }
        s
    }

    #[tokio::test]
    async fn count_near_cap_counts_what_the_bucket_returns_and_flags_the_threshold() {
        // (teto, ids válidos, nomes que não são id, manifests, total esperado, aviso esperado)
        // O limiar é 80% do teto, com `>=`: teto 10 -> 8; teto 12 -> 9,6, ou seja, 10.
        // Em todo caso `total` difere do número de ids e do total do bucket inteiro.
        let cases = [
            (10, 0, 0, 3, 0, false), // vazio (só manifests)
            (10, 3, 2, 4, 5, false), // bem abaixo
            (10, 4, 3, 5, 7, false), // um abaixo do limiar
            (10, 5, 3, 2, 8, true),  // exatamente no limiar (só 5 ids: contar ids daria false)
            (10, 6, 3, 0, 9, true),  // um acima do limiar
            (10, 7, 3, 5, 10, true), // exatamente no teto: aceito, com aviso
            (12, 6, 3, 0, 9, false), // 9 < 9,6: o limiar não trunca para 9
            (12, 6, 4, 0, 10, true), // 10 >= 9,6
        ];
        let mut failures = Vec::new();
        for (max, valid, junk, other, total, near_cap) in cases {
            let s = bucket_with(valid, junk, other).await.with_limits(1024, max);
            let got = s.count_near_cap(ObjectKind::Blob).await;
            let want = Ok(ListCount { total, near_cap });
            if got != want {
                failures.push(format!(
                    "teto {max}, {valid} ids, {junk} lixo, {other} manifests: {got:?}, esperava {want:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[tokio::test]
    async fn count_near_cap_over_the_cap_gives_the_same_error_as_list() {
        // 8 ids + 3 nomes que não são id = 11 > 10; só os ids (8) ficariam abaixo do teto
        let s = bucket_with(8, 3, 2).await.with_limits(1024, 10);
        let from_list = s.list(ObjectKind::Blob).await.unwrap_err();
        assert_eq!(
            from_list,
            StoreError::Unavailable(io::ErrorKind::InvalidData)
        );
        assert_eq!(s.count_near_cap(ObjectKind::Blob).await, Err(from_list));
    }

    #[tokio::test]
    async fn list_still_refuses_over_the_cap_and_returns_only_ids_at_the_cap() {
        // regressão: o `list` conta os nomes que não são id para o teto, mas só devolve ids
        let at_cap = bucket_with(7, 3, 2).await.with_limits(1024, 10);
        assert_eq!(at_cap.list(ObjectKind::Blob).await.unwrap().len(), 7);
        let over = bucket_with(7, 4, 2).await.with_limits(1024, 10);
        assert_eq!(
            over.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
    }

    // ---- delete, capacidades e erros ----

    #[tokio::test]
    async fn delete_is_unsupported_and_leaves_the_object() {
        let (s, _mem) = mem_store(false);
        let (id, bytes) = obj(ObjectKind::Blob, b"fica");
        s.put(&id, &bytes).await.unwrap();
        assert_eq!(
            s.delete(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::Unsupported))
        );
        assert_eq!(s.has(&id).await, Ok(true));
    }

    #[test]
    fn consistent_list_follows_the_configuration() {
        let (off, _) = mem_store(false);
        let (on, _) = mem_store(true);
        assert!(!off.capabilities().consistent_list);
        assert!(on.capabilities().consistent_list);
    }

    // ---- prefixo por conta (ADR 0019 item 3, P-50 S1) ----

    fn acct_prefix(c: char) -> String {
        format!("acct-{}/", c.to_string().repeat(64))
    }

    #[tokio::test]
    async fn with_prefix_accepts_only_acct_64_lowercase_hex_and_slash() {
        let (s, _) = mem_store(false);
        assert!(s.with_prefix(&acct_prefix('a')).is_ok());
        for c in ['0', '9', 'f'] {
            assert!(S3Store::from_object_store(Arc::new(InMemory::new()), false)
                .with_prefix(&acct_prefix(c))
                .is_ok());
        }

        let bad = [
            String::new(),
            "acct-/".to_string(),
            format!("acct-{}/", "a".repeat(63)),
            format!("acct-{}/", "a".repeat(65)),
            format!("acct-{}/", "A".repeat(64)),
            format!("acct-{}/", "g".repeat(64)),
            format!("acct-{}", "a".repeat(64)),
            format!("acct-{}//", "a".repeat(64)),
            format!("acct-{}/blob/", "a".repeat(64)),
            format!("/acct-{}/", "a".repeat(64)),
            format!("../acct-{}/", "a".repeat(64)),
            format!("blob-{}/", "a".repeat(64)),
        ];
        let errados: Vec<&str> = bad
            .iter()
            .filter(|p| {
                let (s, _) = mem_store(false);
                !matches!(s.with_prefix(p), Err(S3Error::InvalidPrefix))
            })
            .map(String::as_str)
            .collect();
        assert!(
            errados.is_empty(),
            "prefixos deveriam ser recusados: {errados:?}"
        );
    }

    #[tokio::test]
    async fn with_prefix_isolates_two_accounts_in_the_same_bucket() {
        let mem = Arc::new(InMemory::new());
        let a = S3Store::from_object_store(mem.clone(), false)
            .with_prefix(&acct_prefix('a'))
            .unwrap();
        let b = S3Store::from_object_store(mem.clone(), false)
            .with_prefix(&acct_prefix('b'))
            .unwrap();
        let (id, bytes) = obj(ObjectKind::Blob, b"so da conta A");
        a.put(&id, &bytes).await.unwrap();

        assert_eq!(a.get(&id).await, Ok(Some(bytes)));
        assert_eq!(a.has(&id).await, Ok(true));
        assert_eq!(sorted_list(&a, ObjectKind::Blob).await, [id.to_string()]);
        assert_eq!(b.list(ObjectKind::Blob).await.unwrap(), Vec::new());
        assert_eq!(b.get(&id).await, Ok(None));
        assert_eq!(b.has(&id).await, Ok(false));
        assert!(raw_exists(&mem, &format!("{}{id}", acct_prefix('a'))).await);
        assert!(!raw_exists(&mem, &id.to_string()).await);
    }

    #[tokio::test]
    async fn with_prefix_list_ignores_root_and_other_account_keys() {
        let mem = Arc::new(InMemory::new());
        let a = S3Store::from_object_store(mem.clone(), false)
            .with_prefix(&acct_prefix('a'))
            .unwrap();
        let b = S3Store::from_object_store(mem.clone(), false)
            .with_prefix(&acct_prefix('b'))
            .unwrap();
        let (own, own_bytes) = obj(ObjectKind::Blob, b"propria");
        let (root, root_bytes) = obj(ObjectKind::Blob, b"raiz");
        let (other, other_bytes) = obj(ObjectKind::Blob, b"outra conta");
        a.put(&own, &own_bytes).await.unwrap();
        raw_put(&mem, &root.to_string(), &root_bytes).await;
        raw_put(&mem, &format!("{}{other}", acct_prefix('b')), &other_bytes).await;

        assert_eq!(sorted_list(&a, ObjectKind::Blob).await, [own.to_string()]);
        let count_a = a.count_near_cap(ObjectKind::Blob).await.unwrap();
        assert_eq!(count_a.total, 1);
        assert_eq!(sorted_list(&b, ObjectKind::Blob).await, [other.to_string()]);
        let count_b = b.count_near_cap(ObjectKind::Blob).await.unwrap();
        assert_eq!(count_b.total, 1);
    }

    #[tokio::test]
    async fn with_prefix_keeps_the_object_size_cap() {
        let (s, mem) = mem_store(false);
        let s = s
            .with_limits(10, 100)
            .with_prefix(&acct_prefix('a'))
            .unwrap();
        let (id, bytes) = obj(ObjectKind::Blob, b"onze bytes!");
        assert_eq!(bytes.len(), 11);
        raw_put(&mem, &format!("{}{id}", acct_prefix('a')), &bytes).await;
        assert_eq!(
            s.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
    }

    #[tokio::test]
    async fn with_prefix_keeps_capabilities_and_limits() {
        let (s, mem) = mem_store(true);
        let s = s
            .with_limits(1024, 1)
            .with_prefix(&acct_prefix('a'))
            .unwrap();
        assert!(s.capabilities().consistent_list);
        let (id1, b1) = obj(ObjectKind::Blob, b"1");
        let (id2, b2) = obj(ObjectKind::Blob, b"2");
        raw_put(&mem, &format!("{}{id1}", acct_prefix('a')), &b1).await;
        raw_put(&mem, &format!("{}{id2}", acct_prefix('a')), &b2).await;
        assert_eq!(
            s.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
    }

    #[test]
    fn errors_map_to_a_kind_and_never_carry_the_message() {
        let boxed = |m: &str| -> Box<dyn std::error::Error + Send + Sync> { m.to_string().into() };
        let table = [
            (
                object_store::Error::Unauthenticated {
                    path: "blob/x".to_string(),
                    source: boxed("AKIDVAZADO"),
                },
                io::ErrorKind::PermissionDenied,
            ),
            (
                object_store::Error::PermissionDenied {
                    path: "blob/x".to_string(),
                    source: boxed("AKIDVAZADO"),
                },
                io::ErrorKind::PermissionDenied,
            ),
            (
                object_store::Error::Generic {
                    store: "S3",
                    source: boxed("https://segredo.example.com/bucket"),
                },
                io::ErrorKind::Other,
            ),
            (
                object_store::Error::NotImplemented {
                    operation: "x".to_string(),
                    implementer: "y".to_string(),
                },
                io::ErrorKind::Unsupported,
            ),
        ];
        for (err, kind) in table {
            let mapped = map_error(&err);
            assert_eq!(mapped, StoreError::Unavailable(kind));
            let shown = format!("{mapped:?} {mapped}");
            assert!(!shown.contains("AKIDVAZADO") && !shown.contains("segredo.example.com"));
        }
    }

    // ---- erro de stream no `walk` (P-45 (4)) ----

    type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

    /// Envolve um `InMemory` e roteiriza o `list` com um roteiro fixo de `ObjectMeta`/erro; as
    /// operações diretas vão para o `InMemory` (o default `list_with_offset`, omitido, cairia
    /// neste `list`). Conta cada item puxado do fluxo para provar onde o `walk` parou.
    struct ScriptedListStore {
        inner: Arc<InMemory>,
        script: Mutex<Option<Vec<object_store::Result<ObjectMeta>>>>,
        polls: Arc<AtomicUsize>,
    }

    impl std::fmt::Display for ScriptedListStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "ScriptedListStore")
        }
    }

    impl std::fmt::Debug for ScriptedListStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ScriptedListStore").finish_non_exhaustive()
        }
    }

    #[allow(clippy::missing_trait_methods)]
    impl ObjectStore for ScriptedListStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 Path,
            payload: PutPayload,
            opts: object_store::PutOptions,
        ) -> BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.put_opts(location, payload, opts).await })
        }

        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 Path,
            opts: object_store::PutMultipartOptions,
        ) -> BoxFuture<'async_trait, object_store::Result<Box<dyn object_store::MultipartUpload>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.put_multipart_opts(location, opts).await })
        }

        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 Path,
            options: object_store::GetOptions,
        ) -> BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.get_opts(location, options).await })
        }

        fn delete_stream(
            &self,
            locations: BoxStream<'static, object_store::Result<Path>>,
        ) -> BoxStream<'static, object_store::Result<Path>> {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            _prefix: Option<&Path>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            let script = self
                .script
                .lock()
                .unwrap()
                .take()
                .expect("list chamado duas vezes no fake");
            let polls = self.polls.clone();
            futures_util::stream::iter(script)
                .map(move |item| {
                    polls.fetch_add(1, Ordering::SeqCst);
                    item
                })
                .boxed()
        }

        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 Path>,
        ) -> BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.list_with_delimiter(prefix).await })
        }

        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 Path,
            to: &'life2 Path,
            options: object_store::CopyOptions,
        ) -> BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.copy_opts(from, to, options).await })
        }
    }

    fn scripted_store(
        inner: Arc<InMemory>,
        script: Vec<object_store::Result<ObjectMeta>>,
    ) -> (S3Store, Arc<AtomicUsize>) {
        let polls = Arc::new(AtomicUsize::new(0));
        let fake = Arc::new(ScriptedListStore {
            inner,
            script: Mutex::new(Some(script)),
            polls: polls.clone(),
        });
        (S3Store::from_object_store(fake, false), polls)
    }

    #[tokio::test]
    async fn walk_maps_a_stream_error_through_map_error_and_stops_listing() {
        let boxed = |m: &str| -> Box<dyn std::error::Error + Send + Sync> { m.to_string().into() };
        let invalid_path = object_store::Error::from(Path::parse("blob//x").unwrap_err());
        let cases: Vec<(object_store::Error, io::ErrorKind)> = vec![
            (
                object_store::Error::Unauthenticated {
                    path: "blob/x".to_string(),
                    source: boxed("SEGREDO-AKID"),
                },
                io::ErrorKind::PermissionDenied,
            ),
            (
                object_store::Error::PermissionDenied {
                    path: "blob/x".to_string(),
                    source: boxed("SEGREDO-AKID"),
                },
                io::ErrorKind::PermissionDenied,
            ),
            (
                object_store::Error::NotSupported {
                    source: boxed("SEGREDO-ENDPOINT"),
                },
                io::ErrorKind::Unsupported,
            ),
            (
                object_store::Error::NotImplemented {
                    operation: "list".to_string(),
                    implementer: "fake".to_string(),
                },
                io::ErrorKind::Unsupported,
            ),
            (invalid_path, io::ErrorKind::InvalidData),
            (
                object_store::Error::NotFound {
                    path: "blob/x".to_string(),
                    source: boxed("SEGREDO-AKID"),
                },
                io::ErrorKind::Other,
            ),
            (
                object_store::Error::Generic {
                    store: "S3",
                    source: boxed("SEGREDO-ENDPOINT"),
                },
                io::ErrorKind::Other,
            ),
        ];
        let mut failures = Vec::new();
        for (err, kind) in cases {
            let inner = Arc::new(InMemory::new());
            let (before, bytes_before) = obj(ObjectKind::Blob, b"antes");
            let (after, bytes_after) = obj(ObjectKind::Blob, b"depois");
            raw_put(&inner, &before.to_string(), &bytes_before).await;
            raw_put(&inner, &after.to_string(), &bytes_after).await;
            let mut metas: Vec<ObjectMeta> = inner
                .list(Some(&Path::from("blob")))
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .collect::<std::result::Result<Vec<_>, _>>()
                .expect("premissa: listar o InMemory");
            assert_eq!(metas.len(), 2, "premissa: dois objetos no InMemory");
            let after_meta = metas.pop().unwrap();
            let before_meta = metas.pop().unwrap();
            let (s, polls) = scripted_store(inner, vec![Ok(before_meta), Err(err), Ok(after_meta)]);
            let got = s.list(ObjectKind::Blob).await;
            let want = Err(StoreError::Unavailable(kind));
            if got != want {
                failures.push(format!("{kind:?}: {got:?}, esperava {want:?}"));
            }
            let polls = polls.load(Ordering::SeqCst);
            if polls != 2 {
                failures.push(format!(
                    "{kind:?}: o fluxo foi lido {polls} vezes, esperava 2"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    // ---- configuração ----

    #[test]
    fn debug_of_config_and_store_shows_no_credential_endpoint_or_bucket() {
        let c = config();
        let shown = format!("{c:?}");
        for secret in [
            "segredo-de-teste",
            "AKIDEXEMPLO",
            "s3.example.com",
            "meu-bucket",
        ] {
            assert!(!shown.contains(secret), "{secret} vazou no Debug");
        }
        let store = S3Store::new(&c).unwrap();
        let shown = format!("{store:?}");
        assert!(!shown.contains("segredo-de-teste") && !shown.contains("AKIDEXEMPLO"));
    }

    #[test]
    fn new_accepts_https_and_refuses_plain_http_without_allow_http() {
        assert!(S3Store::new(&config()).is_ok());
        let mut http = config();
        http.endpoint = "http://10.0.0.5:3900".to_string();
        assert_eq!(S3Store::new(&http).err(), Some(S3Error::InsecureEndpoint));
        http.allow_http = true;
        assert!(S3Store::new(&http).is_ok());
    }

    #[test]
    fn new_refuses_empty_or_malformed_fields() {
        let mut c = config();
        c.bucket = String::new();
        assert_eq!(S3Store::new(&c).err(), Some(S3Error::InvalidConfig));
        let mut c = config();
        c.access_key_id = String::new();
        assert_eq!(S3Store::new(&c).err(), Some(S3Error::InvalidConfig));
        let mut c = config();
        c.secret_access_key = Zeroizing::new(String::new());
        assert_eq!(S3Store::new(&c).err(), Some(S3Error::InvalidConfig));
        let mut c = config();
        c.endpoint = "isto não é uma url".to_string();
        assert_eq!(S3Store::new(&c).err(), Some(S3Error::InvalidConfig));
        let mut c = config();
        c.endpoint = "ftp://s3.example.com".to_string();
        assert_eq!(S3Store::new(&c).err(), Some(S3Error::InvalidConfig));
    }

    // ---- integração com um S3 de verdade (Garage no CI) ----
    //
    // Só rodam com as variáveis `ARCA_S3_TEST_*` (o job `s3-garage` as define); sem elas, passam
    // sem fazer nada, para o `cargo test` comum não precisar de servidor. Os testes dividem um
    // bucket e rodam em paralelo: as asserções de `list` usam "contém", nunca igualdade.

    fn config_from_env() -> Option<S3Config> {
        let var = |k: &str| std::env::var(k).ok();
        Some(S3Config {
            endpoint: var("ARCA_S3_TEST_ENDPOINT")?,
            region: var("ARCA_S3_TEST_REGION").unwrap_or_else(|| "garage".to_string()),
            bucket: var("ARCA_S3_TEST_BUCKET")?,
            access_key_id: var("ARCA_S3_TEST_KEY")?,
            secret_access_key: Zeroizing::new(var("ARCA_S3_TEST_SECRET")?),
            allow_http: true,
            consistent_list: false,
        })
    }

    fn integration_config() -> Option<S3Config> {
        let config = config_from_env();
        // o job `s3-garage` exige o servidor: sem as variáveis o teste falha, não passa vazio
        assert!(
            config.is_some() || std::env::var_os("ARCA_S3_TEST_REQUIRED").is_none(),
            "ARCA_S3_TEST_REQUIRED está definida mas faltam variáveis ARCA_S3_TEST_*"
        );
        config
    }

    fn unique(label: &str) -> Vec<u8> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        format!("{label}-{hex}").into_bytes()
    }

    #[tokio::test]
    async fn real_s3_round_trip_and_absent_object() {
        let Some(cfg) = integration_config() else {
            return;
        };
        let s = S3Store::new(&cfg).unwrap();
        let data = unique("ida-e-volta");
        let (id, bytes) = obj(ObjectKind::Blob, &data);
        assert_eq!(s.get(&id).await, Ok(None));
        assert_eq!(s.has(&id).await, Ok(false));
        s.put(&id, &bytes).await.unwrap();
        s.put(&id, &bytes).await.unwrap(); // idempotente
        assert_eq!(s.has(&id).await, Ok(true));
        assert_eq!(s.get(&id).await, Ok(Some(bytes)));
        assert_eq!(
            s.delete(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::Unsupported))
        );
    }

    #[tokio::test]
    async fn real_s3_empty_and_five_megabyte_objects() {
        let Some(cfg) = integration_config() else {
            return;
        };
        let s = S3Store::new(&cfg).unwrap();
        let mut big = unique("grande");
        big.resize(5 * 1024 * 1024, 0x5A);
        for data in [Vec::new(), big] {
            let (id, bytes) = obj(ObjectKind::Blob, &data);
            s.put(&id, &bytes).await.unwrap();
            assert_eq!(s.get(&id).await, Ok(Some(data)));
        }
    }

    #[tokio::test]
    async fn real_s3_list_paginates_past_one_thousand_objects() {
        let Some(cfg) = integration_config() else {
            return;
        };
        let s = S3Store::new(&cfg).unwrap();
        let tag = String::from_utf8(unique("lista")).unwrap();
        let mut mine = Vec::new();
        for i in 0..1100 {
            let (id, bytes) = obj(ObjectKind::Manifest, format!("{tag}-{i}").as_bytes());
            s.put(&id, &bytes).await.unwrap();
            mine.push(id);
        }
        let listed = s.list(ObjectKind::Manifest).await.unwrap();
        assert!(listed.len() >= 1100, "só {} ids listados", listed.len());
        for id in &mine {
            assert!(listed.contains(id), "faltou {id} na listagem");
        }
        assert!(sorted_list(&s, ObjectKind::Blob)
            .await
            .iter()
            .all(|n| n.starts_with("blob/")));
    }

    #[tokio::test]
    async fn real_s3_wrong_credential_is_unavailable_and_does_not_leak_the_key() {
        let Some(mut cfg) = integration_config() else {
            return;
        };
        cfg.secret_access_key = Zeroizing::new("chave-errada-0123456789".to_string());
        let s = S3Store::new(&cfg).unwrap();
        let (id, bytes) = obj(ObjectKind::Blob, &unique("credencial"));
        let err = s.put(&id, &bytes).await.unwrap_err();
        assert!(matches!(err, StoreError::Unavailable(_)));
        let shown = format!("{err:?} {err}");
        assert!(!shown.contains("chave-errada") && !shown.contains(&cfg.access_key_id));
    }

    #[tokio::test]
    async fn real_s3_server_down_is_unavailable_and_does_not_leak_the_key() {
        let Some(mut cfg) = integration_config() else {
            return;
        };
        cfg.endpoint = "http://127.0.0.1:1".to_string(); // nada escuta na porta 1
        let s = S3Store::new(&cfg).unwrap();
        let (id, _) = obj(ObjectKind::Blob, b"x");
        let err = s.get(&id).await.unwrap_err();
        assert!(matches!(err, StoreError::Unavailable(_)));
        let shown = format!("{err:?} {err}");
        assert!(!shown.contains(&cfg.access_key_id) && !shown.contains("127.0.0.1"));
    }
}
