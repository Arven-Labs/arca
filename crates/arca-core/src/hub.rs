//! Cliente do hub (`warden-server`) como réplica: `HubStore` implementa o `BlobStore` sobre o
//! contrato HTTP `/arca/v1/` (`SPEC-TECNICA.md` §4.2, 2b-1). O hub não é confiável para
//! integridade (tudo que se lê passa por `verified_get`) nem enxerga texto claro.
//!
//! O token do dispositivo vai em `Authorization: Bearer`. Nunca aparece em `Debug`, erro ou log.
//! Redirecionamento não é seguido (o token iria para outro host), e `http` só vale em loopback.

use crate::object::{ObjectId, ObjectKind};
use crate::store::{BlobStore, Capabilities, StoreError};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Por que um `HubStore` não pôde ser criado. Nunca carrega a URL nem o token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HubError {
    /// A URL não é um endereço `http(s)` de hub (sem credenciais, consulta nem caminho).
    #[error("invalid hub url")]
    InvalidUrl,
    /// `http` fora de loopback: o token do dispositivo andaria em claro.
    #[error("plain http is only allowed for loopback hubs")]
    InsecureUrl,
    /// Token vazio ou com caracteres que não cabem num cabeçalho.
    #[error("invalid device token")]
    InvalidToken,
    /// O cliente HTTP não pôde ser montado.
    #[error("http client could not be built")]
    Client,
}

// Os tetos vivem em `server` (que compila sem a feature `hub`); aqui seguem na API do cliente.
use crate::server::{MAX_BATCH_IDS, MAX_BATCH_RESPONSE_BYTES};
pub use crate::server::{MAX_BLOB_OBJECT_BYTES, MAX_MANIFEST_OBJECT_BYTES};
/// Ids que uma listagem inteira pode somar antes de o cliente desistir.
pub const MAX_LIST_IDS: usize = 1_000_000;

/// Ids por página pedidos ao hub.
const PAGE_LIMIT: usize = 1000;
/// Uma página de ids tem uns 70 KB; acima disto o hub está mentindo.
const MAX_LIST_PAGE_BYTES: u64 = 1 << 20;
/// Páginas que uma listagem pode somar (cada uma com `PAGE_LIMIT` ids no máximo).
const MAX_LIST_PAGES: usize = 10_000;

type TokenFuture = Pin<Box<dyn Future<Output = Result<String, StoreError>> + Send>>;
type TokenProviderFn = dyn Fn() -> TokenFuture + Send + Sync;

/// Estado do token compartilhado pelos clones do `HubStore`.
struct TokenState {
    /// O token zera ao sair da memória, mas o `reqwest` monta uma cópia (`String` e
    /// `HeaderValue`) por requisição, sem zerar: o token é revogável, esse resíduo é aceito.
    token: Option<Zeroizing<String>>,
    /// Sobe a cada renovação; um `401` que chega com geração antiga reusa o token novo.
    generation: u64,
}

struct Auth {
    state: tokio::sync::Mutex<TokenState>,
    provider: Option<Arc<TokenProviderFn>>,
}

/// Teto de bytes devolvidos por uma chamada de `get_manifests` no `HubStore` (a soma dos
/// `Ok(Some(bytes))`): um manifest pode chegar a `MAX_MANIFEST_OBJECT_BYTES` (~64 MiB), e sem
/// teto o fallback `GET` individual de `MAX_BATCH_IDS` (32) ids acumularia até ~2 GiB. Um
/// manifest do tamanho máximo cabe sozinho. Quando o próximo resultado não cabe no saldo, o
/// `HubStore` para de buscar e preenche esse id e os seguintes com `Unavailable(OutOfMemory)`; a
/// leitura individual usa o saldo restante como teto (`get_limited`/`read_capped`), então o
/// total devolvido não passa do teto e um `Content-Length` acima do saldo não é lido. O pico de
/// memória alocada é um pouco maior que o total devolvido (a folga do `Vec`, o corpo do lote de
/// até 4 MiB em hex, as cópias do `serde_json`, os até ~2 MiB decodificados e o trânsito do
/// `reqwest`); não medido em RSS. Um objeto acima do cap do tipo é `InvalidData` (erro por
/// objeto) quando o `Content-Length` declara isso; sem `Content-Length` (chunked) e com saldo
/// menor que o cap, corpo acima do saldo vira `OutOfMemory` (não lê além do saldo).
/// `get_manifests` é para manifests: um blob só cabe se caberia no saldo; acima do saldo e dentro
/// do cap do tipo recebe `OutOfMemory` sem leitura além do saldo; acima do cap do tipo,
/// `InvalidData` (use `get` para blobs).
pub const MAX_GET_MANIFESTS_BYTES: usize = MAX_MANIFEST_OBJECT_BYTES as usize;

/// O hub como um `BlobStore`.
#[derive(Clone)]
pub struct HubStore {
    client: reqwest::Client,
    /// URL base sem a barra final (`https://hub.example.com:8443`).
    base: String,
    auth: Arc<Auth>,
    /// Teto de bytes por objeto; `None` = o padrão do tipo (`MAX_*_OBJECT_BYTES`).
    max_object_bytes: Option<u64>,
    max_list_ids: usize,
    max_batch_bytes: usize,
    timing: Timing,
}

/// Prazo total de uma operação: `base` mais o tempo de mover os bytes a `min_bytes_per_sec`.
/// Quem entrega mais devagar que isso (um hub em gotas) é cortado; quem entrega mais rápido
/// nunca chega perto do prazo.
#[derive(Clone, Copy)]
struct Timing {
    base: Duration,
    min_bytes_per_sec: u64,
}

const DEFAULT_TIMING: Timing = Timing {
    base: Duration::from_secs(30),
    min_bytes_per_sec: 256 * 1024,
};

impl Timing {
    fn budget(self, bytes: u64) -> Duration {
        self.base + Duration::from_secs_f64(bytes as f64 / self.min_bytes_per_sec as f64)
    }
}

// Sem URL nem token: nenhum dos dois entra em log por acidente.
impl std::fmt::Debug for HubStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubStore").finish_non_exhaustive()
    }
}

impl HubStore {
    /// `https` em qualquer host, ou `http` só em loopback (`127.0.0.1`, `::1`, `localhost`).
    pub fn new(base_url: &str, token: &str) -> Result<HubStore, HubError> {
        HubStore::build(base_url, Some(token), None, false)
    }

    /// Como `new`, mas aceita `http` em qualquer host (uma LAN sem TLS). O token anda em claro:
    /// o nome é de propósito.
    pub fn allow_insecure_http(base_url: &str, token: &str) -> Result<HubStore, HubError> {
        HubStore::build(base_url, Some(token), None, true)
    }

    /// Cria o store com um provedor de token (ADR 0019 §4.2): a primeira requisição e cada
    /// `401` pedem um token novo a `provider`. Em `401`, o provedor deve forçar renovação e
    /// devolver `Unavailable` para falha de rede/serviço ou `PermissionDenied` para recusa.
    /// Renovações concorrentes são serializadas (single-flight). Token inválido (vazio ou com
    /// byte fora de ASCII visível) vira `Unavailable(InvalidData)` sem ir à rede. O provedor
    /// não pode chamar de volta o mesmo `HubStore` (o mutex fica preso durante a chamada) e
    /// deve ter prazo próprio.
    pub fn with_token_provider<F, Fut>(base_url: &str, provider: F) -> Result<HubStore, HubError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<String, StoreError>> + Send + 'static,
    {
        let boxed: Arc<TokenProviderFn> = Arc::new(move || -> TokenFuture { Box::pin(provider()) });
        HubStore::build(base_url, None, Some(boxed), false)
    }

    /// Como `with_token_provider`, mas aceita `http` em qualquer host (uma LAN sem TLS).
    pub fn allow_insecure_http_with_token_provider<F, Fut>(
        base_url: &str,
        provider: F,
    ) -> Result<HubStore, HubError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<String, StoreError>> + Send + 'static,
    {
        let boxed: Arc<TokenProviderFn> = Arc::new(move || -> TokenFuture { Box::pin(provider()) });
        HubStore::build(base_url, None, Some(boxed), true)
    }

    fn build(
        base_url: &str,
        token: Option<&str>,
        provider: Option<Arc<TokenProviderFn>>,
        insecure_ok: bool,
    ) -> Result<HubStore, HubError> {
        let url = reqwest::Url::parse(base_url).map_err(|_| HubError::InvalidUrl)?;
        let plain = match url.scheme() {
            "https" => false,
            "http" => true,
            _ => return Err(HubError::InvalidUrl),
        };
        // só `esquema://host[:porta]/`: credenciais, caminho, consulta e fragmento não têm lugar
        if url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(HubError::InvalidUrl);
        }
        if plain && !insecure_ok && !is_loopback(&url) {
            return Err(HubError::InsecureUrl);
        }
        // o token vira valor de cabeçalho: ASCII visível, sem espaço nem quebra de linha
        if let Some(token) = token {
            if !valid_token(token) {
                return Err(HubError::InvalidToken);
            }
        }
        let client = reqwest::Client::builder()
            // o token iria para o host do redirecionamento
            .redirect(reqwest::redirect::Policy::none())
            // e para o proxy do ambiente (`HTTP_PROXY`, `ALL_PROXY`), que o `reqwest` honra mesmo
            // sem a feature de proxy do sistema: o token em `http` andaria até ele
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            // sem `read_timeout`: ele reinicia a cada pedaço (uma resposta em gotas nunca
            // estoura) e inclui o envio do corpo. O prazo é por operação (`within`).
            .user_agent(concat!("arca-core/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| HubError::Client)?;
        let auth = Arc::new(Auth {
            state: tokio::sync::Mutex::new(TokenState {
                token: token.map(|t| Zeroizing::new(t.to_string())),
                generation: 0,
            }),
            provider,
        });
        Ok(HubStore {
            client,
            base: url.as_str().trim_end_matches('/').to_string(),
            auth,
            max_object_bytes: None,
            max_list_ids: MAX_LIST_IDS,
            max_batch_bytes: MAX_GET_MANIFESTS_BYTES,
            timing: DEFAULT_TIMING,
        })
    }

    /// Token atual e geração; no modo provedor sem token ainda, busca o primeiro (single-flight).
    async fn current_token(&self) -> Result<(Zeroizing<String>, u64), StoreError> {
        let state = self.auth.state.lock().await;
        if let Some(token) = &state.token {
            return Ok((token.clone(), state.generation));
        }
        drop(state);
        self.refresh_token(None).await
    }

    /// Renova pelo provedor. `seen == None`: primeira busca; `Some(gen)`: o token daquela
    /// geração deu `401`. Se outra tarefa já trocou a geração, reusa o token novo sem chamar o
    /// provedor (single-flight). O mutex fica preso durante a chamada do provedor de propósito.
    async fn refresh_token(
        &self,
        seen: Option<u64>,
    ) -> Result<(Zeroizing<String>, u64), StoreError> {
        let Some(provider) = &self.auth.provider else {
            return Err(unavailable(io::ErrorKind::PermissionDenied));
        };
        let mut state = self.auth.state.lock().await;
        match (seen, &state.token) {
            (Some(seen), Some(token)) if state.generation != seen => {
                return Ok((token.clone(), state.generation));
            }
            (None, Some(token)) => return Ok((token.clone(), state.generation)),
            _ => {}
        }
        let fresh = Zeroizing::new(provider().await?);
        if !valid_token(fresh.as_str()) {
            return Err(unavailable(io::ErrorKind::InvalidData));
        }
        state.generation = state.generation.wrapping_add(1);
        state.token = Some(fresh.clone());
        Ok((fresh, state.generation))
    }

    /// Envia a requisição com o token atual. Em `401` renova e repete uma vez com os mesmos
    /// bytes/url; em `507`/`503`/`429` com `Retry-After` válido (≤ 60 s) espera e repete uma vez.
    /// Cada classe tem no máximo um retry (até 3 tentativas no total); os três status dividem a
    /// mesma classe.
    async fn send_authed<F>(
        &self,
        upload_bytes: u64,
        mut make: F,
    ) -> Result<reqwest::Response, StoreError>
    where
        F: FnMut() -> reqwest::RequestBuilder,
    {
        let (mut token, mut generation) = self.current_token().await?;
        let mut auth_retried = false;
        let mut retry_after_retried = false;
        loop {
            let request = make().bearer_auth(token.as_str());
            let response = self.send(request, upload_bytes).await?;
            let status = response.status();
            if status == reqwest::StatusCode::UNAUTHORIZED && !auth_retried {
                auth_retried = true;
                let (fresh, gen) = self.refresh_token(Some(generation)).await?;
                token = fresh;
                generation = gen;
                continue;
            }
            if !retry_after_retried
                && (status == reqwest::StatusCode::INSUFFICIENT_STORAGE
                    || status == reqwest::StatusCode::SERVICE_UNAVAILABLE
                    || status == reqwest::StatusCode::TOO_MANY_REQUESTS)
            {
                if let Some(delay) = retry_after_delay(&response) {
                    retry_after_retried = true;
                    drop(response);
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
            return Ok(response);
        }
    }

    /// Só os testes encurtam os prazos.
    #[cfg(test)]
    pub(crate) fn with_timing(mut self, base: Duration, min_bytes_per_sec: u64) -> HubStore {
        self.timing = Timing {
            base,
            min_bytes_per_sec,
        };
        self
    }

    /// Roda `work` com o prazo de uma tentativa para `bytes` bytes. Estourou: `TimedOut`.
    /// `send_authed` pode repetir uma vez no `401` e uma vez no `Retry-After` (≤ 60 s de espera).
    async fn within<T>(
        &self,
        bytes: u64,
        work: impl std::future::Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        tokio::time::timeout(self.timing.budget(bytes), work)
            .await
            .unwrap_or_else(|_| Err(unavailable(io::ErrorKind::TimedOut)))
    }

    /// Manda a requisição e espera o cabeçalho da resposta. `upload_bytes` é o tamanho do corpo
    /// enviado (0 se não há): o prazo cobre o envio inteiro, a `min_bytes_per_sec`.
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        upload_bytes: u64,
    ) -> Result<reqwest::Response, StoreError> {
        self.within(upload_bytes, async {
            request.send().await.map_err(|e| transport_error(&e))
        })
        .await
    }

    /// Tetos de bytes por objeto e de ids por listagem (os padrões são as constantes acima).
    /// Só os testes baixam os tetos; quem usa a crate fica com os padrões.
    #[cfg(test)]
    pub(crate) fn with_limits(mut self, max_object_bytes: u64, max_list_ids: usize) -> HubStore {
        self.max_object_bytes = Some(max_object_bytes);
        self.max_list_ids = max_list_ids;
        self
    }

    /// Só os testes baixam o teto de bytes por `get_manifests`.
    #[cfg(test)]
    pub(crate) fn with_batch_budget(mut self, bytes: usize) -> HubStore {
        self.max_batch_bytes = bytes;
        self
    }

    fn cap(&self, kind: ObjectKind) -> u64 {
        self.max_object_bytes.unwrap_or(match kind {
            ObjectKind::Blob => MAX_BLOB_OBJECT_BYTES,
            ObjectKind::Manifest => MAX_MANIFEST_OBJECT_BYTES,
        })
    }

    fn object_url(&self, id: &ObjectId) -> String {
        // `ObjectId` em texto é `blob/<hex>` ou `manifest/<hex>`
        format!("{}/arca/v1/objects/{id}", self.base)
    }

    fn request(&self, method: reqwest::Method, url: String) -> reqwest::RequestBuilder {
        self.client.request(method, url)
    }

    /// Lote de manifests em até `MAX_BATCH_IDS` ids. `Ok(None)`: o hub não tem a rota, recusou a
    /// forma ou respondeu forma inválida, então quem chama faz o `get` individual. `Ok(Some)` tem
    /// um item por id pedido; `None` em um item = o hub não trouxe esse (cliente também cai no
    /// `get` individual). Erro sistêmico (`401`/`403`/`5xx`/rede/transporte) é `Err`.
    async fn try_batch_manifests(
        &self,
        ids: &[ObjectId],
    ) -> Result<Option<Vec<Option<Vec<u8>>>>, StoreError> {
        let request = BatchRequest {
            ids: ids.iter().map(|id| hex_hash(&id.hash)).collect(),
        };
        let body = serde_json::to_vec(&request).map_err(|_| unavailable(io::ErrorKind::Other))?;
        let url = format!("{}/arca/v1/manifests/batch", self.base);
        let response = self
            .send_authed(body.len() as u64, || {
                self.request(reqwest::Method::POST, url.clone())
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.clone())
            })
            .await?;
        let status = response.status();
        if status != reqwest::StatusCode::OK {
            if matches!(status.as_u16(), 400 | 404 | 405 | 413) {
                return Ok(None);
            }
            check_status(status)?;
            return Ok(None);
        }
        let expected = response
            .content_length()
            .unwrap_or(MAX_BATCH_RESPONSE_BYTES as u64)
            .min(MAX_BATCH_RESPONSE_BYTES as u64);
        let body = match self
            .within(
                expected,
                read_capped(response, MAX_BATCH_RESPONSE_BYTES as u64),
            )
            .await
        {
            Ok(body) => body,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Ok(reply) = serde_json::from_slice::<BatchResponse>(&body) else {
            return Ok(None);
        };
        let mut out: Vec<Option<Vec<u8>>> = vec![None; ids.len()];
        for entry in reply.results {
            let Ok(id) = format!("manifest/{}", entry.id).parse::<ObjectId>() else {
                return Ok(None);
            };
            let Some(index) = ids.iter().position(|wanted| *wanted == id) else {
                return Ok(None);
            };
            if out[index].is_some() {
                return Ok(None);
            }
            if entry.hex.is_empty() {
                return Ok(None);
            }
            let Some(bytes) = decode_hex_lower(&entry.hex) else {
                return Ok(None);
            };
            out[index] = Some(bytes);
        }
        Ok(Some(out))
    }

    /// `get` individual com o orçamento de bytes de `get_manifests`: um id depois de o orçamento
    /// acabar, ou cujo objeto não caberia no que resta mas cabe no cap do tipo, devolve
    /// `Unavailable(OutOfMemory)` sem buscar o próximo. A leitura usa o saldo restante como teto:
    /// um objeto maior que o saldo não é baixado inteiro (`Content-Length`/corpo que passa do
    /// saldo vira `OutOfMemory` sem ler o resto). Objeto acima do cap do tipo é `InvalidData`
    /// (erro por objeto), mesmo depois de o orçamento ter sido usado; sem `Content-Length` e com
    /// saldo menor que o cap, o corte no saldo sai como `OutOfMemory`. `OutOfMemory` é sistêmico
    /// (`stops_fallback`), então o chamador preenche os ids restantes sem outras requisições.
    async fn bounded_get(
        &self,
        id: &ObjectId,
        held: &mut usize,
        budget: usize,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        if *held >= budget {
            return Err(unavailable(io::ErrorKind::OutOfMemory));
        }
        let remaining = (budget - *held) as u64;
        let type_cap = self.cap(id.kind);
        let limit = remaining.min(type_cap);
        let got = self.get_limited(id, limit, type_cap).await?;
        if let Some(bytes) = &got {
            // `read_capped` devolve no máximo `limit <= budget - *held` bytes.
            *held += bytes.len();
        }
        Ok(got)
    }

    /// `get` individual em ordem, parando no primeiro erro sistêmico: os ids restantes recebem o
    /// mesmo erro sem outras requisições. `Unavailable(InvalidData)` (objeto acima do teto/HTTP
    /// 400) é erro por objeto, como no `Engine::scan_manifests`, e não para o laço; o orçamento
    /// de bytes compartilhado entre as chamadas desta `get_manifests` é atualizado em `held`.
    async fn get_individually(
        &self,
        ids: &[ObjectId],
        held: &mut usize,
        budget: usize,
    ) -> Vec<Result<Option<Vec<u8>>, StoreError>> {
        let mut out = Vec::with_capacity(ids.len());
        for (index, id) in ids.iter().enumerate() {
            match self.bounded_get(id, held, budget).await {
                Ok(result) => out.push(Ok(result)),
                Err(error) if stops_fallback(&error) => {
                    out.push(Err(error.clone()));
                    out.extend((index + 1..ids.len()).map(|_| Err(error.clone())));
                    return out;
                }
                Err(error) => out.push(Err(error)),
            }
        }
        out
    }

    async fn batch_manifests(
        &self,
        ids: &[ObjectId],
        held: &mut usize,
        budget: usize,
    ) -> Vec<Result<Option<Vec<u8>>, StoreError>> {
        match self.try_batch_manifests(ids).await {
            Err(error) => vec![Err(error); ids.len()],
            Ok(None) => self.get_individually(ids, &mut 0usize, budget).await,
            Ok(Some(batch)) => {
                let mut out = Vec::with_capacity(ids.len());
                for (index, (id, found)) in ids.iter().zip(batch).enumerate() {
                    let result = match found {
                        Some(bytes) if (*held).saturating_add(bytes.len()) <= budget => {
                            *held += bytes.len();
                            Ok(Some(bytes))
                        }
                        Some(_) => Err(unavailable(io::ErrorKind::OutOfMemory)),
                        None => self.bounded_get(id, held, budget).await,
                    };
                    match result {
                        Ok(result) => out.push(Ok(result)),
                        Err(error) if stops_fallback(&error) => {
                            out.push(Err(error.clone()));
                            out.extend((index + 1..ids.len()).map(|_| Err(error.clone())));
                            return out;
                        }
                        Err(error) => out.push(Err(error)),
                    }
                }
                out
            }
        }
    }

    /// `GET` de um objeto com teto de leitura `limit` bytes e teto do tipo `type_cap`: um
    /// `Content-Length` acima de `type_cap` é `InvalidData` (erro por objeto, mesmo com `limit`
    /// menor); um `Content-Length` acima de `limit` mas dentro do tipo é `OutOfMemory` (o saldo
    /// do orçamento de `get_manifests`, sem baixar o restante). `check_status` antes da leitura
    /// mantém o `400` do hub como `InvalidData`, mesmo com `limit` menor que o do tipo. Sem
    /// `Content-Length` (chunked), o corte em `limit` não distingue os dois casos: corpo acima
    /// de `limit` vira `OutOfMemory` quando `limit < type_cap` e `InvalidData` quando iguais.
    async fn get_limited(
        &self,
        id: &ObjectId,
        limit: u64,
        type_cap: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let url = self.object_url(id);
        let response = self
            .send_authed(0, || self.request(reqwest::Method::GET, url.clone()))
            .await?;
        if !check_status(response.status())? {
            return Ok(None);
        }
        let declared = response.content_length();
        if declared.is_some_and(|length| length > type_cap) {
            return Err(unavailable(io::ErrorKind::InvalidData));
        }
        if declared.is_some_and(|length| length > limit) {
            return Err(unavailable(io::ErrorKind::OutOfMemory));
        }
        // o prazo da leitura vem do tamanho declarado (ou do saldo, se não há `Content-Length`)
        let expected = declared.unwrap_or(limit).min(limit);
        match self.within(expected, read_capped(response, limit)).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData)) if limit < type_cap => {
                Err(unavailable(io::ErrorKind::OutOfMemory))
            }
            Err(error) => Err(error),
        }
    }
}

/// Erro do `get` que para o fallback e os lotes seguintes (o `Engine::scan_manifests` aborta
/// nesses); `InvalidData` é erro por objeto (o `Engine` o põe em `rejected` e segue).
fn stops_fallback(error: &StoreError) -> bool {
    match error {
        StoreError::Unavailable(io::ErrorKind::InvalidData) => false,
        StoreError::QuotaExceeded | StoreError::Unavailable(_) => true,
        StoreError::Corrupt | StoreError::IdMismatch | StoreError::AccountGone => false,
    }
}

#[derive(serde::Serialize)]
struct BatchRequest {
    ids: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchResponse {
    results: Vec<BatchEntry>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEntry {
    id: String,
    hex: String,
}

fn hex_hash(hash: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in hash {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex_lower(text: &str) -> Option<Vec<u8>> {
    let hex = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        out.push((hex(hi)? << 4) | hex(lo)?);
    }
    Some(out)
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn is_loopback(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    // IPv6 vem entre colchetes (`[::1]`); `127.0.0.1.evil.com` não é IP, é nome
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => host == "localhost",
    }
}

fn unavailable(kind: io::ErrorKind) -> StoreError {
    StoreError::Unavailable(kind)
}

/// Falha de transporte, sem a URL nem o texto do erro (que pode trazê-la).
fn transport_error(e: &reqwest::Error) -> StoreError {
    unavailable(if e.is_timeout() {
        io::ErrorKind::TimedOut
    } else if e.is_connect() && is_tls_failure(e) {
        // certificado inválido, emissor desconhecido, handshake quebrado: não é "hub fora do ar"
        // (e a interface não deve empurrar a pessoa para `allow_insecure_http`)
        io::ErrorKind::ConnectionAborted
    } else if e.is_connect() {
        io::ErrorKind::ConnectionRefused
    } else {
        io::ErrorKind::Other
    })
}

/// A cadeia de causas do erro de conexão passa por TLS? Só se olha o texto das causas para
/// classificar; ele não é devolvido a ninguém (pode trazer a URL).
fn is_tls_failure(e: &reqwest::Error) -> bool {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(err) = cause {
        let text = format!("{err:?}").to_ascii_lowercase();
        if ["tls", "certificate", "handshake", "invalidmessage"]
            .iter()
            .any(|word| text.contains(word))
        {
            return true;
        }
        cause = err.source();
    }
    false
}

/// `Retry-After` de delta-seconds: inteiro entre 0 e 60 s; o resto (data, inválido, acima do
/// teto) não faz o cliente esperar.
fn parse_retry_after(raw: Option<&str>) -> Option<Duration> {
    let raw = raw?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: u64 = raw.parse().ok()?;
    if secs > 60 {
        return None;
    }
    Some(Duration::from_secs(secs))
}

fn retry_after_delay(response: &reqwest::Response) -> Option<Duration> {
    let raw = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok();
    parse_retry_after(raw)
}

/// Estado HTTP -> erro. `Ok(true)` = 2xx, `Ok(false)` = 404.
fn check_status(status: reqwest::StatusCode) -> Result<bool, StoreError> {
    use reqwest::StatusCode;
    match status {
        s if s.is_success() => Ok(true),
        StatusCode::NOT_FOUND => Ok(false),
        // sem token, token errado, dispositivo pendente ou revogado (o `401` renovável já foi
        // tratado em `send_authed`; aqui chega o segundo `401` ou o `403` de escopo)
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::GONE => {
            Err(unavailable(io::ErrorKind::PermissionDenied))
        }
        // o hub recusou o objeto (hash ou envelope)
        StatusCode::BAD_REQUEST => Err(unavailable(io::ErrorKind::InvalidData)),
        StatusCode::PAYLOAD_TOO_LARGE => Err(unavailable(io::ErrorKind::InvalidInput)),
        // reserva recusada por cota no gateway (ADR 0019 item 6 e I-A)
        StatusCode::INSUFFICIENT_STORAGE => Err(StoreError::QuotaExceeded),
        // limite de taxa do gateway/hub: `429` (com `Retry-After` <= 60 s houve a repetição única
        // de `send_authed`; sem ele, não) vira `WouldBlock`, que o `replicate`/`pull` trata como
        // recusa da rodada e não de um objeto (P-53 (d))
        StatusCode::TOO_MANY_REQUESTS => Err(unavailable(io::ErrorKind::WouldBlock)),
        // 3xx (nunca seguido), 5xx e o resto
        _ => Err(unavailable(io::ErrorKind::Other)),
    }
}

/// Lê o corpo até `cap` bytes; acima disso é erro, sem terminar de ler (memória).
async fn read_capped(mut response: reqwest::Response, cap: u64) -> Result<Vec<u8>, StoreError> {
    if response.content_length().is_some_and(|n| n > cap) {
        return Err(unavailable(io::ErrorKind::InvalidData));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| transport_error(&e))? {
        if (body.len() + chunk.len()) as u64 > cap {
            return Err(unavailable(io::ErrorKind::InvalidData));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(serde::Deserialize)]
struct ListPage {
    ids: Vec<String>,
    next: Option<String>,
}

impl BlobStore for HubStore {
    async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
        if ObjectId::of(id.kind, bytes).hash != id.hash {
            return Err(StoreError::IdMismatch);
        }
        if bytes.len() as u64 > self.cap(id.kind) {
            return Err(unavailable(io::ErrorKind::InvalidInput));
        }
        let url = self.object_url(id);
        let response = self
            .send_authed(bytes.len() as u64, || {
                self.request(reqwest::Method::PUT, url.clone())
                    .body(bytes.to_vec())
            })
            .await?;
        check_status(response.status())?;
        Ok(())
    }

    async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
        let type_cap = self.cap(id.kind);
        self.get_limited(id, type_cap, type_cap).await
    }

    fn manifest_batch_limit(&self) -> usize {
        MAX_BATCH_IDS
    }

    async fn get_manifests(&self, ids: &[ObjectId]) -> Vec<Result<Option<Vec<u8>>, StoreError>>
    where
        Self: Sync,
    {
        let budget = self.max_batch_bytes;
        let mut held = 0usize;
        let mut out = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(MAX_BATCH_IDS) {
            if held >= budget {
                let error = unavailable(io::ErrorKind::OutOfMemory);
                out.extend((0..ids.len().saturating_sub(out.len())).map(|_| Err(error.clone())));
                return out;
            }
            let part = if chunk.iter().any(|id| id.kind != ObjectKind::Manifest) {
                self.get_individually(chunk, &mut held, budget).await
            } else {
                self.batch_manifests(chunk, &mut held, budget).await
            };
            let stop = part.iter().find_map(|result| match result {
                Err(error) if stops_fallback(error) => Some(error.clone()),
                _ => None,
            });
            out.extend(part);
            if let Some(error) = stop {
                let remaining = ids.len().saturating_sub(out.len());
                out.extend((0..remaining).map(|_| Err(error.clone())));
                return out;
            }
        }
        out
    }

    async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
        let url = self.object_url(id);
        let response = self
            .send_authed(0, || self.request(reqwest::Method::HEAD, url.clone()))
            .await?;
        check_status(response.status())
    }

    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
        let invalid = || unavailable(io::ErrorKind::InvalidData);
        let mut out: Vec<ObjectId> = Vec::new();
        let mut after: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            let mut url = format!(
                "{}/arca/v1/objects?kind={}&limit={PAGE_LIMIT}",
                self.base,
                kind.as_str()
            );
            if let Some(after) = &after {
                url.push_str(&format!("&after={after}"));
            }
            let response = self
                .send_authed(0, || self.request(reqwest::Method::GET, url.clone()))
                .await?;
            check_status(response.status())?;
            let body = self
                .within(
                    MAX_LIST_PAGE_BYTES,
                    read_capped(response, MAX_LIST_PAGE_BYTES),
                )
                .await?;
            let page: ListPage = serde_json::from_slice(&body).map_err(|_| invalid())?;

            // o hub é entrada não confiável: ids em hex, estritamente crescentes e depois de
            // `after`; `next` tem de avançar (senão o laço nunca acabaria)
            let mut last = after.clone();
            for hex in &page.ids {
                let id: ObjectId = format!("{}/{hex}", kind.as_str())
                    .parse()
                    .map_err(|_| invalid())?;
                if last.as_ref().is_some_and(|l| hex <= l) {
                    return Err(invalid());
                }
                last = Some(hex.clone());
                out.push(id);
                if out.len() > self.max_list_ids {
                    return Err(invalid());
                }
            }
            let Some(next) = page.next else {
                return Ok(out);
            };
            // uma página vazia com `next` não avança nada: só serviria para fazer o cliente
            // pedir 10 000 páginas. Com ids, `next` não pode ficar antes do último (e o último
            // já é depois de `after`, então `next` sempre avança).
            let next_ok = format!("{}/{next}", kind.as_str())
                .parse::<ObjectId>()
                .is_ok()
                && !page.ids.is_empty()
                && last.as_ref().is_none_or(|l| next >= *l);
            if !next_ok {
                return Err(invalid());
            }
            after = Some(next);
        }
        Err(invalid())
    }

    /// A v1 não apaga (ADR 0011): sempre `Unavailable(Unsupported)`, sem ir à rede.
    async fn delete(&self, _id: &ObjectId) -> Result<(), StoreError> {
        Err(unavailable(io::ErrorKind::Unsupported))
    }

    /// `consistent_list` descreve o contrato (o hub lista tudo que aceitou), não uma prova: um
    /// hub hostil pode mentir em `put`, `has` e `list`. Presença no hub é **alegada**; a
    /// integridade do que se lê é provada por `verified_get`.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            consistent_list: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use crate::envelope::{Alg, Header, NONCE_LEN};
    use crate::hub_testserver::{Access, ListMode, TestHub};
    use crate::replicate::replica_status;
    use crate::store::verified_get;
    use crate::FORMAT_VERSION;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TOKEN: &str = "token-do-dispositivo-A";

    /// Objeto com envelope válido do tipo dado (o corpo é opaco).
    fn obj(kind: ObjectKind, content: &[u8]) -> (ObjectId, Vec<u8>) {
        let header = Header {
            format_version: FORMAT_VERSION as u16,
            alg: Alg::XChaCha20Poly1305,
            kind,
            key_epoch: 1,
            nonce: [7u8; NONCE_LEN],
        };
        let mut bytes = header.encode().to_vec();
        bytes.extend_from_slice(content);
        (ObjectId::of(kind, &bytes), bytes)
    }

    async fn setup() -> (TestHub, HubStore) {
        let hub = TestHub::start().await;
        hub.approve(TOKEN);
        let store = HubStore::new(&hub.url, TOKEN).unwrap();
        (hub, store)
    }

    // ---------- ida e volta ----------

    #[tokio::test]
    async fn put_get_has_list_round_trip_and_keep_the_kinds_apart() {
        let (hub, store) = setup().await;
        let blob = obj(ObjectKind::Blob, b"conteudo");
        let manifest = obj(ObjectKind::Manifest, b"estado");
        assert_eq!(store.has(&blob.0).await, Ok(false));
        assert_eq!(store.get(&blob.0).await, Ok(None));
        store.put(&blob.0, &blob.1).await.unwrap();
        store.put(&manifest.0, &manifest.1).await.unwrap();

        assert_eq!(store.has(&blob.0).await, Ok(true));
        assert_eq!(store.get(&blob.0).await, Ok(Some(blob.1.clone())));
        assert_eq!(
            verified_get(&store, &manifest.0).await,
            Ok(Some(manifest.1))
        );
        assert_eq!(store.list(ObjectKind::Blob).await, Ok(vec![blob.0]));
        assert_eq!(store.list(ObjectKind::Manifest).await, Ok(vec![manifest.0]));
        assert_eq!(hub.object_count(), 2);
    }

    #[tokio::test]
    async fn put_is_idempotent() {
        let (hub, store) = setup().await;
        let blob = obj(ObjectKind::Blob, b"x");
        store.put(&blob.0, &blob.1).await.unwrap();
        store.put(&blob.0, &blob.1).await.unwrap();
        assert_eq!(hub.object_count(), 1);
    }

    #[tokio::test]
    async fn list_follows_every_page() {
        let (hub, store) = setup().await;
        hub.state.lock().unwrap().page_max = Some(7);
        let mut expected = Vec::new();
        for i in 0..60u8 {
            let (id, bytes) = obj(ObjectKind::Blob, &[i]);
            store.put(&id, &bytes).await.unwrap();
            expected.push(id);
        }
        let mut got = store.list(ObjectKind::Blob).await.unwrap();
        got.sort_by_key(|id| id.hash);
        expected.sort_by_key(|id| id.hash);
        assert_eq!(got, expected);
        assert!(
            hub.seen()
                .iter()
                .filter(|r| r.path == "/arca/v1/objects")
                .count()
                >= 9
        );
    }

    // ---------- integridade: o hub não é confiável ----------

    #[tokio::test]
    async fn bytes_altered_by_the_hub_are_caught_by_verified_get() {
        let (hub, store) = setup().await;
        let blob = obj(ObjectKind::Blob, b"original");
        store.put(&blob.0, &blob.1).await.unwrap();
        hub.state.lock().unwrap().lie_on_get = true;
        assert_eq!(
            verified_get(&store, &blob.0).await,
            Err(StoreError::Corrupt)
        );
    }

    #[tokio::test]
    async fn a_put_whose_bytes_do_not_match_the_id_never_reaches_the_network() {
        let (hub, store) = setup().await;
        let (id, _) = obj(ObjectKind::Blob, b"a");
        let (_, other) = obj(ObjectKind::Blob, b"b");
        assert_eq!(store.put(&id, &other).await, Err(StoreError::IdMismatch));
        assert!(hub.seen().is_empty());
    }

    #[tokio::test]
    async fn the_hub_refuses_junk_and_an_envelope_of_the_wrong_kind() {
        let (hub, store) = setup().await;
        let junk_bytes = b"lixo sem envelope".to_vec();
        let junk = (ObjectId::of(ObjectKind::Manifest, &junk_bytes), junk_bytes);
        let (_, blob_bytes) = obj(ObjectKind::Blob, b"b");
        let wrong_kind = (ObjectId::of(ObjectKind::Manifest, &blob_bytes), blob_bytes);
        for (id, bytes) in [junk, wrong_kind] {
            assert_eq!(
                store.put(&id, &bytes).await,
                Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
            );
        }
        assert_eq!(hub.object_count(), 0);
    }

    #[tokio::test]
    async fn each_operation_uses_the_http_method_of_the_contract() {
        let (hub, store) = setup().await;
        let blob = obj(ObjectKind::Blob, b"x");
        store.put(&blob.0, &blob.1).await.unwrap();
        store.has(&blob.0).await.unwrap();
        store.get(&blob.0).await.unwrap();
        store.list(ObjectKind::Blob).await.unwrap();
        let used: Vec<(String, String)> =
            hub.seen().into_iter().map(|r| (r.method, r.path)).collect();
        let object = format!("/arca/v1/objects/{}", blob.0);
        assert_eq!(
            used,
            vec![
                ("PUT".to_string(), object.clone()),
                ("HEAD".to_string(), object.clone()),
                ("GET".to_string(), object),
                ("GET".to_string(), "/arca/v1/objects".to_string()),
            ]
        );
    }

    // ---------- autenticação ----------

    #[tokio::test]
    async fn an_unknown_pending_or_revoked_token_is_permission_denied_on_every_operation() {
        let hub = TestHub::start().await;
        hub.set_access("pendente", Access::Pending);
        hub.set_access("revogado", Access::Revoked);
        let blob = obj(ObjectKind::Blob, b"x");
        for token in ["desconhecido", "pendente", "revogado"] {
            let store = HubStore::new(&hub.url, token).unwrap();
            let denied = StoreError::Unavailable(io::ErrorKind::PermissionDenied);
            assert_eq!(
                store.put(&blob.0, &blob.1).await,
                Err(denied.clone()),
                "{token}"
            );
            assert_eq!(store.get(&blob.0).await, Err(denied.clone()), "{token}");
            assert_eq!(store.has(&blob.0).await, Err(denied.clone()), "{token}");
            assert_eq!(store.list(ObjectKind::Blob).await, Err(denied), "{token}");
        }
        assert_eq!(hub.object_count(), 0);
    }

    #[tokio::test]
    async fn a_device_revoked_in_the_middle_loses_access_at_once() {
        let (hub, store) = setup().await;
        let blob = obj(ObjectKind::Blob, b"x");
        store.put(&blob.0, &blob.1).await.unwrap();
        hub.set_access(TOKEN, Access::Revoked);
        assert_eq!(
            store.get(&blob.0).await,
            Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))
        );
    }

    #[tokio::test]
    async fn the_token_goes_in_the_bearer_header_and_nowhere_else() {
        let (hub, store) = setup().await;
        let blob = obj(ObjectKind::Blob, b"x");
        store.put(&blob.0, &blob.1).await.unwrap();
        store.list(ObjectKind::Blob).await.unwrap();
        let seen = hub.seen();
        assert!(!seen.is_empty());
        for request in seen {
            assert_eq!(
                request.authorization.as_deref(),
                Some(&*format!("Bearer {TOKEN}"))
            );
            assert!(!request.path.contains(TOKEN));
        }
    }

    // ---------- provedor de token (ADR 0019 §4.2) ----------

    #[tokio::test]
    async fn provider_is_called_for_the_first_request_and_token_goes_in_the_bearer() {
        let hub = TestHub::start().await;
        hub.approve("t0");
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let store = HubStore::with_token_provider(&hub.url, move || {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok("t0".to_string())
            }
        })
        .unwrap();
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(store.has(&id).await, Ok(false));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let seen = hub.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].authorization.as_deref(), Some("Bearer t0"));
    }

    #[tokio::test]
    async fn a_401_with_a_provider_renews_once_and_repeats_the_same_request() {
        let hub = TestHub::start().await;
        for i in 1..=4 {
            hub.approve(&format!("t{i}"));
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let store = HubStore::with_token_provider(&hub.url, move || {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(format!("t{n}"))
            }
        })
        .unwrap();
        let blob = obj(ObjectKind::Blob, b"conteudo");
        assert_eq!(store.put(&blob.0, &blob.1).await, Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        hub.state.lock().unwrap().tokens.remove("t1");
        let blob2 = obj(ObjectKind::Blob, b"outro");
        store.put(&blob2.0, &blob2.1).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(hub.object_count(), 2);
        let seen = hub.seen();
        let last_two = &seen[seen.len() - 2..];
        assert_eq!(last_two[0].authorization.as_deref(), Some("Bearer t1"));
        assert_eq!(last_two[1].authorization.as_deref(), Some("Bearer t2"));
        let path = format!("/arca/v1/objects/{}", blob2.0);
        assert_eq!(last_two[0].path, path);
        assert_eq!(last_two[1].path, path);

        hub.state.lock().unwrap().tokens.remove("t2");
        assert_eq!(store.get(&blob2.0).await, Ok(Some(blob2.1)));
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        hub.state.lock().unwrap().tokens.remove("t3");
        let mut got = store.list(ObjectKind::Blob).await.unwrap();
        got.sort_by_key(|id| id.hash);
        let mut expected = vec![blob.0, blob2.0];
        expected.sort_by_key(|id| id.hash);
        assert_eq!(got, expected);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn an_invalid_token_from_the_provider_is_refused_before_the_network() {
        let hub = TestHub::start().await;
        let id = obj(ObjectKind::Blob, b"x").0;
        for bad in ["", "com espaço", "linha\n", "a\tb", "\u{7f}", "ação"] {
            let bad = bad.to_string();
            let given = bad.clone();
            let store = HubStore::with_token_provider(&hub.url, move || {
                let given = given.clone();
                async move { Ok(given) }
            })
            .unwrap();
            assert_eq!(
                store.get(&id).await,
                Err(StoreError::Unavailable(io::ErrorKind::InvalidData)),
                "{bad:?}"
            );
        }
        assert!(hub.seen().is_empty());
    }

    #[tokio::test]
    async fn an_invalid_token_on_renewal_is_refused_without_a_third_request() {
        let hub = TestHub::start().await;
        hub.approve("t1");
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let store = HubStore::with_token_provider(&hub.url, move || {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    Ok("t1".to_string())
                } else {
                    Ok(String::new())
                }
            }
        })
        .unwrap();
        let blob = obj(ObjectKind::Blob, b"x");
        assert_eq!(store.put(&blob.0, &blob.1).await, Ok(()));
        assert_eq!(hub.seen().len(), 1);
        hub.state.lock().unwrap().tokens.remove("t1");
        assert_eq!(
            store.get(&blob.0).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            hub.seen().len(),
            2,
            "o token inválido foi enviado ou houve 3ª tentativa"
        );
    }

    #[tokio::test]
    async fn a_provider_failure_on_401_is_propagated_without_another_request() {
        let hub = TestHub::start().await;
        hub.approve("t1");
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let store = HubStore::with_token_provider(&hub.url, move || {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    Ok("t1".to_string())
                } else {
                    Err(StoreError::Unavailable(io::ErrorKind::TimedOut))
                }
            }
        })
        .unwrap();
        let blob = obj(ObjectKind::Blob, b"x");
        assert_eq!(store.put(&blob.0, &blob.1).await, Ok(()));
        hub.state.lock().unwrap().tokens.remove("t1");
        assert_eq!(
            store.get(&blob.0).await,
            Err(StoreError::Unavailable(io::ErrorKind::TimedOut))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(hub.seen().len(), 2);
    }

    #[tokio::test]
    async fn provider_errors_are_propagated() {
        let hub = TestHub::start().await;
        let id = obj(ObjectKind::Blob, b"x").0;
        for erro in [
            StoreError::Unavailable(io::ErrorKind::TimedOut),
            StoreError::Unavailable(io::ErrorKind::PermissionDenied),
        ] {
            let esperado = erro.clone();
            let store = HubStore::with_token_provider(&hub.url, move || {
                let erro = erro.clone();
                async move { Err::<String, StoreError>(erro) }
            })
            .unwrap();
            assert_eq!(store.get(&id).await, Err(esperado));
        }
        assert!(hub.seen().is_empty());
    }

    #[tokio::test]
    async fn concurrent_401s_renew_only_once() {
        let hub = TestHub::start().await;
        hub.approve("t1");
        hub.approve("t2");
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let store = HubStore::with_token_provider(&hub.url, move || {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(format!("t{n}"))
            }
        })
        .unwrap();
        let blob = obj(ObjectKind::Blob, b"x");
        assert_eq!(store.put(&blob.0, &blob.1).await, Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        hub.state.lock().unwrap().tokens.remove("t1");
        let store2 = store.clone();
        let (got, has) = tokio::join!(store.get(&blob.0), store2.has(&blob.0));
        assert_eq!(got, Ok(Some(blob.1)));
        assert_eq!(has, Ok(true));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "renovou mais de uma vez");
    }

    #[tokio::test]
    async fn a_second_401_is_permission_denied_without_repeating_again() {
        let hub = TestHub::start().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let store = HubStore::with_token_provider(&hub.url, move || {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(format!("desconhecido-{n}"))
            }
        })
        .unwrap();
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(
            store.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(hub.seen().len(), 2);
    }

    #[tokio::test]
    async fn a_403_does_not_call_the_provider_and_is_permission_denied() {
        let hub = TestHub::start().await;
        hub.set_access("pendente", Access::Pending);
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let store = HubStore::with_token_provider(&hub.url, move || {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok("pendente".to_string())
            }
        })
        .unwrap();
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(
            store.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(hub.seen().len(), 1);
    }

    #[tokio::test]
    async fn provider_constructors_validate_the_url_and_insecure_http() {
        let provider = || async { Ok("t".to_string()) };
        assert_eq!(
            HubStore::with_token_provider("not a url", provider).unwrap_err(),
            HubError::InvalidUrl
        );
        assert_eq!(
            HubStore::with_token_provider("http://hub.example.com", provider).unwrap_err(),
            HubError::InsecureUrl
        );
        assert!(HubStore::allow_insecure_http_with_token_provider(
            "http://hub.example.com",
            provider
        )
        .is_ok());
    }

    // ---------- cota e Retry-After ----------

    #[tokio::test]
    async fn a_507_is_quota_exceeded_and_not_retried_without_retry_after() {
        let (hub, store) = setup().await;
        hub.state.lock().unwrap().force_status = Some(507);
        let blob = obj(ObjectKind::Blob, b"x");
        assert_eq!(
            store.put(&blob.0, &blob.1).await,
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(store.get(&blob.0).await, Err(StoreError::QuotaExceeded));
        assert_eq!(store.has(&blob.0).await, Err(StoreError::QuotaExceeded));
        assert_eq!(
            store.list(ObjectKind::Blob).await,
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(hub.seen().len(), 4);
    }

    #[tokio::test]
    async fn a_410_is_permission_denied_and_not_retried() {
        let (hub, store) = setup().await;
        hub.state.lock().unwrap().force_status = Some(410);
        let blob = obj(ObjectKind::Blob, b"x");
        assert_eq!(
            store.put(&blob.0, &blob.1).await,
            Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))
        );
        assert_eq!(
            store.get(&blob.0).await,
            Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))
        );
        assert_eq!(
            store.has(&blob.0).await,
            Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))
        );
        assert_eq!(
            store.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))
        );
        assert_eq!(hub.seen().len(), 4);
    }

    #[tokio::test]
    async fn a_507_with_retry_after_zero_repeats_once() {
        let (hub, store) = setup().await;
        {
            let mut state = hub.state.lock().unwrap();
            state.force_status = Some(507);
            state.force_retry_after = Some("0".to_string());
        }
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(store.get(&id).await, Err(StoreError::QuotaExceeded));
        assert_eq!(hub.seen().len(), 2);
    }

    #[tokio::test]
    async fn a_503_with_retry_after_zero_repeats_once_as_unavailable() {
        let (hub, store) = setup().await;
        {
            let mut state = hub.state.lock().unwrap();
            state.force_status = Some(503);
            state.force_retry_after = Some("0".to_string());
        }
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(
            store.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other))
        );
        assert_eq!(hub.seen().len(), 2);
    }

    #[tokio::test]
    async fn a_429_with_retry_after_zero_repeats_once_as_would_block() {
        let (hub, store) = setup().await;
        {
            let mut state = hub.state.lock().unwrap();
            state.force_status = Some(429);
            state.force_retry_after = Some("0".to_string());
        }
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(
            store.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::WouldBlock))
        );
        assert_eq!(hub.seen().len(), 2);
    }

    #[tokio::test]
    async fn a_429_then_ok_succeeds_after_the_single_retry() {
        let (hub, store) = setup().await;
        let blob = obj(ObjectKind::Blob, b"conteudo");
        store.put(&blob.0, &blob.1).await.unwrap();
        hub.state
            .lock()
            .unwrap()
            .force_sequence
            .push_back((429, Some("0".to_string())));
        assert_eq!(store.get(&blob.0).await, Ok(Some(blob.1)));
        assert_eq!(hub.seen().len(), 3); // o `put` e as 2 tentativas do `get`
    }

    #[tokio::test]
    async fn a_429_without_a_usable_retry_after_does_not_repeat() {
        for value in [None, Some("61"), Some("abc")] {
            let (hub, store) = setup().await;
            {
                let mut state = hub.state.lock().unwrap();
                state.force_status = Some(429);
                state.force_retry_after = value.map(str::to_string);
            }
            let id = obj(ObjectKind::Blob, b"x").0;
            assert_eq!(
                store.get(&id).await,
                Err(StoreError::Unavailable(io::ErrorKind::WouldBlock)),
                "{value:?}"
            );
            assert_eq!(hub.seen().len(), 1, "{value:?}");
        }
    }

    #[tokio::test]
    async fn a_429_then_401_renews_and_repeats_with_the_new_token() {
        let hub = TestHub::start().await;
        for i in 1..=4 {
            hub.approve(&format!("t{i}"));
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let store = HubStore::with_token_provider(&hub.url, move || {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(format!("t{n}"))
            }
        })
        .unwrap();
        {
            let mut state = hub.state.lock().unwrap();
            state.force_sequence.push_back((429, Some("0".to_string())));
            state.force_sequence.push_back((401, None));
        }
        let blob = obj(ObjectKind::Blob, b"conteudo");
        assert_eq!(store.put(&blob.0, &blob.1).await, Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let seen = hub.seen();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].authorization.as_deref(), Some("Bearer t1"));
        assert_eq!(seen[1].authorization.as_deref(), Some("Bearer t1"));
        assert_eq!(seen[2].authorization.as_deref(), Some("Bearer t2"));
        assert_eq!(hub.object_count(), 1);
    }

    #[tokio::test]
    async fn a_503_after_a_429_returns_without_a_second_wait() {
        let (hub, store) = setup().await;
        {
            let mut state = hub.state.lock().unwrap();
            state.force_sequence.push_back((429, Some("0".to_string())));
            state.force_sequence.push_back((503, Some("5".to_string())));
        }
        let id = obj(ObjectKind::Blob, b"x").0;
        let started = Instant::now();
        assert_eq!(
            store.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other))
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        let seen = hub.seen();
        assert_eq!(seen.len(), 2);
        let auth = format!("Bearer {TOKEN}");
        assert_eq!(seen[0].authorization.as_deref(), Some(auth.as_str()));
        assert_eq!(seen[1].authorization.as_deref(), Some(auth.as_str()));
    }

    #[tokio::test]
    async fn retry_after_one_second_waits_before_repeating() {
        let (hub, store) = setup().await;
        {
            let mut state = hub.state.lock().unwrap();
            state.force_status = Some(503);
            state.force_retry_after = Some("1".to_string());
            state.log.clear();
        }
        let id = obj(ObjectKind::Blob, b"x").0;
        let started = Instant::now();
        assert!(matches!(
            store.get(&id).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(hub.seen().len(), 2);
    }

    #[tokio::test]
    async fn an_invalid_or_above_cap_retry_after_does_not_repeat() {
        for value in ["61", "abc", "Wed, 21 Oct 2026 07:28:00 GMT"] {
            let (hub, store) = setup().await;
            {
                let mut state = hub.state.lock().unwrap();
                state.force_status = Some(507);
                state.force_retry_after = Some(value.to_string());
            }
            let id = obj(ObjectKind::Blob, b"x").0;
            assert_eq!(
                store.get(&id).await,
                Err(StoreError::QuotaExceeded),
                "{value}"
            );
            assert_eq!(hub.seen().len(), 1, "{value}");
        }
    }

    #[test]
    fn parse_retry_after_accepts_only_delta_seconds_up_to_the_cap() {
        assert_eq!(parse_retry_after(Some("0")), Some(Duration::ZERO));
        assert_eq!(parse_retry_after(Some("1")), Some(Duration::from_secs(1)));
        assert_eq!(parse_retry_after(Some("60")), Some(Duration::from_secs(60)));
        assert_eq!(parse_retry_after(Some("61")), None);
        assert_eq!(parse_retry_after(Some("abc")), None);
        assert_eq!(parse_retry_after(Some("-1")), None);
        assert_eq!(parse_retry_after(Some("+5")), None);
        assert_eq!(parse_retry_after(Some(" 5 ")), None);
        assert_eq!(parse_retry_after(Some("")), None);
        assert_eq!(parse_retry_after(Some("18446744073709551616")), None);
        assert_eq!(parse_retry_after(None), None);
    }

    // ---------- rede ----------

    #[tokio::test]
    async fn a_hub_that_is_down_or_failing_is_unavailable() {
        // porta fechada: abre, anota a porta e fecha
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let store = HubStore::new(&format!("http://{closed}"), TOKEN).unwrap();
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(
            store.has(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::ConnectionRefused))
        );

        let (hub, store) = setup().await;
        hub.state.lock().unwrap().force_status = Some(503);
        assert!(matches!(
            store.get(&id).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            store.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn a_redirect_is_never_followed_and_the_token_is_not_sent_to_the_target() {
        let target = TestHub::start().await;
        target.approve(TOKEN);
        let (hub, store) = setup().await;
        hub.state.lock().unwrap().redirect_to = Some(target.url.clone());
        let id = obj(ObjectKind::Blob, b"x").0;
        assert!(matches!(
            store.get(&id).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            store.has(&id).await,
            Err(StoreError::Unavailable(_))
        ));
        // o envio (que carrega o corpo) e a listagem também não seguem o redirecionamento
        let blob = obj(ObjectKind::Blob, b"x");
        assert!(matches!(
            store.put(&blob.0, &blob.1).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            store.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(target.seen().is_empty(), "o token chegou ao segundo host");
    }

    // ---------- tetos ----------

    #[tokio::test]
    async fn a_response_above_the_cap_is_refused() {
        let (hub, store) = setup().await;
        let big = obj(ObjectKind::Blob, &vec![9u8; 10 * 1024]);
        store.put(&big.0, &big.1).await.unwrap();
        let small_cap = store.clone().with_limits(1024, MAX_LIST_IDS);
        assert_eq!(
            small_cap.get(&big.0).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
        drop(hub);
    }

    #[tokio::test]
    async fn a_chunked_response_with_no_length_is_cut_at_the_cap() {
        // servidor cru: responde em pedaços, sem `Content-Length`, bem acima do teto
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 2048];
            let _ = socket.read(&mut request).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            for _ in 0..64 {
                let chunk = [b"400\r\n".as_slice(), &[7u8; 1024], b"\r\n"].concat();
                if socket.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
        });
        let store = HubStore::new(&url, TOKEN)
            .unwrap()
            .with_limits(4096, MAX_LIST_IDS);
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(
            store.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
    }

    #[tokio::test]
    async fn a_put_above_the_cap_is_refused_locally() {
        let (hub, store) = setup().await;
        let store = store.with_limits(1024, MAX_LIST_IDS);
        let big = obj(ObjectKind::Blob, &vec![1u8; 4096]);
        assert_eq!(
            store.put(&big.0, &big.1).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidInput))
        );
        assert!(hub.seen().is_empty());
    }

    // ---------- listagem hostil ----------

    #[tokio::test]
    async fn a_hostile_listing_is_an_error_not_a_loop_or_a_bad_id() {
        for mode in [ListMode::NotHex, ListMode::Unsorted, ListMode::StuckNext] {
            let (hub, store) = setup().await;
            for i in 0..5u8 {
                let (id, bytes) = obj(ObjectKind::Blob, &[i]);
                store.put(&id, &bytes).await.unwrap();
            }
            hub.state.lock().unwrap().list_mode = mode;
            assert_eq!(
                store.list(ObjectKind::Blob).await,
                Err(StoreError::Unavailable(io::ErrorKind::InvalidData)),
                "{mode:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_endless_listing_stops_at_the_id_cap() {
        let (hub, store) = setup().await;
        {
            let mut state = hub.state.lock().unwrap();
            state.list_mode = ListMode::Endless;
            state.page_max = Some(10);
        }
        let store = store.with_limits(MAX_BLOB_OBJECT_BYTES, 50);
        assert_eq!(
            store.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
        // cortou no meio de várias páginas, e não na primeira
        let pages = hub
            .seen()
            .iter()
            .filter(|r| r.path == "/arca/v1/objects")
            .count();
        assert!((5..=7).contains(&pages), "{pages} páginas");
    }

    // ---------- auditoria da 2b-1: servidores crus ----------

    /// Lê o pedido inteiro (cabeçalho e o corpo declarado) e o descarta.
    async fn read_request(socket: &mut tokio::net::TcpStream) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if socket.read(&mut byte).await.unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let length = text
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut sink = vec![0u8; length.clamp(1, 64 * 1024)];
        let mut left = length;
        while left > 0 {
            let want = left.min(sink.len());
            match socket.read(&mut sink[..want]).await {
                Ok(0) | Err(_) => return,
                Ok(n) => left -= n,
            }
        }
    }

    /// Servidor cru: a cada conexão lê o pedido, espera `delay` e devolve `response`. Devolve a
    /// URL e quantos pedidos recebeu.
    async fn raw_server(delay: Duration, response: Vec<u8>) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (response, counter) = (response.clone(), counter.clone());
                tokio::spawn(async move {
                    read_request(&mut socket).await;
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    let _ = socket.write_all(&response).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (url, count)
    }

    fn json_response(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// M1: o `reqwest` lê `HTTP_PROXY` e `ALL_PROXY` do ambiente mesmo sem a feature de proxy do
    /// sistema; o token em `http` iria parar no proxy. O `HubStore` ignora o ambiente.
    #[tokio::test]
    async fn the_environment_proxy_is_ignored_and_the_token_never_reaches_it() {
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let (hub, _) = setup().await;
        let names = ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];
        for name in names {
            std::env::set_var(name, &proxy_url);
        }
        // o cliente lê o ambiente ao ser montado
        let store = HubStore::new(&hub.url, TOKEN).unwrap();
        for name in names {
            std::env::remove_var(name);
        }
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(store.has(&id).await, Ok(false));
        assert_eq!(hub.seen().len(), 1, "o pedido foi direto ao hub");
        let reached = tokio::time::timeout(Duration::from_millis(200), proxy.accept()).await;
        assert!(reached.is_err(), "alguém falou com o proxy");
    }

    /// M2: o prazo vale para a operação inteira. Uma resposta em gotas (um byte por vez, com
    /// `Content-Length` válido) não pode prender a chamada para sempre.
    #[tokio::test]
    async fn a_response_that_drips_is_cut_by_the_total_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    read_request(&mut socket).await;
                    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n";
                    let _ = socket.write_all(head).await;
                    for _ in 0..20 {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        if socket.write_all(b"x").await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        // prazo = 300 ms + 20 bytes a 1000 B/s = 320 ms; a resposta levaria 6 s
        let store = HubStore::new(&url, TOKEN)
            .unwrap()
            .with_timing(Duration::from_millis(300), 1000);
        let id = obj(ObjectKind::Blob, b"x").0;
        let started = Instant::now();
        assert_eq!(
            store.get(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::TimedOut))
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// M3: o prazo de um envio cresce com o tamanho do corpo (a uma vazão mínima), em vez de ser
    /// um teto fixo que um blob grande numa linha lenta nunca cumpriria.
    #[tokio::test]
    async fn the_upload_deadline_grows_with_the_size_of_the_body() {
        let reply = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec();
        let (url, _) = raw_server(Duration::from_millis(1500), reply).await;
        // 3 MB a 1 MB/s dão 3 s de folga sobre os 200 ms de base; o hub demora 1,5 s
        let store = HubStore::new(&url, TOKEN)
            .unwrap()
            .with_timing(Duration::from_millis(200), 1_000_000);
        let big = obj(ObjectKind::Blob, &vec![1u8; 3_000_000]);
        assert_eq!(store.put(&big.0, &big.1).await, Ok(()));
        // o mesmo hub lento, com um corpo minúsculo: o prazo é só a base e estoura
        let small = obj(ObjectKind::Blob, b"pequeno");
        assert_eq!(
            store.put(&small.0, &small.1).await,
            Err(StoreError::Unavailable(io::ErrorKind::TimedOut))
        );
    }

    /// B1: página vazia com `next` não avança nada; sem esta regra o cliente pediria 10 000.
    #[tokio::test]
    async fn an_empty_page_with_a_next_is_refused_after_one_request() {
        let next = "ab".repeat(32);
        let body = format!("{{\"ids\":[],\"next\":\"{next}\"}}");
        let (url, count) = raw_server(Duration::ZERO, json_response(&body)).await;
        let store = HubStore::new(&url, TOKEN).unwrap();
        assert_eq!(
            store.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// B2: falha de TLS não é "hub fora do ar": a interface precisa distinguir.
    #[tokio::test]
    async fn a_tls_failure_is_not_reported_as_a_refused_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                // quem responde ao ClientHello com texto puro não fala TLS
                let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                let _ = socket.shutdown().await;
            }
        });
        let store = HubStore::new(&url, TOKEN).unwrap();
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(
            store.has(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::ConnectionAborted))
        );
    }

    /// B3: o teto de uma página de ids (1 MiB) também vale na listagem.
    #[tokio::test]
    async fn a_listing_page_above_the_page_cap_is_refused() {
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\nConnection: close\r\n\r\n";
        let (url, _) = raw_server(Duration::ZERO, reply.to_vec()).await;
        let store = HubStore::new(&url, TOKEN).unwrap();
        assert_eq!(
            store.list(ObjectKind::Blob).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
    }

    // ---------- construção ----------

    #[test]
    fn https_anywhere_http_only_on_loopback() {
        for ok in [
            "https://hub.example.com",
            "https://hub.example.com:8443/",
            "https://192.168.1.2:8443",
            "http://127.0.0.1:8080",
            "http://localhost:3000",
            "http://[::1]:9",
        ] {
            assert!(HubStore::new(ok, TOKEN).is_ok(), "{ok}");
        }
        for insecure in [
            "http://hub.example.com",
            "http://192.168.1.10:8080",
            "http://127.0.0.1.evil.com",
            "http://localhost.evil.com",
        ] {
            assert_eq!(
                HubStore::new(insecure, TOKEN).err(),
                Some(HubError::InsecureUrl),
                "{insecure}"
            );
            assert!(
                HubStore::allow_insecure_http(insecure, TOKEN).is_ok(),
                "{insecure}"
            );
        }
        for invalid in [
            "",
            "not a url",
            "ftp://hub.example.com",
            "https://",
            "https://user:senha@hub.example.com",
            "https://hub.example.com/prefixo",
            "https://hub.example.com/?q=1",
            "https://hub.example.com/#frag",
        ] {
            assert_eq!(
                HubStore::new(invalid, TOKEN).err(),
                Some(HubError::InvalidUrl),
                "{invalid}"
            );
            assert_eq!(
                HubStore::allow_insecure_http(invalid, TOKEN).err(),
                Some(HubError::InvalidUrl),
                "{invalid}"
            );
        }
    }

    #[test]
    fn a_token_that_cannot_be_a_header_value_is_refused() {
        for bad in [
            "",
            "   ",
            "com\nquebra",
            "com\rquebra",
            "acentuação",
            "com espaço",
        ] {
            assert_eq!(
                HubStore::new("https://hub.example.com", bad).err(),
                Some(HubError::InvalidToken),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_token_never_shows_in_debug_or_in_errors() {
        let secret = "SEGREDO-DO-TOKEN-123";
        let store = HubStore::new("https://hub.example.com", secret).unwrap();
        assert!(!format!("{store:?}").contains(secret));
        for e in [
            HubStore::new("not a url", secret).unwrap_err(),
            HubStore::new("http://hub.example.com", secret).unwrap_err(),
        ] {
            assert!(!format!("{e} {e:?}").contains(secret));
            assert!(!format!("{e} {e:?}").contains("hub.example.com"));
        }
    }

    // ---------- contrato do trait ----------

    #[tokio::test]
    async fn delete_is_not_supported_and_never_reaches_the_network() {
        let (hub, store) = setup().await;
        let id = obj(ObjectKind::Blob, b"x").0;
        assert_eq!(
            store.delete(&id).await,
            Err(StoreError::Unavailable(io::ErrorKind::Unsupported))
        );
        assert!(hub.seen().is_empty());
    }

    #[test]
    fn the_hub_list_is_consistent() {
        let store = HubStore::new("https://hub.example.com", TOKEN).unwrap();
        assert!(store.capabilities().consistent_list);
    }

    // ---------- lote de manifests (ADR 0020) ----------

    fn hex_text(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn hex_id(id: &ObjectId) -> String {
        id.to_string().split_once('/').unwrap().1.to_string()
    }

    #[tokio::test]
    async fn batch_get_reads_thirty_two_manifests_per_post_and_keeps_the_order() {
        let (hub, store) = setup().await;
        let mut objects = Vec::new();
        for i in 0..33u8 {
            let (id, bytes) = obj(ObjectKind::Manifest, &[i]);
            store.put(&id, &bytes).await.unwrap();
            objects.push((id, bytes));
        }
        let ids: Vec<ObjectId> = objects.iter().map(|(id, _)| *id).collect();
        let before = hub.seen().len();
        let got = store.get_manifests(&ids).await;
        assert_eq!(got.len(), ids.len());
        for ((id, bytes), result) in objects.iter().zip(got) {
            assert_eq!(result, Ok(Some(bytes.clone())), "{id}");
        }
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen
            .iter()
            .all(|r| r.method == "POST" && r.path == "/arca/v1/manifests/batch"));
    }

    #[tokio::test]
    async fn batch_get_falls_back_to_one_get_per_id_on_404_405_400_or_413() {
        for status in [400u16, 404, 405, 413] {
            let (hub, store) = setup().await;
            let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
            let (b, b_bytes) = obj(ObjectKind::Manifest, b"b");
            store.put(&a, &a_bytes).await.unwrap();
            store.put(&b, &b_bytes).await.unwrap();
            let before = hub.seen().len();
            hub.state
                .lock()
                .unwrap()
                .force_sequence
                .push_back((status, None));
            let got = store.get_manifests(&[a, b]).await;
            assert_eq!(got, vec![Ok(Some(a_bytes)), Ok(Some(b_bytes))], "{status}");
            let seen = hub.seen().split_off(before);
            assert_eq!(seen.len(), 3, "{status}: {seen:?}");
            assert_eq!(
                (seen[0].method.as_str(), seen[0].path.as_str()),
                ("POST", "/arca/v1/manifests/batch")
            );
            assert!(seen[1..].iter().all(|r| r.method == "GET"));
        }
    }

    #[tokio::test]
    async fn batch_get_falls_back_on_a_malformed_or_hostile_response() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        let (b, b_bytes) = obj(ObjectKind::Manifest, b"b");
        let (other, _) = obj(ObjectKind::Manifest, b"other");
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        let good_hex = hex_text(&a_bytes);
        let upper_hex = format!("{}AB", &good_hex[..good_hex.len() - 2]);
        assert_ne!(
            upper_hex, good_hex,
            "premise: the uppercase form differs (has A/B)"
        );
        let bodies = [
            b"not json".to_vec(),
            b"{}".to_vec(),
            format!(
                r#"{{"results":[{{"id":"{}","hex":"{good_hex}"}}],"x":1}}"#,
                hex_id(&a)
            )
            .into_bytes(),
            format!(
                r#"{{"results":[{{"id":"{}","hex":"{good_hex}"}},{{"id":"{}","hex":"{}"}}]}}"#,
                hex_id(&a),
                hex_id(&a),
                good_hex
            )
            .into_bytes(),
            format!(r#"{{"results":[{{"id":"{}","hex":"zz"}}]}}"#, hex_id(&a)).into_bytes(),
            format!(
                r#"{{"results":[{{"id":"{}","hex":"{}"}}]}}"#,
                hex_id(&a),
                upper_hex
            )
            .into_bytes(),
            format!(r#"{{"results":[{{"id":"{}","hex":"abc"}}]}}"#, hex_id(&a)).into_bytes(),
            format!(r#"{{"results":[{{"id":"{}","hex":""}}]}}"#, hex_id(&a)).into_bytes(),
            format!(
                r#"{{"results":[{{"id":"{}","hex":"{good_hex}","x":1}}]}}"#,
                hex_id(&a)
            )
            .into_bytes(),
            format!(
                r#"{{"results":[{{"id":"{}","hex":"{good_hex}"}}]}}"#,
                hex_id(&other)
            )
            .into_bytes(),
        ];
        for body in bodies {
            hub.state.lock().unwrap().force_batch_body = None;
            let before = hub.seen().len();
            hub.state.lock().unwrap().force_batch_body = Some(body.clone());
            let got = store.get_manifests(&[a, b]).await;
            assert_eq!(
                got,
                vec![Ok(Some(a_bytes.clone())), Ok(Some(b_bytes.clone()))]
            );
            let seen = hub.seen();
            assert_eq!(seen.len() - before, 3, "{body:?}: {:?}", &seen[before..]);
            assert_eq!(seen[before].method, "POST");
            assert!(seen[before + 1..].iter().all(|r| r.method == "GET"));
        }
    }

    #[tokio::test]
    async fn batch_get_maps_entries_by_id_regardless_of_order() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        let (b, b_bytes) = obj(ObjectKind::Manifest, b"b");
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        let body = format!(
            r#"{{"results":[{{"id":"{}","hex":"{}"}},{{"id":"{}","hex":"{}"}}]}}"#,
            hex_id(&b),
            hex_text(&b_bytes),
            hex_id(&a),
            hex_text(&a_bytes)
        );
        hub.state.lock().unwrap().force_batch_body = Some(body.into_bytes());
        let before = hub.seen().len();

        let got = store.get_manifests(&[a, b]).await;

        assert_eq!(got, vec![Ok(Some(a_bytes)), Ok(Some(b_bytes))]);
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].method, "POST");
    }

    #[tokio::test]
    async fn batch_get_falls_back_when_the_response_exceeds_the_cap() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        store.put(&a, &a_bytes).await.unwrap();
        hub.state.lock().unwrap().force_batch_body = Some(vec![b' '; MAX_BATCH_RESPONSE_BYTES + 1]);
        let before = hub.seen().len();

        let got = store.get_manifests(&[a]).await;

        assert_eq!(got, vec![Ok(Some(a_bytes))]);
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[1].method, "GET");
    }

    #[tokio::test]
    async fn batch_get_stops_the_fallback_at_a_systemic_error() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        let (b, b_bytes) = obj(ObjectKind::Manifest, b"b");
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        let before = hub.seen().len();
        {
            let mut state = hub.state.lock().unwrap();
            state.force_sequence.push_back((404, None));
            state.force_status = Some(403);
        }

        let got = store.get_manifests(&[a, b]).await;

        assert_eq!(
            got,
            vec![
                Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied)),
                Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied)),
            ]
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 2, "one POST and one GET: {seen:?}");
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[1].method, "GET");
    }

    #[tokio::test]
    async fn batch_get_stops_later_chunks_after_a_systemic_error() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        store.put(&a, &a_bytes).await.unwrap();
        let before = hub.seen().len();
        hub.state.lock().unwrap().force_status = Some(403);
        let ids = vec![a; MAX_BATCH_IDS + 1];

        let got = store.get_manifests(&ids).await;

        assert_eq!(got.len(), ids.len());
        assert!(got
            .iter()
            .all(|r| *r == Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied))));
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 1, "no second chunk POST: {seen:?}");
    }

    #[tokio::test]
    async fn batch_get_uses_the_found_entries_and_only_gets_the_rest() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        let (b, b_bytes) = obj(ObjectKind::Manifest, b"b");
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        let body = format!(
            r#"{{"results":[{{"id":"{}","hex":"{}"}}]}}"#,
            hex_id(&a),
            hex_text(&a_bytes)
        );
        hub.state.lock().unwrap().force_batch_body = Some(body.into_bytes());
        let before = hub.seen().len();
        let got = store.get_manifests(&[a, b]).await;
        assert_eq!(got, vec![Ok(Some(a_bytes)), Ok(Some(b_bytes))]);
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[1].method, "GET");
        assert!(seen[1].path.ends_with(&hex_id(&b)));
    }

    #[tokio::test]
    async fn batch_get_propagates_a_systemic_error_without_falling_back() {
        for (status, expected) in [
            (
                403u16,
                StoreError::Unavailable(io::ErrorKind::PermissionDenied),
            ),
            (500, StoreError::Unavailable(io::ErrorKind::Other)),
        ] {
            let (hub, store) = setup().await;
            let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
            let (b, b_bytes) = obj(ObjectKind::Manifest, b"b");
            store.put(&a, &a_bytes).await.unwrap();
            store.put(&b, &b_bytes).await.unwrap();
            let before = hub.seen().len();
            hub.state.lock().unwrap().force_status = Some(status);
            let got = store.get_manifests(&[a, b]).await;
            assert_eq!(got, vec![Err(expected.clone()), Err(expected)], "{status}");
            let seen = hub.seen().split_off(before);
            assert_eq!(seen.len(), 1, "{status}: {seen:?}");
            assert_eq!(seen[0].method, "POST");
        }
    }

    #[tokio::test]
    async fn batch_get_asks_individually_for_a_manifest_missing_from_the_batch() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        let (missing, _) = obj(ObjectKind::Manifest, b"missing");
        store.put(&a, &a_bytes).await.unwrap();
        let before = hub.seen().len();
        let got = store.get_manifests(&[a, missing]).await;
        assert_eq!(got, vec![Ok(Some(a_bytes)), Ok(None)]);
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[1].method, "GET");
    }

    #[test]
    fn the_default_batch_budget_equals_the_max_manifest_cap() {
        assert_eq!(MAX_GET_MANIFESTS_BYTES, MAX_MANIFEST_OBJECT_BYTES as usize);
        let store = HubStore::new("https://hub.example.com", TOKEN).unwrap();
        assert_eq!(store.max_batch_bytes, MAX_GET_MANIFESTS_BYTES);
    }

    #[tokio::test]
    async fn get_manifests_stops_the_fallback_when_the_byte_budget_is_exactly_used() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, &[1u8; 400]);
        let (b, b_bytes) = obj(ObjectKind::Manifest, &[2u8; 400]);
        let (c, c_bytes) = obj(ObjectKind::Manifest, &[3u8; 400]);
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        store.put(&c, &c_bytes).await.unwrap();
        assert_eq!(a_bytes.len(), b_bytes.len());
        assert_eq!(b_bytes.len(), c_bytes.len());
        let budget = 2 * a_bytes.len();
        let capped = store
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(budget);
        hub.state
            .lock()
            .unwrap()
            .force_sequence
            .push_back((404, None));
        let before = hub.seen().len();

        let got = capped.get_manifests(&[a, b, c]).await;

        assert_eq!(got.len(), 3);
        assert_eq!(got[0], Ok(Some(a_bytes)));
        assert_eq!(got[1], Ok(Some(b_bytes)));
        assert_eq!(
            got[2],
            Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(
            seen.len(),
            3,
            "POST + one GET per object that fit: {seen:?}"
        );
        assert_eq!(seen[0].method, "POST");
        assert!(seen[1..].iter().all(|r| r.method == "GET"));
        assert!(seen[1].path.ends_with(&hex_id(&a)), "{seen:?}");
        assert!(seen[2].path.ends_with(&hex_id(&b)), "{seen:?}");
    }

    #[tokio::test]
    async fn get_manifests_stops_before_a_manifest_that_does_not_fit_and_does_not_fetch_the_rest() {
        let (hub, store) = setup().await;
        let objs: Vec<_> = (1..=4u8)
            .map(|i| obj(ObjectKind::Manifest, &[i; 400]))
            .collect();
        for (id, bytes) in &objs {
            store.put(id, bytes).await.unwrap();
        }
        let size = objs[0].1.len();
        assert!(objs.iter().all(|(_, bytes)| bytes.len() == size));
        let budget = 2 * size + size / 2;
        let capped = store
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(budget);
        hub.state
            .lock()
            .unwrap()
            .force_sequence
            .push_back((404, None));
        let before = hub.seen().len();
        let ids: Vec<ObjectId> = objs.iter().map(|(id, _)| *id).collect();

        let got = capped.get_manifests(&ids).await;

        assert_eq!(got.len(), 4);
        assert_eq!(got[0], Ok(Some(objs[0].1.clone())));
        assert_eq!(got[1], Ok(Some(objs[1].1.clone())));
        assert_eq!(
            got[2],
            Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))
        );
        assert_eq!(
            got[3],
            Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(
            seen.len(),
            4,
            "POST + GET a + GET b + GET c (refused), never d: {seen:?}"
        );
        assert_eq!(seen[0].method, "POST");
        assert!(seen[1..].iter().all(|r| r.method == "GET"));
        assert!(seen[3].path.ends_with(&hex_id(&objs[2].0)), "{seen:?}");
        assert!(
            !seen.iter().any(|r| r.path.ends_with(&hex_id(&objs[3].0))),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn get_manifests_caps_the_bytes_returned_by_the_batch_route() {
        let (hub, store) = setup().await;
        let objs: Vec<_> = (1..=3u8)
            .map(|i| obj(ObjectKind::Manifest, &[i; 400]))
            .collect();
        for (id, bytes) in &objs {
            store.put(id, bytes).await.unwrap();
        }
        let size = objs[0].1.len();
        let capped = store
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(size);
        let before = hub.seen().len();
        let ids: Vec<ObjectId> = objs.iter().map(|(id, _)| *id).collect();

        let got = capped.get_manifests(&ids).await;

        assert_eq!(got.len(), 3);
        assert_eq!(got[0], Ok(Some(objs[0].1.clone())));
        assert_eq!(
            got[1],
            Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))
        );
        assert_eq!(
            got[2],
            Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 1, "one POST, no GET: {seen:?}");
        assert_eq!(seen[0].method, "POST");
    }

    #[tokio::test]
    async fn get_manifests_does_not_start_a_later_chunk_after_the_byte_budget() {
        let (hub, store) = setup().await;
        let objs: Vec<_> = (0..(2 * MAX_BATCH_IDS + 2))
            .map(|i| obj(ObjectKind::Manifest, &[i as u8; 100]))
            .collect();
        for (id, bytes) in &objs {
            store.put(id, bytes).await.unwrap();
        }
        let size = objs[0].1.len();
        assert!(objs.iter().all(|(_, bytes)| bytes.len() == size));
        let budget = MAX_BATCH_IDS * size;
        let capped = store
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(budget);
        let before = hub.seen().len();
        let ids: Vec<ObjectId> = objs.iter().map(|(id, _)| *id).collect();

        let got = capped.get_manifests(&ids).await;

        assert_eq!(got.len(), ids.len());
        for (index, (_, bytes)) in objs[..MAX_BATCH_IDS].iter().enumerate() {
            assert_eq!(got[index], Ok(Some(bytes.clone())));
        }
        for (index, result) in got[MAX_BATCH_IDS..].iter().enumerate() {
            assert_eq!(
                *result,
                Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory)),
                "item {}",
                MAX_BATCH_IDS + index
            );
        }
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 1, "only the first chunk's POST: {seen:?}");
        assert_eq!(seen[0].method, "POST");
    }

    #[tokio::test]
    async fn get_manifests_keeps_the_budget_used_by_the_batch_in_a_partial_batch_fallback() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, &[1u8; 400]);
        let (b, b_bytes) = obj(ObjectKind::Manifest, &[2u8; 400]);
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        let body = format!(
            r#"{{"results":[{{"id":"{}","hex":"{}"}}]}}"#,
            hex_id(&a),
            hex_text(&a_bytes)
        );
        hub.state.lock().unwrap().force_batch_body = Some(body.into_bytes());
        let capped = store
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(a_bytes.len());
        let before = hub.seen().len();

        let got = capped.get_manifests(&[a, b]).await;

        assert_eq!(
            got,
            vec![
                Ok(Some(a_bytes)),
                Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))
            ]
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 1, "only the batch POST; no GET for b: {seen:?}");
        assert_eq!(seen[0].method, "POST");
    }

    #[tokio::test]
    async fn get_manifests_keeps_the_used_budget_when_a_later_chunk_falls_back_to_get() {
        let (hub, store) = setup().await;
        let objs: Vec<_> = (0..(MAX_BATCH_IDS + 1))
            .map(|i| obj(ObjectKind::Manifest, &[i as u8; 100]))
            .collect();
        for (id, bytes) in &objs {
            store.put(id, bytes).await.unwrap();
        }
        let size = objs[0].1.len();
        let budget = MAX_BATCH_IDS * size + size / 2;
        let capped = store
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(budget);
        hub.state.lock().unwrap().force_batch_body = Some(b"not json".to_vec());
        let before = hub.seen().len();
        let ids: Vec<ObjectId> = objs.iter().map(|(id, _)| *id).collect();

        let got = capped.get_manifests(&ids).await;

        assert_eq!(got.len(), ids.len());
        for (index, (_, bytes)) in objs[..MAX_BATCH_IDS].iter().enumerate() {
            assert_eq!(got[index], Ok(Some(bytes.clone())));
        }
        assert_eq!(
            got[MAX_BATCH_IDS],
            Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(
            seen.iter().filter(|r| r.method == "POST").count(),
            2,
            "{seen:?}"
        );
        assert_eq!(
            seen.iter().filter(|r| r.method == "GET").count(),
            MAX_BATCH_IDS + 1,
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn get_manifests_maps_an_object_over_the_remaining_budget_without_reading_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            for request_index in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 2048];
                let _ = socket.read(&mut request).await;
                if request_index == 0 {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else {
                    // Os 900 bytes declarados passam do saldo de 100; o corpo nem vem.
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 900\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        });
        let store = HubStore::new(&url, TOKEN).unwrap().with_batch_budget(100);
        let id = obj(ObjectKind::Manifest, &[1u8; 400]).0;

        let got = store.get_manifests(&[id]).await;

        assert_eq!(
            got,
            vec![Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))]
        );
    }

    #[tokio::test]
    async fn get_manifests_cuts_a_chunked_object_at_the_remaining_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            for request_index in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 2048];
                let _ = socket.read(&mut request).await;
                if request_index == 0 {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let body = [7u8; 900];
                    let _ = socket.write_all(b"384\r\n").await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.write_all(b"\r\n0\r\n\r\n").await;
                }
            }
        });
        let store = HubStore::new(&url, TOKEN).unwrap().with_batch_budget(100);
        let id = obj(ObjectKind::Manifest, &[1u8; 400]).0;

        let got = store.get_manifests(&[id]).await;

        assert_eq!(
            got,
            vec![Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))]
        );
    }

    #[tokio::test]
    async fn get_manifests_limits_a_blob_to_the_remaining_budget() {
        let (hub, store) = setup().await;
        let (blob, blob_bytes) = obj(ObjectKind::Blob, &[7u8; 400]);
        store.put(&blob, &blob_bytes).await.unwrap();
        let capped = store
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(blob_bytes.len() / 2);
        let before = hub.seen().len();

        let got = capped.get_manifests(&[blob]).await;

        assert_eq!(
            got,
            vec![Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory))]
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].method, "GET");
    }

    #[tokio::test]
    async fn get_and_get_manifests_accept_an_object_exactly_at_the_type_cap() {
        let (hub, store) = setup().await;
        let (_, header) = obj(ObjectKind::Manifest, b"");
        let (exact, exact_bytes) = obj(ObjectKind::Manifest, &vec![5u8; 1024 - header.len()]);
        assert_eq!(exact_bytes.len(), 1024);
        let (over, over_bytes) = obj(ObjectKind::Manifest, &vec![6u8; 1025 - header.len()]);
        assert_eq!(over_bytes.len(), 1025);
        store.put(&exact, &exact_bytes).await.unwrap();
        store.put(&over, &over_bytes).await.unwrap();
        let capped = store.with_limits(1024, MAX_LIST_IDS);

        assert_eq!(capped.get(&exact).await, Ok(Some(exact_bytes.clone())));
        assert_eq!(
            capped.get(&over).await,
            Err(StoreError::Unavailable(io::ErrorKind::InvalidData))
        );
        hub.state
            .lock()
            .unwrap()
            .force_sequence
            .push_back((404, None));
        let got = capped.get_manifests(&[exact, over]).await;
        assert_eq!(
            got,
            vec![
                Ok(Some(exact_bytes)),
                Err(StoreError::Unavailable(io::ErrorKind::InvalidData)),
            ]
        );
    }

    #[tokio::test]
    async fn get_manifests_keeps_an_object_above_the_type_cap_as_invalid_data() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, &[1u8; 400]);
        let (b, b_bytes) = obj(ObjectKind::Manifest, &[2u8; 400]);
        let (big, big_bytes) = obj(ObjectKind::Manifest, &[9u8; 1100]);
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        store.put(&big, &big_bytes).await.unwrap();
        assert!(big_bytes.len() > 1024, "premise: above the type cap");
        let capped = store
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(2 * a_bytes.len());
        hub.state
            .lock()
            .unwrap()
            .force_sequence
            .push_back((404, None));
        let before = hub.seen().len();

        // `big` na 1ª posição (saldo cheio) e depois de `a` (saldo menor que o cap): os dois
        // são erro por objeto, e o laço segue até `b`.
        let got = capped.get_manifests(&[big, a, big, b]).await;

        assert_eq!(
            got,
            vec![
                Err(StoreError::Unavailable(io::ErrorKind::InvalidData)),
                Ok(Some(a_bytes)),
                Err(StoreError::Unavailable(io::ErrorKind::InvalidData)),
                Ok(Some(b_bytes)),
            ]
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 5, "POST + GET big + a + big + b: {seen:?}");
    }

    #[tokio::test]
    async fn get_manifests_keeps_a_400_from_the_individual_get_as_invalid_data() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, &[1u8; 400]);
        let (b, b_bytes) = obj(ObjectKind::Manifest, &[2u8; 400]);
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        let capped = store.with_limits(1024, MAX_LIST_IDS).with_batch_budget(1);
        {
            let mut state = hub.state.lock().unwrap();
            state.force_sequence.push_back((404, None));
            state.force_sequence.push_back((400, None));
        }
        let before = hub.seen().len();

        let got = capped.get_manifests(&[a, b]).await;

        assert_eq!(
            got,
            vec![
                Err(StoreError::Unavailable(io::ErrorKind::InvalidData)),
                Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory)),
            ]
        );
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 3, "POST + GET a (400) + GET b: {seen:?}");
    }

    #[tokio::test]
    async fn get_manifests_keeps_a_chunked_object_above_the_type_cap_as_invalid_data() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            for request_index in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 2048];
                let _ = socket.read(&mut request).await;
                if request_index == 0 {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let body = [9u8; 1100];
                    let _ = socket.write_all(b"44c\r\n").await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.write_all(b"\r\n0\r\n\r\n").await;
                }
            }
        });
        let store = HubStore::new(&url, TOKEN)
            .unwrap()
            .with_limits(1024, MAX_LIST_IDS)
            .with_batch_budget(4096);
        let id = obj(ObjectKind::Manifest, &[1u8; 400]).0;

        let got = store.get_manifests(&[id]).await;

        assert_eq!(
            got,
            vec![Err(StoreError::Unavailable(io::ErrorKind::InvalidData))]
        );
    }

    #[tokio::test]
    async fn batch_limit_is_thirty_two_and_non_manifest_ids_use_plain_get() {
        let (hub, store) = setup().await;
        assert_eq!(store.manifest_batch_limit(), MAX_BATCH_IDS);
        let (blob, bytes) = obj(ObjectKind::Blob, b"b");
        store.put(&blob, &bytes).await.unwrap();
        let before = hub.seen().len();
        let got = store.get_manifests(&[blob]).await;
        assert_eq!(got, vec![Ok(Some(bytes))]);
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "GET");
    }

    #[tokio::test]
    async fn backend_hub_uses_the_manifest_batch() {
        let (hub, store) = setup().await;
        let (a, a_bytes) = obj(ObjectKind::Manifest, b"a");
        let (b, b_bytes) = obj(ObjectKind::Manifest, b"b");
        store.put(&a, &a_bytes).await.unwrap();
        store.put(&b, &b_bytes).await.unwrap();
        let backend = Backend::Hub(store);
        assert_eq!(backend.manifest_batch_limit(), MAX_BATCH_IDS);
        let before = hub.seen().len();

        let got = backend.get_manifests(&[a, b]).await;

        assert_eq!(got, vec![Ok(Some(a_bytes)), Ok(Some(b_bytes))]);
        let seen = hub.seen().split_off(before);
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].method, "POST");
    }

    #[tokio::test]
    async fn backend_hub_delegates_and_counts_in_the_replica_status() {
        let (hub, store) = setup().await;
        let backend = Backend::Hub(store);
        let blob = obj(ObjectKind::Blob, b"x");
        backend.put(&blob.0, &blob.1).await.unwrap();
        assert_eq!(backend.get(&blob.0).await, Ok(Some(blob.1)));
        assert_eq!(backend.list(ObjectKind::Blob).await, Ok(vec![blob.0]));
        assert_eq!(
            backend.capabilities(),
            HubStore::new(&hub.url, TOKEN).unwrap().capabilities()
        );
        let status = replica_status(&blob.0, std::slice::from_ref(&backend))
            .await
            .unwrap();
        assert_eq!((status.present, status.total), (1, 1));
        assert_eq!(
            backend.delete(&blob.0).await,
            Err(StoreError::Unavailable(io::ErrorKind::Unsupported))
        );
    }
}
