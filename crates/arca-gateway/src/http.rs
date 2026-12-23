//! Host HTTP/1.1 cru do `arca-gateway` (fatia 3c): parser com `httparse`, tetos, prazos,
//! leitura de corpo com piso de taxa e escrita de resposta com `Connection: close`.

use arca_core::server::Reply;
use std::future::Future;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_TARGET_BYTES: usize = 512;
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 64;
pub const CHUNK: usize = 64 * 1024;
pub const MIN_UPLOAD_RATE: u64 = 64 * 1024;
pub const MIN_RESPONSE_RATE: u64 = 64 * 1024;
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 1;

#[derive(Clone, Debug)]
pub struct Header {
    pub name: String,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    pub headers: Vec<Header>,
    pub raw: Vec<u8>,
    pub body_start: usize,
}

impl RequestHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(&h.value).ok())
    }

    pub fn headers_named<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a Header> + 'a {
        let name = name.to_owned();
        self.headers
            .iter()
            .filter(move |h| h.name.eq_ignore_ascii_case(&name))
    }
}

#[derive(Debug)]
pub enum HeadOutcome {
    Complete(RequestHead),
    TooLarge,
    Malformed,
    TimedOut,
    Closed,
}

enum HeadProblem {
    TooLarge,
    Malformed,
}

/// Lê um cabeçalho HTTP/1.1 cru até a linha em branco, com teto de bytes/cabeçalhos e prazo.
/// O método e o alvo vêm exatamente como na linha de requisição (alvo cru, sem `%xx`).
pub async fn read_head<S: AsyncRead + Unpin>(stream: &mut S, timeout: Duration) -> HeadOutcome {
    match tokio::time::timeout(timeout, read_head_inner(stream)).await {
        Ok(outcome) => outcome,
        Err(_) => HeadOutcome::TimedOut,
    }
}

async fn read_head_inner<S: AsyncRead + Unpin>(stream: &mut S) -> HeadOutcome {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(parsed) = parse_head(&raw) {
            return match parsed {
                Ok(head) => HeadOutcome::Complete(head),
                Err(HeadProblem::TooLarge) => HeadOutcome::TooLarge,
                Err(HeadProblem::Malformed) => HeadOutcome::Malformed,
            };
        }
        if raw.len() > MAX_HEAD_BYTES {
            return HeadOutcome::TooLarge;
        }
        match stream.read(&mut chunk).await {
            Ok(0) => return HeadOutcome::Closed,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => return HeadOutcome::Malformed,
        }
    }
}

fn parse_head(raw: &[u8]) -> Option<Result<RequestHead, HeadProblem>> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(raw) {
        Ok(httparse::Status::Partial) => None,
        Err(httparse::Error::TooManyHeaders) => Some(Err(HeadProblem::TooLarge)),
        Err(_) => Some(Err(HeadProblem::Malformed)),
        Ok(httparse::Status::Complete(body_start)) => {
            if body_start > MAX_HEAD_BYTES {
                return Some(Err(HeadProblem::TooLarge));
            }
            let (Some(method), Some(target)) = (request.method, request.path) else {
                return Some(Err(HeadProblem::Malformed));
            };
            let headers = request
                .headers
                .iter()
                .filter(|h| !h.name.is_empty())
                .map(|h| Header {
                    name: h.name.to_string(),
                    value: h.value.to_vec(),
                })
                .collect();
            Some(Ok(RequestHead {
                method: method.to_string(),
                target: target.to_string(),
                headers,
                raw: raw.to_vec(),
                body_start,
            }))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub retry_after: Option<u64>,
}

impl Answer {
    pub fn text(status: u16, message: &'static str) -> Answer {
        Answer {
            status,
            content_type: "text/plain; charset=utf-8",
            body: message.as_bytes().to_vec(),
            retry_after: None,
        }
    }

    pub fn from_reply(reply: Reply) -> Answer {
        Answer::from_reply_with_retry(reply, DEFAULT_RETRY_AFTER_SECS)
    }

    pub fn from_reply_with_retry(reply: Reply, retry_after_secs: u64) -> Answer {
        let retry_after = matches!(reply.status, 503 | 507).then_some(retry_after_secs);
        Answer {
            status: reply.status,
            content_type: reply.content_type,
            body: reply.body,
            retry_after,
        }
    }

    pub fn with_retry_after(mut self, seconds: u64) -> Answer {
        self.retry_after = Some(seconds);
        self
    }
}

pub fn status_line(status: u16) -> &'static str {
    match status {
        200 => "200 OK",
        204 => "204 No Content",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        408 => "408 Request Timeout",
        410 => "410 Gone",
        411 => "411 Length Required",
        413 => "413 Payload Too Large",
        414 => "414 URI Too Long",
        429 => "429 Too Many Requests",
        431 => "431 Request Header Fields Too Large",
        500 => "500 Internal Server Error",
        503 => "503 Service Unavailable",
        507 => "507 Insufficient Storage",
        _ => "500 Internal Server Error",
    }
}

async fn timed_write<F: Future<Output = io::Result<()>>>(
    limit: Duration,
    work: F,
) -> io::Result<()> {
    match tokio::time::timeout(limit, work).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the caller stopped reading the answer",
        )),
    }
}

pub async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    head_only: bool,
    answer: &Answer,
    io_idle: Duration,
) -> io::Result<()> {
    write_response_with_rate(stream, head_only, answer, io_idle, MIN_RESPONSE_RATE).await
}

/// Escreve a resposta com teto de silêncio (`io_idle`) e orçamento total equivalente ao piso
/// de taxa da resposta (`min_rate`): um leitor lento não prende as permissões por horas.
pub async fn write_response_with_rate<S: AsyncWrite + Unpin>(
    stream: &mut S,
    head_only: bool,
    answer: &Answer,
    io_idle: Duration,
    min_rate: u64,
) -> io::Result<()> {
    let body_len = if head_only || answer.status == 204 {
        0
    } else {
        answer.body.len() as u64
    };
    let budget = response_budget(body_len, io_idle, min_rate);
    match tokio::time::timeout(
        budget,
        write_response_inner(stream, head_only, answer, io_idle),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the caller is reading the answer too slowly",
        )),
    }
}

/// Orçamento total da escrita: a ociosidade mais o tempo que o piso de taxa permite para o
/// corpo que será enviado.
pub fn response_budget(body_len: u64, io_idle: Duration, min_rate: u64) -> Duration {
    io_idle + Duration::from_secs_f64(body_len as f64 / min_rate.max(1) as f64)
}

async fn write_response_inner<S: AsyncWrite + Unpin>(
    stream: &mut S,
    head_only: bool,
    answer: &Answer,
    io_idle: Duration,
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n",
        status_line(answer.status),
        answer.content_type,
    );
    if answer.status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", answer.body.len()));
    }
    if let Some(seconds) = answer.retry_after {
        head.push_str(&format!("Retry-After: {seconds}\r\n"));
    }
    head.push_str("\r\n");
    timed_write(io_idle, stream.write_all(head.as_bytes())).await?;
    if !head_only && answer.status != 204 {
        for piece in answer.body.chunks(CHUNK) {
            timed_write(io_idle, stream.write_all(piece)).await?;
        }
    }
    timed_write(io_idle, stream.flush()).await?;
    timed_write(io_idle, stream.shutdown()).await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    TooSlow,
    Closed,
    Unavailable,
}

/// Lê e joga fora o que resta de um corpo de `length` bytes já recusado. Fechar o socket com
/// dados por ler gera `RST`, e quem ainda envia perde a resposta (RFC 9112 §9.6). Para no tamanho
/// declarado, no fim do fluxo, num erro, ou no prazo: o de um envio aceito (`io_idle` mais o
/// tempo que `min_rate` permite para o que já chegou), nunca acima de `max_total`. A memória não
/// cresce com `length`. Usa o relógio do `tokio`, o mesmo do `timeout`, para o prazo ser
/// testável em tempo virtual.
pub async fn discard_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: &RequestHead,
    length: u64,
    io_idle: Duration,
    min_rate: u64,
    max_total: Duration,
) {
    let arrived = head.raw.get(head.body_start..).unwrap_or(&[]).len() as u64;
    let mut seen = arrived.min(length);
    let started = tokio::time::Instant::now();
    let rate = min_rate.max(1);
    let mut piece = vec![0u8; CHUNK];
    while seen < length {
        let allowed = (io_idle + Duration::from_secs_f64(seen as f64 / rate as f64)).min(max_total);
        let Some(left) = allowed.checked_sub(started.elapsed()) else {
            return;
        };
        let want = usize::try_from(length - seen).map_or(piece.len(), |rest| rest.min(piece.len()));
        match tokio::time::timeout(left, stream.read(&mut piece[..want])).await {
            Ok(Ok(n)) if n > 0 => seen += n as u64,
            _ => return,
        }
    }
}

/// Lê exatamente `length` bytes do corpo, aproveitando o que já veio junto do cabeçalho. O
/// prazo de cada pedaço é `io_idle` mais o tempo que `min_rate` permite para o que já chegou;
/// abaixo disso (ou truncado) devolve erro.
pub async fn read_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: &RequestHead,
    length: u64,
    io_idle: Duration,
    min_rate: u64,
) -> Result<Vec<u8>, BodyError> {
    let length = usize::try_from(length).map_err(|_| BodyError::Closed)?;
    let mut body = Vec::new();
    body.try_reserve_exact(length)
        .map_err(|_| BodyError::Unavailable)?;
    let arrived = head.raw.get(head.body_start..).unwrap_or(&[]);
    let take = arrived.len().min(length);
    body.extend_from_slice(&arrived[..take]);
    if body.len() >= length {
        body.truncate(length);
        return Ok(body);
    }
    let started = std::time::Instant::now();
    let rate = min_rate.max(1);
    let mut piece = vec![0u8; CHUNK.min(length.max(1))];
    while body.len() < length {
        let allowed = io_idle + Duration::from_secs_f64(body.len() as f64 / rate as f64);
        let Some(left) = allowed.checked_sub(started.elapsed()) else {
            return Err(BodyError::TooSlow);
        };
        let want = piece.len().min(length - body.len());
        match tokio::time::timeout(left, stream.read(&mut piece[..want])).await {
            Err(_) => return Err(BodyError::TooSlow),
            Ok(Err(_)) | Ok(Ok(0)) => return Err(BodyError::Closed),
            Ok(Ok(n)) => body.extend_from_slice(&piece[..n]),
        }
    }
    Ok(body)
}

/// Teto do descarte de um corpo recusado: o cliente do projeto fecha a conexão logo depois de
/// ler a resposta, e uma vaga não fica presa além disto.
pub const DISCARD_MAX_TOTAL: Duration = Duration::from_secs(30);

/// Quantos segundos de `Retry-After` para uma espera: piso de 1, teto de 60 (o cliente hub só
/// aceita até 60).
pub fn retry_after_seconds(duration: Duration) -> u64 {
    let millis = duration.as_millis();
    let secs = millis.div_ceil(1000).max(1);
    u64::try_from(secs).unwrap_or(60).min(60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    /// Alimenta o descarte com um byte a cada 50 ms e devolve quanto ele durou.
    async fn discard_a_trickle(io_idle: Duration, max_total: Duration) -> Duration {
        let (mut client, mut server) = duplex(64);
        let feeder = tokio::spawn(async move {
            for _ in 0..100 {
                if client.write_all(b"x").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let started = Instant::now();
        discard_body(
            &mut server,
            &request(b"ab"),
            1_000_000,
            io_idle,
            MIN_UPLOAD_RATE,
            max_total,
        )
        .await;
        feeder.abort();
        started.elapsed()
    }

    #[tokio::test]
    async fn discard_body_has_a_total_deadline_that_a_trickle_does_not_renew() {
        let took = discard_a_trickle(Duration::from_millis(300), Duration::from_secs(10)).await;
        assert!(took >= Duration::from_millis(300), "{took:?}");
        assert!(took < Duration::from_millis(1500), "{took:?}");
    }

    #[tokio::test]
    async fn discard_body_never_passes_the_total_cap() {
        let took = discard_a_trickle(Duration::from_secs(10), Duration::from_millis(300)).await;
        assert!(took >= Duration::from_millis(300), "{took:?}");
        assert!(took < Duration::from_millis(1500), "{took:?}");
    }

    #[tokio::test]
    async fn discard_body_returns_as_soon_as_the_caller_closes() {
        let (client, mut server) = duplex(64);
        drop(client);
        let started = Instant::now();
        discard_body(
            &mut server,
            &request(b"ab"),
            1_000_000,
            Duration::from_secs(5),
            MIN_UPLOAD_RATE,
            Duration::from_secs(5),
        )
        .await;
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    fn request(raw: &[u8]) -> RequestHead {
        RequestHead {
            method: "PUT".to_string(),
            target: "/arca/v1/objects/blob/x".to_string(),
            headers: vec![Header {
                name: "content-length".to_string(),
                value: b"4".to_vec(),
            }],
            raw: raw.to_vec(),
            body_start: raw.len().saturating_sub(2),
        }
    }

    #[tokio::test]
    async fn read_head_accepts_the_cru_raw_target_and_keeps_body_bytes() {
        let (mut client, mut server) = duplex(4096);
        let raw = b"PUT /arca/v1/objects/%62lob/0123 HTTP/1.1\r\nAuthorization: Bearer abc\r\nContent-Length: 4\r\n\r\nab";
        client.write_all(raw).await.unwrap();
        client.shutdown().await.unwrap();
        let outcome = read_head(&mut server, Duration::from_secs(1)).await;
        let HeadOutcome::Complete(head) = outcome else {
            panic!("esperava Complete, veio {outcome:?}");
        };
        assert_eq!(head.method, "PUT");
        assert_eq!(head.target, "/arca/v1/objects/%62lob/0123");
        assert_eq!(head.header("authorization"), Some("Bearer abc"));
        assert_eq!(head.header("AUTHORIZATION"), Some("Bearer abc"));
        assert_eq!(head.headers_named("content-length").count(), 1);
        assert_eq!(&head.raw[head.body_start..], b"ab");
    }

    #[tokio::test]
    async fn read_head_refuses_oversized_head_many_headers_and_bad_syntax() {
        // Cabeçalho maior que o teto sem terminar.
        let (mut client, mut server) = duplex(64 * 1024);
        let mut big = b"GET / HTTP/1.1\r\n".to_vec();
        while big.len() <= MAX_HEAD_BYTES + 1024 {
            big.extend_from_slice(b"X-A: ");
            big.extend_from_slice(&[b'a'; 100]);
            big.extend_from_slice(b"\r\n");
        }
        client.write_all(&big).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(matches!(
            read_head(&mut server, Duration::from_secs(1)).await,
            HeadOutcome::TooLarge
        ));

        // Mais de MAX_HEADERS cabeçalhos.
        let (mut client, mut server) = duplex(64 * 1024);
        let mut many = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            many.extend_from_slice(format!("X-{i}: y\r\n").as_bytes());
        }
        many.extend_from_slice(b"\r\n");
        client.write_all(&many).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(matches!(
            read_head(&mut server, Duration::from_secs(1)).await,
            HeadOutcome::TooLarge
        ));

        // Sintaxe quebrada e conexão fechada sem nada.
        let (mut client, mut server) = duplex(1024);
        client.write_all(b"GARBAGE\r\n\r\n").await.unwrap();
        client.shutdown().await.unwrap();
        assert!(matches!(
            read_head(&mut server, Duration::from_secs(1)).await,
            HeadOutcome::Malformed
        ));

        let (mut client, mut server) = duplex(1024);
        client.shutdown().await.unwrap();
        assert!(matches!(
            read_head(&mut server, Duration::from_secs(1)).await,
            HeadOutcome::Closed
        ));
    }

    #[tokio::test]
    async fn read_head_refuses_an_unfinished_header_over_the_byte_cap() {
        let (mut client, mut server) = duplex(64 * 1024);
        let mut big = b"GET / HTTP/1.1\r\nX-Big: ".to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES + 1024));
        client.write_all(&big).await.unwrap();
        let outcome = read_head(&mut server, Duration::from_millis(500)).await;
        assert!(matches!(outcome, HeadOutcome::TooLarge), "{outcome:?}");
        drop(client);
    }

    #[tokio::test]
    async fn read_head_times_out_without_the_end_of_the_head() {
        let (mut client, mut server) = duplex(1024);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let start = Instant::now();
        let outcome = read_head(&mut server, Duration::from_millis(30)).await;
        assert!(matches!(outcome, HeadOutcome::TimedOut));
        assert!(start.elapsed() >= Duration::from_millis(20));
        let _ = client.shutdown().await;
    }

    #[tokio::test]
    async fn write_response_sets_close_retry_after_and_omits_head_body() {
        let (mut server, mut client) = duplex(4096);
        let answer = Answer::from_reply(Reply {
            status: 507,
            content_type: "text/plain; charset=utf-8",
            body: b"quota".to_vec(),
        });
        write_response(&mut server, false, &answer, Duration::from_secs(1))
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        let text = String::from_utf8(got).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 507 Insufficient Storage\r\n"),
            "{text}"
        );
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("Retry-After: 1\r\n"));
        assert!(text.contains("Content-Length: 5\r\n"));
        assert!(text.ends_with("\r\n\r\nquota"), "{text}");

        // 204 não pode levar Content-Length (RFC 9110 §8.6).
        let (mut server, mut client) = duplex(4096);
        let no_content = Answer::from_reply(Reply {
            status: 204,
            content_type: "text/plain; charset=utf-8",
            body: Vec::new(),
        });
        write_response(&mut server, false, &no_content, Duration::from_secs(1))
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        let text = String::from_utf8(got).unwrap();
        assert!(text.starts_with("HTTP/1.1 204 No Content\r\n"), "{text}");
        assert!(!text.contains("Content-Length"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");

        let (mut server, mut client) = duplex(4096);
        write_response(&mut server, true, &answer, Duration::from_secs(1))
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        let text = String::from_utf8(got).unwrap();
        assert!(text.ends_with("\r\n\r\n"), "{text}");
        assert!(text.contains("Content-Length: 5\r\n"));
    }

    #[tokio::test]
    async fn write_response_gives_up_on_a_reader_that_stops_reading() {
        struct Stuck;
        impl AsyncWrite for Stuck {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<io::Result<usize>> {
                std::task::Poll::Pending
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        let mut stuck = Stuck;
        let answer = Answer::text(200, "ok");
        let start = Instant::now();
        let result = write_response(&mut stuck, false, &answer, Duration::from_millis(20)).await;
        assert!(result.is_err());
        assert!(start.elapsed() >= Duration::from_millis(15));
    }

    #[tokio::test]
    async fn write_response_cuts_a_slow_reader_by_the_total_budget() {
        let (mut server, mut client) = duplex(16 * 1024);
        let body = vec![7u8; CHUNK * 4];
        let answer = Answer {
            status: 200,
            content_type: "application/octet-stream",
            body,
            retry_after: None,
        };
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let start = Instant::now();
        let result = write_response_with_rate(
            &mut server,
            false,
            &answer,
            Duration::from_millis(500),
            u64::MAX,
        )
        .await;
        let elapsed = start.elapsed();
        reader.abort();
        assert!(result.is_err(), "deveria cortar o leitor lento");
        assert!(elapsed >= Duration::from_millis(400), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[tokio::test]
    async fn read_body_uses_already_arrived_bytes_and_reads_the_rest() {
        let (mut client, mut server) = duplex(1024);
        client.write_all(b"cdef").await.unwrap();
        client.shutdown().await.unwrap();
        let head = request(b".....ab");
        let body = read_body(
            &mut server,
            &head,
            6,
            Duration::from_secs(1),
            MIN_UPLOAD_RATE,
        )
        .await
        .unwrap();
        assert_eq!(body, b"abcdef");
    }

    #[tokio::test]
    async fn read_body_refuses_slow_or_truncated_bodies() {
        let (mut client, mut server) = duplex(1024);
        client.write_all(b"a").await.unwrap();
        let head = request(b".....");
        let result = read_body(
            &mut server,
            &head,
            10,
            Duration::from_millis(20),
            MIN_UPLOAD_RATE,
        )
        .await;
        assert_eq!(result, Err(BodyError::TooSlow));
        drop(client);

        let (mut client, mut server) = duplex(1024);
        client.write_all(b"abc").await.unwrap();
        client.shutdown().await.unwrap();
        let head = request(b".....");
        let result = read_body(
            &mut server,
            &head,
            10,
            Duration::from_secs(1),
            MIN_UPLOAD_RATE,
        )
        .await;
        assert_eq!(result, Err(BodyError::Closed));
    }

    #[test]
    fn status_lines_and_retry_after_values_are_fixed() {
        assert_eq!(status_line(204), "204 No Content");
        assert_eq!(status_line(401), "401 Unauthorized");
        assert_eq!(status_line(403), "403 Forbidden");
        assert_eq!(status_line(410), "410 Gone");
        assert_eq!(status_line(413), "413 Payload Too Large");
        assert_eq!(status_line(429), "429 Too Many Requests");
        assert_eq!(status_line(507), "507 Insufficient Storage");
        assert_eq!(retry_after_seconds(Duration::ZERO), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1500)), 2);
        assert_eq!(retry_after_seconds(Duration::from_secs(3600)), 60);
        assert_eq!(MIN_RESPONSE_RATE, 64 * 1024);
        assert_eq!(DISCARD_MAX_TOTAL, Duration::from_secs(30));
        assert_eq!(
            response_budget(0, Duration::from_secs(10), MIN_RESPONSE_RATE),
            Duration::from_secs(10)
        );
        assert_eq!(
            response_budget(
                MIN_RESPONSE_RATE,
                Duration::from_secs(10),
                MIN_RESPONSE_RATE
            ),
            Duration::from_secs(11)
        );
        assert_eq!(
            response_budget(1024, Duration::from_secs(1), 1),
            Duration::from_secs(1025)
        );
    }
}
