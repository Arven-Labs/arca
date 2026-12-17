//! Host HTTP/1.1 cru do `arca-gateway` (fatia 3c): parser com `httparse`, tetos, prazos,
//! leitura de corpo com piso de taxa e escrita de resposta com `Connection: close`.

use arca_core::server::Reply;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

pub const MAX_TARGET_BYTES: usize = 512;
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 64;
pub const CHUNK: usize = 64 * 1024;
pub const MIN_UPLOAD_RATE: u64 = 64 * 1024;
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
    pub fn header(&self, _name: &str) -> Option<&str> {
        None
    }

    pub fn headers_named<'a>(&'a self, _name: &str) -> impl Iterator<Item = &'a Header> {
        std::iter::empty()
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

pub async fn read_head<S: AsyncRead + Unpin>(_stream: &mut S, _timeout: Duration) -> HeadOutcome {
    HeadOutcome::Closed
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

    pub fn from_reply(_reply: Reply) -> Answer {
        Answer::text(500, "unimplemented")
    }

    pub fn with_retry_after(mut self, seconds: u64) -> Answer {
        self.retry_after = Some(seconds);
        self
    }
}

pub fn status_line(_status: u16) -> &'static str {
    "500 Internal Server Error"
}

pub async fn write_response<S: AsyncWrite + Unpin>(
    _stream: &mut S,
    _head_only: bool,
    _answer: &Answer,
    _io_idle: Duration,
) -> io::Result<()> {
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    TooSlow,
    Closed,
}

pub async fn read_body<S: AsyncRead + Unpin>(
    _stream: &mut S,
    _head: &RequestHead,
    _length: u64,
    _io_idle: Duration,
    _min_rate: u64,
) -> Result<Vec<u8>, BodyError> {
    Err(BodyError::Closed)
}

/// Quantos segundos de `Retry-After` para uma espera: teto de 1, piso de 60 (o cliente hub só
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
        assert_eq!(status_line(413), "413 Payload Too Large");
        assert_eq!(status_line(429), "429 Too Many Requests");
        assert_eq!(status_line(507), "507 Insufficient Storage");
        assert_eq!(retry_after_seconds(Duration::ZERO), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1500)), 2);
        assert_eq!(retry_after_seconds(Duration::from_secs(3600)), 60);
    }
}
