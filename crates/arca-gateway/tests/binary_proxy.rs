//! Os binários `arca-gateway` e `arca-gateway-purge` falam com o S3 direto, mesmo com um proxy
//! no ambiente: cada `main` chama `remove_proxy_env` antes de montar o cliente.
//! `config_env.rs` testa a função; esta prova as chamadas, pelos processos.
//!
//! O S3 e o proxy são dois listeners locais, e o teste olha quem recebe a conexão. Nada é
//! respondido: o processo é morto em seguida. No gateway, uma reserva pendente no ledger faz a
//! subida consultar o S3; no purge, a primeira listagem vem antes da confirmação.

use std::io::Read;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use arca_core::object::{ObjectId, ObjectKind};
use arca_gateway::account::AccountLabel;
use arca_gateway::ledger::{Ledger, Reserve};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// Nomes escritos aqui, e não `PROXY_VARS`: um nome que saia da constante continua testado. As
/// variáveis `https` só valem para um endpoint `https`.
const CASES: [(&str, &str); 6] = [
    ("HTTP_PROXY", "http"),
    ("HTTPS_PROXY", "https"),
    ("ALL_PROXY", "http"),
    ("http_proxy", "http"),
    ("https_proxy", "https"),
    ("all_proxy", "http"),
];

#[derive(Debug, PartialEq)]
enum Reached {
    Storage,
    Proxy,
    Neither(String),
}

fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    (listener, address)
}

fn empty_dir(name: String) -> PathBuf {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Roda o `command` e devolve quem recebeu a primeira conexão.
fn first_connection(mut command: Command, storage: &TcpListener, proxy: &TcpListener) -> Reached {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let reached = loop {
        if proxy.accept().is_ok() {
            break Reached::Proxy;
        }
        if storage.accept().is_ok() {
            break Reached::Storage;
        }
        let exited = child.try_wait().unwrap();
        if exited.is_some() || Instant::now() > deadline {
            let _ = child.kill();
            let mut stderr = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            let why = exited.map_or("prazo".to_string(), |status| status.to_string());
            break Reached::Neither(format!("{why}: {stderr}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = child.kill();
    let _ = child.wait();
    reached
}

fn gateway_reaches(proxy_var: &str, scheme: &str) -> Reached {
    let ledger_path = empty_dir(format!("proxy-{proxy_var}")).join("ledger.sqlite");
    {
        let ledger = Ledger::open(&ledger_path).unwrap();
        let label = AccountLabel::parse(&format!("acct-{}/", "0".repeat(64))).unwrap();
        let id = ObjectId::of(ObjectKind::Blob, b"pendente");
        assert!(matches!(
            ledger.reserve(&label, &id, 4096, 1_000_000).unwrap(),
            Reserve::Reserved(_)
        ));
    }

    let (storage, storage_address) = listener();
    let (proxy, proxy_address) = listener();
    let key = URL_SAFE_NO_PAD.encode([0x5a_u8; 32]);
    let mut command = Command::new(env!("CARGO_BIN_EXE_arca-gateway"));
    command
        .env_clear()
        .env(proxy_var, format!("http://{proxy_address}"))
        .env("ARCA_GATEWAY_LISTEN", "127.0.0.1:0")
        .env("ARCA_GATEWAY_LEDGER_PATH", &ledger_path)
        .env("ARCA_GATEWAY_TOKEN_ISS", "https://arven.example")
        .env("ARCA_GATEWAY_TOKEN_AUD", "arca-backup-staging")
        .env(
            "ARCA_GATEWAY_TOKEN_KEYS",
            format!(r#"[{{"kid":"k1","key":"{key}"}}]"#),
        )
        .env(
            "ARCA_GATEWAY_S3_ENDPOINT",
            format!("{scheme}://{storage_address}"),
        )
        .env("ARCA_GATEWAY_S3_ALLOW_HTTP", "true")
        .env("ARCA_GATEWAY_S3_REGION", "us-west-004")
        .env("ARCA_GATEWAY_S3_BUCKET", "arca-backup")
        .env("ARCA_GATEWAY_S3_ACCESS_KEY_ID", "id")
        .env("ARCA_GATEWAY_S3_SECRET_ACCESS_KEY", "segredo");
    first_connection(command, &storage, &proxy)
}

fn purge_reaches(proxy_var: &str, scheme: &str) -> Reached {
    let ledger_path = empty_dir(format!("purge-proxy-{proxy_var}")).join("ledger.sqlite");
    // o purge exige um ledger que já existe
    drop(Ledger::open(&ledger_path).unwrap());

    let (storage, storage_address) = listener();
    let (proxy, proxy_address) = listener();
    let mut command = Command::new(env!("CARGO_BIN_EXE_arca-gateway-purge"));
    command
        .arg("0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90")
        .env_clear()
        .env(proxy_var, format!("http://{proxy_address}"))
        .env("ARCA_GATEWAY_PURGE_LEDGER_PATH", &ledger_path)
        .env(
            "ARCA_GATEWAY_PURGE_S3_ENDPOINT",
            format!("{scheme}://{storage_address}"),
        )
        .env("ARCA_GATEWAY_PURGE_S3_ALLOW_HTTP", "true")
        .env("ARCA_GATEWAY_PURGE_S3_REGION", "us-west-004")
        .env("ARCA_GATEWAY_PURGE_S3_BUCKET", "arca-backup")
        .env("ARCA_GATEWAY_PURGE_S3_ACCESS_KEY_ID", "id")
        .env("ARCA_GATEWAY_PURGE_S3_SECRET_ACCESS_KEY", "segredo");
    first_connection(command, &storage, &proxy)
}

fn not_direct(reaches: fn(&str, &str) -> Reached) -> Vec<(&'static str, Reached)> {
    CASES
        .iter()
        .map(|&(var, scheme)| (var, reaches(var, scheme)))
        .filter(|(_, reached)| *reached != Reached::Storage)
        .collect()
}

#[test]
fn the_binary_ignores_every_proxy_variable() {
    let wrong = not_direct(gateway_reaches);
    assert!(wrong.is_empty(), "não foi direto ao S3: {wrong:#?}");
}

#[test]
fn the_purge_binary_ignores_every_proxy_variable() {
    let wrong = not_direct(purge_reaches);
    assert!(wrong.is_empty(), "não foi direto ao S3: {wrong:#?}");
}
