//! O binário `arca-gateway` recusa configurar-se com as chaves de teste que ficaram públicas e
//! com as oito chaves públicas Ed25519 de ordem pequena (P-54), sai com código 1 e não imprime a
//! chave. A prova de `config.rs` chama `from_lookup`; esta roda o processo, com o ambiente só
//! dele. A recusa vem antes de a credencial S3 ser lida: só o controle exercita "leu o segredo e
//! não o imprimiu", e só até a falha do ledger.
//!
//! Todo caso aponta o ledger para dentro de um arquivo comum, que não pode ser aberto: se uma
//! configuração que devia ser recusada passar, o processo cai no ledger em vez de ficar de pé
//! servindo.

use std::process::{Command, Output};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// As três públicas de `PUBLISHED_TEST_PUBLIC_KEYS`, em hex.
const PUBLISHED: [&str; 3] = [
    "a1037dc94fb551c60fe40fb77c4b8f92c554f952026e9339094c5819024c3192",
    "e2c75b9e22b7fee576b30b93572deb302e1a10573aaf5b72e5baa83f045697d1",
    "3f8664789b21e5d54cab1433dbaa008fa6e92489023ae27db3b3b878a124c239",
];
/// As oito públicas de ordem pequena de `token.rs` (`SMALL_ORDER_PUBLIC_KEYS`), em hex.
const SMALL_ORDER: [&str; 8] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];
const SECRET: &str = "segredo-super-secreto";

fn encoded(hex: &str) -> String {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    URL_SAFE_NO_PAD.encode(bytes)
}

fn gateway(key: &str) -> Output {
    let file = std::path::Path::new(env!("CARGO_BIN_EXE_arca-gateway"));
    assert!(file.is_file(), "premissa: o pai do ledger é um arquivo");
    let ledger = file.join("ledger.sqlite");
    Command::new(env!("CARGO_BIN_EXE_arca-gateway"))
        .env_clear()
        .env("ARCA_GATEWAY_LISTEN", "127.0.0.1:0")
        .env("ARCA_GATEWAY_LEDGER_PATH", &ledger)
        .env("ARCA_GATEWAY_TOKEN_ISS", "https://arven.example")
        .env("ARCA_GATEWAY_TOKEN_AUD", "arca-backup-staging")
        .env(
            "ARCA_GATEWAY_TOKEN_KEYS",
            format!(r#"[{{"kid":"k1","key":"{key}"}}]"#),
        )
        .env("ARCA_GATEWAY_S3_ENDPOINT", "https://s3.example")
        .env("ARCA_GATEWAY_S3_REGION", "us-west-004")
        .env("ARCA_GATEWAY_S3_BUCKET", "arca-backup")
        .env("ARCA_GATEWAY_S3_ACCESS_KEY_ID", "id")
        .env("ARCA_GATEWAY_S3_SECRET_ACCESS_KEY", SECRET)
        .output()
        .unwrap()
}

fn outcome(output: &Output) -> (Option<i32>, String, String) {
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Controle: uma chave que só parece publicada (último dígito trocado) passa pela configuração
/// e o processo cai no passo seguinte.
#[test]
fn an_accepted_configuration_gets_past_the_key_check() {
    let near = format!("{}3", &PUBLISHED[0][..63]);
    assert!(!PUBLISHED.contains(&near.as_str()));
    let output = gateway(&encoded(&near));
    assert_eq!(
        outcome(&output),
        (
            Some(1),
            String::new(),
            "arca-gateway: ledger could not be opened\n".to_string()
        )
    );
}

#[test]
fn the_binary_refuses_each_published_test_key_without_echoing_it() {
    // texto inteiro: nada de chave nem de segredo cabe nele
    let refused = (
        Some(1),
        String::new(),
        "arca-gateway: invalid token verification configuration\n".to_string(),
    );
    let wrong: Vec<_> = PUBLISHED
        .iter()
        .map(|hex| (hex, outcome(&gateway(&encoded(hex)))))
        .filter(|(_, got)| *got != refused)
        .collect();
    assert!(wrong.is_empty(), "não recusadas como esperado: {wrong:#?}");
}

#[test]
fn the_binary_refuses_each_small_order_public_key_without_echoing_it() {
    // texto inteiro: nada de chave nem de segredo cabe nele
    let refused = (
        Some(1),
        String::new(),
        "arca-gateway: invalid token verification configuration\n".to_string(),
    );
    let wrong: Vec<_> = SMALL_ORDER
        .iter()
        .map(|hex| (hex, outcome(&gateway(&encoded(hex)))))
        .filter(|(_, got)| *got != refused)
        .collect();
    assert!(wrong.is_empty(), "não recusadas como esperado: {wrong:#?}");
}
