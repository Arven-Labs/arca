//! O binário `arca-gateway` recusa configurar-se com as chaves de teste que ficaram públicas
//! (P-54), sai com código 1 e não imprime chave nem segredo. A prova de `config.rs` chama
//! `from_lookup`; esta roda o processo, com o ambiente só dele.
//!
//! Todo caso aponta o ledger para uma pasta que não existe: se uma configuração que devia ser
//! recusada passar, o processo cai no ledger em vez de ficar de pé servindo.

use std::process::{Command, Output};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// As três públicas de `PUBLISHED_TEST_PUBLIC_KEYS`, em hex.
const PUBLISHED: [&str; 3] = [
    "a1037dc94fb551c60fe40fb77c4b8f92c554f952026e9339094c5819024c3192",
    "e2c75b9e22b7fee576b30b93572deb302e1a10573aaf5b72e5baa83f045697d1",
    "3f8664789b21e5d54cab1433dbaa008fa6e92489023ae27db3b3b878a124c239",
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
    let ledger = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("binary-config-sem-pasta")
        .join("ledger.sqlite");
    assert!(
        !ledger.parent().unwrap().exists(),
        "premissa: pasta ausente"
    );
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
    for hex in PUBLISHED {
        let output = gateway(&encoded(hex));
        // texto inteiro: nada de chave nem de segredo cabe nele
        assert_eq!(
            outcome(&output),
            (
                Some(1),
                String::new(),
                "arca-gateway: invalid token verification configuration\n".to_string()
            ),
            "chave {hex}"
        );
    }
}
