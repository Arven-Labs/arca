//! Medição descartável (P-54, 2ª parte; PR `mut/medicao-...`, NÃO MESCLAR).
//!
//! Mede se a configuração do gateway aceita chaves públicas fracas (32 bytes zero, identidade
//! Ed25519 `01 00…` e ponto de ordem 2) e se o `Verifier` (jsonwebtoken + aws-lc-rs) aceita um
//! token forjado sem chave privada com elas (R = identidade, S = 0; cota variada até a
//! verificação passar). Imprime a tabela e entra em pânico de propósito para ela aparecer no
//! log do CI.

use arca_gateway::config::{
    ConfigError, GatewayConfig, ENV_LEDGER_PATH, ENV_LISTEN, ENV_S3_ACCESS_KEY_ID, ENV_S3_BUCKET,
    ENV_S3_ENDPOINT, ENV_S3_REGION, ENV_S3_SECRET_ACCESS_KEY, ENV_TOKEN_AUD, ENV_TOKEN_ISS,
    ENV_TOKEN_KEYS,
};
use arca_gateway::token::Verifier;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use std::collections::HashMap;

const NOW: u64 = 1_800_000_000;
const AUD: &str = "arca-backup-staging";
const ISS: &str = "https://arven.example";
const SUB: &str = "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90";

fn key_entry(kid: &str, key: &[u8; 32]) -> String {
    format!(
        "{{\"kid\":\"{kid}\",\"key\":\"{}\"}}",
        URL_SAFE_NO_PAD.encode(key)
    )
}

fn config_with(key: &[u8; 32]) -> Result<GatewayConfig, ConfigError> {
    let map: HashMap<&'static str, String> = [
        (ENV_LISTEN, "127.0.0.1:8443".to_string()),
        (ENV_LEDGER_PATH, "/tmp/arca-ledger.sqlite".to_string()),
        (ENV_TOKEN_ISS, ISS.to_string()),
        (ENV_TOKEN_AUD, AUD.to_string()),
        (ENV_TOKEN_KEYS, format!("[{}]", key_entry("k1", key))),
        (ENV_S3_ENDPOINT, "https://s3.example".to_string()),
        (ENV_S3_REGION, "us-west-004".to_string()),
        (ENV_S3_BUCKET, "arca-backup".to_string()),
        (ENV_S3_ACCESS_KEY_ID, "id".to_string()),
        (ENV_S3_SECRET_ACCESS_KEY, "segredo".to_string()),
    ]
    .into_iter()
    .collect();
    GatewayConfig::from_lookup(|name| map.get(name).cloned())
}

fn payload(cota: u64) -> String {
    format!(
        "{{\"iss\":\"{ISS}\",\"aud\":\"{AUD}\",\"sub\":\"{SUB}\",\"exp\":{},\"nbf\":{NOW},\"iat\":{NOW},\"scope\":\"backup:rw\",\"cota\":{cota}}}",
        NOW + 1800
    )
}

fn forged_token(cota: u64) -> String {
    let header = r#"{"alg":"EdDSA","typ":"arca-entitlement+jwt","kid":"k1"}"#;
    let mut sig = [0u8; 64];
    sig[0] = 0x01; // R = identidade Ed25519 (y = 1), S = 0.
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header.as_bytes()),
        URL_SAFE_NO_PAD.encode(payload(cota).as_bytes()),
        URL_SAFE_NO_PAD.encode(sig),
    )
}

fn forge(verifier: &Verifier, max_cota: u64) -> Option<u64> {
    (0..max_cota).find(|&cota| verifier.verify(&forged_token(cota), NOW).is_ok())
}

#[test]
fn measure_weak_keys_and_forged_tokens() {
    let zero = [0u8; 32];
    let mut identity = [0u8; 32];
    identity[0] = 0x01;
    let mut order2 = [0xffu8; 32];
    order2[0] = 0xec;
    order2[31] = 0x7f;
    let mut lines = Vec::new();
    for (name, key) in [("zero", zero), ("identity", identity), ("order2", order2)] {
        let cfg = config_with(&key);
        let config_result = match &cfg {
            Ok(_) => "Ok".to_string(),
            Err(err) => format!("Err({err:?})"),
        };
        let forged_via_config = cfg.as_ref().ok().and_then(|c| forge(&c.verifier, 256));
        let forged_via_verifier = Verifier::new(AUD, ISS, [("k1".to_string(), key)])
            .ok()
            .and_then(|v| forge(&v, 256));
        lines.push(format!(
            "{name}: config={config_result} forged_via_config={forged_via_config:?} forged_via_verifier={forged_via_verifier:?}"
        ));
    }
    // Controle: chave do par de teste atual (config aceita, forjado não deve passar).
    let control: [u8; 32] = [
        0x3f, 0x86, 0x64, 0x78, 0x9b, 0x21, 0xe5, 0xd5, 0x4c, 0xab, 0x14, 0x33, 0xdb, 0xaa, 0x00,
        0x8f, 0xa6, 0xe9, 0x24, 0x89, 0x02, 0x3a, 0xe2, 0x7d, 0xb3, 0xb3, 0xb8, 0x78, 0xa1, 0x24,
        0xc2, 0x39,
    ];
    let control_cfg = config_with(&control);
    let control_result = match &control_cfg {
        Ok(_) => "Ok".to_string(),
        Err(err) => format!("Err({err:?})"),
    };
    let control_forged = control_cfg
        .as_ref()
        .ok()
        .and_then(|c| forge(&c.verifier, 256));
    lines.push(format!(
        "control(TEST_PUB_HEX): config={control_result} forged_via_config={control_forged:?}"
    ));
    panic!("MEDICAO P-54 CHAVE FRACA:\n{}", lines.join("\n"));
}
