//! Configuração do `arca-gateway` pelo ambiente (sem arquivo de config nem CLI).

use crate::token::Verifier;
use arca_core::s3::S3Config;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub const ENV_LISTEN: &str = "ARCA_GATEWAY_LISTEN";
pub const ENV_LEDGER_PATH: &str = "ARCA_GATEWAY_LEDGER_PATH";
pub const ENV_TOKEN_ISS: &str = "ARCA_GATEWAY_TOKEN_ISS";
pub const ENV_TOKEN_AUD: &str = "ARCA_GATEWAY_TOKEN_AUD";
pub const ENV_TOKEN_KEYS: &str = "ARCA_GATEWAY_TOKEN_KEYS";
pub const ENV_S3_ENDPOINT: &str = "ARCA_GATEWAY_S3_ENDPOINT";
pub const ENV_S3_REGION: &str = "ARCA_GATEWAY_S3_REGION";
pub const ENV_S3_BUCKET: &str = "ARCA_GATEWAY_S3_BUCKET";
pub const ENV_S3_ACCESS_KEY_ID: &str = "ARCA_GATEWAY_S3_ACCESS_KEY_ID";
pub const ENV_S3_SECRET_ACCESS_KEY: &str = "ARCA_GATEWAY_S3_SECRET_ACCESS_KEY";
pub const ENV_S3_ALLOW_HTTP: &str = "ARCA_GATEWAY_S3_ALLOW_HTTP";
pub const ENV_S3_CONSISTENT_LIST: &str = "ARCA_GATEWAY_S3_CONSISTENT_LIST";
pub const ENV_TRUSTED_PROXIES: &str = "ARCA_GATEWAY_TRUSTED_PROXIES";

/// Variáveis de proxy que o `reqwest` do `object_store` honra e que o gateway remove do
/// ambiente antes de montar o cliente S3.
pub const PROXY_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

/// Erro de configuração: texto fixo, nunca carrega valor lido do ambiente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("missing or invalid environment setting")]
    InvalidSetting,
    #[error("invalid token verification configuration")]
    InvalidTokenConfig,
    #[error("invalid trusted proxy configuration")]
    InvalidProxy,
}

/// Rede confiável no formato CIDR (`10.0.0.0/8`, `::1/128`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl fmt::Debug for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Cidr {
    pub fn parse(text: &str) -> Option<Cidr> {
        let (addr_text, prefix_text) = text.split_once('/')?;
        if prefix_text.is_empty() || !prefix_text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if prefix_text.len() > 1 && prefix_text.starts_with('0') {
            return None;
        }
        let addr: IpAddr = addr_text.parse().ok()?;
        let prefix: u8 = prefix_text.parse().ok()?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return None;
        }
        Some(Cidr { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// Configuração completa do gateway. `Debug` é redigido: não mostra credencial S3.
pub struct GatewayConfig {
    pub listen: SocketAddr,
    pub ledger_path: PathBuf,
    pub s3: S3Config,
    pub verifier: Verifier,
    pub trusted_proxies: Vec<Cidr>,
}

impl fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("listen", &self.listen)
            .field("trusted_proxies", &self.trusted_proxies)
            .finish_non_exhaustive()
    }
}

fn required<F: Fn(&str) -> Option<String>>(lookup: &F, key: &str) -> Result<String, ConfigError> {
    let value = lookup(key).ok_or(ConfigError::InvalidSetting)?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(ConfigError::InvalidSetting);
    }
    Ok(value)
}

fn optional_bool<F: Fn(&str) -> Option<String>>(
    lookup: &F,
    key: &str,
) -> Result<bool, ConfigError> {
    match lookup(key).as_deref() {
        None => Ok(false),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(ConfigError::InvalidSetting),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    kid: String,
    key: String,
}

/// Chaves públicas de teste que já ficaram públicas (P-54; P-11 do arven): um gateway real
/// configurado com qualquer uma delas aceitaria token forjado por quem conheça a chave privada
/// de teste correspondente (publicada no repo ou no histórico do git). A recusa mora só na
/// configuração (`parse_token_keys`); `Verifier::new` chamado direto continua aceitando estas
/// chaves.
const PUBLISHED_TEST_PUBLIC_KEYS: [[u8; 32]; 3] = [
    [
        0xa1, 0x03, 0x7d, 0xc9, 0x4f, 0xb5, 0x51, 0xc6, 0x0f, 0xe4, 0x0f, 0xb7, 0x7c, 0x4b, 0x8f,
        0x92, 0xc5, 0x54, 0xf9, 0x52, 0x02, 0x6e, 0x93, 0x39, 0x09, 0x4c, 0x58, 0x19, 0x02, 0x4c,
        0x31, 0x92,
    ],
    [
        0xe2, 0xc7, 0x5b, 0x9e, 0x22, 0xb7, 0xfe, 0xe5, 0x76, 0xb3, 0x0b, 0x93, 0x57, 0x2d, 0xeb,
        0x30, 0x2e, 0x1a, 0x10, 0x57, 0x3a, 0xaf, 0x5b, 0x72, 0xe5, 0xba, 0xa8, 0x3f, 0x04, 0x56,
        0x97, 0xd1,
    ],
    [
        0x3f, 0x86, 0x64, 0x78, 0x9b, 0x21, 0xe5, 0xd5, 0x4c, 0xab, 0x14, 0x33, 0xdb, 0xaa, 0x00,
        0x8f, 0xa6, 0xe9, 0x24, 0x89, 0x02, 0x3a, 0xe2, 0x7d, 0xb3, 0xb3, 0xb8, 0x78, 0xa1, 0x24,
        0xc2, 0x39,
    ],
];

fn parse_token_keys<F: Fn(&str) -> Option<String>>(
    lookup: &F,
) -> Result<Vec<(String, [u8; 32])>, ConfigError> {
    let raw = required(lookup, ENV_TOKEN_KEYS)?;
    let entries: Vec<KeyEntry> =
        serde_json::from_str(&raw).map_err(|_| ConfigError::InvalidTokenConfig)?;
    if entries.is_empty() {
        return Err(ConfigError::InvalidTokenConfig);
    }
    let mut keys = Vec::with_capacity(entries.len());
    for entry in entries {
        let decoded = URL_SAFE_NO_PAD
            .decode(&entry.key)
            .map_err(|_| ConfigError::InvalidTokenConfig)?;
        let key: [u8; 32] = decoded
            .try_into()
            .map_err(|_| ConfigError::InvalidTokenConfig)?;
        if PUBLISHED_TEST_PUBLIC_KEYS.contains(&key) {
            return Err(ConfigError::InvalidTokenConfig);
        }
        keys.push((entry.kid, key));
    }
    Ok(keys)
}

fn parse_proxies(raw: &str) -> Result<Vec<Cidr>, ConfigError> {
    let mut proxies = Vec::new();
    for part in raw.split(',') {
        let text = part.trim();
        if text.is_empty() || proxies.len() >= 1024 {
            return Err(ConfigError::InvalidProxy);
        }
        proxies.push(Cidr::parse(text).ok_or(ConfigError::InvalidProxy)?);
    }
    Ok(proxies)
}

impl GatewayConfig {
    pub fn from_env() -> Result<GatewayConfig, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<GatewayConfig, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let listen: SocketAddr = required(&lookup, ENV_LISTEN)?
            .parse()
            .map_err(|_| ConfigError::InvalidSetting)?;
        let ledger_path = PathBuf::from(required(&lookup, ENV_LEDGER_PATH)?);
        let iss = required(&lookup, ENV_TOKEN_ISS)?;
        let aud = required(&lookup, ENV_TOKEN_AUD)?;
        let keys = parse_token_keys(&lookup)?;
        let verifier =
            Verifier::new(&aud, &iss, keys).map_err(|_| ConfigError::InvalidTokenConfig)?;
        let endpoint = required(&lookup, ENV_S3_ENDPOINT)?;
        let region = required(&lookup, ENV_S3_REGION)?;
        let bucket = required(&lookup, ENV_S3_BUCKET)?;
        let access_key_id = required(&lookup, ENV_S3_ACCESS_KEY_ID)?;
        let secret_access_key = Zeroizing::new(required(&lookup, ENV_S3_SECRET_ACCESS_KEY)?);
        let allow_http = optional_bool(&lookup, ENV_S3_ALLOW_HTTP)?;
        let consistent_list = optional_bool(&lookup, ENV_S3_CONSISTENT_LIST)?;
        let trusted_proxies = match lookup(ENV_TRUSTED_PROXIES) {
            Some(raw) if !raw.trim().is_empty() => parse_proxies(&raw)?,
            _ => Vec::new(),
        };
        Ok(GatewayConfig {
            listen,
            ledger_path,
            s3: S3Config {
                endpoint,
                region,
                bucket,
                access_key_id,
                secret_access_key,
                allow_http,
                consistent_list,
            },
            verifier,
            trusted_proxies,
        })
    }
}

/// Remove do processo as variáveis de proxy do ambiente. Deve rodar antes de criar o runtime e
/// o cliente S3.
pub fn remove_proxy_env() {
    for name in PROXY_VARS {
        std::env::remove_var(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::TOKEN_TYP;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use std::collections::HashMap;

    const PUB1_HEX: &str = "a1037dc94fb551c60fe40fb77c4b8f92c554f952026e9339094c5819024c3192";
    const PUB2_HEX: &str = "e2c75b9e22b7fee576b30b93572deb302e1a10573aaf5b72e5baa83f045697d1";
    /// Pública do antigo `TEST_PUB_HEX` de `config.rs` (o par saiu na Sessão 233, #827), ainda
    /// no histórico do git (P-54).
    const PUB_OLD_HEX: &str = "3f8664789b21e5d54cab1433dbaa008fa6e92489023ae27db3b3b878a124c239";
    const SUB: &str = "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90";

    /// Par Ed25519 efêmero dos testes: a privada só existe em memória (PKCS#8 DER) e nunca vai
    /// para o repo (P-54). A pública sai em hex minúsculo (64 caracteres).
    struct TestKey {
        pkcs8: Vec<u8>,
        pub_hex: String,
    }

    fn ephemeral_test_key() -> TestKey {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("gerar par");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("abrir par");
        TestKey {
            pkcs8: pkcs8.as_ref().to_vec(),
            pub_hex: pair
                .public_key()
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        }
    }

    fn unhex(text: &str) -> Vec<u8> {
        let digit = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("hex inválido"),
        };
        text.as_bytes()
            .chunks(2)
            .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
            .collect()
    }

    fn key_entry(kid: &str, pub_hex: &str) -> String {
        let encoded = URL_SAFE_NO_PAD.encode(unhex(pub_hex));
        format!("{{\"kid\":\"{kid}\",\"key\":\"{encoded}\"}}")
    }

    /// Formas (hex e base64url) em que o erro não pode ecoar a chave recusada.
    fn echo_of_denied_key(err: &ConfigError, pub_hex: &str) -> Option<String> {
        let encoded = URL_SAFE_NO_PAD.encode(unhex(pub_hex));
        for text in [format!("{err:?}"), err.to_string()] {
            for form in [pub_hex, encoded.as_str()] {
                if text.contains(form) {
                    return Some(text);
                }
            }
        }
        None
    }

    fn valid_map(pub_hex: &str) -> HashMap<&'static str, String> {
        [
            (ENV_LISTEN, "127.0.0.1:8443".to_string()),
            (ENV_LEDGER_PATH, "/tmp/arca-ledger.sqlite".to_string()),
            (ENV_TOKEN_ISS, "https://arven.example".to_string()),
            (ENV_TOKEN_AUD, "arca-backup-staging".to_string()),
            (ENV_TOKEN_KEYS, format!("[{}]", key_entry("k1", pub_hex))),
            (ENV_S3_ENDPOINT, "https://s3.example".to_string()),
            (ENV_S3_REGION, "us-west-004".to_string()),
            (ENV_S3_BUCKET, "arca-backup".to_string()),
            (ENV_S3_ACCESS_KEY_ID, "id".to_string()),
            (
                ENV_S3_SECRET_ACCESS_KEY,
                "segredo-super-secreto".to_string(),
            ),
        ]
        .into_iter()
        .collect()
    }

    fn parse(map: &HashMap<&'static str, String>) -> Result<GatewayConfig, ConfigError> {
        GatewayConfig::from_lookup(|name| map.get(name).cloned())
    }

    #[test]
    fn config_parses_valid_env_and_redacts_secrets() {
        let pair = ephemeral_test_key();
        let map = valid_map(&pair.pub_hex);
        let cfg = parse(&map).expect("config válida");
        assert_eq!(cfg.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(cfg.ledger_path, PathBuf::from("/tmp/arca-ledger.sqlite"));
        assert_eq!(cfg.s3.endpoint, "https://s3.example");
        assert!(!cfg.s3.allow_http);
        assert!(!cfg.s3.consistent_list);
        assert!(cfg.trusted_proxies.is_empty());
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("segredo-super-secreto"));
        assert!(!debug.contains("access"));
        // A chave privada não vive na config; o verificador aceita um token assinado com ela.
        let token = sign(&pair.pkcs8);
        assert!(cfg.verifier.verify(&token, 1_800_000_000).is_ok());
    }

    fn sign(pkcs8: &[u8]) -> String {
        use jsonwebtoken::{Algorithm, EncodingKey};
        use serde_json::json;
        let header = json!({"alg":"EdDSA","typ":TOKEN_TYP,"kid":"k1"});
        let claims = json!({
            "iss":"https://arven.example",
            "aud":"arca-backup-staging",
            "sub":SUB,
            "exp":1_800_001_800u64,
            "nbf":1_800_000_000u64,
            "iat":1_800_000_000u64,
            "scope":"backup:rw",
            "cota":1000u64
        });
        let h = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let input = format!("{h}.{p}");
        let key = EncodingKey::from_ed_der(pkcs8);
        let sig = jsonwebtoken::crypto::sign(input.as_bytes(), &key, Algorithm::EdDSA).unwrap();
        format!("{input}.{sig}")
    }

    #[test]
    fn config_rejects_missing_or_invalid_settings_without_echoing_values() {
        let pair = ephemeral_test_key();
        let mut missing = Vec::new();
        for key in [
            ENV_LISTEN,
            ENV_LEDGER_PATH,
            ENV_TOKEN_ISS,
            ENV_TOKEN_AUD,
            ENV_TOKEN_KEYS,
            ENV_S3_ENDPOINT,
            ENV_S3_REGION,
            ENV_S3_BUCKET,
            ENV_S3_ACCESS_KEY_ID,
            ENV_S3_SECRET_ACCESS_KEY,
        ] {
            let mut map = valid_map(&pair.pub_hex);
            map.remove(key);
            if parse(&map).is_err() {
                missing.push(key);
            }
        }
        assert_eq!(missing.len(), 10, "faltando: {missing:#?}");

        let mut bad = Vec::new();
        for (key, value, expected) in [
            (
                ENV_LISTEN,
                "not-a-socket".to_string(),
                ConfigError::InvalidSetting,
            ),
            (
                ENV_S3_ALLOW_HTTP,
                "talvez".to_string(),
                ConfigError::InvalidSetting,
            ),
            (
                ENV_S3_CONSISTENT_LIST,
                "2".to_string(),
                ConfigError::InvalidSetting,
            ),
            (
                ENV_TRUSTED_PROXIES,
                "10.0.0.0/33".to_string(),
                ConfigError::InvalidProxy,
            ),
            (
                ENV_TOKEN_KEYS,
                "not json".to_string(),
                ConfigError::InvalidTokenConfig,
            ),
            (
                ENV_TOKEN_KEYS,
                format!(
                    "[{},{}]",
                    key_entry("k1", &pair.pub_hex),
                    key_entry("k1", &pair.pub_hex)
                ),
                ConfigError::InvalidTokenConfig,
            ),
            (
                ENV_TOKEN_KEYS,
                "[{\"kid\":\"k1\",\"key\":\"AAAA\"}]".to_string(),
                ConfigError::InvalidTokenConfig,
            ),
        ] {
            let mut map = valid_map(&pair.pub_hex);
            map.insert(key, value);
            match parse(&map) {
                Err(err) if err == expected => {}
                other => bad.push(format!("{key}: {other:?}")),
            }
        }
        assert!(bad.is_empty(), "casos ruins: {bad:#?}");
        let mut map = valid_map(&pair.pub_hex);
        map.insert(
            ENV_S3_SECRET_ACCESS_KEY,
            "segredo-que-nao-pode-vazar".to_string(),
        );
        map.insert(ENV_LISTEN, "segredo-que-nao-pode-vazar".to_string());
        let debug = format!("{:?}", parse(&map).unwrap_err());
        assert!(!debug.contains("segredo-que-nao-pode-vazar"));
    }

    #[test]
    fn cidr_parses_and_matches_only_its_network() {
        let v4 = Cidr::parse("127.0.0.0/8").unwrap();
        assert!(v4.contains("127.0.0.1".parse().unwrap()));
        assert!(!v4.contains("128.0.0.1".parse().unwrap()));
        let v6 = Cidr::parse("::1/128").unwrap();
        assert!(v6.contains("::1".parse().unwrap()));
        assert!(!v6.contains("::2".parse().unwrap()));
        // `::/0` é todos os IPv6, mas não IPv4.
        let all6 = Cidr::parse("::/0").unwrap();
        assert!(all6.contains("2001:db8::1".parse().unwrap()));
        assert!(!all6.contains("10.0.0.1".parse().unwrap()));
        for bad in [
            "",
            "10.0.0.1",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "10.0.0.0/33",
            "x/8",
            "1.2.3.4/08",
        ] {
            assert!(Cidr::parse(bad).is_none(), "aceitou {bad:?}");
        }
    }

    #[test]
    fn config_rejects_the_published_test_public_keys() {
        let pair = ephemeral_test_key();
        let mut accepted = Vec::new();
        for pub_hex in [PUB1_HEX, PUB2_HEX, PUB_OLD_HEX] {
            for kid in ["k1", "prod"] {
                let mut map = valid_map(&pair.pub_hex);
                map.insert(ENV_TOKEN_KEYS, format!("[{}]", key_entry(kid, pub_hex)));
                match parse(&map) {
                    Err(err) if err == ConfigError::InvalidTokenConfig => {
                        if let Some(text) = echo_of_denied_key(&err, pub_hex) {
                            accepted.push(format!("erro ecoou a chave {pub_hex}: {text}"));
                        }
                    }
                    other => accepted.push(format!("{pub_hex} kid={kid}: {other:?}")),
                }
            }
            for (first, second) in [
                (pair.pub_hex.as_str(), pub_hex),
                (pub_hex, pair.pub_hex.as_str()),
            ] {
                let mut map = valid_map(&pair.pub_hex);
                map.insert(
                    ENV_TOKEN_KEYS,
                    format!("[{},{}]", key_entry("k1", first), key_entry("k2", second)),
                );
                match parse(&map) {
                    Err(err) if err == ConfigError::InvalidTokenConfig => {
                        if let Some(text) = echo_of_denied_key(&err, pub_hex) {
                            accepted.push(format!("erro ecoou a chave {pub_hex}: {text}"));
                        }
                    }
                    other => accepted.push(format!("{first} + {second}: {other:?}")),
                }
            }
        }
        assert!(
            accepted.is_empty(),
            "aceitou ou ecoou chave pública de teste: {accepted:#?}"
        );
    }

    #[test]
    fn config_accepts_keys_that_only_resemble_the_published_test_keys() {
        // A config só decodifica a chave; não valida que os 32 bytes são um ponto Ed25519 (os
        // bytes mutados podem não ser, e isso não muda o que este teste prova). Cada posição é
        // trocada para provar que a comparação é dos 32 bytes inteiros, não de um prefixo.
        let pair = ephemeral_test_key();
        let mut refused = Vec::new();
        for (name, published) in [
            ("PUB1", PUB1_HEX),
            ("PUB2", PUB2_HEX),
            ("antigo", PUB_OLD_HEX),
        ] {
            for position in 0..32 {
                let mut bytes = unhex(published);
                bytes[position] ^= 0x01;
                let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                let mut map = valid_map(&pair.pub_hex);
                map.insert(ENV_TOKEN_KEYS, format!("[{}]", key_entry("k1", &hex)));
                if let Err(err) = parse(&map) {
                    refused.push(format!("{name} byte {position}: {err:?}"));
                }
            }
        }
        assert!(
            refused.is_empty(),
            "recusou chave parecida com a pública: {refused:#?}"
        );
    }
}
