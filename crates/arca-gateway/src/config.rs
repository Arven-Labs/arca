//! Configuração do `arca-gateway` pelo ambiente (sem arquivo de config nem CLI).

use crate::token::{ConfigError as TokenConfigError, Verifier};
use arca_core::s3::S3Config;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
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
    pub fn parse(_text: &str) -> Option<Cidr> {
        None
    }

    pub fn contains(&self, _ip: IpAddr) -> bool {
        false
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

impl GatewayConfig {
    pub fn from_env() -> Result<GatewayConfig, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup<F>(_lookup: F) -> Result<GatewayConfig, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Err(ConfigError::InvalidSetting)
    }
}

/// Remove do processo as variáveis de proxy do ambiente. Deve rodar antes de criar o runtime e
/// o cliente S3.
pub fn remove_proxy_env() {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::TOKEN_TYP;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use std::collections::HashMap;

    const PUB1_HEX: &str = "a1037dc94fb551c60fe40fb77c4b8f92c554f952026e9339094c5819024c3192";
    const SUB: &str = "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90";
    const PRIV1: &str = "302e020100300506032b657004220420cc80ae07ef9d56c87caf2235b2237c955fe0a18cfa6604693bee201d2e73aadc";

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

    fn valid_map() -> HashMap<&'static str, String> {
        [
            (ENV_LISTEN, "127.0.0.1:8443".to_string()),
            (ENV_LEDGER_PATH, "/tmp/arca-ledger.sqlite".to_string()),
            (ENV_TOKEN_ISS, "https://arven.example".to_string()),
            (ENV_TOKEN_AUD, "arca-backup-staging".to_string()),
            (ENV_TOKEN_KEYS, format!("[{}]", key_entry("k1", PUB1_HEX))),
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
        let map = valid_map();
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
        let token = sign(PRIV1);
        assert!(cfg.verifier.verify(&token, 1_800_000_000).is_ok());
    }

    fn sign(priv_hex: &str) -> String {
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
        let key = EncodingKey::from_ed_der(&unhex(priv_hex));
        let sig = jsonwebtoken::crypto::sign(input.as_bytes(), &key, Algorithm::EdDSA).unwrap();
        format!("{input}.{sig}")
    }

    #[test]
    fn config_rejects_missing_or_invalid_settings_without_echoing_values() {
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
            let mut map = valid_map();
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
                    key_entry("k1", PUB1_HEX),
                    key_entry("k1", PUB1_HEX)
                ),
                ConfigError::InvalidTokenConfig,
            ),
            (
                ENV_TOKEN_KEYS,
                "[{\"kid\":\"k1\",\"key\":\"AAAA\"}]".to_string(),
                ConfigError::InvalidTokenConfig,
            ),
        ] {
            let mut map = valid_map();
            map.insert(key, value);
            match parse(&map) {
                Err(err) if err == expected => {}
                other => bad.push(format!("{key}: {other:?}")),
            }
        }
        assert!(bad.is_empty(), "casos ruins: {bad:#?}");
        let mut map = valid_map();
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
    fn proxy_env_is_removed_from_the_process() {
        for name in PROXY_VARS {
            std::env::set_var(name, "http://127.0.0.1:9");
        }
        remove_proxy_env();
        let left: Vec<&str> = PROXY_VARS
            .iter()
            .copied()
            .filter(|name| std::env::var_os(name).is_some())
            .collect();
        assert!(left.is_empty(), "sobraram: {left:?}");
    }
}
