//! Identificador de conta do arven (P-08 do arven, ADR 0009 do arven): UUID v7 em forma
//! canônica. O gateway não normaliza nem aceita duas formas: o `sha256` do prefixo
//! `acct-<hex>/` é calculado sobre os bytes UTF-8 exatos desta forma.

use sha2::{Digest, Sha256};
use std::fmt;

/// `account_id` interno do arven, já validado como UUID v7 canônico. `Debug` é redigido para
/// não vazar o `sub` em log acidental de structs (`Entitlement`); `Display` é o id
/// operacional (ADR 0019: o operador vê o `account_id`; `as_str` alimenta o `sha256` do
/// prefixo e não deve ir para log sem necessidade).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AccountId(String);

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountId(\"<redacted>\")")
    }
}

impl AccountId {
    /// Aceita só a forma canônica: 36 caracteres ASCII, hex minúsculos, hífens nas posições
    /// 8, 13, 18 e 23, versão 7 (posição 14) e variante RFC 4122 (posição 19 em `8`, `9`, `a`
    /// ou `b`). Qualquer outra forma (maiúsculas, chaves, URN, outra versão/variante, tamanho
    /// diferente) é `None`: não há normalização.
    pub fn parse(text: &str) -> Option<AccountId> {
        let bytes = text.as_bytes();
        if bytes.len() != 36 {
            return None;
        }
        for (index, &byte) in bytes.iter().enumerate() {
            let valid = match index {
                8 | 13 | 18 | 23 => byte == b'-',
                14 => byte == b'7',
                19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
                _ => byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'),
            };
            if !valid {
                return None;
            }
        }
        Some(AccountId(text.to_string()))
    }

    /// Os bytes UTF-8 exatos da forma canônica.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Rótulo único de uma conta: `acct-<sha256 dos bytes UTF-8 exatos do account_id>/`
/// (ADR 0019 item 3). É o que o gateway usa no prefixo S3, no ledger, no semáforo e no log; o
/// `sub` cru não é gravado no SQLite. O hash é calculado uma vez sobre a forma canônica de
/// `AccountId`, sem normalização.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AccountLabel(String);

impl AccountLabel {
    /// `acct-` + 64 dígitos hex minúsculos do SHA-256 + `/`.
    pub fn of(account_id: &AccountId) -> AccountLabel {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = Sha256::digest(account_id.as_str().as_bytes());
        let mut label = String::with_capacity(6 + 64 + 1);
        label.push_str("acct-");
        for &byte in digest.iter() {
            label.push(HEX[usize::from(byte >> 4)] as char);
            label.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        label.push('/');
        AccountLabel(label)
    }

    /// O rótulo completo, já com a barra final (`acct-<64 hex>/`).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Reconstrói um rótulo validado (para ler do ledger ou do armazenamento): aceita só
    /// `acct-<64 hex minúsculos>/`, sem normalização. Fora disso é `None`.
    pub fn parse(text: &str) -> Option<AccountLabel> {
        let rest = text.strip_prefix("acct-")?.strip_suffix('/')?;
        if rest.len() != 64
            || !rest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return None;
        }
        Some(AccountLabel(text.to_string()))
    }
}

impl fmt::Debug for AccountLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountLabel(\"")?;
        f.write_str(&self.0)?;
        f.write_str("\")")
    }
}

impl fmt::Display for AccountLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_label_is_acct_sha256_of_exact_canonical_id() {
        let id = AccountId::parse("0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90").unwrap();
        // SHA-256 de `printf '%s' '<sub>' | sha256sum`, conferido com `sha256sum`.
        assert_eq!(
            AccountLabel::of(&id).as_str(),
            "acct-aa2659ddc1af09ec68cc308a74ac038d6eaa25fe912373985328a102dbc4a6c8/"
        );
    }

    #[test]
    fn account_label_parse_accepts_only_the_exact_format() {
        let valid =
            AccountLabel::of(&AccountId::parse("0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90").unwrap());
        assert_eq!(
            AccountLabel::parse(valid.as_str()).unwrap().as_str(),
            valid.as_str()
        );
        let hex = "a".repeat(64);
        let ruins = [
            String::new(),
            "acct-/".to_string(),
            format!("acct-{}/", "a".repeat(63)),
            format!("acct-{}/", "a".repeat(65)),
            format!("acct-{hex}/ "),
            format!("acct-{}", "a".repeat(64)),
            format!("acct-{}/", "a".repeat(63) + "A"),
            format!("acct-{}/", "a".repeat(63) + "g"),
            format!("Acct-{hex}/"),
            "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90".to_string(),
        ];
        let aceitos: Vec<&String> = ruins
            .iter()
            .filter(|text| AccountLabel::parse(text).is_some())
            .collect();
        assert!(aceitos.is_empty(), "aceitos: {aceitos:#?}");
    }
}
