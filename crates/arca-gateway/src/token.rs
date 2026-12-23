//! Verificação do token de entitlement (ADR 0019 item 4; formato no ADR 0009 do arven).
//!
//! A criptografia (Ed25519 e base64url) vem do `jsonwebtoken` com `aws_lc_rs`. As regras do
//! nosso protocolo são aplicadas aqui, de propósito: `typ` de cabeçalho, `alg` fixo, `kid`
//! obrigatório num mapa, `crit`/`b64`/`jwk`/`jku`/`x5u`/`x5c`/`x5t`/`x5t#S256`/`enc`/`zip`
//! recusados pela presença (mesmo com valor `null`), `exp` estrito (`agora >= exp` expirado)
//! e com teto de 1 h, tolerância de 60 s só para `nbf`/`iat`, `sub` como UUID v7 canônico,
//! `cota` limitada a `i64::MAX`. O relógio entra por parâmetro (`agora`).

use crate::account::AccountId;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::crypto::CryptoProvider;
use jsonwebtoken::{Algorithm, DecodingKey, Header};
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;

/// Valor exigido no cabeçalho JOSE (`typ`), não é claim.
pub const TOKEN_TYP: &str = "arca-entitlement+jwt";
/// Teto do token em bytes, conferido antes de decodificar qualquer coisa.
pub const MAX_TOKEN_BYTES: usize = 4096;
/// Vida máxima aceita de `exp` em relação a `agora` (sem tolerância no `exp`).
pub const MAX_LIFETIME_SECS: u64 = 3600;
/// Tolerância de relógio só para `nbf`/`iat` (relógio adiantado).
pub const CLOCK_LEEWAY_SECS: u64 = 60;
/// Teto do `kid` na configuração (o token já tem teto próprio).
pub const MAX_KID_BYTES: usize = 128;

/// As oito chaves públicas Ed25519 de ordem pequena (subgrupo de torção, ordens 1, 2, 4 e 8):
/// com qualquer uma delas uma assinatura forjada sem chave privada verifica (R = identidade,
/// S = 0 e `cota` variada até `k ≡ 0 (mod ordem(A))`; medido no PR #766 para zero, identidade
/// e ordem 2; para as outras, a mesma condição segue da ordem). Valores gerados por
/// `project/vetores/chaves_fracas_ed25519.py`, na ordem lexicográfica do hex.
const SMALL_ORDER_PUBLIC_KEYS: [[u8; 32]; 8] = [
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Parâmetros de cabeçalho JOSE que este gateway não usa e recusa pela presença, mesmo que o
/// valor seja `null` (`Option` do `jsonwebtoken` transformaria `null` em ausente).
const FORBIDDEN_HEADER_FIELDS: [&str; 10] = [
    "crit", "b64", "jwk", "jku", "x5u", "x5c", "x5t", "x5t#S256", "enc", "zip",
];

/// Escopo do token (`scope` na claim).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// `backup:rw`: lê e grava.
    BackupRw,
    /// `backup:ro`: só lê (conta cancelada em retenção).
    BackupRo,
}

impl Scope {
    /// Nome da claim `scope`.
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::BackupRw => "backup:rw",
            Scope::BackupRo => "backup:ro",
        }
    }

    /// Só `backup:rw` pode gravar (`PUT`).
    pub fn can_write(self) -> bool {
        matches!(self, Scope::BackupRw)
    }
}

/// O que um token válido afirma sobre a conta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entitlement {
    pub account_id: AccountId,
    pub scope: Scope,
    /// Limite da conta em bytes (claim `cota`), limitado a `i64::MAX`.
    pub cota: u64,
    /// `exp` em segundos Unix (estrito).
    pub exp: u64,
}

/// Motivo da recusa do token. Nunca carrega o token, o `kid` nem o `sub`; a mensagem é
/// fixa (só entra número derivado do relógio na divergência).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Recusa {
    #[error("token is too long")]
    TooLong,
    #[error("token is malformed")]
    Malformed,
    #[error("token header is invalid")]
    BadHeader,
    #[error("token key is unknown")]
    UnknownKey,
    #[error("token signature is invalid")]
    BadSignature,
    #[error("token payload is invalid")]
    BadPayload,
    #[error("token issuer is invalid")]
    BadIssuer,
    #[error("token audience is invalid")]
    BadAudience,
    #[error("token claim {0} is invalid")]
    BadClaim(&'static str),
    #[error("token has expired")]
    Expired,
    #[error("token lifetime is too long")]
    TooLongLived,
    #[error("token clock skew on {claim}: {delta_secs}s ahead")]
    ClockSkew {
        claim: &'static str,
        delta_secs: u64,
    },
}

/// Configuração de verificação recusada na construção (sem ecoar valor).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("audience is empty or has control characters")]
    InvalidAudience,
    #[error("issuer is empty or has control characters")]
    InvalidIssuer,
    #[error("no verification key was given")]
    EmptyKeys,
    #[error("token verification key is weak")]
    WeakKey,
    #[error("key id is empty, too long or has control characters")]
    InvalidKid,
    #[error("duplicate key id")]
    DuplicateKid,
    #[error("no cryptography provider is installed")]
    MissingCryptoProvider,
}

/// Verificador offline do token de entitlement. `Debug` não mostra as chaves.
pub struct Verifier {
    keys: HashMap<String, DecodingKey>,
    aud: String,
    iss: String,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    exp: u64,
    nbf: u64,
    iat: u64,
    scope: String,
    cota: u64,
}

fn plain_nonempty(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(char::is_control)
}

fn valid_kid(kid: &str) -> bool {
    !kid.is_empty() && kid.len() <= MAX_KID_BYTES && !kid.chars().any(char::is_control)
}

fn is_b64url(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    !bytes.is_empty()
        && bytes.len() % 4 != 1
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Três segmentos base64url sem padding, separados por ponto; devolve cabeçalho, payload,
/// assinatura e os bytes exatos assinados (`cabeçalho.payload`).
fn split_token(token: &str) -> Result<(&str, &str, &str, &str), Recusa> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Recusa::Malformed);
    };
    for part in [header, payload, signature] {
        if !is_b64url(part) {
            return Err(Recusa::Malformed);
        }
    }
    let signing_input_len = header.len() + 1 + payload.len();
    Ok((header, payload, signature, &token[..signing_input_len]))
}

impl Verifier {
    /// Monta o verificador com o `aud` e o `iss` esperados e o mapa `kid -> chave pública
    /// Ed25519 crua de 32 bytes` (`[u8; 32]`, não DER/PEM). Recusa mapa vazio, `kid` inválido
    /// ou repetido, chave pública de ordem pequena (`ConfigError::WeakKey`), `aud`/`iss` vazios
    /// ou com caracteres de controle, e build sem o provedor de criptografia (as duas features
    /// do `jsonwebtoken` ligadas ou nenhuma).
    pub fn new(
        aud: &str,
        iss: &str,
        keys: impl IntoIterator<Item = (String, [u8; 32])>,
    ) -> Result<Verifier, ConfigError> {
        if !plain_nonempty(aud) {
            return Err(ConfigError::InvalidAudience);
        }
        if !plain_nonempty(iss) {
            return Err(ConfigError::InvalidIssuer);
        }
        if CryptoProvider::try_get_default().is_none() {
            return Err(ConfigError::MissingCryptoProvider);
        }
        let mut map = HashMap::new();
        for (kid, key) in keys {
            if !valid_kid(&kid) {
                return Err(ConfigError::InvalidKid);
            }
            if SMALL_ORDER_PUBLIC_KEYS
                .iter()
                .any(|weak| weak[..16] == key[..16])
            {
                return Err(ConfigError::WeakKey);
            }
            // `from_ed_der` é só o nome: com `aws_lc_rs` e sem `use_pem`, os bytes são a
            // chave pública crua de 32 bytes que o `ED25519.verify_sig` espera.
            let decoding = DecodingKey::from_ed_der(&key);
            if map.insert(kid, decoding).is_some() {
                return Err(ConfigError::DuplicateKid);
            }
        }
        if map.is_empty() {
            return Err(ConfigError::EmptyKeys);
        }
        Ok(Verifier {
            keys: map,
            aud: aud.to_string(),
            iss: iss.to_string(),
        })
    }

    /// Como [`Self::verify`], mas devolve também a conta quando o cabeçalho, a assinatura, o
    /// payload e o `sub` são válidos mesmo que outra claim recuse o token (ex.: `exp` vencido).
    /// O host usa isso para contar o pedido no limite por conta só depois de a assinatura
    /// conferir. Cabeçalho/assinatura/payload/`sub` inválidos devolvem `None`.
    pub fn verify_claiming(
        &self,
        token: &str,
        agora: u64,
    ) -> (Option<AccountId>, Result<Entitlement, Recusa>) {
        let fail = |recusa: Recusa| (None, Err(recusa));
        if token.len() > MAX_TOKEN_BYTES {
            return fail(Recusa::TooLong);
        }
        let (header_b64, payload_b64, signature_b64, signing_input) = match split_token(token) {
            Ok(parts) => parts,
            Err(recusa) => return fail(recusa),
        };
        let header_bytes = match URL_SAFE_NO_PAD.decode(header_b64) {
            Ok(bytes) => bytes,
            Err(_) => return fail(Recusa::BadHeader),
        };
        let header_json: serde_json::Value = match serde_json::from_slice(&header_bytes) {
            Ok(value) => value,
            Err(_) => return fail(Recusa::BadHeader),
        };
        if let Some(object) = header_json.as_object() {
            for name in FORBIDDEN_HEADER_FIELDS {
                if object.contains_key(name) {
                    return fail(Recusa::BadHeader);
                }
            }
        } else {
            return fail(Recusa::BadHeader);
        }
        let header: Header = match serde_json::from_value(header_json) {
            Ok(header) => header,
            Err(_) => return fail(Recusa::BadHeader),
        };
        if let Err(recusa) = self.check_header(&header) {
            return fail(recusa);
        }
        let Some(kid) = header.kid.as_deref() else {
            return fail(Recusa::BadHeader);
        };
        let Some(key) = self.keys.get(kid) else {
            return fail(Recusa::UnknownKey);
        };
        match jsonwebtoken::crypto::verify(
            signature_b64,
            signing_input.as_bytes(),
            key,
            Algorithm::EdDSA,
        ) {
            Ok(true) => {}
            _ => return fail(Recusa::BadSignature),
        }
        let payload = match URL_SAFE_NO_PAD.decode(payload_b64) {
            Ok(bytes) => bytes,
            Err(_) => return fail(Recusa::BadPayload),
        };
        let claims: Claims = match serde_json::from_slice(&payload) {
            Ok(claims) => claims,
            Err(_) => return fail(Recusa::BadPayload),
        };
        let account = AccountId::parse(&claims.sub);
        let result = self.validate_claims(claims, agora);
        (account, result)
    }

    /// Verifica o token com o instante `agora` (segundos Unix); nenhum relógio interno. A
    /// assinatura é conferida sobre os bytes exatos `cabeçalho.payload` antes de o payload
    /// ser decodificado/validado.
    pub fn verify(&self, token: &str, agora: u64) -> Result<Entitlement, Recusa> {
        self.verify_claiming(token, agora).1
    }

    /// Confere o cabeçalho JOSE depois de decodificado (defesa em profundidade sobre a
    /// checagem dos parâmetros proibidos no JSON cru feita em `verify`).
    fn check_header(&self, header: &Header) -> Result<(), Recusa> {
        if header.alg != Algorithm::EdDSA {
            return Err(Recusa::BadHeader);
        }
        if header.typ.as_deref() != Some(TOKEN_TYP) {
            return Err(Recusa::BadHeader);
        }
        match header.kid.as_deref() {
            Some(kid) if !kid.is_empty() => {}
            _ => return Err(Recusa::BadHeader),
        }
        if header.crit.is_some()
            || header.enc.is_some()
            || header.zip.is_some()
            || header.jwk.is_some()
            || header.jku.is_some()
            || header.x5u.is_some()
            || header.x5c.is_some()
            || header.x5t.is_some()
            || header.x5t_s256.is_some()
        {
            return Err(Recusa::BadHeader);
        }
        Ok(())
    }

    fn validate_claims(&self, claims: Claims, agora: u64) -> Result<Entitlement, Recusa> {
        if claims.iss != self.iss {
            return Err(Recusa::BadIssuer);
        }
        if claims.aud != self.aud {
            return Err(Recusa::BadAudience);
        }
        let account_id = AccountId::parse(&claims.sub).ok_or(Recusa::BadClaim("sub"))?;
        let scope = match claims.scope.as_str() {
            "backup:rw" => Scope::BackupRw,
            "backup:ro" => Scope::BackupRo,
            _ => return Err(Recusa::BadClaim("scope")),
        };
        if claims.cota > i64::MAX as u64 {
            return Err(Recusa::BadClaim("cota"));
        }
        if agora >= claims.exp {
            return Err(Recusa::Expired);
        }
        if claims.exp > agora.saturating_add(MAX_LIFETIME_SECS) {
            return Err(Recusa::TooLongLived);
        }
        check_leeway("nbf", claims.nbf, agora)?;
        check_leeway("iat", claims.iat, agora)?;
        Ok(Entitlement {
            account_id,
            scope,
            cota: claims.cota,
            exp: claims.exp,
        })
    }
}

fn check_leeway(claim: &'static str, value: u64, agora: u64) -> Result<(), Recusa> {
    if value > agora.saturating_add(CLOCK_LEEWAY_SECS) {
        return Err(Recusa::ClockSkew {
            claim,
            delta_secs: value.saturating_sub(agora),
        });
    }
    Ok(())
}
