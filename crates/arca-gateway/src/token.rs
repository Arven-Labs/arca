//! Verificação do token de entitlement (ADR 0019 item 4; formato no ADR 0009 do arven).
//!
//! Esqueleto da fatia 3a: os tipos e a assinatura pública existem para os testes; a
//! verificação ainda será implementada.

use crate::account::AccountId;
use std::fmt;

pub const TOKEN_TYP: &str = "arca-entitlement+jwt";
pub const MAX_TOKEN_BYTES: usize = 4096;
pub const MAX_LIFETIME_SECS: u64 = 3600;
pub const CLOCK_LEEWAY_SECS: u64 = 60;
pub const MAX_KID_BYTES: usize = 128;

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
    #[error("key id is empty, too long or has control characters")]
    InvalidKid,
    #[error("duplicate key id")]
    DuplicateKid,
    #[error("no cryptography provider is installed")]
    MissingCryptoProvider,
}

/// Verificador offline do token de entitlement.
pub struct Verifier {
    _private: (),
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").finish_non_exhaustive()
    }
}

impl Verifier {
    /// Monta o verificador com o `aud` e o `iss` esperados e o mapa `kid -> chave pública
    /// Ed25519 crua de 32 bytes`. Recusa mapa vazio, `kid` inválido ou repetido e `aud`/`iss`
    /// vazios ou com caracteres de controle.
    pub fn new(
        _aud: &str,
        _iss: &str,
        _keys: impl IntoIterator<Item = (String, [u8; 32])>,
    ) -> Result<Verifier, ConfigError> {
        Ok(Verifier { _private: () })
    }

    /// Verifica o token com o instante `agora` (segundos Unix); nenhum relógio interno.
    pub fn verify(&self, _token: &str, _agora: u64) -> Result<Entitlement, Recusa> {
        Err(Recusa::Malformed)
    }
}
