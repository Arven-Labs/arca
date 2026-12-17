//! Gateway hospedado do contrato `/arca/v1/` sobre S3 (ADR 0019, P-50 fatia 3).
//!
//! O gateway fica atrás de um proxy TLS, guarda os objetos no bucket do operador com prefixo
//! por conta e verifica offline o token de entitlement (JWT/EdDSA, ADR 0009 do arven). Esta
//! biblioteca começa pelo que é puro e testável sem rede: o identificador canônico de conta e
//! a verificação do token; a fatia 3b traz o ledger SQLite da cota, a reconciliação e o
//! `QuotaStore` sobre `server::handle`.

#![forbid(unsafe_code)]

pub mod account;
pub mod config;
pub mod host;
pub mod http;
pub mod ledger;
pub mod purge;
pub mod store;
pub mod token;

#[cfg(test)]
mod testutil;
