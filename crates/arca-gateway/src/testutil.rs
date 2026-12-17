//! Utilidades só de teste: pasta temporária própria e objetos com envelope válido para o
//! `server::handle`.

use crate::account::{AccountId, AccountLabel};
use arca_core::{Alg, Header, ObjectId, ObjectKind, FORMAT_VERSION, NONCE_LEN};
use std::path::{Path, PathBuf};

pub(crate) const SUB_A: &str = "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f90";
pub(crate) const SUB_B: &str = "0190f3a2-7c1b-7d2e-8a3f-4b5c6d7e8f91";

pub(crate) fn label_a() -> AccountLabel {
    AccountLabel::of(&AccountId::parse(SUB_A).expect("SUB_A é UUID v7 canônico"))
}

pub(crate) fn label_b() -> AccountLabel {
    AccountLabel::of(&AccountId::parse(SUB_B).expect("SUB_B é UUID v7 canônico"))
}

/// Objeto com envelope válido do tipo dado; o corpo é opaco para o `server::handle`.
pub(crate) fn obj(kind: ObjectKind, content: &[u8]) -> (ObjectId, Vec<u8>) {
    let header = Header {
        format_version: FORMAT_VERSION as u16,
        alg: Alg::XChaCha20Poly1305,
        kind,
        key_epoch: 1,
        nonce: [7u8; NONCE_LEN],
    };
    let mut bytes = header.encode().to_vec();
    bytes.extend_from_slice(content);
    (ObjectId::of(kind, &bytes), bytes)
}

/// Pasta temporária que se apaga no `Drop`; nome único por processo e sorteio.
pub(crate) struct TempDir {
    path: PathBuf,
}

impl Default for TempDir {
    fn default() -> TempDir {
        TempDir::new()
    }
}

impl TempDir {
    pub(crate) fn new() -> TempDir {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).expect("getrandom para nome da pasta de teste");
        let mut hex = String::with_capacity(16);
        for byte in nonce {
            hex.push_str(&format!("{byte:02x}"));
        }
        let path =
            std::env::temp_dir().join(format!("arca-gateway-test-{}-{hex}", std::process::id()));
        std::fs::create_dir_all(&path).expect("criar pasta de teste");
        TempDir { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
