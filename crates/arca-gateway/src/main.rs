//! Binário `arca-gateway` (P-50 fatia 3c): configura pelo ambiente, remove proxies do
//! ambiente, abre o ledger, reconcilia linhas pendentes antes de aceitar conexão e serve
//! `/arca/v1/` sobre S3.

use arca_core::s3::S3Store;
use arca_core::store::StoreError;
use arca_gateway::account::AccountLabel;
use arca_gateway::config::{self, ConfigError, GatewayConfig};
use arca_gateway::host::{Gateway, StartupError, StoreFactory};
use arca_gateway::ledger::Ledger;
use std::fmt;
use std::io;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Debug)]
enum MainError {
    Config(ConfigError),
    Ledger,
    S3,
    Runtime,
    Reconcile(StartupError),
    Bind,
    Serve,
}

impl fmt::Display for MainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MainError::Config(error) => write!(f, "{error}"),
            MainError::Ledger => write!(f, "ledger could not be opened"),
            MainError::S3 => write!(f, "invalid S3 configuration"),
            MainError::Runtime => write!(f, "runtime could not be started"),
            MainError::Reconcile(error) => write!(f, "{error}"),
            MainError::Bind => write!(f, "could not bind the listen address"),
            MainError::Serve => write!(f, "server stopped"),
        }
    }
}

struct S3Factory {
    base: S3Store,
}

impl StoreFactory for S3Factory {
    type Store = S3Store;
    fn for_account(&self, label: &AccountLabel) -> Result<S3Store, StoreError> {
        self.base
            .clone()
            .with_prefix(label.as_str())
            .map_err(|_| StoreError::Unavailable(io::ErrorKind::Other))
    }
}

fn run() -> Result<(), MainError> {
    // Antes de montar o cliente S3 e o runtime: o `object_store` honra `HTTP_PROXY`/`ALL_PROXY`.
    config::remove_proxy_env();
    let config = GatewayConfig::from_env().map_err(MainError::Config)?;
    let ledger = Ledger::open(&config.ledger_path).map_err(|_| MainError::Ledger)?;
    let base = S3Store::new(&config.s3).map_err(|_| MainError::S3)?;
    let factory = S3Factory { base };
    let gateway = Arc::new(Gateway::new(
        config.verifier,
        ledger,
        factory,
        config.trusted_proxies,
    ));
    let listen = config.listen;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| MainError::Runtime)?;
    runtime.block_on(async move {
        gateway
            .reconcile_startup()
            .await
            .map_err(MainError::Reconcile)?;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|_| MainError::Bind)?;
        eprintln!("arca-gateway: listening on {listen}");
        gateway.serve(listener).await.map_err(|_| MainError::Serve)
    })
}

fn main() {
    if let Err(error) = run() {
        eprintln!("arca-gateway: {error}");
        std::process::exit(1);
    }
}
