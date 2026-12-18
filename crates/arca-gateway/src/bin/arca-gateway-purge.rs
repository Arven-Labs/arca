//! Binário `arca-gateway-purge` (P-50 fatia 3d): apaga definitivamente os objetos S3 de uma
//! conta (derivada do `account_id` canônico) e depois as linhas dela no ledger SQLite.
//! Usa configuração própria (`ARCA_GATEWAY_PURGE_*`) com a credencial S3 de exclusão.

use arca_gateway::config::remove_proxy_env;
use arca_gateway::ledger::{Ledger, LedgerError};
use arca_gateway::purge::{
    confirmation_matches, label_from_account_id, purge_account_guarded, ObjectStorePurge,
    PurgeConfig, PurgeConfigError, PurgeError,
};
use std::fmt;
use std::io::{self, BufRead, Write};

#[derive(Debug)]
enum MainError {
    Args,
    Config(PurgeConfigError),
    Ledger,
    Runtime,
    Purge(PurgeError),
}

impl fmt::Display for MainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MainError::Args => write!(f, "usage: arca-gateway-purge <account-id>"),
            MainError::Config(error) => write!(f, "{error}"),
            MainError::Ledger => write!(f, "ledger could not be opened"),
            MainError::Runtime => write!(f, "runtime could not be started"),
            MainError::Purge(error) => write!(f, "{error}"),
        }
    }
}

fn run() -> Result<(), MainError> {
    remove_proxy_env();
    let mut args = std::env::args().skip(1);
    let account_text = args.next().ok_or(MainError::Args)?;
    if args.next().is_some() {
        return Err(MainError::Args);
    }
    let label = label_from_account_id(&account_text).ok_or(MainError::Args)?;
    let config = PurgeConfig::from_env().map_err(MainError::Config)?;
    let ledger = Ledger::open_existing(&config.ledger_path).map_err(|_| MainError::Ledger)?;
    let store = config.build_store().map_err(MainError::Config)?;
    let adapter = ObjectStorePurge::new(store);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| MainError::Runtime)?;
    let report = runtime
        .block_on(purge_account_guarded(
            &adapter,
            &label,
            |scanned| {
                println!("arca-gateway-purge: account {}", label.as_str());
                println!(
                    "arca-gateway-purge: {scanned} valid keys matched; type the account id to confirm deletion:"
                );
                let _ = io::stdout().flush();
                let mut line = String::new();
                match io::stdin().lock().read_line(&mut line) {
                    Ok(_) => confirmation_matches(&line, &account_text),
                    Err(_) => false,
                }
            },
            || {
                ledger.begin_purge(&label).map_err(|error| match error {
                    LedgerError::LockFailed => PurgeError::Lock,
                    LedgerError::Failed | LedgerError::UnsupportedSchema => PurgeError::Ledger,
                })
            },
            || ledger.purge_account(&label).map_err(|_| PurgeError::Ledger),
        ))
        .map_err(MainError::Purge)?;
    println!(
        "arca-gateway-purge: account {} scanned={} deleted={} ledger_rows={}",
        label.as_str(),
        report.scanned,
        report.deleted,
        report.ledger_rows
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("arca-gateway-purge: {error}");
        std::process::exit(1);
    }
}
