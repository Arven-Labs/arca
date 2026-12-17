//! Teste em binário próprio: mexe nas variáveis de ambiente do processo, que são estado
//! global (AGENTS.md §3D). O gateway remove os proxies antes de montar o runtime/S3.

use arca_gateway::config::{remove_proxy_env, PROXY_VARS};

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
