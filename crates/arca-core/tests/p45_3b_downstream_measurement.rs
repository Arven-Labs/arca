//! MEDIÇÃO DESCARTÁVEL (NÃO MESCLAR), P-45 (3), etapa 0: o que acontece **depois do scan** quando a
//! árvore tem caminho fundo?
//!
//! O arca#342 mediu que o `snapshot` aborta quando o caminho absoluto da pasta mais funda passa de
//! 4095 bytes. Se o scan passar a aguentar, a árvore funda entra no manifest e passa por `apply`,
//! `restore` e `list_kept`, que usam caminho absoluto em alguns pontos (`apply.rs`, `kept.rs`).
//! Este teste responde, por operação, se elas aguentam.
//!
//! Montagem: o dispositivo A tem a raiz curta (a pasta mais funda fica abaixo de 4096 bytes, então
//! o `snapshot` de A funciona hoje). O dispositivo B usa o mesmo armazenamento com uma raiz
//! **longa** (prefixo de pastas), de modo que a mesma árvore, no disco de B, passa de 4096 bytes
//! de caminho absoluto. Caso de controle: B com raiz curta. As pastas são criadas e removidas por
//! `chdir` e nomes relativos (um `create_dir_all` do caminho inteiro já estouraria).
//!
//! Só Linux. Um único teste: o diretório atual é do processo. O teste termina com um `panic!`
//! de propósito para o log mostrar a tabela; não é um defeito do código.
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, Roots, Snapshot};
use arca_core::{EpochKeys, ObjectId, VaultKey};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("arca-it-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Tmp(path)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn keys() -> EpochKeys {
    EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1)
}

/// Nomes de pastas cujo caminho relativo, unido por `/`, tem `rel_len` bytes (componentes de até
/// `comp` bytes, de `a`).
fn chain(rel_len: usize, comp: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut rem = rel_len;
    loop {
        let mut take = rem.min(comp);
        if rem - take == 1 {
            take -= 1;
        }
        assert!(take > 0, "não há como montar {rel_len} bytes com {comp}");
        names.push("a".repeat(take));
        rem -= take;
        if rem == 0 {
            return names;
        }
        rem -= 1;
    }
}

/// Cria `names` aninhadas sob `base` (que existe), por `chdir`, e devolve o caminho lógico.
fn make_chain(base: &Path, names: &[String]) -> io::Result<PathBuf> {
    std::env::set_current_dir(base)?;
    let mut path = base.to_path_buf();
    for name in names {
        fs::create_dir(name)?;
        std::env::set_current_dir(name)?;
        path.push(name);
    }
    Ok(path)
}

/// Como `make_chain`, mais o arquivo `f` (1 byte) na ponta.
fn make_tree(base: &Path, names: &[String]) -> io::Result<()> {
    make_chain(base, names)?;
    fs::write("f", b"x")
}

/// O arquivo `f` existe no fim de `names` sob `base`, lido por nomes relativos.
fn leaf_exists(base: &Path, names: &[String]) -> bool {
    if std::env::set_current_dir(base).is_err() {
        return false;
    }
    for name in names {
        if std::env::set_current_dir(name).is_err() {
            return false;
        }
    }
    fs::metadata("f").is_ok_and(|m| m.is_file() && m.len() == 1)
}

/// Desfaz uma árvore criada por `make_tree`/`make_chain`, de baixo para cima, por `chdir`.
fn remove_chain(base: &Path, names: &[String]) -> bool {
    let _ = std::env::set_current_dir(base);
    let mut depth = 0;
    for name in names {
        if std::env::set_current_dir(name).is_err() {
            break;
        }
        depth += 1;
    }
    let _ = fs::remove_file("f");
    for name in names[..depth].iter().rev() {
        let _ = std::env::set_current_dir("..");
        let _ = fs::remove_dir(name);
    }
    let _ = std::env::set_current_dir(base);
    depth == names.len()
}

fn roots(vault: &Path, config: &Path) -> Roots {
    Roots {
        vault: Some(vault.to_path_buf()),
        config: Some(config.to_path_buf()),
        secret: None,
    }
}

struct Line {
    case: &'static str,
    root_len: usize,
    deepest_len: usize,
    op: &'static str,
    result: String,
}

#[tokio::test]
async fn deep_tree_downstream_of_the_scan() {
    let tmp = Tmp::new();
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let config = tmp.0.join("config");
    fs::create_dir_all(&config).unwrap();
    let deep = chain(3900, 100);
    let mut lines: Vec<Line> = Vec::new();

    // Dispositivo A: raiz curta; o `snapshot` funciona hoje.
    let a_vault = tmp.0.join("vault_a");
    fs::create_dir_all(&a_vault).unwrap();
    let engine_a = Engine::new(store.clone(), keys(), "a").unwrap();
    let built = make_tree(&a_vault, &deep);
    assert!(
        built.is_ok() && leaf_exists(&a_vault, &deep),
        "premissa: a árvore de A não montou: {built:?}"
    );
    let a_deepest = a_vault.as_os_str().len() + deep.iter().map(|n| n.len() + 1).sum::<usize>();
    let snapshot = engine_a.snapshot(&roots(&a_vault, &config), 1).await;
    let manifest_id: Option<ObjectId> = match &snapshot {
        Ok(Snapshot::Created { id, manifest, .. }) => {
            let rel = format!("{}/f", deep.join("/"));
            assert!(
                manifest.files.iter().any(|f| f.path == rel),
                "premissa: o arquivo da ponta não está no manifest de A"
            );
            Some(*id)
        }
        _ => None,
    };
    lines.push(Line {
        case: "A_short_root",
        root_len: a_vault.as_os_str().len(),
        deepest_len: a_deepest,
        op: "snapshot",
        result: format!(
            "{:?}",
            snapshot.as_ref().map(|_| "Created, ponta no manifest")
        ),
    });
    remove_chain(&a_vault, &deep);

    if let Some(id) = manifest_id {
        // Dispositivo B: mesma árvore em uma raiz curta (controle) e em uma raiz longa.
        let prefixes: [(&'static str, Vec<String>); 2] =
            [("B_short_root", vec![]), ("B_long_root", chain(500, 100))];
        for (case, prefix) in prefixes {
            for op in ["apply", "restore"] {
                // cada operação em raiz própria: o `restore` exige raiz vazia ou inexistente
                let base = match make_chain(&tmp.0, &prefix) {
                    Ok(path) => path,
                    Err(e) => {
                        lines.push(Line {
                            case,
                            root_len: 0,
                            deepest_len: 0,
                            op,
                            result: format!("raiz não montou: {:?}", e.kind()),
                        });
                        continue;
                    }
                };
                let vault = base.join(format!("vault_{op}"));
                fs::create_dir(&vault).unwrap();
                let root_len = vault.as_os_str().len();
                let deepest_len = root_len + deep.iter().map(|n| n.len() + 1).sum::<usize>();
                let engine_b = Engine::new(store.clone(), keys(), "b").unwrap();
                let rts = roots(&vault, &config);
                let result = match op {
                    "apply" => format!("{:?}", engine_b.apply(None, &id, &rts).await),
                    _ => format!("{:?}", engine_b.restore(&id, &rts).await),
                };
                lines.push(Line {
                    case,
                    root_len,
                    deepest_len,
                    op,
                    result,
                });
                let leaf = leaf_exists(&vault, &deep);
                lines.push(Line {
                    case,
                    root_len,
                    deepest_len,
                    op: "  arquivo da ponta existe depois",
                    result: format!("{leaf}"),
                });
                // `list_kept` anda a árvore inteira por caminho absoluto
                lines.push(Line {
                    case,
                    root_len,
                    deepest_len,
                    op: "list_kept",
                    result: format!("{:?}", engine_b.list_kept(&rts).await),
                });
                // o `snapshot` de B sobre a árvore aplicada: a raiz longa aborta pelo scan
                lines.push(Line {
                    case,
                    root_len,
                    deepest_len,
                    op: "snapshot_de_B",
                    result: format!(
                        "{:?}",
                        engine_b.snapshot(&rts, 2).await.map(|s| match s {
                            Snapshot::Created { .. } => "Created",
                            _ => "Unchanged",
                        })
                    ),
                });
                let cleaned = remove_chain(&vault, &deep);
                let _ = std::env::set_current_dir(&tmp.0);
                let _ = fs::remove_dir(&vault);
                lines.push(Line {
                    case,
                    root_len,
                    deepest_len,
                    op: "  limpeza da árvore ok",
                    result: format!("{cleaned}"),
                });
                remove_chain(&tmp.0, &prefix);
            }
        }
    }
    let _ = std::env::set_current_dir(&tmp.0);

    let table: Vec<String> = lines
        .iter()
        .map(|l| {
            format!(
                "{:<13} root_len={:<5} deepest_abs={:<5} {:<34} {}",
                l.case, l.root_len, l.deepest_len, l.op, l.result
            )
        })
        .collect();
    panic!(
        "MEDICAO (falha de proposito, build de teste, Linux):\n{}",
        table.join("\n")
    );
}
