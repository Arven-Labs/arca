//! Investigação do P-45 (3): uma pasta com caminho fundo (o manifest aceita até 4096 bytes de
//! caminho, `MAX_PATH_BYTES`) faz o `snapshot` abortar com `ENAMETOOLONG`?
//!
//! DEFEITO CONHECIDO, P-45 (3) em `project/PENDING.md`. Ao corrigir o scan, `expected()` passa a
//! devolver sempre `Created`; os `pins` e a premissa continuam valendo. Não use `#[ignore]`.
//!
//! A hipótese vinha de leitura de código. A varredura (`scan.rs`) desce com `fs::read_dir(&dir)`
//! sobre o caminho **absoluto** de cada pasta. O limite medido (4095 passa, 4096 falha) COINCIDE
//! com o `PATH_MAX` do Linux (4096, contando o NUL), mas o código do kernel não foi lido: é
//! coincidência medida, não fato afirmado. Já a leitura do arquivo (`read_beneath`, em
//! `engine.rs`) desce por `openat` de um componente por vez a partir da raiz da classe.
//!
//! O teste monta, para cada caso, uma árvore de pastas aninhadas com um arquivo na ponta e roda o
//! `snapshot` do `Engine` de verdade. A árvore é criada com `chdir` e nomes relativos, porque um
//! `create_dir_all` do caminho inteiro já estouraria na criação. Por isso este arquivo tem um
//! único teste: o diretório atual é do processo, e testes em paralelo o trocariam no meio do
//! cenário. Cada caso afirma a **premissa** (o arquivo da ponta existe, com 1 byte, lido pelo
//! caminho relativo) antes de aceitar o resultado do `snapshot`.
//!
//! Resultado medido no CI (Linux, raiz da classe com 35 bytes): o aborto **existe**. Com o caminho
//! absoluto da pasta mais funda em 4095 bytes o `snapshot` funciona; com 4096 ou mais ele devolve
//! `EngineError::Io(InvalidFilename)` (é o `ErrorKind` que o Rust dá ao `ENAMETOOLONG`; o erro do
//! `Engine` guarda só o `kind`, então o número do errno não aparece aqui). O que decide é o
//! comprimento do caminho **absoluto**, que soma o prefixo da pasta do usuário ao caminho
//! relativo que o manifest valida (até 4096): o mesmo caminho relativo passa numa raiz curta e
//! aborta numa raiz longa. O teste fixa esse comportamento; ele não o aprova.
//!
//! Só Linux: o limite do caminho é outro no macOS e no Windows.
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Roots, Snapshot};
use arca_core::manifest::validate_path;
use arca_core::{EpochKeys, VaultKey};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Pasta única em `temp_dir()`, removida no `Drop`.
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

struct Lab {
    _tmp: Tmp,
    engine: Engine<DiskStore>,
    vault: PathBuf,
    config: PathBuf,
}

impl Lab {
    fn new() -> Lab {
        let tmp = Tmp::new();
        let store = DiskStore::open(tmp.0.join("store")).unwrap();
        let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
        let engine = Engine::new(store, keys, "p").unwrap();
        let (vault, config) = (tmp.0.join("vault"), tmp.0.join("config"));
        fs::create_dir_all(&vault).unwrap();
        fs::create_dir_all(&config).unwrap();
        Lab {
            _tmp: tmp,
            engine,
            vault,
            config,
        }
    }

    fn roots(&self) -> Roots {
        Roots {
            vault: Some(self.vault.clone()),
            config: Some(self.config.clone()),
            secret: None,
        }
    }
}

/// Nomes de pastas (só `a`) cujo caminho relativo, unido por `/`, tem exatamente `rel_len` bytes,
/// com componentes de até `comp` bytes (o último leva o que sobra).
fn chain(rel_len: usize, comp: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut rem = rel_len;
    loop {
        let mut take = rem.min(comp);
        // sobrar 1 byte pediria um componente vazio depois da `/`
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

/// Cria a cadeia de pastas sob `vault` e o arquivo `f` (1 byte) na ponta, sempre por nomes
/// relativos ao diretório atual.
fn build(vault: &Path, names: &[String]) -> io::Result<()> {
    std::env::set_current_dir(vault)?;
    for name in names {
        fs::create_dir(name)?;
        std::env::set_current_dir(name)?;
    }
    fs::write("f", b"x")?;
    // um link ao lado do arquivo: o scan nunca o segue, vai para `skipped`
    std::os::unix::fs::symlink("f", "l")
}

/// Tamanho do arquivo da ponta lido pelo caminho relativo à raiz da classe, se for arquivo.
fn leaf_len(vault: &Path, rel: &str) -> Option<u64> {
    std::env::set_current_dir(vault).ok()?;
    let meta = fs::metadata(rel).ok()?;
    if meta.is_file() {
        Some(meta.len())
    } else {
        None
    }
}

/// Desfaz `build` de baixo para cima e volta o diretório atual para a raiz. Hipótese, não
/// medida: o `remove_dir_all` do `Drop` não daria conta da árvore funda. Se esta limpeza falhar,
/// `run` devolve `vault_empty_after_cleanup = false` e o teste acusa.
fn remove(vault: &Path, names: &[String]) {
    let _ = std::env::set_current_dir(vault);
    let mut depth = 0;
    for name in names {
        if std::env::set_current_dir(name).is_err() {
            break;
        }
        depth += 1;
    }
    let _ = fs::remove_file("f");
    let _ = fs::remove_file("l");
    for name in names[..depth].iter().rev() {
        let _ = std::env::set_current_dir("..");
        let _ = fs::remove_dir(name);
    }
    let _ = std::env::set_current_dir(vault);
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// A criação da árvore (ou a leitura do arquivo da ponta) falhou: o `snapshot` nem rodou.
    NotBuildable(String),
    Created {
        files: usize,
        leaf_in_manifest: bool,
        new_blobs: usize,
        skipped: usize,
    },
    Unchanged,
    Failed(EngineError),
}

struct Row {
    name: &'static str,
    /// Caminho relativo do arquivo da ponta, em bytes.
    rel_len: usize,
    /// Caminho absoluto da raiz da classe, em bytes.
    root_len: usize,
    /// Caminho absoluto da pasta mais funda, em bytes: é o que o `read_dir` do scan recebe.
    deepest_dir_len: usize,
    /// O arquivo da ponta existe, é arquivo e tem 1 byte, lido pelo caminho relativo.
    leaf_found: bool,
    /// O manifest aceitaria o caminho relativo (`validate_path`, o mesmo que o scan usa).
    manifest_accepts_path: bool,
    /// Depois da limpeza a pasta da classe ficou vazia (a limpeza não falhou em silêncio).
    vault_empty_after_cleanup: bool,
    outcome: Outcome,
}

impl Row {
    fn describe(&self) -> String {
        format!(
            "{:<12} rel_len={} root_len={} deepest_dir_len={} leaf_found={} manifest_accepts={} \
             vault_empty_after_cleanup={} -> {:?}",
            self.name,
            self.rel_len,
            self.root_len,
            self.deepest_dir_len,
            self.leaf_found,
            self.manifest_accepts_path,
            self.vault_empty_after_cleanup,
            self.outcome
        )
    }

    /// O que o `snapshot` deve devolver: o arquivo da ponta entra no manifest e o link ao lado
    /// dele vai para `skipped`, seja qual for o comprimento do caminho absoluto da pasta mais
    /// funda (o scan desce por pasta aberta, sem montar caminho absoluto).
    fn expected(&self) -> Outcome {
        Outcome::Created {
            files: 1,
            leaf_in_manifest: true,
            new_blobs: 1,
            skipped: 1,
        }
    }
}

/// Maior caminho absoluto de pasta que o scan antigo conseguia abrir, medido no CI: 4095 passou e
/// 4096 falhou. Os casos acima dele são os que o scan novo tem de aguentar.
const MAX_ABSOLUTE_DIR_BYTES: usize = 4095;

struct Case {
    name: &'static str,
    /// Os nomes das pastas, dado o comprimento (bytes) do caminho absoluto da raiz da classe.
    names: fn(usize) -> Vec<String>,
}

async fn run(case: &Case) -> Row {
    let lab = Lab::new();
    let root_len = lab.vault.as_os_str().len();
    let names = (case.names)(root_len);
    let dirs_len = names.iter().map(String::len).sum::<usize>() + names.len() - 1;
    let rel = format!("{}/f", names.join("/"));

    let built = build(&lab.vault, &names);
    let leaf_found = built.is_ok() && leaf_len(&lab.vault, &rel) == Some(1);
    // aqui o diretório atual já é a raiz da classe, e o `snapshot` só usa caminhos absolutos
    let outcome = if leaf_found {
        match lab.engine.snapshot(&lab.roots(), 1).await {
            Ok(Snapshot::Created {
                manifest,
                new_blobs,
                skipped,
                ..
            }) => Outcome::Created {
                files: manifest.files.len(),
                leaf_in_manifest: manifest.files.iter().any(|f| f.path == rel),
                new_blobs,
                skipped: skipped.len(),
            },
            Ok(Snapshot::Unchanged { .. }) => Outcome::Unchanged,
            Err(e) => Outcome::Failed(e),
        }
    } else {
        Outcome::NotBuildable(format!("{:?}", built.err().map(|e| e.kind())))
    };
    remove(&lab.vault, &names);
    let vault_empty_after_cleanup =
        fs::read_dir(&lab.vault).is_ok_and(|mut entries| entries.next().is_none());

    Row {
        name: case.name,
        rel_len: rel.len(),
        root_len,
        deepest_dir_len: root_len + 1 + dirs_len,
        leaf_found,
        manifest_accepts_path: validate_path(&rel).is_ok(),
        vault_empty_after_cleanup,
        outcome,
    }
}

#[tokio::test]
async fn a_deep_folder_is_snapshotted_or_aborts_as_measured() {
    let cases = [
        // controle: o cenário monta e o snapshot funciona em geral
        Case {
            name: "control",
            names: |_| chain(26, 8),
        },
        // A: componentes de 1 byte; caminho relativo do arquivo com 4089 bytes
        Case {
            name: "A_1byte",
            names: |_| chain(4087, 1),
        },
        // B: 40 níveis de 100 bytes; o caminho absoluto depende do prefixo da pasta temporária
        Case {
            name: "B_100x40",
            names: |_| chain(4039, 100),
        },
        // a pasta mais funda com 4095 e com 4096 bytes de caminho absoluto, em qualquer prefixo
        Case {
            name: "dir_at_4095",
            names: |root_len| chain(4095 - root_len - 1, 100),
        },
        Case {
            name: "dir_at_4096",
            names: |root_len| chain(4096 - root_len - 1, 100),
        },
    ];
    let mut rows = Vec::new();
    for case in &cases {
        rows.push(run(case).await);
    }

    let table: Vec<String> = rows.iter().map(Row::describe).collect();

    // premissa: a árvore montou, o arquivo da ponta existe e o manifest aceitaria o caminho
    let not_premise: Vec<String> = rows
        .iter()
        .filter(|r| !r.leaf_found || !r.manifest_accepts_path || r.rel_len > 4096)
        .map(Row::describe)
        .collect();
    assert!(
        not_premise.is_empty(),
        "a premissa não vale (árvore não montou ou o manifest recusa o caminho): {not_premise:#?}"
    );

    // os casos de borda têm mesmo a pasta mais funda no comprimento que o nome diz, e os
    // dois lados do limite estão representados
    let pins = [("dir_at_4095", 4095), ("dir_at_4096", 4096)];
    let misplaced: Vec<String> = pins
        .iter()
        .filter(|(name, len)| {
            !rows
                .iter()
                .any(|r| r.name == *name && r.deepest_dir_len == *len)
        })
        .map(|(name, len)| format!("{name} não ficou com a pasta mais funda em {len}"))
        .collect();
    assert!(misplaced.is_empty(), "{misplaced:#?}\n{table:#?}");

    // o teste só vale se exercita caminhos acima do limite que o scan antigo aguentava
    let above_the_old_limit = rows
        .iter()
        .filter(|r| r.deepest_dir_len > MAX_ABSOLUTE_DIR_BYTES)
        .count();
    assert!(
        above_the_old_limit >= 2,
        "esperava ao menos 2 casos (A_1byte e dir_at_4096; o B_100x40 depende do prefixo da \
         pasta temporária) acima de {MAX_ABSOLUTE_DIR_BYTES} bytes, achei \
         {above_the_old_limit}: {table:#?}"
    );

    let wrong: Vec<String> = rows
        .iter()
        .filter(|r| r.outcome != r.expected())
        .map(|r| format!("{} (esperado {:?})", r.describe(), r.expected()))
        .collect();
    assert!(
        wrong.is_empty(),
        "DEFEITO CONHECIDO, P-45 (3) em project/PENDING.md. Ao corrigir o scan, `expected()` \
         passa a devolver sempre `Created`; os `pins` e a premissa continuam valendo. Não use \
         #[ignore]. Resultado diferente do medido: {wrong:#?}"
    );

    let not_cleaned: Vec<String> = rows
        .iter()
        .filter(|r| !r.vault_empty_after_cleanup)
        .map(Row::describe)
        .collect();
    assert!(
        not_cleaned.is_empty(),
        "a limpeza da árvore funda falhou (sobrou algo em `temp_dir()`): {not_cleaned:#?}"
    );
}
