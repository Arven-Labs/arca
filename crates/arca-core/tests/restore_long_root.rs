//! Investigação do P-45 (3), a parte do `restore`: o `Engine::restore` aguenta um destino cujo
//! caminho **absoluto** passa do `PATH_MAX` do Linux (4096 bytes, contando o NUL)?
//!
//! Contexto: o `snapshot` já desce por descritor (`tests/deep_path_snapshot.rs`). O `restore`
//! montava o caminho absoluto de cada arquivo (`safe_join`) e agia sobre ele por caminho: em
//! `engine.rs`, `place` (`create_private_dir` recursivo e `disk::write_atomic`, que abre o
//! temporário e o renomeia por caminho) e `undo_restore` (`fs::remove_file`/`remove_dir`).
//! Medido no CI ANTES da correção (Linux, raiz de destino com 34 bytes no arquivo fundo; run
//! 47906967689, commit só do teste): o controle passava, e os seis casos abaixo falhavam com
//! `Io(InvalidFilename)` (o `ErrorKind` do `ENAMETOOLONG`; o erro do `Engine` guarda só o `kind`),
//! com a raiz vazia e o sentinela intactos (o desfazer não apagou o que existia). Qual chamada
//! devolveu o erro em cada caso é LEITURA do código, não medida: nos casos de arquivo fundo e
//! em `root_4095`, o `place`; em `root_4096` e `root_4200`, antes de tudo, o `check_target`
//! (`fs::read_dir(root)`).
//!
//! Hoje o `place` e o desfazer descem por descritor (`Folder::create_beneath`,
//! `Folder::write_atomic`, `undo_all`, como o `apply`): o que importa é o caminho RELATIVO do
//! manifest (até 4096 bytes), não o absoluto. Limite que fica: a RAIZ é aberta por caminho
//! (`check_target` e `Folder::open_beneath`, que abre a raiz de uma vez, usada por `lock_roots`
//! e pelo `place`), então uma raiz com 4096 bytes ou mais de caminho absoluto é recusada com
//! `Io(InvalidFilename)`, sem escrever nada.
//!
//! Cada caso: monta uma árvore de origem (`top` na raiz e `<pastas>/f`), faz o `snapshot` dela
//! (que funciona, #374) e restaura o manifest numa raiz de destino que existe e está vazia. Dois
//! desenhos:
//! - raiz longa: a raiz de destino tem 4095, 4096 e 4200 bytes de caminho absoluto, e o caminho
//!   relativo do manifest é curto (`a/f`);
//! - arquivo fundo: a raiz é curta, mas o caminho relativo do manifest (válido, até 4096 bytes)
//!   leva a pasta pai do arquivo a 4095 e a 4096 bytes absolutos, e o arquivo mais fundo que o
//!   manifest aceita (4096 bytes relativos) a mais de 4096.
//!
//! As árvores são criadas e lidas com `chdir` e nomes relativos, porque o caminho inteiro
//! estouraria. Por isso o arquivo tem um único teste (o diretório atual é do processo), que roda
//! numa thread própria com limite de tempo: se algo travar, o teste acusa em vez de pendurar o CI.
//!
//! Duas coisas são afirmadas em separado: (1) o desfecho esperado (`Ok` com os dois arquivos
//! legíveis por descida, ou, na raiz de 4096 bytes ou mais, o erro acima) e (2) o que vale mesmo
//! quando o `restore` falha: a raiz de
//! destino continua lá e vazia, e o arquivo-sentinela ao lado dela (que já existia) não foi
//! apagado (P-43: o desfazer só apaga o que a própria restauração criou).
//!
//! Só Linux: o limite do caminho é outro no macOS e no Windows. Não use `#[ignore]`.
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Restored, Roots, Snapshot};
use arca_core::manifest::validate_path;
use arca_core::{EpochKeys, VaultKey};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

/// Pasta única em `temp_dir()`, removida no `Drop` (a árvore funda já foi apagada antes, por
/// `wipe_here`).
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
        let _ = std::env::set_current_dir(std::env::temp_dir());
        let _ = fs::remove_dir_all(&self.0);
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

/// Vai para `base` e desce `names` pelo diretório atual (um componente por `chdir`).
fn enter(base: &Path, names: &[String]) -> io::Result<()> {
    std::env::set_current_dir(base)?;
    for name in names {
        std::env::set_current_dir(name)?;
    }
    Ok(())
}

/// Vai para `base` e cria `names` aninhadas, uma por vez, ficando na mais funda.
fn make_chain(base: &Path, names: &[String]) -> io::Result<()> {
    std::env::set_current_dir(base)?;
    for name in names {
        fs::create_dir(name)?;
        std::env::set_current_dir(name)?;
    }
    Ok(())
}

fn read_in(base: &Path, names: &[String], file: &str) -> io::Result<Vec<u8>> {
    enter(base, names)?;
    fs::read(file)
}

fn write_in(base: &Path, names: &[String], file: &str, bytes: &[u8]) -> io::Result<()> {
    enter(base, names)?;
    fs::write(file, bytes)
}

/// Nomes (ordenados) do que há na pasta `base/names`.
fn list_in(base: &Path, names: &[String]) -> io::Result<Vec<String>> {
    enter(base, names)?;
    let mut found = Vec::new();
    for entry in fs::read_dir(".")? {
        found.push(entry?.file_name().to_string_lossy().into_owned());
    }
    found.sort();
    Ok(found)
}

/// Apaga tudo o que está sob o diretório atual, descendo por `chdir` (nunca monta caminho
/// longo). Fica no diretório em que começou.
fn wipe_here() -> io::Result<()> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(".")? {
        let entry = entry?;
        entries.push((entry.file_name(), entry.file_type()?.is_dir()));
    }
    for (name, is_dir) in entries {
        if is_dir {
            std::env::set_current_dir(&name)?;
            wipe_here()?;
            std::env::set_current_dir("..")?;
            fs::remove_dir(&name)?;
        } else {
            fs::remove_file(&name)?;
        }
    }
    Ok(())
}

struct Case {
    name: &'static str,
    /// Comprimento (bytes) do caminho absoluto da raiz de destino; `None` = `<tmp>/dest`.
    dest_root_len: Option<usize>,
    /// Pastas da origem (e do caminho relativo do manifest), dado o comprimento do caminho
    /// absoluto da raiz de destino.
    src_names: fn(usize) -> Vec<String>,
}

#[derive(Debug)]
struct Row {
    name: &'static str,
    dest_root_len: usize,
    /// Caminho relativo do arquivo `f` da ponta, em bytes.
    rel_len: usize,
    /// Caminho absoluto do arquivo `f` restaurado seria este (raiz + `/` + relativo).
    dest_file_len: usize,
    /// Premissa: a raiz de destino foi criada com o comprimento previsto e estava vazia.
    dest_ready: bool,
    /// Premissa: o manifest aceita o caminho relativo.
    manifest_accepts: bool,
    /// Premissa: o `snapshot` da origem gravou `top` e `<pastas>/f`.
    snapshot_files: Option<usize>,
    outcome: Option<Result<Restored, EngineError>>,
    /// Depois do `restore`: `top` e `f` lidos por descida no destino (`None` = não lidos).
    top: Option<Vec<u8>>,
    leaf: Option<Vec<u8>>,
    /// A raiz de destino continua lá, e o que há dentro dela.
    dest_entries: Option<Vec<String>>,
    /// O arquivo-sentinela ao lado da raiz (já existia) continua lá, intacto.
    sentinel_kept: bool,
    /// A limpeza da árvore funda funcionou (a pasta temporária ficou vazia).
    cleaned: bool,
}

impl Row {
    /// Antes do `snapshot` só as premissas do cenário valem (o `snapshot` ainda não rodou).
    fn premises_hold_before_snapshot(&self) -> bool {
        self.dest_ready && self.manifest_accepts
    }

    fn premises_hold(&self) -> bool {
        self.premises_hold_before_snapshot() && self.snapshot_files == Some(2)
    }

    /// A própria raiz de destino passa do que o kernel resolve por caminho (`PATH_MAX`, 4096
    /// contando o NUL): nada abre essa pasta (nem o `check_target`, nem o `open_beneath`, que
    /// abre a raiz de uma vez), então o `restore` recusa antes de escrever.
    fn root_is_unreachable_by_path(&self) -> bool {
        self.dest_root_len > 4095
    }

    /// O desfecho esperado: nas raízes que o kernel abre por caminho, restaura `top` e `f`
    /// (lidos por descida); nas outras, recusa com o erro do kernel e não escreve nada.
    fn outcome_is_as_expected(&self) -> bool {
        if self.root_is_unreachable_by_path() {
            return self.outcome == Some(Err(EngineError::Io(io::ErrorKind::InvalidFilename)))
                && self.top.is_none()
                && self.leaf.is_none();
        }
        self.outcome
            == Some(Ok(Restored {
                files: 2,
                skipped: 0,
            }))
            && self.top.as_deref() == Some(b"y".as_slice())
            && self.leaf.as_deref() == Some(b"x".as_slice())
    }

    /// Vale com ou sem erro: a raiz continua e o que já existia ao lado não foi apagado. Se o
    /// `restore` falhou, a raiz também tem de continuar vazia (o desfazer apagou o que criou).
    fn nothing_existing_was_lost(&self) -> bool {
        let failed = matches!(self.outcome, Some(Err(_)));
        self.dest_entries.is_some()
            && self.sentinel_kept
            && (!failed || self.dest_entries.as_ref().is_some_and(Vec::is_empty))
    }
}

async fn run(case: &Case) -> Row {
    let tmp = Tmp::new();
    let tmp_len = tmp.0.as_os_str().len();
    let dest_names: Vec<String> = match case.dest_root_len {
        Some(len) => chain(len - tmp_len - 1, 100),
        None => vec!["dest".to_string()],
    };
    let dest_root = tmp.0.join(dest_names.join("/"));
    let dest_root_len = dest_root.as_os_str().len();
    let src_names = (case.src_names)(dest_root_len);
    let rel = format!("{}/f", src_names.join("/"));
    let vault = tmp.0.join("vault");

    // origem: `top` na raiz e `<pastas>/f` na ponta
    let source_ready = (|| -> io::Result<()> {
        fs::create_dir(&vault)?;
        make_chain(&vault, &src_names)?;
        fs::write("f", b"x")?;
        std::env::set_current_dir(&vault)?;
        fs::write("top", b"y")
    })()
    .is_ok();
    // destino: a raiz existe e está vazia; o sentinela fica na pasta-mãe dela
    let parent_names = &dest_names[..dest_names.len() - 1];
    let dest_ready = source_ready
        && make_chain(&tmp.0, &dest_names).is_ok()
        && write_in(&tmp.0, parent_names, "keep", b"k").is_ok()
        && list_in(&tmp.0, &dest_names).is_ok_and(|entries| entries.is_empty());

    let mut row = Row {
        name: case.name,
        dest_root_len,
        rel_len: rel.len(),
        dest_file_len: dest_root_len + 1 + rel.len(),
        dest_ready,
        manifest_accepts: validate_path(&rel).is_ok(),
        snapshot_files: None,
        outcome: None,
        top: None,
        leaf: None,
        dest_entries: None,
        sentinel_kept: false,
        cleaned: false,
    };

    if row.premises_hold_before_snapshot() {
        let store = DiskStore::open(tmp.0.join("store")).unwrap();
        let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
        let engine = Engine::new(store, keys, "p").unwrap();
        let source = Roots {
            vault: Some(vault.clone()),
            config: None,
            secret: None,
        };
        if let Ok(Snapshot::Created { id, manifest, .. }) = engine.snapshot(&source, 1).await {
            row.snapshot_files = Some(manifest.files.len());
            if row.premises_hold() {
                let dest = Roots {
                    vault: Some(dest_root.clone()),
                    config: None,
                    secret: None,
                };
                row.outcome = Some(engine.restore(&id, &dest).await);
            }
        }
    }

    let leaf_names: Vec<String> = dest_names.iter().chain(&src_names).cloned().collect();
    row.top = read_in(&tmp.0, &dest_names, "top").ok();
    row.leaf = read_in(&tmp.0, &leaf_names, "f").ok();
    row.dest_entries = list_in(&tmp.0, &dest_names).ok();
    row.sentinel_kept = read_in(&tmp.0, parent_names, "keep").is_ok_and(|bytes| bytes == b"k");

    // limpeza: apaga tudo sob a pasta temporária por descida; só então o `Drop` a remove
    let wiped = std::env::set_current_dir(&tmp.0)
        .and_then(|()| wipe_here())
        .is_ok();
    row.cleaned = wiped && fs::read_dir(&tmp.0).is_ok_and(|mut e| e.next().is_none());
    row
}

/// O que o `Row` tem de verdade, em uma linha por caso (sai no log quando uma asserção falha).
fn describe(rows: &[Row]) -> Vec<String> {
    rows.iter().map(|r| format!("{r:?}")).collect()
}

async fn run_all() -> Vec<Row> {
    let cases = [
        // controle: o cenário monta, o `restore` funciona em geral
        Case {
            name: "control",
            dest_root_len: None,
            src_names: |_| chain(26, 8),
        },
        // raiz longa, caminho relativo curto
        Case {
            name: "root_4095",
            dest_root_len: Some(4095),
            src_names: |_| chain(1, 1),
        },
        Case {
            name: "root_4096",
            dest_root_len: Some(4096),
            src_names: |_| chain(1, 1),
        },
        Case {
            name: "root_4200",
            dest_root_len: Some(4200),
            src_names: |_| chain(1, 1),
        },
        // raiz curta, arquivo fundo: a pasta pai do `f` com 4095 e 4096 bytes absolutos
        Case {
            name: "parent_abs_4095",
            dest_root_len: None,
            src_names: |root_len| chain(4095 - root_len - 1, 100),
        },
        Case {
            name: "parent_abs_4096",
            dest_root_len: None,
            src_names: |root_len| chain(4096 - root_len - 1, 100),
        },
        // o maior caminho relativo que o manifest aceita: `f` com 4096 bytes relativos
        Case {
            name: "file_rel_4096",
            dest_root_len: None,
            src_names: |_| chain(4094, 2),
        },
    ];
    let mut rows = Vec::new();
    for case in &cases {
        rows.push(run(case).await);
    }
    rows
}

#[test]
fn restore_into_a_long_destination_keeps_what_existed_and_restores_what_it_can() {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let _ = tx.send(runtime.block_on(run_all()));
        })
        .unwrap();
    let rows = match rx.recv_timeout(Duration::from_secs(240)) {
        Ok(rows) => rows,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("o cenário passou de 240 s"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("a thread do cenário morreu"),
    };
    let table = describe(&rows);

    // premissa: a raiz de destino existe com o comprimento previsto e está vazia, o manifest aceita
    // o caminho e o snapshot da origem funcionou (2 arquivos), antes de qualquer conclusão
    let not_premise: Vec<&String> = rows
        .iter()
        .zip(&table)
        .filter(|(r, _)| !r.premises_hold())
        .map(|(_, line)| line)
        .collect();
    assert!(
        not_premise.is_empty(),
        "a premissa não vale (destino não montou, manifest recusa o caminho ou o snapshot falhou \
         ou não gravou 2 arquivos): {not_premise:#?}"
    );

    // os casos de borda têm mesmo o comprimento que o nome diz, e a raiz passa do limite nos três
    // casos de raiz longa
    let pins = [
        ("control", None, None),
        ("root_4095", Some(4095), Some(4099)),
        ("root_4096", Some(4096), Some(4100)),
        ("root_4200", Some(4200), Some(4204)),
        ("file_rel_4096", None, None),
    ];
    let misplaced: Vec<String> = pins
        .iter()
        .filter(|(name, root, file)| {
            !rows.iter().any(|r| {
                r.name == *name
                    && root.is_none_or(|len| r.dest_root_len == len)
                    && file.is_none_or(|len| r.dest_file_len == len)
            })
        })
        .map(|(name, ..)| format!("{name} não ficou com o comprimento que o nome diz"))
        .collect();
    assert!(misplaced.is_empty(), "{misplaced:#?}\n{table:#?}");
    let deep: Vec<&str> = rows
        .iter()
        .filter(|r| r.dest_file_len > 4096)
        .map(|r| r.name)
        .collect();
    assert!(
        ["parent_abs_4096", "file_rel_4096"]
            .iter()
            .all(|name| deep.contains(name)),
        "parent_abs_4096 e file_rel_4096 têm de passar de 4096 bytes no arquivo restaurado: \
         {deep:?}\n{table:#?}"
    );
    let rel_pin = rows
        .iter()
        .any(|r| r.name == "file_rel_4096" && r.rel_len == 4096);
    assert!(
        rel_pin,
        "file_rel_4096 sem 4096 bytes relativos: {table:#?}"
    );

    // o que vale com ou sem erro (P-43): nada que existia foi apagado
    let lost: Vec<&String> = rows
        .iter()
        .zip(&table)
        .filter(|(r, _)| !r.nothing_existing_was_lost())
        .map(|(_, line)| line)
        .collect();
    assert!(
        lost.is_empty(),
        "o restore perdeu o que existia (raiz, sentinela) ou deixou rastro depois de falhar: \
         {lost:#?}"
    );

    // o desfecho esperado: restaura os dois arquivos enquanto a raiz cabe num caminho (4095), por
    // mais fundo que seja o arquivo; acima disso recusa com `Io(InvalidFilename)` e nada escreve
    let wrong: Vec<&String> = rows
        .iter()
        .zip(&table)
        .filter(|(r, _)| !r.outcome_is_as_expected())
        .map(|(_, line)| line)
        .collect();
    assert!(
        wrong.is_empty(),
        "P-45 (3): `restore` tem de restaurar `top` e `f` (2 arquivos) e lê-los por descida, \
         qualquer que seja o comprimento do caminho absoluto do ARQUIVO (a raiz até 4095 bytes); \
         raiz com 4096 ou mais recusa com `Io(InvalidFilename)`. Não use #[ignore]. \
         Resultado diferente do esperado: {wrong:#?}"
    );

    let not_cleaned: Vec<&String> = rows
        .iter()
        .zip(&table)
        .filter(|(r, _)| !r.cleaned)
        .map(|(_, line)| line)
        .collect();
    assert!(
        not_cleaned.is_empty(),
        "a limpeza da árvore funda falhou (sobrou algo em `temp_dir()`): {not_cleaned:#?}"
    );
}
