//! Investigação do P-45 (3), a parte do `restore`: o `Engine::restore` aguenta um destino cujo
//! caminho **absoluto** passa do `PATH_MAX` do Linux (4096 bytes, contando o NUL)?
//!
//! Contexto: o `snapshot` já desce por descritor (`tests/deep_path_snapshot.rs`). O `restore`
//! montava o caminho absoluto de cada arquivo (`safe_join`) e agia sobre ele por caminho: em
//! `engine.rs`, `place` (`create_private_dir` recursivo e `disk::write_atomic`, que abre o
//! temporário e o renomeia por caminho) e `undo_restore` (`fs::remove_file`/`remove_dir`).
//! Medido no CI ANTES da correção (commit `93e0412`, só o teste; runs 47906967689 no #390 e
//! 47908243085 no controle #393): o vermelho foi com a asserção ANTIGA, que esperava `Ok` em
//! todos os casos. O controle passava e os seis casos falhavam com `Io(InvalidFilename)` (o
//! `ErrorKind` do `ENAMETOOLONG`; o erro do `Engine` guarda só o `kind`), com a raiz vazia e o
//! sentinela intactos. Só quatro desses vermelhos provam a correção do #390: `root_4095`,
//! `parent_abs_4095`, `parent_abs_4096` e `file_rel_4096`. Na versão do #390, `root_4096` e
//! `root_4200` eram fixados como recusa (`Io(InvalidFilename)` pelo `check_target`); na Sessão
//! 240 (P-45 (B), arca#879) essa recusa foi levantada e os dois passaram a esperar `Ok`. Essa
//! expectativa nova não teve vermelho próprio: a rodada vermelha de `9ab61e8`, antes da
//! implementação, morreu antes na asserção dos cenários novos (`a_missing_long_root_...`), e a
//! reversão da raiz longa fica coberta pela tabela de mutações do PR. Qual chamada devolvia o
//! erro em cada caso é LEITURA do código, não medida: nos casos de arquivo fundo e em
//! `root_4095`, o `place`; em `root_4096` e `root_4200`, antes de tudo, o `check_target`
//! (`fs::read_dir(root)`).
//!
//! Hoje o `place` e o desfazer descem por descritor (`Folder::create_beneath`,
//! `Folder::write_atomic`, `undo_all`, como o `apply`), e a RAIZ também (no Linux/Android; nos
//! demais Unix fica o caminho único de antes): `check_target` lista a pasta aberta,
//! `create_root_dir`/`remove_root_dir` criam e removem a raiz componente a componente e
//! `open_base` (`Folder::open_beneath`, usada por `lock_roots` e pelo `place`) anda os
//! componentes da raiz com um `openat` cada, seguindo link em todo componente do caminho (inclusive
//! o próprio nome da raiz; é o que o consumidor escolheu), como o caminho único de antes fazia.
//! Os componentes intermediários usam `O_PATH` (só busca, sem exigir leitura do ancestral, como
//! antes). Assim uma raiz com 4096 bytes ou mais de caminho absoluto também restaura, lê e
//! desfaz.
//!
//! Cenários à parte, sobre um armazém que embrulha o `DiskStore` (`Hooked`, só API pública:
//! `BlobStore`) e roda um gancho na leitura de blobs:
//! - `midway_failure_removes_the_deep_tree`: raiz curta que não existia, arquivo fundo (caminho
//!   relativo de 4096 bytes, absoluto acima de 4096) gravado, o blob do arquivo seguinte falha:
//!   o gancho confere que o arquivo fundo EXISTIA na hora da falha, e depois a raiz criada e
//!   toda a árvore funda somem (a raiz só some se tudo dentro dela saiu) e o sentinela fica;
//! - `a_link_or_a_file_where_a_folder_goes_is_refused`: depois do `check_target`, o gancho põe,
//!   no lugar da pasta `a`, um link para fora da raiz ou um arquivo; o `restore` devolve
//!   `LocalChanges`, nada é escrito através do link, e o link ou arquivo da pessoa fica. Cada
//!   um parte de um `restore` válido (controle) no mesmo armazém;
//! - `a_missing_long_root_is_created_and_restored` e
//!   `a_missing_long_root_is_removed_when_a_blob_fails`: uma raiz de 4098 bytes que não existe é
//!   criada `0700` e restaura os dois arquivos; com o blob seguinte falhando, a raiz longa criada
//!   some (é o `remove_root_dir` pelo pai, não `fs::remove_dir(root)`), com o pai e o sentinela
//!   intactos;
//! - `a_symlink_in_the_root_path_is_followed_as_before`: a raiz passa por um link (pasta real
//!   noutro lugar), existente vazia ou a criar; o link é seguido como o caminho único de antes
//!   fazia e os arquivos saem no destino real;
//! - `a_root_under_an_ancestor_without_read_permission_works`: ancestral do caminho da raiz com
//!   modo `0311` (escrita e busca, sem leitura); a raiz existente vazia e a raiz a criar
//!   restauram como o caminho único de antes (`O_PATH` para busca nos intermediários e no pai
//!   ao criar/remover). Entrou na revisão do PR (achado I-1), sem rodada vermelha própria: a
//!   mutação que troca `O_PATH` por leitura (`WALK = DIR`) o derruba, junto do unitário
//!   `root_helpers_work_under_a_parent_without_read_permission` (o lib roda antes e é o nome
//!   que aparece no log). Só distingue fora de root (o CI é runner não-root).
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
//! legíveis por descida, em todos os casos) e (2) o que vale mesmo
//! quando o `restore` falha: a raiz de
//! destino continua lá e vazia, e o arquivo-sentinela ao lado dela (que já existia) não foi
//! apagado (P-43: o desfazer só apaga o que a própria restauração criou).
//!
//! Só Linux: o limite do caminho é outro no macOS e no Windows. Não use `#[ignore]`.
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Restored, Roots, Snapshot};
use arca_core::manifest::validate_path;
use arca_core::store::{BlobStore, Capabilities, StoreError};
use arca_core::{EpochKeys, ObjectId, ObjectKind, VaultKey};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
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

    /// O desfecho esperado: restaura `top` e `f` (lidos por descida), qualquer que seja o
    /// comprimento do caminho absoluto da raiz (até 4200 bytes) e do arquivo.
    fn outcome_is_as_expected(&self) -> bool {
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

/// Gancho do `Hooked`: roda a cada `get` de blob; `Some(erro)` faz o `get` falhar.
type Hook = Box<dyn FnMut(&ObjectId) -> Option<StoreError> + Send>;
type HookSlot = Arc<Mutex<Option<Hook>>>;
/// O que o gancho viu no disco: o arquivo fundo `f` e `top`, lidos por descida (`None` = não leu).
type Seen = Option<(Option<Vec<u8>>, Option<Vec<u8>>)>;

/// `DiskStore` com um gancho na leitura de blobs (só API pública: `BlobStore`). O gancho roda
/// no meio do `restore`, depois de a raiz existir e de o `check_target` ter passado.
struct Hooked {
    inner: DiskStore,
    hook: HookSlot,
}

impl BlobStore for Hooked {
    async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
        self.inner.put(id, bytes).await
    }
    async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
        if id.kind == ObjectKind::Blob {
            let mut slot = self.hook.lock().unwrap();
            if let Some(hook) = slot.as_mut() {
                if let Some(error) = hook(id) {
                    return Err(error);
                }
            }
        }
        self.inner.get(id).await
    }
    async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
        self.inner.has(id).await
    }
    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
        self.inner.list(kind).await
    }
    async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
        self.inner.delete(id).await
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
}

fn hooked_engine(tmp: &Tmp) -> (Engine<Hooked>, HookSlot) {
    let hook = HookSlot::default();
    let store = Hooked {
        inner: DiskStore::open(tmp.0.join("store")).unwrap(),
        hook: Arc::clone(&hook),
    };
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    (Engine::new(store, keys, "p").unwrap(), hook)
}

fn only_vault(root: &Path) -> Roots {
    Roots {
        vault: Some(root.to_path_buf()),
        config: None,
        secret: None,
    }
}

/// Nomes (ordenados) do que há na pasta `dir`, por caminho (só para pastas rasas).
fn names_in(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

/// Uma restauração que falha no meio desfaz a árvore funda inteira (P-43), por descritor: o
/// arquivo fundo (caminho relativo de 4096 bytes, absoluto acima disso) é gravado primeiro e o
/// blob do arquivo seguinte falha. Devolve os problemas achados (vazio = tudo como esperado).
async fn midway_failure_removes_the_deep_tree() -> Vec<String> {
    let mut problems = Vec::new();
    let tmp = Tmp::new();
    let names = chain(4094, 100);
    let rel = format!("{}/f", names.join("/"));
    let (vault, dest) = (tmp.0.join("vault"), tmp.0.join("dest"));
    let source_ready = (|| -> io::Result<()> {
        fs::create_dir(&vault)?;
        make_chain(&vault, &names)?;
        fs::write("f", b"x")?;
        std::env::set_current_dir(&vault)?;
        fs::write("top", b"y")?;
        fs::write(tmp.0.join("keep"), b"k")
    })()
    .is_ok();
    let (engine, hook) = hooked_engine(&tmp);
    let snapshot = if source_ready {
        engine.snapshot(&only_vault(&vault), 1).await.ok()
    } else {
        None
    };
    let Some(Snapshot::Created { id, manifest, .. }) = snapshot else {
        return vec![format!(
            "midway: a origem não montou ou o snapshot falhou ({source_ready})"
        )];
    };
    // premissa: o arquivo fundo vem antes de `top` na ordem do manifest (é gravado primeiro)
    let order: Vec<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    if order != [rel.as_str(), "top"] {
        problems.push(format!(
            "midway: ordem do manifest inesperada ({} entradas)",
            order.len()
        ));
        return problems;
    }
    let (failing_blob, base) = (manifest.files[1].blob.0, tmp.0.clone());
    let dest_names = ["dest".to_string()];
    let leaf_names: Vec<String> = dest_names.iter().chain(&names).cloned().collect();
    // o que o disco tinha na hora da falha, lido por descida: o efeito a desfazer EXISTIA
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let seen_in_hook = Arc::clone(&seen);
    *hook.lock().unwrap() = Some(Box::new(move |id: &ObjectId| {
        if id.hash != failing_blob {
            return None;
        }
        let leaf = read_in(&base, &leaf_names, "f").ok();
        let top = read_in(&base, &dest_names, "top").ok();
        *seen_in_hook.lock().unwrap() = Some((leaf, top));
        Some(StoreError::Unavailable(io::ErrorKind::Other))
    }));

    let outcome = engine.restore(&id, &only_vault(&dest)).await;
    let _ = std::env::set_current_dir(&tmp.0);
    let at_failure = seen.lock().unwrap().clone();
    if at_failure != Some((Some(b"x".to_vec()), None)) {
        problems.push(format!(
            "midway: na hora da falha o arquivo fundo devia existir e `top` não: {at_failure:?}"
        ));
    }
    let expected = Err(EngineError::Store(StoreError::Unavailable(
        io::ErrorKind::Other,
    )));
    if outcome != expected {
        problems.push(format!(
            "midway: desfecho {outcome:?}, esperado {expected:?}"
        ));
    }
    if fs::symlink_metadata(&dest).is_ok() {
        problems
            .push("midway: a raiz criada pela restauração (e a árvore funda) ficou".to_string());
    }
    if names_in(&tmp.0) != ["keep", "store", "vault"] {
        problems.push(format!(
            "midway: a pasta-mãe tem {:?}, esperado só keep, store e vault",
            names_in(&tmp.0)
        ));
    }
    if fs::read(tmp.0.join("keep")).ok().as_deref() != Some(b"k".as_slice()) {
        problems.push("midway: o sentinela mudou ou sumiu".to_string());
    }
    let wiped = std::env::set_current_dir(&tmp.0)
        .and_then(|()| wipe_here())
        .is_ok();
    if !wiped {
        problems.push("midway: a limpeza da árvore funda falhou".to_string());
    }
    problems
}

/// Põe um link para `outside` em `at`.
fn plant_link(at: &Path, outside: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(outside, at)
}

/// Põe um arquivo da pessoa em `at`.
fn plant_file(at: &Path, _outside: &Path) -> io::Result<()> {
    fs::write(at, b"dono")
}

/// Depois do `check_target` (na 1ª leitura de blob), um link ou um arquivo aparece no lugar da
/// pasta `a`: o `restore` o recusa com `LocalChanges`, não escreve através do link e não apaga o
/// que a pessoa pôs. Parte de um `restore` válido do mesmo armazém (controle).
async fn a_link_or_a_file_where_a_folder_goes_is_refused(
    name: &str,
    plant: fn(&Path, &Path) -> io::Result<()>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let tmp = Tmp::new();
    let vault = tmp.0.join("vault");
    let source_ready = (|| -> io::Result<()> {
        fs::create_dir_all(vault.join("a"))?;
        fs::write(vault.join("a/x.md"), b"1")?;
        fs::write(vault.join("b.md"), b"2")
    })()
    .is_ok();
    let (engine, hook) = hooked_engine(&tmp);
    let snapshot = if source_ready {
        engine.snapshot(&only_vault(&vault), 1).await.ok()
    } else {
        None
    };
    let Some(Snapshot::Created { id, .. }) = snapshot else {
        return vec![format!("{name}: a origem não montou ou o snapshot falhou")];
    };
    // controle: sem o gancho o mesmo manifest restaura os dois arquivos
    let ok = tmp.0.join("ok");
    let control = engine.restore(&id, &only_vault(&ok)).await;
    let control_files = (
        fs::read(ok.join("a/x.md")).ok(),
        fs::read(ok.join("b.md")).ok(),
    );
    if control
        != Ok(Restored {
            files: 2,
            skipped: 0,
        })
        || control_files != (Some(b"1".to_vec()), Some(b"2".to_vec()))
    {
        problems.push(format!(
            "{name}: o restore de controle devia gravar os 2 arquivos: {control:?} {control_files:?}"
        ));
        return problems;
    }

    let (outside, dest) = (tmp.0.join("outside"), tmp.0.join("dest"));
    if fs::create_dir(&outside).is_err() {
        return vec![format!("{name}: não criou a pasta de fora")];
    }
    let (planted_at, outside_in_hook) = (dest.join("a"), outside.clone());
    let mut fired = false;
    *hook.lock().unwrap() = Some(Box::new(move |_: &ObjectId| {
        if !fired {
            fired = true;
            let _ = plant(&planted_at, &outside_in_hook);
        }
        None
    }));

    let outcome = engine.restore(&id, &only_vault(&dest)).await;
    if outcome != Err(EngineError::LocalChanges) {
        problems.push(format!(
            "{name}: desfecho {outcome:?}, esperado LocalChanges"
        ));
    }
    // o que a pessoa pôs continua lá, e nada foi escrito através dele
    let planted = fs::symlink_metadata(dest.join("a"));
    let kept = match name {
        "link" => {
            planted.is_ok_and(|m| m.file_type().is_symlink())
                && fs::read_link(dest.join("a")).ok().as_deref() == Some(outside.as_path())
        }
        _ => {
            planted.is_ok_and(|m| m.file_type().is_file())
                && fs::read(dest.join("a")).ok().as_deref() == Some(b"dono".as_slice())
        }
    };
    if !kept {
        problems.push(format!(
            "{name}: o link ou arquivo da pessoa não ficou como estava"
        ));
    }
    if !names_in(&outside).is_empty() {
        problems.push(format!(
            "{name}: escreveu através do link: {:?}",
            names_in(&outside)
        ));
    }
    if names_in(&dest) != ["a"] {
        problems.push(format!(
            "{name}: o destino tem {:?}, esperado só `a`",
            names_in(&dest)
        ));
    }
    problems
}

/// Monta a origem curta (`top` = `y`, `a/f` = `x`) e devolve o `id` do snapshot (2 arquivos),
/// ou o problema que impediu montar.
async fn short_source_vault(tmp: &Tmp) -> Result<ObjectId, String> {
    let vault = tmp.0.join("vault");
    let ok = (|| -> io::Result<()> {
        fs::create_dir(&vault)?;
        fs::create_dir_all(vault.join("a"))?;
        fs::write(vault.join("a/f"), b"x")?;
        fs::write(vault.join("top"), b"y")
    })()
    .is_ok();
    if !ok {
        return Err("a origem curta não montou".to_string());
    }
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    let engine = Engine::new(store, keys, "p").unwrap();
    let source = Roots {
        vault: Some(vault.clone()),
        config: None,
        secret: None,
    };
    match engine.snapshot(&source, 1).await {
        Ok(Snapshot::Created { id, manifest, .. }) if manifest.files.len() == 2 => Ok(id),
        other => Err(format!("snapshot da origem curta falhou: {other:?}")),
    }
}

/// Raiz de 4098 bytes (pai de 4093 + `/dest`) que NÃO existe: o `restore` cria a raiz `0700`
/// (e as pastas do caminho), grava os dois arquivos; a raiz e o arquivo são lidos por descida.
async fn a_missing_long_root_is_created_and_restored() -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let mut problems = Vec::new();
    let tmp = Tmp::new();
    let tmp_len = tmp.0.as_os_str().len();
    let parent_names = chain(4093 - tmp_len - 1, 100);
    let parent_ok = make_chain(&tmp.0, &parent_names).is_ok() && fs::write("keep", b"k").is_ok();
    let root = tmp.0.join(parent_names.join("/")).join("dest");
    if !parent_ok || root.as_os_str().len() != 4098 {
        let _ = std::env::set_current_dir(&tmp.0);
        let _ = wipe_here();
        return vec![format!(
            "raiz longa ausente: pai não montou ou raiz tem {} bytes, esperado 4098",
            root.as_os_str().len()
        )];
    }
    let id = match short_source_vault(&tmp).await {
        Ok(id) => id,
        Err(e) => {
            let _ = std::env::set_current_dir(&tmp.0);
            let _ = wipe_here();
            return vec![format!("raiz longa ausente: {e}")];
        }
    };
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    let engine = Engine::new(store, keys, "p").unwrap();
    let outcome = engine.restore(&id, &only_vault(&root)).await;
    if outcome
        != Ok(Restored {
            files: 2,
            skipped: 0,
        })
    {
        problems.push(format!("raiz longa ausente: desfecho {outcome:?}"));
    }
    let mut into_root = parent_names.clone();
    into_root.push("dest".to_string());
    if read_in(&tmp.0, &into_root, "top").ok().as_deref() != Some(b"y".as_slice()) {
        problems.push("raiz longa ausente: `top` não foi lido `y`".to_string());
    }
    let mut into_a = into_root.clone();
    into_a.push("a".to_string());
    if read_in(&tmp.0, &into_a, "f").ok().as_deref() != Some(b"x".as_slice()) {
        problems.push("raiz longa ausente: `a/f` não foi lido `x`".to_string());
    }
    let mode = enter(&tmp.0, &into_root)
        .and_then(|()| fs::metadata("."))
        .map(|meta| meta.permissions().mode() & 0o777)
        .ok();
    if mode != Some(0o700) {
        problems.push(format!("raiz longa ausente: modo {mode:?}, esperado 0700"));
    }
    let entries = list_in(&tmp.0, &parent_names).unwrap_or_default();
    if entries != ["dest", "keep"] {
        problems.push(format!(
            "raiz longa ausente: o pai tem {entries:?}, esperado [dest, keep]"
        ));
    }
    let wiped = std::env::set_current_dir(&tmp.0)
        .and_then(|()| wipe_here())
        .is_ok();
    if !wiped {
        problems.push("raiz longa ausente: a limpeza falhou".to_string());
    }
    problems
}

/// Raiz longa (4098 bytes) que NÃO existia e o blob do segundo arquivo falha: o primeiro
/// existia na hora da falha; depois a raiz longa criada some (o desfazer remove pelo pai, sem
/// `fs::remove_dir` por caminho), e o pai e o sentinela ficam intactos.
async fn a_missing_long_root_is_removed_when_a_blob_fails() -> Vec<String> {
    let mut problems = Vec::new();
    let tmp = Tmp::new();
    let tmp_len = tmp.0.as_os_str().len();
    let parent_names = chain(4093 - tmp_len - 1, 100);
    let parent_ok = make_chain(&tmp.0, &parent_names).is_ok() && fs::write("keep", b"k").is_ok();
    let root = tmp.0.join(parent_names.join("/")).join("dest");
    if !parent_ok || root.as_os_str().len() != 4098 {
        let _ = std::env::set_current_dir(&tmp.0);
        let _ = wipe_here();
        return vec![format!(
            "raiz longa falha: pai não montou ou raiz tem {} bytes, esperado 4098",
            root.as_os_str().len()
        )];
    }
    let vault = tmp.0.join("vault");
    let source_ok = (|| -> io::Result<()> {
        fs::create_dir(&vault)?;
        fs::create_dir_all(vault.join("a"))?;
        fs::write(vault.join("a/f"), b"x")?;
        fs::write(vault.join("top"), b"y")
    })()
    .is_ok();
    let (engine, hook) = hooked_engine(&tmp);
    let snapshot = if source_ok {
        engine.snapshot(&only_vault(&vault), 1).await.ok()
    } else {
        None
    };
    let Some(Snapshot::Created { id, manifest, .. }) = snapshot else {
        let _ = std::env::set_current_dir(&tmp.0);
        let _ = wipe_here();
        return vec!["raiz longa falha: origem não montou ou snapshot falhou".to_string()];
    };
    let order: Vec<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    if order != ["a/f", "top"] || manifest.files.len() != 2 {
        let _ = std::env::set_current_dir(&tmp.0);
        let _ = wipe_here();
        return vec![format!("raiz longa falha: ordem inesperada {order:?}")];
    }
    let failing_blob = manifest.files[1].blob.0;
    let base = tmp.0.clone();
    let mut into_f = parent_names.clone();
    into_f.extend(["dest".to_string(), "a".to_string()]);
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let seen_in_hook = Arc::clone(&seen);
    let look_base = base.clone();
    let look_f = into_f.clone();
    *hook.lock().unwrap() = Some(Box::new(move |id: &ObjectId| {
        if id.hash != failing_blob {
            return None;
        }
        let leaf = read_in(&look_base, &look_f, "f").ok();
        *seen_in_hook.lock().unwrap() = Some((leaf, None));
        Some(StoreError::Unavailable(io::ErrorKind::Other))
    }));

    let outcome = engine.restore(&id, &only_vault(&root)).await;
    let at_failure = seen.lock().unwrap().clone();
    if at_failure != Some((Some(b"x".to_vec()), None)) {
        problems.push(format!(
            "raiz longa falha: na hora da falha o primeiro arquivo devia existir: {at_failure:?}"
        ));
    }
    let expected = Err(EngineError::Store(StoreError::Unavailable(
        io::ErrorKind::Other,
    )));
    if outcome != expected {
        problems.push(format!(
            "raiz longa falha: desfecho {outcome:?}, esperado {expected:?}"
        ));
    }
    let entries = list_in(&tmp.0, &parent_names).unwrap_or_default();
    if entries != ["keep"] {
        problems.push(format!(
            "raiz longa falha: o pai tem {entries:?}, esperado só [keep] (a raiz criada devia sumir)"
        ));
    }
    if read_in(&tmp.0, &parent_names, "keep").ok().as_deref() != Some(b"k".as_slice()) {
        problems.push("raiz longa falha: o sentinela mudou ou sumiu".to_string());
    }
    let wiped = std::env::set_current_dir(&tmp.0)
        .and_then(|()| wipe_here())
        .is_ok();
    if !wiped {
        problems.push("raiz longa falha: a limpeza falhou".to_string());
    }
    problems
}

/// O caminho da raiz pode passar por um link (como o caminho único de antes seguia): a raiz
/// existente vazia e a raiz a criar, as duas por `tmp/link/...`, restauram no destino real.
async fn a_symlink_in_the_root_path_is_followed_as_before() -> Vec<String> {
    let mut problems = Vec::new();
    let tmp = Tmp::new();
    let real = tmp.0.join("real");
    let link = tmp.0.join("link");
    let setup_ok = fs::create_dir(&real).is_ok()
        && fs::create_dir(real.join("existing")).is_ok()
        && std::os::unix::fs::symlink(&real, &link).is_ok();
    if !setup_ok {
        return vec!["link na raiz: cenário não montou".to_string()];
    }
    let vault = tmp.0.join("vault");
    let source_ok = (|| -> io::Result<()> {
        fs::create_dir(&vault)?;
        fs::create_dir_all(vault.join("a"))?;
        fs::write(vault.join("a/f"), b"x")?;
        fs::write(vault.join("top"), b"y")
    })()
    .is_ok();
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    let engine = Engine::new(store, keys, "p").unwrap();
    let snapshot = if source_ok {
        engine.snapshot(&only_vault(&vault), 1).await.ok()
    } else {
        None
    };
    let Some(Snapshot::Created { id, .. }) = snapshot else {
        return vec!["link na raiz: origem não montou ou snapshot falhou".to_string()];
    };
    for name in ["existing", "newroot"] {
        let root = link.join(name);
        let outcome = engine.restore(&id, &only_vault(&root)).await;
        if outcome
            != Ok(Restored {
                files: 2,
                skipped: 0,
            })
        {
            problems.push(format!("link na raiz ({name}): desfecho {outcome:?}"));
        }
        let dest = real.join(name);
        let top = fs::read(dest.join("top")).ok();
        let leaf = fs::read(dest.join("a/f")).ok();
        if top.as_deref() != Some(b"y".as_slice()) || leaf.as_deref() != Some(b"x".as_slice()) {
            problems.push(format!(
                "link na raiz ({name}): destino real tem top={top:?} a/f={leaf:?}"
            ));
        }
    }
    if fs::read_link(&link).ok().as_deref() != Some(real.as_path()) {
        problems.push("link na raiz: o link da pessoa mudou".to_string());
    }
    problems
}

/// Ancestral do caminho da raiz sem permissão de leitura (0311: escrita e busca para o dono):
/// como o caminho único de antes, abrir, criar e restaurar só exigem busca nos ancestrais; a
/// raiz existente vazia e a raiz a criar restauram os dois arquivos. Só distingue fora de root
/// (o CI é runner não-root).
async fn a_root_under_an_ancestor_without_read_permission_works() -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let mut problems = Vec::new();
    let tmp = Tmp::new();
    let blocked = tmp.0.join("blocked");
    let setup = (|| -> io::Result<()> {
        fs::create_dir(&blocked)?;
        fs::create_dir(blocked.join("existing"))?;
        fs::write(blocked.join("keep"), b"k")?;
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o311))
    })()
    .is_ok();
    if !setup {
        return vec!["sem leitura: cenário não montou".to_string()];
    }
    let id = match short_source_vault(&tmp).await {
        Ok(id) => id,
        Err(e) => {
            let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));
            return vec![format!("sem leitura: {e}")];
        }
    };
    let store = DiskStore::open(tmp.0.join("store")).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    let engine = Engine::new(store, keys, "p").unwrap();
    for name in ["existing", "created"] {
        let root = blocked.join(name);
        let outcome = engine.restore(&id, &only_vault(&root)).await;
        if outcome
            != Ok(Restored {
                files: 2,
                skipped: 0,
            })
        {
            problems.push(format!("sem leitura ({name}): desfecho {outcome:?}"));
        }
        let top = fs::read(blocked.join(name).join("top")).ok();
        let leaf = fs::read(blocked.join(name).join("a/f")).ok();
        if top.as_deref() != Some(b"y".as_slice()) || leaf.as_deref() != Some(b"x".as_slice()) {
            problems.push(format!(
                "sem leitura ({name}): destino tem top={top:?} a/f={leaf:?}"
            ));
        }
    }
    if fs::read(blocked.join("keep")).ok().as_deref() != Some(b"k".as_slice()) {
        problems.push("sem leitura: o sentinela mudou".to_string());
    }
    let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));
    problems
}

async fn run_scenarios() -> Vec<String> {
    let mut problems = midway_failure_removes_the_deep_tree().await;
    problems.extend(a_link_or_a_file_where_a_folder_goes_is_refused("link", plant_link).await);
    problems.extend(a_link_or_a_file_where_a_folder_goes_is_refused("file", plant_file).await);
    problems.extend(a_missing_long_root_is_created_and_restored().await);
    problems.extend(a_missing_long_root_is_removed_when_a_blob_fails().await);
    problems.extend(a_symlink_in_the_root_path_is_followed_as_before().await);
    problems.extend(a_root_under_an_ancestor_without_read_permission_works().await);
    problems
}

// ---- placar das linhas (mantido abaixo de run_scenarios por ordem do arquivo) ----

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
            let _ = tx.send(runtime.block_on(async { (run_all().await, run_scenarios().await) }));
        })
        .unwrap();
    let (rows, scenario_problems) = match rx.recv_timeout(Duration::from_secs(240)) {
        Ok(done) => done,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("o cenário passou de 240 s"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("a thread do cenário morreu"),
    };
    let table = describe(&rows);

    // falha no meio com árvore funda, e link ou arquivo no lugar de pasta (cenários à parte)
    assert!(
        scenario_problems.is_empty(),
        "cenários de falha no meio e de link ou arquivo no caminho: {scenario_problems:#?}"
    );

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

    // o desfecho esperado: restaura os dois arquivos e os lê por descida em todos os casos,
    // inclusive nas raízes de 4096 e 4200 bytes
    let wrong: Vec<&String> = rows
        .iter()
        .zip(&table)
        .filter(|(r, _)| !r.outcome_is_as_expected())
        .map(|(_, line)| line)
        .collect();
    assert!(
        wrong.is_empty(),
        "P-45 (3): `restore` tem de restaurar `top` e `f` (2 arquivos) e lê-los por descida, \
         qualquer que seja o comprimento do caminho absoluto do ARQUIVO ou da RAIZ (até 4200 \
         bytes). Não use #[ignore]. \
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
