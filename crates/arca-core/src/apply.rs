//! Operações de disco do `Engine::apply` (Fase 2a, PR 3): conferir, preparar, trocar e
//! desfazer. Tudo aqui é bloqueante e roda fora do executor; quem orquestra é o engine.
//!
//! Três fases, tudo ou nada:
//! 1. `plan`: confere, sem escrever, que cada arquivo do diff ainda está como o estado de
//!    origem diz (e que nenhum caminho passa por symlink);
//! 2. `stage`: grava o conteúdo novo ao lado do destino (`.arca-new-<n>`), criando as pastas;
//! 3. `commit`: move o original para o lado (`.arca-old-<n>`), relê-o para provar que era o
//!    esperado, relê o novo (`.arca-new-<n>`) para provar que ainda é o do manifest e o põe no
//!    lugar. Qualquer falha desfaz o diário (`Undo`) ao contrário.

use crate::dirfd::{remove_dir_beneath, remove_root_dir, Folder, FolderLock, OpenError};
use crate::disk::create_private_dir;
use crate::engine::EngineError;
use crate::journal::{keep, remove_if_ours, Slot};
use crate::manifest::{FileEntry, Hash32};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(all(test, unix))]
thread_local! {
    static HASH_PRE_OPEN_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
pub(crate) fn run_hash_pre_open_hook() {
    HASH_PRE_OPEN_HOOK.with(|cell| {
        if let Some(hook) = cell.borrow_mut().as_mut() {
            hook();
        }
    });
}

#[cfg(all(test, unix))]
pub(crate) struct HashPreOpenHookGuard;

#[cfg(all(test, unix))]
impl Drop for HashPreOpenHookGuard {
    fn drop(&mut self) {
        HASH_PRE_OPEN_HOOK.with(|cell| *cell.borrow_mut() = None);
    }
}

/// Roda `hook` antes de `sha_in_limited` chamar `Folder::sha256_limited` (antes, portanto, do
/// `open`/`fstat` do nome): os testes do P-41 simulam a troca do nome por link ou um arquivo
/// maior entre a listagem/conferência do chamador e a abertura pelo descritor. A janela depois
/// do `fstat` e antes da leitura tem o gancho próprio em `dirfd::probe::set_hash_read_hook`.
#[cfg(all(test, unix))]
#[must_use]
pub(crate) fn install_hash_pre_open_hook(hook: impl FnMut() + 'static) -> HashPreOpenHookGuard {
    HASH_PRE_OPEN_HOOK.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
    HashPreOpenHookGuard
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Create,
    Update,
    Remove,
}

/// Uma diferença entre o estado de origem e o de destino, ainda sem olhar o disco.
pub(crate) struct Item {
    pub kind: Kind,
    pub root: PathBuf,
    pub dest: PathBuf,
    pub from: Option<FileEntry>,
    pub to: Option<FileEntry>,
}

/// Uma operação que passou na conferência e vai ser executada.
#[derive(Clone)]
pub(crate) struct Planned {
    pub n: usize,
    pub kind: Kind,
    pub root: PathBuf,
    pub dest: PathBuf,
    /// `sha256` que o arquivo tem de ter no disco antes de ser trocado ou removido.
    pub from_sha: Option<Hash32>,
    pub to: Option<FileEntry>,
}

/// O que desfazer, em ordem de criação; o desfazer percorre ao contrário. Cada passo leva a
/// `root` da classe: o desfazer reabre a pasta-pai descendo dela, sem seguir link (P-29 item 1).
pub(crate) enum Undo {
    /// Um temporário da arca (`.arca-new-<n>`): sai seja qual for o conteúdo.
    RemoveFile {
        root: PathBuf,
        path: PathBuf,
    },
    /// Um destino que o `commit` ou o `restore` pôs no nome da pessoa: só sai se ainda tem o
    /// conteúdo posto (P-59). **Limite:** quem já o tinha aberto para escrita e grava depois da
    /// última conferência escreve no arquivo que vai ser apagado.
    RemovePlaced {
        root: PathBuf,
        path: PathBuf,
        sha: Hash32,
        size: u64,
    },
    RemoveDir {
        root: PathBuf,
        path: PathBuf,
    },
    RenameBack {
        root: PathBuf,
        aside: PathBuf,
        orig: PathBuf,
    },
}

fn io_error(e: io::Error) -> EngineError {
    EngineError::Io(e.kind())
}

fn parent_of(path: &Path) -> Result<&Path, EngineError> {
    path.parent()
        .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))
}

pub(crate) fn new_name(n: usize) -> String {
    format!(".arca-new-{n}")
}

pub(crate) fn old_name(n: usize) -> String {
    format!(".arca-old-{n}")
}

/// Como `sha_in`, para quem precisa do teto de bytes conferido no descritor aberto (P-41):
/// `None` se `name` não existe em `folder`; `LocalChanges` se é link, pasta, FIFO ou arquivo
/// maior que `max` (ou que cresce depois da conferência); senão o `sha256` do conteúdo. Fora do
/// Unix a troca por link entre a conferência e a abertura não é barrada (`sha256_limited`).
pub(crate) fn sha_in_limited(
    folder: &Folder,
    name: &str,
    max: u64,
) -> Result<Option<Hash32>, EngineError> {
    #[cfg(all(test, unix))]
    run_hash_pre_open_hook();
    match folder.sha256_limited(name, max) {
        Ok(sha) => Ok(Some(sha)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Err(EngineError::LocalChanges),
        Err(e) => Err(EngineError::Io(e.kind())),
    }
}

/// Trava as raízes que existem (P-33 item 7), em ordem de caminho e sem repetição, sem esperar.
/// Uma raiz que não existe é pulada (o `apply` a trava depois de criá-la). Se alguma já está
/// travada por outra operação, as que foram pegas são soltas e o resultado é `Busy`. A trava vale
/// enquanto as guardas devolvidas existirem.
pub(crate) fn lock_roots(roots: &[PathBuf]) -> Result<Vec<FolderLock>, EngineError> {
    let mut sorted: Vec<&PathBuf> = roots.iter().collect();
    sorted.sort();
    sorted.dedup();
    let mut locks = Vec::new();
    for root in sorted {
        let folder = match Folder::open_beneath(root, Path::new("")) {
            Ok(folder) => folder,
            Err(OpenError::NotAFolder) => return Err(EngineError::LocalChanges),
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotADirectory => {
                return Err(EngineError::LocalChanges)
            }
            Err(OpenError::Io(e)) => return Err(io_error(e)),
        };
        match folder.lock() {
            Ok(lock) => locks.push(lock),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(EngineError::Busy),
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok(locks)
}

/// Abre a pasta-pai de `dest` descendo de `root` sem seguir link (P-29 item 1): quem confere e
/// quem age usam o mesmo `Folder`, então uma troca por link entre os dois não muda onde se age.
/// `None` se a raiz ou uma pasta do caminho não existe (nada abaixo existe); `LocalChanges` se
/// um componente é link ou não é pasta.
pub(crate) fn open_parent(root: &Path, dest: &Path) -> Result<Option<Folder>, EngineError> {
    let relative = dest
        .strip_prefix(root)
        .map_err(|_| EngineError::Io(io::ErrorKind::InvalidInput))?;
    let parent = relative
        .parent()
        .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))?;
    match Folder::open_beneath(root, parent) {
        Ok(folder) => Ok(Some(folder)),
        Err(OpenError::NotAFolder) => Err(EngineError::LocalChanges),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        // a raiz existe mas não é pasta
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotADirectory => {
            Err(EngineError::LocalChanges)
        }
        Err(OpenError::Io(e)) => Err(io_error(e)),
    }
}

/// O nome do arquivo de `dest` (vem de um `path` do manifest já validado, que é texto UTF-8).
pub(crate) fn name_of(dest: &Path) -> Result<&str, EngineError> {
    dest.file_name()
        .and_then(|n| n.to_str())
        .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))
}

/// Como `sha_in_limited`, sem teto de bytes (o `apply` compara com o hash do manifest): `None`
/// se `name` não existe em `folder`; `LocalChanges` se é link ou algo que não é arquivo regular.
pub(crate) fn sha_in(folder: &Folder, name: &str) -> Result<Option<Hash32>, EngineError> {
    match folder.sha256(name) {
        Ok(sha) => Ok(Some(sha)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Err(EngineError::LocalChanges),
        Err(e) => Err(io_error(e)),
    }
}

/// `Ok` se `name` não existe em `folder` (nem como link); senão `AlreadyExists`.
pub(crate) fn absent_in(folder: &Folder, name: &str) -> Result<(), EngineError> {
    match folder.stat(name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(EngineError::Io(io::ErrorKind::AlreadyExists)),
        Err(e) => Err(io_error(e)),
    }
}

/// Fase 1: confere o disco contra o estado de origem, sem escrever. Devolve o que executar e
/// quantas entradas já estavam no estado de destino (idempotência).
pub(crate) fn plan(items: Vec<Item>) -> Result<(Vec<Planned>, usize), EngineError> {
    let mut planned = Vec::new();
    let mut unchanged = 0;
    for item in items {
        let current = match open_parent(&item.root, &item.dest)? {
            Some(folder) => sha_in(&folder, name_of(&item.dest)?)?,
            None => None,
        };
        let from_sha = item.from.as_ref().map(|f| f.sha256);
        let to_sha = item.to.as_ref().map(|t| t.sha256);
        let run = match (item.kind, current) {
            (Kind::Create, None) => true,
            (Kind::Create, Some(sha)) if Some(sha) == to_sha => false,
            (Kind::Update, Some(sha)) if Some(sha) == from_sha => true,
            (Kind::Update, Some(sha)) if Some(sha) == to_sha => false,
            (Kind::Remove, None) => false,
            (Kind::Remove, Some(sha)) if Some(sha) == from_sha => true,
            _ => return Err(EngineError::LocalChanges),
        };
        if run {
            planned.push(Planned {
                n: planned.len(),
                kind: item.kind,
                root: item.root,
                dest: item.dest,
                from_sha,
                to: item.to,
            });
        } else {
            unchanged += 1;
        }
    }
    Ok((planned, unchanged))
}

/// Fase 2: cria as pastas que faltam (uma a uma, no diário) e grava o conteúdo novo ao lado
/// do destino. Em caso de erro quem chama desfaz o diário.
pub(crate) fn stage(
    log: &mut Vec<Undo>,
    planned: &Planned,
    plain: &[u8],
) -> Result<(), EngineError> {
    // o caminho era seguro no `plan`, mas depois vieram o download e a decifragem dos blobs
    let relative = planned
        .dest
        .strip_prefix(&planned.root)
        .map_err(|_| EngineError::Io(io::ErrorKind::InvalidInput))?;
    let parent_relative = relative
        .parent()
        .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))?;
    // a raiz que falta (e as de cima dela) é escolha de quem chama: criada por caminho, no diário
    let mut missing = Vec::new();
    let mut dir = Some(planned.root.as_path());
    while let Some(d) = dir {
        if fs::symlink_metadata(d).is_ok() {
            break;
        }
        missing.push(d.to_path_buf());
        dir = d.parent();
    }
    for d in missing.into_iter().rev() {
        create_private_dir(&d).map_err(io_error)?;
        log.push(Undo::RemoveDir {
            root: planned.root.clone(),
            path: d,
        });
    }
    // as pastas de dentro da raiz são criadas descendo sem seguir link; cada uma entra no diário
    // mesmo que uma seguinte falhe
    let mut created = Vec::new();
    let folder = Folder::create_beneath(&planned.root, parent_relative, &mut created);
    for path in created {
        log.push(Undo::RemoveDir {
            root: planned.root.clone(),
            path,
        });
    }
    let folder = match folder {
        Ok(folder) => folder,
        Err(OpenError::NotAFolder) => return Err(EngineError::LocalChanges),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotADirectory => {
            return Err(EngineError::LocalChanges)
        }
        Err(OpenError::Io(e)) => return Err(io_error(e)),
    };
    let tmp = new_name(planned.n);
    absent_in(&folder, &tmp)?;
    folder.write_atomic(&tmp, plain).map_err(io_error)?;
    log.push(Undo::RemoveFile {
        root: planned.root.clone(),
        path: parent_of(&planned.dest)?.join(tmp),
    });
    Ok(())
}

/// As pastas sob `root` que o `apply` vai ter de criar e que **não existem agora** (P-33 item 4),
/// com `/`, o pai antes do filho, sem repetição. Desce sem seguir link e para no primeiro
/// componente que existe como pasta; link ou arquivo no caminho não entra (o `stage` recusa).
pub(crate) fn missing_dirs(root: &Path, planned: &[Planned]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    // um `Vec::contains` por pasta era quadrático numa restauração de dezenas de milhares de
    // arquivos (P-33 item 8)
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for p in planned.iter().filter(|p| p.root == root) {
        if !matches!(p.kind, Kind::Create | Kind::Update) {
            continue;
        }
        let Some(parent) = p.dest.strip_prefix(root).ok().and_then(Path::parent) else {
            continue;
        };
        let mut walk = std::path::PathBuf::new();
        for part in parent.components() {
            walk.push(part);
            match Folder::open_beneath(root, &walk) {
                Ok(_) => {}
                Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                    let text: Vec<_> = walk.iter().map(|c| c.to_string_lossy()).collect();
                    let text = text.join("/");
                    if seen.insert(text.clone()) {
                        found.push(text);
                    }
                }
                Err(_) => break,
            }
        }
    }
    found
}

/// Põe `tmp` em `name` sem sobrescrever: `link` falha se `name` apareceu no meio-tempo.
fn place(folder: &Folder, tmp: &str, name: &str) -> Result<(), EngineError> {
    match folder.link(tmp, name) {
        Ok(()) => {
            let _ = folder.unlink(tmp);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(EngineError::LocalChanges),
        // sistema de arquivos sem hard link: confere e renomeia
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
            absent_in(folder, name).map_err(|_| EngineError::LocalChanges)?;
            folder.rename(tmp, name).map_err(io_error)
        }
        Err(e) => Err(io_error(e)),
    }
}

/// Fase 3: troca. O original vai para `.arca-old-<n>` (nunca é apagado de cara) e é relido
/// para provar que era o esperado; o novo também é relido (contra o `sha256` de `to`) e entra no
/// lugar. Em caso de erro quem chama desfaz.
pub(crate) fn commit(log: &mut Vec<Undo>, planned: &[Planned]) -> Result<(), EngineError> {
    for p in planned {
        let parent = parent_of(&p.dest)?;
        let name = name_of(&p.dest)?;
        // a pasta é aberta uma vez por arquivo, sem seguir link, e conferir, mover e pôr no lugar
        // agem nela (P-29 item 1)
        let folder =
            open_parent(&p.root, &p.dest)?.ok_or(EngineError::Io(io::ErrorKind::NotFound))?;
        if matches!(p.kind, Kind::Update | Kind::Remove) {
            let aside = old_name(p.n);
            absent_in(&folder, &aside)?;
            folder.rename(name, &aside).map_err(io_error)?;
            log.push(Undo::RenameBack {
                root: p.root.clone(),
                aside: parent.join(&aside),
                orig: p.dest.clone(),
            });
            // segunda conferência: uma edição entre o `plan` e agora é detectada aqui
            if sha_in(&folder, &aside)? != p.from_sha {
                return Err(EngineError::LocalChanges);
            }
        }
        if matches!(p.kind, Kind::Create | Kind::Update) {
            let tmp = new_name(p.n);
            // o mesmo para o novo: o `.arca-new-<n>` foi gravado no `stage`, e quem o trocou ou
            // apagou desde então não pode fazer entrar conteúdo que não é o do manifest. Um `link`
            // ou `rename` logo depois ainda deixa uma janela de leitura-e-troca, não fechada: quem
            // retém um fd aberto para escrita no `.arca-new-<n>` ainda grava no destino depois do
            // `link`, porque o hard link compartilha o inode.
            if sha_in(&folder, &tmp)? != p.to.as_ref().map(|t| t.sha256) {
                return Err(EngineError::LocalChanges);
            }
            place(&folder, &tmp, name)?;
            if let Some(to) = &p.to {
                log.push(Undo::RemovePlaced {
                    root: p.root.clone(),
                    path: p.dest.clone(),
                    sha: to.sha256,
                    size: to.size,
                });
            }
        }
    }
    // o marcador `committed` só pode ser gravado depois que todas as trocas estiverem duráveis:
    // `fsync` de cada pasta mexida (P-33 item 3); se falhar, quem chama desfaz
    sync_parents(planned)
}

/// `fsync` de cada pasta-pai distinta dos destinos, sem seguir link. Pasta que sumiu é erro.
fn sync_parents(planned: &[Planned]) -> Result<(), EngineError> {
    let mut seen = std::collections::HashSet::new();
    for p in planned {
        if !seen.insert(parent_of(&p.dest)?.to_path_buf()) {
            continue;
        }
        let folder =
            open_parent(&p.root, &p.dest)?.ok_or(EngineError::Io(io::ErrorKind::NotFound))?;
        folder.sync().map_err(io_error)?;
    }
    Ok(())
}

/// Depois do sucesso: apaga os originais postos de lado e as pastas que as remoções
/// esvaziaram (nunca a raiz). O commit já valeu; devolve `false` se algum original de lado não
/// pôde ser apagado, ou se a pasta de um `Update`/`Remove` não pôde ser aberta e não dá para saber
/// (P-44), para quem chama manter o diário e deixar o `recover` terminar. `NotFound` e pasta que
/// sumiu contam como limpo; `Create` não tem original de lado e nunca marca sujo.
pub(crate) fn finish(planned: &[Planned]) -> bool {
    let mut clean = true;
    for p in planned {
        let folder = match open_parent(&p.root, &p.dest) {
            Ok(Some(folder)) => folder,
            // a pasta sumiu: o original de lado foi junto
            Ok(None) => continue,
            // não deu para abrir (link trocado, erro): num `Update`/`Remove` não dá para saber se
            // o original saiu; um `Create` não tem original de lado, então não há o que limpar
            Err(_) => {
                clean &= p.kind == Kind::Create;
                continue;
            }
        };
        if matches!(p.kind, Kind::Update | Kind::Remove) {
            match folder.unlink(&old_name(p.n)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => clean = false,
            }
        }
        if p.kind == Kind::Remove {
            remove_emptied_folders(&p.root, &p.dest);
        }
    }
    // para o `.arca-old-<n>` apagado não reaparecer depois de uma queda e travar o próximo
    // `apply` (P-33 item 3); melhor esforço, o commit já valeu
    let _ = sync_parents(planned);
    clean
}

/// Remove as pastas que a remoção de `dest` esvaziou, de baixo para cima, nunca a raiz. Cada uma
/// é removida pela pasta-pai aberta sem seguir link, não por caminho.
pub(crate) fn remove_emptied_folders(root: &Path, dest: &Path) {
    let Ok(relative) = dest.strip_prefix(root) else {
        return;
    };
    let mut folder = relative.parent();
    while let Some(rel) = folder {
        let (Some(parent), Some(name)) = (rel.parent(), rel.file_name().and_then(|n| n.to_str()))
        else {
            break; // chegou na raiz
        };
        let removed = Folder::open_beneath(root, parent)
            .ok()
            .is_some_and(|parent_folder| parent_folder.rmdir(name).is_ok());
        if !removed {
            break;
        }
        folder = Some(parent);
    }
}

/// Nomes que o `apply` usa para temporários (`.arca-new-<n>`, `.arca-old-<n>`) e que o
/// `write_atomic` usa (`.tmp-<16 hex>`), mais o diário e o original que a recuperação não pôde
/// devolver. Não entram no snapshot e não podem ser destino. É pública para quem valida a pasta de
/// uma classe por conta própria (o Warden com os logins) não recusar os arquivos de trabalho do arca.
pub fn is_reserved_name(name: &str) -> bool {
    if name == crate::journal::JOURNAL_NAME {
        return true;
    }
    // original que a recuperação não pôde devolver (`.arca-kept-<16 hex>`)
    if let Some(hex) = name.strip_prefix(".arca-kept-") {
        return hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    }
    if let Some(n) = name
        .strip_prefix(".arca-new-")
        .or_else(|| name.strip_prefix(".arca-old-"))
    {
        return !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    }
    is_temp_name(name)
}

/// Nome de temporário do `write_atomic`: `.tmp-` seguido de 16 hex minúsculos (8 bytes
/// aleatórios). Reservado para o snapshot e o `apply`; é o que `recover` varre para apagar
/// sobras de uma gravação interrompida (P-44 5, P-25).
pub(crate) fn is_temp_name(name: &str) -> bool {
    let Some(hex) = name.strip_prefix(".tmp-") else {
        return false;
    };
    hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Remove a pasta vazia `path`, criada pelo `apply` ou pelo `restore`, sem seguir link em
/// nenhum componente de `created` no Unix (fora dele `remove_dir_beneath` remove por caminho,
/// como antes): sobe por todos os ancestrais de `path` que também estão em `created` (inclusive
/// com buraco na corrente, ex.: corrida entre `mkdirat` e o próximo componente; nunca `/`) e
/// abre o primeiro ancestral fora dela (a base, que pode ter link no caminho, escolhido por quem
/// configurou a raiz); o resto desce com `remove_dir_beneath`, com `O_NOFOLLOW` em todos os
/// componentes do relativo, ou com `remove_root_dir` quando não há ancestral criado acima (P-45:
/// um ancestral trocado por link faz a pasta ficar, não apaga fora). Erros são ignorados: pasta
/// que a pessoa encheu, sumiu ou trocaram por link continua onde está. Limites: a comparação é
/// lexical, então alias de symlink do mesmo ancestral (`/link`→`/real`) não são reconhecidos; no
/// `apply` grafias misturadas (absoluto contra relativo, `./`) também não (o `restore` grava
/// `created` em caminho absoluto); nos demais Unix `remove_root_dir` remove por caminho.
pub(crate) fn remove_created_dir(path: &Path, created: &[PathBuf]) {
    if path.as_os_str().is_empty() {
        return;
    }
    let mut top = path;
    let mut ancestor = path.parent();
    while let Some(parent) = ancestor.filter(|p| !p.as_os_str().is_empty() && *p != Path::new("/"))
    {
        if created.iter().any(|c| c.as_path() == parent) {
            top = parent;
        }
        ancestor = parent.parent();
    }
    if top == path && path.file_name().is_some() {
        let _ = remove_root_dir(path);
        return;
    }
    let Some(base) = top.parent() else { return };
    let relative = if base.as_os_str().is_empty() {
        path
    } else {
        match path.strip_prefix(base) {
            Ok(relative) => relative,
            Err(_) => return,
        }
    };
    let base = if base.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base
    };
    let _ = remove_dir_beneath(base, relative);
}

/// Tira um destino que a arca pôs, **só se ainda é o que ela pôs** (P-59). A primeira
/// conferência deixa a edição onde está; a remoção move antes e confere de novo
/// (`remove_if_ours`). O nome de manobra é `.arca-kept-<16 hex do que foi posto>` (se já existe,
/// aleatório): nenhum passo do desfazer nem do `recover` o apaga, ao contrário do
/// `.arca-new-<n>`, e uma sobra de queda com o conteúdo da arca é apagável por `clear_kept`.
fn remove_placed(folder: &Folder, path: &Path, sha: Hash32, size: u64, kept: &mut Vec<PathBuf>) {
    let (Ok(name), Some(dir)) = (name_of(path), path.parent()) else {
        return;
    };
    if !matches!(sha_in_limited(folder, name, size), Ok(Some(now)) if now == sha) {
        return;
    }
    let mut scratch = format!(".arca-kept-{}", &sha.to_string()[..16]);
    if absent_in(folder, &scratch).is_err() {
        let mut random = [0u8; 8];
        if getrandom::fill(&mut random).is_err() {
            return;
        }
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        scratch = format!(".arca-kept-{suffix}");
    }
    // o erro é ignorado: o que não pôde sair ou voltar fica, e o que foi guardado está em `kept`
    let _ = remove_if_ours(
        &Slot { folder, dir },
        name,
        if scratch.is_empty() {
            &scratch
        } else {
            ".arca-new-0"
        },
        Some(sha),
        kept,
        None,
    );
}

/// Desfaz o diário ao contrário, sem parar em erro. Um destino editado depois de posto não é
/// apagado: fica no nome dele, ou, se a edição entrou durante a remoção e o disco recusa `link`,
/// num `.arca-kept-*`. Um original que não pôde voltar **nunca sobrescreve nada**: com o nome
/// ocupado, é guardado como `.arca-kept-<hash>` (não trava o próximo `apply`); senão, ou onde
/// não há `link`, fica como `.arca-old-<n>`. O caminho dele é devolvido.
pub(crate) fn undo_all(log: Vec<Undo>) -> Vec<PathBuf> {
    undo_all_with(log, &|root| Folder::open_beneath(root, Path::new("")).ok())
}

/// Como `undo_all`, mas cada raiz é reaberta pelo `Folder` que `open_root` devolver: o
/// `restore` passa o descritor aberto e travado antes de gravar (P-45/C1), então trocar um
/// ancestral criado por link não redireciona o desfazer. `None` em erro: os passos daquela
/// raiz ficam onde estão, como quando `open_parent` falhava.
pub(crate) fn undo_all_with(
    log: Vec<Undo>,
    open_root: &dyn Fn(&Path) -> Option<Folder>,
) -> Vec<PathBuf> {
    let mut kept = Vec::new();
    // as pastas criadas que o log conhece: a descida da raiz e dos ancestrais do `stage` para
    // no primeiro ancestral fora deste conjunto (P-45); as de dentro da raiz não entram (têm o
    // ramo próprio abaixo e são muitas)
    let created: Vec<PathBuf> = log
        .iter()
        .filter_map(|step| match step {
            Undo::RemoveDir { root, path } if path == root || !path.starts_with(root) => {
                Some(path.clone())
            }
            _ => None,
        })
        .collect();
    for step in log.into_iter().rev() {
        match step {
            Undo::RemoveFile { root, path } => {
                if let Some(root_folder) = open_root(&root) {
                    if let (Ok(Some(folder)), Ok(name)) =
                        (open_parent_in(&root_folder, &root, &path), name_of(&path))
                    {
                        let _ = folder.unlink(name);
                    }
                }
            }
            Undo::RemovePlaced {
                root,
                path,
                sha,
                size,
            } => {
                if let Some(root_folder) = open_root(&root) {
                    if let Ok(Some(folder)) = open_parent_in(&root_folder, &root, &path) {
                        remove_placed(&folder, &path, sha, size, &mut kept);
                    }
                }
            }
            Undo::RemoveDir { root, path } => {
                // uma pasta de dentro da raiz sai pela pasta-pai aberta sem seguir link; se ela
                // não abre, a pasta fica (não cai no caminho absoluto, que seguiria o link). A
                // raiz (que `open_parent` recusa) e as de cima, criadas por `stage`, saem por
                // `remove_created_dir` (`path` é montado a partir de `root` por
                // `stage`/`place_into`).
                if path != root && path.starts_with(&root) {
                    if let Some(root_folder) = open_root(&root) {
                        if let (Ok(Some(folder)), Ok(name)) =
                            (open_parent_in(&root_folder, &root, &path), name_of(&path))
                        {
                            let _ = folder.rmdir(name);
                        }
                    }
                } else {
                    remove_created_dir(&path, &created);
                }
            }
            Undo::RenameBack { root, aside, orig } => {
                // `link` falha se `orig` existe; `rename` o sobrescreveria. Se a pasta não abre
                // sem link, o original fica de lado e é devolvido em `kept`.
                let mut set_aside = false;
                let restored = match open_root(&root) {
                    Some(root_folder) => {
                        match (
                            open_parent_in(&root_folder, &root, &orig),
                            name_of(&aside),
                            name_of(&orig),
                        ) {
                            (Ok(Some(folder)), Ok(aside_name), Ok(orig_name)) => {
                                let back = match folder.link(aside_name, orig_name) {
                                    Ok(()) => {
                                        let _ = folder.unlink(aside_name);
                                        true
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                                        absent_in(&folder, orig_name).is_ok()
                                            && folder.rename(aside_name, orig_name).is_ok()
                                    }
                                    Err(_) => false,
                                };
                                // o nome está ocupado: sai do `.arca-old-<n>`, que o próximo
                                // `apply` precisa livre
                                if !back && folder.stat(orig_name).is_ok() {
                                    if let Some(dir) = aside.parent() {
                                        let slot = Slot {
                                            folder: &folder,
                                            dir,
                                        };
                                        // sem diário, `keep` não falha: anota em `kept`
                                        set_aside =
                                            keep(&slot, aside_name, &mut kept, None).is_ok();
                                    }
                                }
                                back
                            }
                            _ => false,
                        }
                    }
                    None => false,
                };
                if !restored && !set_aside {
                    kept.push(aside);
                }
            }
        }
    }
    kept
}

/// Como `open_parent`, mas relativo ao `Folder` já aberto da raiz (sem reabrir o caminho da
/// raiz, que poderia ter um ancestral criado trocado por link).
fn open_parent_in(
    root_folder: &Folder,
    root: &Path,
    dest: &Path,
) -> Result<Option<Folder>, EngineError> {
    let relative = dest
        .strip_prefix(root)
        .map_err(|_| EngineError::Io(io::ErrorKind::InvalidInput))?;
    let parent = relative
        .parent()
        .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))?;
    match root_folder.open_relative(parent) {
        Ok(folder) => Ok(Some(folder)),
        Err(OpenError::NotAFolder) => Err(EngineError::LocalChanges),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotADirectory => {
            Err(EngineError::LocalChanges)
        }
        Err(OpenError::Io(e)) => Err(io_error(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Class;
    use crate::testutil::TempDir;
    use sha2::{Digest, Sha256};

    fn sha(data: &[u8]) -> Hash32 {
        Hash32(Sha256::digest(data).into())
    }

    #[cfg(unix)]
    #[test]
    fn sha_in_limited_refuses_over_cap_link_and_growth() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::write(tmp.path().join("ok"), b"abc").unwrap();
        fs::write(tmp.path().join("grande"), b"abcd").unwrap();
        fs::write(outside.path().join("alvo"), b"abc").unwrap();
        std::os::unix::fs::symlink(outside.path().join("alvo"), tmp.path().join("link")).unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        assert_eq!(sha_in_limited(&folder, "ok", 3).unwrap(), Some(sha(b"abc")));
        for name in ["grande", "link"] {
            assert_eq!(
                sha_in_limited(&folder, name, 3),
                Err(EngineError::LocalChanges),
                "{name}"
            );
        }
        // crescimento antes do open/fstat (o chamador listou/conferiu o tamanho antigo)
        {
            fs::write(tmp.path().join("cresce"), b"abc").unwrap();
            let hook_path = tmp.path().join("cresce");
            let _hook = install_hash_pre_open_hook(move || {
                append_byte(&hook_path);
            });
            assert_eq!(
                sha_in_limited(&folder, "cresce", 3),
                Err(EngineError::LocalChanges)
            );
        }
        // crescimento depois do fstat e antes da leitura (gancho dentro de `sha256_limited`):
        // prova o teto do `hash_reader_limited` usado por `sha_in_limited`
        {
            fs::write(tmp.path().join("cresce_no_open"), b"abc").unwrap();
            let hook_path = tmp.path().join("cresce_no_open");
            let hook: Box<dyn FnMut()> = Box::new(move || append_byte(&hook_path));
            crate::dirfd::probe::set_hash_read_hook(Some(hook));
            let result = sha_in_limited(&folder, "cresce_no_open", 3);
            crate::dirfd::probe::set_hash_read_hook(None);
            assert_eq!(result, Err(EngineError::LocalChanges));
        }
    }

    fn append_byte(path: &Path) {
        let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
        std::io::Write::write_all(&mut file, b"d").unwrap();
    }

    fn planned(kind: Kind, root: &Path, name: &str, from: Option<&[u8]>) -> Planned {
        Planned {
            n: 0,
            kind,
            root: root.to_path_buf(),
            dest: root.join(name),
            from_sha: from.map(sha),
            to: None,
        }
    }

    /// Como `planned`, com a entrada de destino do manifest (`to`) para o conteúdo `data`: é o
    /// que o `plan` de verdade guarda num `Create` ou `Update`, e o que o `stage` grava.
    fn planned_to(
        kind: Kind,
        root: &Path,
        name: &str,
        from: Option<&[u8]>,
        data: &[u8],
    ) -> Planned {
        let mut p = planned(kind, root, name, from);
        p.to = Some(FileEntry {
            path: name.to_string(),
            class: Class::Vault,
            blob: Hash32([0u8; 32]),
            size: data.len() as u64,
            sha256: sha(data),
        });
        p
    }

    /// P-33 item 4: só entram as pastas que faltam agora, pai antes do filho, sem repetição; uma
    /// que já existe nunca é listada (a recuperação poderia apagá-la se estivesse vazia).
    #[test]
    fn missing_dirs_lists_only_what_does_not_exist_parent_first() {
        let dir = TempDir::new();
        let root = dir.path();
        fs::create_dir_all(root.join("a")).unwrap();
        let all = [
            planned(Kind::Create, root, "a/b/c/x.md", None),
            planned(Kind::Create, root, "a/b/y.md", None),
            planned(Kind::Create, root, "z/w.md", None),
            planned(Kind::Create, root, "a/raiz-existe.md", None),
            // remoção não cria pasta
            planned(Kind::Remove, root, "r/s/t.md", Some(b"x")),
        ];
        assert_eq!(missing_dirs(root, &all), vec!["a/b", "a/b/c", "z"]);
    }

    #[test]
    fn missing_dirs_does_not_follow_a_link() {
        let dir = TempDir::new();
        let outside = TempDir::new();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let all = [planned(Kind::Create, dir.path(), "link/novo/x.md", None)];
        assert!(missing_dirs(dir.path(), &all).is_empty());
    }

    /// P-33 item 3: o `commit` só devolve Ok depois de sincronizar cada pasta mexida, uma vez por
    /// pasta (o marcador `committed` é gravado em seguida). Queda de energia não é testável; que
    /// a chamada existe e é por pasta distinta, sim.
    #[test]
    fn commit_syncs_each_touched_folder_once_before_returning() {
        let dir = TempDir::new();
        let root = dir.path();
        let mut log = Vec::new();
        let mut all = Vec::new();
        for (n, name) in ["a.md", "sub/b.md", "sub/c.md"].into_iter().enumerate() {
            let mut p = planned_to(Kind::Create, root, name, None, b"novo");
            p.n = n;
            stage(&mut log, &p, b"novo").unwrap();
            all.push(p);
        }
        let before = crate::dirfd::probe::syncs();
        commit(&mut log, &all).unwrap();
        // a raiz e `sub`: duas pastas, três arquivos
        assert_eq!(crate::dirfd::probe::syncs() - before, 2);
        assert_eq!(fs::read(root.join("sub/c.md")).unwrap(), b"novo");
    }

    /// A segunda conferência: o arquivo foi editado **depois** do `plan` e **antes** do
    /// `commit`. O commit percebe ao reler o original que moveu, recusa, e o desfazer devolve
    /// a edição ao lugar sem deixar sobras.
    #[test]
    fn an_edit_between_plan_and_commit_is_detected_and_undone() {
        for kind in [Kind::Update, Kind::Remove] {
            let dir = TempDir::new();
            let root = dir.path();
            fs::write(root.join("a.md"), b"original").unwrap();
            let p = if kind == Kind::Update {
                planned_to(kind, root, "a.md", Some(b"original"), b"novo")
            } else {
                planned(kind, root, "a.md", Some(b"original"))
            };

            // o que o `plan` viu era "original"; agora a pessoa editou
            fs::write(root.join("a.md"), b"editado agora").unwrap();

            let mut log = Vec::new();
            if kind == Kind::Update {
                stage(&mut log, &p, b"novo").unwrap();
            }
            let result = commit(&mut log, std::slice::from_ref(&p));
            assert_eq!(result, Err(EngineError::LocalChanges), "{kind:?}");
            undo_all(log);

            assert_eq!(fs::read(root.join("a.md")).unwrap(), b"editado agora");
            let names: Vec<_> = fs::read_dir(root)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names.len(), 1, "sobras: {names:?}");
        }
    }

    /// Sem edição nenhuma, o mesmo caminho dá certo (o teste acima não passa por acaso).
    #[test]
    fn the_same_path_succeeds_when_nothing_was_edited() {
        let dir = TempDir::new();
        let root = dir.path();
        fs::write(root.join("a.md"), b"original").unwrap();
        let p = planned_to(Kind::Update, root, "a.md", Some(b"original"), b"novo");
        let mut log = Vec::new();
        stage(&mut log, &p, b"novo").unwrap();
        commit(&mut log, std::slice::from_ref(&p)).unwrap();
        assert!(finish(std::slice::from_ref(&p)), "nada falhou");
        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"novo");
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    /// P-44: depois do commit, a pasta-pai virou um link. Num `Create` não há original de lado a
    /// limpar, então `finish` continua dizendo que limpou (senão o diário ficaria retido, e o
    /// `recover` falharia com o mesmo link, travando o sync por nada).
    #[cfg(unix)]
    #[test]
    fn finish_ignores_a_create_whose_folder_became_a_link() {
        let dir = TempDir::new();
        let root = dir.path();
        fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("sub")).unwrap();
        let p = planned(Kind::Create, root, "sub/x.md", None);
        assert!(
            finish(std::slice::from_ref(&p)),
            "Create não tem o que limpar"
        );
    }

    /// P-44: o mesmo link num `Update` não deixa saber se o original de lado saiu: `finish`
    /// avisa (o diário fica e o `recover` recusa até a pessoa consertar a pasta).
    #[cfg(unix)]
    #[test]
    fn finish_reports_an_update_whose_folder_became_a_link() {
        let dir = TempDir::new();
        let root = dir.path();
        fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("sub")).unwrap();
        let p = planned(Kind::Update, root, "sub/a.md", Some(b"x"));
        assert!(!finish(std::slice::from_ref(&p)), "não dá para saber");
    }

    /// P-44: um original de lado que já não existe (outro `recover`, a pessoa) não é falha.
    #[test]
    fn finish_treats_an_old_file_that_is_already_gone_as_clean() {
        let dir = TempDir::new();
        let root = dir.path();
        fs::write(root.join("a.md"), b"original").unwrap();
        let p = planned_to(Kind::Update, root, "a.md", Some(b"original"), b"novo");
        let mut log = Vec::new();
        stage(&mut log, &p, b"novo").unwrap();
        commit(&mut log, std::slice::from_ref(&p)).unwrap();
        fs::remove_file(root.join(".arca-old-0")).unwrap();
        assert!(finish(std::slice::from_ref(&p)), "NotFound não é falha");
        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"novo");
    }

    /// P-44: se o `unlink` do original de lado falha depois do commit, `finish` devolve `false`
    /// (quem chama mantém o diário e o `recover` termina) e o `.arca-old-<n>` sobra, legível. O
    /// `commit` seguinte no mesmo `n` continua recusado com `Io(AlreadyExists)`: essa recusa é
    /// também a proteção do original (sem ela o `rename` o sobrescreveria).
    /// A falha do `unlink` é provocada tirando a escrita da pasta, só em Unix e fora de root.
    #[cfg(unix)]
    #[test]
    fn finish_reports_an_old_file_it_could_not_remove_and_the_next_commit_still_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let root = dir.path();
        fs::write(root.join("a.md"), b"original").unwrap();
        let p = planned_to(Kind::Update, root, "a.md", Some(b"original"), b"novo");
        let mut log = Vec::new();
        stage(&mut log, &p, b"novo").unwrap();
        commit(&mut log, std::slice::from_ref(&p)).unwrap();

        fs::set_permissions(root, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::write(root.join("sonda"), b"").is_ok() {
            // rodando como root: a permissão não barra o `unlink`, o teste não prova nada
            fs::remove_file(root.join("sonda")).unwrap();
            fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let clean = finish(std::slice::from_ref(&p));
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();

        // `finish` avisa: o original antigo ficou ao lado, legível
        assert!(!clean, "o unlink falhou e finish disse que limpou");
        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"novo");
        assert_eq!(fs::read(root.join(".arca-old-0")).unwrap(), b"original");

        // o apply seguinte (mesmo `n`) é recusado e não toca em nada
        let next = planned_to(Kind::Update, root, "a.md", Some(b"novo"), b"mais novo");
        let mut next_log = Vec::new();
        stage(&mut next_log, &next, b"mais novo").unwrap();
        let result = commit(&mut next_log, std::slice::from_ref(&next));
        assert_eq!(result, Err(EngineError::Io(io::ErrorKind::AlreadyExists)));
        undo_all(next_log);
        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"novo");
        assert_eq!(fs::read(root.join(".arca-old-0")).unwrap(), b"original");
        assert_eq!(fs::read_dir(root).unwrap().count(), 2, "sem outras sobras");
    }

    // ---------- auditoria: desfazer sem sobrescrever (I-1) ----------

    /// Nome com que a arca guarda um original que não pôde voltar (o mesmo da recuperação).
    fn kept_name(content: &[u8]) -> String {
        format!(".arca-kept-{}", &sha(content).to_string()[..16])
    }

    /// P-59: a pessoa salva por cima de um destino já trocado e o `apply` é desfeito (um item
    /// seguinte falhou). A edição fica; o original é guardado como `.arca-kept-<hash>`, que não
    /// ocupa o `.arca-old-<n>` do próximo `apply`.
    #[test]
    fn undo_keeps_a_destination_edited_after_it_was_placed() {
        let dir = TempDir::new();
        let root = dir.path();
        let (p, mut log) = staged(Kind::Update, root);
        commit(&mut log, std::slice::from_ref(&p)).unwrap();
        fs::write(root.join("a.md"), b"da pessoa").unwrap();

        let kept = undo_all(log);

        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"da pessoa");
        let aside = kept_name(b"original");
        assert_eq!(kept, [root.join(&aside)]);
        assert_eq!(names_in(root), [aside.as_str(), "a.md"]);
        assert_eq!(fs::read(root.join(&aside)).unwrap(), b"original");

        // o `apply` seguinte, com o mesmo `n`, não fica travado
        let from = Some(&b"da pessoa"[..]);
        let next = planned_to(Kind::Update, root, "a.md", from, MANIFEST);
        let mut log = Vec::new();
        stage(&mut log, &next, MANIFEST).unwrap();
        commit(&mut log, std::slice::from_ref(&next)).unwrap();
        assert!(finish(std::slice::from_ref(&next)));
        assert_eq!(fs::read(root.join("a.md")).unwrap(), MANIFEST);
    }

    /// P-59, num arquivo que o `apply` criou: a edição fica e não há original a guardar.
    #[test]
    fn undo_keeps_a_new_file_edited_after_it_was_placed() {
        let dir = TempDir::new();
        let root = dir.path();
        let (p, mut log) = staged(Kind::Create, root);
        commit(&mut log, std::slice::from_ref(&p)).unwrap();
        fs::write(root.join("a.md"), b"da pessoa").unwrap();

        let kept = undo_all(log);

        assert!(kept.is_empty(), "{kept:?}");
        assert_eq!(names_in(root), ["a.md"]);
        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"da pessoa");
    }

    /// P-59: sem edição, o desfazer continua tirando o que o `commit` pôs.
    #[test]
    fn undo_removes_what_it_placed_when_nobody_touched_it() {
        for kind in [Kind::Create, Kind::Update] {
            let dir = TempDir::new();
            let root = dir.path();
            let (p, mut log) = staged(kind, root);
            commit(&mut log, std::slice::from_ref(&p)).unwrap();

            assert!(undo_all(log).is_empty(), "{kind:?}");

            match kind {
                Kind::Update => {
                    assert_eq!(names_in(root), ["a.md"]);
                    assert_eq!(fs::read(root.join("a.md")).unwrap(), b"original");
                }
                _ => assert!(names_in(root).is_empty(), "{:?}", names_in(root)),
            }
        }
    }

    /// P-59: a troca que entra depois de o desfazer abrir o arquivo para conferir (um editor que
    /// salva por `rename`) também não é apagada: o que sai do nome é conferido outra vez.
    #[cfg(unix)]
    #[test]
    fn undo_keeps_a_file_swapped_while_it_is_being_checked() {
        for kind in [Kind::Create, Kind::Update] {
            let dir = TempDir::new();
            let root = dir.path();
            let (p, mut log) = staged(kind, root);
            commit(&mut log, std::slice::from_ref(&p)).unwrap();
            let swaps = swap_on_first_hash_read(root.join("salvando"), root.join("a.md"));

            let kept = undo_all(log);
            crate::dirfd::probe::set_hash_read_hook(None);

            assert_eq!(swaps.get(), 1, "{kind:?}");
            assert_eq!(fs::read(root.join("a.md")).unwrap(), b"da pessoa");
            if kind == Kind::Update {
                let aside = kept_name(b"original");
                assert_eq!(kept, [root.join(&aside)]);
                assert_eq!(names_in(root), [aside.as_str(), "a.md"]);
            } else {
                assert!(kept.is_empty(), "{kept:?}");
                assert_eq!(names_in(root), ["a.md"]);
            }
        }
    }

    /// Na primeira leitura de hash, põe `b"da pessoa"` em `dest` por `rename`. Devolve quantas
    /// vezes trocou.
    #[cfg(unix)]
    fn swap_on_first_hash_read(saved: PathBuf, dest: PathBuf) -> std::rc::Rc<std::cell::Cell<u8>> {
        let swaps = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = std::rc::Rc::clone(&swaps);
        crate::dirfd::probe::set_hash_read_hook(Some(Box::new(move || {
            if seen.get() == 0 {
                seen.set(1);
                fs::write(&saved, b"da pessoa").unwrap();
                fs::rename(&saved, &dest).unwrap();
            }
        })));
        swaps
    }

    /// P-59: a troca na janela **e** um disco que recusa `link` na volta. A edição não some:
    /// fica no nome de manobra, e o caminho é devolvido.
    #[cfg(unix)]
    #[test]
    fn undo_keeps_a_swapped_file_when_it_cannot_be_linked_back() {
        for (kind, error) in [
            (Kind::Create, io::ErrorKind::Unsupported),
            (Kind::Update, io::ErrorKind::Unsupported),
            (Kind::Update, io::ErrorKind::PermissionDenied),
        ] {
            let dir = TempDir::new();
            let root = dir.path();
            let (p, mut log) = staged(kind, root);
            commit(&mut log, std::slice::from_ref(&p)).unwrap();
            let _link = crate::dirfd::probe::install_link_hook(move |_| Some(error.into()));
            let swaps = swap_on_first_hash_read(root.join("salvando"), root.join("a.md"));

            let kept = undo_all(log);
            crate::dirfd::probe::set_hash_read_hook(None);

            assert_eq!(swaps.get(), 1);
            let parked = kept_name(MANIFEST);
            assert!(kept.contains(&root.join(&parked)), "{kind:?}: {kept:?}");
            assert_eq!(fs::read(root.join(&parked)).unwrap(), b"da pessoa");
            // o original volta por `rename` só onde o erro diz que não há `link`
            let (names, original): (&[&str], Option<&str>) = match (kind, error) {
                (Kind::Create, _) => (&[], None),
                (_, io::ErrorKind::Unsupported) => (&["a.md"], Some("a.md")),
                _ => (&[".arca-old-0"], Some(".arca-old-0")),
            };
            let mut expected = vec![parked.as_str()];
            expected.extend(names);
            expected.sort_unstable();
            assert_eq!(names_in(root), expected, "{kind:?} {error:?}");
            if let Some(name) = original {
                assert_eq!(fs::read(root.join(name)).unwrap(), b"original");
            }
        }
    }

    /// P-59: uma edição feita antes do desfazer nem é movida, também onde não há `link` para
    /// trazê-la de volta.
    #[cfg(unix)]
    #[test]
    fn undo_does_not_move_an_edited_file_even_without_hard_links() {
        for kind in [Kind::Create, Kind::Update] {
            let dir = TempDir::new();
            let root = dir.path();
            let (p, mut log) = staged(kind, root);
            commit(&mut log, std::slice::from_ref(&p)).unwrap();
            fs::write(root.join("a.md"), b"da pessoa").unwrap();
            let _link = crate::dirfd::probe::install_link_hook(|_| {
                Some(io::ErrorKind::PermissionDenied.into())
            });

            let kept = undo_all(log);

            assert_eq!(fs::read(root.join("a.md")).unwrap(), b"da pessoa");
            if kind == Kind::Update {
                assert_eq!(kept, [root.join(".arca-old-0")]);
                assert_eq!(names_in(root), [".arca-old-0", "a.md"]);
            } else {
                assert!(kept.is_empty(), "{kept:?}");
                assert_eq!(names_in(root), ["a.md"]);
            }
        }
    }

    /// P-59: o nome de manobra já ocupado não impede a remoção nem é sobrescrito.
    #[test]
    fn undo_removes_its_file_when_the_scratch_name_is_taken() {
        let dir = TempDir::new();
        let root = dir.path();
        let (p, mut log) = staged(Kind::Create, root);
        commit(&mut log, std::slice::from_ref(&p)).unwrap();
        let taken = kept_name(MANIFEST);
        fs::write(root.join(&taken), b"guardado antes").unwrap();

        assert!(undo_all(log).is_empty());

        assert_eq!(names_in(root), [taken.as_str()]);
        assert_eq!(fs::read(root.join(&taken)).unwrap(), b"guardado antes");
    }

    /// P-59: sem conseguir devolver o original e com o nome livre (erro que não é "ocupado"), ele
    /// fica como `.arca-old-<n>`: guardá-lo com outro nome esconderia de vez o arquivo.
    #[cfg(unix)]
    #[test]
    fn undo_leaves_the_original_aside_when_the_destination_is_free_but_linking_fails() {
        let dir = TempDir::new();
        let root = dir.path();
        fs::write(root.join(".arca-old-0"), b"original").unwrap();
        // só a volta ao nome falha: um `keep` indevido conseguiria o `link` dele
        let mut first = true;
        let _link = crate::dirfd::probe::install_link_hook(move |_| {
            std::mem::take(&mut first).then(|| io::ErrorKind::PermissionDenied.into())
        });

        let kept = undo_all(vec![Undo::RenameBack {
            root: root.to_path_buf(),
            aside: root.join(".arca-old-0"),
            orig: root.join("a.md"),
        }]);

        assert_eq!(kept, [root.join(".arca-old-0")]);
        assert_eq!(names_in(root), [".arca-old-0"]);
    }

    /// A pessoa recriou `a.md` (um editor que salva por rename, por exemplo) enquanto o original
    /// estava de lado. O desfazer **não** pode trocar o arquivo dela pelo original.
    #[test]
    fn undo_never_overwrites_a_file_the_person_recreated() {
        let dir = TempDir::new();
        let root = dir.path();
        fs::write(root.join(".arca-old-0"), b"original").unwrap();
        fs::write(root.join("a.md"), b"da pessoa").unwrap();
        let kept = undo_all(vec![Undo::RenameBack {
            root: root.to_path_buf(),
            aside: root.join(".arca-old-0"),
            orig: root.join("a.md"),
        }]);
        let aside = kept_name(b"original");
        assert_eq!(kept, [root.join(&aside)]);
        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"da pessoa");
        assert_eq!(fs::read(root.join(&aside)).unwrap(), b"original");
    }

    #[test]
    fn undo_puts_the_original_back_when_the_destination_is_free() {
        let dir = TempDir::new();
        let root = dir.path();
        fs::write(root.join(".arca-old-0"), b"original").unwrap();
        let kept = undo_all(vec![Undo::RenameBack {
            root: root.to_path_buf(),
            aside: root.join(".arca-old-0"),
            orig: root.join("a.md"),
        }]);
        assert!(kept.is_empty());
        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"original");
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    // ---------- P-29 (1): o desfazer e o `plan` não seguem link trocado ----------

    /// A pasta do original foi trocada por um link depois de o `commit` pôr o original de lado:
    /// o desfazer não pode "devolvê-lo" para dentro da pasta de fora. O original fica de lado,
    /// na pasta de verdade, e vai para `kept`.
    #[cfg(unix)]
    #[test]
    fn undo_does_not_restore_through_a_folder_swapped_for_a_symlink() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        let outside = dir.path().join("fora");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("sub/.arca-old-0"), b"original").unwrap();
        fs::write(outside.join(".arca-old-0"), b"da pessoa").unwrap();
        let log = vec![Undo::RenameBack {
            root: root.clone(),
            aside: root.join("sub/.arca-old-0"),
            orig: root.join("sub/a.md"),
        }];

        fs::rename(root.join("sub"), dir.path().join("sub-de-verdade")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();
        let kept = undo_all(log);

        assert_eq!(kept, [root.join("sub/.arca-old-0")]);
        assert!(!outside.join("a.md").exists());
        assert_eq!(fs::read(outside.join(".arca-old-0")).unwrap(), b"da pessoa");
        assert_eq!(
            fs::read(dir.path().join("sub-de-verdade/.arca-old-0")).unwrap(),
            b"original"
        );
    }

    /// A pasta-pai de uma pasta criada dentro da raiz foi trocada por um link depois do `stage`:
    /// o desfazer não pode apagar, pelo caminho absoluto, uma pasta vazia do lado de fora.
    #[cfg(unix)]
    #[test]
    fn undo_does_not_remove_a_folder_through_a_parent_swapped_for_a_symlink() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        let outside = dir.path().join("fora");
        fs::create_dir_all(root.join("sub/alvo")).unwrap();
        fs::create_dir_all(outside.join("alvo")).unwrap();
        let log = vec![Undo::RemoveDir {
            root: root.clone(),
            path: root.join("sub/alvo"),
        }];

        fs::rename(root.join("sub"), dir.path().join("sub-de-verdade")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();
        // premissa: o link está no lugar e as duas pastas vazias existem antes do desfazer
        assert!(fs::symlink_metadata(root.join("sub"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(outside.join("alvo").is_dir() && dir.path().join("sub-de-verdade/alvo").is_dir());

        undo_all(log);

        assert!(outside.join("alvo").is_dir(), "apagou fora da raiz");
        assert!(
            dir.path().join("sub-de-verdade/alvo").is_dir(),
            "apagou a pasta da raiz renomeada"
        );
    }

    /// P-45 (B): a raiz e os ancestrais criados por `stage` também saem do `undo_all` sem
    /// seguir link em nenhum componente criado: trocar um ancestral por um link para fora não
    /// pode apagar a pasta vazia do lado de fora (antes, o fallback `fs::remove_dir` seguia o
    /// link). O controle positivo é
    /// `undo_removes_created_folders_inside_the_root_and_its_created_ancestors`.
    #[cfg(unix)]
    #[test]
    fn undo_does_not_remove_root_or_ancestors_through_a_swapped_symlink() {
        let dir = TempDir::new();
        let base = dir.path().join("a");
        let root = base.join("b/raiz");
        let outside = dir.path().join("fora");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(outside.join("b/raiz")).unwrap();
        let log = vec![
            Undo::RemoveDir {
                root: root.clone(),
                path: base.clone(),
            },
            Undo::RemoveDir {
                root: root.clone(),
                path: base.join("b"),
            },
            Undo::RemoveDir {
                root: root.clone(),
                path: root.clone(),
            },
        ];

        fs::rename(&base, dir.path().join("a-de-verdade")).unwrap();
        std::os::unix::fs::symlink(&outside, &base).unwrap();
        // premissa: o link está no lugar e as pastas de fora (vazias) existem antes do desfazer
        assert!(fs::symlink_metadata(&base)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(outside.join("b/raiz").is_dir() && dir.path().join("a-de-verdade/b/raiz").is_dir());

        undo_all(log);

        assert!(outside.join("b/raiz").is_dir(), "apagou fora da raiz");
        assert!(outside.join("b").is_dir(), "apagou fora da raiz");
        assert!(
            dir.path().join("a-de-verdade/b/raiz").is_dir(),
            "apagou a pasta da raiz renomeada"
        );
        assert!(fs::symlink_metadata(&base)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    /// A base configurada que passa por link é seguida (escolha do usuário), mas os componentes
    /// criados sob ela saem sem seguir link: a raiz e os ancestrais criados embaixo de uma base
    /// com link somem normalmente (pega a mutação que sobe além do primeiro ancestral fora de
    /// `created` e passa a recusar o próprio link da base).
    #[cfg(unix)]
    #[test]
    fn undo_removes_created_root_and_ancestors_under_a_symlinked_base() {
        let dir = TempDir::new();
        let real = dir.path().join("real");
        let link = dir.path().join("link");
        fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let base = link.join("a");
        let root = base.join("b/raiz");
        fs::create_dir_all(&root).unwrap();
        // premissa: a base é um link e as pastas criadas existem através dele
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(real.join("a/b/raiz").is_dir());
        let log = vec![
            Undo::RemoveDir {
                root: root.clone(),
                path: base.clone(),
            },
            Undo::RemoveDir {
                root: root.clone(),
                path: base.join("b"),
            },
            Undo::RemoveDir {
                root: root.clone(),
                path: root.clone(),
            },
        ];

        undo_all(log);

        assert!(!real.join("a").exists(), "sobras do desfazer");
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    /// Duas raízes com um ancestral criado em comum: o `undo_all` percorre o log ao reverso e
    /// remove as duas raízes antes do ancestral comum.
    #[test]
    fn undo_removes_a_shared_ancestor_after_both_created_roots() {
        let dir = TempDir::new();
        let shared = dir.path().join("shared");
        let vault = shared.join("vault");
        let config = shared.join("config");
        fs::create_dir_all(&vault).unwrap();
        fs::create_dir_all(&config).unwrap();
        let log = vec![
            Undo::RemoveDir {
                root: vault.clone(),
                path: shared.clone(),
            },
            Undo::RemoveDir {
                root: vault.clone(),
                path: vault.clone(),
            },
            Undo::RemoveDir {
                root: config.clone(),
                path: config.clone(),
            },
        ];

        undo_all(log);

        assert!(
            !vault.exists() && !config.exists() && !shared.exists(),
            "sobras do desfazer"
        );
    }

    /// P-45 (B): uma corrente de `created` com buraco (um ancestral conhecido acima de um pai
    /// que não está na lista, como numa corrida) não pode fazer `remove_created_dir` reabrir o
    /// ancestral criado por caminho e apagar a pasta do outro lado do link.
    #[cfg(unix)]
    #[test]
    fn remove_created_dir_with_a_gap_does_not_follow_a_created_ancestor_link() {
        let dir = TempDir::new();
        let a = dir.path().join("a");
        let path = a.join("b/c/d");
        fs::create_dir_all(&path).unwrap();
        let real = dir.path().join("a-real");
        fs::rename(&a, &real).unwrap();
        let outside = TempDir::new();
        fs::create_dir_all(outside.path().join("b/c/d")).unwrap();
        std::os::unix::fs::symlink(outside.path(), &a).unwrap();
        assert!(fs::symlink_metadata(&a).unwrap().file_type().is_symlink());
        assert!(real.join("b/c/d").is_dir() && outside.path().join("b/c/d").is_dir());
        remove_created_dir(&path, &[a.clone(), path.clone()]);
        assert!(
            outside.path().join("b/c/d").is_dir(),
            "apagou fora pelo buraco da corrente"
        );
        assert!(fs::symlink_metadata(&a).unwrap().file_type().is_symlink());
    }

    /// O caminho normal continua removendo as pastas criadas dentro da raiz e a raiz com os
    /// ancestrais criados por caminho (`stage`).
    #[test]
    fn undo_removes_created_folders_inside_the_root_and_its_created_ancestors() {
        let dir = TempDir::new();
        let base = dir.path().join("a");
        let root = base.join("b/raiz");
        let inside = root.join("sub/novo");
        fs::create_dir_all(&inside).unwrap();
        let log = vec![
            Undo::RemoveDir {
                root: root.clone(),
                path: base.clone(),
            },
            Undo::RemoveDir {
                root: root.clone(),
                path: base.join("b"),
            },
            Undo::RemoveDir {
                root: root.clone(),
                path: root.clone(),
            },
            Undo::RemoveDir {
                root: root.clone(),
                path: root.join("sub"),
            },
            Undo::RemoveDir {
                root: root.clone(),
                path: inside.clone(),
            },
        ];

        undo_all(log);

        assert!(!inside.exists() && !base.exists(), "sobras do desfazer");
    }

    /// Um FIFO onde o arquivo deveria estar não trava o `plan`: abrir um FIFO sem `O_NONBLOCK`
    /// esperaria um escritor para sempre.
    #[cfg(unix)]
    #[test]
    fn plan_refuses_a_fifo_where_the_file_should_be_instead_of_blocking() {
        use rustix::fs::{mknodat, FileType, Mode, CWD};
        let dir = TempDir::new();
        let root = dir.path();
        mknodat(
            CWD,
            root.join("a.md"),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        let item = Item {
            kind: Kind::Update,
            root: root.to_path_buf(),
            dest: root.join("a.md"),
            from: None,
            to: None,
        };
        assert!(matches!(plan(vec![item]), Err(EngineError::LocalChanges)));
    }

    /// Criar e remover dentro de subpastas: as pastas que a remoção esvazia saem, a raiz não.
    #[test]
    fn finish_removes_the_folders_a_removal_emptied_but_never_the_root() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join("a/b/c.md"), b"x").unwrap();
        fs::write(root.join("a/fica.md"), b"y").unwrap();
        let p = planned(Kind::Remove, &root, "a/b/c.md", Some(b"x"));
        let mut log = Vec::new();
        commit(&mut log, std::slice::from_ref(&p)).unwrap();
        finish(std::slice::from_ref(&p));
        assert!(!root.join("a/b").exists(), "a pasta esvaziada sai");
        assert!(
            root.join("a/fica.md").exists(),
            "a que ainda tem arquivo fica"
        );
        assert!(root.exists());
    }

    // ---------- auditoria: symlink trocado depois do `plan` (I-5) ----------

    /// O caminho era seguro no `plan`; antes do `stage`, `sub` virou um link para fora.
    #[cfg(unix)]
    #[test]
    fn stage_refuses_a_folder_swapped_for_a_symlink_after_the_plan() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        let outside = dir.path().join("fora");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&root).unwrap();
        let p = planned(Kind::Create, &root, "sub/novo.md", None);
        std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();
        let mut log = Vec::new();
        assert_eq!(
            stage(&mut log, &p, b"do manifest"),
            Err(EngineError::LocalChanges)
        );
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    /// Idem entre o `stage` e o `commit`: nada é movido nem ligado através do link.
    #[cfg(unix)]
    #[test]
    fn commit_refuses_a_folder_swapped_for_a_symlink_after_the_stage() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        let outside = dir.path().join("fora");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("novo.md"), b"da pessoa").unwrap();
        let p = planned(Kind::Create, &root, "sub/novo.md", None);
        let mut log = Vec::new();
        stage(&mut log, &p, b"do manifest").unwrap();

        fs::rename(root.join("sub"), dir.path().join("sub-de-verdade")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();
        assert_eq!(
            commit(&mut log, std::slice::from_ref(&p)),
            Err(EngineError::LocalChanges)
        );
        assert_eq!(fs::read(outside.join("novo.md")).unwrap(), b"da pessoa");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    }

    // ---------- auditoria: nomes reservados (I-3 e I-4) ----------

    #[test]
    fn reserved_names_are_exactly_the_temporaries_arca_creates() {
        for name in [
            ".arca-new-0",
            ".arca-old-12",
            ".tmp-0123456789abcdef",
            ".tmp-ffffffffffffffff",
        ] {
            assert!(is_reserved_name(name), "{name}");
        }
        for name in [
            "notes.md",
            ".arca-new-",
            ".arca-new-x",
            ".arca-old",
            ".arca-old-1a",
            ".tmp-notes",
            ".tmp-0123456789ABCDEF", // o write_atomic só gera minúsculas
            ".tmp-0123456789abcde",  // 15 dígitos
            "a.arca-new-0",
            ".arca-new-0.md",
        ] {
            assert!(!is_reserved_name(name), "{name}");
        }
    }

    /// O conteúdo do manifest que `planned_to` e `stage` usam nos testes do `.arca-new-<n>`: um
    /// valor só, para o `to` e o que foi gravado não divergirem.
    const MANIFEST: &[u8] = b"do manifest";

    /// Alguém criou o destino entre o `plan` e o `commit`: nunca é sobrescrito.
    #[test]
    fn a_file_created_in_the_meantime_is_never_overwritten() {
        let dir = TempDir::new();
        let root = dir.path();
        let p = planned_to(Kind::Create, root, "novo.md", None, MANIFEST);
        let mut log = Vec::new();
        stage(&mut log, &p, MANIFEST).unwrap();
        fs::write(root.join("novo.md"), b"da pessoa").unwrap();
        assert_eq!(
            commit(&mut log, std::slice::from_ref(&p)),
            Err(EngineError::LocalChanges)
        );
        undo_all(log);
        assert_eq!(fs::read(root.join("novo.md")).unwrap(), b"da pessoa");
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    // ---------- P-46 (5): o `.arca-new-<n>` é relido antes de entrar no lugar ----------

    /// Nomes das entradas de `root`, em ordem.
    fn names_in(root: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Monta `a.md` (com o original, num `Update`; ausente num `Create`) e faz o `stage` do
    /// conteúdo "do manifest". Devolve a operação e o diário.
    fn staged(kind: Kind, root: &Path) -> (Planned, Vec<Undo>) {
        let from = (kind == Kind::Update).then_some(&b"original"[..]);
        if from.is_some() {
            fs::write(root.join("a.md"), b"original").unwrap();
        }
        let p = planned_to(kind, root, "a.md", from, MANIFEST);
        let mut log = Vec::new();
        stage(&mut log, &p, MANIFEST).unwrap();
        (p, log)
    }

    /// Roda o `commit` de `p` esperando `LocalChanges`, confere que o destino não recebeu nada
    /// e que, depois do desfazer, só sobra o que havia antes do `stage` (o `a.md` original num
    /// `Update`, nada num `Create`). Acumula em `errors` o que divergir, com o nome do caso.
    fn commit_refuses_and_undo_restores(
        kind: Kind,
        root: &Path,
        p: &Planned,
        mut log: Vec<Undo>,
        case: &str,
        errors: &mut Vec<String>,
    ) {
        let result = commit(&mut log, std::slice::from_ref(p));
        if result != Err(EngineError::LocalChanges) {
            errors.push(format!("{case}: commit devolveu {result:?}"));
        }
        // no `Update` o original está de lado; em nenhum dos dois o destino existe ainda
        if root.join("a.md").exists() {
            errors.push(format!("{case}: o destino existe antes do desfazer"));
        }
        undo_all(log);

        let expected: Vec<String> = match kind {
            Kind::Update => vec!["a.md".to_string()],
            _ => Vec::new(),
        };
        if names_in(root) != expected {
            errors.push(format!("{case}: sobras {:?}", names_in(root)));
        } else if kind == Kind::Update && fs::read(root.join("a.md")).unwrap() != b"original" {
            errors.push(format!("{case}: o original não voltou"));
        }
    }

    /// O que alguém do mesmo usuário pode fazer com o `.arca-new-0` entre o `stage` e o
    /// `commit`: pôr outro conteúdo, pôr outro do mesmo tamanho ("do manifest" tem 11 bytes) ou
    /// apagá-lo.
    const NEW_FILE_CHANGES: [(&str, Option<&[u8]>); 3] = [
        ("outro conteúdo", Some(b"trocado")),
        ("outro conteúdo do mesmo tamanho", Some(b"DO MANIFEST")),
        ("sumiu", None),
    ];

    /// O `commit` relê o original que moveu (`from_sha`), mas não relia o `.arca-new-<n>`: o que
    /// estivesse lá entrava no lugar. Agora o conteúdo novo também é conferido contra o `sha256`
    /// do manifest, num `Create` e num `Update`; o erro é `LocalChanges`, o destino nunca recebe
    /// o conteúdo trocado e o desfazer devolve o original.
    #[test]
    fn commit_refuses_a_new_file_changed_after_the_stage() {
        let mut errors: Vec<String> = Vec::new();
        for kind in [Kind::Create, Kind::Update] {
            for (what, change) in NEW_FILE_CHANGES {
                let case = format!("{kind:?} / {what}");
                let dir = TempDir::new();
                let root = dir.path();
                let (p, log) = staged(kind, root);
                let tmp = root.join(".arca-new-0");
                match change {
                    Some(data) => fs::write(&tmp, data).unwrap(),
                    None => fs::remove_file(&tmp).unwrap(),
                }
                // premissas: o `.arca-new-0` está como a troca o deixou e o destino, como antes
                assert_eq!(fs::read(&tmp).ok().as_deref(), change, "{case}");
                match kind {
                    Kind::Update => assert_eq!(fs::read(root.join("a.md")).unwrap(), b"original"),
                    _ => assert!(!root.join("a.md").exists(), "{case}"),
                }

                commit_refuses_and_undo_restores(kind, root, &p, log, &case, &mut errors);
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// Controle do teste acima: sem ninguém mexer no `.arca-new-0`, o mesmo caminho entra no
    /// lugar (a recusa não é um `commit` que recusa sempre).
    #[test]
    fn commit_places_the_new_file_when_nothing_touched_it_after_the_stage() {
        let mut errors: Vec<String> = Vec::new();
        for kind in [Kind::Create, Kind::Update] {
            let dir = TempDir::new();
            let root = dir.path();
            let (p, mut log) = staged(kind, root);
            // premissa: o conteúdo ao lado é o do manifest
            assert_eq!(
                fs::read(root.join(".arca-new-0")).unwrap(),
                MANIFEST,
                "{kind:?}"
            );
            let result = commit(&mut log, std::slice::from_ref(&p));
            if result != Ok(()) {
                errors.push(format!("{kind:?}: commit devolveu {result:?}"));
            }
            if !finish(std::slice::from_ref(&p)) {
                errors.push(format!("{kind:?}: finish deixou sobra"));
            }
            if fs::read(root.join("a.md")).ok().as_deref() != Some(MANIFEST) {
                errors.push(format!(
                    "{kind:?}: o destino não tem o conteúdo do manifest"
                ));
            }
            if names_in(root) != ["a.md"] {
                errors.push(format!("{kind:?}: sobras {:?}", names_in(root)));
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// Caracterização (a recusa vem do `sha_in`, que abre com `O_NOFOLLOW` e confere o tipo no
    /// descritor): o `.arca-new-0` trocado por um link para um arquivo de fora com **exatamente**
    /// o conteúdo do manifest é recusado com `LocalChanges`; o destino não recebe nada, o arquivo
    /// de fora não é mexido e depois do desfazer não sobra o link.
    ///
    /// Limite conhecido, sem teste: pasta no lugar do `.arca-new-N`. O `commit` recusa com
    /// `LocalChanges`, mas o desfazer (`Undo::RemoveFile` -> `Folder::unlink`, `unlinkat` sem
    /// `AT_REMOVEDIR`, erro ignorado em `undo_all`) não a remove; o `apply` seguinte tropeça em
    /// `absent_in` -> `Io(AlreadyExists)` (provado em
    /// `a_folder_swapped_for_the_new_file_survives_the_undo_and_blocks_the_next_stage`). Anterior
    /// a este PR; fora do modelo de ameaça (mesmo usuário).
    #[cfg(unix)]
    #[test]
    fn commit_refuses_a_new_file_replaced_by_a_link() {
        let mut errors: Vec<String> = Vec::new();
        for kind in [Kind::Create, Kind::Update] {
            let case = format!("{kind:?} / link para fora com o conteúdo do manifest");
            let dir = TempDir::new();
            let outside = TempDir::new();
            let root = dir.path();
            let (p, log) = staged(kind, root);
            let tmp = root.join(".arca-new-0");
            fs::remove_file(&tmp).unwrap();
            let target = outside.path().join("alvo.md");
            fs::write(&target, MANIFEST).unwrap();
            std::os::unix::fs::symlink(&target, &tmp).unwrap();
            // premissas: é um link e, seguido, lê exatamente o conteúdo do manifest
            assert!(fs::symlink_metadata(&tmp).unwrap().is_symlink(), "{case}");
            assert_eq!(fs::read(&tmp).unwrap(), MANIFEST, "{case}");

            commit_refuses_and_undo_restores(kind, root, &p, log, &case, &mut errors);

            if fs::read(&target).ok().as_deref() != Some(MANIFEST) {
                errors.push(format!("{case}: o arquivo de fora foi mexido"));
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// Caracterização (P-46 5, limite provado, sem rodada vermelha: descreve o código que já
    /// existe): uma **pasta** no lugar do `.arca-new-0` depois do `stage`. O `commit` recusa com
    /// `LocalChanges`, mas o desfazer não a remove (`Undo::RemoveFile` -> `Folder::unlink`,
    /// `unlinkat` sem `REMOVEDIR`, erro ignorado em `undo_all`), nem toca no que há dentro dela;
    /// o `stage` seguinte do mesmo item para em `absent_in` com `Io(AlreadyExists)`. Fora do modelo
    /// de ameaça (mesmo usuário), sem perda de dado; a saída é remover a pasta à mão.
    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_the_new_file_survives_the_undo_and_blocks_the_next_stage() {
        let mut errors: Vec<String> = Vec::new();
        for kind in [Kind::Create, Kind::Update] {
            for inside in [false, true] {
                let case = format!(
                    "{kind:?} / pasta {}",
                    if inside { "com arquivo" } else { "vazia" }
                );
                let dir = TempDir::new();
                let root = dir.path();
                let (p, mut log) = staged(kind, root);
                let tmp = root.join(".arca-new-0");
                // premissa: o `stage` deixou o `.arca-new-0` como arquivo; a troca o põe como pasta
                assert!(fs::symlink_metadata(&tmp).unwrap().is_file(), "{case}");
                fs::remove_file(&tmp).unwrap();
                fs::create_dir(&tmp).unwrap();
                if inside {
                    fs::write(tmp.join("da-pessoa.md"), b"da pessoa").unwrap();
                }
                assert!(fs::symlink_metadata(&tmp).unwrap().is_dir(), "{case}");

                let result = commit(&mut log, std::slice::from_ref(&p));
                if result != Err(EngineError::LocalChanges) {
                    errors.push(format!("{case}: commit devolveu {result:?}"));
                }
                if root.join("a.md").exists() && kind == Kind::Create {
                    errors.push(format!("{case}: o destino recebeu algo"));
                }
                undo_all(log);

                // a pasta continua, com o que a pessoa pôs dentro
                if !fs::symlink_metadata(&tmp).is_ok_and(|m| m.is_dir()) {
                    errors.push(format!("{case}: a pasta não continua depois do desfazer"));
                }
                let inside_names: Vec<&str> = if inside { vec!["da-pessoa.md"] } else { vec![] };
                if names_in(&tmp) != inside_names {
                    errors.push(format!("{case}: dentro da pasta {:?}", names_in(&tmp)));
                }
                // fora dela só o que havia antes do `stage` (o original, no `Update`)
                let expected: Vec<&str> = match kind {
                    Kind::Update => vec![".arca-new-0", "a.md"],
                    _ => vec![".arca-new-0"],
                };
                if names_in(root) != expected {
                    errors.push(format!("{case}: sobras {:?}", names_in(root)));
                }
                if kind == Kind::Update
                    && fs::read(root.join("a.md")).ok().as_deref() != Some(&b"original"[..])
                {
                    errors.push(format!("{case}: o original não voltou"));
                }

                // o `stage` seguinte do mesmo item bate no nome ocupado, em `absent_in`
                let next = stage(&mut Vec::new(), &p, MANIFEST);
                if next != Err(EngineError::Io(io::ErrorKind::AlreadyExists)) {
                    errors.push(format!("{case}: o stage seguinte devolveu {next:?}"));
                }
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// Caracterização (a ligação entre o `commit` e o desfazer): dois `Update` em lote, o
    /// `.arca-new-1` do **segundo** trocado depois do `stage`. O primeiro já entrou no lugar
    /// quando o segundo é recusado; o desfazer devolve os dois originais e não sobra nenhum
    /// `.arca-new-*` nem `.arca-old-*`.
    #[test]
    fn a_refusal_on_the_second_item_undoes_the_first_too() {
        let mut errors: Vec<String> = Vec::new();
        for (what, change) in [("outro conteúdo", Some(&b"trocado"[..])), ("sumiu", None)] {
            let case = format!("lote de 2 Update, troca no segundo / {what}");
            let dir = TempDir::new();
            let root = dir.path();
            let mut log = Vec::new();
            let mut all = Vec::new();
            for (n, name) in ["a.md", "b.md"].into_iter().enumerate() {
                let original = format!("original de {name}");
                fs::write(root.join(name), &original).unwrap();
                let new = format!("novo de {name}");
                let mut p = planned_to(
                    Kind::Update,
                    root,
                    name,
                    Some(original.as_bytes()),
                    new.as_bytes(),
                );
                p.n = n;
                stage(&mut log, &p, new.as_bytes()).unwrap();
                all.push(p);
            }
            let tmp = root.join(".arca-new-1");
            match change {
                Some(data) => fs::write(&tmp, data).unwrap(),
                None => fs::remove_file(&tmp).unwrap(),
            }
            // premissa: o `.arca-new-1` está como a troca o deixou
            assert_eq!(fs::read(&tmp).ok().as_deref(), change, "{case}");

            let result = commit(&mut log, &all);
            if result != Err(EngineError::LocalChanges) {
                errors.push(format!("{case}: commit devolveu {result:?}"));
            }
            // o 1º item já foi posto no lugar quando o 2º foi recusado; o 2º está de lado
            if fs::read(root.join("a.md")).ok().as_deref() != Some(&b"novo de a.md"[..]) {
                errors.push(format!("{case}: o destino do 1º item não foi posto antes"));
            }
            if root.join("b.md").exists() {
                errors.push(format!(
                    "{case}: o destino do 2º item existe antes do desfazer"
                ));
            }
            undo_all(log);

            if names_in(root) != ["a.md", "b.md"] {
                errors.push(format!("{case}: sobras {:?}", names_in(root)));
            }
            for name in ["a.md", "b.md"] {
                let back = fs::read(root.join(name)).ok();
                if back.as_deref() != Some(format!("original de {name}").as_bytes()) {
                    errors.push(format!("{case}: {name} não voltou ao original: {back:?}"));
                }
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }
}
