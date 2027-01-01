//! Operações de arquivo relativas a uma pasta já aberta (P-34 item 2): a pasta é um valor
//! (`Folder`), não um caminho que o sistema resolve de novo a cada chamada.
//!
//! Em Unix a pasta é um descritor aberto sem seguir links (`openat` com `O_NOFOLLOW`, componente
//! por componente) e as operações são `renameat`, `unlinkat`, `linkat` e `statat` relativas a ele:
//! depois de aberta, trocar o caminho por um link não muda onde as operações agem. Fora do Unix
//! o `Folder` ainda guarda um caminho (a janela do TOCTOU continua; criar link no Windows exige
//! privilégio).

use crate::manifest::Hash32;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::io::{self, Read};
use std::time::SystemTime;

pub(crate) use imp::{create_root_dir, remove_dir_beneath, remove_root_dir, Folder, FolderLock};

/// Conta os `Folder::sync` desta thread, só nos testes: queda de energia não é testável, mas
/// "o `commit` sincronizou cada pasta" é.
#[cfg(test)]
pub(crate) mod probe {
    use std::cell::Cell;
    #[cfg(unix)]
    use std::cell::RefCell;
    #[cfg(unix)]
    use std::ffi::OsStr;
    thread_local!(static SYNCS: Cell<usize> = const { Cell::new(0) });
    thread_local!(static OPENS: Cell<usize> = const { Cell::new(0) });
    #[cfg(unix)]
    thread_local!(static LIST_ENTRY_HOOK: RefCell<Option<ListEntryHook>> =
        const { RefCell::new(None) });
    #[cfg(unix)]
    type ListEntryHook = Box<dyn FnMut(&OsStr)>;
    #[cfg(unix)]
    thread_local!(static HASH_READ_HOOK: RefCell<Option<Box<dyn FnMut()>>> =
        const { RefCell::new(None) });
    #[cfg(unix)]
    thread_local!(static LINK_HOOK: RefCell<Option<LinkHook>> = const { RefCell::new(None) });
    #[cfg(unix)]
    type LinkHook = Box<dyn FnMut(&str) -> Option<std::io::Error>>;

    /// Desliga o gancho de `link` quando sai de escopo.
    #[cfg(unix)]
    #[must_use]
    pub(crate) struct LinkHookGuard;

    #[cfg(unix)]
    impl Drop for LinkHookGuard {
        fn drop(&mut self) {
            LINK_HOOK.with(|cell| *cell.borrow_mut() = None);
        }
    }

    /// Gancho de teste chamado por `Folder::link` (Unix) antes do `linkat`, com o nome de
    /// origem: `Some(erro)` faz o `link` falhar sem tocar no disco. É da thread do teste.
    #[cfg(unix)]
    pub(crate) fn install_link_hook<F>(hook: F) -> LinkHookGuard
    where
        F: FnMut(&str) -> Option<std::io::Error> + 'static,
    {
        LINK_HOOK.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
        LinkHookGuard
    }

    #[cfg(unix)]
    pub(crate) fn run_link_hook(from: &str) -> Option<std::io::Error> {
        LINK_HOOK.with(|cell| cell.borrow_mut().as_mut().and_then(|hook| hook(from)))
    }

    #[cfg(unix)]
    thread_local!(static RENAME_NEW_HOOK: RefCell<Option<LinkHook>> = const { RefCell::new(None) });

    /// Desliga o gancho de `rename_new` quando sai de escopo.
    #[cfg(unix)]
    #[must_use]
    pub(crate) struct RenameNewHookGuard;

    #[cfg(unix)]
    impl Drop for RenameNewHookGuard {
        fn drop(&mut self) {
            RENAME_NEW_HOOK.with(|cell| *cell.borrow_mut() = None);
        }
    }

    /// Como `install_link_hook`, para o `rename` exclusivo de `Folder::write_new`.
    #[cfg(unix)]
    pub(crate) fn install_rename_new_hook<F>(hook: F) -> RenameNewHookGuard
    where
        F: FnMut(&str) -> Option<std::io::Error> + 'static,
    {
        RENAME_NEW_HOOK.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
        RenameNewHookGuard
    }

    #[cfg(unix)]
    pub(crate) fn run_rename_new_hook(from: &str) -> Option<std::io::Error> {
        RENAME_NEW_HOOK.with(|cell| cell.borrow_mut().as_mut().and_then(|hook| hook(from)))
    }

    pub(crate) fn count_sync() {
        SYNCS.with(|c| c.set(c.get() + 1));
    }
    pub(crate) fn syncs() -> usize {
        SYNCS.with(Cell::get)
    }
    /// Conta os `openat` de uma subpasta (P-45 item 3, custo do scan): o tempo depende da máquina,
    /// o número de aberturas não.
    pub(crate) fn count_open() {
        OPENS.with(|c| c.set(c.get() + 1));
    }
    pub(crate) fn opens() -> usize {
        OPENS.with(Cell::get)
    }
    /// Gancho de teste chamado por `Folder::list` (Unix) entre o nome da entrada e o `statat`,
    /// para o teste simular deterministicamente uma entrada que some (P-44 (5)); é da thread
    /// do teste, não global.
    #[cfg(unix)]
    pub(crate) fn set_list_entry_hook(hook: Option<ListEntryHook>) {
        LIST_ENTRY_HOOK.with(|cell| *cell.borrow_mut() = hook);
    }
    #[cfg(unix)]
    pub(crate) fn run_list_entry_hook(name: &OsStr) {
        LIST_ENTRY_HOOK.with(|cell| {
            let mut slot = cell.borrow_mut();
            if let Some(hook) = slot.as_mut() {
                hook(name);
            }
        });
    }
    /// Gancho de teste chamado por `Folder::sha256_limited` (Unix) depois de conferir tipo e
    /// tamanho no descritor aberto e antes de ler: o teste faz o arquivo crescer nessa janela.
    #[cfg(unix)]
    pub(crate) fn set_hash_read_hook(hook: Option<Box<dyn FnMut()>>) {
        HASH_READ_HOOK.with(|cell| *cell.borrow_mut() = hook);
    }
    #[cfg(unix)]
    pub(crate) fn run_hash_read_hook() {
        HASH_READ_HOOK.with(|cell| {
            let mut slot = cell.borrow_mut();
            if let Some(hook) = slot.as_mut() {
                hook();
            }
        });
    }
    #[cfg(unix)]
    type CreateChildHook = std::sync::Arc<dyn Fn(&OsStr) + Send + Sync>;
    #[cfg(unix)]
    static CREATE_CHILD_HOOKS: std::sync::Mutex<Vec<(usize, CreateChildHook)>> =
        std::sync::Mutex::new(Vec::new());
    #[cfg(unix)]
    static NEXT_CREATE_CHILD_HOOK: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    #[cfg(unix)]
    pub(crate) struct CreateChildHookGuard(usize);
    #[cfg(unix)]
    impl Drop for CreateChildHookGuard {
        fn drop(&mut self) {
            CREATE_CHILD_HOOKS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|(id, _)| *id != self.0);
        }
    }
    /// Gancho de teste chamado por `Folder::create_child` quando o `open_child` inicial dá
    /// `NotFound` e antes do `mkdirat`: o teste cria a pasta/link no meio para cobrir o `EXIST`.
    /// Global (não `thread_local`) porque `save_conflict_losers` roda em `spawn_blocking`; o
    /// `Drop` do guard tira o gancho.
    #[cfg(unix)]
    #[must_use]
    pub(crate) fn install_create_child_hook<F>(hook: F) -> CreateChildHookGuard
    where
        F: Fn(&OsStr) + Send + Sync + 'static,
    {
        let id = NEXT_CREATE_CHILD_HOOK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        CREATE_CHILD_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((id, std::sync::Arc::new(hook)));
        CreateChildHookGuard(id)
    }
    #[cfg(unix)]
    pub(crate) fn run_create_child_hook(name: &OsStr) {
        let hooks: Vec<CreateChildHook> = CREATE_CHILD_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(_, hook)| hook.clone())
            .collect();
        for hook in hooks {
            hook(name);
        }
    }
}
#[cfg(not(test))]
mod probe {
    pub(super) fn count_sync() {}
    pub(super) fn count_open() {}
}

/// Por que `Folder::open_beneath` não abriu.
#[derive(Debug)]
pub(crate) enum OpenError {
    /// Um componente é link ou não é pasta: nunca se segue.
    NotAFolder,
    Io(io::Error),
}

/// O que `Folder::stat` sabe de um nome, sem seguir link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Arquivo regular (não link, não pasta, não FIFO).
    pub is_file: bool,
    pub len: u64,
    /// Última modificação. No Unix é `None` se o mtime for anterior a 1970 ou passar do que o
    /// `SystemTime` guarda; fora dele, `None` só se o sistema não a dá (um mtime anterior a 1970
    /// vem como `Some`). Quem decide por idade trata `None` como "não sei" e não apaga.
    pub modified: Option<SystemTime>,
}

/// O que uma entrada listada por `Folder::list` é, sem seguir link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListedKind {
    /// Arquivo regular, com o tamanho visto na listagem.
    File {
        len: u64,
    },
    Folder,
    Link,
    /// FIFO, socket, dispositivo.
    Other,
}

/// Uma entrada de `Folder::list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub name: OsString,
    pub kind: ListedKind,
}

/// O que `Folder::read_limited` leu.
#[derive(Debug)]
pub(crate) struct FileRead {
    pub bytes: Vec<u8>,
    /// O arquivo é do usuário que roda o processo e grupo e outros não têm nenhum acesso (`0o077`
    /// zerado), conferido no mesmo descritor da leitura (P-33 item 1). Fora do Unix não há como
    /// conferir e vale `true`.
    pub private: bool,
}

/// `sha256` do que `reader` entrega, lido em blocos.
fn hash_reader(mut reader: impl Read) -> io::Result<Hash32> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(Hash32(hasher.finalize().into()))
}

/// Como `hash_reader`, mas lê no máximo `max + 1` bytes e recusa (`InvalidInput`) se o que
/// chega passar de `max` (teto conferido no descritor aberto, P-41). A leitura pede ao `Read`
/// só o que falta para `max + 1`, então não consome além do teto. Com `max == u64::MAX` o `+1`
/// satura (o teto efetivo fica `u64::MAX`); os tetos usados no arca são muito menores.
fn hash_reader_limited(mut reader: impl Read, max: u64) -> io::Result<Hash32> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut pending = max.saturating_add(1);
    let mut total: u64 = 0;
    while pending > 0 {
        let want = usize::try_from(pending.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = reader.read(&mut buffer[..want])?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        hasher.update(&buffer[..read]);
        pending -= read as u64;
    }
    Ok(Hash32(hasher.finalize().into()))
}

/// Só um nome de arquivo desta pasta: nada de `/`, `.` ou `..` (as operações são relativas a ela).
fn plain_name(name: &str) -> io::Result<&str> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(name)
}

#[cfg(unix)]
mod imp {
    use super::{
        hash_reader, hash_reader_limited, plain_name, Entry, FileRead, Listed, ListedKind,
        OpenError,
    };
    use crate::manifest::Hash32;
    use rustix::fs::{
        flock, fstat, fsync, linkat, mkdirat, openat, renameat, statat, unlinkat, AtFlags, Dir,
        FileType, FlockOperation, Mode, OFlags, CWD,
    };
    use rustix::io::Errno;
    use rustix::process::geteuid;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};
    use std::time::{Duration, SystemTime};

    /// Uma pasta aberta. Todas as operações agem nela, não em um caminho refeito do zero.
    pub(crate) struct Folder {
        fd: OwnedFd,
    }

    /// A trava de uma pasta (`Folder::lock`): vale enquanto este valor existir.
    #[derive(Debug)]
    pub(crate) struct FolderLock {
        _fd: OwnedFd,
    }

    impl FolderLock {
        /// Trava o arquivo `path` (criado `0600` se faltar; um link no lugar é recusado, sem
        /// segui-lo) e devolve a guarda (P-31 item 4). Vale enquanto a guarda existir ou até o
        /// processo morrer. `WouldBlock` se outra abertura do mesmo arquivo já o tem. Não espera.
        pub(crate) fn on_file(path: &Path) -> io::Result<FolderLock> {
            let flags = OFlags::RDWR
                .union(OFlags::CREATE)
                .union(OFlags::NOFOLLOW)
                .union(OFlags::CLOEXEC);
            let fd = openat(CWD, path, flags, Mode::RUSR | Mode::WUSR)?;
            // mesma regra do `Folder::lock`: por descrição de arquivo aberto, solta no `close`
            flock(&fd, FlockOperation::NonBlockingLockExclusive)?;
            Ok(FolderLock { _fd: fd })
        }
    }

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::CLOEXEC);

    fn sync_fd(fd: &OwnedFd) -> io::Result<()> {
        super::probe::count_sync();
        match fsync(fd) {
            Ok(()) => Ok(()),
            Err(e) if e == Errno::INVAL => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Abre `name` (ou `..`) relativo a `fd`, ou ao diretório atual se ainda não há descritor:
    /// é o passo de `open_base`/`create_root_dir`, um componente por chamada.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn at(fd: &Option<OwnedFd>, name: &OsStr, flags: OFlags) -> Result<OwnedFd, Errno> {
        match fd {
            Some(f) => openat(f, name, flags, Mode::empty()),
            None => openat(CWD, name, flags, Mode::empty()),
        }
    }

    /// `O_PATH` para atravessar um componente sem exigir leitura do diretório (só busca, como um
    /// caminho único resolvido pelo kernel); existe no Linux e no Android. Nos demais Unix o
    /// caminho único de antes é mantido (sem `O_PATH` no macOS).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const WALK: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);

    /// Abre todos os componentes de `path` com `WALK` (segue link em cada um), devolvendo o
    /// descritor do último; `""` ou `.` abre o diretório atual.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_path_walking(path: &Path) -> Result<OwnedFd, Errno> {
        let mut fd: Option<OwnedFd> = None;
        for part in path.components() {
            fd = Some(match part {
                Component::RootDir => openat(CWD, "/", WALK, Mode::empty())?,
                Component::CurDir => continue,
                Component::ParentDir => at(&fd, OsStr::new(".."), WALK)?,
                Component::Normal(name) => at(&fd, name, WALK)?,
                Component::Prefix(_) => return Err(Errno::INVAL),
            });
        }
        match fd {
            Some(fd) => Ok(fd),
            None => openat(CWD, ".", WALK, Mode::empty()),
        }
    }

    /// A pasta de partida: segue links (é o que o consumidor escolheu). Abre um componente por
    /// vez com `openat`, então o caminho absoluto de `base` pode passar do `PATH_MAX`. Os
    /// componentes anteriores ao último usam `O_PATH` (só busca, sem exigir leitura do
    /// ancestral, como o caminho único de antes); só o último exige leitura, como antes. Cada
    /// componente segue link como o caminho único de antes seguia.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_base(base: &Path) -> Result<OwnedFd, OpenError> {
        let parts: Vec<Component> = base
            .components()
            .filter(|p| !matches!(p, Component::CurDir))
            .collect();
        let err = |e: Errno| OpenError::Io(e.into());
        let Some((last, heads)) = parts.split_last() else {
            // vazio (`""`) ou `.`: mantém o erro/abertura de antes
            return openat(CWD, base, DIR, Mode::empty()).map_err(err);
        };
        let mut fd: Option<OwnedFd> = None;
        for part in heads {
            fd = Some(match part {
                Component::RootDir => openat(CWD, "/", WALK, Mode::empty()).map_err(err)?,
                Component::ParentDir => at(&fd, OsStr::new(".."), WALK).map_err(err)?,
                Component::Normal(name) => at(&fd, name, WALK).map_err(err)?,
                Component::CurDir => continue,
                Component::Prefix(_) => {
                    return Err(OpenError::Io(io::ErrorKind::InvalidInput.into()))
                }
            });
        }
        match last {
            Component::RootDir => openat(CWD, "/", DIR, Mode::empty()).map_err(err),
            Component::ParentDir => at(&fd, OsStr::new(".."), DIR).map_err(err),
            Component::Normal(name) => at(&fd, name, DIR).map_err(err),
            Component::CurDir => openat(CWD, base, DIR, Mode::empty()).map_err(err),
            Component::Prefix(_) => Err(OpenError::Io(io::ErrorKind::InvalidInput.into())),
        }
    }

    /// Fora do Linux/Android: caminho único, como antes.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn open_base(base: &Path) -> Result<OwnedFd, OpenError> {
        openat(CWD, base, DIR, Mode::empty()).map_err(|e| OpenError::Io(e.into()))
    }

    /// Cria `path` (e as pastas que faltarem) com `0o700`, componente a componente a partir de
    /// `/` (absoluto) ou do diretório atual (relativo): o caminho absoluto pode passar do
    /// `PATH_MAX`. Os componentes são abertos com `O_PATH` (só busca, sem exigir leitura do
    /// ancestral) e o que falta nasce com `mkdirat` (`Mode::RWXU`); componente que já existe
    /// segue link, como o `create_dir_all` de antes, e pasta que já existe fica como está.
    /// Empilha em `created` cada pasta que **esta chamada** criou (a raiz e os ancestrais que
    /// faltavam, do mais raso ao mais fundo), inclusive as criadas antes de uma falha no meio.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn create_root_dir(path: &Path, created: &mut Vec<PathBuf>) -> io::Result<()> {
        if path.as_os_str().is_empty() {
            return std::fs::create_dir_all(path);
        }
        let mut fd: Option<OwnedFd> = None;
        let mut walk = if path.is_absolute() {
            PathBuf::new()
        } else {
            std::env::current_dir()?
        };
        for part in path.components() {
            walk.push(part.as_os_str());
            match part {
                Component::RootDir => fd = Some(openat(CWD, "/", WALK, Mode::empty())?),
                Component::CurDir => continue,
                Component::ParentDir => fd = Some(at(&fd, OsStr::new(".."), WALK)?),
                Component::Normal(name) => {
                    let next = match at(&fd, name, WALK) {
                        Ok(next) => next,
                        Err(Errno::NOENT) => {
                            let made = match &fd {
                                Some(f) => mkdirat(f, name, Mode::RWXU),
                                None => mkdirat(CWD, name, Mode::RWXU),
                            };
                            match made {
                                Ok(()) => created.push(walk.clone()),
                                Err(Errno::EXIST) => {}
                                Err(e) => return Err(e.into()),
                            }
                            at(&fd, name, WALK.union(OFlags::NOFOLLOW))?
                        }
                        Err(e) => return Err(e.into()),
                    };
                    fd = Some(next);
                }
                Component::Prefix(_) => return Err(io::ErrorKind::InvalidInput.into()),
            }
        }
        if fd.is_none() {
            // `""` ou `.`: não há componente a criar
            return std::fs::create_dir_all(path);
        }
        Ok(())
    }

    /// Remove a pasta vazia `path` pelo nome, abrindo o pai componente a componente com
    /// `O_PATH` (o caminho pode passar do `PATH_MAX` e o pai não precisa ser legível):
    /// `unlinkat(AT_REMOVEDIR)`, que não segue link no último nome.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn remove_root_dir(path: &Path) -> io::Result<()> {
        let (Some(name), Some(parent)) = (path.file_name(), path.parent()) else {
            return std::fs::remove_dir(path);
        };
        let dir = open_path_walking(parent)?;
        unlinkat(&dir, name, AtFlags::REMOVEDIR)?;
        Ok(())
    }

    /// Fora do Linux/Android: cria componente a componente com `0o700`, como o ramo
    /// Linux/Android, registrando em `created` só as pastas que esta chamada criou (da mais
    /// rasa à mais funda; um `AlreadyExists` de pasta existente não é registrado).
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn create_root_dir(path: &Path, created: &mut Vec<PathBuf>) -> io::Result<()> {
        if path.as_os_str().is_empty() {
            return std::fs::create_dir_all(path);
        }
        let mut walk = if path.is_absolute() {
            PathBuf::new()
        } else {
            std::env::current_dir()?
        };
        for part in path.components() {
            walk.push(part.as_os_str());
            if !matches!(part, Component::Normal(_)) {
                continue;
            }
            let mut builder = std::fs::DirBuilder::new();
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&walk) {
                Ok(()) => created.push(walk.clone()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && walk.is_dir() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Fora do Linux/Android: remove pelo caminho, como antes.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn remove_root_dir(path: &Path) -> io::Result<()> {
        std::fs::remove_dir(path)
    }

    /// Remove a pasta vazia `relative` sob `base` sem seguir link em nenhum componente de
    /// `relative`: `base` (escolhida por quem chama) pode ter link no caminho e não precisa
    /// ser legível (`O_PATH` no Linux/Android, como em `open_path_walking`); cada componente
    /// depois dela é aberto com `O_PATH|O_NOFOLLOW`, e o último nome sai por
    /// `unlinkat(AT_REMOVEDIR)`, que também não segue link.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn remove_dir_beneath(base: &Path, relative: &Path) -> io::Result<()> {
        let (Some(name), Some(parent)) = (relative.file_name(), relative.parent()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let mut fd = open_path_walking(base)?;
        for part in parent.components() {
            let Component::Normal(component) = part else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            fd = match openat(&fd, component, WALK.union(OFlags::NOFOLLOW), Mode::empty()) {
                Ok(next) => next,
                Err(e) if e == Errno::LOOP || e == Errno::NOTDIR => {
                    return Err(io::ErrorKind::NotADirectory.into())
                }
                Err(e) => return Err(e.into()),
            };
        }
        unlinkat(&fd, name, AtFlags::REMOVEDIR).map_err(Into::into)
    }

    /// Demais Unix (sem `O_PATH`): abre `base` por caminho, como antes, e desce `relative`
    /// sem seguir link (`Folder::open_beneath`).
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn remove_dir_beneath(base: &Path, relative: &Path) -> io::Result<()> {
        let (Some(name), Some(parent)) = (relative.file_name(), relative.parent()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let folder = Folder::open_beneath(base, parent).map_err(|e| match e {
            OpenError::NotAFolder => io::Error::from(io::ErrorKind::NotADirectory),
            OpenError::Io(e) => e,
        })?;
        unlinkat(&folder.fd, name, AtFlags::REMOVEDIR).map_err(Into::into)
    }

    /// Uma subpasta de `fd`, sem seguir link.
    fn open_subfolder(fd: &OwnedFd, name: &OsStr) -> Result<OwnedFd, OpenError> {
        super::probe::count_open();
        match openat(fd, name, DIR.union(OFlags::NOFOLLOW), Mode::empty()) {
            Ok(next) => Ok(next),
            // `ELOOP` (link) ou `ENOTDIR` (não é pasta; algumas plataformas o dão para link)
            Err(e) if e == Errno::LOOP || e == Errno::NOTDIR => Err(OpenError::NotAFolder),
            Err(e) => Err(OpenError::Io(e.into())),
        }
    }

    impl Folder {
        /// Abre `base` (que pode passar por links: é o que o consumidor escolheu) e desce
        /// `relative` de pasta em pasta, cada uma com `O_NOFOLLOW`: um link no meio vira
        /// `NotAFolder`, nunca é seguido. `O_NOFOLLOW` só vale para o último componente de cada
        /// `openat`, por isso não se abre o caminho inteiro de uma vez.
        pub(crate) fn open_beneath(base: &Path, relative: &Path) -> Result<Folder, OpenError> {
            let mut fd = open_base(base)?;
            for part in relative.components() {
                let Component::Normal(name) = part else {
                    return Err(OpenError::NotAFolder);
                };
                fd = open_subfolder(&fd, name)?;
            }
            Ok(Folder { fd })
        }

        /// Abre `base` (seguindo links, com `O_PATH` nos componentes, sem exigir leitura dela)
        /// e desce `relative` sem seguir link em nenhum componente, abrindo só o último como
        /// pasta legível. Usado pelo `restore` para ancorar a raiz criada sob um ancestral sem
        /// permissão de leitura (P-45 (B)).
        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub(crate) fn open_anchored(base: &Path, relative: &Path) -> Result<Folder, OpenError> {
            let parts: Vec<Component> = relative.components().collect();
            let Some((last, heads)) = parts.split_last() else {
                return Folder::open_beneath(base, relative);
            };
            let mut fd = open_path_walking(base).map_err(|e| OpenError::Io(e.into()))?;
            for part in heads {
                let Component::Normal(name) = part else {
                    return Err(OpenError::NotAFolder);
                };
                fd = match openat(&fd, *name, WALK.union(OFlags::NOFOLLOW), Mode::empty()) {
                    Ok(next) => next,
                    Err(e) if e == Errno::LOOP || e == Errno::NOTDIR => {
                        return Err(OpenError::NotAFolder)
                    }
                    Err(e) => return Err(OpenError::Io(e.into())),
                };
            }
            let Component::Normal(name) = last else {
                return Err(OpenError::NotAFolder);
            };
            let fd = match openat(&fd, *name, DIR.union(OFlags::NOFOLLOW), Mode::empty()) {
                Ok(next) => next,
                Err(e) if e == Errno::LOOP || e == Errno::NOTDIR => {
                    return Err(OpenError::NotAFolder)
                }
                Err(e) => return Err(OpenError::Io(e.into())),
            };
            Ok(Folder { fd })
        }

        /// Fora do Linux/Android (sem `O_PATH`): `open_beneath` exige leitura em `base` (limite
        /// conhecido do restore sob pai sem leitura nesses sistemas).
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        pub(crate) fn open_anchored(base: &Path, relative: &Path) -> Result<Folder, OpenError> {
            Folder::open_beneath(base, relative)
        }

        /// Uma subpasta direta desta pasta, com `O_NOFOLLOW` (um componente por chamada, como em
        /// `open_beneath`): link ou arquivo é `NotAFolder`.
        pub(crate) fn open_child(&self, name: &OsStr) -> Result<Folder, OpenError> {
            Ok(Folder {
                fd: open_subfolder(&self.fd, name)?,
            })
        }

        /// Como `open_child`, mas cria com `0o700` (`mkdirat` + `fsync` da pasta) se não existe;
        /// link ou arquivo continua `NotAFolder`. Se outro processo criou no meio-tempo, reabre
        /// sem seguir link. `name` tem de ser um componente simples (sem `.`, `..`, `/` ou NUL);
        /// esta função não o confere: o chamador de produção valida o caminho inteiro antes
        /// (`validate_path`).
        pub(crate) fn create_child(&self, name: &OsStr) -> Result<Folder, OpenError> {
            match open_subfolder(&self.fd, name) {
                Ok(fd) => Ok(Folder { fd }),
                Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                    #[cfg(test)]
                    super::probe::run_create_child_hook(name);
                    match mkdirat(&self.fd, name, Mode::RWXU) {
                        Ok(()) => sync_fd(&self.fd).map_err(OpenError::Io)?,
                        Err(e) if e == Errno::EXIST => {}
                        Err(e) => return Err(OpenError::Io(e.into())),
                    }
                    open_subfolder(&self.fd, name).map(|fd| Folder { fd })
                }
                other => other.map(|fd| Folder { fd }),
            }
        }

        /// A pasta (o descritor) pode ser alterada por grupo ou outros (`0o022`)? Só Unix.
        pub(crate) fn writable_by_others(&self) -> io::Result<bool> {
            Ok(fstat(&self.fd)?.st_mode & 0o022 != 0)
        }

        /// A pasta não tem nenhuma entrada além de `.` e `..`? Não faz `stat` em nada (como o
        /// `read_dir().next()` ser `None`); erro na leitura da listagem sobe.
        pub(crate) fn is_empty(&self) -> io::Result<bool> {
            for entry in Dir::read_from(&self.fd)? {
                let entry = entry?;
                if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                    return Ok(false);
                }
            }
            Ok(true)
        }

        /// Como `open_beneath`, mas cria o que falta (`mkdirat`, `0o700`). `base` tem de existir.
        /// Cada pasta criada entra em `created` (caminho completo) **na hora**, mesmo que uma
        /// seguinte falhe, para quem chama poder desfazer. Um link no meio do caminho é recusado
        /// (`NotAFolder`) e nada é criado através dele.
        pub(crate) fn create_beneath(
            base: &Path,
            relative: &Path,
            created: &mut Vec<PathBuf>,
        ) -> Result<Folder, OpenError> {
            let root = Folder {
                fd: open_base(base)?,
            };
            root.create_beneath_under(base, relative, created)
        }

        /// Como `create_beneath`, mas descendo do descritor desta pasta: `root` é o caminho
        /// usado para montar os caminhos registrados em `created` (o chamador escolhe a
        /// grafia), e um link em qualquer componente de `relative` é recusado sem ser seguido.
        pub(crate) fn create_beneath_under(
            &self,
            root: &Path,
            relative: &Path,
            created: &mut Vec<PathBuf>,
        ) -> Result<Folder, OpenError> {
            let mut fd = self.fd.try_clone().map_err(OpenError::Io)?;
            let mut walk = root.to_path_buf();
            for part in relative.components() {
                let Component::Normal(name) = part else {
                    return Err(OpenError::NotAFolder);
                };
                walk.push(name);
                fd = match open_subfolder(&fd, name) {
                    Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                        match mkdirat(&fd, name, Mode::RWXU) {
                            Ok(()) => {
                                created.push(walk.clone());
                                // a entrada da pasta nova precisa ser durável no pai (P-33 item 3)
                                sync_fd(&fd).map_err(OpenError::Io)?;
                            }
                            // outro processo criou no meio-tempo: reabre e confere abaixo
                            Err(e) if e == Errno::EXIST => {}
                            Err(e) => return Err(OpenError::Io(e.into())),
                        }
                        open_subfolder(&fd, name)?
                    }
                    other => other?,
                };
            }
            Ok(Folder { fd })
        }

        /// Abre outra pasta a partir desta, descendo `relative` sem seguir link (normalmente
        /// `relative` vazio devolve um clone desta).
        pub(crate) fn open_relative(&self, relative: &Path) -> Result<Folder, OpenError> {
            let mut fd = self.fd.try_clone().map_err(OpenError::Io)?;
            for part in relative.components() {
                let Component::Normal(name) = part else {
                    return Err(OpenError::NotAFolder);
                };
                fd = open_subfolder(&fd, name)?;
            }
            Ok(Folder { fd })
        }

        /// Outro descritor para a mesma pasta aberta (o `flock` é por descrição de arquivo
        /// aberto: o clone mantém a trava enquanto qualquer um dos dois existir).
        pub(crate) fn try_clone(&self) -> io::Result<Folder> {
            Ok(Folder {
                fd: self.fd.try_clone()?,
            })
        }

        /// Grava `bytes` em `name` sem nunca deixar um arquivo pela metade: temporário
        /// `.tmp-<hex>` nesta pasta (`O_EXCL`, `O_NOFOLLOW`, `0o600`), `fsync`, `renameat` e
        /// `fsync` da pasta. Se falhar antes do `rename`, o temporário é apagado. Sobrescreve o
        /// destino, como o `rename(2)`.
        pub(crate) fn write_atomic(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
            let name = plain_name(name)?;
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).map_err(|_| io::Error::from(io::ErrorKind::Other))?;
            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let tmp = format!(".tmp-{suffix}");
            let result = (|| -> io::Result<()> {
                let flags = OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::EXCL
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC;
                let fd = openat(&self.fd, tmp.as_str(), flags, Mode::RUSR | Mode::WUSR)?;
                let mut file = File::from(fd);
                file.write_all(bytes)?;
                file.sync_all()?;
                renameat(&self.fd, tmp.as_str(), &self.fd, name)?;
                Ok(())
            })();
            if let Err(e) = result {
                let _ = unlinkat(&self.fd, tmp.as_str(), AtFlags::empty());
                return Err(e);
            }
            fsync(&self.fd)?;
            Ok(())
        }

        /// Grava `bytes` em `name` **sem nunca sobrescrever**: se o nome existe (arquivo, link ou
        /// pasta), devolve `AlreadyExists`. O conteúdo vai para um temporário `.tmp-<hex>` e é
        /// posto em `name` por `link`; sem hard link (FAT, FUSE), por `rename` exclusivo; sem os
        /// dois, criando `name` direto (`O_EXCL`), e aí uma queda no meio deixa o arquivo cortado.
        /// **Não sincroniza a pasta:** quem chama anota primeiro o que desfazer e então `sync`.
        pub(crate) fn write_new(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
            plain_name(name)?;
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).map_err(|_| io::Error::from(io::ErrorKind::Other))?;
            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let tmp = format!(".tmp-{suffix}");
            let placed = self.write_atomic(&tmp, bytes).map(|()| {
                match Err::<(), io::Error>(io::ErrorKind::Unsupported.into()) {
                    Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                        self.rename_new(&tmp, name)
                    }
                    other => other,
                }
            });
            // em todo retorno: o temporário tem o texto claro (depois do `rename` ele já não
            // existe), e a criação direta não pode precisar do dobro do espaço
            let _ = self.unlink(&tmp);
            match placed? {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => self.create_new(name, bytes),
                other => other,
            }
        }

        /// `rename` que não sobrescreve. `Unsupported` onde o sistema não o oferece.
        pub(super) fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
            #[cfg(test)]
            if let Some(error) = super::probe::run_rename_new_hook(from) {
                return Err(error);
            }
            #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
            {
                rustix::fs::renameat_with(
                    &self.fd,
                    plain_name(from)?,
                    &self.fd,
                    plain_name(to)?,
                    rustix::fs::RenameFlags::NOREPLACE,
                )
                .map_err(Into::into)
            }
            #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
            {
                let _ = (from, to);
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        /// Cria `name` direto, sem sobrescrever. Se a escrita falha, apaga o arquivo só se o nome
        /// ainda é o que esta chamada criou (conferir e apagar não são atômicos).
        fn create_new(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
            let name = plain_name(name)?;
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let fd = openat(&self.fd, name, flags, Mode::RUSR | Mode::WUSR)?;
            let mut file = File::from(fd);
            let result = file.write_all(bytes).and_then(|()| file.sync_all());
            if result.is_err() {
                self.unlink_if_same(&file, name);
            }
            result
        }

        /// Apaga `name` só se ele ainda é o arquivo aberto em `file` (dispositivo e inode).
        pub(super) fn unlink_if_same(&self, file: &File, name: &str) {
            let there = statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW);
            if let (Ok(ours), Ok(there)) = (fstat(file), there) {
                if ours.st_dev == there.st_dev && ours.st_ino == there.st_ino {
                    let _ = self.unlink(name);
                }
            }
        }

        /// Trava a pasta para este processo e devolve a guarda (P-33 item 7): a trava é solta
        /// quando a guarda sai de escopo ou quando o processo morre. `WouldBlock` se outra abertura
        /// da mesma pasta (deste ou de outro processo) já a tem. Não espera.
        pub(crate) fn lock(&self) -> io::Result<FolderLock> {
            // `flock` é por descrição de arquivo aberto: esta abertura conflita com qualquer outra
            // da mesma pasta, até no mesmo processo; o kernel a solta no `close` ou se o processo
            // morre. `EWOULDBLOCK` vira `ErrorKind::WouldBlock`.
            flock(&self.fd, FlockOperation::NonBlockingLockExclusive)?;
            Ok(FolderLock {
                _fd: self.fd.try_clone()?,
            })
        }

        /// `fsync` da própria pasta: torna duráveis as entradas criadas, renomeadas ou apagadas
        /// nela (o `fsync` de um arquivo não persiste o nome dele na pasta). `EINVAL` (sistema de
        /// arquivos que não sincroniza pasta) vale como ok; qualquer outro erro sobe.
        pub(crate) fn sync(&self) -> io::Result<()> {
            sync_fd(&self.fd)
        }

        /// `rename` dentro desta pasta. Sobrescreve o destino, como o `rename(2)`.
        pub(crate) fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            renameat(&self.fd, plain_name(from)?, &self.fd, plain_name(to)?).map_err(Into::into)
        }

        pub(crate) fn unlink(&self, name: &str) -> io::Result<()> {
            unlinkat(&self.fd, plain_name(name)?, AtFlags::empty()).map_err(Into::into)
        }

        /// Remove a subpasta `name` desta pasta, se estiver vazia.
        pub(crate) fn rmdir(&self, name: &str) -> io::Result<()> {
            unlinkat(&self.fd, plain_name(name)?, AtFlags::REMOVEDIR).map_err(Into::into)
        }

        /// Hard link `to` -> `from`, sem sobrescrever (`AlreadyExists`).
        pub(crate) fn link(&self, from: &str, to: &str) -> io::Result<()> {
            #[cfg(test)]
            if let Some(error) = super::probe::run_link_hook(from) {
                return Err(error);
            }
            linkat(
                &self.fd,
                plain_name(from)?,
                &self.fd,
                plain_name(to)?,
                AtFlags::empty(),
            )
            .map_err(Into::into)
        }

        /// O que `name` é, sem seguir link. `NotFound` se não existe.
        // `st_mtime_nsec` é `u32` em Linux 32 bits e `c_ulong` nos demais (rustix 1.1.6,
        // `linux_raw/fs/types.rs`): com `u32`, o `try_from` abaixo é "conversão inútil". Nenhum CI
        // roda em 32 bits, mas a conversão tem de servir nos dois.
        #[allow(clippy::useless_conversion)]
        pub(crate) fn stat(&self, name: &str) -> io::Result<Entry> {
            let st = statat(&self.fd, plain_name(name)?, AtFlags::SYMLINK_NOFOLLOW)?;
            Ok(Entry {
                is_file: FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                len: u64::try_from(st.st_size).unwrap_or(0),
                modified: u64::try_from(st.st_mtime).ok().and_then(|secs| {
                    let nanos = u32::try_from(st.st_mtime_nsec).unwrap_or(0);
                    SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
                }),
            })
        }

        /// Esta pasta (o descritor) ainda é a que está em `relative`, a partir de `base`? Compara
        /// dispositivo e inode do descritor com o do `statat` do caminho, que o kernel resolve de
        /// uma vez (1 syscall, sem abrir descritor): um ancestral renomeado, removido ou trocado por
        /// outra pasta dá `false`. `relative` é relativo a `base`, então o `PATH_MAX` só o limita pelo
        /// comprimento relativo (<= 4094 no scan). Só o ÚLTIMO componente não segue link: um
        /// ancestral intermediário trocado por link para a mesma pasta passa (limite escrito).
        ///
        /// Caminho longo demais para o sistema (`ENAMETOOLONG`: o `PATH_MAX` do Linux é 4096, o do
        /// macOS e dos BSD é 1024, lido de memória e não conferido no SDK) é "não conferível" e
        /// devolve `true`, como o scan era antes desta conferência. Abortar ali faria o scan falhar
        /// TODA vez numa árvore funda, onde o #429 sem a conferência funcionava.
        pub(crate) fn is_still_at(&self, base: &Folder, relative: &Path) -> io::Result<bool> {
            let ours = fstat(&self.fd)?;
            match statat(&base.fd, relative, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(there) => Ok(
                    FileType::from_raw_mode(there.st_mode) == FileType::Directory
                        && there.st_dev == ours.st_dev
                        && there.st_ino == ours.st_ino,
                ),
                Err(e) if e == Errno::NAMETOOLONG => Ok(true),
                Err(e) if e == Errno::NOENT || e == Errno::NOTDIR => Ok(false),
                Err(e) => Err(e.into()),
            }
        }

        /// As entradas desta pasta (sem `.` e `..`), cada uma com o tipo visto por `statat` sem
        /// seguir link, na ordem do sistema de arquivos. Não monta caminho: `name` é só o
        /// componente, então o `PATH_MAX` não se aplica. Erro ao olhar uma entrada (inclusive uma
        /// que sumiu entre a leitura e o `statat`) sobe, não vira "ausente". Se a própria pasta
        /// foi removida depois de aberta, no Linux 7.3 (medido em ext e tmpfs) o `openat(fd, ".")`
        /// do backend linux_raw ainda abre e a listagem sai vazia, sem erro; no backend libc
        /// (macOS) a fonte do `rustix` 1.1.6 (`backend/libc/fs/dir.rs:123-127`) trata `ENOENT` de
        /// `openat` como iteração vazia — não medido.
        pub(crate) fn list(&self) -> io::Result<Vec<Listed>> {
            self.list_impl(false)
        }

        /// Como `list`, mas pula (`continue`) a entrada que sumiu entre a leitura da pasta e o
        /// `statat` (`ENOENT`), em vez de falhar a listagem inteira: é o que `list_kept` e
        /// `list_conflict_losers` faziam por caminho (P-41).
        pub(crate) fn list_skipping_gone(&self) -> io::Result<Vec<Listed>> {
            self.list_impl(true)
        }

        fn list_impl(&self, skip_gone: bool) -> io::Result<Vec<Listed>> {
            let mut listed = Vec::new();
            for entry in Dir::read_from(&self.fd)? {
                let entry = entry?;
                let name = entry.file_name();
                if matches!(name.to_bytes(), b"." | b"..") {
                    continue;
                }
                #[cfg(test)]
                super::probe::run_list_entry_hook(OsStr::from_bytes(name.to_bytes()));
                let st = match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => st,
                    Err(e) if skip_gone && e == Errno::NOENT => continue,
                    Err(e) => return Err(e.into()),
                };
                let kind = match FileType::from_raw_mode(st.st_mode) {
                    FileType::RegularFile => ListedKind::File {
                        len: u64::try_from(st.st_size).unwrap_or(0),
                    },
                    FileType::Directory => ListedKind::Folder,
                    FileType::Symlink => ListedKind::Link,
                    _ => ListedKind::Other,
                };
                listed.push(Listed {
                    name: OsStr::from_bytes(name.to_bytes()).to_os_string(),
                    kind,
                });
            }
            Ok(listed)
        }

        /// `sha256` de um arquivo regular desta pasta. Link ou outra coisa: `InvalidInput`.
        /// Abre com `O_NOFOLLOW` e `O_NONBLOCK` (um FIFO não trava a abertura) e confere o tipo
        /// no descritor aberto, não no nome.
        pub(crate) fn sha256(&self, name: &str) -> io::Result<Hash32> {
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let fd = openat(&self.fd, plain_name(name)?, flags, Mode::empty()).map_err(|e| {
                if e == Errno::LOOP {
                    io::ErrorKind::InvalidInput.into()
                } else {
                    io::Error::from(e)
                }
            })?;
            if FileType::from_raw_mode(fstat(&fd)?.st_mode) != FileType::RegularFile {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            hash_reader(File::from(fd))
        }

        /// Como `sha256`, com teto `max` conferido no descritor aberto (P-41): arquivo regular de
        /// tamanho até `max` e leitura limitada a `max + 1` bytes (um arquivo que cresce depois do
        /// `fstat` é recusado com `InvalidInput`). Link, FIFO, pasta ou maior que `max`:
        /// `InvalidInput`; lê no máximo `max + 1` bytes.
        pub(crate) fn sha256_limited(&self, name: &str, max: u64) -> io::Result<Hash32> {
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let fd = openat(&self.fd, plain_name(name)?, flags, Mode::empty()).map_err(|e| {
                if e == Errno::LOOP {
                    io::ErrorKind::InvalidInput.into()
                } else {
                    io::Error::from(e)
                }
            })?;
            let st = fstat(&fd)?;
            let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || size > max {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            #[cfg(test)]
            super::probe::run_hash_read_hook();
            hash_reader_limited(File::from(fd), max)
        }

        /// Lê um arquivo regular desta pasta com teto de `max` bytes. Abre com `O_NOFOLLOW` e
        /// `O_NONBLOCK` e confere tipo e tamanho no descritor aberto, não no nome (P-33 item 6);
        /// a leitura para em `max + 1`, então um arquivo que cresce depois da conferência também
        /// é recusado. Link, FIFO, pasta ou maior que `max`: `InvalidInput`. Também diz se o
        /// arquivo é privado do dono (`FileRead::private`).
        pub(crate) fn read_limited(&self, name: &str, max: u64) -> io::Result<FileRead> {
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let fd = openat(&self.fd, plain_name(name)?, flags, Mode::empty()).map_err(|e| {
                if e == Errno::LOOP {
                    io::ErrorKind::InvalidInput.into()
                } else {
                    io::Error::from(e)
                }
            })?;
            let st = fstat(&fd)?;
            let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || size > max {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let mut bytes = Vec::new();
            File::from(fd)
                .take(max.saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > max {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let private = is_private(
                st.st_uid,
                geteuid().as_raw(),
                Mode::from_raw_mode(st.st_mode),
            );
            Ok(FileRead { bytes, private })
        }
    }

    /// O arquivo é de `euid` e grupo e outros não têm nenhum acesso. Quem não é o dono só cria
    /// arquivo com outro dono, então isso diz que quem gravou foi este usuário.
    pub(super) fn is_private(owner: u32, euid: u32, mode: Mode) -> bool {
        owner == euid && !mode.intersects(Mode::RWXG | Mode::RWXO)
    }
}

#[cfg(not(unix))]
mod imp {
    use super::{
        hash_reader, hash_reader_limited, plain_name, Entry, FileRead, Listed, ListedKind,
        OpenError,
    };
    use crate::disk::{create_private_dir, write_atomic};
    use crate::manifest::Hash32;
    use std::fs;
    use std::io::{self, Read};
    use std::path::{Path, PathBuf};

    /// Fora do Unix: ainda um caminho (sem a garantia contra a troca por link).
    pub(crate) struct Folder {
        path: PathBuf,
    }

    /// Fora do Unix não há trava de pasta: a guarda existe, mas não impede nada.
    #[derive(Debug)]
    pub(crate) struct FolderLock;

    /// Fora do Unix o caminho continua aberto de uma vez (sem o limite de componentes do
    /// Linux tratado aqui). Registra em `created` as pastas que faltavam, como o ramo Unix.
    pub(crate) fn create_root_dir(path: &Path, created: &mut Vec<PathBuf>) -> io::Result<()> {
        if path.as_os_str().is_empty() {
            return fs::create_dir_all(path);
        }
        let mut walk = if path.is_absolute() {
            PathBuf::new()
        } else {
            std::env::current_dir()?
        };
        for part in path.components() {
            walk.push(part.as_os_str());
            if !matches!(part, std::path::Component::Normal(_)) {
                continue;
            }
            match fs::create_dir(&walk) {
                Ok(()) => created.push(walk.clone()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && walk.is_dir() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Fora do Unix remove pelo caminho, como antes.
    pub(crate) fn remove_root_dir(path: &Path) -> io::Result<()> {
        fs::remove_dir(path)
    }

    /// Fora do Unix remove pelo caminho, como antes: o `Folder` não guarda descritor.
    pub(crate) fn remove_dir_beneath(base: &Path, relative: &Path) -> io::Result<()> {
        fs::remove_dir(base.join(relative))
    }

    impl FolderLock {
        pub(crate) fn on_file(_path: &Path) -> io::Result<FolderLock> {
            Ok(FolderLock)
        }
    }

    impl Folder {
        pub(crate) fn lock(&self) -> io::Result<FolderLock> {
            Ok(FolderLock)
        }

        pub(crate) fn open_beneath(base: &Path, relative: &Path) -> Result<Folder, OpenError> {
            let mut walk = base.to_path_buf();
            // como o ramo Unix (open_base), a base tem de existir e ser pasta mesmo com
            // `relative` vazio (antes só era conferida quando havia componente em `relative`)
            if relative.components().next().is_none() {
                match fs::metadata(&walk) {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => return Err(OpenError::Io(io::ErrorKind::NotADirectory.into())),
                    Err(e) => return Err(OpenError::Io(e)),
                }
            }
            for part in relative.components() {
                walk.push(part);
                match fs::symlink_metadata(&walk) {
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(_) => return Err(OpenError::NotAFolder),
                    Err(e) => return Err(OpenError::Io(e)),
                }
            }
            Ok(Folder { path: walk })
        }

        /// Fora do Unix o `Folder` guarda só o caminho: sem ancoragem por descritor (troca de
        /// link/junction pode redirecionar gravação e desfazer).
        pub(crate) fn open_anchored(base: &Path, relative: &Path) -> Result<Folder, OpenError> {
            Folder::open_beneath(base, relative)
        }

        /// Uma subpasta direta desta pasta (fora do Unix, sem a garantia contra link trocado).
        pub(crate) fn open_child(&self, name: &std::ffi::OsStr) -> Result<Folder, OpenError> {
            super::probe::count_open();
            let path = self.path.join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_dir() => Ok(Folder { path }),
                Ok(_) => Err(OpenError::NotAFolder),
                Err(e) => Err(OpenError::Io(e)),
            }
        }

        /// Como `open_child`, mas cria a pasta (`0o700`) se não existe. `name` tem de ser um
        /// componente simples (sem `.`, `..`, `/` ou NUL); os chamadores validam o caminho.
        pub(crate) fn create_child(&self, name: &std::ffi::OsStr) -> Result<Folder, OpenError> {
            let path = self.path.join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_dir() => Ok(Folder { path }),
                Ok(_) => Err(OpenError::NotAFolder),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    create_private_dir(&path).map_err(OpenError::Io)?;
                    Ok(Folder { path })
                }
                Err(e) => Err(OpenError::Io(e)),
            }
        }

        /// Fora do Unix não confere modo: como o `writable_by_others` de `Metadata` de antes.
        pub(crate) fn writable_by_others(&self) -> io::Result<bool> {
            Ok(false)
        }

        /// A pasta não tem nenhuma entrada? Erro na leitura da listagem sobe, como no Unix.
        pub(crate) fn is_empty(&self) -> io::Result<bool> {
            Ok(fs::read_dir(&self.path)?.next().transpose()?.is_none())
        }

        pub(crate) fn create_beneath(
            base: &Path,
            relative: &Path,
            created: &mut Vec<PathBuf>,
        ) -> Result<Folder, OpenError> {
            let mut walk = base.to_path_buf();
            if let Err(e) = fs::metadata(base) {
                return Err(OpenError::Io(e));
            }
            for part in relative.components() {
                walk.push(part);
                match fs::symlink_metadata(&walk) {
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(_) => return Err(OpenError::NotAFolder),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        create_private_dir(&walk).map_err(OpenError::Io)?;
                        created.push(walk.clone());
                    }
                    Err(e) => return Err(OpenError::Io(e)),
                }
            }
            Ok(Folder { path: walk })
        }

        pub(crate) fn create_beneath_under(
            &self,
            root: &Path,
            relative: &Path,
            created: &mut Vec<PathBuf>,
        ) -> Result<Folder, OpenError> {
            Folder::create_beneath(root, relative, created)
        }

        pub(crate) fn open_relative(&self, relative: &Path) -> Result<Folder, OpenError> {
            Folder::open_beneath(&self.path, relative)
        }

        pub(crate) fn try_clone(&self) -> io::Result<Folder> {
            Ok(Folder {
                path: self.path.clone(),
            })
        }

        pub(crate) fn write_atomic(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
            write_atomic(&self.path.join(plain_name(name)?), bytes)
        }

        /// Como no Unix: temporário `.tmp-<hex>` posto em `name` por `link`, que nunca
        /// sobrescreve; sem hard link, criação direta, e aí uma queda no meio deixa o arquivo
        /// cortado e a limpeza de uma escrita que falha apaga pelo nome.
        pub(crate) fn write_new(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
            plain_name(name)?;
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).map_err(|_| io::Error::from(io::ErrorKind::Other))?;
            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let tmp = format!(".tmp-{suffix}");
            let placed = self
                .write_atomic(&tmp, bytes)
                .map(|()| self.link(&tmp, name));
            let _ = self.unlink(&tmp);
            match placed? {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => self.create_new(name, bytes),
                other => other,
            }
        }

        fn create_new(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
            let path = self.path.join(plain_name(name)?);
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            let result = std::io::Write::write_all(&mut file, bytes).and_then(|()| file.sync_all());
            if result.is_err() {
                let _ = fs::remove_file(&path);
            }
            result
        }

        /// Fora do Unix não há descritor de pasta para sincronizar: sem efeito.
        pub(crate) fn sync(&self) -> io::Result<()> {
            super::probe::count_sync();
            Ok(())
        }

        pub(crate) fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            fs::rename(
                self.path.join(plain_name(from)?),
                self.path.join(plain_name(to)?),
            )
        }

        pub(crate) fn unlink(&self, name: &str) -> io::Result<()> {
            fs::remove_file(self.path.join(plain_name(name)?))
        }

        pub(crate) fn rmdir(&self, name: &str) -> io::Result<()> {
            fs::remove_dir(self.path.join(plain_name(name)?))
        }

        pub(crate) fn link(&self, from: &str, to: &str) -> io::Result<()> {
            fs::hard_link(
                self.path.join(plain_name(from)?),
                self.path.join(plain_name(to)?),
            )
        }

        pub(crate) fn stat(&self, name: &str) -> io::Result<Entry> {
            let meta = fs::symlink_metadata(self.path.join(plain_name(name)?))?;
            Ok(Entry {
                is_file: meta.file_type().is_file(),
                len: meta.len(),
                modified: meta.modified().ok(),
            })
        }

        /// Fora do Unix a pasta é um caminho, que o `open_child` e a listagem reresolvem a cada uso:
        /// um ancestral que mudou já falha ali, então não há o que conferir.
        pub(crate) fn is_still_at(&self, _base: &Folder, _relative: &Path) -> io::Result<bool> {
            Ok(true)
        }

        /// Fora do Unix a listagem usa o caminho: o limite de caminho do sistema continua valendo.
        pub(crate) fn list(&self) -> io::Result<Vec<Listed>> {
            self.list_impl(false)
        }

        /// Como `list`, mas pula a entrada que sumiu (`NotFound`), como o ramo Unix. A própria
        /// pasta que some antes do `read_dir` é erro (aqui o `Folder` é só um caminho).
        pub(crate) fn list_skipping_gone(&self) -> io::Result<Vec<Listed>> {
            self.list_impl(true)
        }

        fn list_impl(&self, skip_gone: bool) -> io::Result<Vec<Listed>> {
            let mut listed = Vec::new();
            for entry in fs::read_dir(&self.path)? {
                // erro daqui é da leitura da pasta, não de uma entrada que sumiu: sobe sempre
                // (no Windows um compartilhamento que cai pode vir como `NotFound` e encerrar o
                // iterador, e pular daria uma lista parcial com `Ok`)
                let entry = entry?;
                let file_type = match entry.file_type() {
                    Ok(file_type) => file_type,
                    Err(e) if skip_gone && e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                let kind = if file_type.is_symlink() {
                    ListedKind::Link
                } else if file_type.is_dir() {
                    ListedKind::Folder
                } else if file_type.is_file() {
                    let len = match entry.metadata() {
                        Ok(meta) => meta.len(),
                        Err(e) if skip_gone && e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e),
                    };
                    ListedKind::File { len }
                } else {
                    ListedKind::Other
                };
                listed.push(Listed {
                    name: entry.file_name(),
                    kind,
                });
            }
            Ok(listed)
        }

        pub(crate) fn sha256(&self, name: &str) -> io::Result<Hash32> {
            let path = self.path.join(plain_name(name)?);
            if !fs::symlink_metadata(&path)?.file_type().is_file() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            hash_reader(fs::File::open(path)?)
        }

        /// Fora do Unix confere pelo nome e lê com teto (sem a garantia contra a troca por link,
        /// como o `read_limited` daqui).
        pub(crate) fn sha256_limited(&self, name: &str, max: u64) -> io::Result<Hash32> {
            let path = self.path.join(plain_name(name)?);
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() || meta.len() > max {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            hash_reader_limited(fs::File::open(path)?, max)
        }

        /// Fora do Unix: confere pelo nome e lê (sem a garantia contra a troca por link).
        pub(crate) fn read_limited(&self, name: &str, max: u64) -> io::Result<FileRead> {
            let path = self.path.join(plain_name(name)?);
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() || meta.len() > max {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let mut bytes = Vec::new();
            fs::File::open(path)?
                .take(max.saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > max {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(FileRead {
                bytes,
                private: true,
            })
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    fn sha(bytes: &[u8]) -> Hash32 {
        Hash32(Sha256::digest(bytes).into())
    }

    #[test]
    fn open_beneath_descends_real_folders() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.path().join("secret/oauth")).unwrap();
        fs::write(tmp.path().join("secret/oauth/a"), b"x").unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("secret/oauth")).unwrap();
        assert_eq!(folder.sha256("a").unwrap(), sha(b"x"));
    }

    #[test]
    fn open_beneath_refuses_a_link_in_the_middle_and_never_follows_it() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::create_dir_all(tmp.path().join("secret")).unwrap();
        symlink(outside.path(), tmp.path().join("secret/oauth")).unwrap();
        let r = Folder::open_beneath(tmp.path(), Path::new("secret/oauth"));
        assert!(matches!(r, Err(OpenError::NotAFolder)));
    }

    /// `is_still_at` (P-45 item 3, I-1): a mesma pasta é `true`; renomeada, trocada por outra e
    /// ausente são `false`; um caminho longo demais para o sistema não é conferível e devolve `true`
    /// (o scan seguia assim antes da conferência), em vez de um erro que abortaria todo ciclo.
    #[test]
    fn is_still_at_tells_the_same_folder_from_a_moved_replaced_or_unreachable_one() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.path().join("a/b")).unwrap();
        let base = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let held = Folder::open_beneath(tmp.path(), Path::new("a/b")).unwrap();
        let mut errors = Vec::new();
        let mut check = |case: &str, got: io::Result<bool>, want: bool| {
            if !matches!(&got, Ok(g) if *g == want) {
                errors.push(format!("{case}: {got:?}, esperava {want}"));
            }
        };

        check(
            "mesma pasta",
            held.is_still_at(&base, Path::new("a/b")),
            true,
        );
        let too_long = "d/".repeat(2100);
        check(
            "caminho de 4200 bytes",
            held.is_still_at(&base, Path::new(&too_long)),
            true,
        );
        fs::rename(tmp.path().join("a"), tmp.path().join("a2")).unwrap();
        check(
            "avô renomeado",
            held.is_still_at(&base, Path::new("a/b")),
            false,
        );
        fs::create_dir_all(tmp.path().join("a/b")).unwrap();
        check(
            "trocada por outra",
            held.is_still_at(&base, Path::new("a/b")),
            false,
        );
        fs::write(tmp.path().join("f"), b"x").unwrap();
        check(
            "arquivo no caminho",
            held.is_still_at(&base, Path::new("f/b")),
            false,
        );
        assert!(errors.is_empty(), "{errors:#?}");
    }

    #[test]
    fn open_beneath_refuses_a_file_where_a_folder_should_be() {
        let tmp = TempDir::new();
        fs::write(tmp.path().join("secret"), b"x").unwrap();
        let r = Folder::open_beneath(tmp.path(), Path::new("secret"));
        assert!(matches!(r, Err(OpenError::NotAFolder)));
    }

    #[test]
    fn open_beneath_reports_a_missing_folder_as_not_found() {
        let tmp = TempDir::new();
        let r = Folder::open_beneath(tmp.path(), Path::new("secret"));
        assert!(matches!(r, Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound));
    }

    /// O prefixo de `base` segue link (é o caminho que o consumidor escolheu) e `.`/`..` no meio
    /// resolvem como num caminho único de antes; os componentes de `base` agora são um `openat`
    /// cada, então o caminho absoluto pode passar do `PATH_MAX`.
    #[test]
    fn open_beneath_follows_links_in_the_base_and_resolves_dots_inside_it() {
        let tmp = TempDir::new();
        let real = TempDir::new();
        fs::create_dir_all(real.path().join("sub")).unwrap();
        fs::write(real.path().join("sub/a"), b"x").unwrap();
        symlink(real.path(), tmp.path().join("link")).unwrap();
        let via_link = Folder::open_beneath(&tmp.path().join("link"), Path::new("sub")).unwrap();
        assert_eq!(via_link.sha256("a").unwrap(), sha(b"x"));
        let dotted = tmp.path().join("link").join("sub/../sub");
        let folder = Folder::open_beneath(&dotted, Path::new("")).unwrap();
        assert_eq!(folder.sha256("a").unwrap(), sha(b"x"));
    }

    #[test]
    fn create_root_dir_creates_missing_folders_0700_and_keeps_existing() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let existing = tmp.path().join("ja");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        let nested = existing.join("a/b");
        let mut created = Vec::new();
        create_root_dir(&nested, &mut created).unwrap();
        assert_eq!(created, vec![existing.join("a"), nested.clone()]);
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&existing), 0o755);
        assert_eq!(mode(&existing.join("a")), 0o700);
        assert_eq!(mode(&nested), 0o700);
        let mut again = Vec::new();
        create_root_dir(&nested, &mut again).unwrap();
        assert!(
            again.is_empty(),
            "pasta que já existia não entra: {again:?}"
        );
        fs::write(tmp.path().join("f"), b"x").unwrap();
        let blocked = tmp.path().join("f/x/y");
        let mut none = Vec::new();
        assert!(create_root_dir(&blocked, &mut none).is_err());
        assert!(none.is_empty());
        assert!(!blocked.exists());
    }

    /// Uma raiz relativa é registrada em `created` como caminho absoluto: duas raízes que
    /// apontam para o mesmo ancestral com grafias diferentes (relativa e absoluta) são
    /// reconhecidas como iguais na remoção.
    #[test]
    fn create_root_dir_records_absolute_paths_for_a_relative_root() {
        let unique = format!(
            ".arca-p45-rel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let cwd = std::env::current_dir().unwrap();
        let rel = PathBuf::from(&unique).join("a");
        let mut created = Vec::new();
        let result = create_root_dir(&rel, &mut created);
        let _ = fs::remove_dir_all(cwd.join(&unique));
        result.unwrap();
        assert_eq!(created, vec![cwd.join(&unique), cwd.join(&rel)]);
    }

    /// Registra o que foi criado mesmo quando uma pasta seguinte falha (`ENAMETOOLONG` no
    /// nome longo): o desfazer do `restore` precisa dela.
    #[test]
    fn create_root_dir_records_folders_created_before_a_failure() {
        let tmp = TempDir::new();
        let too_long = tmp.path().join("novo").join("x".repeat(300));
        let mut created = Vec::new();
        assert!(create_root_dir(&too_long, &mut created).is_err());
        assert_eq!(created, vec![tmp.path().join("novo")]);
    }

    /// `open_anchored`: segue link na base (escolha de quem configura a raiz), mas recusa link
    /// em qualquer componente do relativo, inclusive o último, e abre relativo vazio como
    /// `open_beneath(base, "")` (não é caminho do `restore` normal, mas fica fixado).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn open_anchored_follows_the_base_and_refuses_links_in_the_relative() {
        let base = TempDir::new();
        let real = TempDir::new();
        fs::create_dir_all(real.path().join("a/b")).unwrap();
        symlink(real.path(), base.path().join("link")).unwrap();
        let opened = Folder::open_anchored(&base.path().join("link"), Path::new("a/b")).unwrap();
        assert!(opened.is_empty().unwrap());
        let loose = TempDir::new();
        symlink(loose.path(), real.path().join("a/parafora")).unwrap();
        assert!(matches!(
            Folder::open_anchored(&base.path().join("link"), Path::new("a/parafora")),
            Err(OpenError::NotAFolder)
        ));
        assert!(matches!(
            Folder::open_anchored(&base.path().join("link"), Path::new("a/parafora/x")),
            Err(OpenError::NotAFolder)
        ));
        assert!(Folder::open_anchored(&base.path().join("link"), Path::new("")).is_ok());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn open_anchored_works_under_a_base_without_read_permission() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let blocked = tmp.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        create_root_dir(&blocked.join("p1/p2"), &mut Vec::new()).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o311)).unwrap();
        let opened = Folder::open_anchored(&blocked, Path::new("p1/p2"));
        let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));
        assert!(opened.is_ok(), "{:?}", opened.err());
    }

    #[test]
    fn remove_root_dir_removes_only_an_empty_folder() {
        let tmp = TempDir::new();
        let mut created = Vec::new();
        create_root_dir(&tmp.path().join("a/b"), &mut created).unwrap();
        remove_root_dir(&tmp.path().join("a/b")).unwrap();
        assert!(fs::symlink_metadata(tmp.path().join("a/b")).is_err());
        fs::write(tmp.path().join("a/keep"), b"x").unwrap();
        assert!(remove_root_dir(&tmp.path().join("a")).is_err());
        assert!(tmp.path().join("a/keep").exists());
    }

    /// O ancestral sem leitura (0311, só escrita e busca para o dono) continua atravessável:
    /// como o caminho único de antes, criar e remover a raiz só exigem busca (`x`) nos
    /// ancestrais (no Linux via `O_PATH`; criar/remover não leem o pai, só busca e escrita), e
    /// a leitura só aparece em `Folder::open_beneath` (a raiz aberta legível para ser lida e
    /// travada). Só distingue quando o processo NÃO é root (o CI é runner não-root): como root
    /// as permissões não barram e um `openat` legível passaria.
    #[test]
    fn root_helpers_work_under_a_parent_without_read_permission() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let blocked = tmp.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o311)).unwrap();
        let nested = blocked.join("a/b");
        let result = (|| -> io::Result<()> {
            create_root_dir(&nested, &mut Vec::new())?;
            let folder = Folder::open_beneath(&nested, Path::new("")).map_err(|e| match e {
                OpenError::Io(e) => e,
                OpenError::NotAFolder => io::ErrorKind::NotADirectory.into(),
            })?;
            assert!(folder.is_empty()?);
            remove_root_dir(&nested)?;
            remove_root_dir(&blocked.join("a"))?;
            Ok(())
        })();
        let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));
        result.unwrap();
        assert!(fs::symlink_metadata(blocked.join("a")).is_err());
    }

    #[test]
    fn remove_dir_beneath_removes_an_empty_folder_under_a_symlinked_base() {
        let base = TempDir::new();
        let real = TempDir::new();
        create_root_dir(&real.path().join("pai/filho"), &mut Vec::new()).unwrap();
        symlink(real.path(), base.path().join("link")).unwrap();
        remove_dir_beneath(&base.path().join("link"), Path::new("pai/filho")).unwrap();
        assert!(fs::symlink_metadata(real.path().join("pai/filho")).is_err());
        fs::write(real.path().join("pai/keep"), b"x").unwrap();
        assert!(remove_dir_beneath(&base.path().join("link"), Path::new("pai")).is_err());
        assert!(real.path().join("pai/keep").is_file());
    }

    #[test]
    fn remove_dir_beneath_refuses_a_link_in_the_relative_path() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::create_dir_all(outside.path().join("alvo")).unwrap();
        fs::create_dir_all(tmp.path().join("base/p1")).unwrap();
        fs::rename(tmp.path().join("base/p1"), tmp.path().join("base/p1-real")).unwrap();
        symlink(outside.path(), tmp.path().join("base/p1")).unwrap();
        let err = remove_dir_beneath(&tmp.path().join("base"), Path::new("p1/alvo")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory);
        assert!(outside.path().join("alvo").is_dir());
    }

    #[test]
    fn remove_dir_beneath_does_not_follow_a_link_at_the_last_name() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::create_dir_all(tmp.path().join("base")).unwrap();
        symlink(outside.path(), tmp.path().join("base/alvo")).unwrap();
        let err = remove_dir_beneath(&tmp.path().join("base"), Path::new("alvo")).unwrap_err();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = err;
        assert!(fs::symlink_metadata(tmp.path().join("base/alvo"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(outside.path().is_dir());
    }

    #[test]
    fn remove_dir_beneath_refuses_an_empty_relative_path() {
        let tmp = TempDir::new();
        let err = remove_dir_beneath(tmp.path(), Path::new("")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn remove_dir_beneath_works_when_the_base_has_no_read_permission() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let base = tmp.path().join("blocked");
        fs::create_dir(&base).unwrap();
        create_root_dir(&base.join("p1/p2"), &mut Vec::new()).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o311)).unwrap();
        let privileged = fs::read_dir(&base).is_ok();
        let (first, second) = if privileged {
            (Ok(()), Ok(()))
        } else {
            (
                remove_dir_beneath(&base, Path::new("p1/p2")),
                remove_dir_beneath(&base, Path::new("p1")),
            )
        };
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o755));
        if privileged {
            return;
        }
        first.unwrap();
        second.unwrap();
        assert!(fs::symlink_metadata(base.join("p1")).is_err());
    }

    #[test]
    fn is_empty_ignores_dot_entries_and_sees_any_entry() {
        let tmp = TempDir::new();
        create_root_dir(&tmp.path().join("vazia"), &mut Vec::new()).unwrap();
        let empty = Folder::open_beneath(&tmp.path().join("vazia"), Path::new("")).unwrap();
        assert!(empty.is_empty().unwrap());
        fs::write(tmp.path().join("vazia/x"), b"x").unwrap();
        assert!(!empty.is_empty().unwrap());
    }

    /// A propriedade que fecha o TOCTOU: depois de aberta, a pasta é a mesma mesmo que o caminho
    /// dela passe a apontar para outro lugar.
    #[test]
    fn an_opened_folder_keeps_acting_on_itself_after_its_path_is_swapped_for_a_link() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::create_dir_all(tmp.path().join("secret/sub")).unwrap();
        fs::write(tmp.path().join("secret/sub/cop"), b"original").unwrap();
        fs::write(outside.path().join("cop"), b"da pessoa").unwrap();

        let folder = Folder::open_beneath(tmp.path(), Path::new("secret/sub")).unwrap();
        // o atacante troca a pasta por um link para fora
        fs::rename(
            tmp.path().join("secret/sub"),
            tmp.path().join("secret/sub.real"),
        )
        .unwrap();
        symlink(outside.path(), tmp.path().join("secret/sub")).unwrap();

        folder.rename("cop", ".tmp-0").unwrap();
        folder.unlink(".tmp-0").unwrap();

        // agiu na pasta original (que agora se chama `sub.real`), nunca no destino do link
        assert!(!tmp.path().join("secret/sub.real/.tmp-0").exists());
        assert!(!tmp.path().join("secret/sub.real/cop").exists());
        assert_eq!(fs::read(outside.path().join("cop")).unwrap(), b"da pessoa");
        assert!(!outside.path().join(".tmp-0").exists());
    }

    #[test]
    fn sha256_refuses_a_link_named_like_a_file() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::write(outside.path().join("alvo"), b"x").unwrap();
        symlink(outside.path().join("alvo"), tmp.path().join("cop")).unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let err = folder.sha256("cop").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn link_does_not_overwrite_and_unlink_removes_only_the_name() {
        let tmp = TempDir::new();
        fs::write(tmp.path().join("a"), b"1").unwrap();
        fs::write(tmp.path().join("b"), b"2").unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let err = folder.link("a", "b").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(tmp.path().join("b")).unwrap(), b"2");
        folder.link("a", "c").unwrap();
        folder.unlink("a").unwrap();
        assert_eq!(fs::read(tmp.path().join("c")).unwrap(), b"1");
    }

    #[test]
    fn create_beneath_makes_the_missing_folders_0700_and_reports_them() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.path().join("a")).unwrap();
        let mut created = Vec::new();
        let folder = Folder::create_beneath(tmp.path(), Path::new("a/b/c"), &mut created).unwrap();
        // `a` já existia: só `b` e `c` foram criadas
        assert_eq!(
            created,
            vec![tmp.path().join("a/b"), tmp.path().join("a/b/c")]
        );
        for dir in &created {
            let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{dir:?}");
        }
        folder.write_atomic("x", b"1").unwrap();
        assert_eq!(fs::read(tmp.path().join("a/b/c/x")).unwrap(), b"1");
        // de novo: nada novo a criar
        let mut again = Vec::new();
        Folder::create_beneath(tmp.path(), Path::new("a/b/c"), &mut again).unwrap();
        assert!(again.is_empty());
    }

    /// P-33 item 7: uma pasta só tem uma trava por vez, entre aberturas diferentes (o que vale
    /// também entre processos); soltar a guarda libera.
    #[test]
    fn a_second_lock_on_the_same_folder_would_block_until_the_first_is_dropped() {
        let tmp = TempDir::new();
        let open = || Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let first = open().lock().unwrap();
        let err = open().lock().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(first);
        let again = open().lock();
        assert!(again.is_ok());
    }

    #[test]
    fn sync_works_on_an_opened_folder_and_create_beneath_syncs_each_parent() {
        let tmp = TempDir::new();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        folder.sync().unwrap();
        let before = probe::syncs();
        let mut created = Vec::new();
        Folder::create_beneath(tmp.path(), Path::new("a/b"), &mut created).unwrap();
        // duas pastas criadas, o pai de cada uma sincronizado
        assert_eq!(probe::syncs() - before, 2);
    }

    #[test]
    fn create_beneath_refuses_a_link_and_creates_nothing_through_it() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        symlink(outside.path(), tmp.path().join("sub")).unwrap();
        let mut created = Vec::new();
        let r = Folder::create_beneath(tmp.path(), Path::new("sub/novo/fundo"), &mut created);
        assert!(matches!(r, Err(OpenError::NotAFolder)));
        assert!(created.is_empty());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    /// A propriedade do TOCTOU para escrever: depois de aberta, a pasta recebe o arquivo mesmo que
    /// o caminho dela passe a apontar para outro lugar.
    #[test]
    fn write_atomic_on_an_opened_folder_ignores_a_path_swapped_for_a_link() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::create_dir_all(tmp.path().join("sub")).unwrap();
        let mut created = Vec::new();
        let folder = Folder::create_beneath(tmp.path(), Path::new("sub"), &mut created).unwrap();
        fs::rename(tmp.path().join("sub"), tmp.path().join("sub.real")).unwrap();
        symlink(outside.path(), tmp.path().join("sub")).unwrap();

        folder.write_atomic("novo.md", b"do manifest").unwrap();

        assert_eq!(
            fs::read(tmp.path().join("sub.real/novo.md")).unwrap(),
            b"do manifest"
        );
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn write_atomic_is_0600_replaces_the_destination_and_leaves_no_temporary() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        folder.write_atomic("a", b"um").unwrap();
        folder.write_atomic("a", b"dois").unwrap();
        assert_eq!(fs::read(tmp.path().join("a")).unwrap(), b"dois");
        let mode = fs::metadata(tmp.path().join("a"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    /// `write_new` grava `0600`, nunca troca o que já está no nome (arquivo, link solto ou
    /// pasta) e não deixa temporário, nos três caminhos: `link`; sem ele, `rename` exclusivo
    /// (FAT e FUSE recusam o `link`, em geral com `EPERM`); sem os dois, criação direta.
    #[test]
    fn write_new_creates_once_and_never_overwrites_with_or_without_hard_links() {
        use std::os::unix::fs::PermissionsExt;
        let mut errors: Vec<String> = Vec::new();
        let refuse = || Some(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        for way in ["link", "rename", "direta"] {
            let tmp = TempDir::new();
            let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
            let _link = (way != "link").then(|| probe::install_link_hook(move |_| refuse()));
            let renames = std::rc::Rc::new(std::cell::Cell::new(0));
            let seen = std::rc::Rc::clone(&renames);
            let _rename = probe::install_rename_new_hook(move |_| {
                seen.set(seen.get() + 1);
                (way == "direta").then(refuse).flatten()
            });

            folder.write_new("a", b"um").unwrap();
            // com `link` o `rename` nem é tentado
            assert_eq!(renames.get(), usize::from(way != "link"), "{way}");
            symlink("não existe", tmp.path().join("solto")).unwrap();
            fs::create_dir(tmp.path().join("pasta")).unwrap();
            for name in ["a", "solto", "pasta"] {
                let got = folder.write_new(name, b"dois").map_err(|e| e.kind());
                if got != Err(std::io::ErrorKind::AlreadyExists) {
                    errors.push(format!("{way}: gravar em {name} deu {got:?}"));
                }
            }

            if fs::read(tmp.path().join("a")).unwrap() != b"um" {
                errors.push(format!("{way}: o conteúdo foi trocado"));
            }
            let mode = fs::metadata(tmp.path().join("a"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{way}");
            let count = fs::read_dir(tmp.path()).unwrap().count();
            if count != 3 {
                errors.push(format!("{way}: {count} entradas na pasta, e não 3"));
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// O `rename` exclusivo do plano B move para um nome livre e recusa um ocupado. Sem este
    /// teste a criação direta esconderia um `rename` que nunca funciona.
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    #[test]
    fn rename_new_moves_to_a_free_name_and_refuses_a_taken_one() {
        let tmp = TempDir::new();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        fs::write(tmp.path().join("de"), b"um").unwrap();
        folder.rename_new("de", "para").unwrap();
        assert!(!tmp.path().join("de").exists());
        assert_eq!(fs::read(tmp.path().join("para")).unwrap(), b"um");

        fs::write(tmp.path().join("de"), b"dois").unwrap();
        let got = folder.rename_new("de", "para").map_err(|e| e.kind());
        assert_eq!(got, Err(std::io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(tmp.path().join("para")).unwrap(), b"um");
    }

    /// A limpeza de uma criação direta que falhou apaga o arquivo que ela criou, e não o que
    /// outro programa pôs no mesmo nome.
    #[test]
    fn unlink_if_same_removes_only_the_file_it_holds() {
        let tmp = TempDir::new();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        fs::write(tmp.path().join("a"), b"nosso").unwrap();
        let ours = fs::File::open(tmp.path().join("a")).unwrap();
        fs::write(tmp.path().join("novo"), b"da pessoa").unwrap();
        fs::rename(tmp.path().join("novo"), tmp.path().join("a")).unwrap();

        folder.unlink_if_same(&ours, "a");
        assert_eq!(fs::read(tmp.path().join("a")).unwrap(), b"da pessoa");

        let theirs = fs::File::open(tmp.path().join("a")).unwrap();
        folder.unlink_if_same(&theirs, "a");
        assert!(!tmp.path().join("a").exists());
    }

    /// Um FIFO no lugar do arquivo não pode travar a leitura (abrir um FIFO sem `O_NONBLOCK`
    /// espera um escritor para sempre).
    #[test]
    fn sha256_of_a_fifo_is_refused_instead_of_blocking() {
        use rustix::fs::{mknodat, FileType, Mode, CWD};
        let tmp = TempDir::new();
        mknodat(
            CWD,
            tmp.path().join("fifo"),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let err = folder.sha256("fifo").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn sha256_limited_checks_type_and_cap_on_the_opened_file() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::write(tmp.path().join("ok"), b"abc").unwrap();
        fs::write(tmp.path().join("grande"), b"abcd").unwrap();
        fs::write(outside.path().join("alvo"), b"abc").unwrap();
        symlink(outside.path().join("alvo"), tmp.path().join("link")).unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        assert_eq!(folder.sha256_limited("ok", 3).unwrap(), sha(b"abc"));
        for name in ["grande", "link"] {
            let err = folder.sha256_limited(name, 3).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
    }

    /// P-41: um FIFO ou uma pasta postos no lugar do arquivo não travam nem viram hash.
    #[test]
    fn sha256_limited_of_a_fifo_or_a_folder_is_refused_instead_of_blocking() {
        use rustix::fs::{mknodat, FileType, Mode, CWD};
        let tmp = TempDir::new();
        mknodat(
            CWD,
            tmp.path().join("fifo"),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        fs::create_dir(tmp.path().join("pasta")).unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        for name in ["fifo", "pasta"] {
            let err = folder.sha256_limited(name, u64::MAX).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
    }

    #[test]
    fn sha256_limited_refuses_a_file_that_grows_past_the_cap_after_the_stat() {
        let tmp = TempDir::new();
        let path = tmp.path().join("a");
        fs::write(&path, b"abc").unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let hook_path = path.clone();
        let hook: Box<dyn FnMut()> = Box::new(move || {
            let mut file = fs::OpenOptions::new()
                .append(true)
                .open(&hook_path)
                .unwrap();
            std::io::Write::write_all(&mut file, b"d").unwrap();
        });
        probe::set_hash_read_hook(Some(hook));
        let result = folder.sha256_limited("a", 3);
        probe::set_hash_read_hook(None);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read(&path).unwrap(), b"abcd");
    }

    #[test]
    fn create_child_creates_missing_and_refuses_a_link() {
        use std::ffi::OsStr;
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let outside = TempDir::new();
        symlink(outside.path(), tmp.path().join("link")).unwrap();
        fs::write(tmp.path().join("arquivo"), b"x").unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let before = probe::syncs();
        let child = folder.create_child(OsStr::new("novo")).unwrap();
        assert!(child.is_empty().unwrap());
        assert_eq!(probe::syncs() - before, 1);
        let mode = fs::metadata(tmp.path().join("novo"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        assert!(folder.create_child(OsStr::new("novo")).is_ok());
        assert_eq!(probe::syncs() - before, 1);
        assert!(matches!(
            folder.create_child(OsStr::new("link")),
            Err(OpenError::NotAFolder)
        ));
        assert!(matches!(
            folder.create_child(OsStr::new("arquivo")),
            Err(OpenError::NotAFolder)
        ));
        // outro processo cria a pasta entre o `open_child` e o `mkdirat`: `EXIST` reabre; o
        // `syncs` continua em `before + 1` (o `mkdirat` falhou com `EXIST`, não sincronizou)
        {
            let root = tmp.path().to_path_buf();
            let _hook = probe::install_create_child_hook(move |name| {
                if name == OsStr::new("corrida") {
                    fs::create_dir(root.join("corrida")).unwrap();
                }
            });
            let raced = folder.create_child(OsStr::new("corrida"));
            assert!(raced.is_ok());
            assert_eq!(probe::syncs() - before, 1);
            assert!(tmp.path().join("corrida").is_dir());
        }
        // outro processo cria um link no meio: depois do `EXIST` o `open_subfolder` recusa
        {
            let root = tmp.path().to_path_buf();
            let target = outside.path().to_path_buf();
            let _hook = probe::install_create_child_hook(move |name| {
                if name == OsStr::new("corrida_link") {
                    symlink(&target, root.join("corrida_link")).unwrap();
                }
            });
            assert!(matches!(
                folder.create_child(OsStr::new("corrida_link")),
                Err(OpenError::NotAFolder)
            ));
        }
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn hash_reader_limited_reads_at_most_max_plus_one_bytes() {
        use std::io::Cursor;
        let mut reader = Cursor::new(vec![0u8; 100_000]);
        let err = hash_reader_limited(&mut reader, 3).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(reader.position(), 4);
    }

    #[test]
    fn list_skipping_gone_skips_an_entry_that_vanishes_and_list_fails() {
        let tmp = TempDir::new();
        fs::write(tmp.path().join("a"), b"1").unwrap();
        fs::write(tmp.path().join("b"), b"2").unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let gone = tmp.path().join("a");
        let hook = || {
            let gone = gone.clone();
            Some(Box::new(move |name: &std::ffi::OsStr| {
                if name == std::ffi::OsStr::new("a") {
                    let _ = fs::remove_file(&gone);
                }
            }) as Box<dyn FnMut(&std::ffi::OsStr)>)
        };
        // primeiro a listagem tolerante: `a` existe no `readdir` e some antes do `statat`
        probe::set_list_entry_hook(hook());
        let tolerant = folder.list_skipping_gone();
        probe::set_list_entry_hook(None);
        let names: Vec<_> = tolerant
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("b")]);
        assert!(!tmp.path().join("a").exists());
        // depois a estrita, com `a` de volta: a entrada sumida vira erro
        fs::write(tmp.path().join("a"), b"1").unwrap();
        probe::set_list_entry_hook(hook());
        let strict = folder.list();
        probe::set_list_entry_hook(None);
        assert_eq!(strict.unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn read_limited_reads_up_to_the_limit_and_refuses_one_byte_more() {
        let tmp = TempDir::new();
        fs::write(tmp.path().join("ok"), b"12345").unwrap();
        fs::write(tmp.path().join("grande"), b"123456").unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        assert_eq!(folder.read_limited("ok", 5).unwrap().bytes, b"12345");
        assert_eq!(
            folder.read_limited("grande", 5).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            folder.read_limited("nao-existe", 5).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    /// P-33 item 1: dono e modo vêm do descritor lido. O dono só se testa pela função pura (criar
    /// arquivo de outro usuário pede privilégio).
    #[test]
    fn is_private_needs_our_owner_and_no_access_for_group_or_others() {
        use super::imp::is_private;
        use rustix::fs::Mode;
        let (me, other) = (1000, 1001);
        assert!(is_private(me, me, Mode::RUSR | Mode::WUSR));
        assert!(is_private(me, me, Mode::RUSR));
        assert!(!is_private(other, me, Mode::RUSR | Mode::WUSR));
        for loose in [Mode::RGRP, Mode::WGRP, Mode::ROTH, Mode::WOTH, Mode::XOTH] {
            assert!(!is_private(me, me, Mode::RUSR | Mode::WUSR | loose));
        }
    }

    #[test]
    fn read_limited_reports_whether_the_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        fs::write(tmp.path().join("a"), b"x").unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        for (mode, private) in [(0o600, true), (0o400, true), (0o644, false), (0o660, false)] {
            fs::set_permissions(tmp.path().join("a"), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                folder.read_limited("a", 8).unwrap().private,
                private,
                "{mode:o}"
            );
        }
    }

    #[test]
    fn read_limited_refuses_a_link_and_never_follows_it() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        fs::write(outside.path().join("alvo"), b"segredo").unwrap();
        symlink(outside.path().join("alvo"), tmp.path().join("cop")).unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        let err = folder.read_limited("cop", 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// Um FIFO no lugar do arquivo não pode travar a leitura.
    #[test]
    fn read_limited_of_a_fifo_or_a_folder_is_refused_instead_of_blocking() {
        use rustix::fs::{mknodat, FileType, Mode, CWD};
        let tmp = TempDir::new();
        mknodat(
            CWD,
            tmp.path().join("fifo"),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        fs::create_dir(tmp.path().join("pasta")).unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        for name in ["fifo", "pasta"] {
            let err = folder.read_limited(name, 1024).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
    }

    #[test]
    fn a_name_that_leaves_the_folder_is_refused() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.path().join("sub")).unwrap();
        fs::write(tmp.path().join("fora"), b"x").unwrap();
        let folder = Folder::open_beneath(tmp.path(), Path::new("sub")).unwrap();
        for name in ["../fora", "a/b", "..", ".", ""] {
            assert_eq!(
                folder.unlink(name).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{name:?}"
            );
        }
        assert!(tmp.path().join("fora").exists());
    }
}
