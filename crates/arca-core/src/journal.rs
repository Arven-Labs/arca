//! Diário em disco do `Engine::apply` (Fase 2a, PR 3c, P-27): o que fazer para voltar uma pasta
//! ao estado anterior se o processo morrer no meio da troca de arquivos.
//!
//! Um diário por raiz de classe (`<raiz>/.arca-apply-journal`, `0600`, só metadados, nunca
//! conteúdo). Fase `open`: a troca pode estar pela metade, a recuperação desfaz. Fase
//! `committed`: todos os arquivos já foram trocados, a recuperação só termina (apaga os
//! originais postos de lado). A recuperação nunca confia no texto do diário para escolher um
//! caminho e nunca sobrescreve nem apaga um arquivo cujo conteúdo não seja o que o diário
//! espera — a exceção é a varredura de temporários órfãos `.tmp-<16 hex>` regulares do
//! `write_atomic`, que não têm diário e são apagados em toda a árvore (P-44 5).

use crate::apply::{
    absent_in, is_reserved_name, is_temp_name, name_of, new_name, old_name, open_parent,
    remove_emptied_folders, sha_in, Kind, Planned,
};
use crate::dirfd::{Folder, ListedKind, OpenError};
use crate::disk::write_atomic;
use crate::engine::EngineError;
use crate::manifest::{validate_path_shape, Hash32, MAX_PATH_BYTES};
use crate::scan::open_in_chain;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Nome do diário dentro da raiz. Reservado: não entra no snapshot nem pode ser destino.
pub(crate) const JOURNAL_NAME: &str = ".arca-apply-journal";
const JOURNAL_VERSION: u8 = 1;
/// Um diário tem uns 230 bytes por arquivo trocado (caminho típico): o manifest aceita até
/// `MAX_FILES` arquivos e 64 MiB (`MAX_MANIFEST_JSON_BYTES`), e uma entrada do diário (caminho e
/// dois hashes) pesa quase o mesmo que a do manifest, então o diário tem o mesmo teto: se o
/// manifest coube, o `apply` dele também cabe (P-33 item 8). O mesmo teto vale ao gravar e ao ler,
/// para nunca gravar o que a recuperação não consegue ler.
pub(crate) const MAX_JOURNAL_BYTES: u64 = crate::manifest::MAX_MANIFEST_JSON_BYTES as u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Phase {
    Open,
    Committed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub n: usize,
    pub kind: Kind,
    /// Caminho relativo à raiz, com `/`.
    pub path: String,
    pub from_sha: Option<Hash32>,
    pub to_sha: Option<Hash32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Journal {
    pub version: u8,
    pub phase: Phase,
    pub entries: Vec<Entry>,
    /// Id do `apply` que gravou este diário e quantas raízes ele tem (P-33 item 2): a recuperação
    /// decide por `apply`, não por raiz. Os dois presentes ou os dois ausentes; um diário sem eles
    /// (gravado antes disto) vale como um `apply` de uma raiz só.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<usize>,
    /// Pastas (caminhos relativos à raiz, pai antes do filho) que **não existiam** quando o diário
    /// foi gravado e que o `apply` vai criar (P-33 item 4). Só a recuperação em fase `open` as usa,
    /// e só com `rmdir` (pasta vazia): uma que já existia nunca entra aqui.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<String>,
    /// Caminhos relativos à raiz dos originais que uma tentativa anterior de recuperação já
    /// moveu para `.arca-kept-<16 hex>` antes de falhar (P-44 1). O diário ficou, e a entrada
    /// correspondente já não tem mais o `.arca-old-<n>` para conferir; sem isto, a tentativa
    /// seguinte terminaria sem reportá-los. São nomes reservados e relativos à raiz, validados
    /// no `load` como os das entradas. Limites: um binário antigo recusa um diário com este
    /// campo preenchido (`CorruptJournal`, como `dirs`); um caminho anotado depois apagado pela
    /// pessoa continua no relato (é o que a tentativa anterior guardou, sem conferir o disco).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<String>,
}

/// O `apply` que reúne os diários de várias raízes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApplyGroup {
    id: String,
    peers: usize,
}

impl ApplyGroup {
    /// Id novo (16 bytes aleatórios em hex) para um `apply` de `peers` raízes.
    pub(crate) fn new(peers: usize) -> Result<ApplyGroup, EngineError> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| EngineError::Io(io::ErrorKind::Other))?;
        let id = random.iter().map(|b| format!("{b:02x}")).collect();
        Ok(ApplyGroup { id, peers })
    }
}

/// O que a recuperação de uma raiz fez.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct RootRecovery {
    /// Entradas devolvidas ao estado de origem.
    pub rolled_back: usize,
    /// Entradas terminadas (fase `committed`).
    pub completed: usize,
    /// Arquivos que a recuperação não tocou porque o disco não bate com o diário.
    pub kept: Vec<PathBuf>,
}

impl Journal {
    /// Diário `open` com as entradas de `planned` que ficam sob `root`.
    pub(crate) fn open(root: &Path, planned: &[Planned]) -> Journal {
        let entries = planned
            .iter()
            .filter(|p| p.root == root)
            .filter_map(|p| {
                let relative = p.dest.strip_prefix(root).ok()?;
                let path: Vec<_> = relative.iter().map(|c| c.to_string_lossy()).collect();
                Some(Entry {
                    n: p.n,
                    kind: p.kind,
                    path: path.join("/"),
                    from_sha: p.from_sha,
                    to_sha: p.to.as_ref().map(|t| t.sha256),
                })
            })
            .collect();
        Journal {
            version: JOURNAL_VERSION,
            phase: Phase::Open,
            entries,
            apply_id: None,
            peers: None,
            dirs: Vec::new(),
            kept: Vec::new(),
        }
    }

    /// Registra as pastas que o `apply` vai criar (ver `dirs`).
    pub(crate) fn with_dirs(mut self, dirs: Vec<String>) -> Journal {
        self.dirs = dirs;
        self
    }

    /// Marca o diário como parte de um `apply` de várias raízes.
    pub(crate) fn in_apply(mut self, group: &ApplyGroup) -> Journal {
        self.apply_id = Some(group.id.clone());
        self.peers = Some(group.peers);
        self
    }

    pub(crate) fn path(root: &Path) -> PathBuf {
        root.join(JOURNAL_NAME)
    }

    fn encode(&self) -> Result<Vec<u8>, EngineError> {
        let json = serde_json::to_vec(self).map_err(|_| EngineError::CorruptJournal)?;
        if json.len() as u64 > MAX_JOURNAL_BYTES {
            // antes de qualquer `stage`: o `apply` falha sem tocar em nada
            return Err(EngineError::JournalTooLarge);
        }
        Ok(json)
    }

    /// Grava de forma atômica (`0600`), trocando o diário que existir. Só para quem já é dono
    /// dele: o `apply` (marcar `committed`) e o `recover` (anotar `kept`, P-44 1); para criar,
    /// `create`.
    pub(crate) fn save(&self, root: &Path) -> Result<(), EngineError> {
        write_atomic(&Journal::path(root), &self.encode()?).map_err(io_error)
    }

    /// Cria o diário **sem sobrescrever** um que já exista (`Interrupted`): outro `apply` ou uma
    /// queda anterior é dono daquela raiz. Grava num arquivo de trabalho e o liga ao nome final
    /// com `hard_link`, que falha se o nome existe.
    pub(crate) fn create(&self, root: &Path) -> Result<(), EngineError> {
        let json = self.encode()?;
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| EngineError::Io(io::ErrorKind::Other))?;
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let staging = root.join(format!(".tmp-{hex}"));
        write_atomic(&staging, &json).map_err(io_error)?;
        let linked = fs::hard_link(&staging, Journal::path(root));
        let _ = fs::remove_file(&staging);
        match linked {
            // o nome do diário precisa ser durável antes de o `apply` mexer em qualquer arquivo
            // (P-33 item 3); o `fsync` do `write_atomic` cobriu o temporário, não este link
            Ok(()) => sync_root(root),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(EngineError::Interrupted),
            Err(e) => Err(io_error(e)),
        }
    }

    /// `None` se não existe. Link no lugar, grande demais, de outro dono ou legível por grupo ou
    /// outros (Unix), JSON inválido, versão ou fase desconhecida, campo a mais ou caminho que sai
    /// da raiz: `CorruptJournal`.
    pub(crate) fn load(root: &Path) -> Result<Option<Journal>, EngineError> {
        // abre o arquivo sem seguir link e confere tipo e tamanho no que foi aberto, na mesma
        // leitura (P-33 item 6): link, FIFO, pasta ou grande demais vale como corrupção
        let folder = match Folder::open_beneath(root, Path::new("")) {
            Ok(folder) => folder,
            Err(OpenError::NotAFolder) => return Err(EngineError::CorruptJournal),
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(OpenError::Io(e)) => return Err(io_error(e)),
        };
        let read = match folder.read_limited(JOURNAL_NAME, MAX_JOURNAL_BYTES) {
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                return Err(EngineError::CorruptJournal)
            }
            Err(e) => return Err(io_error(e)),
        };
        // P-33 item 1: o diário não é autenticado; só vale se for deste usuário e privado (a arca
        // sempre grava `0600`). Quem escreve na pasta sem ser o dono só cria arquivo de outro
        // dono, e esse é recusado aqui, antes de o conteúdo valer qualquer coisa. **Só Unix (P-46
        // 10):** fora dele `read_limited` devolve `private: true` fixo (não há como conferir dono
        // nem modo), então esta recusa nunca dispara e um diário forjado vale; o ramo não-Unix
        // de `dirfd.rs` também não é compilado pelo CI (só `ubuntu-24.04`)
        if !read.private {
            return Err(EngineError::CorruptJournal);
        }
        let journal: Journal =
            serde_json::from_slice(&read.bytes).map_err(|_| EngineError::CorruptJournal)?;
        journal.validate()?;
        Ok(Some(journal))
    }

    /// Versão conhecida, caminhos que ficam dentro da raiz e não são nomes de trabalho da
    /// arca (exceto os `.arca-kept-*` já guardados em `kept`), `n` sem repetição (entra no nome
    /// do temporário) e hashes coerentes com o tipo.
    /// Os caminhos valem pela forma (`validate_path_shape`), sem a regra dos caracteres de
    /// formatação (P-42b): o diário já está em disco, pode ser de versão anterior, e recusá-lo
    /// tira a recuperação da pessoa. Um diário novo só leva caminhos que passaram no `safe_join`.
    fn validate(&self) -> Result<(), EngineError> {
        if self.version != JOURNAL_VERSION {
            return Err(EngineError::CorruptJournal);
        }
        let group_fits = match (&self.apply_id, self.peers) {
            (None, None) => true,
            (Some(id), Some(peers)) => {
                id.len() == 32
                    && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    && peers >= 1
            }
            _ => false,
        };
        if !group_fits {
            return Err(EngineError::CorruptJournal);
        }
        let mut dir_seen = HashSet::new();
        for d in &self.dirs {
            let reserved = d.rsplit('/').next().is_some_and(is_reserved_name);
            if validate_path_shape(d).is_err() || reserved || !dir_seen.insert(d.as_str()) {
                return Err(EngineError::CorruptJournal);
            }
        }
        let mut kept_seen = HashSet::new();
        for k in &self.kept {
            let (parent, name) = k.rsplit_once('/').unwrap_or(("", k.as_str()));
            // sem `/` e na raiz (`parent` vazio) só vale o nome sozinho; `/algo` também parte em
            // `parent` vazio e não pode passar
            let parent_ok = match k.rsplit_once('/') {
                None => parent.is_empty(),
                Some(_) => !parent.is_empty() && validate_path_shape(parent).is_ok(),
            };
            let kept_name = name.starts_with(".arca-kept-") && is_reserved_name(name);
            if !parent_ok || !kept_name || !kept_seen.insert(k.as_str()) {
                return Err(EngineError::CorruptJournal);
            }
        }
        let mut seen = HashSet::new();
        let mut paths = HashSet::new();
        for e in &self.entries {
            let name = e.path.rsplit('/').next().unwrap_or(&e.path);
            let hashes_fit = match e.kind {
                Kind::Create => e.from_sha.is_none() && e.to_sha.is_some(),
                Kind::Update => e.from_sha.is_some() && e.to_sha.is_some(),
                Kind::Remove => e.from_sha.is_some() && e.to_sha.is_none(),
            };
            if validate_path_shape(&e.path).is_err()
                || is_reserved_name(name)
                || !seen.insert(e.n)
                // o mesmo arquivo duas vezes só serviria para multiplicar leituras (DoS)
                || !paths.insert(e.path.as_str())
                || !hashes_fit
            {
                return Err(EngineError::CorruptJournal);
            }
        }
        Ok(())
    }

    /// Existe algo no nome do diário (arquivo, link ou o que for)?
    pub(crate) fn exists(root: &Path) -> bool {
        fs::symlink_metadata(Journal::path(root)).is_ok()
    }

    pub(crate) fn remove(root: &Path) {
        let _ = fs::remove_file(Journal::path(root));
    }
}

fn io_error(e: io::Error) -> EngineError {
    EngineError::Io(e.kind())
}

/// `fsync` da pasta da raiz.
fn sync_root(root: &Path) -> Result<(), EngineError> {
    match Folder::open_beneath(root, Path::new("")) {
        Ok(folder) => folder.sync().map_err(io_error),
        Err(OpenError::NotAFolder) => Err(EngineError::Io(io::ErrorKind::NotADirectory)),
        Err(OpenError::Io(e)) => Err(io_error(e)),
    }
}

fn dest_of(root: &Path, entry: &Entry) -> PathBuf {
    let mut dest = root.to_path_buf();
    dest.extend(entry.path.split('/'));
    dest
}

/// Uma pasta já aberta (sem seguir link) e o caminho dela, só para montar o que vai em `kept`.
/// Toda conferência e toda ação da recuperação agem em `folder`, nunca num caminho refeito do
/// zero (P-29 item 1).
pub(crate) struct Slot<'a> {
    pub(crate) folder: &'a Folder,
    pub(crate) dir: &'a Path,
}

/// Remove `name` se for um arquivo regular (nunca segue link, nunca apaga pasta).
fn remove_if_regular(folder: &Folder, name: &str) {
    if folder.stat(name).is_ok_and(|e| e.is_file) {
        let _ = folder.unlink(name);
    }
}

/// Apaga o original de lado `name` se for um arquivo regular. Diferente de `remove_if_regular`,
/// uma falha do `unlink` (que não seja "não existe") é devolvida: o diário `committed` só pode
/// sair quando o original saiu de fato, senão a sobra ficaria sem diário e sem aviso (P-44).
fn remove_aside(folder: &Folder, name: &str) -> Result<(), EngineError> {
    if !folder.stat(name).is_ok_and(|e| e.is_file) {
        return Ok(());
    }
    match folder.unlink(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(EngineError::CleanupBlocked(e.kind())),
    }
}

/// Só nos testes: ponto da varredura de `remove_orphan_temporaries` observado pela costura,
/// antes de `open_in_chain` abrir a pasta. O caminho passado ao gancho é `root.join(prefix)`
/// (`root` para a raiz), então cada teste filtra pela sua pasta temporária mesmo com os testes em
/// paralelo.
#[cfg(all(test, unix))]
type BeforeOpenHook = Box<dyn FnMut(&Path) + Send>;

#[cfg(all(test, unix))]
static BEFORE_OPEN_HOOKS: std::sync::Mutex<Vec<(usize, BeforeOpenHook)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(all(test, unix))]
static NEXT_SWEEP_HOOK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(all(test, unix))]
fn run_before_open_hooks(path: &Path) {
    let mut hooks = BEFORE_OPEN_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    for (_, hook) in hooks.iter_mut() {
        hook(path);
    }
}

#[cfg(all(test, unix))]
pub(crate) struct BeforeOpenHookGuard(usize);

#[cfg(all(test, unix))]
impl Drop for BeforeOpenHookGuard {
    fn drop(&mut self) {
        BEFORE_OPEN_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != self.0);
    }
}

/// Só nos testes: instala um gancho chamado antes de `open_in_chain` na varredura de
/// `remove_orphan_temporaries`; o `Drop` do guard tira o gancho.
#[cfg(all(test, unix))]
#[must_use]
pub(crate) fn install_before_open_hook<F>(hook: F) -> BeforeOpenHookGuard
where
    F: FnMut(&Path) + Send + 'static,
{
    let id = NEXT_SWEEP_HOOK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    BEFORE_OPEN_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((id, Box::new(hook)));
    BeforeOpenHookGuard(id)
}

/// Apaga temporários órfãos do `write_atomic` (`.tmp-<16 hex minúsculo>`, arquivo regular) em
/// toda a árvore de `root`, sem seguir link (P-44 5, P-25). O `recover` chama isto sob a trava
/// das raízes, antes de remover os diários: se a varredura falhar, os diários ficam e a próxima
/// tentativa reporta de novo `kept`/`completed` (a recuperação é idempotente). Um `.tmp-*` pode
/// ter a versão antiga de um segredo (a classe `secret`), nunca entra no snapshot e não tem
/// diário que o nomeie.
///
/// Percorre com os descritores em cadeia (`scan::open_in_chain`, no máximo `OPEN_CHAIN` pastas
/// abertas) e uma pilha de caminhos relativos, como o `scan`: profundidade não estoura a pilha
/// nem o `ulimit -n`. Só apaga arquivo regular com o nome exato, sem conferir dono, tamanho nem
/// hash (é nome reservado da arca); link, pasta, FIFO e nome que não é UTF-8 ficam, e uma pasta
/// com nome não-UTF-8 também não é descida (os temporários dentro dela ficam). Pasta cujo
/// caminho relativo tem `rel.len() + 2 > MAX_PATH_BYTES` (o menor arquivo filho possível não
/// cabe no manifest, o mesmo critério do `scan`) não é descida: o `apply`/`restore` não cria
/// temporário ali (só o diário mora na raiz, que é visitada). Raiz ausente é pulada. Erro de
/// abrir, listar ou apagar sobe como `Io(kind)` (P-44 (3): o texto do Warden é genérico) e para a
/// varredura (as raízes seguintes e o restante da pasta ficam para a próxima chamada), mas os
/// diários ainda não saíram; `NotFound` de uma pasta ou arquivo que sumiu no meio da varredura é
/// pulado (inclusive de `list`: uma entrada sumindo depois do `readdir` deixa os outros `.tmp`
/// daquela pasta para a chamada seguinte).
///
/// Limites: a conferência contra troca de pasta (`Folder::is_still_at` em `open_in_chain`) só vê
/// o último componente do caminho relativo, e a pasta corrente pode ser renomeada entre `list` e
/// `unlink` (o `unlink` age no fd, como no `scan`); fora do Unix o `Folder` é por caminho (P-46
/// 10). **Escritor concorrente sem a trava da arca:** o Warden grava login OAuth com o mesmo
/// nome `.tmp-<16 hex>` na raiz `secret` (`FileCredentialStore`/`write_login_atomically`), sem
/// pegar a trava da pasta; a varredura pode apagar esse temporário vivo e fazer o `save`
/// falhar. O Warden precisa deixar de usar esse nome (ou pegar a mesma trava/retentar) **antes
/// de subir o `rev`** para um que tenha esta varredura.
///
/// Serve a três pastas: as raízes ligadas (o `recover`, `age = None`, sob a trava das raízes), a
/// pasta de conflitos (`Engine::sweep_conflict_orphans`, `age = Some(..)`, sem trava) e a pasta
/// do estado (`Engine::sweep_state_orphans`, `age = Some(..)`, sob a trava do estado).
///
/// `descend`: `false` olha só os arquivos de `root`, sem entrar em subpasta.
///
/// `age`: `None` apaga todos, sem ler o mtime. `Some((now, min_age))` só apaga o arquivo regular
/// com idade (`now` menos o mtime) igual ou maior que `min_age`, e deixa o de mtime no futuro ou
/// que o sistema não dá (`None`: anterior a 1970 no Unix). Um erro de E/S ao ler o mtime (que
/// não seja `NotFound`) sobe como `Err`. A idade só protege quem nasce com o mtime de agora: o
/// temporário do `clear_conflict_losers` é um `rename` e herda o mtime da cópia (ver a docstring
/// de `Engine::sweep_conflict_orphans`). Não desce em pasta cujo caminho relativo passa de
/// `MAX_PATH_BYTES`. Devolve quantos apagou.
pub(crate) fn remove_orphan_temporaries(
    root: &Path,
    age: Option<(SystemTime, Duration)>,
    descend: bool,
) -> Result<usize, EngineError> {
    let base = match Folder::open_beneath(root, Path::new("")) {
        Ok(base) => base,
        Err(OpenError::NotAFolder) => return Err(EngineError::LocalChanges),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotADirectory => {
            return Err(EngineError::LocalChanges)
        }
        Err(OpenError::Io(e)) => return Err(io_error(e)),
    };
    let mut removed = 0;
    let mut stack = vec![String::new()];
    let mut chain: Vec<(String, Folder)> = Vec::new();
    while let Some(prefix) = stack.pop() {
        #[cfg(all(test, unix))]
        let target = root.join(&prefix);
        #[cfg(all(test, unix))]
        run_before_open_hooks(&target);
        let folder = match open_in_chain(root, &base, &prefix, &mut chain) {
            Ok(folder) => folder,
            Err(OpenError::NotAFolder) => continue,
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(OpenError::Io(e)) => return Err(io_error(e)),
        };
        let listed = match folder.list() {
            Ok(listed) => listed,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_error(e)),
        };
        for entry in listed {
            let name = entry.name;
            let Some(name) = name.to_str() else {
                continue;
            };
            match entry.kind {
                ListedKind::Folder if descend => {
                    let rel = if prefix.is_empty() {
                        name.to_string()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    if rel.len() + 2 <= MAX_PATH_BYTES {
                        stack.push(rel);
                    }
                }
                ListedKind::File { .. } if is_temp_name(name) => {
                    if let Some((now, min_age)) = age {
                        let modified = match folder.stat(name) {
                            Ok(entry) if entry.is_file => entry.modified,
                            // virou link, pasta ou outro tipo depois da listagem: não é mais o
                            // que listamos. Reduz a janela do `unlink` em pasta (que aborta a
                            // varredura), mas não a fecha: uma troca entre o `stat` e o `unlink`
                            // ainda dá `EISDIR`
                            Ok(_) => continue,
                            // sumiu entre a listagem e a leitura: nada a apagar
                            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                            Err(e) => return Err(io_error(e)),
                        };
                        // mtime no futuro (`Err`) ou ilegível (`None`): fica
                        let old_enough = modified
                            .is_some_and(|m| now.duration_since(m).is_ok_and(|a| a >= min_age));
                        if !old_enough {
                            continue;
                        }
                    }
                    match folder.unlink(name) {
                        Ok(()) => removed += 1,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(io_error(e)),
                    }
                }
                _ => {}
            }
        }
    }
    Ok(removed)
}

/// Recupera as raízes de `roots` (P-33 item 2). Lê **todos** os diários antes de tocar em
/// qualquer raiz (um ilegível em qualquer uma recusa tudo) e decide por `apply`, não por raiz:
/// o marcador `committed` só é gravado depois de **todos** os arquivos de **todas** as raízes
/// estarem trocados, então se alguma raiz do `apply` o tem, todas terminam; senão, todas voltam.
/// Se faltam raízes do `apply` entre as de `roots` e nenhuma tem o marcador, a que falta pode
/// tê-lo: `IncompleteApply`, sem tocar em nada. Os diários só saem depois de **todas** as raízes
/// recuperadas e de a varredura de temporários órfãos passar (P-44 5): uma falha na varredura
/// mantém os diários, então a próxima tentativa reporta de novo `kept`/`completed` (idempotente);
/// mesmo sem diário, `recover` varre e apaga `.tmp-<16 hex>` regulares.
pub(crate) fn recover_all(roots: &[PathBuf]) -> Result<RootRecovery, EngineError> {
    let mut loaded = Vec::new();
    for root in roots {
        if let Some(journal) = Journal::load(root)? {
            loaded.push((root, journal));
        }
    }
    let phases = decide_phases(&loaded)?;
    let mut total = RootRecovery::default();
    for ((root, journal), phase) in loaded.iter_mut().zip(phases) {
        let done = recover_with(root, journal, phase)?;
        total.rolled_back += done.rolled_back;
        total.completed += done.completed;
        total.kept.extend(done.kept);
    }
    let mut swept: Vec<&PathBuf> = Vec::new();
    for root in roots {
        if swept.contains(&root) {
            continue;
        }
        swept.push(root);
        remove_orphan_temporaries(root, None, true)?;
    }
    for (root, _) in &loaded {
        Journal::remove(root);
    }
    Ok(total)
}

/// A fase com que cada diário de `loaded` é recuperado, na mesma ordem.
fn decide_phases(loaded: &[(&PathBuf, Journal)]) -> Result<Vec<Phase>, EngineError> {
    let mut phases: Vec<Phase> = loaded.iter().map(|(_, j)| j.phase).collect();
    let mut seen: Vec<&str> = Vec::new();
    for (_, journal) in loaded {
        let Some(id) = journal.apply_id.as_deref() else {
            continue; // sem id: um `apply` de uma raiz só, decide pelo próprio marcador
        };
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        let group: Vec<usize> = (0..loaded.len())
            .filter(|&i| loaded[i].1.apply_id.as_deref() == Some(id))
            .collect();
        let peers = journal.peers.unwrap_or(1);
        // o mesmo `apply` não pode ter números de raízes diferentes nem mais diários que raízes
        if group.iter().any(|&i| loaded[i].1.peers != journal.peers) || group.len() > peers {
            return Err(EngineError::CorruptJournal);
        }
        let committed = group.iter().any(|&i| loaded[i].1.phase == Phase::Committed);
        if !committed && group.len() < peers {
            return Err(EngineError::IncompleteApply);
        }
        let phase = if committed {
            Phase::Committed
        } else {
            Phase::Open
        };
        for &i in &group {
            phases[i] = phase;
        }
    }
    Ok(phases)
}

/// Recupera uma raiz sozinha, decidindo pelo próprio marcador. `None` se não há diário. Atalho
/// dos testes de uma raiz só; o motor usa `recover_all`.
#[cfg(test)]
pub(crate) fn recover_root(root: &Path) -> Result<Option<RootRecovery>, EngineError> {
    let Some(mut journal) = Journal::load(root)? else {
        remove_orphan_temporaries(root, None, true)?;
        return Ok(None);
    };
    let phase = journal.phase;
    let recovery = recover_with(root, &mut journal, phase)?;
    remove_orphan_temporaries(root, None, true)?;
    Journal::remove(root);
    Ok(Some(recovery))
}

/// Abre a pasta do destino para a recuperação. `Io` que não seja `InvalidInput` (caminho
/// malformado, inalcançável após `validate`) vira `FolderBlocked` com o mesmo `kind`, nas duas
/// fases (P-44): link no caminho segue `LocalChanges`.
fn open_recovery_folder(root: &Path, dest: &Path) -> Result<Option<Folder>, EngineError> {
    match open_parent(root, dest) {
        Ok(folder) => Ok(folder),
        Err(EngineError::Io(kind)) if kind != io::ErrorKind::InvalidInput => {
            Err(EngineError::FolderBlocked(kind))
        }
        Err(other) => Err(other),
    }
}

/// Recupera uma raiz como se o diário estivesse em `phase`. Não apaga o diário. Os caminhos
/// já guardados em `journal.kept` por uma tentativa anterior entram no `kept` devolvido.
fn recover_with(
    root: &Path,
    journal: &mut Journal,
    phase: Phase,
) -> Result<RootRecovery, EngineError> {
    let mut recovery = RootRecovery {
        kept: journal
            .kept
            .iter()
            .map(|rel| kept_path(root, rel))
            .collect(),
        ..RootRecovery::default()
    };
    match phase {
        Phase::Committed => {
            // todos os arquivos foram trocados: falta o que o `finish` faria. Mas o marcador pode
            // ter sobrevivido a uma volta em memória interrompida (erro em outra raiz), então o
            // original de lado só sai se o destino está mesmo no estado novo.
            for i in 0..journal.entries.len() {
                let e = journal.entries[i].clone();
                let dest = dest_of(root, &e);
                // sem a pasta (ou a raiz) não há nada dela para terminar; para `Update`/`Remove`,
                // um link no caminho é `LocalChanges` e uma pasta que nem abre (`FolderBlocked`)
                // mantém o diário (P-44); `Create` não tem original de lado a limpar (como em `finish`,
                // P-44 (2)): pasta linkada ou sem permissão não pode prender o diário (um
                // `.arca-new-<n>` que tenha sobrado fica na pasta que não abre)
                let folder = match open_recovery_folder(root, &dest) {
                    Ok(Some(folder)) => folder,
                    Ok(None) => continue,
                    Err(_) if e.kind == Kind::Create => continue,
                    Err(other) => return Err(other),
                };
                let dir = dest
                    .parent()
                    .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))?;
                let slot = Slot {
                    folder: &folder,
                    dir,
                };
                let name = name_of(&dest)?;
                remove_if_regular(&folder, &new_name(e.n));
                if e.kind == Kind::Create {
                    continue;
                }
                let aside = old_name(e.n);
                // só "não existe" dispensa a entrada: qualquer outro erro mantém o diário (P-44)
                match folder.stat(&aside) {
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(EngineError::CleanupBlocked(err.kind())),
                }
                let in_place = match (e.kind, sha_in(&folder, name)) {
                    (Kind::Update, Ok(Some(sha))) => Some(sha) == e.to_sha,
                    (Kind::Remove, Ok(None)) => true,
                    _ => false,
                };
                if in_place {
                    remove_aside(&folder, &aside)?;
                    if e.kind == Kind::Remove {
                        remove_emptied_folders(root, &dest);
                    }
                } else {
                    keep(
                        &slot,
                        &aside,
                        &mut recovery.kept,
                        Some((root, &mut *journal)),
                    )?;
                }
            }
            recovery.completed = journal.entries.len();
        }
        Phase::Open => {
            for i in (0..journal.entries.len()).rev() {
                let e = journal.entries[i].clone();
                let dest = dest_of(root, &e);
                let Some(folder) = open_recovery_folder(root, &dest)? else {
                    continue;
                };
                let dir = dest
                    .parent()
                    .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))?;
                let slot = Slot {
                    folder: &folder,
                    dir,
                };
                let name = name_of(&dest)?;
                let scratch = new_name(e.n);
                remove_if_regular(&folder, &scratch);
                match e.kind {
                    Kind::Create => {
                        // só o que nós pusemos: conteúdo diferente é da pessoa
                        if matches!(sha_in(&folder, name), Ok(Some(sha)) if Some(sha) == e.to_sha) {
                            remove_if_ours(
                                &slot,
                                name,
                                &scratch,
                                e.to_sha,
                                &mut recovery.kept,
                                Some((root, &mut *journal)),
                            )?;
                        }
                    }
                    Kind::Update | Kind::Remove => {
                        restore_original(&e, &slot, name, root, journal, &mut recovery.kept)?;
                    }
                }
            }
            recovery.rolled_back = journal.entries.len();
            remove_created_dirs(root, &journal.dirs);
        }
    }
    Ok(recovery)
}

/// Remove as pastas que o `apply` interrompido ia criar (P-33 item 4), do filho para o pai, só
/// com `rmdir`: pasta com qualquer coisa dentro, que sumiu ou com link no caminho fica como está.
fn remove_created_dirs(root: &Path, dirs: &[String]) {
    for dir in dirs.iter().rev() {
        let relative = Path::new(dir);
        let (Some(parent), Some(name)) = (
            relative.parent(),
            relative.file_name().and_then(|n| n.to_str()),
        ) else {
            continue;
        };
        if let Ok(folder) = Folder::open_beneath(root, parent) {
            let _ = folder.rmdir(name);
        }
    }
}

/// Devolve `.arca-old-<n>` a `name` se, e só se, o disco bate com o diário. Nunca sobrescreve
/// conteúdo que não seja o que a própria arca pôs.
fn restore_original(
    entry: &Entry,
    slot: &Slot,
    name: &str,
    root: &Path,
    journal: &mut Journal,
    kept: &mut Vec<PathBuf>,
) -> Result<(), EngineError> {
    let folder = slot.folder;
    let aside = old_name(entry.n);
    let scratch = new_name(entry.n);
    match folder.stat(&aside) {
        // o original nem chegou a ser movido
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error(e)),
        Ok(meta) if !meta.is_file => {
            keep(slot, &aside, kept, Some((root, &mut *journal)))?;
            return Ok(());
        }
        Ok(_) => {}
    }
    if !matches!(sha_in(folder, &aside), Ok(Some(sha)) if Some(sha) == entry.from_sha) {
        keep(slot, &aside, kept, Some((root, &mut *journal)))?;
        return Ok(());
    }
    let free = match sha_in(folder, name) {
        Ok(None) => true,
        // o novo que a arca pôs: tira de lá conferindo o que saiu, nunca por cima
        Ok(Some(sha)) if entry.kind == Kind::Update && Some(sha) == entry.to_sha => remove_if_ours(
            slot,
            name,
            &scratch,
            entry.to_sha,
            kept,
            Some((root, &mut *journal)),
        )?,
        // qualquer outro conteúdo (ou link, ou pasta) é da pessoa: o original fica de lado
        _ => false,
    };
    if !free {
        keep(slot, &aside, kept, Some((root, &mut *journal)))?;
        return Ok(());
    }
    // `link` falha se alguém criou o destino no meio-tempo
    match folder.link(&aside, name) {
        Ok(()) => {
            let _ = folder.unlink(&aside);
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            keep(slot, &aside, kept, Some((root, &mut *journal)))?;
        }
        Err(e) => return Err(io_error(e)),
    }
    Ok(())
}

/// Tira `name` do caminho **se for o que a arca pôs** (`expected`). Conferir o hash e depois
/// remover deixaria uma janela para uma edição concorrente; por isso se move primeiro para
/// `scratch` (um `rename` atômico), confere o que foi movido e só então apaga. O que não for o
/// esperado volta, sem sobrescrever (se o destino foi recriado, vai para `kept`).
pub(crate) fn remove_if_ours(
    slot: &Slot,
    name: &str,
    scratch: &str,
    expected: Option<Hash32>,
    kept: &mut Vec<PathBuf>,
    record: Option<(&Path, &mut Journal)>,
) -> Result<bool, EngineError> {
    let folder = slot.folder;
    absent_in(folder, scratch)?;
    match folder.rename(name, scratch) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_error(e)),
    }
    if matches!(sha_in(folder, scratch), Ok(Some(sha)) if Some(sha) == expected) {
        let _ = folder.unlink(scratch);
        return Ok(true);
    }
    match folder.link(scratch, name) {
        Ok(()) => {
            let _ = folder.unlink(scratch);
            Ok(false)
        }
        Err(e) => {
            keep(slot, scratch, kept, record)?;
            if e.kind() == io::ErrorKind::AlreadyExists {
                Ok(false)
            } else {
                Err(io_error(e))
            }
        }
    }
}

/// Registra em `kept` um arquivo que a recuperação não tocou. Se for um arquivo regular, ele é
/// renomeado para `.arca-kept-<16 hex do sha256>` (nome reservado, único pelo conteúdo): o nome
/// `.arca-old-<n>` colidiria com o próximo `apply`. Sem sucesso, fica onde está.
///
/// **P-44 1 (diário que fica):** quando o `recover` faz parte de uma tentativa com diário
/// (`record`), o nome `.arca-kept-*` é anotado no diário **antes** do `unlink` do nome antigo,
/// com o arquivo ainda preso aos dois nomes (`link` + `unlink`): se a tentativa morrer depois,
/// ou o `recover` falhar numa entrada seguinte, a próxima recuperação lê `Journal::kept` e o
/// reporta de novo, em vez de só achar `NotFound` no `.arca-old-<n>`. Se gravar o diário falhar,
/// o nome antigo fica onde está (o `unlink` não roda) e a recuperação para; a gravação pode ter
/// trocado o diário antes de falhar no `fsync` da pasta, e aí a próxima tentativa relê a entrada
/// (nada se perde). O caminho no diário é relativo à raiz e vai como está em `journal.kept`;
/// `kept` devolvido pode repetir o caminho do destino (dois originais de mesmo conteúdo, ou o
/// retry de um `keep` que já tinha anotado o caminho no diário).
///
/// **Destino já existente (P-44 5):** se `.arca-kept-<16 hex>` já existe com o **mesmo** `sha256`
/// inteiro (os 16 hex do nome são só 64 dos 256 bits), o original de lado é uma cópia idêntica e
/// é apagado: o conteúdo continua no destino. Com outro conteúdo (a pessoa editou o destino, ou
/// colisão de 64 bits) nada é apagado e o original fica como `.arca-old-<n>`. **Limites:** a
/// conferência e o `unlink` não são atômicos e, neste ramo, nada prende o original (no `link`
/// que dá certo o inode fica preso por um 2º nome). Quem, do mesmo usuário, (a) trocar o
/// conteúdo do original depois da reconferência, perde o conteúdo **novo** do original (o antigo
/// segue no destino); quem (b) editar ou substituir o `.arca-kept-*` depois de o hash dele ser
/// lido faz o `unlink` apagar a única cópia do conteúdo **antigo**. A reconferência do original
/// logo antes do `unlink` só estreita (a): `keeping_an_original_that_changed_before_the_recheck_does_not_delete_it`
/// prova a mudança anterior ao `link`, não a posterior à reconferência; (b) não tem fechamento
/// sem mover e conferir (como `remove_if_ours`). O braço `Err(_)` do `link` (um erro que não é
/// `AlreadyExists` não pode chegar ao `unlink`) é provado por
/// `keeping_when_the_link_fails_for_another_reason_does_not_delete_the_original`.
/// **O ramo "destino
/// com outro conteúdo" não é resolvido:** o original continua como `.arca-old-<n>` sem diário e
/// um `apply` com um item de mesmo `n` naquela pasta dá `Io(AlreadyExists)` até a pessoa mover
/// ou apagar o arquivo. **`kept` pode repetir o caminho do destino** (dois originais de mesmo
/// conteúdo): a contagem de originais guardados não é a de `kept`.
pub(crate) fn keep(
    slot: &Slot,
    name: &str,
    kept: &mut Vec<PathBuf>,
    record: Option<(&Path, &mut Journal)>,
) -> Result<(), EngineError> {
    let folder = slot.folder;
    let old_path = slot.dir.join(name);
    if !folder.stat(name).is_ok_and(|e| e.is_file) {
        kept.push(old_path);
        return Ok(());
    }
    let Ok(sha) = folder.sha256(name) else {
        kept.push(old_path);
        return Ok(());
    };
    let target = format!(".arca-kept-{}", &sha.to_string()[..16]);
    match folder.link(name, &target) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if folder.sha256(&target).ok() != Some(sha) || folder.sha256(name).ok() != Some(sha) {
                kept.push(old_path);
                return Ok(());
            }
        }
        Err(_) => {
            kept.push(old_path);
            return Ok(());
        }
    }
    if let Some((root, journal)) = record {
        let relative = relative_for_kept(root, slot.dir, &target)?;
        if !journal.kept.iter().any(|k| k == &relative) {
            journal.kept.push(relative);
            // o `unlink` ainda não rodou: se o `save` falhar, o nome antigo fica e será
            // retentado; ele pode ter trocado o diário antes de falhar no `fsync` da pasta, então
            // não desfazemos a entrada em memória (a próxima recuperação relê o disco)
            journal.save(root)?;
        }
    }
    match folder.unlink(name) {
        Ok(()) => kept.push(slot.dir.join(target)),
        Err(_) => kept.push(old_path),
    }
    Ok(())
}

/// Caminho de um item guardado no diário (`journal.kept`), relativo à raiz com `/`.
fn kept_path(root: &Path, relative: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    path.extend(relative.split('/'));
    path
}

/// Caminho relativo à raiz, com `/`, de `dir/<name>` para anotar em `journal.kept`.
fn relative_for_kept(root: &Path, dir: &Path, name: &str) -> Result<String, EngineError> {
    let relative = dir
        .strip_prefix(root)
        .map_err(|_| EngineError::Io(io::ErrorKind::InvalidInput))?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(part) => parts.push(
                part.to_str()
                    .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))?,
            ),
            _ => return Err(EngineError::Io(io::ErrorKind::InvalidInput)),
        }
    }
    parts.push(name);
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::{commit, plan, stage, Item};
    use crate::manifest::{Class, FileEntry};
    use crate::testutil::TempDir;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::fs;

    fn sha(data: &[u8]) -> Hash32 {
        Hash32(Sha256::digest(data).into())
    }

    fn entry(path: &str, data: &[u8]) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            class: Class::Vault,
            blob: Hash32([0u8; 32]),
            size: data.len() as u64,
            sha256: sha(data),
        }
    }

    fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
            for e in fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                let name = e.file_name().into_string().unwrap();
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                if e.file_type().unwrap().is_dir() {
                    walk(&e.path(), &rel, out);
                } else {
                    out.insert(rel, fs::read(e.path()).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, "", &mut out);
        out
    }

    fn files(pairs: &[(&str, &[u8])]) -> BTreeMap<String, Vec<u8>> {
        pairs
            .iter()
            .map(|(p, d)| (p.to_string(), d.to_vec()))
            .collect()
    }

    /// Estado de origem: a.md, sub/b.md e c.md. O `apply` vai atualizar a.md e sub/b.md,
    /// remover c.md e criar d.md.
    fn before() -> [(&'static str, &'static [u8]); 3] {
        [("a.md", b"A0"), ("sub/b.md", b"B0"), ("c.md", b"C0")]
    }

    struct Crash {
        _dir: TempDir,
        root: PathBuf,
        planned: Vec<Planned>,
        journal: Journal,
    }

    /// Monta o disco e o diário como estariam logo antes do `commit`: tudo no lugar, mais o
    /// diário `open` e o novo conteúdo ao lado (`stage`). Devolve também o que o `commit`
    /// faria, para os testes pararem no ponto que quiserem.
    fn prepared() -> Crash {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        for (rel, data) in before() {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, data).unwrap();
        }
        let item = |kind, rel: &str, from: Option<&[u8]>, to: Option<&[u8]>| Item {
            kind,
            root: root.clone(),
            dest: root.join(rel),
            from: from.map(|d| entry(rel, d)),
            to: to.map(|d| entry(rel, d)),
        };
        let (planned, _) = plan(vec![
            item(Kind::Update, "a.md", Some(b"A0"), Some(b"A1")),
            item(Kind::Update, "sub/b.md", Some(b"B0"), Some(b"B1")),
            item(Kind::Remove, "c.md", Some(b"C0"), None),
            item(Kind::Create, "d.md", None, Some(b"D1")),
        ])
        .unwrap();
        assert_eq!(planned.len(), 4);
        let journal = Journal::open(&root, &planned);
        journal.save(&root).unwrap();
        let mut log = Vec::new();
        for (p, new) in planned.iter().zip([&b"A1"[..], b"B1", b"", b"D1"]) {
            if p.kind != Kind::Remove {
                stage(&mut log, p, new).unwrap();
            }
        }
        Crash {
            _dir: dir,
            root,
            planned,
            journal,
        }
    }

    /// Um diário `committed` de um `Create` só, com o arquivo já no lugar (como depois do
    /// marcador `committed` e antes do `close_apply`/`finish`).
    fn committed_create(root: &Path, rel: &str, data: &[u8]) -> Journal {
        let (planned, _) = plan(vec![Item {
            kind: Kind::Create,
            root: root.to_path_buf(),
            dest: root.join(rel),
            from: None,
            to: Some(entry(rel, data)),
        }])
        .unwrap();
        let mut journal = Journal::open(root, &planned);
        journal.save(root).unwrap();
        let mut log = Vec::new();
        stage(&mut log, &planned[0], data).unwrap();
        commit(&mut log, &planned).unwrap();
        drop(log);
        journal.phase = Phase::Committed;
        journal.save(root).unwrap();
        journal
    }

    fn original() -> BTreeMap<String, Vec<u8>> {
        files(&before())
    }

    /// Onde a recuperação deixa, na raiz, um original que não pôde pôr de volta (achado 7):
    /// nome reservado e único pelo conteúdo, para não travar o próximo `apply` nem entrar no
    /// snapshot.
    fn kept_at(dir: &Path, content: &[u8]) -> PathBuf {
        dir.join(format!(".arca-kept-{}", &sha(content).to_string()[..16]))
    }

    // ---------- o formato do diário ----------

    #[test]
    fn the_journal_round_trips_and_holds_only_metadata() {
        let c = prepared();
        let loaded = Journal::load(&c.root).unwrap().unwrap();
        assert_eq!(loaded, c.journal);
        assert_eq!(loaded.phase, Phase::Open);
        assert_eq!(loaded.entries.len(), 4);
        let raw = fs::read_to_string(Journal::path(&c.root)).unwrap();
        for secret in ["A0", "A1", "B0", "C0", "D1"] {
            // nenhum conteúdo de arquivo; só caminhos e hashes
            assert!(!raw.contains(&format!("\"{secret}\"")), "{raw}");
        }
        assert!(raw.contains("a.md") && raw.contains(&sha(b"A0").to_string()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(Journal::path(&c.root))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_missing_journal_is_none_and_remove_is_idempotent() {
        let dir = TempDir::new();
        assert_eq!(Journal::load(dir.path()), Ok(None));
        assert!(!Journal::exists(dir.path()));
        Journal::remove(dir.path());
        assert_eq!(recover_root(dir.path()), Ok(None));
    }

    #[test]
    fn a_bad_journal_is_corrupt_and_nothing_is_touched() {
        let good = prepared();
        let text = fs::read_to_string(Journal::path(&good.root)).unwrap();
        let bad: Vec<(&str, Vec<u8>)> = vec![
            ("lixo", b"isto nao e json".to_vec()),
            ("vazio", Vec::new()),
            (
                "versao",
                text.replacen("\"version\":1", "\"version\":2", 1)
                    .into_bytes(),
            ),
            (
                "fase",
                text.replacen("\"open\"", "\"meio\"", 1).into_bytes(),
            ),
            (
                "campo a mais",
                text.replacen("{\"version\"", "{\"extra\":1,\"version\"", 1)
                    .into_bytes(),
            ),
            (
                "caminho fora da raiz",
                text.replacen("\"a.md\"", "\"../fora.md\"", 1).into_bytes(),
            ),
            (
                "caminho absoluto",
                text.replacen("\"a.md\"", "\"/etc/passwd\"", 1).into_bytes(),
            ),
            (
                "caminho reservado",
                text.replacen("\"a.md\"", "\".arca-old-0\"", 1).into_bytes(),
            ),
            ("grande demais", vec![b' '; MAX_JOURNAL_BYTES as usize + 1]),
        ];
        for (name, bytes) in bad {
            let c = prepared();
            fs::write(Journal::path(&c.root), &bytes).unwrap();
            let snapshot = tree(&c.root);
            assert_eq!(
                Journal::load(&c.root),
                Err(EngineError::CorruptJournal),
                "{name}"
            );
            assert_eq!(
                recover_root(&c.root),
                Err(EngineError::CorruptJournal),
                "{name}"
            );
            assert_eq!(
                tree(&c.root),
                snapshot,
                "{name}: recover não pode tocar em nada"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_journal_that_is_a_symlink_is_corrupt_and_not_followed() {
        let c = prepared();
        let real = c.root.parent().unwrap().join("real.json");
        fs::rename(Journal::path(&c.root), &real).unwrap();
        std::os::unix::fs::symlink(&real, Journal::path(&c.root)).unwrap();
        let before = tree(&c.root);
        assert_eq!(recover_root(&c.root), Err(EngineError::CorruptJournal));
        assert_eq!(tree(&c.root), before);
        assert!(real.exists());
    }

    /// P-33 item 1: a arca sempre grava o diário `0600`. Um diário que grupo ou outros podem ler
    /// ou alterar não foi gravado por ela (ou foi mexido): não vale, e nada é tocado.
    #[cfg(unix)]
    #[test]
    fn a_journal_that_others_can_touch_is_refused_and_nothing_is_changed() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o644, 0o660, 0o602, 0o666] {
            let c = prepared();
            fs::set_permissions(Journal::path(&c.root), fs::Permissions::from_mode(mode)).unwrap();
            let before = tree(&c.root);
            assert_eq!(
                Journal::load(&c.root),
                Err(EngineError::CorruptJournal),
                "{mode:o}"
            );
            assert_eq!(
                recover_root(&c.root),
                Err(EngineError::CorruptJournal),
                "{mode:o}"
            );
            assert_eq!(
                tree(&c.root),
                before,
                "{mode:o}: recover não pode tocar em nada"
            );
        }
    }

    /// Um FIFO no nome do diário é corrupção e não trava a leitura (abrir um FIFO sem
    /// `O_NONBLOCK` esperaria um escritor para sempre).
    #[cfg(unix)]
    #[test]
    fn a_journal_that_is_a_fifo_is_corrupt_instead_of_blocking() {
        use rustix::fs::{mknodat, FileType, Mode, CWD};
        let c = prepared();
        fs::remove_file(Journal::path(&c.root)).unwrap();
        mknodat(
            CWD,
            Journal::path(&c.root),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        assert_eq!(Journal::load(&c.root), Err(EngineError::CorruptJournal));
    }

    // ---------- queda em cada ponto: volta ao estado de origem ----------

    #[test]
    fn a_crash_while_staging_only_leaves_new_files_and_recover_removes_them() {
        let c = prepared();
        assert!(tree(&c.root).keys().any(|k| k.contains(".arca-new-")));
        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!(r.kept, Vec::<PathBuf>::new());
        assert_eq!(tree(&c.root), original());
        assert!(!Journal::exists(&c.root));
    }

    #[test]
    fn a_crash_in_the_middle_of_the_commit_goes_back_to_the_origin_state() {
        // a.md já trocado; sub/b.md movido de lado e ainda sem o novo; o resto intocado
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned[..1]).unwrap();
        let b = &c.planned[1];
        fs::rename(&b.dest, b.dest.parent().unwrap().join(".arca-old-1")).unwrap();
        drop(log); // o processo morreu: o diário em memória se perdeu

        assert_eq!(fs::read(c.root.join("a.md")).unwrap(), b"A1");
        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!(r.kept, Vec::<PathBuf>::new());
        assert_eq!(r.rolled_back, 4);
        assert_eq!(tree(&c.root), original());
        assert!(!Journal::exists(&c.root));
    }

    #[test]
    fn a_crash_after_every_file_was_swapped_but_before_the_marker_rolls_everything_back() {
        // o `commit` terminou, o processo morreu antes de gravar `committed`
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        assert_eq!(fs::read(c.root.join("a.md")).unwrap(), b"A1");
        assert!(c.root.join("d.md").exists() && !c.root.join("c.md").exists());

        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!(r.kept, Vec::<PathBuf>::new());
        assert_eq!(tree(&c.root), original());
    }

    #[test]
    fn a_crash_after_the_committed_marker_rolls_forward_and_keeps_the_new_state() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        let mut journal = c.journal.clone();
        journal.phase = Phase::Committed;
        journal.save(&c.root).unwrap();

        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!((r.rolled_back, r.completed), (0, 4));
        assert_eq!(r.kept, Vec::<PathBuf>::new());
        assert_eq!(
            tree(&c.root),
            files(&[("a.md", b"A1"), ("sub/b.md", b"B1"), ("d.md", b"D1")])
        );
        assert!(!Journal::exists(&c.root));
    }

    /// P-44 (2): `Create` não tem original de lado a limpar (como em `finish`). Uma pasta
    /// virada link depois do commit não pode prender o diário para sempre.
    #[cfg(unix)]
    #[test]
    fn a_committed_create_whose_folder_became_a_link_does_not_block_recovery() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("sub")).unwrap();
        committed_create(&root, "sub/d.md", b"D1");
        let elsewhere = dir.path().join("fora");
        fs::rename(root.join("sub"), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("sub")).unwrap();

        let r = recover_root(&root).unwrap().unwrap();
        assert_eq!((r.rolled_back, r.completed), (0, 1));
        assert_eq!(r.kept, Vec::<PathBuf>::new());
        assert_eq!(fs::read(elsewhere.join("d.md")).unwrap(), b"D1");
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);
        assert!(!Journal::exists(&root));
    }

    /// P-44 (2) e (5): `Create` não tem original de lado a limpar, então a recuperação em si
    /// não prende o diário. Com a varredura de temporários (P-44 5) rodando antes de o diário
    /// sair, a pasta sem permissão faz o `recover` devolver `Io(PermissionDenied)` e o diário
    /// fica; devolvida a permissão, a chamada seguinte termina e apaga o diário.
    #[cfg(unix)]
    #[test]
    fn a_committed_create_whose_folder_cannot_be_opened_keeps_the_journal_while_unreadable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("sub")).unwrap();
        committed_create(&root, "sub/d.md", b"D1");
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(root.join("sub")).is_ok() {
            // rodando como root: a permissão não barra a abertura, o teste não prova nada
            fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let result = recover_root(&root);
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            result,
            Err(EngineError::Io(io::ErrorKind::PermissionDenied))
        );
        assert!(Journal::exists(&root), "o diário devia ter ficado");
        assert_eq!(fs::read(root.join("sub/d.md")).unwrap(), b"D1");
        let r = recover_root(&root).unwrap().unwrap();
        assert_eq!((r.rolled_back, r.completed), (0, 1));
        assert!(!Journal::exists(&root));
    }

    // ---------- temporários órfãos do `write_atomic` (P-44 5, P-25) ----------

    #[test]
    fn recover_removes_orphan_temporaries_in_the_whole_tree_without_touching_other_names() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("sub/deep")).unwrap();
        let removed = [
            ".tmp-0123456789abcdef",
            "sub/.tmp-fedcba9876543210",
            "sub/deep/.tmp-0000000000000000",
        ];
        for rel in removed {
            fs::write(root.join(rel), b"sobra").unwrap();
        }
        let kept = [
            ".tmp-notes",
            ".tmp-0123456789ABCDEF",
            ".tmp-0123456789abcde",
            ".tmp-0123456789abcdef0",
            ".TMP-0123456789abcdef",
            "ok.md",
            "sub/outro.txt",
        ];
        for rel in kept {
            fs::write(root.join(rel), rel.as_bytes()).unwrap();
        }

        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );

        for rel in removed {
            assert!(!root.join(rel).exists(), "devia ter apagado {rel}");
        }
        for rel in kept {
            assert_eq!(fs::read(root.join(rel)).unwrap(), rel.as_bytes(), "{rel}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn recover_removes_only_regular_temporary_files_and_never_follows_links() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        let outside = dir.path().join("fora");
        fs::create_dir_all(root.join("real")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("alvo.txt"), b"alvo").unwrap();
        fs::write(outside.join(".tmp-bbbbbbbbbbbbbbbb"), b"fora").unwrap();
        let regular = root.join(".tmp-0123456789abcdef");
        fs::write(&regular, b"nosso").unwrap();
        symlink(outside.join("alvo.txt"), root.join(".tmp-aaaaaaaaaaaaaaaa")).unwrap();
        symlink(&outside, root.join("ligada")).unwrap();
        fs::create_dir(root.join(".tmp-cccccccccccccccc")).unwrap();
        fs::write(root.join(".tmp-cccccccccccccccc/x"), b"dentro").unwrap();
        fs::write(root.join("real/.tmp-dddddddddddddddd"), b"nosso").unwrap();

        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );

        assert!(!regular.exists());
        assert!(!root.join("real/.tmp-dddddddddddddddd").exists());
        assert!(fs::symlink_metadata(root.join(".tmp-aaaaaaaaaaaaaaaa")).is_ok());
        assert!(fs::symlink_metadata(root.join("ligada")).is_ok());
        assert_eq!(fs::read(outside.join("alvo.txt")).unwrap(), b"alvo");
        assert_eq!(
            fs::read(outside.join(".tmp-bbbbbbbbbbbbbbbb")).unwrap(),
            b"fora"
        );
        assert_eq!(
            fs::read(root.join(".tmp-cccccccccccccccc/x")).unwrap(),
            b"dentro"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_temporary_that_cannot_be_removed_fails_recover_with_io_permission_denied() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("sub")).unwrap();
        let tmp = root.join("sub/.tmp-0123456789abcdef");
        fs::write(&tmp, b"sobra").unwrap();
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o500)).unwrap();
        if fs::remove_file(&tmp).is_ok() {
            // rodando como root: a permissão não barra o unlink, o teste não prova nada
            fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let first = recover_all(std::slice::from_ref(&root));
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(first, Err(EngineError::Io(io::ErrorKind::PermissionDenied)));
        assert!(tmp.exists());
        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );
        assert!(!tmp.exists());
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_folder_fails_recover_with_io_permission_denied_and_keeps_the_temporary() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("sub")).unwrap();
        let tmp = root.join("sub/.tmp-0123456789abcdef");
        fs::write(&tmp, b"sobra").unwrap();
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(root.join("sub")).is_ok() {
            // rodando como root: a permissão não barra a leitura, o teste não prova nada
            fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let first = recover_all(std::slice::from_ref(&root));
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(first, Err(EngineError::Io(io::ErrorKind::PermissionDenied)));
        assert!(tmp.exists());
        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );
        assert!(!tmp.exists());
    }

    #[test]
    fn recover_removes_a_temporary_deeper_than_the_open_chain() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        let deep = (0..70).fold(root.clone(), |p, _| p.join("d"));
        fs::create_dir_all(&deep).unwrap();
        let tmp = deep.join(".tmp-0123456789abcdef");
        fs::write(&tmp, b"sobra").unwrap();

        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );
        assert!(!tmp.exists());
        assert!(deep.exists());
    }

    /// P-44 (5): a pasta não-UTF-8 não é descida (o temporário dentro fica), e a irmã em UTF-8
    /// segue varrida. O limite é o comportamento observável: um `to_string_lossy` no lugar do
    /// `to_str` também deixa o temporário de dentro (a pasta com U+FFFD não abre e é pulada).
    #[cfg(unix)]
    #[test]
    fn recover_does_not_descend_into_a_non_utf8_folder() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        let estranha = OsStr::from_bytes(b"pasta\xff");
        fs::create_dir_all(root.join(estranha)).unwrap();
        fs::create_dir_all(root.join("ok")).unwrap();
        let inside = root.join(estranha).join(".tmp-0123456789abcdef");
        let normal = root.join("ok/.tmp-fedcba9876543210");
        fs::write(&inside, b"sobra").unwrap();
        fs::write(&normal, b"sobra").unwrap();

        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );

        assert_eq!(fs::read(&inside).unwrap(), b"sobra");
        assert!(!normal.exists());
    }

    /// P-44 (5): o critério de descida é `rel.len() + 2 <= MAX_PATH_BYTES`: uma pasta com
    /// `rel.len() + 2 == MAX_PATH_BYTES` é visitada (o temporário dentro sai) e uma com
    /// `rel.len() + 2 == MAX_PATH_BYTES + 1` não é (o temporário fica). O caminho absoluto passa
    /// de `PATH_MAX` (a raiz é acrescentada aos 4094/4095 bytes relativos), então criar e
    /// conferir usa `Folder` (por descritor, um componente por `openat`), não `fs::` por caminho.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn recover_descends_a_folder_at_the_path_limit_and_not_one_byte_past() {
        fn folder_of_len(n: usize) -> String {
            let mut s = String::new();
            while s.len() < n {
                if !s.is_empty() {
                    s.push('/');
                }
                let take = (n - s.len()).min(254);
                s.push_str(&"a".repeat(take));
            }
            assert_eq!(s.len(), n);
            s
        }
        let at_limit = folder_of_len(MAX_PATH_BYTES - 2);
        let over_limit = folder_of_len(MAX_PATH_BYTES - 1);
        assert_eq!(at_limit.len() + 2, MAX_PATH_BYTES);
        assert_eq!(over_limit.len() + 2, MAX_PATH_BYTES + 1);

        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(&root).unwrap();
        let mut created = Vec::new();
        for rel in [&at_limit, &over_limit] {
            let folder = Folder::create_beneath(&root, Path::new(rel), &mut created).unwrap();
            folder
                .write_atomic(".tmp-0123456789abcdef", b"sobra")
                .unwrap();
        }

        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );

        let removed = Folder::open_beneath(&root, Path::new(&at_limit)).unwrap();
        assert_eq!(
            removed.stat(".tmp-0123456789abcdef").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let kept = Folder::open_beneath(&root, Path::new(&over_limit)).unwrap();
        assert!(kept.stat(".tmp-0123456789abcdef").unwrap().is_file);
    }

    /// P-44 (5): erro de varredura numa raiz para a varredura das raízes seguintes (o `?` do
    /// laço de `recover_all`): a primeira raiz com pasta ilegível devolve `Io(PermissionDenied)`
    /// e o temporário da segunda raiz fica; devolvida a permissão, a chamada seguinte varre as
    /// duas. A ordem varredura → `Journal::remove` é do teste
    /// `kept_survives_a_failed_sweep_and_is_reported_on_retry`.
    #[cfg(unix)]
    #[test]
    fn a_failed_sweep_of_one_root_leaves_the_next_root_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let first = dir.path().join("primeira");
        let second = dir.path().join("segunda");
        fs::create_dir_all(first.join("bloqueada")).unwrap();
        fs::create_dir_all(&second).unwrap();
        let blocked = first.join("bloqueada/.tmp-0123456789abcdef");
        let next = second.join(".tmp-fedcba9876543210");
        fs::write(&blocked, b"sobra").unwrap();
        fs::write(&next, b"sobra").unwrap();
        fs::set_permissions(first.join("bloqueada"), fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(first.join("bloqueada")).is_ok() {
            // rodando como root: a permissão não barra a abertura, o teste não prova nada
            fs::set_permissions(first.join("bloqueada"), fs::Permissions::from_mode(0o700))
                .unwrap();
            return;
        }
        let roots = [first.clone(), second.clone()];

        let result = recover_all(&roots);
        fs::set_permissions(first.join("bloqueada"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            result,
            Err(EngineError::Io(io::ErrorKind::PermissionDenied))
        );
        assert!(blocked.exists());
        assert!(next.exists(), "a segunda raiz não devia ter sido varrida");

        assert_eq!(recover_all(&roots), Ok(RootRecovery::default()));
        assert!(!blocked.exists());
        assert!(!next.exists());
    }

    /// Duas subpastas irmãs e os papéis pela ordem real do `read_dir` da raiz: a pilha de
    /// `remove_orphan_temporaries` é LIFO, então a pasta devolvida por último é visitada
    /// primeiro (a que falha); a primeira é a irmã que a varredura só alcança se o erro da
    /// primeira for pulado (`continue`).
    #[cfg(unix)]
    fn two_sibling_folders(dir: &TempDir) -> (PathBuf, PathBuf, PathBuf) {
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("primeira")).unwrap();
        fs::create_dir_all(root.join("segunda")).unwrap();
        let order: Vec<PathBuf> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(order.len(), 2);
        assert!(order.iter().all(|p| p.is_dir()));
        (root, order[0].clone(), order[1].clone())
    }

    /// P-44 (5): pasta que sumiu entre a listagem do pai e a abertura seguinte em
    /// `remove_orphan_temporaries` (`open_in_chain` devolve `Io(NotFound)`) é pulada (`continue`)
    /// e a varredura segue: a irmã sadia, visitada depois pela pilha LIFO, perde o `.tmp-`. Sem a
    /// costura a corrida não é determinística; o gancho apaga a pasta antes de abri-la.
    #[cfg(unix)]
    #[test]
    fn recover_skips_a_folder_that_disappears_before_it_is_opened() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = TempDir::new();
        let (root, safe, gone) = two_sibling_folders(&dir);
        let orphan = safe.join(".tmp-0123456789abcdef");
        fs::write(&orphan, b"sobra").unwrap();
        // premissa: a pasta alvo existe e a órfã da irmã também
        assert!(gone.is_dir() && orphan.is_file());

        let target = gone.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let _hook = install_before_open_hook(move |path| {
            if path == target.as_path() {
                assert!(path.is_dir());
                fs::remove_dir(path).unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
            }
        });

        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!gone.exists());
        assert!(!orphan.exists());
    }

    /// P-44 (5): pasta trocada por arquivo comum entre a listagem do pai e a abertura seguinte
    /// (`open_in_chain` devolve `NotAFolder`) é pulada (`continue`) e a varredura segue: a irmã
    /// sadia perde o `.tmp-`. O gancho remove a pasta e põe um arquivo no mesmo lugar.
    #[cfg(unix)]
    #[test]
    fn recover_skips_a_folder_swapped_for_a_file_before_it_is_opened() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = TempDir::new();
        let (root, safe, swapped) = two_sibling_folders(&dir);
        let orphan = safe.join(".tmp-0123456789abcdef");
        fs::write(&orphan, b"sobra").unwrap();
        assert!(swapped.is_dir() && orphan.is_file());

        let target = swapped.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let _hook = install_before_open_hook(move |path| {
            if path == target.as_path() {
                assert!(path.is_dir());
                fs::remove_dir(path).unwrap();
                fs::write(path, b"agora arquivo").unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
            }
        });

        assert_eq!(
            recover_all(std::slice::from_ref(&root)),
            Ok(RootRecovery::default())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(swapped.is_file());
        assert_eq!(fs::read(&swapped).unwrap(), b"agora arquivo");
        assert!(!orphan.exists());
    }

    /// Desliga o gancho de `Folder::list` no fim do teste (o `Drop` o limpa).
    #[cfg(unix)]
    struct ListEntryHookGuard;

    #[cfg(unix)]
    impl Drop for ListEntryHookGuard {
        fn drop(&mut self) {
            crate::dirfd::probe::set_list_entry_hook(None);
        }
    }

    /// P-44 (5): entrada que some entre o `readdir` e o `statat` de `Folder::list` faz `list`
    /// devolver `NotFound`, a pasta é pulada (`continue`) e a varredura segue. O gancho
    /// `dirfd::probe` (thread-local) apaga o arquivo `ENTRY` depois de o nome ser lido; o `.tmp-`
    /// da mesma pasta fica (a pasta foi pulada antes de apagar os dela) e o da irmã sadia sai.
    #[cfg(unix)]
    #[test]
    fn recover_skips_a_folder_whose_listing_hits_a_vanished_entry() {
        use std::ffi::OsStr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        const ENTRY: &str = "entrada-que-some-p44-5";
        let dir = TempDir::new();
        let (root, safe, skipped) = two_sibling_folders(&dir);
        let vanishing = skipped.join(ENTRY);
        let inside = skipped.join(".tmp-0123456789abcdef");
        let sibling = safe.join(".tmp-fedcba9876543210");
        fs::write(&vanishing, b"x").unwrap();
        fs::write(&inside, b"sobra").unwrap();
        fs::write(&sibling, b"sobra").unwrap();
        // premissa: a entrada que some e os dois temporários existem
        assert!(vanishing.is_file() && inside.is_file() && sibling.is_file());

        let target = vanishing.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        crate::dirfd::probe::set_list_entry_hook(Some(Box::new(move |name| {
            if name == OsStr::new(ENTRY) {
                assert!(target.is_file());
                fs::remove_file(&target).unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
            }
        })));
        let _hook = ListEntryHookGuard;
        let result = recover_all(std::slice::from_ref(&root));

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(result, Ok(RootRecovery::default()));
        assert!(!vanishing.exists());
        assert!(inside.exists(), "a pasta pulada não devia ter sido varrida");
        assert!(!sibling.exists());
    }

    /// P-44 (1) e (5): a varredura roda antes de o diário sair; se falhar, o diário fica com
    /// `kept` e a chamada seguinte reporta o original guardado de novo. Antes da ordem nova, o
    /// erro descartava `kept` e o diário já tinha sido apagado.
    #[cfg(unix)]
    #[test]
    fn kept_survives_a_failed_sweep_and_is_reported_on_retry() {
        use std::os::unix::fs::PermissionsExt;
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        fs::write(c.root.join("a.md"), b"editado").unwrap();
        let target = kept_at(&c.root, b"A0");
        fs::create_dir(c.root.join("bloqueada")).unwrap();
        fs::set_permissions(c.root.join("bloqueada"), fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(c.root.join("bloqueada")).is_ok() {
            // rodando como root: a permissão não barra a abertura, o teste não prova nada
            fs::set_permissions(c.root.join("bloqueada"), fs::Permissions::from_mode(0o700))
                .unwrap();
            return;
        }

        let first = recover_all(std::slice::from_ref(&c.root));
        assert_eq!(first, Err(EngineError::Io(io::ErrorKind::PermissionDenied)));
        assert!(Journal::exists(&c.root), "o diário devia ter ficado");
        assert_eq!(fs::read(&target).unwrap(), b"A0");

        fs::set_permissions(c.root.join("bloqueada"), fs::Permissions::from_mode(0o700)).unwrap();
        let r = recover_all(std::slice::from_ref(&c.root)).unwrap();
        assert_eq!(r.kept, vec![target.clone()]);
        assert_eq!(r.rolled_back, 4);
        assert!(target.exists());
        assert!(!Journal::exists(&c.root));
    }

    /// P-44 (2): pular o `Create` bloqueado não pode pular as entradas seguintes do diário.
    #[cfg(unix)]
    #[test]
    fn a_blocked_committed_create_does_not_skip_a_later_update() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.md"), b"A0").unwrap();
        let (planned, _) = plan(vec![
            Item {
                kind: Kind::Create,
                root: root.clone(),
                dest: root.join("sub/d.md"),
                from: None,
                to: Some(entry("sub/d.md", b"D1")),
            },
            Item {
                kind: Kind::Update,
                root: root.clone(),
                dest: root.join("a.md"),
                from: Some(entry("a.md", b"A0")),
                to: Some(entry("a.md", b"A1")),
            },
        ])
        .unwrap();
        let mut journal = Journal::open(&root, &planned);
        journal.save(&root).unwrap();
        let mut log = Vec::new();
        stage(&mut log, &planned[0], b"D1").unwrap();
        stage(&mut log, &planned[1], b"A1").unwrap();
        commit(&mut log, &planned).unwrap();
        drop(log);
        journal.phase = Phase::Committed;
        journal.save(&root).unwrap();

        let elsewhere = dir.path().join("fora");
        fs::rename(root.join("sub"), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("sub")).unwrap();

        let r = recover_root(&root).unwrap().unwrap();
        assert_eq!((r.rolled_back, r.completed), (0, 2));
        assert_eq!(fs::read(root.join("a.md")).unwrap(), b"A1");
        assert!(!root.join(".arca-old-1").exists());
        assert_eq!(fs::read(elsewhere.join("d.md")).unwrap(), b"D1");
        assert!(!Journal::exists(&root));
    }

    /// P-44 (2): a soltura é só para `Create`; `Remove` com pasta linkada segue devolvendo
    /// `LocalChanges` e mantendo o diário (o `.arca-old-<n>` do removido não pode ficar sem ele).
    #[cfg(unix)]
    #[test]
    fn a_committed_remove_with_a_linked_folder_still_blocks_recovery() {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/c.md"), b"C0").unwrap();
        let (planned, _) = plan(vec![Item {
            kind: Kind::Remove,
            root: root.clone(),
            dest: root.join("sub/c.md"),
            from: Some(entry("sub/c.md", b"C0")),
            to: None,
        }])
        .unwrap();
        let mut journal = Journal::open(&root, &planned);
        journal.save(&root).unwrap();
        let mut log = Vec::new();
        commit(&mut log, &planned).unwrap();
        drop(log);
        journal.phase = Phase::Committed;
        journal.save(&root).unwrap();

        let elsewhere = dir.path().join("fora");
        fs::rename(root.join("sub"), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("sub")).unwrap();

        let result = recover_root(&root);
        assert_eq!(result, Err(EngineError::LocalChanges));
        assert!(Journal::exists(&root), "o diário devia ter ficado");
        assert_eq!(fs::read(elsewhere.join(".arca-old-0")).unwrap(), b"C0");
    }

    /// P-44 (4), caracterização (verde de primeira): o bloqueio de `Remove` com pasta-pai
    /// virada link numa raiz mantém os dois diários (a decisão é do `apply`), mas a raiz B já
    /// recuperada antes do erro em A não volta atrás; ao desfazer o link a recuperação seguinte
    /// termina as duas (o diário de B, já limpo, é idempotente) e remove a pasta esvaziada.
    #[cfg(unix)]
    #[test]
    fn a_linked_remove_folder_in_one_of_two_roots_keeps_both_journals() {
        let dir = TempDir::new();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        fs::create_dir_all(a.join("sub")).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("sub/c.md"), b"C0").unwrap();
        fs::write(b.join("y.md"), b"Y0").unwrap();
        let remove = Item {
            kind: Kind::Remove,
            root: a.clone(),
            dest: a.join("sub/c.md"),
            from: Some(entry("sub/c.md", b"C0")),
            to: None,
        };
        let update = Item {
            kind: Kind::Update,
            root: b.clone(),
            dest: b.join("y.md"),
            from: Some(entry("y.md", b"Y0")),
            to: Some(entry("y.md", b"Y1")),
        };
        let (planned, _) = plan(vec![remove, update]).unwrap();
        assert_eq!(planned.len(), 2);
        let group = ApplyGroup::new(2).unwrap();
        for root in [&a, &b] {
            Journal::open(root, &planned)
                .in_apply(&group)
                .save(root)
                .unwrap();
        }
        let mut log = Vec::new();
        stage(&mut log, &planned[1], b"Y1").unwrap();
        commit(&mut log, &planned).unwrap();
        drop(log);
        mark_committed_in(&b);
        assert!(Journal::exists(&a) && Journal::exists(&b));
        assert_eq!(fs::read(a.join("sub/.arca-old-0")).unwrap(), b"C0");
        assert_eq!(fs::read(b.join(".arca-old-1")).unwrap(), b"Y0");
        let elsewhere = dir.path().join("fora");
        fs::rename(a.join("sub"), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, a.join("sub")).unwrap();

        assert_eq!(
            recover_all(&[b.clone(), a.clone()]),
            Err(EngineError::LocalChanges)
        );
        assert!(
            Journal::exists(&a) && Journal::exists(&b),
            "os dois diários deviam ficar"
        );
        assert_eq!(fs::read(b.join("y.md")).unwrap(), b"Y1");
        assert!(!b.join(".arca-old-1").exists());
        assert_eq!(fs::read(elsewhere.join(".arca-old-0")).unwrap(), b"C0");
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);

        fs::remove_file(a.join("sub")).unwrap();
        fs::rename(&elsewhere, a.join("sub")).unwrap();
        let done = recover_all(&[b.clone(), a.clone()]).unwrap();
        assert_eq!((done.completed, done.rolled_back), (2, 0));
        assert!(done.kept.is_empty());
        assert_eq!(fs::read(b.join("y.md")).unwrap(), b"Y1");
        assert!(
            !a.join("sub").exists(),
            "a pasta esvaziada pelo Remove devia sair"
        );
        assert!(!Journal::exists(&a) && !Journal::exists(&b));
    }

    /// P-44 (4), fase `open`, caracterização (verde de primeira): o `Remove` com pasta-pai
    /// virada link numa raiz bloqueia a volta da mesma forma; a raiz B já desfeita antes do erro
    /// em A continua desfeita; os dois diários ficam para a tentativa seguinte, que restaura A
    /// e confirma B (o diário de B, já limpo, é idempotente) e conta as duas como desfeitas.
    #[cfg(unix)]
    #[test]
    fn an_open_remove_with_a_linked_folder_in_one_of_two_roots_keeps_both_journals() {
        let dir = TempDir::new();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        fs::create_dir_all(a.join("sub")).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("sub/c.md"), b"C0").unwrap();
        fs::write(b.join("y.md"), b"Y0").unwrap();
        let remove = Item {
            kind: Kind::Remove,
            root: a.clone(),
            dest: a.join("sub/c.md"),
            from: Some(entry("sub/c.md", b"C0")),
            to: None,
        };
        let update = Item {
            kind: Kind::Update,
            root: b.clone(),
            dest: b.join("y.md"),
            from: Some(entry("y.md", b"Y0")),
            to: Some(entry("y.md", b"Y1")),
        };
        let (planned, _) = plan(vec![update, remove]).unwrap();
        assert_eq!(planned.len(), 2);
        let group = ApplyGroup::new(2).unwrap();
        for root in [&a, &b] {
            Journal::open(root, &planned)
                .in_apply(&group)
                .save(root)
                .unwrap();
        }
        let mut log = Vec::new();
        stage(&mut log, &planned[0], b"Y1").unwrap();
        commit(&mut log, &planned).unwrap();
        drop(log);
        assert!(Journal::exists(&a) && Journal::exists(&b));
        let ja = Journal::load(&a).unwrap().unwrap();
        let jb = Journal::load(&b).unwrap().unwrap();
        assert_eq!((ja.phase, jb.phase), (Phase::Open, Phase::Open));
        assert!(ja.apply_id.is_some());
        assert_eq!(ja.apply_id, jb.apply_id);
        assert_eq!((ja.peers, jb.peers), (Some(2), Some(2)));
        assert_eq!(fs::read(a.join("sub/.arca-old-1")).unwrap(), b"C0");
        assert!(!a.join("sub/c.md").exists());
        assert_eq!(fs::read(b.join(".arca-old-0")).unwrap(), b"Y0");
        assert_eq!(fs::read(b.join("y.md")).unwrap(), b"Y1");
        let elsewhere = dir.path().join("fora");
        fs::rename(a.join("sub"), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, a.join("sub")).unwrap();

        assert_eq!(
            recover_all(&[b.clone(), a.clone()]),
            Err(EngineError::LocalChanges)
        );
        assert!(
            Journal::exists(&a) && Journal::exists(&b),
            "os dois diários deviam ficar"
        );
        assert_eq!(fs::read(b.join("y.md")).unwrap(), b"Y0");
        assert!(!b.join(".arca-old-0").exists());
        assert_eq!(fs::read(elsewhere.join(".arca-old-1")).unwrap(), b"C0");
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);

        fs::remove_file(a.join("sub")).unwrap();
        fs::rename(&elsewhere, a.join("sub")).unwrap();
        let done = recover_all(&[b.clone(), a.clone()]).unwrap();
        assert_eq!((done.completed, done.rolled_back), (0, 2));
        assert!(done.kept.is_empty());
        assert_eq!(fs::read(b.join("y.md")).unwrap(), b"Y0");
        assert_eq!(fs::read(a.join("sub/c.md")).unwrap(), b"C0");
        assert!(!a.join("sub/.arca-old-1").exists());
        assert!(!Journal::exists(&a) && !Journal::exists(&b));
    }

    /// P-44: a fase `open` também explica a pasta que não abre (`FolderBlocked`, não `Io`
    /// genérico), mantém o diário e termina quando a permissão volta.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_opened_in_the_open_phase_is_folder_blocked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/c.md"), b"C0").unwrap();
        let (planned, _) = plan(vec![Item {
            kind: Kind::Update,
            root: root.clone(),
            dest: root.join("sub/c.md"),
            from: Some(entry("sub/c.md", b"C0")),
            to: Some(entry("sub/c.md", b"C1")),
        }])
        .unwrap();
        let journal = Journal::open(&root, &planned);
        journal.save(&root).unwrap();
        let mut log = Vec::new();
        stage(&mut log, &planned[0], b"C1").unwrap();
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(root.join("sub")).is_ok() {
            // rodando como root: a permissão não barra a abertura, o teste não prova nada
            fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let result = recover_root(&root);
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            result,
            Err(EngineError::FolderBlocked(io::ErrorKind::PermissionDenied))
        );
        assert!(Journal::exists(&root), "o diário devia ter ficado");
        let r = recover_root(&root).unwrap().unwrap();
        assert_eq!(r.rolled_back, 1);
        assert_eq!(fs::read(root.join("sub/c.md")).unwrap(), b"C0");
        assert!(!root.join("sub/.arca-new-0").exists());
        assert!(!Journal::exists(&root));
    }

    // ---------- a pessoa mexeu depois da queda: nada é sobrescrito ----------

    #[test]
    fn a_destination_edited_after_the_crash_is_never_touched() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        // a pessoa abriu o editor e mexeu em a.md (o conteúdo não é nem o novo nem o antigo)
        fs::write(c.root.join("a.md"), b"da pessoa").unwrap();

        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!(fs::read(c.root.join("a.md")).unwrap(), b"da pessoa");
        assert_eq!(r.kept, vec![kept_at(&c.root, b"A0")]);
        assert_eq!(fs::read(kept_at(&c.root, b"A0")).unwrap(), b"A0");
        // o resto voltou
        assert_eq!(fs::read(c.root.join("sub/b.md")).unwrap(), b"B0");
        assert_eq!(fs::read(c.root.join("c.md")).unwrap(), b"C0");
        assert!(!c.root.join("d.md").exists());
    }

    #[test]
    fn a_file_the_person_recreated_while_the_original_was_aside_is_not_overwritten() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned[..3]).unwrap(); // c.md (remoção) já de lado
        drop(log);
        fs::write(c.root.join("c.md"), b"recriado pela pessoa").unwrap();

        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!(
            fs::read(c.root.join("c.md")).unwrap(),
            b"recriado pela pessoa"
        );
        assert_eq!(r.kept, vec![kept_at(&c.root, b"C0")]);
        assert_eq!(fs::read(kept_at(&c.root, b"C0")).unwrap(), b"C0");
    }

    #[test]
    fn a_tampered_original_aside_is_not_put_back() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned[..1]).unwrap();
        drop(log);
        fs::write(c.root.join(".arca-old-0"), b"adulterado").unwrap();

        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!(r.kept, vec![kept_at(&c.root, b"adulterado")]);
        assert_eq!(
            fs::read(kept_at(&c.root, b"adulterado")).unwrap(),
            b"adulterado"
        );
        assert_eq!(fs::read(c.root.join("a.md")).unwrap(), b"A1"); // o novo fica, não há o que pôr
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_a_symlink_after_the_crash_is_refused() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        let outside = c.root.parent().unwrap().join("fora");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("b.md"), b"B1").unwrap();
        fs::rename(
            c.root.join("sub"),
            c.root.parent().unwrap().join("sub-velha"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, c.root.join("sub")).unwrap();

        assert!(recover_root(&c.root).is_err());
        assert_eq!(fs::read(outside.join("b.md")).unwrap(), b"B1"); // nada escrito fora
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    }

    /// P-29 item 1 (fatia 3): o mesmo, na fase `open` (a volta). Uma pasta virada link para um
    /// lugar que tem os nomes que a recuperação procura não pode ser tocada.
    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_a_symlink_is_refused_by_the_rollback_too() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        let outside = c.root.parent().unwrap().join("fora");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("b.md"), b"B1").unwrap();
        fs::write(outside.join(".arca-old-1"), b"B0").unwrap();
        fs::rename(
            c.root.join("sub"),
            c.root.parent().unwrap().join("sub-velha"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, c.root.join("sub")).unwrap();

        assert_eq!(recover_root(&c.root), Err(EngineError::LocalChanges));
        assert!(Journal::exists(&c.root), "o diário devia ter ficado");
        assert_eq!(fs::read(outside.join("b.md")).unwrap(), b"B1");
        assert_eq!(fs::read(outside.join(".arca-old-1")).unwrap(), b"B0");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 2);
    }

    /// P-44 (1): um `recover` que guardou um original em subpasta (`sub/.arca-kept-*`) e depois
    /// falhou numa entrada seguinte (aqui um diretório no lugar de `.arca-new-0` faz
    /// `remove_if_ours` dar `AlreadyExists`) deixa no diário o caminho **relativo com o pai**;
    /// quando a causa some, o `recover` seguinte o reporta de novo, mesmo com o `.arca-old-<n>`
    /// já fora do lugar (`stat` daria `NotFound`).
    #[cfg(unix)]
    #[test]
    fn kept_from_a_failed_recovery_is_reported_by_the_next_one() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        // a pessoa editou sub/b.md: B0 vai para sub/.arca-kept-* (processado antes de a.md,
        // porque a fase `open` desfaz de trás para a frente); e um diretório no scratch de
        // a.md faz a entrada seguinte falhar
        fs::write(c.root.join("sub/b.md"), b"editado").unwrap();
        fs::create_dir(c.root.join(".arca-new-0")).unwrap();
        let target = kept_at(&c.root.join("sub"), b"B0");

        assert_eq!(
            recover_root(&c.root),
            Err(EngineError::Io(io::ErrorKind::AlreadyExists))
        );
        assert!(Journal::exists(&c.root));
        assert_eq!(fs::read(&target).unwrap(), b"B0");
        assert!(!c.root.join("sub/.arca-old-1").exists());
        let saved = Journal::load(&c.root).unwrap().unwrap();
        assert_eq!(
            saved.kept,
            vec![format!("sub/.arca-kept-{}", &sha(b"B0").to_string()[..16])]
        );

        // tira o diretório do scratch e repete: o caminho guardado (com `sub/`) volta em `kept`
        fs::remove_dir(c.root.join(".arca-new-0")).unwrap();
        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!(r.kept, vec![target.clone()]);
        assert_eq!(fs::read(c.root.join("a.md")).unwrap(), b"A0");
        assert_eq!(fs::read(c.root.join("sub/b.md")).unwrap(), b"editado");
        assert_eq!(fs::read(c.root.join("c.md")).unwrap(), b"C0");
        assert!(!c.root.join("d.md").exists());
        assert!(!Journal::exists(&c.root));
        assert!(target.exists());
    }

    /// P-44 (1): `kept` no diário é validado como qualquer caminho: relativo, em pasta válida e
    /// só com nome `.arca-kept-<16 hex minúsculo>`; o campo antigo (ausente) continua valendo.
    #[test]
    fn a_journal_with_an_invalid_kept_path_is_corrupt() {
        let good = ".arca-kept-0123456789abcdef";
        let c = prepared();
        let mut journal = c.journal.clone();
        journal.kept = vec![format!("sub/{good}")];
        journal.save(&c.root).unwrap();
        assert!(Journal::load(&c.root).unwrap().is_some());
        for bad in [
            format!("../fora/{good}"),
            format!("/{good}"),
            "/sub/../.arca-kept-0123456789abcdef".to_string(),
            format!("sub//{good}"),
            "sub/.arca-old-0".to_string(),
            "sub/.arca-new-0".to_string(),
            "sub/.arca-kept-0123456789ABCDEF".to_string(),
            "sub/x.md".to_string(),
        ] {
            let c = prepared();
            let mut journal = c.journal.clone();
            journal.kept = vec![bad.clone()];
            journal.save(&c.root).unwrap();
            assert_eq!(
                Journal::load(&c.root),
                Err(EngineError::CorruptJournal),
                "{bad}"
            );
        }
        // o pai é validado em MAX_PATH_BYTES e o nome `.arca-kept-*` tem 27 bytes: um pai válido
        // quase no teto pode dar caminho `kept` total acima de MAX_PATH_BYTES, e isso é legítimo
        // (é o que `relative_for_kept` grava para uma entrada no limite) — não pode virar
        // CorruptJournal
        fn parent_of_len(n: usize) -> String {
            let mut parts = Vec::new();
            let mut left = n;
            while left > 0 {
                let sep = usize::from(!parts.is_empty());
                let take = (left - sep).min(250);
                parts.push("a".repeat(take));
                left -= sep + take;
            }
            parts.join("/")
        }
        let parent = parent_of_len(crate::manifest::MAX_PATH_BYTES - 5);
        assert!(parent.len() < crate::manifest::MAX_PATH_BYTES);
        let kept = format!("{parent}/{good}");
        assert!(kept.len() > crate::manifest::MAX_PATH_BYTES);
        let c = prepared();
        let mut journal = c.journal.clone();
        journal.kept = vec![kept];
        journal.save(&c.root).unwrap();
        assert!(Journal::load(&c.root).unwrap().is_some());
        // pai acima de MAX_PATH_BYTES continua corrompido
        let c = prepared();
        let mut journal = c.journal.clone();
        journal.kept = vec![format!(
            "{}/{good}",
            parent_of_len(crate::manifest::MAX_PATH_BYTES + 1)
        )];
        journal.save(&c.root).unwrap();
        assert_eq!(Journal::load(&c.root), Err(EngineError::CorruptJournal));
        // repetido também é corrompido
        let c = prepared();
        let mut journal = c.journal.clone();
        journal.kept = vec![good.to_string(), good.to_string()];
        journal.save(&c.root).unwrap();
        assert_eq!(Journal::load(&c.root), Err(EngineError::CorruptJournal));

        // diário comum (sem kept) não ganha o campo no JSON
        let c = prepared();
        let raw = fs::read_to_string(Journal::path(&c.root)).unwrap();
        assert!(!raw.contains("\"kept\""), "{raw}");
    }

    /// Um FIFO no lugar do destino não trava a recuperação (abrir um FIFO sem `O_NONBLOCK`
    /// esperaria um escritor para sempre): fica onde está e o original vai para `kept`.
    #[cfg(unix)]
    #[test]
    fn a_fifo_in_place_of_the_destination_does_not_block_the_recovery() {
        use rustix::fs::{mknodat, FileType, Mode, CWD};
        for phase in [Phase::Open, Phase::Committed] {
            let c = prepared();
            let mut log = Vec::new();
            commit(&mut log, &c.planned).unwrap();
            drop(log);
            if phase == Phase::Committed {
                let mut journal = c.journal.clone();
                journal.phase = Phase::Committed;
                journal.save(&c.root).unwrap();
            }
            fs::remove_file(c.root.join("a.md")).unwrap();
            mknodat(
                CWD,
                c.root.join("a.md"),
                FileType::Fifo,
                Mode::RUSR | Mode::WUSR,
                0,
            )
            .unwrap();

            let r = recover_root(&c.root).unwrap().unwrap();
            let kind = fs::symlink_metadata(c.root.join("a.md"))
                .unwrap()
                .file_type();
            assert!(
                !kind.is_file() && !kind.is_dir() && !kind.is_symlink(),
                "{phase:?}"
            );
            assert_eq!(fs::read(kept_at(&c.root, b"A0")).unwrap(), b"A0");
            assert!(r.kept.contains(&kept_at(&c.root, b"A0")), "{phase:?}");
        }
    }

    // ---------- auditoria do PR 3c ----------

    /// Achado 1: o marcador `committed` foi gravado, mas a volta em memória (erro em outra raiz)
    /// foi interrompida entre tirar o novo e devolver o original. O diário diz `committed`, o
    /// destino não está no estado novo: o original de lado NÃO pode ser apagado.
    #[test]
    fn committed_never_deletes_an_original_when_the_new_file_is_not_in_place() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        let mut journal = c.journal.clone();
        journal.phase = Phase::Committed;
        journal.save(&c.root).unwrap();
        // a volta começou: a.md (novo) saiu, o original ainda está em .arca-old-0
        fs::remove_file(c.root.join("a.md")).unwrap();
        // e a pessoa recriou c.md (que a troca tinha removido) com outro conteúdo
        fs::write(c.root.join("c.md"), b"recriado").unwrap();

        let r = recover_root(&c.root).unwrap().unwrap();
        assert_eq!(fs::read(kept_at(&c.root, b"A0")).unwrap(), b"A0");
        assert_eq!(fs::read(kept_at(&c.root, b"C0")).unwrap(), b"C0");
        assert_eq!(fs::read(c.root.join("c.md")).unwrap(), b"recriado");
        assert!(r.kept.contains(&kept_at(&c.root, b"A0")));
        assert!(r.kept.contains(&kept_at(&c.root, b"C0")));
        // o que está em ordem foi terminado: sub/b.md já é o novo, então o original sai
        assert!(!c.root.join("sub/.arca-old-1").exists());
        assert_eq!(fs::read(c.root.join("sub/b.md")).unwrap(), b"B1");
    }

    /// Achado 2: o que o `save` grava o `load` tem de conseguir ler, mesmo num apply grande.
    #[test]
    fn a_journal_for_thousands_of_files_loads_and_one_too_big_to_load_is_not_saved() {
        let dir = TempDir::new();
        let entry = |i: usize, path: String| Entry {
            n: i,
            kind: Kind::Update,
            path,
            from_sha: Some(sha(b"a")),
            to_sha: Some(sha(b"b")),
        };
        let path = |i: usize| format!("notas/{}/{i}.md", "x".repeat(180));
        let big = Journal {
            version: 1,
            phase: Phase::Open,
            entries: (0..8000).map(|i| entry(i, path(i))).collect(),
            apply_id: None,
            peers: None,
            dirs: vec![],
            kept: vec![],
        };
        big.save(dir.path()).unwrap();
        assert_eq!(Journal::load(dir.path()), Ok(Some(big)));

        // acima do teto mesmo (P-33 item 8): 20 mil arquivos com o caminho mais longo que o
        // manifest aceita (~4 KiB) passam de 64 MiB
        let long = |i: usize| format!("{}/{i}.md", vec!["x".repeat(250); 15].join("/"));
        let huge = Journal {
            version: 1,
            phase: Phase::Open,
            entries: (0..20_000).map(|i| entry(i, long(i))).collect(),
            apply_id: None,
            peers: None,
            dirs: vec![],
            kept: vec![],
        };
        let other = TempDir::new();
        assert_eq!(huge.save(other.path()), Err(EngineError::JournalTooLarge));
        assert_eq!(huge.create(other.path()), Err(EngineError::JournalTooLarge));
        assert!(!Journal::exists(other.path()));
    }

    /// P-33 item 8: o manifest aceita até `MAX_FILES` arquivos, então o diário de um `apply` com
    /// todos eles (caminho típico) tem de caber. Com 16 MiB (uns 60 mil arquivos) não cabia.
    #[test]
    fn a_journal_for_a_manifest_at_the_file_limit_fits_and_loads_back() {
        let dir = TempDir::new();
        let journal = Journal {
            version: 1,
            phase: Phase::Open,
            entries: (0..crate::manifest::MAX_FILES)
                .map(|i| Entry {
                    n: i,
                    kind: Kind::Update,
                    path: format!("notas/projeto-{:04}/arquivo-{i:07}.md", i % 1000),
                    from_sha: Some(sha(b"a")),
                    to_sha: Some(sha(b"b")),
                })
                .collect(),
            apply_id: None,
            peers: None,
            dirs: vec![],
            kept: vec![],
        };
        journal.save(dir.path()).unwrap();
        assert!(fs::metadata(Journal::path(dir.path())).unwrap().len() > 16 << 20);
        assert_eq!(Journal::load(dir.path()), Ok(Some(journal)));
    }

    /// Achado 6: o mesmo caminho repetido faria a recuperação hashear o mesmo arquivo N vezes.
    #[test]
    fn a_journal_that_repeats_a_path_is_corrupt() {
        let c = prepared();
        let text = fs::read_to_string(Journal::path(&c.root)).unwrap();
        fs::write(
            Journal::path(&c.root),
            text.replacen("\"sub/b.md\"", "\"a.md\"", 1),
        )
        .unwrap();
        assert_eq!(recover_root(&c.root), Err(EngineError::CorruptJournal));
    }

    /// Achado 7: o que a recuperação não devolve não pode bloquear o `apply` seguinte (o nome
    /// `.arca-old-<n>` colidia) nem ser lido pelo snapshot (um segredo antigo seria sincronizado).
    #[test]
    fn what_is_kept_does_not_block_the_next_apply_and_is_not_a_vault_file() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned[..1]).unwrap();
        drop(log);
        fs::write(c.root.join(".arca-old-0"), b"adulterado").unwrap();
        recover_root(&c.root).unwrap();
        assert!(is_reserved_name(
            kept_at(&c.root, b"adulterado")
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
        ));

        // a.md está em A1; um novo apply (de novo com n = 0) atualiza para A2
        let item = Item {
            kind: Kind::Update,
            root: c.root.clone(),
            dest: c.root.join("a.md"),
            from: Some(entry("a.md", b"A1")),
            to: Some(entry("a.md", b"A2")),
        };
        let (planned, _) = plan(vec![item]).unwrap();
        let mut log = Vec::new();
        stage(&mut log, &planned[0], b"A2").unwrap();
        commit(&mut log, &planned).unwrap();
        assert_eq!(fs::read(c.root.join("a.md")).unwrap(), b"A2");
    }

    /// P-44 (5): um original de lado com o MESMO conteúdo de um que já está em `.arca-kept-*`
    /// não pode ficar como `.arca-old-<n>` (o `link` para o nome reservado dá `AlreadyExists`):
    /// sem diário, ele bloquearia todo `apply` seguinte com `Io(AlreadyExists)`.
    #[test]
    fn keeping_what_is_already_kept_leaves_no_old_name_behind() {
        let dir = TempDir::new();
        let folder = Folder::open_beneath(dir.path(), Path::new("")).unwrap();
        let slot = Slot {
            folder: &folder,
            dir: dir.path(),
        };
        let (old, target) = (
            dir.path().join(".arca-old-0"),
            kept_at(dir.path(), b"adulterado"),
        );
        let mut kept = Vec::new();

        // premissa: o 1º é movido para o nome reservado, e o `.arca-old-0` some
        fs::write(&old, b"adulterado").unwrap();
        keep(&slot, ".arca-old-0", &mut kept, None).unwrap();
        assert_eq!(kept, vec![target.clone()]);
        assert!(!old.exists() && target.exists());

        // o 2º, com o mesmo conteúdo (outro `apply` interrompido do mesmo arquivo)
        fs::write(&old, b"adulterado").unwrap();
        keep(&slot, ".arca-old-0", &mut kept, None).unwrap();
        assert!(!old.exists(), "o .arca-old-0 ficou e bloquearia o apply");
        assert_eq!(kept.last(), Some(&target));
        assert_eq!(fs::read(&target).unwrap(), b"adulterado");
    }

    /// P-44 (5): se o `.arca-kept-*` do mesmo nome tem OUTRO conteúdo (a pessoa o editou), o
    /// original de lado não pode ser apagado: nenhum dos dois conteúdos se perde.
    #[test]
    fn keeping_next_to_an_edited_kept_file_loses_neither_content() {
        let dir = TempDir::new();
        let folder = Folder::open_beneath(dir.path(), Path::new("")).unwrap();
        let slot = Slot {
            folder: &folder,
            dir: dir.path(),
        };
        let (old, target) = (
            dir.path().join(".arca-old-0"),
            kept_at(dir.path(), b"adulterado"),
        );
        fs::write(&target, b"editado pela pessoa").unwrap();
        fs::write(&old, b"adulterado").unwrap();
        let mut kept = Vec::new();

        keep(&slot, ".arca-old-0", &mut kept, None).unwrap();

        assert_eq!(fs::read(&old).unwrap(), b"adulterado");
        assert_eq!(fs::read(&target).unwrap(), b"editado pela pessoa");
        assert_eq!(kept, vec![old]);
    }

    /// P-44 (5), auditor: um destino que não é arquivo regular (aqui, um link para um arquivo de
    /// mesmo conteúdo) não conta como cópia: `sha256` o recusa e o original não é apagado.
    #[cfg(unix)]
    #[test]
    fn keeping_next_to_a_link_with_the_same_content_does_not_delete_the_original() {
        let dir = TempDir::new();
        let folder = Folder::open_beneath(dir.path(), Path::new("")).unwrap();
        let slot = Slot {
            folder: &folder,
            dir: dir.path(),
        };
        let (old, target) = (
            dir.path().join(".arca-old-0"),
            kept_at(dir.path(), b"adulterado"),
        );
        let real = dir.path().join("fora");
        fs::write(&real, b"adulterado").unwrap();
        std::os::unix::fs::symlink(&real, &target).unwrap();
        fs::write(&old, b"adulterado").unwrap();
        let mut kept = Vec::new();

        keep(&slot, ".arca-old-0", &mut kept, None).unwrap();

        assert_eq!(fs::read(&old).unwrap(), b"adulterado");
        assert!(fs::symlink_metadata(&target).unwrap().is_symlink());
        assert_eq!(kept, vec![old]);
    }

    /// P-44 (5), auditor: se o destino é um 2º nome do mesmo inode do original, apagar o nome de
    /// lado não perde nada: o conteúdo segue em `.arca-kept-*`.
    #[cfg(unix)]
    #[test]
    fn keeping_next_to_a_hard_link_of_itself_keeps_the_content() {
        let dir = TempDir::new();
        let folder = Folder::open_beneath(dir.path(), Path::new("")).unwrap();
        let slot = Slot {
            folder: &folder,
            dir: dir.path(),
        };
        let (old, target) = (
            dir.path().join(".arca-old-0"),
            kept_at(dir.path(), b"adulterado"),
        );
        fs::write(&old, b"adulterado").unwrap();
        fs::hard_link(&old, &target).unwrap();
        let mut kept = Vec::new();

        keep(&slot, ".arca-old-0", &mut kept, None).unwrap();

        assert!(!old.exists());
        assert_eq!(fs::read(&target).unwrap(), b"adulterado");
        assert_eq!(kept, vec![target]);
    }

    /// P-44: um erro do `link` que não é `AlreadyExists` (aqui, `PermissionDenied`) deixa o
    /// original onde está. Seguir adiante apagaria o único exemplar dele.
    #[cfg(unix)]
    #[test]
    fn keeping_when_the_link_fails_for_another_reason_does_not_delete_the_original() {
        let dir = TempDir::new();
        let folder = Folder::open_beneath(dir.path(), Path::new("")).unwrap();
        let slot = Slot {
            folder: &folder,
            dir: dir.path(),
        };
        let (old, target) = (
            dir.path().join(".arca-old-0"),
            kept_at(dir.path(), b"adulterado"),
        );
        fs::write(&old, b"adulterado").unwrap();
        let _hook = crate::dirfd::probe::install_link_hook(|_| {
            Some(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        let mut kept = Vec::new();

        keep(&slot, ".arca-old-0", &mut kept, None).unwrap();

        assert_eq!(fs::read(&old).unwrap(), b"adulterado");
        assert!(!target.exists());
        assert_eq!(kept, vec![old]);
    }

    /// P-44: o original de lado muda depois do primeiro hash, com o `.arca-kept-*` igual ao
    /// conteúdo antigo: a reconferência vê a mudança e não apaga.
    #[cfg(unix)]
    #[test]
    fn keeping_an_original_that_changed_before_the_recheck_does_not_delete_it() {
        let dir = TempDir::new();
        let folder = Folder::open_beneath(dir.path(), Path::new("")).unwrap();
        let slot = Slot {
            folder: &folder,
            dir: dir.path(),
        };
        let (old, target) = (
            dir.path().join(".arca-old-0"),
            kept_at(dir.path(), b"adulterado"),
        );
        fs::write(&target, b"adulterado").unwrap();
        fs::write(&old, b"adulterado").unwrap();
        let changed = old.clone();
        let _hook = crate::dirfd::probe::install_link_hook(move |_| {
            fs::write(&changed, b"editado na janela").unwrap();
            None
        });
        let mut kept = Vec::new();

        keep(&slot, ".arca-old-0", &mut kept, None).unwrap();

        assert_eq!(fs::read(&old).unwrap(), b"editado na janela");
        assert_eq!(fs::read(&target).unwrap(), b"adulterado");
        assert_eq!(kept, vec![old]);
    }

    /// Achado 3: a conferência do hash e a remoção não são atômicas; por isso se move primeiro e
    /// se confere o que foi movido. O que não for o esperado volta, sem sobrescrever.
    #[test]
    fn remove_if_ours_puts_back_what_turned_out_not_to_be_ours() {
        let dir = TempDir::new();
        let (dest, tmp) = (dir.path().join("a.md"), dir.path().join(".arca-new-0"));
        let mut kept = Vec::new();
        let folder = Folder::open_beneath(dir.path(), Path::new("")).unwrap();
        let slot = Slot {
            folder: &folder,
            dir: dir.path(),
        };
        let (name, scratch) = ("a.md", ".arca-new-0");

        fs::write(&dest, b"nosso").unwrap();
        assert!(
            remove_if_ours(&slot, name, scratch, Some(sha(b"nosso")), &mut kept, None).unwrap()
        );
        assert!(!dest.exists() && !tmp.exists());

        // a pessoa salvou por cima entre a conferência e a remoção: o conteúdo é outro
        fs::write(&dest, b"edicao da pessoa").unwrap();
        assert!(
            !remove_if_ours(&slot, name, scratch, Some(sha(b"nosso")), &mut kept, None).unwrap()
        );
        assert_eq!(fs::read(&dest).unwrap(), b"edicao da pessoa");
        assert!(!tmp.exists() && kept.is_empty());

        // e se o destino foi recriado enquanto o arquivo estava de lado, nada é sobrescrito
        fs::write(&dest, b"edicao da pessoa").unwrap();
        fs::write(&tmp, b"x").unwrap(); // tmp ocupado: não dá para mover para lá
        assert!(
            remove_if_ours(&slot, name, scratch, Some(sha(b"nosso")), &mut kept, None).is_err()
        );
        assert_eq!(fs::read(&dest).unwrap(), b"edicao da pessoa");
        assert_eq!(fs::read(&tmp).unwrap(), b"x");
    }

    /// Achado 5: dois `apply` na mesma raiz não podem pisar no diário um do outro.
    #[test]
    fn creating_a_journal_never_overwrites_one_that_is_already_there() {
        let c = prepared();
        let theirs = fs::read(Journal::path(&c.root)).unwrap();
        let mine = Journal {
            version: 1,
            phase: Phase::Open,
            entries: vec![],
            apply_id: None,
            peers: None,
            dirs: vec![],
            kept: vec![],
        };
        assert_eq!(mine.create(&c.root), Err(EngineError::Interrupted));
        assert_eq!(fs::read(Journal::path(&c.root)).unwrap(), theirs);

        let free = TempDir::new();
        mine.create(free.path()).unwrap();
        assert_eq!(Journal::load(free.path()), Ok(Some(mine)));
        // sem sobras do arquivo de trabalho
        assert_eq!(fs::read_dir(free.path()).unwrap().count(), 1);
    }

    /// P-33 item 3: o nome do diário precisa estar no disco antes de o `apply` mexer em qualquer
    /// arquivo, então `create` sincroniza a pasta da raiz (e só quando criou de fato).
    #[test]
    fn creating_a_journal_syncs_the_root_folder_only_when_it_created_it() {
        let journal = Journal {
            version: 1,
            phase: Phase::Open,
            entries: vec![],
            apply_id: None,
            peers: None,
            dirs: vec![],
            kept: vec![],
        };
        let free = TempDir::new();
        let before = crate::dirfd::probe::syncs();
        journal.create(free.path()).unwrap();
        assert_eq!(crate::dirfd::probe::syncs() - before, 1);

        let before = crate::dirfd::probe::syncs();
        assert_eq!(journal.create(free.path()), Err(EngineError::Interrupted));
        assert_eq!(crate::dirfd::probe::syncs(), before);
    }

    // ---------- pastas criadas pelo `apply` (P-33 item 4) ----------

    fn journal_with_dirs(phase: Phase, dirs: &[&str]) -> Journal {
        Journal {
            version: 1,
            phase,
            entries: vec![],
            apply_id: None,
            peers: None,
            dirs: dirs.iter().map(|d| (*d).to_string()).collect(),
            kept: vec![],
        }
    }

    #[test]
    fn recovering_an_open_journal_removes_the_empty_folders_it_lists_child_first() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path().join("a/b")).unwrap();
        fs::create_dir_all(dir.path().join("fica")).unwrap(); // não está no diário
        journal_with_dirs(Phase::Open, &["a", "a/b"])
            .save(dir.path())
            .unwrap();
        recover_root(dir.path()).unwrap();
        assert!(!dir.path().join("a").exists());
        assert!(dir.path().join("fica").is_dir());
    }

    #[test]
    fn a_listed_folder_with_a_file_of_the_person_stays_and_only_the_empty_one_goes() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path().join("a/b")).unwrap();
        fs::write(dir.path().join("a/da-pessoa.md"), b"meu").unwrap();
        journal_with_dirs(Phase::Open, &["a", "a/b"])
            .save(dir.path())
            .unwrap();
        recover_root(dir.path()).unwrap();
        assert!(!dir.path().join("a/b").exists());
        assert_eq!(fs::read(dir.path().join("a/da-pessoa.md")).unwrap(), b"meu");
    }

    #[test]
    fn a_committed_journal_keeps_its_listed_folders() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path().join("a/b")).unwrap();
        journal_with_dirs(Phase::Committed, &["a", "a/b"])
            .save(dir.path())
            .unwrap();
        recover_root(dir.path()).unwrap();
        assert!(dir.path().join("a/b").is_dir());
    }

    #[test]
    fn a_listed_path_through_a_link_touches_nothing_outside_the_root() {
        let dir = TempDir::new();
        let outside = TempDir::new();
        fs::create_dir_all(outside.path().join("x")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        journal_with_dirs(Phase::Open, &["link/x"])
            .save(dir.path())
            .unwrap();
        recover_root(dir.path()).unwrap();
        assert!(outside.path().join("x").is_dir());
    }

    #[test]
    fn a_journal_with_bad_dirs_is_corrupt() {
        for dirs in [
            vec!["../fora"],
            vec!["/abs"],
            vec!["a", "a"],
            vec!["a/.arca-new-1"],
            vec![".arca-apply-journal"],
            // nome reservado no meio do caminho (P-42)
            vec![".arca-new-1/sub"],
            vec![""],
        ] {
            let dir = TempDir::new();
            journal_with_dirs(Phase::Open, &dirs)
                .save(dir.path())
                .unwrap();
            assert_eq!(
                Journal::load(dir.path()),
                Err(EngineError::CorruptJournal),
                "{dirs:?}"
            );
        }
    }

    /// Um diário gravado antes do campo existir continua valendo.
    #[test]
    fn a_journal_written_before_dirs_existed_still_loads() {
        let dir = TempDir::new();
        let old = br#"{"version":1,"phase":"open","entries":[]}"#;
        let path = Journal::path(dir.path());
        fs::write(&path, old).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let loaded = Journal::load(dir.path()).unwrap().unwrap();
        assert!(loaded.dirs.is_empty());
    }

    // ---------- idempotência ----------

    #[test]
    fn recover_twice_is_the_same_as_once() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned[..2]).unwrap();
        drop(log);
        assert!(recover_root(&c.root).unwrap().is_some());
        let after = tree(&c.root);
        assert_eq!(after, original());
        assert_eq!(recover_root(&c.root), Ok(None));
        assert_eq!(tree(&c.root), after);
    }

    // ---------- um `apply` de várias raízes (P-33 item 2) ----------

    struct Pair {
        _dir: TempDir,
        a: PathBuf,
        b: PathBuf,
    }

    /// Duas raízes, um `apply` que atualiza `x.md` em `a` e `y.md` em `b`, parado depois do
    /// `commit` e antes de qualquer marcador `committed`: os dois diários `open`, mesmo id.
    fn pair() -> Pair {
        let dir = TempDir::new();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        for (root, rel, data) in [(&a, "x.md", b"X0"), (&b, "y.md", b"Y0")] {
            fs::create_dir_all(root).unwrap();
            fs::write(root.join(rel), data).unwrap();
        }
        let item = |root: &PathBuf, rel: &str, from: &[u8], to: &[u8]| Item {
            kind: Kind::Update,
            root: root.clone(),
            dest: root.join(rel),
            from: Some(entry(rel, from)),
            to: Some(entry(rel, to)),
        };
        let (planned, _) = plan(vec![
            item(&a, "x.md", b"X0", b"X1"),
            item(&b, "y.md", b"Y0", b"Y1"),
        ])
        .unwrap();
        let group = ApplyGroup::new(2).unwrap();
        for root in [&a, &b] {
            Journal::open(root, &planned)
                .in_apply(&group)
                .save(root)
                .unwrap();
        }
        let mut log = Vec::new();
        for (p, new) in planned.iter().zip([&b"X1"[..], b"Y1"]) {
            stage(&mut log, p, new).unwrap();
        }
        commit(&mut log, &planned).unwrap();
        drop(log);
        Pair { _dir: dir, a, b }
    }

    fn mark_committed_in(root: &Path) {
        let mut journal = Journal::load(root).unwrap().unwrap();
        journal.phase = Phase::Committed;
        journal.save(root).unwrap();
    }

    fn contents(p: &Pair) -> (Vec<u8>, Vec<u8>) {
        (
            fs::read(p.a.join("x.md")).unwrap(),
            fs::read(p.b.join("y.md")).unwrap(),
        )
    }

    #[test]
    fn two_open_journals_of_the_same_apply_both_go_back() {
        let p = pair();
        let done = recover_all(&[p.a.clone(), p.b.clone()]).unwrap();
        assert_eq!(done.rolled_back, 2);
        assert_eq!(contents(&p), (b"X0".to_vec(), b"Y0".to_vec()));
        assert!(!Journal::exists(&p.a) && !Journal::exists(&p.b));
    }

    /// O problema do item 2: uma queda entre os dois marcadores. Quem tem o marcador prova que
    /// todos os arquivos de todas as raízes já foram trocados, então a outra termina também.
    #[test]
    fn a_committed_journal_in_one_root_makes_the_whole_apply_go_forward() {
        for committed_first in [true, false] {
            let p = pair();
            mark_committed_in(if committed_first { &p.a } else { &p.b });
            let done = recover_all(&[p.a.clone(), p.b.clone()]).unwrap();
            assert_eq!((done.completed, done.rolled_back), (2, 0));
            assert_eq!(contents(&p), (b"X1".to_vec(), b"Y1".to_vec()));
            assert!(!p.a.join(".arca-old-0").exists() && !p.b.join(".arca-old-1").exists());
            assert!(!Journal::exists(&p.a) && !Journal::exists(&p.b));
        }
    }

    /// P-46 6, caracterização (verde de primeira): a volta em memória de um `apply` que falhou ao
    /// marcar já tirou `x.md` novo da raiz A e ainda não devolveu o original. Com o marcador
    /// `committed` de A no disco, a recuperação termina o `apply`: o original vai para `kept`,
    /// `x.md` fica ausente e B segue para o estado novo. Sem o marcador (as duas `open`), tudo volta.
    #[test]
    fn a_lingering_committed_marker_turns_a_half_undone_apply_into_a_half_finished_one() {
        let kept = |p: &Pair| kept_at(&p.a, b"X0");
        let half_undone = || {
            let p = pair();
            fs::remove_file(p.a.join("x.md")).unwrap();
            p
        };

        // marcador de A ainda no disco
        let p = half_undone();
        mark_committed_in(&p.a);
        let done = recover_all(&[p.a.clone(), p.b.clone()]).unwrap();
        assert_eq!((done.completed, done.rolled_back), (2, 0));
        assert!(!p.a.join("x.md").exists());
        assert_eq!(fs::read(kept(&p)).unwrap(), b"X0");
        assert_eq!(fs::read(p.b.join("y.md")).unwrap(), b"Y1");

        // marcador já rebaixado: o `apply` inteiro volta
        let p = half_undone();
        let done = recover_all(&[p.a.clone(), p.b.clone()]).unwrap();
        assert_eq!((done.completed, done.rolled_back), (0, 2));
        assert_eq!(contents(&p), (b"X0".to_vec(), b"Y0".to_vec()));
        assert!(!kept(&p).exists());
    }

    /// Falta uma raiz do `apply` e as que aparecem estão `open`: a que falta pode ter o
    /// marcador, então nada é tocado (e o diário fica para quando a raiz aparecer).
    #[test]
    fn a_missing_root_with_only_open_journals_refuses_and_touches_nothing() {
        let p = pair();
        let before = (tree(&p.a), tree(&p.b));
        assert_eq!(
            recover_all(std::slice::from_ref(&p.b)),
            Err(EngineError::IncompleteApply)
        );
        assert_eq!((tree(&p.a), tree(&p.b)), before);
        assert!(Journal::exists(&p.a) && Journal::exists(&p.b));
        // com as duas, a recuperação segue normalmente
        assert!(recover_all(&[p.a.clone(), p.b.clone()]).is_ok());
        assert_eq!(contents(&p), (b"X0".to_vec(), b"Y0".to_vec()));
    }

    /// Com o marcador à vista, uma raiz ausente não impede terminar a que aparece.
    #[test]
    fn a_missing_root_is_fine_when_a_visible_journal_is_committed() {
        let p = pair();
        mark_committed_in(&p.b);
        let done = recover_all(std::slice::from_ref(&p.b)).unwrap();
        assert_eq!((done.completed, done.rolled_back), (1, 0));
        assert_eq!(fs::read(p.b.join("y.md")).unwrap(), b"Y1");
        assert!(!Journal::exists(&p.b) && Journal::exists(&p.a));
    }

    /// Um diário ilegível em qualquer raiz recusa tudo antes de tocar em qualquer uma.
    #[test]
    fn an_unreadable_journal_in_the_second_root_leaves_the_first_untouched() {
        let p = pair();
        fs::write(Journal::path(&p.b), b"lixo").unwrap();
        let before = (tree(&p.a), tree(&p.b));
        assert_eq!(
            recover_all(&[p.a.clone(), p.b.clone()]),
            Err(EngineError::CorruptJournal)
        );
        assert_eq!((tree(&p.a), tree(&p.b)), before);
    }

    #[test]
    fn journals_that_disagree_about_the_apply_are_corrupt_and_nothing_is_touched() {
        // mais diários do que raízes declaradas
        let p = pair();
        for root in [&p.a, &p.b] {
            let mut journal = Journal::load(root).unwrap().unwrap();
            journal.peers = Some(1);
            journal.save(root).unwrap();
        }
        let before = (tree(&p.a), tree(&p.b));
        assert_eq!(
            recover_all(&[p.a.clone(), p.b.clone()]),
            Err(EngineError::CorruptJournal)
        );
        assert_eq!((tree(&p.a), tree(&p.b)), before);
        // números de raízes diferentes para o mesmo id
        let p = pair();
        let mut journal = Journal::load(&p.a).unwrap().unwrap();
        journal.peers = Some(3);
        journal.save(&p.a).unwrap();
        assert_eq!(
            recover_all(&[p.a.clone(), p.b.clone()]),
            Err(EngineError::CorruptJournal)
        );
    }

    /// Um diário sem `apply_id` (gravado antes disto) vale como um `apply` de uma raiz só.
    #[test]
    fn a_journal_without_an_apply_id_is_recovered_on_its_own_marker() {
        let c = prepared();
        let mut log = Vec::new();
        commit(&mut log, &c.planned).unwrap();
        drop(log);
        let raw = fs::read_to_string(Journal::path(&c.root)).unwrap();
        assert!(!raw.contains("apply_id") && !raw.contains("peers"), "{raw}");
        let done = recover_all(std::slice::from_ref(&c.root)).unwrap();
        assert_eq!(done.rolled_back, 4);
        assert_eq!(tree(&c.root), original());
    }

    #[test]
    fn a_malformed_apply_id_or_a_half_group_is_corrupt() {
        let good = "0123456789abcdef0123456789abcdef";
        for (id, peers) in [
            (Some("curto"), Some(2)),
            (Some("0123456789ABCDEF0123456789ABCDEF"), Some(2)),
            (Some("zzzz456789abcdef0123456789abcdef"), Some(2)),
            (Some(good), Some(0)),
            (Some(good), None),
            (None, Some(2)),
        ] {
            let c = prepared();
            let mut journal = c.journal.clone();
            journal.apply_id = id.map(str::to_string);
            journal.peers = peers;
            journal.save(&c.root).unwrap();
            assert_eq!(
                Journal::load(&c.root),
                Err(EngineError::CorruptJournal),
                "{id:?} {peers:?}"
            );
        }
        let c = prepared();
        let mut journal = c.journal.clone();
        journal.apply_id = Some(good.to_string());
        journal.peers = Some(2);
        journal.save(&c.root).unwrap();
        assert!(Journal::load(&c.root).unwrap().is_some());
    }

    // ---------- nomes legados (P-42b): o diário já está em disco, escrito antes da regra ----------

    /// Caracteres de formatação que a lista de hoje barra onde o nome nasce (`validate_path`),
    /// mas que um diário gravado por versão anterior pode ter.
    const LEGACY_SPOOFED: [char; 4] = ['\u{200B}', '\u{2061}', '\u{206F}', '\u{202E}'];

    /// Um `apply` que caiu depois do `stage`, sobre arquivos com `name` (um nome que a regra
    /// de hoje recusa), e o diário gravado como a versão anterior o gravava.
    fn legacy_crash(name: &str) -> Crash {
        let dir = TempDir::new();
        let root = dir.path().join("raiz");
        let dest = root.join(name);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"A0").unwrap();
        let item = Item {
            kind: Kind::Update,
            root: root.clone(),
            dest,
            from: Some(entry(name, b"A0")),
            to: Some(entry(name, b"A1")),
        };
        let (planned, _) = plan(vec![item]).unwrap();
        assert_eq!(planned.len(), 1);
        let journal = Journal::open(&root, &planned);
        journal.save(&root).unwrap();
        let mut log = Vec::new();
        stage(&mut log, &planned[0], b"A1").unwrap();
        Crash {
            _dir: dir,
            root,
            planned,
            journal,
        }
    }

    #[test]
    fn a_legacy_journal_with_a_spoofed_entry_name_still_loads_and_goes_back() {
        for c in LEGACY_SPOOFED {
            for name in [format!("nota{c}.md"), format!("sub{c}/b.md")] {
                let crash = legacy_crash(&name);
                let journal = Journal::load(&crash.root)
                    .unwrap_or_else(|e| panic!("{name:?}: o diário legado foi recusado: {e:?}"))
                    .unwrap();
                assert_eq!(journal.entries[0].path, name);
                let r = recover_root(&crash.root).unwrap().unwrap();
                assert_eq!(r.rolled_back, 1, "{name:?}");
                assert_eq!(r.kept, Vec::<PathBuf>::new(), "{name:?}");
                assert_eq!(
                    tree(&crash.root),
                    files(&[(name.as_str(), &b"A0"[..])]),
                    "{name:?}: o arquivo volta ao que era, sem sobras"
                );
                assert!(!Journal::exists(&crash.root), "{name:?}");
            }
        }
    }

    /// A volta de verdade: o `commit` já trocou o arquivo (o original está em `.arca-old-N`), e
    /// a recuperação confere o hash e o põe de volta sob o nome legado (`sha_in`, `link`).
    #[test]
    fn a_legacy_journal_after_the_swap_puts_the_original_back_under_the_spoofed_name() {
        for c in LEGACY_SPOOFED {
            for name in [format!("nota{c}.md"), format!("sub{c}/b.md")] {
                let crash = legacy_crash(&name);
                let mut log = Vec::new();
                commit(&mut log, &crash.planned).unwrap();
                drop(log); // o processo morreu antes de gravar `committed`
                assert_eq!(
                    fs::read(crash.root.join(&name)).unwrap(),
                    b"A1",
                    "{name:?}: o commit trocou"
                );
                let r = recover_root(&crash.root).unwrap().unwrap();
                assert_eq!(r.kept, Vec::<PathBuf>::new(), "{name:?}");
                assert_eq!(
                    tree(&crash.root),
                    files(&[(name.as_str(), &b"A0"[..])]),
                    "{name:?}: o original volta, sem sobras"
                );
            }
        }
    }

    #[test]
    fn a_legacy_journal_with_a_spoofed_folder_still_loads_and_removes_the_empty_folders() {
        for c in LEGACY_SPOOFED {
            let dir = TempDir::new();
            let (a, b) = (format!("a{c}"), format!("a{c}/b"));
            fs::create_dir_all(dir.path().join(&b)).unwrap();
            journal_with_dirs(Phase::Open, &[a.as_str(), b.as_str()])
                .save(dir.path())
                .unwrap();
            assert!(Journal::load(dir.path()).is_ok(), "{a:?}");
            recover_root(dir.path()).unwrap();
            assert!(!dir.path().join(&a).exists(), "{a:?}");
        }
    }

    /// O caractere de formatação não é salvo-conduto: o resto da forma continua valendo, e é o
    /// valor mais próximo do válido que viola uma regra só (o `..`, o repetido, o reservado).
    #[test]
    fn a_spoofed_name_does_not_excuse_the_rest_of_the_shape() {
        for dirs in [
            vec!["a\u{200B}/../x"],
            vec!["\u{200B}/.."],
            vec!["a\u{200B}", "a\u{200B}"],
            // só "reservado" é violado: o `..` não está aqui
            vec!["a\u{200B}/.arca-new-1"],
            vec!["/a\u{200B}"],
        ] {
            let dir = TempDir::new();
            journal_with_dirs(Phase::Open, &dirs)
                .save(dir.path())
                .unwrap();
            assert_eq!(
                Journal::load(dir.path()),
                Err(EngineError::CorruptJournal),
                "{dirs:?}"
            );
        }
        let good = prepared();
        let text = fs::read_to_string(Journal::path(&good.root)).unwrap();
        for bad in ["x\u{200B}/../fora.md", "/etc/\u{200B}passwd", ".arca-old-0"] {
            let c = prepared();
            fs::write(
                Journal::path(&c.root),
                text.replacen("\"a.md\"", &format!("\"{bad}\""), 1),
            )
            .unwrap();
            assert_eq!(
                Journal::load(&c.root),
                Err(EngineError::CorruptJournal),
                "{bad:?}"
            );
        }
    }
}
