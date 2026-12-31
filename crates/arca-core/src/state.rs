//! Estado local do dispositivo: o último manifest que ele aceitou (`SPEC-TECNICA.md` §6,
//! "Proteção contra manifest antigo"). Com ele, um backend que sirva só manifests velhos (ou um
//! disco restaurado de um backup antigo) é recusado com `Rollback` em vez de aceito em silêncio.
//!
//! O arquivo é local, `0600`, e **corrupção nunca vale como ausência**: tratá-la assim seria um
//! jeito de desligar a proteção.

use crate::dirfd::{Folder, FolderLock, OpenError};
use crate::disk::{create_private_dir, write_atomic};
use crate::engine::EngineError;
use crate::heads::equivalent_merges;
use crate::manifest::{Hash32, Manifest};
use crate::merge::reachable;
use crate::object::ObjectId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const STATE_VERSION: u8 = 1;
/// O arquivo tem uns 120 bytes; acima disto não é nosso.
const MAX_STATE_BYTES: u64 = 4096;

#[cfg(all(test, unix))]
thread_local! {
    static STATE_LOAD_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
pub(crate) fn run_state_load_hook() {
    STATE_LOAD_HOOK.with(|cell| {
        if let Some(hook) = cell.borrow_mut().as_mut() {
            hook();
        }
    });
}

#[cfg(all(test, unix))]
pub(crate) struct StateLoadHookGuard;

#[cfg(all(test, unix))]
impl Drop for StateLoadHookGuard {
    fn drop(&mut self) {
        STATE_LOAD_HOOK.with(|cell| *cell.borrow_mut() = None);
    }
}

/// Roda `hook` entre a conferência de tipo/tamanho e a leitura do arquivo de estado: os testes
/// do P-41 simulam a troca do nome por um link nessa janela.
#[cfg(all(test, unix))]
pub(crate) fn install_state_load_hook(hook: impl FnMut() + 'static) -> StateLoadHookGuard {
    STATE_LOAD_HOOK.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
    StateLoadHookGuard
}

/// Lê um arquivo de estado local (`estado.json`, `.foreign`, `.seen`) pelo descritor da
/// pasta-pai, sem seguir link no último nome e com o teto conferido no arquivo aberto (P-41).
/// No Unix `Folder::read_limited` abre com `O_NOFOLLOW`/`O_NONBLOCK` e para em `max + 1` bytes;
/// fora do Unix o `Folder` é só caminho e a janela de link continua, como em `dirfd.rs`.
/// `Ok(None)` se a pasta-pai não existe na abertura ou o arquivo falta no `stat`; link, pasta,
/// FIFO ou arquivo maior que `max`/que cresce depois da conferência: `CorruptState`;
/// pasta-pai que é arquivo: `Io(NotADirectory)`; arquivo removido entre o `stat` e a leitura ou
/// outro erro de E/S: `Io(kind)`. Nome de arquivo não-UTF8 vira `CorruptState`, e pasta-pai sem
/// permissão de leitura vira `Io(PermissionDenied)` (limites do `Folder`, P-41).
pub(crate) fn read_state_file(path: &Path, max: u64) -> Result<Option<Vec<u8>>, EngineError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Err(EngineError::CorruptState);
    };
    let base = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let folder = match Folder::open_beneath(base, Path::new("")) {
        Ok(folder) => folder,
        Err(OpenError::NotAFolder) => return Err(EngineError::CorruptState),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(OpenError::Io(e)) => return Err(EngineError::Io(e.kind())),
    };
    match folder.stat(name) {
        Ok(entry) if entry.is_file && entry.len <= max => {}
        Ok(_) => return Err(EngineError::CorruptState),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => return Err(EngineError::CorruptState),
        Err(e) => return Err(EngineError::Io(e.kind())),
    }
    #[cfg(all(test, unix))]
    run_state_load_hook();
    match folder.read_limited(name, max) {
        Ok(read) => Ok(Some(read.bytes)),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Err(EngineError::CorruptState),
        Err(e) => Err(EngineError::Io(e.kind())),
    }
}

/// O último manifest aceito e a época das chaves com que foi aceito.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceState {
    pub key_epoch: u32,
    /// Hash do id do manifest (o mesmo valor de `ObjectId::hash`).
    pub last_accepted: Hash32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    version: u8,
    key_epoch: u32,
    last_accepted: Hash32,
}

impl DeviceState {
    /// `None` se o arquivo não existe (dispositivo que ainda não aceitou nada). Arquivo
    /// ilegível, de versão desconhecida, grande demais ou com campo a mais é `CorruptState`.
    pub fn load(path: &Path) -> Result<Option<DeviceState>, EngineError> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(EngineError::Io(e.kind())),
        };
        if !meta.is_file() || meta.len() > MAX_STATE_BYTES {
            return Err(EngineError::CorruptState);
        }
        #[cfg(all(test, unix))]
        run_state_load_hook();
        let bytes = std::fs::read(path).map_err(|e| EngineError::Io(e.kind()))?;
        let file: StateFile =
            serde_json::from_slice(&bytes).map_err(|_| EngineError::CorruptState)?;
        if file.version != STATE_VERSION {
            return Err(EngineError::CorruptState);
        }
        Ok(Some(DeviceState {
            key_epoch: file.key_epoch,
            last_accepted: file.last_accepted,
        }))
    }

    /// Grava de forma atômica (`0600`; a pasta, se faltar, `0700`).
    pub fn save(&self, path: &Path) -> Result<(), EngineError> {
        let file = StateFile {
            version: STATE_VERSION,
            key_epoch: self.key_epoch,
            last_accepted: self.last_accepted,
        };
        let json = serde_json::to_vec(&file).map_err(|_| EngineError::CorruptState)?;
        if let Some(parent) = path.parent() {
            create_private_dir(parent).map_err(|e| EngineError::Io(e.kind()))?;
        }
        write_atomic(path, &json).map_err(|e| EngineError::Io(e.kind()))
    }
}

/// O arquivo de trava do estado: `<nome>.lock` ao lado dele. Não é o próprio arquivo de estado
/// porque o `save` o troca por `rename` (o inode muda a cada gravação, e um `flock` no inode
/// velho não impediria ninguém de travar o novo).
pub(crate) fn lock_path(state: &Path) -> PathBuf {
    let mut name = state.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    state.with_file_name(name)
}

/// Trava o estado para este processo (P-31 item 4), sem esperar: ocupado por outro `snapshot`,
/// `merge` ou `apply` com o mesmo arquivo de estado, deste ou de outro processo, é `Busy`. A
/// pasta, se faltar, é criada `0700` (como no `save`). A guarda vale até sair de escopo.
pub(crate) fn lock(state: &Path) -> Result<FolderLock, EngineError> {
    if let Some(parent) = state.parent() {
        create_private_dir(parent).map_err(|e| EngineError::Io(e.kind()))?;
    }
    match FolderLock::on_file(&lock_path(state)) {
        Ok(guard) => Ok(guard),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(EngineError::Busy),
        Err(e) => Err(EngineError::Io(e.kind())),
    }
}

/// O estado é satisfeito por alguma das pontas `tips` do grafo `graph`? Sem ponta nenhuma, não:
/// um armazenamento que perdeu tudo é exatamente o que a proteção existe para pegar.
pub(crate) fn satisfied(
    state: &DeviceState,
    graph: &[(ObjectId, Arc<Manifest>)],
    tips: &[ObjectId],
) -> bool {
    let index = index_of(graph);
    tips.iter().any(|tip| descends_in(state, &index, tip))
}

type Index<'a> = HashMap<[u8; 32], &'a (ObjectId, Arc<Manifest>)>;

fn index_of(graph: &[(ObjectId, Arc<Manifest>)]) -> Index<'_> {
    graph.iter().map(|entry| (entry.0.hash, entry)).collect()
}

/// `id` continua a história que o dispositivo já aceitou? Verdadeiro se:
/// - a cadeia `base_version`/`merged_from` de `id` chega ao último aceito (o próprio `id`
///   conta; o contador não decide nada, um backend hostil poderia forjá-lo); ou
/// - `id` é de uma época **maior** que a do estado (rotação: a cadeia nova começa com
///   `base_version = null` e não descende da velha); ou
/// - o último aceito é uma fusão **equivalente** (ADR 0014) a um manifest que `id` alcança:
///   a regra de colapso escolhe a gêmea de menor hash como ponta, e o dispositivo pode ter
///   aceito a de maior hash.
pub(crate) fn descends(
    state: &DeviceState,
    graph: &[(ObjectId, Arc<Manifest>)],
    id: &ObjectId,
) -> bool {
    descends_in(state, &index_of(graph), id)
}

fn descends_in(state: &DeviceState, index: &Index<'_>, id: &ObjectId) -> bool {
    let Some((_, manifest)) = index.get(&id.hash) else {
        return false;
    };
    if manifest.key_epoch > state.key_epoch {
        return true;
    }
    let target = state.last_accepted.0;
    let reached = reachable(index, id.hash);
    if reached.contains(&target) {
        return true;
    }
    let Some((_, accepted)) = index.get(&target) else {
        return false;
    };
    reached.iter().any(|hash| {
        index
            .get(hash)
            .is_some_and(|(_, other)| equivalent_merges(accepted, other))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::fs;

    fn state(byte: u8) -> DeviceState {
        DeviceState {
            key_epoch: 3,
            last_accepted: Hash32([byte; 32]),
        }
    }

    #[test]
    fn a_saved_state_loads_back() {
        let dir = TempDir::new();
        let path = dir.path().join("estado/estado.json");
        state(7).save(&path).unwrap();
        assert_eq!(DeviceState::load(&path), Ok(Some(state(7))));
        // regravar troca o conteúdo
        state(8).save(&path).unwrap();
        assert_eq!(DeviceState::load(&path), Ok(Some(state(8))));
    }

    #[test]
    fn a_missing_file_means_no_state() {
        let dir = TempDir::new();
        assert_eq!(
            DeviceState::load(&dir.path().join("nao-existe.json")),
            Ok(None)
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_0600_and_a_created_folder_0700() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let path = dir.path().join("estado/estado.json");
        state(1).save(&path).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.path().join("estado")), 0o700);
    }

    /// Corrupção nunca vira "sem estado", e o arquivo não é apagado nem trocado.
    #[test]
    fn anything_that_is_not_a_valid_state_is_corrupt_and_left_alone() {
        let hash = "ab".repeat(32);
        let good = format!(r#"{{"version":1,"key_epoch":1,"last_accepted":"{hash}"}}"#);
        assert!(serde_json::from_str::<serde_json::Value>(&good).is_ok());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("vazio", Vec::new()),
            ("lixo", b"\x00\x01\x02 nao e json".to_vec()),
            ("json de outro tipo", b"[1,2,3]".to_vec()),
            (
                "versão desconhecida",
                good.replace("\"version\":1", "\"version\":2").into_bytes(),
            ),
            (
                "campo a mais",
                good.replace('}', r#","extra":1}"#).into_bytes(),
            ),
            ("campo faltando", br#"{"version":1,"key_epoch":1}"#.to_vec()),
            ("hash curto", good.replace(&hash, "abcd").into_bytes()),
            (
                "hash não hex",
                good.replace(&hash, &"zz".repeat(32)).into_bytes(),
            ),
            ("lixo no fim", format!("{good} lixo").into_bytes()),
            ("grande demais", vec![b' '; (MAX_STATE_BYTES + 1) as usize]),
        ];
        for (name, bytes) in cases {
            let dir = TempDir::new();
            let path = dir.path().join("estado.json");
            fs::write(&path, &bytes).unwrap();
            assert_eq!(
                DeviceState::load(&path),
                Err(EngineError::CorruptState),
                "{name}"
            );
            assert_eq!(fs::read(&path).unwrap(), bytes, "{name}: arquivo intacto");
        }
        // e o caso bom, escrito à mão, é aceito (o teste não passa por acaso)
        let dir = TempDir::new();
        let path = dir.path().join("estado.json");
        fs::write(&path, &good).unwrap();
        assert_eq!(
            DeviceState::load(&path),
            Ok(Some(DeviceState {
                key_epoch: 1,
                last_accepted: Hash32([0xab; 32])
            }))
        );
    }

    /// Achado I1: `with_state("estado.json")`, sem pasta. O `fsync` da pasta falhava depois do
    /// `rename`, e toda operação devolvia erro depois de ter valido.
    #[test]
    fn saving_to_a_relative_path_without_a_folder_works() {
        let mut random = [0u8; 6];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::path::PathBuf::from(format!("arca-test-estado-{hex}.json"));
        let saved = state(1).save(&path);
        let loaded = DeviceState::load(&path);
        let _ = fs::remove_file(&path);
        assert_eq!(saved, Ok(()));
        assert_eq!(loaded, Ok(Some(state(1))));
    }

    /// Um link no lugar do arquivo não é seguido (achado S1): vale como corrupção.
    #[cfg(unix)]
    #[test]
    fn a_symlink_where_the_file_should_be_is_corrupt_not_followed() {
        let dir = TempDir::new();
        let real = dir.path().join("real.json");
        state(5).save(&real).unwrap();
        let link = dir.path().join("estado.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(DeviceState::load(&link), Err(EngineError::CorruptState));
    }

    #[test]
    fn a_folder_where_the_file_should_be_is_corrupt_not_absent() {
        let dir = TempDir::new();
        let path = dir.path().join("estado.json");
        fs::create_dir(&path).unwrap();
        assert_eq!(DeviceState::load(&path), Err(EngineError::CorruptState));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_swapped_for_a_link_between_the_check_and_the_read_is_corrupt() {
        let dir = TempDir::new();
        let path = dir.path().join("estado.json");
        state(5).save(&path).unwrap();
        let outside = dir.path().join("fora.json");
        state(9).save(&outside).unwrap();
        let (hook_path, hook_outside) = (path.clone(), outside);
        let _hook = install_state_load_hook(move || {
            fs::remove_file(&hook_path).unwrap();
            std::os::unix::fs::symlink(&hook_outside, &hook_path).unwrap();
        });
        assert_eq!(DeviceState::load(&path), Err(EngineError::CorruptState));
    }

    #[test]
    fn a_missing_parent_is_absent_and_a_file_as_parent_is_not_a_directory() {
        let dir = TempDir::new();
        assert_eq!(
            DeviceState::load(&dir.path().join("nao-existe").join("estado.json")),
            Ok(None)
        );
        let file = dir.path().join("arquivo");
        fs::write(&file, b"x").unwrap();
        assert_eq!(
            DeviceState::load(&file.join("estado.json")),
            Err(EngineError::Io(io::ErrorKind::NotADirectory))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_removed_between_the_check_and_the_read_is_io_not_found() {
        let dir = TempDir::new();
        let path = dir.path().join("estado.json");
        state(5).save(&path).unwrap();
        let hook_path = path.clone();
        let _hook = install_state_load_hook(move || {
            fs::remove_file(&hook_path).unwrap();
        });
        assert_eq!(
            DeviceState::load(&path),
            Err(EngineError::Io(io::ErrorKind::NotFound))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_grows_past_the_cap_between_the_check_and_the_read_is_corrupt() {
        let dir = TempDir::new();
        let path = dir.path().join("estado.json");
        state(5).save(&path).unwrap();
        let hook_path = path.clone();
        let _hook = install_state_load_hook(move || {
            fs::write(&hook_path, vec![b' '; MAX_STATE_BYTES as usize + 1]).unwrap();
        });
        assert_eq!(DeviceState::load(&path), Err(EngineError::CorruptState));
    }
}
