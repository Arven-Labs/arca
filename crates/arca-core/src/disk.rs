//! Backend de disco: um arquivo por objeto em `<raiz>/<tipo>/<hex>`, gravado em arquivo
//! temporário e movido com `rename` atômico (`SPEC-TECNICA.md` §4). Em unix, pastas `0o700`
//! e arquivos `0o600`.

use crate::object::{ObjectId, ObjectKind};
use crate::server::{MAX_BLOB_OBJECT_BYTES, MAX_MANIFEST_OBJECT_BYTES};
use crate::store::{BlobStore, Capabilities, StoreError};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Só nos testes: ponto do laço de `sweep_orphans_at` observado pela costura. O laço roda em
/// `spawn_blocking`, então a costura é global e cada teste filtra pelo caminho da sua pasta.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SweepStep {
    BeforeMetadata,
    BeforeRemove,
}

#[cfg(test)]
type SweepHook = Box<dyn FnMut(SweepStep, &Path) + Send>;

#[cfg(test)]
static SWEEP_HOOKS: std::sync::Mutex<Vec<(usize, SweepHook)>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static NEXT_SWEEP_HOOK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn run_sweep_hook(step: SweepStep, path: &Path) {
    let mut hooks = SWEEP_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    for (_, hook) in hooks.iter_mut() {
        hook(step, path);
    }
}

/// Cópia local dos objetos, sempre presente (ADR 0007).
#[derive(Debug, Clone)]
pub struct DiskStore {
    root: PathBuf,
}

impl DiskStore {
    /// Abre (e cria, com `blob/` e `manifest/`) o armazenamento em `root`. Síncrono: só cria
    /// pastas. Uma `root` que já existe não tem a permissão alterada.
    pub fn open(root: impl Into<PathBuf>) -> Result<DiskStore, StoreError> {
        let root = root.into();
        for dir in [
            root.clone(),
            root.join(ObjectKind::Blob.as_str()),
            root.join(ObjectKind::Manifest.as_str()),
        ] {
            create_private_dir(&dir).map_err(unavailable)?;
        }
        Ok(DiskStore { root })
    }

    /// Pasta raiz do armazenamento.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<raiz>/<tipo>/<hex>`: o `Display` do `ObjectId` já é `<tipo>/<hex>`.
    fn path_of(&self, id: &ObjectId) -> PathBuf {
        self.root.join(id.to_string())
    }

    /// Apaga os temporários órfãos do `write_atomic` (`.tmp-<16 hex minúsculo>`, arquivo regular)
    /// em `blob/` e `manifest/`, que um `put` morto no meio (crash, kill) deixou (P-25). Devolve
    /// quantos apagou. Não segue link nas entradas (ignora link, pasta, nome não-UTF-8 e qualquer
    /// outro nome), mas `blob/` e `manifest/` que sejam link são seguidos, como no `put` e no
    /// `get`. Para no primeiro erro de I/O (`Unavailable(kind)`, sem caminho), fora o `NotFound`
    /// de um temporário que sumiu no meio (ver abaixo); é idempotente.
    ///
    /// Só apaga o temporário com idade (agora menos o mtime) **igual ou maior** que `min_age`.
    /// Um `put` em andamento grava o temporário de uma vez (`open`, `write_all`, `sync_all` e
    /// `rename` num só bloco, sem `await`), então, no caso comum, ele vive de milissegundos a
    /// segundos. Mas o objeto pode ter até `MAX_BLOB_OBJECT_BYTES` (256 MiB) e o hub aceita
    /// vários `put` ao mesmo tempo: em disco lento (cartão SD, USB, NFS), sob carga ou com o
    /// processo congelado, o temporário vivo pode passar de minutos. **`min_age` tem de passar do
    /// pior caso de escrita mais `fsync` mais congelamento (horas, não minutos)**: um órfão só
    /// custa cota. Um `put` que perde o temporário falha no `rename` com `Unavailable(NotFound)`;
    /// nenhum objeto se perde. O hub responde `503` sem `Retry-After` (`server.rs`, `fail(503,
    /// ..)`) e o `HubStore` só repete `503` que traz `Retry-After`, então o cliente não repete na
    /// hora (não verificado se o ciclo seguinte reenvia).
    ///
    /// Limites do relógio: `SystemTime` não é monotônico. Um salto para a frente (NTP, suspensão)
    /// envelhece um temporário vivo e o apaga; um salto para trás protege (mtime no futuro não é
    /// apagado, nem com `min_age` zero). Um NFS ou SMB com relógio diferente desloca a idade, e
    /// FAT e exFAT guardam hora local com resolução de 2 s, então uma mudança de fuso ou de
    /// horário de verão desloca a idade em uma hora ou mais: `min_age` precisa de folga maior que
    /// isso. `min_age` zero apaga todos os temporários com mtime no passado, e só serve com o
    /// store parado. Erro ao ler o mtime vira `Unavailable(kind)`, fora o `NotFound` (o `put`
    /// concluiu entre a listagem e a leitura: nada a apagar). Nada no código chama este método
    /// ainda.
    pub async fn sweep_orphans(&self, min_age: Duration) -> Result<usize, StoreError> {
        self.sweep_orphans_at(SystemTime::now(), min_age).await
    }

    /// O corpo de `sweep_orphans` com o relógio como parâmetro, para os testes fixarem o instante.
    async fn sweep_orphans_at(
        &self,
        now: SystemTime,
        min_age: Duration,
    ) -> Result<usize, StoreError> {
        let dirs = [
            self.root.join(ObjectKind::Blob.as_str()),
            self.root.join(ObjectKind::Manifest.as_str()),
        ];
        blocking(move || {
            let mut removed = 0;
            for dir in dirs {
                if fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_symlink()) {
                    continue;
                }
                for entry in fs::read_dir(&dir)? {
                    let entry = entry?;
                    // `file_type` não segue symlink: só arquivo regular conta.
                    if !entry.file_type()?.is_file() {
                        continue;
                    }
                    let name = entry.file_name();
                    if !name.to_str().is_some_and(crate::apply::is_temp_name) {
                        continue;
                    }
                    #[cfg(test)]
                    run_sweep_hook(SweepStep::BeforeMetadata, &entry.path());
                    // `DirEntry::metadata` também não segue link.
                    let modified = match entry.metadata().and_then(|m| m.modified()) {
                        Ok(modified) => modified,
                        // sumiu entre a listagem e a leitura (o `put` concluiu): nada a apagar
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e),
                    };
                    // mtime no futuro (`Err`): o relógio andou para trás; fica
                    if !now.duration_since(modified).is_ok_and(|age| age >= min_age) {
                        continue;
                    }
                    #[cfg(test)]
                    run_sweep_hook(SweepStep::BeforeRemove, &entry.path());
                    match fs::remove_file(entry.path()) {
                        Ok(()) => removed += 1,
                        // sumiu entre a listagem e o `unlink` (o `put` concluiu): nada a apagar
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            Ok(removed)
        })
        .await
    }
}

impl BlobStore for DiskStore {
    async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
        if ObjectId::of(id.kind, bytes) != *id {
            return Err(StoreError::IdMismatch);
        }
        let path = self.path_of(id);
        let bytes = bytes.to_vec();
        blocking(move || write_atomic(&path, &bytes)).await
    }

    /// Acima do teto do tipo (`MAX_BLOB_OBJECT_BYTES`, `MAX_MANIFEST_OBJECT_BYTES`, os mesmos do
    /// hub e do S3) devolve `Unavailable(InvalidData)`, nunca `None`: o objeto existe, só não é
    /// lido inteiro para a memória. Link, FIFO, soquete, dispositivo e pasta no lugar do objeto
    /// são `None`; só o link não chega a ser aberto (`O_NOFOLLOW`): os outros são abertos com
    /// `O_NONBLOCK` e descartados pelo tipo em `file.metadata()` (ver `open_object`).
    async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self.path_of(id);
        let cap = max_object_bytes(id.kind);
        blocking(move || read_capped(&path, cap)).await
    }

    /// Só arquivo regular, **sem seguir link** (`symlink_metadata`): o mesmo critério do `get`,
    /// para `has == true` implicar que o `get` não devolve `None` por ser link.
    async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
        let path = self.path_of(id);
        blocking(move || match fs::symlink_metadata(&path) {
            Ok(meta) => Ok(meta.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        })
        .await
    }

    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
        let dir = self.root.join(kind.as_str());
        blocking(move || {
            let mut ids = Vec::new();
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                // `file_type` não segue symlink: só arquivo regular conta.
                if !entry.file_type()?.is_file() {
                    continue;
                }
                // O nome vem do disco: só vale se for exatamente `<64 hex minúsculos>`.
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if let Ok(id) = format!("{}/{name}", kind.as_str()).parse::<ObjectId>() {
                    ids.push(id);
                }
            }
            Ok(ids)
        })
        .await
    }

    async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
        let path = self.path_of(id);
        blocking(move || match fs::remove_file(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        })
        .await
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            consistent_list: true,
        }
    }
}

fn max_object_bytes(kind: ObjectKind) -> u64 {
    match kind {
        ObjectKind::Blob => MAX_BLOB_OBJECT_BYTES,
        ObjectKind::Manifest => MAX_MANIFEST_OBJECT_BYTES,
    }
}

/// Abre o arquivo do objeto para leitura **sem seguir link** (`O_NOFOLLOW`), sem esperar um
/// escritor (`O_NONBLOCK`: um FIFO no lugar do objeto não prende o `open`) e sem adotar um
/// terminal de controle (`O_NOCTTY`: um dispositivo de terminal no lugar do objeto). Ausente,
/// link (`ELOOP`) ou soquete Unix (`ENXIO`, que o `open` não abre): `None`. FIFO, dispositivo e
/// pasta são abertos; o tipo é conferido por quem chama, no descritor aberto. **Verificado só no
/// Linux** (o CI): em macOS e BSD o `open` de um soquete pode dar outro erro (`EOPNOTSUPP`) e o
/// de um link, `EMLINK` no lugar de `ELOOP`; não foi conferido e cairia em `Err`, não em `None`.
#[cfg(unix)]
fn open_object(path: &Path) -> io::Result<Option<fs::File>> {
    use rustix::fs::{open, Mode, OFlags};
    use rustix::io::Errno;
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    match open(path, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(fs::File::from(fd))),
        Err(e) if e == Errno::LOOP || e == Errno::NOENT || e == Errno::NXIO => Ok(None),
        Err(e) => Err(io::Error::from(e)),
    }
}

/// Fora do Unix: confere o tipo pelo nome e abre (sem a garantia contra a troca por link).
#[cfg(not(unix))]
fn open_object(path: &Path) -> io::Result<Option<fs::File>> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => match fs::File::open(path) {
            Ok(file) => Ok(Some(file)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        },
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Lê o arquivo inteiro, mas no máximo `cap` bytes: acima disso é `InvalidData`. O tipo e o
/// tamanho vêm do descritor já aberto (`file.metadata()`), não do nome, então trocar o arquivo
/// depois da conferência não muda o que é lido; a leitura para em `cap + 1`, então um arquivo
/// que cresce depois da conferência também é recusado, sem ler o resto.
fn read_capped(path: &Path, cap: u64) -> io::Result<Option<Vec<u8>>> {
    let Some(file) = open_object(path)? else {
        return Ok(None);
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(None);
    }
    let len = meta.len();
    if len > cap {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // `len <= cap`, que cabe na memória: reserva o tamanho certo e evita crescer por dobra
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(bytes))
}

/// Só o tipo do erro de E/S: a mensagem do sistema traz o caminho.
fn unavailable(e: io::Error) -> StoreError {
    StoreError::Unavailable(e.kind())
}

/// Roda E/S bloqueante fora do executor.
async fn blocking<T, F>(f: F) -> Result<T, StoreError>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| StoreError::Unavailable(io::ErrorKind::Other))?
        .map_err(unavailable)
}

/// Cria a pasta (e as que faltarem) com `0o700` em unix. Pasta que já existe fica como está.
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Grava `bytes` em `path` sem nunca deixar um arquivo pela metade: temporário no mesmo
/// diretório (`create_new`, `0o600`), `fsync`, `rename` atômico e `fsync` do diretório.
/// Se algo falhar antes do `rename`, o temporário é apagado.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    // caminho relativo sem pasta ("estado.json"): o pai é "", que não abre; a pasta é a atual
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|_| io::Error::from(io::ErrorKind::Other))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".tmp-{suffix}"));

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::io::ErrorKind;

    // ---------- ajudantes ----------

    fn obj(kind: ObjectKind, data: &[u8]) -> (ObjectId, Vec<u8>) {
        (ObjectId::of(kind, data), data.to_vec())
    }

    fn hex_of(kind: ObjectKind, data: &[u8]) -> String {
        ObjectId::of(kind, data)
            .to_string()
            .split_once('/')
            .unwrap()
            .1
            .to_string()
    }

    fn store(tmp: &TempDir) -> DiskStore {
        DiskStore::open(tmp.path().join("store")).unwrap()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    async fn sorted_list(s: &DiskStore, kind: ObjectKind) -> Vec<String> {
        let mut v: Vec<String> = s
            .list(kind)
            .await
            .unwrap()
            .iter()
            .map(|i| i.to_string())
            .collect();
        v.sort();
        v
    }

    // ---------- open ----------

    #[test]
    fn open_creates_the_layout() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        assert_eq!(s.root(), tmp.path().join("store"));
        assert_eq!(names(s.root()), ["blob", "manifest"]);
        assert!(DiskStore::open(s.root()).is_ok(), "reabrir é permitido");
    }

    #[test]
    fn open_fails_when_the_root_is_a_file_without_leaking_the_path() {
        let tmp = TempDir::new();
        let file = tmp.path().join("arquivo");
        std::fs::write(&file, b"x").unwrap();
        let err = DiskStore::open(&file).unwrap_err();
        assert!(matches!(err, StoreError::Unavailable(_)));
        let text = format!("{err} {err:?}");
        assert!(
            !text.contains("arca-test") && !text.contains("arquivo"),
            "{text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn new_folders_are_0700_and_an_existing_root_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        let tmp = TempDir::new();
        let s = store(&tmp);
        assert_eq!(mode(s.root()), 0o700);
        assert_eq!(mode(&s.root().join("blob")), 0o700);
        assert_eq!(mode(&s.root().join("manifest")), 0o700);

        let existing = tmp.path().join("existente");
        std::fs::create_dir(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
        DiskStore::open(&existing).unwrap();
        assert_eq!(mode(&existing), 0o755);
        assert_eq!(mode(&existing.join("blob")), 0o700);
    }

    #[test]
    fn capabilities_report_a_consistent_list() {
        let tmp = TempDir::new();
        assert!(store(&tmp).capabilities().consistent_list);
    }

    // ---------- put / get / has ----------

    #[tokio::test]
    async fn round_trip_for_both_kinds_and_edge_sizes() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        for kind in [ObjectKind::Blob, ObjectKind::Manifest] {
            for size in [0usize, 1, 36, 4096, 3 * 1024 * 1024] {
                let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
                let (id, bytes) = obj(kind, &data);
                assert_eq!(s.has(&id).await, Ok(false));
                s.put(&id, &bytes).await.unwrap();
                assert_eq!(s.has(&id).await, Ok(true));
                assert_eq!(s.get(&id).await, Ok(Some(bytes)), "{kind:?} {size}");
            }
        }
    }

    #[tokio::test]
    async fn on_disk_layout_is_kind_slash_hex() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let (id, bytes) = obj(ObjectKind::Manifest, b"m");
        s.put(&id, &bytes).await.unwrap();
        let hex = hex_of(ObjectKind::Manifest, b"m");
        assert_eq!(
            names(&s.root().join("manifest")),
            std::slice::from_ref(&hex)
        );
        assert_eq!(
            std::fs::read(s.root().join("manifest").join(hex)).unwrap(),
            bytes
        );
        assert!(names(&s.root().join("blob")).is_empty());
    }

    #[tokio::test]
    async fn put_is_idempotent() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let (id, bytes) = obj(ObjectKind::Blob, b"mesmo");
        s.put(&id, &bytes).await.unwrap();
        s.put(&id, &bytes).await.unwrap();
        assert_eq!(s.get(&id).await, Ok(Some(bytes)));
        assert_eq!(s.list(ObjectKind::Blob).await, Ok(vec![id]));
    }

    #[tokio::test]
    async fn put_refuses_bytes_that_do_not_match_the_id_and_writes_nothing() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let id = ObjectId::of(ObjectKind::Blob, b"a");
        assert_eq!(s.put(&id, b"b").await, Err(StoreError::IdMismatch));
        assert_eq!(s.put(&id, b"").await, Err(StoreError::IdMismatch));
        // tipo trocado: mesmo hash, outro tipo no id
        let wrong_kind = ObjectId {
            kind: ObjectKind::Manifest,
            hash: ObjectId::of(ObjectKind::Blob, b"a").hash,
        };
        // O hash só cobre os bytes (SPEC-TECNICA §3), então o tipo não muda a conta: aceito.
        assert_eq!(s.put(&wrong_kind, b"a").await, Ok(()));
        assert!(names(&s.root().join("blob")).is_empty());
        assert_eq!(names(&s.root().join("manifest")).len(), 1);
        // e nenhum temporário ficou para trás
        assert!(names(&s.root().join("manifest"))
            .iter()
            .all(|n| !n.starts_with(".tmp")));
    }

    #[tokio::test]
    async fn put_replaces_a_corrupted_file() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let (id, bytes) = obj(ObjectKind::Blob, b"correto");
        std::fs::write(s.root().join(id.to_string()), b"lixo").unwrap();
        assert_eq!(s.get(&id).await, Ok(Some(b"lixo".to_vec())));
        s.put(&id, &bytes).await.unwrap();
        assert_eq!(s.get(&id).await, Ok(Some(bytes)));
    }

    #[tokio::test]
    async fn missing_objects_are_none_and_false() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let id = ObjectId::of(ObjectKind::Blob, b"ausente");
        assert_eq!(s.get(&id).await, Ok(None));
        assert_eq!(s.has(&id).await, Ok(false));
    }

    #[tokio::test]
    async fn a_directory_with_the_name_of_an_object_is_not_an_object() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let id = ObjectId::of(ObjectKind::Blob, b"x");
        std::fs::create_dir(s.root().join(id.to_string())).unwrap();
        assert_eq!(s.has(&id).await, Ok(false));
        assert_eq!(s.get(&id).await, Ok(None));
    }

    /// Cria o arquivo do objeto com `len` bytes sem gravá-los (esparso): só o tamanho importa.
    fn sparse_object(s: &DiskStore, id: &ObjectId, len: u64) {
        let file = std::fs::File::create(s.root().join(id.to_string())).unwrap();
        file.set_len(len).unwrap();
    }

    #[tokio::test]
    async fn get_refuses_a_file_over_the_cap_of_its_kind_as_an_error_and_reads_one_at_the_cap() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let refused = Err(StoreError::Unavailable(ErrorKind::InvalidData));
        // (tipo, tamanho do arquivo, esperado). O blob de `MAX_MANIFEST_OBJECT_BYTES + 1` fica
        // entre os dois tetos: só passa se cada tipo tem o seu, e o manifest do mesmo tamanho não.
        let cases = [
            (
                ObjectKind::Manifest,
                MAX_MANIFEST_OBJECT_BYTES,
                Ok(Some(MAX_MANIFEST_OBJECT_BYTES)),
            ),
            (
                ObjectKind::Manifest,
                MAX_MANIFEST_OBJECT_BYTES + 1,
                refused.clone(),
            ),
            (
                ObjectKind::Blob,
                MAX_MANIFEST_OBJECT_BYTES + 1,
                Ok(Some(MAX_MANIFEST_OBJECT_BYTES + 1)),
            ),
            (
                ObjectKind::Blob,
                MAX_BLOB_OBJECT_BYTES,
                Ok(Some(MAX_BLOB_OBJECT_BYTES)),
            ),
            (ObjectKind::Blob, MAX_BLOB_OBJECT_BYTES + 1, refused),
        ];
        let mut wrong = Vec::new();
        for (kind, size, expected) in cases {
            // um id por caso: o arquivo de um não é herdado pelo seguinte
            let id = ObjectId::of(kind, format!("{kind:?} {size}").as_bytes());
            sparse_object(&s, &id, size);
            // o objeto existe: a recusa não pode ser confundida com ausência
            if s.has(&id).await != Ok(true) {
                wrong.push(format!("{kind:?} {size}: o arquivo não existe para `has`"));
            }
            // só o tamanho é comparado: o `Debug` de 256 MiB de zeros não cabe numa falha
            let got = s.get(&id).await.map(|o| o.map(|bytes| bytes.len() as u64));
            if got != expected {
                wrong.push(format!(
                    "{kind:?} {size}: veio {got:?}, esperado {expected:?}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_does_not_follow_a_symlink_in_the_place_of_the_object() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let (id, bytes) = obj(ObjectKind::Blob, b"conteudo do alvo");
        // o alvo é um arquivo de verdade fora do armazenamento; o link toma o lugar do objeto
        let target = tmp.path().join("alvo");
        std::fs::write(&target, &bytes).unwrap();
        let link = s.root().join(id.to_string());
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // por esse caminho o conteúdo existe e é legível: só o `get` o recusa seguir
        assert_eq!(std::fs::read(&link).unwrap(), bytes);

        assert_eq!(s.get(&id).await, Ok(None));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn has_is_false_for_a_symlink_in_the_place_of_the_object_like_get_is_none() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let (id, bytes) = obj(ObjectKind::Blob, b"conteudo do alvo");
        let target = tmp.path().join("alvo");
        std::fs::write(&target, &bytes).unwrap();
        let link = s.root().join(id.to_string());
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // por esse caminho o conteúdo existe: quem segue o link acharia o objeto
        assert!(std::fs::metadata(&link).unwrap().is_file());

        // um link não é objeto nem para o `has` nem para o `get` (o `merge` aceita o blob pelo
        // `has`). `has == true` ainda não garante `get == Some`: acima do teto o `get` dá
        // `Err(InvalidData)`, e o arquivo pode sumir entre as duas chamadas
        assert_eq!(s.has(&id).await, Ok(false));
        assert_eq!(s.get(&id).await, Ok(None));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_of_a_unix_socket_in_the_place_of_the_object_is_none() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let id = ObjectId::of(ObjectKind::Blob, b"socket");
        // `bind` num nome curto (o caminho do objeto passa do limite de `sun_path` em alguns
        // temporários) e `rename` para o lugar do objeto
        let short = tmp.path().join("s");
        let _listener = std::os::unix::net::UnixListener::bind(&short).unwrap();
        let path = s.root().join(id.to_string());
        std::fs::rename(&short, &path).unwrap();
        assert!(!std::fs::symlink_metadata(&path).unwrap().is_file());

        assert_eq!(s.get(&id).await, Ok(None));
    }

    #[cfg(unix)]
    #[test]
    fn get_of_a_fifo_in_the_place_of_the_object_is_none_and_never_blocks() {
        use rustix::fs::{mknodat, FileType, Mode, CWD};
        let tmp = TempDir::new();
        let s = store(&tmp);
        let id = ObjectId::of(ObjectKind::Blob, b"fifo");
        let path = s.root().join(id.to_string());
        mknodat(
            CWD,
            path.clone(),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        assert!(!std::fs::metadata(&path).unwrap().is_file());

        // o `get` roda em outra thread, com prazo: um `open` sem `O_NONBLOCK` num FIFO sem
        // escritor ficaria preso para sempre e travaria o CI
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let _ = tx.send(runtime.block_on(s.get(&id)));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("o get ficou preso no FIFO");
        assert_eq!(got, Ok(None));
    }

    // ---------- delete ----------

    #[tokio::test]
    async fn delete_removes_and_is_idempotent() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        let (other, other_bytes) = obj(ObjectKind::Blob, b"y");
        s.put(&id, &bytes).await.unwrap();
        s.put(&other, &other_bytes).await.unwrap();
        assert_eq!(s.delete(&id).await, Ok(()));
        assert_eq!(s.has(&id).await, Ok(false));
        assert_eq!(s.delete(&id).await, Ok(()));
        assert_eq!(s.has(&other).await, Ok(true));
        assert_eq!(
            s.delete(&ObjectId::of(ObjectKind::Manifest, b"nunca"))
                .await,
            Ok(())
        );
    }

    // ---------- list ----------

    #[tokio::test]
    async fn list_separates_kinds() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        assert_eq!(s.list(ObjectKind::Blob).await, Ok(vec![]));
        for (kind, data) in [
            (ObjectKind::Blob, &b"b1"[..]),
            (ObjectKind::Blob, b"b2"),
            (ObjectKind::Manifest, b"m1"),
        ] {
            let (id, bytes) = obj(kind, data);
            s.put(&id, &bytes).await.unwrap();
        }
        let mut blobs = vec![
            ObjectId::of(ObjectKind::Blob, b"b1").to_string(),
            ObjectId::of(ObjectKind::Blob, b"b2").to_string(),
        ];
        blobs.sort();
        assert_eq!(sorted_list(&s, ObjectKind::Blob).await, blobs);
        assert_eq!(
            sorted_list(&s, ObjectKind::Manifest).await,
            [ObjectId::of(ObjectKind::Manifest, b"m1").to_string()]
        );
    }

    #[tokio::test]
    async fn list_ignores_everything_that_is_not_a_well_named_regular_file() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let (id, bytes) = obj(ObjectKind::Blob, b"real");
        s.put(&id, &bytes).await.unwrap();

        let dir = s.root().join("blob");
        let hex = hex_of(ObjectKind::Blob, b"real");
        std::fs::write(dir.join(".tmp-0123456789abcdef"), b"x").unwrap();
        std::fs::write(dir.join(hex.to_uppercase()), b"x").unwrap();
        std::fs::write(dir.join(&hex[..63]), b"x").unwrap();
        std::fs::write(dir.join(format!("{hex}.bak")), b"x").unwrap();
        std::fs::write(dir.join("notas.txt"), b"x").unwrap();
        // subdiretório com nome de objeto válido
        std::fs::create_dir(dir.join(hex_of(ObjectKind::Blob, b"dir"))).unwrap();
        // symlink com nome de objeto válido, apontando para um arquivo de verdade
        #[cfg(unix)]
        {
            let target = dir.join("alvo.txt");
            std::fs::write(&target, b"x").unwrap();
            std::os::unix::fs::symlink(&target, dir.join(hex_of(ObjectKind::Blob, b"link")))
                .unwrap();
        }

        assert_eq!(s.list(ObjectKind::Blob).await, Ok(vec![id]));
        assert_eq!(s.list(ObjectKind::Manifest).await, Ok(vec![]));
    }

    // ---------- permissões e temporários ----------

    #[cfg(unix)]
    #[tokio::test]
    async fn objects_are_written_0600() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let s = store(&tmp);
        for kind in [ObjectKind::Blob, ObjectKind::Manifest] {
            let (id, bytes) = obj(kind, b"segredo cifrado");
            s.put(&id, &bytes).await.unwrap();
            let mode = std::fs::metadata(s.root().join(id.to_string()))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{kind:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_put_leaves_no_temporary_and_reports_unavailable() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let s = store(&tmp);
        let dir = s.root().join("blob");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(dir.join("sonda"), b"").is_ok() {
            // rodando como root: permissão não barra a escrita, o teste não prova nada
            std::fs::remove_file(dir.join("sonda")).unwrap();
            return;
        }
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        assert_eq!(
            s.put(&id, &bytes).await,
            Err(StoreError::Unavailable(ErrorKind::PermissionDenied))
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(names(&dir).is_empty());
    }

    #[tokio::test]
    async fn no_temporary_is_left_after_successful_puts() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        for i in 0..20u8 {
            let (id, bytes) = obj(ObjectKind::Blob, &[i; 64]);
            s.put(&id, &bytes).await.unwrap();
        }
        let n = names(&s.root().join("blob"));
        assert_eq!(n.len(), 20);
        assert!(n
            .iter()
            .all(|name| name.len() == 64 && !name.starts_with('.')));
    }

    // ---------- varredura de temporários órfãos (P-25) ----------

    const ORPHAN: &str = ".tmp-0123456789abcdef";

    #[tokio::test]
    async fn sweep_removes_orphan_temporaries_of_both_kinds_and_keeps_objects() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let (id, bytes) = obj(ObjectKind::Blob, b"real");
        s.put(&id, &bytes).await.unwrap();
        let blob = s.root().join("blob");
        let manifest = s.root().join("manifest");
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        std::fs::write(manifest.join(".tmp-ffffffffffffffff"), b"x").unwrap();
        // premissa: os órfãos existem antes da varredura
        assert!(blob.join(ORPHAN).exists());
        assert!(manifest.join(".tmp-ffffffffffffffff").exists());

        assert_eq!(s.sweep_orphans(Duration::ZERO).await, Ok(2));

        assert_eq!(names(&blob), [hex_of(ObjectKind::Blob, b"real")]);
        assert!(names(&manifest).is_empty());
        assert_eq!(s.get(&id).await, Ok(Some(bytes)));
    }

    #[tokio::test]
    async fn sweep_is_idempotent() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        std::fs::write(s.root().join("blob").join(ORPHAN), b"x").unwrap();
        assert_eq!(s.sweep_orphans(Duration::ZERO).await, Ok(1));
        assert_eq!(s.sweep_orphans(Duration::ZERO).await, Ok(0));
    }

    #[tokio::test]
    async fn sweep_leaves_names_that_are_not_exactly_a_temporary() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let keep = [
            ".tmp-notes",
            ".tmp-0123456789abcde",
            ".tmp-0123456789abcdef0",
            ".tmp-0123456789ABCDEF",
            ".arca-new-x",
            ".arca-new-1",
            ".arca-old-1",
            ".arca-kept-0123456789abcdef",
            ".tmp-0123456789abcdeg",
            "tmp-0123456789abcdef",
        ];
        for name in keep {
            std::fs::write(blob.join(name), b"x").unwrap();
        }
        // um órfão de verdade ao lado: a varredura rodou
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        assert_eq!(s.sweep_orphans(Duration::ZERO).await, Ok(1));
        let mut expected: Vec<String> = keep.iter().map(|n| (*n).to_string()).collect();
        expected.sort();
        assert_eq!(names(&blob), expected);
    }

    #[tokio::test]
    async fn sweep_leaves_a_folder_with_the_name_of_a_temporary() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        std::fs::create_dir(blob.join(ORPHAN)).unwrap();
        std::fs::write(blob.join(ORPHAN).join("dentro"), b"x").unwrap();
        std::fs::write(blob.join(".tmp-ffffffffffffffff"), b"x").unwrap();
        assert_eq!(s.sweep_orphans(Duration::ZERO).await, Ok(1));
        assert_eq!(names(&blob), [ORPHAN]);
        assert!(blob.join(ORPHAN).join("dentro").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_leaves_a_symlink_with_the_name_of_a_temporary() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let outside = tmp.path().join("fora");
        std::fs::write(&outside, b"x").unwrap();
        std::os::unix::fs::symlink(&outside, blob.join(ORPHAN)).unwrap();
        std::fs::write(blob.join(".tmp-ffffffffffffffff"), b"x").unwrap();
        assert_eq!(s.sweep_orphans(Duration::ZERO).await, Ok(1));
        assert!(std::fs::symlink_metadata(blob.join(ORPHAN))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(outside.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_of_an_unreadable_folder_fails_without_the_path() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let manifest = s.root().join("manifest");
        let orphan = blob.join(ORPHAN);
        // relógio fixo: o órfão de `blob` seria apagado pela idade se a varredura o alcançasse
        std::fs::write(&orphan, b"x").unwrap();
        set_mtime(&orphan, t0());
        assert!(orphan.exists());
        std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&manifest).is_ok() {
            // rodando como root: permissão não barra a leitura, o teste não prova nada
            std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let result = s.sweep_orphans_at(t0(), Duration::ZERO).await;
        std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            result,
            Err(StoreError::Unavailable(ErrorKind::PermissionDenied))
        );
        let text = format!("{result:?}");
        assert!(
            !text.contains("arca-test") && !text.contains("store"),
            "{text}"
        );
        // a pasta anterior (`blob`) já tinha sido varrida antes do erro em `manifest`
        assert!(names(&blob).is_empty());
    }

    #[tokio::test]
    async fn sweep_reports_a_folder_that_is_not_a_folder_and_leaves_the_next_one_alone() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let manifest = s.root().join("manifest");
        let orphan = manifest.join(ORPHAN);
        std::fs::remove_dir_all(&blob).unwrap();
        std::fs::write(&blob, b"x").unwrap();
        // relógio fixo: o órfão de `manifest` seria apagado pela idade se a varredura chegasse nele
        std::fs::write(&orphan, b"x").unwrap();
        set_mtime(&orphan, t0());
        // premissas: `blob` não é pasta e o órfão de `manifest` existe antes da varredura
        assert!(blob.is_file());
        assert!(orphan.exists());

        let result = s.sweep_orphans_at(t0(), Duration::ZERO).await;
        let text = format!("{result:?}");
        assert_eq!(
            result,
            Err(StoreError::Unavailable(ErrorKind::NotADirectory)),
            "{text}"
        );
        assert!(
            !text.contains("arca-test") && !text.contains("store"),
            "{text}"
        );
        // a ordem é `blob` -> `manifest` e a varredura para no primeiro erro: o órfão de
        // `manifest` não foi apagado
        assert!(orphan.exists());
    }

    #[tokio::test]
    async fn sweep_of_a_missing_folder_fails_without_the_path() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        std::fs::remove_dir_all(s.root().join("blob")).unwrap();
        let err = s.sweep_orphans(Duration::ZERO).await.unwrap_err();
        let text = format!("{err} {err:?}");
        assert_eq!(err, StoreError::Unavailable(ErrorKind::NotFound), "{text}");
        assert!(
            !text.contains("arca-test") && !text.contains("store"),
            "{text}"
        );
    }

    // ---------- varredura com idade mínima (P-25) ----------

    const HOUR: Duration = Duration::from_secs(3600);
    const FRESH: &str = ".tmp-ffffffffffffffff";

    struct SweepHookGuard(usize);

    impl Drop for SweepHookGuard {
        fn drop(&mut self) {
            SWEEP_HOOKS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|(id, _)| *id != self.0);
        }
    }

    #[must_use]
    fn install_sweep_hook<F>(hook: F) -> SweepHookGuard
    where
        F: FnMut(SweepStep, &Path) + Send + 'static,
    {
        let id = NEXT_SWEEP_HOOK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        SWEEP_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((id, Box::new(hook)));
        SweepHookGuard(id)
    }

    /// Instante fixo para os testes de idade (sem o relógio de verdade).
    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000)
    }

    /// Põe o mtime de `path` em `when` e confere, lendo de volta, que ficou (premissa).
    fn set_mtime(path: &Path, when: SystemTime) {
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(when).unwrap();
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), when);
    }

    #[tokio::test]
    async fn sweep_removes_only_temporaries_older_than_min_age() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        std::fs::write(blob.join(FRESH), b"x").unwrap();
        set_mtime(&blob.join(ORPHAN), t0() - 2 * HOUR);
        set_mtime(&blob.join(FRESH), t0() - Duration::from_secs(10));

        assert_eq!(s.sweep_orphans_at(t0(), HOUR).await, Ok(1));
        assert_eq!(names(&blob), [FRESH]);
    }

    #[tokio::test]
    async fn sweep_age_limit_is_inclusive() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        std::fs::write(blob.join(FRESH), b"x").unwrap();
        // idade exatamente igual a `min_age` apaga; um segundo a menos, não
        set_mtime(&blob.join(ORPHAN), t0() - HOUR);
        set_mtime(&blob.join(FRESH), t0() - HOUR + Duration::from_secs(1));

        assert_eq!(s.sweep_orphans_at(t0(), HOUR).await, Ok(1));
        assert_eq!(names(&blob), [FRESH]);
    }

    #[tokio::test]
    async fn sweep_keeps_a_temporary_dated_in_the_future() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        set_mtime(&blob.join(ORPHAN), t0() + HOUR);

        assert_eq!(s.sweep_orphans_at(t0(), HOUR).await, Ok(0));
        assert_eq!(names(&blob), [ORPHAN]);
    }

    #[tokio::test]
    async fn sweep_keeps_a_temporary_dated_in_the_future_even_with_zero_min_age() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        std::fs::write(blob.join(FRESH), b"x").unwrap();
        set_mtime(&blob.join(ORPHAN), t0() + Duration::from_secs(1));
        set_mtime(&blob.join(FRESH), t0() - Duration::from_secs(1));

        // o do passado some (a varredura rodou), o do futuro fica
        assert_eq!(s.sweep_orphans_at(t0(), Duration::ZERO).await, Ok(1));
        assert_eq!(names(&blob), [ORPHAN]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_fails_closed_when_the_age_of_a_temporary_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        // leitura sem execução: lista e vê o tipo, mas o `stat` do arquivo é negado
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o400)).unwrap();
        let can_stat = std::fs::metadata(blob.join(ORPHAN)).is_ok();
        let result = s.sweep_orphans_at(t0(), Duration::ZERO).await;
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o700)).unwrap();
        if can_stat {
            // rodando como root: permissão não barra o `stat`, o teste não prova nada
            return;
        }
        // Limite: nesta pasta o `unlink` também falha (EACCES), então o teste só fixa que o erro
        // sai e que nada some; uma idade ilegível tratada como velha (mutação "erro de mtime vira
        // velho") passaria igual, e permissão não nega o `stat` deixando o `unlink` passar.
        assert_eq!(
            result,
            Err(StoreError::Unavailable(ErrorKind::PermissionDenied))
        );
        assert_eq!(names(&blob), [ORPHAN]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_reports_a_refused_removal_instead_of_skipping_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        set_mtime(&blob.join(ORPHAN), t0());
        // leitura e execução sem escrita: lista e lê a idade, mas o `unlink` é negado
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(blob.join("sonda"), b"").is_ok() {
            // rodando como root: permissão não barra o `unlink`, o teste não prova nada
            std::fs::remove_file(blob.join("sonda")).unwrap();
            std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        // premissa: a idade é legível, então a falha abaixo vem do `unlink`, não do `stat`
        let readable = std::fs::metadata(blob.join(ORPHAN)).is_ok();
        // idade folgada: o teste não depende do limite de `min_age`
        let result = s.sweep_orphans_at(t0() + 2 * HOUR, HOUR).await;
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(readable);
        assert_eq!(
            result,
            Err(StoreError::Unavailable(ErrorKind::PermissionDenied))
        );
        assert_eq!(names(&blob), [ORPHAN]);
    }

    #[tokio::test]
    async fn sweep_applies_min_age_to_the_manifest_folder_too() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let manifest = s.root().join("manifest");
        std::fs::write(manifest.join(ORPHAN), b"x").unwrap();
        std::fs::write(manifest.join(FRESH), b"x").unwrap();
        set_mtime(&manifest.join(ORPHAN), t0() - 2 * HOUR);
        set_mtime(&manifest.join(FRESH), t0() - Duration::from_secs(10));

        assert_eq!(s.sweep_orphans_at(t0(), HOUR).await, Ok(1));
        assert_eq!(names(&manifest), [FRESH]);
    }

    #[tokio::test]
    async fn sweep_with_the_real_clock_keeps_a_fresh_temporary_and_removes_an_old_one() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        std::fs::write(blob.join(ORPHAN), b"x").unwrap();
        std::fs::write(blob.join(FRESH), b"x").unwrap();
        // segundos inteiros (sistemas de arquivos de resolução grossa) e a 60 s de cada lado do
        // limite: `min_age` multiplicado, dividido ou deslocado no método público não passa
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        set_mtime(&blob.join(ORPHAN), base - HOUR - Duration::from_secs(60));
        set_mtime(&blob.join(FRESH), base - HOUR + Duration::from_secs(60));

        assert_eq!(s.sweep_orphans(HOUR).await, Ok(1));
        assert_eq!(names(&blob), [FRESH]);
    }

    #[tokio::test]
    async fn sweep_skips_a_temporary_that_disappears_before_metadata_and_removes_the_next_one() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let manifest = s.root().join("manifest");
        let orphan = blob.join(ORPHAN);
        let next = manifest.join(ORPHAN);
        std::fs::write(&orphan, b"x").unwrap();
        std::fs::write(&next, b"x").unwrap();
        set_mtime(&orphan, t0());
        set_mtime(&next, t0());
        // premissas: os dois órfãos existem antes da varredura
        assert!(orphan.exists());
        assert!(next.exists());

        let target = orphan.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let _hook = install_sweep_hook(move |step, path| {
            if step == SweepStep::BeforeMetadata && path == target.as_path() {
                assert!(path.exists());
                std::fs::remove_file(path).unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
            }
        });

        // o `metadata` do primeiro dá `NotFound` e é pulado; o de `manifest` é apagado
        let result = s.sweep_orphans_at(t0(), Duration::ZERO).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(result, Ok(1));
        assert!(names(&blob).is_empty());
        assert!(names(&manifest).is_empty());
    }

    #[tokio::test]
    async fn sweep_skips_a_temporary_that_disappears_before_removal_and_removes_the_next_one() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let manifest = s.root().join("manifest");
        let orphan = blob.join(ORPHAN);
        let next = manifest.join(ORPHAN);
        std::fs::write(&orphan, b"x").unwrap();
        std::fs::write(&next, b"x").unwrap();
        set_mtime(&orphan, t0());
        set_mtime(&next, t0());
        // premissa: o órfão de `blob` existe e tem idade legível
        assert!(orphan.exists());

        let target = orphan.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let _hook = install_sweep_hook(move |step, path| {
            if step == SweepStep::BeforeRemove && path == target.as_path() {
                assert!(path.exists());
                std::fs::remove_file(path).unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
            }
        });

        // o `unlink` do primeiro dá `NotFound` e é pulado; o de `manifest` é apagado
        let result = s.sweep_orphans_at(t0(), Duration::ZERO).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(result, Ok(1));
        assert!(names(&blob).is_empty());
        assert!(names(&manifest).is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_stops_at_the_first_metadata_error_and_leaves_the_other_orphan_alone() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let first = blob.join(ORPHAN);
        let second = blob.join(FRESH);
        std::fs::write(&first, b"x").unwrap();
        std::fs::write(&second, b"x").unwrap();
        set_mtime(&first, t0() - 2 * HOUR);
        set_mtime(&second, t0() - 2 * HOUR);
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o400)).unwrap();
        let can_stat = std::fs::metadata(&first).is_ok();
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o700)).unwrap();
        if can_stat {
            // rodando como root: permissão não nega o `stat`, o teste não prova nada
            return;
        }

        let dir = blob.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let _hook = install_sweep_hook(move |step, path| {
            if step == SweepStep::BeforeMetadata && path.parent() == Some(dir.as_path()) {
                let n = seen.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // nega o `stat` do primeiro: `metadata` devolve `PermissionDenied`
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o400)).unwrap();
                } else if n == 1 {
                    // se a varredura ignorasse o erro e continuasse, o 2º voltaria a ser legível
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
                }
            }
        });

        let result = s.sweep_orphans_at(t0(), HOUR).await;
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            result,
            Err(StoreError::Unavailable(ErrorKind::PermissionDenied))
        );
        // o 2º órfão ficou ao lado: a varredura parou no primeiro erro
        assert_eq!(names(&blob), [ORPHAN, FRESH]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sweep_stops_at_the_first_removal_error_and_leaves_the_other_orphan_alone() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let first = blob.join(ORPHAN);
        let second = blob.join(FRESH);
        std::fs::write(&first, b"x").unwrap();
        std::fs::write(&second, b"x").unwrap();
        set_mtime(&first, t0() - 2 * HOUR);
        set_mtime(&second, t0() - 2 * HOUR);
        // premissa: os dois órfãos existem e são arquivos com idade legível
        assert!(first.is_file() && second.is_file());

        let dir = blob.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let swapped: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let seen = calls.clone();
        let swapped_hook = swapped.clone();
        let _hook = install_sweep_hook(move |step, path| {
            if step == SweepStep::BeforeRemove && path.parent() == Some(dir.as_path()) {
                let n = seen.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // troca o arquivo por uma pasta: `remove_file` devolve `IsADirectory`
                    std::fs::remove_file(path).unwrap();
                    std::fs::create_dir(path).unwrap();
                    *swapped_hook.lock().unwrap() = Some(path.to_path_buf());
                }
            }
        });

        let result = s.sweep_orphans_at(t0(), HOUR).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            result,
            Err(StoreError::Unavailable(ErrorKind::IsADirectory))
        );
        let replaced = swapped.lock().unwrap().clone().unwrap();
        assert!(replaced.is_dir());
        // o 2º órfão ficou ao lado: a varredura parou no primeiro erro
        assert_eq!(names(&blob), [ORPHAN, FRESH]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_follows_blob_and_manifest_folders_that_are_symlinks() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let blob = s.root().join("blob");
        let manifest = s.root().join("manifest");
        let real_blob = tmp.path().join("real-blob");
        let real_manifest = tmp.path().join("real-manifest");
        std::fs::create_dir(&real_blob).unwrap();
        std::fs::create_dir(&real_manifest).unwrap();
        std::fs::remove_dir(&blob).unwrap();
        std::fs::remove_dir(&manifest).unwrap();
        std::os::unix::fs::symlink(&real_blob, &blob).unwrap();
        std::os::unix::fs::symlink(&real_manifest, &manifest).unwrap();
        std::fs::write(real_blob.join(ORPHAN), b"x").unwrap();
        std::fs::write(real_manifest.join(ORPHAN), b"x").unwrap();
        set_mtime(&real_blob.join(ORPHAN), t0());
        set_mtime(&real_manifest.join(ORPHAN), t0());
        // premissas: as duas pastas são links e os órfãos existem no destino
        assert!(std::fs::symlink_metadata(&blob)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(std::fs::symlink_metadata(&manifest)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(real_blob.join(ORPHAN).exists());
        assert!(real_manifest.join(ORPHAN).exists());

        assert_eq!(s.sweep_orphans_at(t0(), Duration::ZERO).await, Ok(2));
        assert!(names(&real_blob).is_empty());
        assert!(names(&real_manifest).is_empty());
        // o link em si não é removido
        assert!(std::fs::symlink_metadata(&blob)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(std::fs::symlink_metadata(&manifest)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[tokio::test]
    async fn io_errors_never_leak_the_path() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        std::fs::remove_dir_all(s.root().join("blob")).unwrap();
        let (id, bytes) = obj(ObjectKind::Blob, b"x");
        let errors = [
            s.put(&id, &bytes).await.unwrap_err(),
            s.list(ObjectKind::Blob).await.unwrap_err(),
        ];
        for err in errors {
            let text = format!("{err} {err:?}");
            assert!(
                !text.contains("arca-test") && !text.contains("store"),
                "{text}"
            );
        }
    }

    // ---------- concorrência ----------

    #[tokio::test]
    async fn concurrent_puts_of_the_same_and_of_different_objects_stay_intact() {
        let tmp = TempDir::new();
        let s = store(&tmp);
        let same = obj(ObjectKind::Blob, &[7u8; 100_000]);
        let mut tasks = Vec::new();
        for i in 0..32u8 {
            for (id, bytes) in [same.clone(), obj(ObjectKind::Blob, &[i; 5000])] {
                let s = s.clone();
                tasks.push(tokio::spawn(async move { s.put(&id, &bytes).await }));
            }
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), Ok(()));
        }
        assert_eq!(s.get(&same.0).await, Ok(Some(same.1)));
        for i in 0..32u8 {
            let (id, bytes) = obj(ObjectKind::Blob, &[i; 5000]);
            assert_eq!(s.get(&id).await, Ok(Some(bytes)));
        }
        let n = names(&s.root().join("blob"));
        assert_eq!(n.len(), 33);
        assert!(
            n.iter().all(|name| !name.starts_with('.')),
            "temporário sobrou: {n:?}"
        );
    }
}
