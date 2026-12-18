//! Ledger SQLite da cota por conta (ADR 0019 item 6, P-50 fatia 3b).
//!
//! Tabela por objeto (`account_label`, `kind`, `hash`) com `cost_bytes` (blocos de 4 KiB,
//! mínimo 1), `state` (`pending`/`committed`), `owner` (id aleatório da reserva) e
//! `created_at`. O `sub` cru nunca é gravado: só o rótulo `acct-<sha256>/`.
//!
//! `reserve` roda em `BEGIN IMMEDIATE`: linha `committed` existente é `AlreadyConfirmed`
//! (re-`PUT` para cura, sem cobrar de novo); linha `pending` existente é `InFlight` (conservador,
//! `503`); sem linha, confere `soma + custo <= cota` e `COUNT(*) < MAX_OBJECTS_PER_ACCOUNT` e
//! insere `pending` com `owner`. `confirm`/`release` só tocam `pending` do próprio `owner` e
//! nunca inserem. `check` é a pré-checagem sem inserir.
//!
//! PRAGMAs: WAL, `synchronous = FULL` explícito (o `fsync` por reserva/confirmar é o custo
//! aceito para uma queda não perder linha confirmada com objeto no S3) e `busy_timeout` de 5 s.
//! A reconciliação é só na subida: linha `pending` vira `committed` se o objeto existe no store
//! (consultado por `has`) ou é apagada se não existe; erro do store aborta a subida e mantém as
//! linhas ainda não processadas. `committed` não é tocado. O `Ledger` recusa reconciliação
//! depois que a primeira operação de serviço (`reserve`/`check`) começa e recusa outra
//! reconciliação concorrente (`pending_labels` lista as contas com `pending` para o host
//! reconciliar todas, em sequência, antes de aceitar requisições). Um guard `Drop` devolve a
//! fase a `Startup` se a future de `reconcile` for cancelada ou entrar em pânico.
//!
//! Schema v2 (ADR 0019 item 9): tabela `tombstones` (`account_label`, `state`
//! `purging`/`purged`). Conta tumbada recusa `PUT` em `check`/`reserve` antes de olhar o id
//! (`Check::Gone`/`Reserve::Gone`); `pending_labels` e `reconcile` ignoram a conta tumbada, e
//! `purge_account` apaga as linhas e marca `purged` na mesma transação (`purging` pode virar
//! `purged`; `purged` nunca é rebaixado para `purging`). `Ledger::open` migra v0/v1 para v2;
//! `open_existing` exige v2 sem migrar.
//!
//! Lock por conta (ADR 0019 item 9): um arquivo `<dir canonicalizado do ledger>/<label sem />`
//! (criado `0660`) coordena `PUT` e purge por `flock` consultivo. Cada `PUT` abre o seu próprio
//! fd e pega `try_lock_shared` (não bloqueante) segurando até o fim; o purge usa `begin_purge`
//! (abre o lock, commita `purging`, espera `lock` exclusivo sem prazo próprio — o teto é o
//! prazo/retry de cada `PUT` em voo no S3) e solta no `Drop`. O arquivo de lock não pode ser
//! apagado/reposto durante a operação: um `PUT` com um inode antigo e um purge com um inode novo
//! coordenariam sobre arquivos diferentes. Só Unix: fora do Unix o lock falha fechado. A
//! canonicalização do caminho do ledger é feita depois de o arquivo existir (`Ledger::open`
//! cria); os dois binários precisam do mesmo caminho/volume.
//!
//! Limites: o arquivo SQLite é local confiável do operador (quem tem escrita no disco pode
//! editar a cota; o gateway é instância única); a exclusividade de fase vale dentro da mesma
//! instância `Ledger` (outra instância no mesmo arquivo tem fase própria), e entre duas
//! chamadas sequenciais de `reconcile` a fase volta a `Startup` — o host precisa terminar o
//! laço de todas as contas antes de aceitar requisições.

use crate::account::AccountLabel;
use arca_core::object::{ObjectId, ObjectKind};
use arca_core::store::{BlobStore, StoreError};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Bloco de arredondamento do custo de um objeto (como o `disk_cost` do Warden).
pub const BLOCK_BYTES: u64 = 4096;
/// Teto de objetos por conta, abaixo de `arca_core::s3::MAX_LIST_IDS` (1 000 000), porque sem
/// delete uma conta que passa disso nunca mais lista.
pub const MAX_OBJECTS_PER_ACCOUNT: u64 = 900_000;
/// Tempo de espera do SQLite quando outra conexão segura a trava de escrita.
pub const BUSY_TIMEOUT_MS: u64 = 5000;
/// Versão do esquema gravada em `PRAGMA user_version`: v2 acrescenta a tabela `tombstones`
/// (ADR 0019 item 9). `Ledger::open` migra v0/v1 para v2; `open_existing` exige v2.
const SCHEMA_VERSION: i64 = 2;

const CREATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS objects (
    account_label TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('blob', 'manifest')),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    cost_bytes INTEGER NOT NULL CHECK (cost_bytes > 0),
    state TEXT NOT NULL CHECK (state IN ('pending', 'committed')),
    owner BLOB NOT NULL UNIQUE CHECK (length(owner) = 16),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    PRIMARY KEY (account_label, kind, hash)
)";

const CREATE_TOMBSTONES: &str = "CREATE TABLE IF NOT EXISTS tombstones (
    account_label TEXT NOT NULL PRIMARY KEY,
    state TEXT NOT NULL CHECK (state IN ('purging', 'purged'))
)";

/// Erro técnico do ledger. O texto é fixo: nunca carrega caminho, SQL, `account_id` ou valor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    #[error("ledger operation failed")]
    Failed,
    #[error("account lock failed")]
    LockFailed,
    #[error("ledger schema version is unsupported")]
    UnsupportedSchema,
}

/// `owner` opaco de uma reserva: 16 bytes aleatórios gerados no `reserve`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Owner([u8; 16]);

impl Owner {
    fn generate() -> Result<Owner, LedgerError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| LedgerError::Failed)?;
        Ok(Owner(bytes))
    }
}

/// Resultado de `Ledger::reserve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    /// Já havia linha `committed` para o id: o `PUT` pode seguir (cura) sem cobrar de novo.
    AlreadyConfirmed,
    /// Linha `pending` nova inserida; confirmar ou liberar com este `owner`.
    Reserved(Owner),
    /// Mesmo id tem linha `pending` (outro `PUT` em voo): recusa conservadora (`503`).
    InFlight,
    /// `soma + custo > cota` ou teto de objetos da conta atingido (`507`).
    QuotaExceeded,
    /// A conta tem tombstone (`410`, ADR 0019 item 9).
    Gone,
}

/// Resultado de `Ledger::check` (pré-checagem sem inserir).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Cabe uma reserva nova agora (id sem linha e dentro dos limites).
    Admit,
    /// O id já está `committed`: o `PUT` pode seguir sem cobrar de novo.
    AlreadyConfirmed,
    /// O id tem linha `pending`: mesmo `503` do `reserve`.
    InFlight,
    /// Não cabe reserva nova agora (`507`).
    QuotaExceeded,
    /// A conta tem tombstone (`410`, ADR 0019 item 9).
    Gone,
}

/// Tombstone permanente de uma conta excluída (ADR 0019 item 9): `purging` já recusa `PUT`;
/// `purged` é o estado final e nunca volta para `purging`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tombstone {
    Purging,
    Purged,
}

/// Guarda de um `flock` de conta (compartilhado num `PUT`, exclusivo no purge); solta no `Drop`.
pub struct AccountLock {
    _file: File,
}

/// Contagem do que a reconciliação da subida mexeu.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub confirmed: u64,
    pub released: u64,
}

/// Fase do ledger: antes de servir à primeira operação de requisição (`Startup`), ou servindo
/// (`Serving`). `reconciling` impede duas reconciliações concorrentes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Startup { reconciling: bool },
    Serving,
}

/// Devolve a fase a `Startup { reconciling: false }` no fim de `reconcile`, inclusive em
/// cancelamento da future (drop durante um `.await`) ou pânico.
struct ReconcileGuard {
    phase: Arc<Mutex<Phase>>,
}

impl Drop for ReconcileGuard {
    fn drop(&mut self) {
        if let Ok(mut phase) = self.phase.lock() {
            *phase = Phase::Startup { reconciling: false };
        }
    }
}

/// Ledger do gateway. Clonável (o `Connection` fica atrás de `Arc<Mutex<_>>`); o `Mutex`
/// serializa as operações dentro da instância única do gateway.
#[derive(Clone)]
pub struct Ledger {
    conn: Arc<Mutex<Connection>>,
    max_objects: u64,
    phase: Arc<Mutex<Phase>>,
    lock_dir: PathBuf,
}

fn kind_name(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Blob => "blob",
        ObjectKind::Manifest => "manifest",
    }
}

fn kind_from_name(name: &str) -> Option<ObjectKind> {
    match name {
        "blob" => Some(ObjectKind::Blob),
        "manifest" => Some(ObjectKind::Manifest),
        _ => None,
    }
}

/// Custo de um objeto de `len` bytes em blocos de [`BLOCK_BYTES`], mínimo um bloco.
pub fn cost_bytes(len: u64) -> u64 {
    let blocks = len / BLOCK_BYTES + u64::from(!len.is_multiple_of(BLOCK_BYTES));
    blocks.max(1).saturating_mul(BLOCK_BYTES)
}

fn state_of(
    conn: &Connection,
    label: &AccountLabel,
    id: &ObjectId,
) -> Result<Option<String>, LedgerError> {
    conn.query_row(
        "SELECT state FROM objects WHERE account_label = ?1 AND kind = ?2 AND hash = ?3",
        params![label.as_str(), kind_name(id.kind), id.hash.as_slice()],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|_| LedgerError::Failed)
}

fn usage(conn: &Connection, label: &AccountLabel) -> Result<(i64, i64), LedgerError> {
    conn.query_row(
        "SELECT COALESCE(SUM(cost_bytes), 0), COUNT(*) FROM objects WHERE account_label = ?1",
        params![label.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .map_err(|_| LedgerError::Failed)
}

fn tombstone_state_conn(
    conn: &Connection,
    label: &AccountLabel,
) -> Result<Option<Tombstone>, LedgerError> {
    let state: Option<String> = conn
        .query_row(
            "SELECT state FROM tombstones WHERE account_label = ?1",
            params![label.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| LedgerError::Failed)?;
    match state.as_deref() {
        None => Ok(None),
        Some("purging") => Ok(Some(Tombstone::Purging)),
        Some("purged") => Ok(Some(Tombstone::Purged)),
        Some(_) => Err(LedgerError::Failed),
    }
}

#[cfg(unix)]
fn open_lock_file_at(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o660)
        .open(path)
    {
        Ok(file) => {
            // `mode` no open é filtrado pelo umask; o fchmod explícito deixa o arquivo novo em
            // 0660 (o gateway e o purge podem rodar com o mesmo usuário ou grupo comum).
            file.set_permissions(std::fs::Permissions::from_mode(0o660))?;
            Ok(file)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            // Sem `O_NOFOLLOW` no `std`: recusa symlink/diretório/FIFO pelo metadata antes de
            // abrir (janela symlink→open continua sob o diretório confiável do operador).
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "lock file is not a regular file",
                ));
            }
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
        }
        Err(error) => Err(error),
    }
}

#[cfg(not(unix))]
fn open_lock_file_at(_path: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "account lock requires unix",
    ))
}

fn within_limits(sum: i64, count: i64, cost: u64, cota: u64, max_objects: u64) -> bool {
    if sum < 0 || count < 0 {
        return false;
    }
    let total = i128::from(sum).saturating_add(i128::from(cost));
    let limit = i128::from(cota.min(i64::MAX as u64));
    i128::from(count) < i128::from(max_objects) && total <= limit
}

impl Ledger {
    /// Abre (ou inicializa) o ledger em `path`, migrando v0/v1 para v2 numa transação. Recusa
    /// esquema de versão futura. Configura WAL, `synchronous = FULL` e `busy_timeout` de 5 s.
    pub fn open(path: impl AsRef<Path>) -> Result<Ledger, LedgerError> {
        Self::open_with(path.as_ref(), true)
    }

    /// Abre um ledger que já existe, sem criar arquivo se `path` estiver ausente (o purge não
    /// pode limpar um ledger vazio novo por caminho errado), e exige esquema v2 sem migrar.
    /// Mesmos PRAGMAs de `open`.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Ledger, LedgerError> {
        Self::open_with(path.as_ref(), false)
    }

    fn open_with(path: &Path, create: bool) -> Result<Ledger, LedgerError> {
        let mut conn = if create {
            Connection::open(path)
        } else {
            Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        }
        .map_err(|_| LedgerError::Failed)?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|_| LedgerError::Failed)?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", (), |row| row.get(0))
            .map_err(|_| LedgerError::Failed)?;
        if !create && version != SCHEMA_VERSION {
            return Err(LedgerError::UnsupportedSchema);
        }
        let journal: String = conn
            .query_row("PRAGMA journal_mode = WAL", (), |row| row.get(0))
            .map_err(|_| LedgerError::Failed)?;
        if !journal.eq_ignore_ascii_case("wal") {
            return Err(LedgerError::Failed);
        }
        conn.execute_batch("PRAGMA synchronous = FULL;")
            .map_err(|_| LedgerError::Failed)?;
        match version {
            0 => {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|_| LedgerError::Failed)?;
                tx.execute_batch(CREATE_TABLE)
                    .map_err(|_| LedgerError::Failed)?;
                tx.execute_batch(CREATE_TOMBSTONES)
                    .map_err(|_| LedgerError::Failed)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)
                    .map_err(|_| LedgerError::Failed)?;
                tx.commit().map_err(|_| LedgerError::Failed)?;
            }
            1 => {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|_| LedgerError::Failed)?;
                tx.execute_batch(CREATE_TOMBSTONES)
                    .map_err(|_| LedgerError::Failed)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)
                    .map_err(|_| LedgerError::Failed)?;
                tx.commit().map_err(|_| LedgerError::Failed)?;
            }
            SCHEMA_VERSION => {}
            _ => return Err(LedgerError::UnsupportedSchema),
        }
        let canonical = std::fs::canonicalize(path).map_err(|_| LedgerError::Failed)?;
        let lock_dir = canonical.parent().ok_or(LedgerError::Failed)?.to_path_buf();
        Ok(Ledger {
            conn: Arc::new(Mutex::new(conn)),
            max_objects: MAX_OBJECTS_PER_ACCOUNT,
            phase: Arc::new(Mutex::new(Phase::Startup { reconciling: false })),
            lock_dir,
        })
    }

    /// Caminho do arquivo de lock da conta no mesmo diretório canonicalizado do ledger: só o
    /// rótulo sem a barra final, sem subdiretório.
    pub(crate) fn lock_path(&self, label: &AccountLabel) -> PathBuf {
        self.lock_dir.join(label.as_str().trim_end_matches('/'))
    }

    #[cfg(unix)]
    fn try_lock_shared_impl(
        &self,
        label: &AccountLabel,
    ) -> Result<Option<AccountLock>, LedgerError> {
        let file =
            open_lock_file_at(&self.lock_path(label)).map_err(|_| LedgerError::LockFailed)?;
        match file.try_lock_shared() {
            Ok(()) => Ok(Some(AccountLock { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(_)) => Err(LedgerError::LockFailed),
        }
    }

    #[cfg(not(unix))]
    fn try_lock_shared_impl(
        &self,
        _label: &AccountLabel,
    ) -> Result<Option<AccountLock>, LedgerError> {
        Err(LedgerError::LockFailed)
    }

    /// Tenta pegar o `flock` compartilhado da conta sem bloquear; `None` é `WouldBlock`.
    pub(crate) fn try_lock_shared(
        &self,
        label: &AccountLabel,
    ) -> Result<Option<AccountLock>, LedgerError> {
        self.try_lock_shared_impl(label)
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, LedgerError> {
        self.conn.lock().map_err(|_| LedgerError::Failed)
    }

    /// Marca que o serviço começou (recusa reconciliação depois) e recusa operação de serviço
    /// durante uma reconciliação em curso. Chamado por `reserve` e `check`.
    fn begin_serving(&self) -> Result<(), LedgerError> {
        let mut phase = self.phase.lock().map_err(|_| LedgerError::Failed)?;
        match *phase {
            Phase::Startup { reconciling: false } => {
                *phase = Phase::Serving;
                Ok(())
            }
            Phase::Startup { reconciling: true } => Err(LedgerError::Failed),
            Phase::Serving => Ok(()),
        }
    }

    /// Reserva o objeto `id` para a conta `label` (transação `BEGIN IMMEDIATE`). Conta com
    /// tombstone (`purging`/`purged`) devolve `Reserve::Gone` antes de olhar o id e a cota.
    pub fn reserve(
        &self,
        label: &AccountLabel,
        id: &ObjectId,
        cost: u64,
        cota: u64,
    ) -> Result<Reserve, LedgerError> {
        if cost == 0 {
            return Err(LedgerError::Failed);
        }
        self.begin_serving()?;
        let mut guard = self.lock()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| LedgerError::Failed)?;
        if tombstone_state_conn(&tx, label)?.is_some() {
            tx.commit().map_err(|_| LedgerError::Failed)?;
            return Ok(Reserve::Gone);
        }
        match state_of(&tx, label, id)?.as_deref() {
            Some("committed") => {
                tx.commit().map_err(|_| LedgerError::Failed)?;
                return Ok(Reserve::AlreadyConfirmed);
            }
            Some("pending") => {
                tx.commit().map_err(|_| LedgerError::Failed)?;
                return Ok(Reserve::InFlight);
            }
            Some(_) => return Err(LedgerError::Failed),
            None => {}
        }
        let (sum, count) = usage(&tx, label)?;
        if !within_limits(sum, count, cost, cota, self.max_objects) {
            tx.commit().map_err(|_| LedgerError::Failed)?;
            return Ok(Reserve::QuotaExceeded);
        }
        let cost_i64 = i64::try_from(cost).map_err(|_| LedgerError::Failed)?;
        let owner = Owner::generate()?;
        let created_at = unix_seconds()?;
        tx.execute(
            "INSERT INTO objects (account_label, kind, hash, cost_bytes, state, owner, created_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6)",
            params![
                label.as_str(),
                kind_name(id.kind),
                id.hash.as_slice(),
                cost_i64,
                owner.0.as_slice(),
                created_at
            ],
        )
        .map_err(|_| LedgerError::Failed)?;
        tx.commit().map_err(|_| LedgerError::Failed)?;
        Ok(Reserve::Reserved(owner))
    }

    /// Pré-checagem sem inserir: diz o que `reserve` faria agora, sem consumir cota nem linha.
    /// Conta com tombstone devolve `Check::Gone` antes de olhar o id e a cota.
    pub fn check(
        &self,
        label: &AccountLabel,
        id: &ObjectId,
        cost: u64,
        cota: u64,
    ) -> Result<Check, LedgerError> {
        if cost == 0 {
            return Err(LedgerError::Failed);
        }
        self.begin_serving()?;
        let mut guard = self.lock()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| LedgerError::Failed)?;
        let outcome = if tombstone_state_conn(&tx, label)?.is_some() {
            Check::Gone
        } else {
            match state_of(&tx, label, id)?.as_deref() {
                Some("committed") => Check::AlreadyConfirmed,
                Some("pending") => Check::InFlight,
                Some(_) => return Err(LedgerError::Failed),
                None => {
                    let (sum, count) = usage(&tx, label)?;
                    if within_limits(sum, count, cost, cota, self.max_objects) {
                        Check::Admit
                    } else {
                        Check::QuotaExceeded
                    }
                }
            }
        };
        tx.commit().map_err(|_| LedgerError::Failed)?;
        Ok(outcome)
    }

    /// Promove a linha `pending` do próprio `owner` para `committed`; nunca insere nem toca
    /// linha de outro `owner`. Devolve `true` se promoveu uma linha.
    pub fn confirm(&self, owner: Owner) -> Result<bool, LedgerError> {
        let guard = self.lock()?;
        let changed = guard
            .execute(
                "UPDATE objects SET state = 'committed' WHERE owner = ?1 AND state = 'pending'",
                params![owner.0.as_slice()],
            )
            .map_err(|_| LedgerError::Failed)?;
        Ok(changed == 1)
    }

    /// Apaga a linha `pending` do próprio `owner`; nunca apaga `committed` nem linha de outro
    /// `owner`. Devolve `true` se apagou uma linha.
    pub fn release(&self, owner: Owner) -> Result<bool, LedgerError> {
        let guard = self.lock()?;
        let changed = guard
            .execute(
                "DELETE FROM objects WHERE owner = ?1 AND state = 'pending'",
                params![owner.0.as_slice()],
            )
            .map_err(|_| LedgerError::Failed)?;
        Ok(changed == 1)
    }

    fn pending_rows(&self, label: &AccountLabel) -> Result<Vec<(ObjectId, Owner)>, LedgerError> {
        let guard = self.lock()?;
        let mut stmt = guard
            .prepare(
                "SELECT kind, hash, owner FROM objects
                 WHERE account_label = ?1 AND state = 'pending'
                 ORDER BY kind, hash",
            )
            .map_err(|_| LedgerError::Failed)?;
        let rows = stmt
            .query_map(params![label.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(|_| LedgerError::Failed)?;
        let mut pending = Vec::new();
        for row in rows {
            let (kind_text, hash_vec, owner_vec) = row.map_err(|_| LedgerError::Failed)?;
            let kind = kind_from_name(&kind_text).ok_or(LedgerError::Failed)?;
            let hash: [u8; 32] = hash_vec.try_into().map_err(|_| LedgerError::Failed)?;
            let owner: [u8; 16] = owner_vec.try_into().map_err(|_| LedgerError::Failed)?;
            pending.push((ObjectId { kind, hash }, Owner(owner)));
        }
        Ok(pending)
    }

    /// As contas (em ordem do rótulo) que têm alguma linha `pending` no ledger. O host chama
    /// isso na subida para reconciliar todas elas antes de aceitar requisições.
    pub fn pending_labels(&self) -> Result<Vec<AccountLabel>, LedgerError> {
        let guard = self.lock()?;
        let mut stmt = guard
            .prepare(
                "SELECT DISTINCT o.account_label FROM objects o
                 WHERE o.state = 'pending'
                   AND NOT EXISTS (
                       SELECT 1 FROM tombstones t WHERE t.account_label = o.account_label
                   )
                 ORDER BY o.account_label",
            )
            .map_err(|_| LedgerError::Failed)?;
        let rows = stmt
            .query_map((), |row| row.get::<_, String>(0))
            .map_err(|_| LedgerError::Failed)?;
        let mut labels = Vec::new();
        for row in rows {
            let text = row.map_err(|_| LedgerError::Failed)?;
            let label = AccountLabel::parse(&text).ok_or(LedgerError::Failed)?;
            labels.push(label);
        }
        Ok(labels)
    }

    /// Reconciliação da subida para a conta `label`: cada linha `pending` vira `committed` se
    /// `store.has` disser que o objeto existe, ou é apagada se não existe. Erro do store é
    /// propagado sem tocar na linha pendente; linhas já processadas antes do erro ficam como
    /// ficaram (repetir é idempotente). `committed` não é consultado nem tocado.
    ///
    /// Só vale antes de servir: depois do primeiro `reserve`/`check` (ou de outra
    /// reconciliação em curso) devolve `Unavailable(Other)` sem consultar nem tocar em nada.
    /// Para várias contas, chame em sequência (antes de servir) usando [`Self::pending_labels`].
    /// A exclusividade é da instância `Ledger` (o host termina todas as contas antes de aceitar
    /// requisições); cancelar a future no meio de um `has` devolve a fase a `Startup` pelo
    /// [`ReconcileGuard`], permitindo repetir.
    pub async fn reconcile<S: BlobStore>(
        &self,
        label: &AccountLabel,
        store: &S,
    ) -> Result<ReconcileReport, StoreError> {
        {
            let mut phase = self
                .phase
                .lock()
                .map_err(|_| StoreError::Unavailable(io::ErrorKind::Other))?;
            match *phase {
                Phase::Startup { reconciling: false } => {
                    *phase = Phase::Startup { reconciling: true };
                }
                Phase::Startup { reconciling: true } | Phase::Serving => {
                    return Err(StoreError::Unavailable(io::ErrorKind::Other));
                }
            }
        }
        let _guard = ReconcileGuard {
            phase: Arc::clone(&self.phase),
        };
        self.reconcile_inner(label, store).await
    }

    async fn reconcile_inner<S: BlobStore>(
        &self,
        label: &AccountLabel,
        store: &S,
    ) -> Result<ReconcileReport, StoreError> {
        if self.is_tombstoned(label).map_err(ledger_to_store)? {
            return Ok(ReconcileReport::default());
        }
        let pending = self.pending_rows(label).map_err(ledger_to_store)?;
        let mut report = ReconcileReport::default();
        for (id, owner) in pending {
            match store.has(&id).await {
                Ok(true) => {
                    if self.confirm(owner).map_err(ledger_to_store)? {
                        report.confirmed += 1;
                    } else if self.is_tombstoned(label).map_err(ledger_to_store)? {
                        // O purge drenou/limpou as linhas entre a leitura e o confirm.
                        return Ok(ReconcileReport {
                            confirmed: 1,
                            released: 0,
                        });
                    } else {
                        return Err(StoreError::Unavailable(io::ErrorKind::Other));
                    }
                }
                Ok(false) => {
                    if self.release(owner).map_err(ledger_to_store)? {
                        report.released += 1;
                    } else if self.is_tombstoned(label).map_err(ledger_to_store)? {
                        return Ok(ReconcileReport::default());
                    } else {
                        return Err(StoreError::Unavailable(io::ErrorKind::Other));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(report)
    }

    /// Apaga todas as linhas da conta `label` (`pending` e `committed`), zerando total e
    /// contagem dessa conta, e devolve quantas linhas foram removidas. Transação
    /// `BEGIN IMMEDIATE`; repetir é idempotente. Não toca nas outras contas.
    pub fn purge_account(&self, label: &AccountLabel) -> Result<u64, LedgerError> {
        let mut guard = self.lock()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| LedgerError::Failed)?;
        let removed = tx
            .execute(
                "DELETE FROM objects WHERE account_label = ?1",
                params![label.as_str()],
            )
            .map_err(|_| LedgerError::Failed)?;
        tx.execute(
            "INSERT INTO tombstones (account_label, state) VALUES (?1, 'purged')
             ON CONFLICT(account_label) DO UPDATE SET state = 'purged'",
            params![label.as_str()],
        )
        .map_err(|_| LedgerError::Failed)?;
        tx.commit().map_err(|_| LedgerError::Failed)?;
        u64::try_from(removed).map_err(|_| LedgerError::Failed)
    }

    /// Marca a conta como `purging` numa transação commitada; nunca rebaixa `purged`.
    pub fn mark_purging(&self, label: &AccountLabel) -> Result<(), LedgerError> {
        let guard = self.lock()?;
        guard
            .execute(
                "INSERT INTO tombstones (account_label, state) VALUES (?1, 'purging')
                 ON CONFLICT(account_label) DO NOTHING",
                params![label.as_str()],
            )
            .map_err(|_| LedgerError::Failed)?;
        Ok(())
    }

    /// Estado atual do tombstone da conta, ou `None` se ela não foi tumbada.
    pub fn tombstone_state(&self, label: &AccountLabel) -> Result<Option<Tombstone>, LedgerError> {
        let guard = self.lock()?;
        tombstone_state_conn(&guard, label)
    }

    /// `true` se a conta tem tombstone (`purging` ou `purged`).
    pub fn is_tombstoned(&self, label: &AccountLabel) -> Result<bool, LedgerError> {
        Ok(self.tombstone_state(label)?.is_some())
    }

    /// Abre o arquivo de lock da conta, grava `purging` e espera o `flock` exclusivo dos `PUT`
    /// em voo. O guarda solta o lock no `Drop`.
    pub fn begin_purge(&self, label: &AccountLabel) -> Result<AccountLock, LedgerError> {
        // Abre/cria o lock antes de commitar o tombstone: falha de permissão aborta sem tumba a
        // conta (nada foi apagado ainda e o operador corrige e repete).
        let file =
            open_lock_file_at(&self.lock_path(label)).map_err(|_| LedgerError::LockFailed)?;
        self.mark_purging(label)?;
        #[cfg(unix)]
        {
            file.lock().map_err(|_| LedgerError::LockFailed)?;
            Ok(AccountLock { _file: file })
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Err(LedgerError::LockFailed)
        }
    }
}

fn unix_seconds() -> Result<i64, LedgerError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| LedgerError::Failed)?
        .as_secs();
    i64::try_from(secs).map_err(|_| LedgerError::Failed)
}

pub(crate) fn ledger_to_store(_error: LedgerError) -> StoreError {
    StoreError::Unavailable(io::ErrorKind::Other)
}

#[cfg(test)]
impl Ledger {
    pub(crate) fn set_busy_timeout_for_test(&self, ms: u64) {
        let guard = self.conn.lock().unwrap();
        guard.busy_timeout(Duration::from_millis(ms)).unwrap();
    }

    pub(crate) fn state_for_test(
        &self,
        label: &AccountLabel,
        id: &ObjectId,
    ) -> Result<Option<String>, LedgerError> {
        let guard = self.conn.lock().unwrap();
        guard
            .query_row(
                "SELECT state FROM objects WHERE account_label = ?1 AND kind = ?2 AND hash = ?3",
                params![label.as_str(), kind_name(id.kind), id.hash.as_slice()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|_| LedgerError::Failed)
    }

    pub(crate) fn usage_for_test(&self, label: &AccountLabel) -> Result<(i64, i64), LedgerError> {
        let guard = self.conn.lock().unwrap();
        guard
            .query_row(
                "SELECT COALESCE(SUM(cost_bytes), 0), COUNT(*) FROM objects WHERE account_label = ?1",
                params![label.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| LedgerError::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{label_a, label_b, TempDir};
    use arca_core::store::Capabilities;
    use rusqlite::{params, Connection};
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use tokio::sync::oneshot;

    fn temp_ledger() -> (TempDir, Ledger) {
        let dir = TempDir::new();
        let ledger = Ledger::open(dir.path().join("ledger.sqlite")).unwrap();
        (dir, ledger)
    }

    fn id(n: u8) -> ObjectId {
        ObjectId::of(ObjectKind::Blob, &[n])
    }

    fn state(ledger: &Ledger, label: &AccountLabel, object: &ObjectId) -> Option<String> {
        ledger.state_for_test(label, object).unwrap()
    }

    fn usage(ledger: &Ledger, label: &AccountLabel) -> (i64, i64) {
        ledger.usage_for_test(label).unwrap()
    }

    fn raw_usage(ledger: &Ledger, label: &AccountLabel) -> (i64, i64) {
        let guard = ledger.conn.lock().unwrap();
        guard
            .query_row(
                "SELECT COALESCE(SUM(cost_bytes), 0), COUNT(*) FROM objects WHERE account_label = ?1",
                params![label.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }

    #[test]
    fn cost_bytes_rounds_up_to_4k_blocks_with_minimum_one() {
        let cases = [
            (0u64, 4096u64),
            (1, 4096),
            (4095, 4096),
            (4096, 4096),
            (4097, 8192),
            (8191, 8192),
            (8192, 8192),
        ];
        let errados: Vec<String> = cases
            .iter()
            .filter(|(len, expected)| cost_bytes(*len) != *expected)
            .map(|(len, expected)| format!("{len} -> {} (esperado {expected})", cost_bytes(*len)))
            .collect();
        assert!(errados.is_empty(), "{errados:#?}");
    }

    #[test]
    fn open_sets_wal_full_sync_and_busy_timeout() {
        let (_dir, ledger) = temp_ledger();
        let guard = ledger.conn.lock().unwrap();
        let journal: String = guard
            .query_row("PRAGMA journal_mode", (), |row| row.get(0))
            .unwrap();
        let sync: i64 = guard
            .query_row("PRAGMA synchronous", (), |row| row.get(0))
            .unwrap();
        let busy: i64 = guard
            .query_row("PRAGMA busy_timeout", (), |row| row.get(0))
            .unwrap();
        let version: i64 = guard
            .query_row("PRAGMA user_version", (), |row| row.get(0))
            .unwrap();
        assert_eq!((journal.as_str(), sync, busy, version), ("wal", 2, 5000, 2));
    }

    struct RawRow<'a> {
        label: &'a str,
        kind: &'a str,
        hash: &'a [u8],
        cost: i64,
        state: &'a str,
        owner: &'a [u8],
        created_at: i64,
    }

    fn insert_raw(conn: &Connection, row: RawRow<'_>) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO objects (account_label, kind, hash, cost_bytes, state, owner, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.label,
                row.kind,
                row.hash,
                row.cost,
                row.state,
                row.owner,
                row.created_at
            ],
        )
    }

    #[test]
    fn schema_has_exact_columns_and_rejects_invalid_rows() {
        let (dir, _ledger) = temp_ledger();
        let conn = Connection::open(dir.path().join("ledger.sqlite")).unwrap();
        let mut stmt = conn.prepare("PRAGMA table_info(objects)").unwrap();
        let columns: HashSet<String> = stmt
            .query_map((), |row| row.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let expected: HashSet<String> = [
            "account_label",
            "kind",
            "hash",
            "cost_bytes",
            "state",
            "owner",
            "created_at",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(columns, expected);

        let label = "acct-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/";
        let hash1 = ObjectId::of(ObjectKind::Blob, b"um").hash.to_vec();
        let owner1 = vec![1u8; 16];
        insert_raw(
            &conn,
            RawRow {
                label,
                kind: "blob",
                hash: &hash1,
                cost: 4096,
                state: "pending",
                owner: &owner1,
                created_at: 1,
            },
        )
        .unwrap();

        let duplicado = insert_raw(
            &conn,
            RawRow {
                label,
                kind: "blob",
                hash: &hash1,
                cost: 4096,
                state: "committed",
                owner: &[2u8; 16],
                created_at: 1,
            },
        );
        assert!(duplicado.is_err(), "PK duplicada deveria falhar");

        let hash2 = ObjectId::of(ObjectKind::Blob, b"dois").hash.to_vec();
        let owner_duplicado = insert_raw(
            &conn,
            RawRow {
                label,
                kind: "blob",
                hash: &hash2,
                cost: 4096,
                state: "pending",
                owner: &owner1,
                created_at: 1,
            },
        );
        assert!(owner_duplicado.is_err(), "owner repetido deveria falhar");

        struct RawCase {
            descricao: &'static str,
            kind: &'static str,
            hash: Vec<u8>,
            cost: i64,
            state: &'static str,
            owner: Vec<u8>,
            created_at: i64,
        }
        let casos = vec![
            RawCase {
                descricao: "kind inválido",
                kind: "outro",
                hash: hash2.clone(),
                cost: 4096,
                state: "pending",
                owner: vec![3; 16],
                created_at: 1,
            },
            RawCase {
                descricao: "hash curto",
                kind: "blob",
                hash: vec![0; 31],
                cost: 4096,
                state: "pending",
                owner: vec![4; 16],
                created_at: 1,
            },
            RawCase {
                descricao: "custo zero",
                kind: "blob",
                hash: hash2.clone(),
                cost: 0,
                state: "pending",
                owner: vec![5; 16],
                created_at: 1,
            },
            RawCase {
                descricao: "custo negativo",
                kind: "blob",
                hash: hash2.clone(),
                cost: -1,
                state: "pending",
                owner: vec![6; 16],
                created_at: 1,
            },
            RawCase {
                descricao: "estado inválido",
                kind: "blob",
                hash: hash2.clone(),
                cost: 4096,
                state: "solto",
                owner: vec![7; 16],
                created_at: 1,
            },
            RawCase {
                descricao: "owner curto",
                kind: "blob",
                hash: hash2.clone(),
                cost: 4096,
                state: "pending",
                owner: vec![8; 15],
                created_at: 1,
            },
            RawCase {
                descricao: "created_at negativo",
                kind: "blob",
                hash: hash2.clone(),
                cost: 4096,
                state: "pending",
                owner: vec![9; 16],
                created_at: -1,
            },
        ];
        let mut errados = Vec::new();
        for caso in casos {
            let row = RawRow {
                label,
                kind: caso.kind,
                hash: &caso.hash,
                cost: caso.cost,
                state: caso.state,
                owner: &caso.owner,
                created_at: caso.created_at,
            };
            if insert_raw(&conn, row).is_ok() {
                errados.push(caso.descricao.to_string());
            }
        }
        assert!(errados.is_empty(), "aceitos: {errados:#?}");
    }

    #[test]
    fn future_schema_version_is_refused() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA user_version = 3").unwrap();
        }
        assert!(matches!(
            Ledger::open(&path),
            Err(LedgerError::UnsupportedSchema)
        ));
    }

    #[test]
    fn reserve_inserts_pending_row_and_charges_rounded_cost() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        let object = id(1);
        let outcome = ledger
            .reserve(&label, &object, cost_bytes(5000), 100_000)
            .unwrap();
        let Reserve::Reserved(owner) = outcome else {
            panic!("esperava Reserved, veio {outcome:?}");
        };
        let guard = ledger.conn.lock().unwrap();
        let row: (String, String, Vec<u8>, i64, String, Vec<u8>, i64) = guard
            .query_row(
                "SELECT account_label, kind, hash, cost_bytes, state, owner, created_at FROM objects",
                (),
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(row.0, label.as_str());
        assert_eq!(row.1, "blob");
        assert_eq!(row.2.as_slice(), object.hash.as_slice());
        assert_eq!(row.3, 8192);
        assert_eq!(row.4, "pending");
        assert_eq!(row.5.as_slice(), owner.0.as_slice());
        assert_eq!(row.5.len(), 16);
        assert!(row.6 > 0);
    }

    #[test]
    fn reserve_at_exact_quota_passes_and_one_byte_over_is_refused() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        assert!(matches!(
            ledger.reserve(&label, &id(1), 4096, 8192).unwrap(),
            Reserve::Reserved(_)
        ));
        assert!(matches!(
            ledger.reserve(&label, &id(2), 4096, 8192).unwrap(),
            Reserve::Reserved(_)
        ));
        assert_eq!(
            ledger.reserve(&label, &id(3), 4096, 8192).unwrap(),
            Reserve::QuotaExceeded
        );

        let (_dir2, ledger2) = temp_ledger();
        assert!(matches!(
            ledger2.reserve(&label, &id(1), 4096, 8191).unwrap(),
            Reserve::Reserved(_)
        ));
        assert_eq!(
            ledger2.reserve(&label, &id(2), 4096, 8191).unwrap(),
            Reserve::QuotaExceeded
        );
    }

    #[test]
    fn committed_object_re_reserve_is_already_confirmed_and_does_not_charge_again() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        let Reserve::Reserved(owner) = ledger.reserve(&label, &id(1), 4096, 4096).unwrap() else {
            panic!("esperava Reserved");
        };
        assert!(ledger.confirm(owner).unwrap());
        assert_eq!(state(&ledger, &label, &id(1)).as_deref(), Some("committed"));
        assert_eq!(
            ledger.reserve(&label, &id(1), 4096, 4096).unwrap(),
            Reserve::AlreadyConfirmed
        );
        assert_eq!(
            ledger.reserve(&label, &id(2), 4096, 4096).unwrap(),
            Reserve::QuotaExceeded
        );
        assert_eq!(usage(&ledger, &label), (4096, 1));
    }

    #[test]
    fn pending_same_id_is_in_flight_and_does_not_create_second_row() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        let Reserve::Reserved(owner1) = ledger.reserve(&label, &id(1), 4096, 8192).unwrap() else {
            panic!("esperava Reserved");
        };
        assert_eq!(
            ledger.reserve(&label, &id(1), 4096, 8192).unwrap(),
            Reserve::InFlight
        );
        assert_eq!(usage(&ledger, &label), (4096, 1));
        let owner: Vec<u8> = {
            let guard = ledger.conn.lock().unwrap();
            guard
                .query_row("SELECT owner FROM objects", (), |row| row.get(0))
                .unwrap()
        };
        assert_eq!(owner, owner1.0);
        assert!(matches!(
            ledger.reserve(&label, &id(2), 4096, 8192).unwrap(),
            Reserve::Reserved(_)
        ));
    }

    #[test]
    fn check_is_read_only_and_matches_reserve_outcomes() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        assert_eq!(
            ledger.check(&label, &id(1), 4096, 4096).unwrap(),
            Check::Admit
        );
        assert_eq!(usage(&ledger, &label), (0, 0));
        let Reserve::Reserved(owner) = ledger.reserve(&label, &id(1), 4096, 4096).unwrap() else {
            panic!("esperava Reserved");
        };
        assert_eq!(
            ledger.check(&label, &id(1), 4096, 4096).unwrap(),
            Check::InFlight
        );
        assert_eq!(
            ledger.check(&label, &id(2), 4096, 4096).unwrap(),
            Check::QuotaExceeded
        );
        assert_eq!(
            ledger.check(&label, &id(2), 4096, 8192).unwrap(),
            Check::Admit
        );
        assert!(ledger.confirm(owner).unwrap());
        assert_eq!(
            ledger.check(&label, &id(1), 4096, 0).unwrap(),
            Check::AlreadyConfirmed
        );
        assert_eq!(
            ledger.check(&label, &id(2), 4096, 8192).unwrap(),
            Check::Admit
        );
        assert_eq!(
            ledger.check(&label, &id(2), 4096, 8191).unwrap(),
            Check::QuotaExceeded
        );
        assert_eq!(usage(&ledger, &label), (4096, 1));
    }

    #[test]
    fn confirm_only_promotes_the_owners_pending_row() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        let Reserve::Reserved(owner_a) = ledger.reserve(&label, &id(1), 4096, 100_000).unwrap()
        else {
            panic!("esperava Reserved");
        };
        let Reserve::Reserved(owner_b) = ledger.reserve(&label, &id(2), 4096, 100_000).unwrap()
        else {
            panic!("esperava Reserved");
        };
        assert!(!ledger.confirm(Owner([9u8; 16])).unwrap());
        assert_eq!(state(&ledger, &label, &id(1)).as_deref(), Some("pending"));
        assert_eq!(state(&ledger, &label, &id(2)).as_deref(), Some("pending"));

        assert!(ledger.confirm(owner_b).unwrap());
        assert_eq!(state(&ledger, &label, &id(1)).as_deref(), Some("pending"));
        assert_eq!(state(&ledger, &label, &id(2)).as_deref(), Some("committed"));

        assert!(ledger.confirm(owner_a).unwrap());
        assert_eq!(state(&ledger, &label, &id(1)).as_deref(), Some("committed"));
        assert!(!ledger.confirm(owner_a).unwrap());
        assert_eq!(usage(&ledger, &label), (8192, 2));
    }

    #[test]
    fn release_only_deletes_the_owners_pending_row_and_never_committed() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        let Reserve::Reserved(owner_a) = ledger.reserve(&label, &id(1), 4096, 100_000).unwrap()
        else {
            panic!("esperava Reserved");
        };
        let Reserve::Reserved(owner_b) = ledger.reserve(&label, &id(2), 4096, 100_000).unwrap()
        else {
            panic!("esperava Reserved");
        };
        assert!(ledger.confirm(owner_b).unwrap());

        assert!(!ledger.release(Owner([9u8; 16])).unwrap());
        assert!(ledger.release(owner_a).unwrap());
        assert_eq!(state(&ledger, &label, &id(1)), None);
        assert_eq!(state(&ledger, &label, &id(2)).as_deref(), Some("committed"));
        assert!(!ledger.release(owner_b).unwrap());
        assert_eq!(state(&ledger, &label, &id(2)).as_deref(), Some("committed"));
        assert!(!ledger.release(owner_a).unwrap());
        assert_eq!(usage(&ledger, &label), (4096, 1));
    }

    #[test]
    fn concurrent_reservations_never_let_the_sum_pass_the_quota() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        let quota = 3 * 4096;
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for i in 0..8u8 {
            let ledger = ledger.clone();
            let label = label.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                ledger.reserve(&label, &id(i), 4096, quota).unwrap()
            }));
        }
        let outcomes: Vec<Reserve> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let reserved = outcomes
            .iter()
            .filter(|o| matches!(o, Reserve::Reserved(_)))
            .count();
        let refused = outcomes
            .iter()
            .filter(|o| matches!(o, Reserve::QuotaExceeded))
            .count();
        assert_eq!(reserved, 3);
        assert_eq!(refused, 5);
        let (sum, count) = raw_usage(&ledger, &label);
        assert_eq!(sum, i64::try_from(quota).unwrap());
        assert_eq!(count, 3);
    }

    #[test]
    fn concurrent_reservations_of_the_same_id_allow_only_one_owner() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let ledger = ledger.clone();
            let label = label.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                ledger.reserve(&label, &id(1), 4096, 100_000).unwrap()
            }));
        }
        let outcomes: Vec<Reserve> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let owners: Vec<Owner> = outcomes
            .iter()
            .filter_map(|o| match o {
                Reserve::Reserved(owner) => Some(*owner),
                _ => None,
            })
            .collect();
        let inflight = outcomes
            .iter()
            .filter(|o| matches!(o, Reserve::InFlight))
            .count();
        assert_eq!(owners.len(), 1);
        assert_eq!(inflight, 7);
        assert!(ledger.confirm(owners[0]).unwrap());
        assert_eq!(state(&ledger, &label, &id(1)).as_deref(), Some("committed"));
        assert_eq!(usage(&ledger, &label), (4096, 1));
    }

    #[test]
    fn object_cap_refuses_new_ids_at_the_limit_but_allows_existing_committed_id() {
        let (_dir, mut ledger) = temp_ledger();
        ledger.max_objects = 2;
        let label = label_a();
        let Reserve::Reserved(owner1) = ledger.reserve(&label, &id(1), 4096, 100_000).unwrap()
        else {
            panic!("esperava Reserved");
        };
        assert!(ledger.confirm(owner1).unwrap());
        let Reserve::Reserved(owner2) = ledger.reserve(&label, &id(2), 4096, 100_000).unwrap()
        else {
            panic!("esperava Reserved");
        };
        assert_eq!(
            ledger.reserve(&label, &id(3), 4096, 100_000).unwrap(),
            Reserve::QuotaExceeded
        );
        assert_eq!(
            ledger.reserve(&label, &id(1), 4096, 100_000).unwrap(),
            Reserve::AlreadyConfirmed
        );
        assert!(ledger.release(owner2).unwrap());
        assert!(matches!(
            ledger.reserve(&label, &id(3), 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
    }

    #[test]
    fn object_cap_is_below_the_list_limit() {
        assert!(MAX_OBJECTS_PER_ACCOUNT < arca_core::s3::MAX_LIST_IDS as u64);
    }

    #[test]
    fn two_ledger_instances_serialize_reservations_with_begin_immediate() {
        let (dir, ledger) = temp_ledger();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        let quota = 3 * 4096;
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for i in 0..4u8 {
            let instance = Ledger::open(&path).unwrap();
            let label = label.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                instance.reserve(&label, &id(i), 4096, quota).unwrap()
            }));
        }
        let outcomes: Vec<Reserve> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        let reserved = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, Reserve::Reserved(_)))
            .count();
        let refused = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, Reserve::QuotaExceeded))
            .count();
        assert_eq!(reserved, 3);
        assert_eq!(refused, 1);
        let (sum, count) = raw_usage(&ledger, &label);
        assert_eq!(sum, i64::try_from(quota).unwrap());
        assert_eq!(count, 3);
    }

    struct HasGate {
        entered: Option<oneshot::Sender<()>>,
        release: oneshot::Receiver<()>,
    }

    struct FakeBlobStore {
        present: Mutex<HashSet<ObjectId>>,
        has_calls: AtomicUsize,
        fail_on_call: AtomicUsize,
        gate: Mutex<Option<HasGate>>,
    }

    impl Default for FakeBlobStore {
        fn default() -> FakeBlobStore {
            FakeBlobStore::new()
        }
    }

    impl FakeBlobStore {
        fn new() -> FakeBlobStore {
            FakeBlobStore {
                present: Mutex::new(HashSet::new()),
                has_calls: AtomicUsize::new(0),
                fail_on_call: AtomicUsize::new(0),
                gate: Mutex::new(None),
            }
        }

        fn mark_present(&self, id: ObjectId) {
            self.present.lock().unwrap().insert(id);
        }

        fn fail_on_call(&self, call: usize) {
            self.fail_on_call.store(call, Ordering::SeqCst);
        }

        fn block_next_has(
            &self,
            release: oneshot::Receiver<()>,
            entered: Option<oneshot::Sender<()>>,
        ) {
            *self.gate.lock().unwrap() = Some(HasGate { entered, release });
        }

        fn has_calls(&self) -> usize {
            self.has_calls.load(Ordering::SeqCst)
        }
    }

    impl BlobStore for FakeBlobStore {
        async fn put(&self, _: &ObjectId, _: &[u8]) -> Result<(), StoreError> {
            Ok(())
        }

        async fn get(&self, _: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(None)
        }

        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            let call = self.has_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.fail_on_call.load(Ordering::SeqCst) == call {
                return Err(StoreError::Unavailable(io::ErrorKind::Other));
            }
            let gate = self.gate.lock().unwrap().take();
            if let Some(gate) = gate {
                if let Some(entered) = gate.entered {
                    let _ = entered.send(());
                }
                let _ = gate.release.await;
            }
            Ok(self.present.lock().unwrap().contains(id))
        }

        async fn list(&self, _: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            Ok(Vec::new())
        }

        async fn delete(&self, _: &ObjectId) -> Result<(), StoreError> {
            Ok(())
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::new(true)
        }
    }

    #[tokio::test]
    async fn reconcile_confirms_pending_objects_that_exist_and_deletes_the_missing_ones() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        let present = id(1);
        let absent = id(2);
        {
            let ledger = Ledger::open(&path).unwrap();
            assert!(matches!(
                ledger.reserve(&label, &present, 4096, 100_000).unwrap(),
                Reserve::Reserved(_)
            ));
            assert!(matches!(
                ledger.reserve(&label, &absent, 4096, 100_000).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        let ledger = Ledger::open(&path).unwrap();
        let fake = FakeBlobStore::new();
        fake.mark_present(present);
        let report = ledger.reconcile(&label, &fake).await.unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 1,
                released: 1
            }
        );
        assert_eq!(
            state(&ledger, &label, &present).as_deref(),
            Some("committed")
        );
        assert_eq!(state(&ledger, &label, &absent), None);
        assert_eq!(usage(&ledger, &label), (4096, 1));
        assert_eq!(fake.has_calls(), 2);
    }

    #[tokio::test]
    async fn reconcile_does_not_touch_committed_rows_and_is_idempotent() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        let committed = id(1);
        let pending = id(2);
        {
            let ledger = Ledger::open(&path).unwrap();
            let Reserve::Reserved(owner) =
                ledger.reserve(&label, &committed, 4096, 100_000).unwrap()
            else {
                panic!("esperava Reserved");
            };
            assert!(ledger.confirm(owner).unwrap());
            assert!(matches!(
                ledger.reserve(&label, &pending, 4096, 100_000).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        let ledger = Ledger::open(&path).unwrap();
        let fake = FakeBlobStore::new();
        fake.mark_present(pending);
        let report = ledger.reconcile(&label, &fake).await.unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 1,
                released: 0
            }
        );
        assert_eq!(fake.has_calls(), 1);
        assert_eq!(
            state(&ledger, &label, &committed).as_deref(),
            Some("committed")
        );
        assert_eq!(
            state(&ledger, &label, &pending).as_deref(),
            Some("committed")
        );
        let report = ledger.reconcile(&label, &fake).await.unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 0,
                released: 0
            }
        );
        assert_eq!(fake.has_calls(), 1);
        assert_eq!(usage(&ledger, &label), (8192, 2));
    }

    #[tokio::test]
    async fn reconcile_fails_closed_when_the_store_errors_and_keeps_pending_rows() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        let object = id(1);
        {
            let ledger = Ledger::open(&path).unwrap();
            assert!(matches!(
                ledger.reserve(&label, &object, 4096, 100_000).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        let ledger = Ledger::open(&path).unwrap();
        let fake = FakeBlobStore::new();
        fake.fail_on_call(1);
        let error = ledger.reconcile(&label, &fake).await.unwrap_err();
        assert_eq!(error, StoreError::Unavailable(io::ErrorKind::Other));
        assert_eq!(state(&ledger, &label, &object).as_deref(), Some("pending"));
        assert_eq!(usage(&ledger, &label), (4096, 1));
        assert_eq!(fake.has_calls(), 1);
    }

    #[tokio::test]
    async fn reconcile_reports_partial_progress_and_retry_finishes() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        {
            let ledger = Ledger::open(&path).unwrap();
            for object in [id(1), id(2)] {
                assert!(matches!(
                    ledger.reserve(&label, &object, 4096, 100_000).unwrap(),
                    Reserve::Reserved(_)
                ));
            }
        }
        let ledger = Ledger::open(&path).unwrap();
        let fake = FakeBlobStore::new();
        fake.mark_present(id(1));
        fake.mark_present(id(2));
        fake.fail_on_call(2);
        let error = ledger.reconcile(&label, &fake).await.unwrap_err();
        assert_eq!(error, StoreError::Unavailable(io::ErrorKind::Other));
        assert_eq!(fake.has_calls(), 2);
        let states: Vec<Option<String>> = [id(1), id(2)]
            .iter()
            .map(|object| state(&ledger, &label, object))
            .collect();
        assert_eq!(
            states
                .iter()
                .filter(|s| s.as_deref() == Some("committed"))
                .count(),
            1
        );
        assert_eq!(
            states
                .iter()
                .filter(|s| s.as_deref() == Some("pending"))
                .count(),
            1
        );
        assert_eq!(usage(&ledger, &label), (8192, 2));

        let report = ledger.reconcile(&label, &fake).await.unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 1,
                released: 0
            }
        );
        assert_eq!(fake.has_calls(), 3);
        assert_eq!(state(&ledger, &label, &id(1)).as_deref(), Some("committed"));
        assert_eq!(state(&ledger, &label, &id(2)).as_deref(), Some("committed"));
        assert_eq!(usage(&ledger, &label), (8192, 2));
    }

    #[tokio::test]
    async fn reconcile_is_refused_after_serving_starts() {
        let (_dir, ledger) = temp_ledger();
        let label = label_a();
        let object = id(1);
        assert!(matches!(
            ledger.reserve(&label, &object, 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        let fake = FakeBlobStore::new();
        fake.mark_present(object);
        let error = ledger.reconcile(&label, &fake).await.unwrap_err();
        assert_eq!(error, StoreError::Unavailable(io::ErrorKind::Other));
        assert_eq!(fake.has_calls(), 0);
        assert_eq!(state(&ledger, &label, &object).as_deref(), Some("pending"));
    }

    #[tokio::test]
    async fn reconcile_of_one_label_does_not_touch_another_labels_pending_row() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let a = label_a();
        let b = label_b();
        let object = id(1);
        {
            let ledger = Ledger::open(&path).unwrap();
            assert!(matches!(
                ledger.reserve(&a, &object, 4096, 4096).unwrap(),
                Reserve::Reserved(_)
            ));
            assert!(matches!(
                ledger.reserve(&b, &object, 4096, 4096).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        let ledger = Ledger::open(&path).unwrap();
        let fake = FakeBlobStore::new();
        fake.mark_present(object);

        let report = ledger.reconcile(&a, &fake).await.unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 1,
                released: 0
            }
        );
        assert_eq!(state(&ledger, &a, &object).as_deref(), Some("committed"));
        assert_eq!(state(&ledger, &b, &object).as_deref(), Some("pending"));
        assert_eq!(usage(&ledger, &a), (4096, 1));
        assert_eq!(usage(&ledger, &b), (4096, 1));
        assert_eq!(fake.has_calls(), 1);

        let report = ledger.reconcile(&b, &fake).await.unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 1,
                released: 0
            }
        );
        assert_eq!(state(&ledger, &b, &object).as_deref(), Some("committed"));
        assert_eq!(fake.has_calls(), 2);
    }

    #[tokio::test]
    async fn reconcile_refuses_serving_operations_and_another_reconcile_while_running() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        let object = id(1);
        {
            let setup = Ledger::open(&path).unwrap();
            assert!(matches!(
                setup.reserve(&label, &object, 4096, 100_000).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        let ledger = Ledger::open(&path).unwrap();
        let fake = Arc::new(FakeBlobStore::new());
        fake.mark_present(object);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (gate_tx, gate_rx) = oneshot::channel();
        fake.block_next_has(gate_rx, Some(entered_tx));
        let ledger_task = ledger.clone();
        let label_task = label.clone();
        let fake_task = Arc::clone(&fake);
        let handle = tokio::spawn(async move {
            let fake_ref: &FakeBlobStore = fake_task.as_ref();
            ledger_task.reconcile(&label_task, fake_ref).await
        });
        entered_rx.await.unwrap();

        assert_eq!(
            ledger.reserve(&label, &object, 4096, 100_000),
            Err(LedgerError::Failed)
        );
        assert_eq!(
            ledger.check(&label, &object, 4096, 100_000),
            Err(LedgerError::Failed)
        );
        let fake_ref: &FakeBlobStore = fake.as_ref();
        assert_eq!(
            ledger.reconcile(&label, fake_ref).await,
            Err(StoreError::Unavailable(io::ErrorKind::Other))
        );
        assert_eq!(fake.has_calls(), 1);

        let _ = gate_tx.send(());
        let report = handle.await.unwrap().unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 1,
                released: 0
            }
        );
        assert_eq!(fake.has_calls(), 1);
        assert_eq!(
            state(&ledger, &label, &object).as_deref(),
            Some("committed")
        );
        assert_eq!(
            ledger.reconcile(&label, fake_ref).await.unwrap(),
            ReconcileReport {
                confirmed: 0,
                released: 0
            }
        );
        assert_eq!(
            ledger.check(&label, &object, 4096, 100_000),
            Ok(Check::AlreadyConfirmed)
        );
        assert_eq!(
            ledger.reserve(&label, &object, 4096, 100_000),
            Ok(Reserve::AlreadyConfirmed)
        );
    }

    #[tokio::test]
    async fn reconcile_cancelled_while_checking_can_run_again() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        let object = id(1);
        {
            let setup = Ledger::open(&path).unwrap();
            assert!(matches!(
                setup.reserve(&label, &object, 4096, 100_000).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        let ledger = Ledger::open(&path).unwrap();
        let fake = FakeBlobStore::new();
        fake.mark_present(object);
        let (_gate_tx, gate_rx) = oneshot::channel();
        fake.block_next_has(gate_rx, None);
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(25),
            ledger.reconcile(&label, &fake),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "reconcile deveria ficar suspenso no has"
        );
        let report = ledger.reconcile(&label, &fake).await.unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 1,
                released: 0
            }
        );
        assert_eq!(
            state(&ledger, &label, &object).as_deref(),
            Some("committed")
        );
    }

    #[tokio::test]
    async fn reconcile_stopped_by_concurrent_purge_returns_empty_for_confirm_and_release() {
        for present in [true, false] {
            let dir = TempDir::new();
            let path = dir.path().join("ledger.sqlite");
            let label = label_a();
            let object = id(1);
            {
                let setup = Ledger::open(&path).unwrap();
                assert!(matches!(
                    setup.reserve(&label, &object, 4096, 100_000).unwrap(),
                    Reserve::Reserved(_)
                ));
            }
            let ledger = Ledger::open(&path).unwrap();
            let fake = Arc::new(FakeBlobStore::new());
            if present {
                fake.mark_present(object);
            }
            let (gate_tx, gate_rx) = oneshot::channel();
            let (entered_tx, entered_rx) = oneshot::channel();
            fake.block_next_has(gate_rx, Some(entered_tx));
            let ledger_task = ledger.clone();
            let label_task = label.clone();
            let fake_task = Arc::clone(&fake);
            let handle = tokio::spawn(async move {
                let fake_ref: &FakeBlobStore = fake_task.as_ref();
                ledger_task.reconcile(&label_task, fake_ref).await
            });
            entered_rx.await.unwrap();
            ledger.mark_purging(&label).unwrap();
            ledger.purge_account(&label).unwrap();
            let _ = gate_tx.send(());
            let report = handle.await.unwrap().unwrap();
            assert_eq!(report, ReconcileReport::default(), "present={present}");
            assert_eq!(
                ledger.tombstone_state(&label).unwrap(),
                Some(Tombstone::Purged)
            );
        }
    }

    #[test]
    fn pending_labels_lists_each_account_with_pending_rows_once() {
        let (_dir, ledger) = temp_ledger();
        let a = AccountLabel::parse(&format!("acct-{}/", "a".repeat(64))).unwrap();
        let b = AccountLabel::parse(&format!("acct-{}/", "b".repeat(64))).unwrap();
        let committed_only = AccountLabel::parse(&format!("acct-{}/", "c".repeat(64))).unwrap();
        // b entra primeiro; a tem duas linhas pending: pega DISTINCT e ORDER BY.
        assert!(matches!(
            ledger.reserve(&b, &id(1), 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        assert!(matches!(
            ledger.reserve(&a, &id(1), 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        assert!(matches!(
            ledger.reserve(&a, &id(2), 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        let Reserve::Reserved(owner) = ledger
            .reserve(&committed_only, &id(1), 4096, 100_000)
            .unwrap()
        else {
            panic!("esperava Reserved");
        };
        assert!(ledger.confirm(owner).unwrap());
        assert_eq!(ledger.pending_labels().unwrap(), vec![a, b]);
    }

    #[test]
    fn reopen_keeps_committed_rows_and_pending_rows_for_reconcile() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        {
            let ledger = Ledger::open(&path).unwrap();
            let Reserve::Reserved(owner) = ledger.reserve(&label, &id(1), 4096, 8192).unwrap()
            else {
                panic!("esperava Reserved");
            };
            assert!(ledger.confirm(owner).unwrap());
            assert!(matches!(
                ledger.reserve(&label, &id(2), 4096, 8192).unwrap(),
                Reserve::Reserved(_)
            ));
        }
        let reopened = Ledger::open(&path).unwrap();
        assert_eq!(
            reopened.reserve(&label, &id(1), 4096, 8192).unwrap(),
            Reserve::AlreadyConfirmed
        );
        assert_eq!(
            reopened.reserve(&label, &id(2), 4096, 8192).unwrap(),
            Reserve::InFlight
        );
        assert_eq!(
            reopened.reserve(&label, &id(3), 4096, 8192).unwrap(),
            Reserve::QuotaExceeded
        );
    }

    #[test]
    fn busy_reservation_is_a_technical_error_without_writing() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let ledger = Ledger::open(&path).unwrap();
        ledger.set_busy_timeout_for_test(25);
        let label = label_a();
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert_eq!(
            ledger.reserve(&label, &id(1), 4096, 100_000),
            Err(LedgerError::Failed)
        );
        other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(usage(&ledger, &label), (0, 0));
        assert!(matches!(
            ledger.reserve(&label, &id(1), 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
    }

    #[test]
    fn same_object_id_is_independent_per_account_label() {
        let (_dir, ledger) = temp_ledger();
        let a = label_a();
        let b = label_b();
        let object = id(1);
        assert!(matches!(
            ledger.reserve(&a, &object, 4096, 4096).unwrap(),
            Reserve::Reserved(_)
        ));
        assert!(matches!(
            ledger.reserve(&b, &object, 4096, 4096).unwrap(),
            Reserve::Reserved(_)
        ));
        assert_eq!(state(&ledger, &a, &object).as_deref(), Some("pending"));
        assert_eq!(state(&ledger, &b, &object).as_deref(), Some("pending"));
        assert_eq!(usage(&ledger, &a), (4096, 1));
        assert_eq!(usage(&ledger, &b), (4096, 1));
    }

    #[test]
    fn ledger_labels_are_independent_in_the_same_database() {
        let (_dir, ledger) = temp_ledger();
        let a = label_a();
        let b = label_b();
        assert!(matches!(
            ledger.reserve(&a, &id(1), 4096, 4096).unwrap(),
            Reserve::Reserved(_)
        ));
        assert_eq!(
            ledger.reserve(&a, &id(2), 4096, 4096).unwrap(),
            Reserve::QuotaExceeded
        );
        assert!(matches!(
            ledger.reserve(&b, &id(2), 4096, 4096).unwrap(),
            Reserve::Reserved(_)
        ));
        assert_eq!(usage(&ledger, &a), (4096, 1));
        assert_eq!(usage(&ledger, &b), (4096, 1));
    }

    #[test]
    fn open_existing_refuses_missing_path_without_creating_the_file() {
        let dir = TempDir::new();
        let path = dir.path().join("missing.sqlite");
        assert_eq!(
            Ledger::open_existing(&path).err(),
            Some(LedgerError::Failed)
        );
        assert!(!path.exists());
        drop(Ledger::open(&path).unwrap());
        assert!(Ledger::open_existing(&path).is_ok());
    }

    #[test]
    fn open_existing_refuses_an_uninitialized_file_without_initializing_it() {
        let dir = TempDir::new();
        let path = dir.path().join("vazio.sqlite");
        std::fs::File::create(&path).unwrap();
        assert_eq!(
            Ledger::open_existing(&path).err(),
            Some(LedgerError::UnsupportedSchema)
        );
        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", (), |row| row.get(0))
            .unwrap();
        assert_eq!(version, 0);
    }

    #[test]
    fn purge_account_removes_only_target_rows_and_is_idempotent() {
        let (dir, ledger) = temp_ledger();
        let path = dir.path().join("ledger.sqlite");
        let a = label_a();
        let b = label_b();
        let Reserve::Reserved(owner_a1) = ledger.reserve(&a, &id(1), 4096, 100_000).unwrap() else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner_a1).unwrap();
        assert!(matches!(
            ledger.reserve(&a, &id(2), 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        let Reserve::Reserved(owner_b) = ledger.reserve(&b, &id(3), 4096, 100_000).unwrap() else {
            panic!("esperava reserva nova");
        };
        ledger.confirm(owner_b).unwrap();
        assert_eq!(usage(&ledger, &a), (8192, 2));
        assert_eq!(usage(&ledger, &b), (4096, 1));

        assert_eq!(ledger.purge_account(&a).unwrap(), 2);
        assert_eq!(usage(&ledger, &a), (0, 0));
        assert_eq!(state(&ledger, &a, &id(1)), None);
        assert_eq!(state(&ledger, &a, &id(2)), None);
        assert_eq!(usage(&ledger, &b), (4096, 1));
        assert_eq!(state(&ledger, &b, &id(3)).as_deref(), Some("committed"));
        assert_eq!(ledger.purge_account(&a).unwrap(), 0);

        let reopened = Ledger::open(&path).unwrap();
        assert_eq!(usage(&reopened, &a), (0, 0));
        assert_eq!(usage(&reopened, &b), (4096, 1));
        assert_eq!(
            reopened.tombstone_state(&a).unwrap(),
            Some(Tombstone::Purged)
        );
    }

    const V1_DDL: &str = "CREATE TABLE objects (
        account_label TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('blob', 'manifest')),
        hash BLOB NOT NULL CHECK (length(hash) = 32),
        cost_bytes INTEGER NOT NULL CHECK (cost_bytes > 0),
        state TEXT NOT NULL CHECK (state IN ('pending', 'committed')),
        owner BLOB NOT NULL UNIQUE CHECK (length(owner) = 16),
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        PRIMARY KEY (account_label, kind, hash)
    )";

    fn write_v1_ledger(path: &Path, label: &AccountLabel) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(V1_DDL).unwrap();
        conn.execute(
            "INSERT INTO objects (account_label, kind, hash, cost_bytes, state, owner, created_at)
             VALUES (?1, 'blob', ?2, 4096, 'committed', ?3, 1)",
            params![
                label.as_str(),
                ObjectId::of(ObjectKind::Blob, b"v1").hash.as_slice(),
                &[7u8; 16][..]
            ],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
    }

    #[test]
    fn fresh_ledger_is_schema_v2_and_has_tombstones_table() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        drop(Ledger::open(&path).unwrap());
        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", (), |row| row.get(0))
            .unwrap();
        assert_eq!(version, 2);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM tombstones", (), |row| row.get(0))
            .unwrap_or(-1);
        assert_eq!(count, 0);
        let mut stmt = conn.prepare("PRAGMA table_info(tombstones)").unwrap();
        let columns: HashSet<String> = stmt
            .query_map((), |row| row.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let expected: HashSet<String> = ["account_label", "state"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(columns, expected);
        let label = label_a();
        let invalid = conn.execute(
            "INSERT INTO tombstones (account_label, state) VALUES (?1, 'outro')",
            params![label.as_str()],
        );
        assert!(invalid.is_err(), "estado inválido deveria ser recusado");
        let null_label = conn.execute(
            "INSERT INTO tombstones (account_label, state) VALUES (NULL, 'purging')",
            (),
        );
        assert!(
            null_label.is_err(),
            "account_label NULL deveria ser recusado"
        );
        assert!(conn
            .execute(
                "INSERT INTO tombstones (account_label, state) VALUES (?1, 'purging')",
                params![label.as_str()],
            )
            .is_ok());
        assert!(conn
            .execute(
                "INSERT INTO tombstones (account_label, state) VALUES (?1, 'purging')",
                params![label.as_str()],
            )
            .is_err());
    }

    #[test]
    fn open_migrates_v1_ledger_to_v2_preserving_objects() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        write_v1_ledger(&path, &label);
        let ledger = Ledger::open(&path).expect("v1 deve migrar");
        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", (), |row| row.get(0))
            .unwrap();
        assert_eq!(version, 2);
        assert_eq!(usage(&ledger, &label), (4096, 1));
        assert_eq!(
            state(&ledger, &label, &ObjectId::of(ObjectKind::Blob, b"v1")).as_deref(),
            Some("committed")
        );
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM tombstones", (), |row| row.get(0))
            .unwrap_or(-1);
        assert_eq!(count, 0);
        assert!(matches!(
            ledger.reserve(&label, &id(9), 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        ledger.mark_purging(&label).unwrap();
        assert_eq!(
            ledger.tombstone_state(&label).unwrap(),
            Some(Tombstone::Purging)
        );
    }

    #[test]
    fn open_existing_refuses_v1_ledger_without_migrating() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let label = label_a();
        write_v1_ledger(&path, &label);
        let outcome = Ledger::open_existing(&path);
        assert!(matches!(outcome, Err(LedgerError::UnsupportedSchema)));
        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", (), |row| row.get(0))
            .unwrap();
        assert_eq!(version, 1);
    }

    #[test]
    fn tombstone_mark_is_insert_only_and_purged_is_never_downgraded() {
        let (_dir, ledger) = temp_ledger();
        let a = label_a();
        let b = label_b();
        assert_eq!(ledger.tombstone_state(&a).unwrap(), None);
        ledger.mark_purging(&a).unwrap();
        assert_eq!(
            ledger.tombstone_state(&a).unwrap(),
            Some(Tombstone::Purging)
        );
        ledger.mark_purging(&a).unwrap();
        assert_eq!(
            ledger.tombstone_state(&a).unwrap(),
            Some(Tombstone::Purging)
        );
        ledger.purge_account(&a).unwrap();
        assert_eq!(ledger.tombstone_state(&a).unwrap(), Some(Tombstone::Purged));
        ledger.mark_purging(&a).unwrap();
        assert_eq!(ledger.tombstone_state(&a).unwrap(), Some(Tombstone::Purged));
        assert_eq!(ledger.tombstone_state(&b).unwrap(), None);
    }

    #[test]
    fn check_and_reserve_refuse_tombstoned_account_before_id_state() {
        let (_dir, ledger) = temp_ledger();
        let a = label_a();
        let b = label_b();
        let committed = id(1);
        let pending = id(2);
        let fresh = id(3);
        let Reserve::Reserved(owner) = ledger.reserve(&a, &committed, 4096, 100_000).unwrap()
        else {
            panic!("esperava reserva");
        };
        ledger.confirm(owner).unwrap();
        assert!(matches!(
            ledger.reserve(&a, &pending, 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        ledger.mark_purging(&a).unwrap();
        for object in [&committed, &pending, &fresh] {
            assert_eq!(
                ledger.check(&a, object, 4096, 100_000).unwrap(),
                Check::Gone
            );
            assert_eq!(
                ledger.reserve(&a, object, 4096, 100_000).unwrap(),
                Reserve::Gone
            );
        }
        assert_eq!(
            ledger.check(&a, &fresh, 4096, 0).unwrap(),
            Check::Gone,
            "tombstone vence a cota zero"
        );
        // Conta B continua normal; a conta tumbada não ganhou linha nova.
        assert_eq!(
            ledger.check(&b, &fresh, 4096, 100_000).unwrap(),
            Check::Admit
        );
        assert!(matches!(
            ledger.reserve(&b, &fresh, 4096, 100_000).unwrap(),
            Reserve::Reserved(_)
        ));
        assert_eq!(ledger.usage_for_test(&a).unwrap(), (8192, 2));
    }

    #[test]
    fn begin_purge_lock_open_failure_leaves_no_tombstone() {
        let (dir, ledger) = temp_ledger();
        let a = label_a();
        let lock_path = ledger.lock_path(&a);
        std::fs::create_dir(&lock_path).unwrap();
        let outcome = ledger.begin_purge(&a);
        assert!(matches!(outcome, Err(LedgerError::LockFailed)));
        assert_eq!(ledger.tombstone_state(&a).unwrap(), None);
        std::fs::remove_dir(&lock_path).unwrap();
        let guard = ledger.begin_purge(&a).unwrap();
        drop(guard);
        assert_eq!(
            ledger.tombstone_state(&a).unwrap(),
            Some(Tombstone::Purging)
        );
        drop(dir);
    }

    #[cfg(unix)]
    #[test]
    fn lock_path_symlink_is_refused_without_tombstone() {
        let (dir, ledger) = temp_ledger();
        let a = label_a();
        let target = dir.path().join("target");
        std::fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, ledger.lock_path(&a)).unwrap();
        assert!(matches!(
            ledger.try_lock_shared(&a),
            Err(LedgerError::LockFailed)
        ));
        assert!(matches!(
            ledger.begin_purge(&a),
            Err(LedgerError::LockFailed)
        ));
        assert_eq!(ledger.tombstone_state(&a).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn begin_purge_marks_purging_before_waiting_for_shared_lock() {
        let (_dir, ledger) = temp_ledger();
        let a = label_a();
        let shared = ledger
            .try_lock_shared(&a)
            .unwrap()
            .expect("lock compartilhado livre");
        let other = ledger.clone();
        let label = a.clone();
        let handle = thread::spawn(move || {
            let guard = other.begin_purge(&label)?;
            drop(guard);
            Ok::<(), LedgerError>(())
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            if ledger.tombstone_state(&a).unwrap() == Some(Tombstone::Purging) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "begin_purge não gravou purging antes de esperar o lock"
            );
            thread::sleep(Duration::from_millis(5));
        }
        // O purge está bloqueado esperando o lock compartilhado, então ainda não terminou.
        assert!(!handle.is_finished());
        drop(shared);
        handle.join().unwrap().unwrap();
        assert_eq!(
            ledger.tombstone_state(&a).unwrap(),
            Some(Tombstone::Purging)
        );
    }

    #[cfg(unix)]
    #[test]
    fn lock_path_is_canonical_for_symlink_relative_and_mode_0660() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let real = Ledger::open(&path).unwrap();
        let a = label_a();
        let shared = real
            .try_lock_shared(&a)
            .unwrap()
            .expect("lock compartilhado livre");
        let lock_path = real.lock_path(&a);
        let meta = std::fs::metadata(&lock_path).ok();
        assert_eq!(
            meta.as_ref().map(|m| m.permissions().mode() & 0o777),
            Some(0o660),
            "arquivo novo do lock deve nascer 0660"
        );

        let outro = TempDir::new();
        let link = outro.path().join("alias.sqlite");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let by_link = Ledger::open(&link).unwrap();
        assert_eq!(by_link.lock_path(&a), lock_path);
        let exclusive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(by_link.lock_path(&a))
            .unwrap();
        assert!(matches!(
            exclusive.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));

        let relative = relative_from_cwd(&path);
        let by_relative = Ledger::open(&relative).unwrap();
        assert_eq!(by_relative.lock_path(&a), lock_path);
        let exclusive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(by_relative.lock_path(&a))
            .unwrap();
        assert!(matches!(
            exclusive.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));

        // Permissão de um arquivo de lock já existente é preservada (não força 0660 de novo).
        let b = label_b();
        let existing = real.lock_path(&b);
        std::fs::write(&existing, b"").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _shared_b = real.try_lock_shared(&b).unwrap().expect("lock de B livre");
        let mode_b = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_b, 0o600);
        drop(shared);
    }

    #[cfg(unix)]
    fn relative_from_cwd(path: &Path) -> PathBuf {
        let cwd = std::env::current_dir().unwrap();
        let absolute = std::fs::canonicalize(path).unwrap();
        let cwd_parts: Vec<_> = cwd.components().collect();
        let path_parts: Vec<_> = absolute.components().collect();
        let common = cwd_parts
            .iter()
            .zip(path_parts.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let mut relative = PathBuf::new();
        for _ in common..cwd_parts.len() {
            relative.push("..");
        }
        for part in &path_parts[common..] {
            relative.push(part.as_os_str());
        }
        relative
    }

    #[tokio::test]
    async fn pending_labels_and_reconcile_skip_tombstoned_accounts() {
        let dir = TempDir::new();
        let path = dir.path().join("ledger.sqlite");
        let a = label_a();
        let b = label_b();
        let pending_a = id(1);
        let pending_b = id(2);
        {
            let ledger = Ledger::open(&path).unwrap();
            assert!(matches!(
                ledger.reserve(&a, &pending_a, 4096, 100_000).unwrap(),
                Reserve::Reserved(_)
            ));
            assert!(matches!(
                ledger.reserve(&b, &pending_b, 4096, 100_000).unwrap(),
                Reserve::Reserved(_)
            ));
            ledger.mark_purging(&a).unwrap();
        }
        // Reabre para voltar à fase de subida (reserve/check já põem o ledger em Serving).
        let ledger = Ledger::open(&path).unwrap();
        assert_eq!(ledger.pending_labels().unwrap(), vec![b.clone()]);

        let store = FakeBlobStore::default();
        store.mark_present(pending_a);
        store.mark_present(pending_b);
        let report = ledger.reconcile(&a, &store).await.unwrap();
        assert_eq!(report, ReconcileReport::default());
        assert_eq!(
            store.has_calls(),
            0,
            "reconcile de conta tumbada não lê o store"
        );
        assert_eq!(usage(&ledger, &a), (4096, 1));
        assert_eq!(state(&ledger, &a, &pending_a).as_deref(), Some("pending"));
        let report = ledger.reconcile(&b, &store).await.unwrap();
        assert_eq!(
            report,
            ReconcileReport {
                confirmed: 1,
                released: 0,
            }
        );
        assert_eq!(state(&ledger, &b, &pending_b).as_deref(), Some("committed"));
        assert_eq!(state(&ledger, &a, &pending_a).as_deref(), Some("pending"));
    }
}
