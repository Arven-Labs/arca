//! Núcleo local: junta cripto, manifest e `BlobStore` para **guardar o Vault e restaurá-lo
//! do zero** (`SPEC-TECNICA.md` §6, "Envio" e "Recebimento", sem a parte de rede). Sync entre
//! dispositivos, junção de pontas e regra de conflito são da Fase 2.

mod verify;
pub use verify::{RestoreCheck, VerifyMode, VerifyReport};

use crate::apply::{
    commit, finish, is_reserved_name, is_temp_name, lock_roots, missing_dirs, name_of, plan,
    remove_created_dir, stage, undo_all, undo_all_with, Item, Kind, Planned, Undo,
};
use crate::crypto::{open, seal, EpochKeys, VaultKey};
use crate::dirfd::{create_root_dir, Folder, FolderLock, OpenError};
use crate::disk::create_private_dir;
use crate::envelope::Header;
use crate::error::Error;
use crate::foreign::ForeignAcks;
use crate::heads::{equivalent_merges, tips_ref, Head};
use crate::journal::{recover_all, remove_orphan_temporaries, ApplyGroup, Journal, Phase};
use crate::kept::{self, KeptOriginal};
use crate::losers::{self, ClearReport, LoserCopy};
use crate::manifest::{
    conflict_copy_base, ensure_file_count, validate_device, validate_path, Class, FileEntry,
    Hash32, Manifest,
};
use crate::merge::{common_ancestor_arc, fit_copy_name, merge_files, reachable, Conflict, Side};
use crate::object::{ObjectId, ObjectKind};
use crate::replicate::{
    replicate_limited, replicate_partial, Budget, Origin, ReplicateReport, SourcePolicy, StartAt,
    Verdict, MAX_PULL_BYTES, MAX_PULL_OBJECTS, MAX_PUSH_BYTES,
};
use crate::scan::{scan_class_with, Candidate, ScanFilter, Skipped, MAX_FILE_BYTES};
use crate::seen::{OldSeen, RejectedCache, Seen, MAX_OLD, MAX_REJECTED, MAX_SEEN};
use crate::server::MAX_BATCH_IDS;
use crate::state::{descends, satisfied, DeviceState};
use crate::store::{verified_get, BlobStore, StoreError};
use crate::FORMAT_VERSION;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

/// Teto da soma dos `size` das entradas que a primeira tentativa do `begin_epoch` recifra (as de
/// classes sem pasta neste dispositivo). O formato não limita tamanho nenhum: quem limita cada
/// arquivo é o `scan` (`MAX_FILE_BYTES`, `scan.rs:14`), ao ler a pasta, e o `Manifest::validate`
/// não olha o `size` (só a contagem, `MAX_FILES`). O teto por arquivo dos carried (`verify_carried`)
/// é, portanto, uma restrição **nova**, e este total também: o dobro de `MAX_FILE_BYTES`, valor de
/// partida (hipótese a medir, junto do desempenho com Vault grande).
const MAX_CARRIED_BYTES: u64 = 2 * MAX_FILE_BYTES;

/// Pasta de origem/destino de cada classe. Classe sem pasta está **desligada**: não é lida no
/// snapshot (as entradas da ponta são mantidas como estão) nem aplicada na restauração.
///
/// As pastas das classes ligadas não podem se sobrepor (iguais, ou uma dentro da outra) nem
/// conter um componente `..`: `snapshot`, `snapshot_allowing_empty`, `begin_epoch`, `apply` e
/// `restore` recusam com `EngineError::OverlappingRoots` ou `EngineError::ParentDirInRoot` antes
/// de tocar o disco. A checagem só olha os caminhos como vieram: dois caminhos diferentes que
/// levam à mesma pasta por symlink, ou um relativo contra um absoluto, **não** são pegos.
///
/// Ficam sem a validação, de propósito, `recover`, `list_kept` e `clear_kept`, que lidam com o
/// que um `apply` interrompido deixou, e `merge_with_losers` e as operações de perdedores, que só
/// gravam em `dir`, fora das pastas de classe. Isso **não** quer dizer que funcionem com
/// qualquer configuração:
/// - `recover` com pastas **iguais** tira a repetição antes de recuperar (P-46 a; sem isso um
///   `apply` de uma raiz só dava `CorruptJournal` com `apply_id`, e sem `apply_id` recuperava a
///   mesma raiz duas vezes, medido no CI). Com pastas aninhadas, **não verificado**:
///   `recover_with` não foi lido contra um diário cujas entradas caem na subpasta de outra raiz.
/// - `list_kept` com pastas aninhadas **ou iguais** (caminhos sem `..` e sem misturar relativo
///   com absoluto: a comparação é lexical, e "mais funda" é contagem de componentes) lista cada
///   `.arca-kept-*` uma vez (P-46 b),
///   com a classe da pasta mais funda que o contém (`secret` dentro de `vault` continua
///   `secret`); em pastas iguais, a de menor ordem (vault, config, secret). `list_kept_too_deep`
///   tira a repetição de pastas **iguais** (`sort` e `dedup` em `kept::list_too_deep`); com
///   pastas aninhadas, **não verificado** (a varredura da de fora desce na de dentro contando a
///   profundidade a partir da de fora).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roots {
    pub vault: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub secret: Option<PathBuf>,
}

impl Roots {
    /// As classes ligadas e suas pastas, em ordem fixa.
    fn enabled(&self) -> Vec<(Class, &Path)> {
        [
            (Class::Vault, &self.vault),
            (Class::Config, &self.config),
            (Class::Secret, &self.secret),
        ]
        .into_iter()
        .filter_map(|(class, root)| root.as_deref().map(|r| (class, r)))
        .collect()
    }

    /// A pasta da classe, se ela está ligada.
    fn root_of(&self, class: Class) -> Option<&Path> {
        self.enabled()
            .into_iter()
            .find(|(c, _)| *c == class)
            .map(|(_, root)| root)
    }

    fn is_enabled(&self, class: Class) -> bool {
        self.enabled().iter().any(|(c, _)| *c == class)
    }

    /// Recusa a configuração de pastas que não dá para comparar ou que se sobrepõe, só pelo
    /// caminho (nada de disco): primeiro um componente `..` na pasta de uma classe **ligada**
    /// (`ParentDirInRoot`, a classe de menor ordem), depois duas classes ligadas cujas pastas são
    /// iguais ou uma contém a outra (`OverlappingRoots`). Classe desligada não conta. Quem lê ou
    /// grava pastas de classe chama isto antes de qualquer acesso a disco, à rede ou à trava do
    /// estado.
    ///
    /// Compara os componentes do caminho (`Path::starts_with`), não o texto: `/a/vault` não
    /// contém `/a/vault2`, e uma barra no fim não muda nada. O `..` é recusado porque a
    /// comparação por componentes o trataria como um nome qualquer (como `check_conflicts_dir`,
    /// que também o recusa). **Limite conhecido:** só compara os caminhos como vieram. Dois
    /// caminhos diferentes que levam à mesma pasta por symlink, ou um relativo contra um
    /// absoluto, não são pegos.
    fn check_disjoint(&self) -> Result<(), EngineError> {
        use std::path::Component;
        let enabled = self.enabled();
        if let Some((class, _)) = enabled
            .iter()
            .find(|(_, root)| root.components().any(|c| c == Component::ParentDir))
        {
            return Err(EngineError::ParentDirInRoot { class: *class });
        }
        for (i, (first, a)) in enabled.iter().enumerate() {
            for (second, b) in &enabled[i + 1..] {
                if a.starts_with(b) || b.starts_with(a) {
                    return Err(EngineError::OverlappingRoots {
                        first: *first,
                        second: *second,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Erros do núcleo local. Nunca carregam caminho, nome de arquivo nem bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
    /// Objeto ilegível ou inválido (formato, tag, época, manifest fora das regras).
    #[error("invalid object: {0}")]
    Object(#[from] Error),
    /// Mais de uma ponta, ou algum manifest ilegível: construir em cima seria criar uma
    /// divergência silenciosa. Várias pontas se juntam com `Engine::merge`; ilegíveis
    /// continuam bloqueando (P-14).
    #[error(
        "storage has {tips} tips and {rejected} unreadable manifests; refusing to build on it \
         (join tips with merge)"
    )]
    Diverged { tips: usize, rejected: usize },
    /// Existe manifest de uma época mais nova que a das chaves deste dispositivo: ele precisa
    /// da chave nova (re-parear, ADR 0006) e não deve construir sobre uma época velha.
    #[error("storage has a newer key epoch ({found}) than this device's keys ({have})")]
    NeedsNewKey { have: u32, found: u32 },
    /// O nome da cópia `.conflito-*` não cabe num caminho válido (P-26): nada foi gravado.
    #[error("conflict copy name does not fit in a valid path")]
    ConflictCopyName,
    /// Um arquivo que o `apply` mudaria já difere do estado de origem no disco (edição local
    /// ainda sem snapshot), ou o caminho passa por um symlink: nada foi escrito nem apagado.
    /// No `restore`: um nome a restaurar apareceu na pasta depois da conferência de vazia (ou o
    /// disco iguala dois nomes do manifest); o que a restauração tinha gravado é desfeito.
    #[error("the folder has local changes in files the apply would touch; take a snapshot first")]
    LocalChanges,
    /// A pasta de conflitos não é segura: está dentro de uma pasta de classe ligada, tem `..`
    /// no caminho, ou ela (ou a pasta da classe nela) é um symlink. Um segredo perdedor ao lado
    /// dos logins vivos poderia ser lido como outro login.
    #[error("the conflicts folder must be a real folder outside every enabled class folder")]
    UnsafeConflictsDir,
    /// As pastas de duas classes ligadas se sobrepõem (iguais, ou uma dentro da outra): o mesmo
    /// arquivo seria lido ou gravado em duas classes. Nada foi lido, gravado nem criado. `first` e
    /// `second` seguem a ordem das classes (`Vault < Config < Secret`), não a de quem contém quem.
    /// Não carrega caminho.
    #[error("the folders of classes {first:?} and {second:?} overlap; use separate folders")]
    OverlappingRoots { first: Class, second: Class },
    /// A pasta de uma classe ligada tem um componente `..`: comparar caminhos como vieram deixaria
    /// passar uma sobreposição (`/r/w/../v/s` contra `/r/v`) e acusaria outra que não existe
    /// (`/r/v/../s` contra `/r/v`). Nada foi lido, gravado nem criado. `class` é a de menor ordem
    /// (`Vault < Config < Secret`) com `..`. Não carrega caminho.
    #[error("the folder of class {class:?} must not contain `..`; use a plain path")]
    ParentDirInRoot { class: Class },
    /// O armazenamento não continua a história que este dispositivo já aceitou (voltou no
    /// tempo, foi trocado ou esvaziado): nada foi escrito. Para trocar de armazenamento de
    /// propósito, apague o arquivo de estado.
    #[error("the storage does not continue the history this device already accepted")]
    Rollback,
    /// O snapshot deixaria uma classe ligada sem nenhuma entrada, tendo `had` na ponta: uma
    /// pasta recriada vazia propagaria a remoção de tudo aos outros dispositivos. Nenhum
    /// manifest foi gravado, e nenhum blob se a recusa veio da 1ª passada de leitura (a causa
    /// comum); se um arquivo sumiu durante o envio, blobs já enviados ficam órfãos. Para esvaziar
    /// de propósito, use `Engine::snapshot_allowing_empty`.
    #[error("the snapshot would leave class {class:?} empty ({had} entries on the tip)")]
    ClassEmptied { class: Class, had: usize },
    /// Só na **primeira** tentativa de `Engine::begin_epoch`: a ponta da época atual lista
    /// entradas de uma classe sem pasta neste dispositivo (`class` é a primeira, na ordem do
    /// manifest), que a rotação levaria para a época nova, e essa ponta não é o manifest que o
    /// dispositivo aceitou: ou não há estado (`with_state`) para dizer qual foi, ou ela é outra
    /// (um `pull` ainda não aplicado). Recifrar o que um manifest ainda não aceito lista deixaria
    /// uma entrada forjada atravessar a rotação. Nada foi gravado. Remédio: sincronizar (um ciclo
    /// de `snapshot`, `merge` ou `apply` até a ponta ser a aceita) e tentar de novo. Não carrega
    /// caminho nem conteúdo.
    #[error(
        "the tip lists entries of class {class:?} that this device has no folder for, and it is \
         not the manifest this device accepted; sync first"
    )]
    HeadNotAccepted { class: Class },
    /// O arquivo de estado local existe mas não é válido. Nunca vale como "sem estado".
    #[error("the device state file is corrupt")]
    CorruptState,
    /// A operação precisa guardar uma decisão ao lado do estado local (ADR 0018) e o `Engine`
    /// não tem `with_state`: não há onde gravá-la.
    #[error("no device state file is configured; this operation needs one")]
    NoState,
    /// Uma entrada do manifest tem nome de temporário da arca (`.arca-new-*`, `.arca-old-*`,
    /// `.tmp-*`): o `apply` recusa em vez de colidir com os próprios arquivos de trabalho.
    #[error("a manifest entry uses a name reserved for temporary files")]
    ReservedName,
    /// O `apply` falhou e, ao desfazer, o original não pôde voltar (a pessoa recriou ou editou
    /// o arquivo no meio-tempo, ou a pasta não deixa): ele **ficou ao lado** como
    /// `.arca-kept-<hash>` (ou `.arca-old-<n>`, se não deu para renomear), e nada foi
    /// sobrescrito.
    #[error(
        "the apply failed and a previous version could not be put back; it was kept beside it"
    )]
    OriginalKept,
    /// Há um diário de `apply` numa pasta de classe: um `apply` anterior foi interrompido no
    /// meio da troca de arquivos, ou terminou a troca mas não conseguiu apagar um original de
    /// lado (`.arca-old-<n>`, P-44) e deixou o diário `committed` para o `recover` terminar
    /// (se o `recover` também não conseguir apagá-lo, devolve `CleanupBlocked`; se nem a pasta de
    /// um destino abre, `FolderBlocked`; se a varredura de `.tmp-<16 hex>` falha, `Io`: nos três
    /// casos o diário fica e o `apply` seguinte volta a dar `Interrupted`).
    /// Nada foi lido nem escrito; chame `Engine::recover` antes.
    #[error("an interrupted apply left a journal; run recover first")]
    Interrupted,
    /// O diário de `apply` existe mas não é válido (ilegível, grande demais, versão desconhecida,
    /// caminho que sai da raiz, link no lugar, de outro dono ou legível por grupo ou outros em
    /// Unix: a arca sempre grava o diário `0600`, então um diário assim não foi gravado por ela).
    /// A recuperação não tocou em nada. Um `apply` interrompido que rodou como outro usuário (por
    /// exemplo `sudo`) cai aqui: a pessoa apaga o diário à mão depois de conferir a pasta.
    #[error("the apply journal is corrupt")]
    CorruptJournal,
    /// O `apply` interrompido tinha mais pastas do que as de `Engine::recover`, e nenhuma das
    /// que aparecem tem o marcador `committed`: a que falta pode tê-lo, então voltar só as
    /// visíveis deixaria o conjunto meio voltado. Nada foi tocado; ligue as classes que faltam
    /// (as pastas do `apply` interrompido) e chame `recover` de novo.
    #[error("the interrupted apply has journals in folders that were not given to recover")]
    IncompleteApply,
    /// Outra operação (deste ou de outro processo) está usando uma das pastas ou o estado do
    /// dispositivo: um `apply` ou `recover` na pasta (P-33 item 7), ou um `snapshot`, `merge` ou
    /// `apply` com o mesmo arquivo de estado (P-31 item 4). Nada foi lido nem escrito; tente de
    /// novo depois.
    #[error("another operation is using the folders or the device state; try again later")]
    Busy,
    /// O diário deste `apply` passaria de `MAX_JOURNAL_BYTES` (P-33 item 8): arquivos demais, ou
    /// caminhos muito longos. Nada foi tocado e nenhum diário foi gravado.
    #[error("the apply touches too many files to journal; nothing was changed")]
    JournalTooLarge,
    /// A operação (`snapshot` que cria manifest, `merge` ou `apply`) **valeu**, mas o estado do
    /// dispositivo (o último manifest aceito) não pôde ser gravado (P-31 item 3). O resultado
    /// (`id`, `conflicts`, `Applied`) se perde, mas refazer é seguro: o `snapshot` vira
    /// `Unchanged`, o `apply` conta tudo como `unchanged` e o `merge` vira `Nothing`. Só a
    /// proteção contra rollback fica um passo atrás, até uma gravação dar certo.
    #[error(
        "the operation took effect, but the device state could not be saved; repeating it is safe"
    )]
    StateNotSaved,
    /// A restauração só escreve em pasta inexistente ou vazia.
    #[error("restore target is not empty")]
    TargetNotEmpty,
    /// O texto claro não tem o tamanho ou o SHA-256 que o manifest declara.
    #[error("file content does not match the manifest")]
    Integrity,
    /// O manifest (ou um blob que ele cita) não está no armazenamento.
    #[error("object referenced is missing from the store")]
    MissingObject,
    /// `recover` não conseguiu apagar (ou conferir) o original de lado (`.arca-old-<n>`) de um
    /// `apply` que já trocou os arquivos (P-44 etapa 3). Nada foi perdido: o diário `committed`
    /// ficou, o arquivo antigo continua ao lado e o `recover` seguinte termina a limpeza assim que
    /// a causa (em geral a pasta sem permissão de escrita) deixar de existir. Só carrega o
    /// `kind`: este erro nunca leva caminho nem nome de arquivo.
    #[error(
        "an interrupted apply could not be finished: a leftover copy of an old file cannot be \
         checked or removed ({0}); nothing was lost, the journal was kept. Fix the folder's \
         permissions (or the disk error) and the next recover finishes it"
    )]
    CleanupBlocked(io::ErrorKind),
    /// `recover` não conseguiu abrir a pasta de um destino do diário (P-44 etapa 3, itens 3 e 6,
    /// nas fases `committed` e `open`; exceto `Create` na `committed`, que não tem original de
    /// lado e é pulado): em geral a pasta ficou sem permissão. Na fase `committed` não se sabe se
    /// há original de lado ali, então o texto não afirma que há. O diário ficou e nada se perdeu
    /// (na `committed`, originais já substituídos de entradas ou raízes anteriores podem ter sido
    /// apagados, como pretendido; na `open`, entradas anteriores podem ter sido desfeitas); o
    /// `recover` seguinte tenta de novo. Só carrega o `kind`: nunca leva caminho nem nome de
    /// arquivo.
    #[error(
        "an interrupted apply could not be finished: a folder it touched cannot be opened \
         ({0}); nothing was lost, the journal was kept. Fix the folder's permissions (or the \
         disk error) and the next recover finishes it"
    )]
    FolderBlocked(io::ErrorKind),
    #[error("i/o error: {0}")]
    Io(io::ErrorKind),
}

/// Resultado de ler um manifest com as chaves do dispositivo.
enum Read {
    Opened(Arc<Manifest>),
    /// É da época das chaves, mas não abriu (tag, JSON ou regra do manifest).
    Unreadable(EngineError),
    /// Cabeçalho de outra época: não é aberto aqui.
    OtherEpoch(u32),
}

/// O que `Engine::scan_manifests` achou no armazenamento, sem política.
struct Scanned {
    readable: Vec<(ObjectId, Arc<Manifest>)>,
    rejected: Vec<Rejected>,
    /// `(id, época do cabeçalho)` dos que este dispositivo não abriu por serem de outra época.
    others: Vec<(ObjectId, u32)>,
    /// Há manifest da época das chaves (aberto ou ilegível).
    mine_seen: bool,
}

/// Resultado de `Engine::load`: o grafo legível e o que ficou de fora.
struct Loaded {
    readable: Vec<(ObjectId, Arc<Manifest>)>,
    rejected: Vec<Rejected>,
    superseded: Vec<ObjectId>,
}

/// Um manifest que não pôde ser lido e por quê.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub id: ObjectId,
    pub error: EngineError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heads {
    pub tips: Vec<Head>,
    pub rejected: Vec<Rejected>,
    /// Manifests de épocas anteriores à maior vista (P-24): histórico, nunca pontas, não
    /// bloqueiam o snapshot. Ordenados por hash.
    pub superseded: Vec<ObjectId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Snapshot {
    /// Gravou um manifest novo.
    Created {
        id: ObjectId,
        manifest: Manifest,
        /// Blobs novos enviados (os inalterados são reaproveitados).
        new_blobs: usize,
        skipped: Vec<Skipped>,
    },
    /// Nada mudou desde a ponta: nenhum objeto foi gravado.
    Unchanged {
        head: ObjectId,
        skipped: Vec<Skipped>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Zero ou uma ponta: nada a fundir, nada gravado.
    Nothing { head: Option<ObjectId> },
    /// Gravou um manifest de fusão para as duas primeiras pontas (ordem `(counter, hash)`).
    Merged {
        id: ObjectId,
        manifest: Manifest,
        conflicts: Vec<Conflict>,
        /// Pontas que existem depois desta fusão; repetir `merge` até chegar a 1.
        tips_after: usize,
    },
}

/// Resultado de `Engine::save_conflict_losers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedLosers {
    /// Cópias gravadas agora.
    pub saved: usize,
    /// Já estavam lá com o mesmo conteúdo (chamada repetida).
    pub already: usize,
}

/// Resultado de `Engine::apply`: o que mudou na pasta viva, por entrada do manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub created: usize,
    pub updated: usize,
    pub removed: usize,
    /// Já estava no estado de destino (igual nos dois manifests, ou já aplicado antes).
    pub unchanged: usize,
    /// Entradas do manifest que o `apply` não gravou porque o nome tem um caractere de
    /// formatação que engana a leitura (P-42b, etapa 2): o manifest as aceita, o disco não.
    pub skipped: usize,
}

/// Resultado de `Engine::recover`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recovered {
    /// Entradas devolvidas ao estado de antes do `apply` interrompido.
    pub rolled_back: usize,
    /// Entradas de um `apply` que já tinha trocado todos os arquivos, apenas terminadas.
    pub completed: usize,
    /// Arquivos que a recuperação **não tocou** porque o disco não bate com o diário (a pessoa
    /// mexeu depois da queda): ficam onde estão, para ela decidir. Inclui os que uma tentativa
    /// anterior já tinha guardado em `.arca-kept-*` e ficaram anotados no diário (P-44 1); o
    /// caminho é o que foi guardado, sem conferir se ainda existe no disco.
    pub kept: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    pub files: usize,
    /// Como em `Applied::skipped`: entradas com nome de formatação enganoso, não gravadas.
    pub skipped: usize,
}

/// Decide se uma entrada de manifest que veio de fora pode ser aplicada (`with_entry_filter`).
pub type EntryFilter = fn(&FileEntry) -> bool;

/// Um manifest de época **mais nova** que a das chaves do dispositivo, que ele não consegue
/// abrir e que a pessoa ainda não reconheceu (ADR 0018). O cabeçalho é em claro e não é
/// autenticado: pode ser a rotação de verdade ou um objeto forjado por quem tem a chave velha.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForeignEpoch {
    pub epoch: u32,
    pub id: ObjectId,
}

/// O que bloqueia o dispositivo de época `mine` (ADR 0018): manifests de época mais nova **não
/// reconhecidos**, vistos no armazenamento local (`others`, réplica já contaminada) ou
/// anotados pelo `pull` (`acks.pending`). Sem repetição, em ordem `(época, hash)`.
fn unacknowledged(mine: u32, others: &[(ObjectId, u32)], acks: &ForeignAcks) -> Vec<ForeignEpoch> {
    let local = others.iter().map(|(id, epoch)| (*epoch, id.hash));
    let noted = acks.pending_above(mine).into_iter().map(|(e, h)| (e, h.0));
    let mut found: Vec<ForeignEpoch> = local
        .chain(noted)
        .filter(|(epoch, _)| *epoch > mine)
        .map(|(epoch, hash)| ForeignEpoch {
            epoch,
            id: ObjectId {
                kind: ObjectKind::Manifest,
                hash,
            },
        })
        .filter(|f| !acks.contains(f.epoch, &f.id))
        .collect();
    found.sort_by_key(|f| (f.epoch, f.id.hash));
    found.dedup();
    found
}

pub struct Engine<S> {
    store: S,
    keys: EpochKeys,
    device: String,
    /// Arquivo do último manifest aceito (`state.rs`). Sem ele o engine **não** protege contra
    /// um armazenamento que volte no tempo.
    state: Option<PathBuf>,
    /// Filtros de entradas por classe (`with_entry_filter`). Vazio: tudo é aceito.
    filters: Vec<(Class, EntryFilter)>,
    /// Filtros de arquivos locais por classe (`with_scan_filter`).
    scan_filters: Vec<(Class, ScanFilter)>,
    /// Pendentes e reconhecidos **sem** `with_state` (ADR 0018, P-47b): vivem só neste
    /// `Engine`. Com estado, o arquivo `<estado>.foreign` é a fonte e isto não é usado. O `Engine`
    /// novo do `begin_epoch` herda tudo do velho, reconhecidos e pendentes.
    foreign_memory: Mutex<ForeignAcks>,
    /// Cache negativo do `pull`: manifests de outra época já classificados (só memória, com teto).
    foreign_seen: Mutex<Seen>,
    /// Manifests lidos pelo `pull` só para classificar que não são de outra época (veredito
    /// `Accept`, `Forged` ou malformado): só memória, com teto, para a rodada seguinte não os ler
    /// de novo (ver `replicate::Budget`). O veredito depende dos bytes e das chaves, que um
    /// `Engine` não troca: o `begin_epoch` cria um `Engine` novo, com isto vazio.
    judged_seen: Mutex<Seen>,
    /// O que a fase de gravação do `pull` já rejeitou, para não baixar de novo (P-56; só
    /// memória, ver `seen::RejectedCache`).
    rejected_seen: Mutex<RejectedCache>,
    /// Teto de bytes de uma rodada de `pull` (`MAX_PULL_BYTES`); só os testes o baixam.
    pub(crate) pull_max_bytes: u64,
    /// Teto de objetos de uma rodada de `pull` (`MAX_PULL_OBJECTS`, palpite não medido); só os
    /// testes o baixam.
    pub(crate) pull_max_objects: usize,
    /// Por onde a classificação do `pull` começa na lista (aleatório; só os testes o fixam).
    pull_start: StartAt,
    /// Teto de bytes de uma rodada de `push` (`MAX_PUSH_BYTES`); só os testes o baixam.
    pub(crate) push_max_bytes: u64,
    /// Manifests já abertos com as chaves deste `Engine` (P-45 (1b)). O id é o hash dos bytes
    /// cifrados e as chaves não mudam neste `Engine`: um manifest que abriu com sucesso com estes
    /// bytes não precisa ser decifrado, interpretado e validado de novo (`verified_get` continua
    /// lendo e conferindo o hash a cada chamada). Só memória, por instância: o `begin_epoch` cria
    /// um `Engine` novo com o cache vazio. **Sem teto e sem expiração:** retém, até o `Engine`
    /// cair, os metadados em texto claro de todo manifest válido que abriu (caminhos, tamanhos e
    /// hashes; inclusive os das entradas `secret`, cujo `sha256` é sem sal) — O(histórico). No
    /// Warden o `Engine` é criado por chamada; num consumidor que guarde o `Engine` por muito
    /// tempo, a memória cresce com o histórico. Uso sequencial: duas chamadas concorrentes no
    /// mesmo `Engine` com cache frio podem abrir o mesmo manifest duas vezes (sem perda de
    /// correção; os bytes e as chaves são os mesmos).
    opened: Mutex<HashMap<ObjectId, Arc<Manifest>>>,
}

impl<S: BlobStore + Sync> Engine<S> {
    /// `device` segue as regras do manifest (ASCII `[A-Za-z0-9._-]`, sem ponto inicial).
    pub fn new(
        store: S,
        keys: EpochKeys,
        device: impl Into<String>,
    ) -> Result<Engine<S>, EngineError> {
        let device = device.into();
        validate_device(&device)?;
        Ok(Engine {
            store,
            keys,
            device,
            state: None,
            filters: Vec::new(),
            scan_filters: Vec::new(),
            foreign_memory: Mutex::new(ForeignAcks::default()),
            foreign_seen: Mutex::new(Seen::new(MAX_SEEN)),
            judged_seen: Mutex::new(Seen::new(MAX_SEEN)),
            rejected_seen: Mutex::new(RejectedCache::new(MAX_REJECTED)),
            pull_max_bytes: MAX_PULL_BYTES,
            pull_max_objects: MAX_PULL_OBJECTS,
            pull_start: StartAt::Random,
            push_max_bytes: MAX_PUSH_BYTES,
            opened: Mutex::new(HashMap::new()),
        })
    }

    /// Teto do cache de rejeitados (os testes não podem publicar `MAX_REJECTED` objetos).
    #[cfg(test)]
    pub(crate) fn with_rejected_cap(mut self, cap: usize) -> Engine<S> {
        self.rejected_seen = Mutex::new(RejectedCache::new(cap));
        self
    }

    /// Fixa por onde a classificação do `pull` começa (os testes não podem depender do acaso).
    #[cfg(test)]
    pub(crate) fn with_pull_start(mut self, start: StartAt) -> Engine<S> {
        self.pull_start = start;
        self
    }

    /// Troca o teto de bytes que uma rodada de `pull` lê da origem, contados os bytes gravados e
    /// os descartados (blob corrompido, malformado, manifest forjado, de outra época ou
    /// corrompido; padrão: `MAX_PULL_BYTES`, 1 GiB, valor de palpite). Os testes não podem alocar
    /// 1 GiB, e quem repete o `pull` até acabar (o Warden, na troca de chave) precisa prová-lo
    /// com um teto baixo.
    ///
    /// Baixar o teto só traz mais rodadas incompletas (`ReplicateReport::byte_limit_reached`): `Ok`
    /// com o teto atingido continua sendo rodada incompleta, nunca um sucesso a mais. **Um teto menor
    /// que o maior objeto da lista pode não copiar nem o primeiro** (`copied == 0` com
    /// `byte_limit_reached`): o primeiro objeto só cabe sempre com o teto padrão.
    pub fn with_pull_limit(mut self, max_bytes: u64) -> Engine<S> {
        self.pull_max_bytes = max_bytes;
        self
    }

    /// Troca o teto de objetos que uma rodada de `pull` grava, contados com os blobs corrompidos
    /// lidos (padrão: `MAX_PULL_OBJECTS`, 100 000, valor de palpite). Os testes o baixam para
    /// provar o corte e o laço; a classificação de época (`classify_foreign`) tem um orçamento
    /// próprio do mesmo tamanho.
    ///
    /// Baixar o teto só traz mais rodadas incompletas (`ReplicateReport::object_limit_reached`):
    /// `Ok` com o teto atingido continua sendo rodada incompleta, nunca um sucesso a mais. O teto
    /// 0 não copia nem o primeiro objeto; com o padrão, o primeiro sempre cabe. Repetir o `pull`
    /// no mesmo `Engine` continua do que falta (o que o destino já tem não gasta objeto).
    pub fn with_pull_object_limit(mut self, max_objects: usize) -> Engine<S> {
        self.pull_max_objects = max_objects;
        self
    }

    /// Troca o teto de bytes que uma rodada de `push` lê da origem, contados os bytes gravados e
    /// os descartados (blob corrompido, malformado, manifest corrompido; padrão:
    /// `MAX_PUSH_BYTES`, 1 GiB, valor de palpite). Os testes não podem alocar
    /// 1 GiB, e quem repete o `push` até acabar precisa prová-lo com um teto baixo.
    ///
    /// Baixar o teto só traz mais rodadas incompletas (`ReplicateReport::byte_limit_reached`): `Ok`
    /// com o teto atingido continua sendo rodada incompleta, nunca um sucesso a mais. **Um teto menor
    /// que o maior objeto da lista pode não copiar nem o primeiro** (`copied == 0` com
    /// `byte_limit_reached`): o primeiro objeto só cabe sempre com o teto padrão.
    pub fn with_push_limit(mut self, max_bytes: u64) -> Engine<S> {
        self.push_max_bytes = max_bytes;
        self
    }

    /// Liga a proteção contra rollback: `snapshot`, `merge` e `apply` passam a consultar e a
    /// atualizar o último manifest aceito em `path` (`SPEC-TECNICA.md` §6). Para trocar de
    /// armazenamento de propósito, apague o arquivo.
    pub fn with_state(mut self, path: impl Into<PathBuf>) -> Engine<S> {
        self.state = Some(path.into());
        self
    }

    /// Diz quais entradas de `class` que **vêm de fora** (de outro dispositivo) este engine
    /// aceita aplicar. `apply` e `restore` ignoram as recusadas: nunca criam, atualizam nem
    /// apagam o arquivo local. Se a entrada de origem **ou** a de destino é recusada, o
    /// caminho inteiro é pulado (tratar "recusada" como "ausente" deixaria um dispositivo
    /// apagar um arquivo local publicando uma versão que o filtro recusa). `snapshot` não usa
    /// o filtro: ele reconstrói a classe ligada a partir do disco, então as entradas recusadas
    /// da ponta não são levadas para o manifest novo. Pode ser chamado mais de uma vez; todas
    /// as funções da classe precisam aceitar.
    pub fn with_entry_filter(mut self, class: Class, accept: EntryFilter) -> Engine<S> {
        self.filters.push((class, accept));
        self
    }

    /// Diz quais arquivos locais de `class` o `snapshot` pode levar (`scan_class_with`). Os
    /// recusados nunca são lidos nem enviados e voltam em `skipped`; `apply` e `restore` não os
    /// tocam (não estão no manifest, então não há o que apagar). Um filtro por classe: chamar de
    /// novo para a mesma classe substitui o anterior.
    pub fn with_scan_filter(mut self, class: Class, accept: ScanFilter) -> Engine<S> {
        self.scan_filters.retain(|(c, _)| *c != class);
        self.scan_filters.push((class, accept));
        self
    }

    fn accepts(&self, entry: &FileEntry) -> bool {
        self.filters
            .iter()
            .all(|(class, accept)| *class != entry.class || accept(entry))
    }

    /// Lê todos os manifests do armazenamento e calcula as pontas. Só a **maior época** vista
    /// (lida do cabeçalho, em claro) conta (P-24): as anteriores vão para `superseded`, sem
    /// serem abertas. Se a maior época é mais nova que a das chaves, `NeedsNewKey`. Um manifest
    /// ilegível da época que conta vai para `rejected` e nunca vira ponta; backend fora do ar
    /// aborta (não é "ilegível"). Um manifest acima do teto de leitura do armazenamento
    /// (`MAX_MANIFEST_OBJECT_BYTES`, `Unavailable(InvalidData)`) é `rejected` com o id e não
    /// aborta; qualquer outro `Unavailable` ainda aborta. `Unavailable(OutOfMemory)` do lote
    /// (`HubStore`, `MAX_GET_MANIFESTS_BYTES`) não aborta: o id que não coube e os seguintes são
    /// relidos com `get` um a um (cada manifest cabe no teto). O mesmo `Engine` reaproveita os
    /// manifests que já abriu: a leitura (`get`) e a conferência do hash continuam a cada
    /// chamada (P-45 (1b)).
    pub async fn heads(&self) -> Result<Heads, EngineError> {
        let Loaded {
            readable,
            rejected,
            superseded,
        } = self.load().await?;
        Ok(Heads {
            tips: tips_ref(&readable),
            rejected,
            superseded,
        })
    }

    /// Lê todos os manifests e separa os que abrem com as chaves do dispositivo, os ilegíveis da
    /// época dele e os de outra época (só o cabeçalho em claro). Sem política: quem decide o que
    /// fazer com as outras épocas é `load`.
    async fn scan_manifests(&self) -> Result<Scanned, EngineError> {
        let mut readable = Vec::new();
        let mut rejected = Vec::new();
        // (id, época do cabeçalho) dos que este dispositivo não abriu
        let mut others: Vec<(ObjectId, u32)> = Vec::new();
        let mut mine_seen = false;
        let ids = self.store.list(ObjectKind::Manifest).await?;
        let batch = self.store.manifest_batch_limit().clamp(1, MAX_BATCH_IDS);
        for chunk in ids.chunks(batch) {
            let results = self.store.get_manifests(chunk).await;
            if results.len() != chunk.len() {
                return Err(EngineError::Store(StoreError::Unavailable(
                    io::ErrorKind::Other,
                )));
            }
            for (id, result) in chunk.iter().zip(results) {
                // O `HubStore` limita os bytes por `get_manifests`: o id que não coube e os
                // seguintes vêm em `OutOfMemory`; relê um a um com `get` (um manifest cabe no
                // teto) em vez de abortar a varredura de uma loja com manifests grandes.
                let result = match result {
                    Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory)) => {
                        self.store.get(id).await
                    }
                    other => other,
                };
                match self.classify_manifest_bytes(id, result) {
                    Ok(Read::Opened(manifest)) => {
                        mine_seen = true;
                        readable.push((*id, manifest));
                    }
                    Ok(Read::Unreadable(error)) => {
                        mine_seen = true;
                        rejected.push(Rejected { id: *id, error });
                    }
                    Ok(Read::OtherEpoch(epoch)) => others.push((*id, epoch)),
                    // `Unavailable(InvalidData)` do armazenamento: o teto de leitura de um
                    // objeto (`DiskStore::get`, e também `HubStore::get` e `S3Store::get`, que
                    // devolvem o mesmo erro). Qualquer `InvalidData` do store é tratado como
                    // manifest ilegível: `rejected` com o id, como o corrompido, sem abortar a
                    // leitura dos demais. Isso inclui o HTTP 400 do hub ("o hub recusou o
                    // objeto", `check_status` em `hub.rs`), que também vira `InvalidData`, e não
                    // só o teto de leitura. O Warden usa `Engine<DiskStore>` no ciclo de sync e
                    // `Engine<HubStore>` no `verify` (`warden-sync/src/arca_sync.rs`,
                    // `arca_verify_with`): lá o manifest grande demais do hub também cai aqui, e
                    // o `verify` o lista em `rejected`
                    Err(
                        error @ EngineError::Store(StoreError::Unavailable(
                            io::ErrorKind::InvalidData,
                        )),
                    ) => rejected.push(Rejected { id: *id, error }),
                    Err(e @ EngineError::Store(StoreError::Unavailable(_))) => return Err(e),
                    // sem época conhecida (corrompido, ausente, cabeçalho inválido)
                    Err(e @ EngineError::Store(StoreError::QuotaExceeded)) => return Err(e),
                    Err(error) => rejected.push(Rejected { id: *id, error }),
                }
            }
        }
        Ok(Scanned {
            readable,
            rejected,
            others,
            mine_seen,
        })
    }

    /// Lê todos os manifests e os classifica (ver `heads`). `readable` é o grafo inteiro da
    /// época que conta, não só as pontas. Manifest de época **mais nova** que a das chaves, que
    /// a pessoa ainda não reconheceu (`acknowledge_foreign`, ADR 0018), é `NeedsNewKey`; o
    /// reconhecido é ignorado (nem `superseded`, nem `rejected`).
    async fn load(&self) -> Result<Loaded, EngineError> {
        let mine = self.keys.epoch();
        let Scanned {
            readable,
            mut rejected,
            mut others,
            mine_seen,
        } = self.scan_manifests().await?;
        let acks = self.load_acks().await?;
        if let Some(found) = unacknowledged(mine, &others, &acks)
            .iter()
            .map(|f| f.epoch)
            .max()
        {
            return Err(EngineError::NeedsNewKey { have: mine, found });
        }
        others.retain(|(_, epoch)| *epoch <= mine);
        let newest_other = others.iter().map(|(_, epoch)| *epoch).max();
        // Daqui em diante nenhuma época em `others` passa da minha. Se há manifest meu (aberto
        // ou ilegível na minha época), a minha é a maior; senão, a maior de `others` conta e,
        // sem as chaves dela, é `rejected` com `WrongKeyEpoch`, como antes do P-24.
        let counting = if mine_seen { Some(mine) } else { newest_other };
        let mut superseded = Vec::new();
        for (id, epoch) in others {
            if Some(epoch) == counting {
                let error = EngineError::Object(Error::WrongKeyEpoch {
                    found: epoch,
                    expected: mine,
                });
                rejected.push(Rejected { id, error });
            } else {
                superseded.push(id);
            }
        }
        rejected.sort_by_key(|r| r.id.hash);
        superseded.sort_by_key(|id| id.hash);
        Ok(Loaded {
            readable,
            rejected,
            superseded,
        })
    }

    /// Os manifests de época mais nova que a das chaves do dispositivo e **ainda não
    /// reconhecidos**, em ordem `(época, hash)` (ADR 0018). Enquanto houver algum, `heads`,
    /// `conflicts_between`, `snapshot`, `merge`, `begin_epoch` (a exceção da retomada está nele),
    /// `apply` e `verify` recusam com `NeedsNewKey`. Inclui os anotados pelo `pull`
    /// (P-47b), que não estão no armazenamento. Só lê: não pede a trava do estado.
    pub async fn foreign_epochs(&self) -> Result<Vec<ForeignEpoch>, EngineError> {
        let mine = self.keys.epoch();
        let Scanned { others, .. } = self.scan_manifests().await?;
        let acks = self.load_acks().await?;
        Ok(unacknowledged(mine, &others, &acks))
    }

    /// Reconhece `acknowledged`: o que a pessoa **viu** em `foreign_epochs`, par a par
    /// `(época, id)` (ADR 0018). O consumidor deve mostrar a lista antes de chamar. Não apaga
    /// nada. Guarda os `MAX_ACKS` mais recentes (hoje 4096; passou, sai o mais antigo, que
    /// bloqueia de novo se ainda existir). Também tira do que está pendente (P-47b). Sem `with_state` o
    /// reconhecimento vale só na memória deste `Engine` e é herdado pelo `Engine` novo do
    /// `begin_epoch`. **Passe só pares que `foreign_epochs()` devolveu:** a época gravada é
    /// confiada ao `pull`, que pula sem baixar o id de época maior que a das chaves (P-56 (2));
    /// um par com a época errada esconderia esse objeto. Estado ocupado por outra operação: `Busy`.
    pub async fn acknowledge_foreign(
        &self,
        acknowledged: &[ForeignEpoch],
    ) -> Result<(), EngineError> {
        let _state_lock = self.lock_state().await?;
        let mut acks = self.load_acks().await?;
        for f in acknowledged {
            acks.acknowledge(f.epoch, &f.id);
        }
        self.store_acks(acks, &_state_lock).await
    }

    /// Pendentes e reconhecidos (ADR 0018): do arquivo `<estado>.foreign` com `with_state`
    /// (vazio sem arquivo), senão da memória deste `Engine`.
    async fn load_acks(&self) -> Result<ForeignAcks, EngineError> {
        let Some(path) = self.state.clone() else {
            return Ok(self.foreign_memory.lock().unwrap().clone());
        };
        run(move || ForeignAcks::load(&path)).await
    }

    /// Grava o que `load_acks` leu, já alterado. Quem chama segura a trava do estado.
    async fn store_acks(
        &self,
        acks: ForeignAcks,
        lock: &Option<Arc<FolderLock>>,
    ) -> Result<(), EngineError> {
        let Some(path) = self.state.clone() else {
            *self.foreign_memory.lock().unwrap() = acks;
            return Ok(());
        };
        debug_assert!(lock.is_some());
        run_state_write(lock, path, move |path| acks.save(path)).await
    }

    /// Com o estado ligado, garante que o último manifest aceito esteja no grafo (P-31 item 2).
    /// O grafo vem só do `list`, e um `list` atrasado (um S3-compatível de listagem eventual, ou
    /// um hub que só alega consistência) pode não mostrar o manifest que este dispositivo acabou
    /// de aceitar: sem ele nenhuma ponta o alcança e a guarda daria `Rollback` falso. Então ele é
    /// lido pelo id. O id é o hash dos bytes cifrados: `classify_manifest` confere o hash e abre
    /// com a chave, então um backend hostil não forja o aceito. Ausente, corrompido, ilegível ou
    /// de outra época: o grafo fica como estava e a guarda decide (rollback de verdade). Só
    /// `Unavailable` é erro, porque pede tentar de novo e não acusa rollback. O estado de outra
    /// época que as chaves segue o caminho da rotação, sem leitura extra.
    async fn with_accepted(
        &self,
        mut loaded: Loaded,
        state: Option<&DeviceState>,
    ) -> Result<Loaded, EngineError> {
        let Some(state) = state else {
            return Ok(loaded);
        };
        if state.key_epoch != self.keys.epoch() {
            return Ok(loaded);
        }
        let hash = state.last_accepted.0;
        let known = loaded.readable.iter().any(|(id, _)| id.hash == hash)
            || loaded.rejected.iter().any(|r| r.id.hash == hash)
            || loaded.superseded.iter().any(|id| id.hash == hash);
        if known {
            return Ok(loaded);
        }
        let id = ObjectId {
            kind: ObjectKind::Manifest,
            hash,
        };
        match self.classify_manifest(&id).await {
            Ok(Read::Opened(manifest)) => loaded.readable.push((id, manifest)),
            // acima do teto de leitura: como corrompido, o grafo fica como estava (ver `scan_manifests`)
            Err(EngineError::Store(StoreError::Unavailable(io::ErrorKind::InvalidData))) => {}
            Err(e @ EngineError::Store(StoreError::Unavailable(_) | StoreError::QuotaExceeded)) => {
                return Err(e)
            }
            _ => {}
        }
        Ok(loaded)
    }

    /// Trava o arquivo de estado para a operação inteira (P-31 item 4), se a proteção está
    /// ligada: dois processos do mesmo dispositivo não podem intercalar o `load_state` e o
    /// `remember`, ou o que grava por último faria o estado recuar. Sem espera: ocupado é `Busy`.
    /// Vem **antes** da trava das raízes (nenhuma espera, então não há impasse).
    ///
    /// A guarda é um `Arc` para a tarefa bloqueante de cada gravação carregar uma cópia (P-56
    /// (6)): cancelar a chamada não solta a trava antes de a gravação em andamento terminar.
    async fn lock_state(&self) -> Result<Option<Arc<FolderLock>>, EngineError> {
        let Some(path) = self.state.clone() else {
            return Ok(None);
        };
        run(move || crate::state::lock(&path).map(|lock| Some(Arc::new(lock)))).await
    }

    /// O último manifest aceito, se a proteção está ligada e o arquivo existe. Arquivo
    /// corrompido é `CorruptState`: nunca vale como "sem estado".
    async fn load_state(&self) -> Result<Option<DeviceState>, EngineError> {
        let Some(path) = self.state.clone() else {
            return Ok(None);
        };
        run(move || DeviceState::load(&path)).await
    }

    /// Grava `id` como o último manifest aceito (se a proteção está ligada). Falhar aqui depois
    /// de uma operação que já valeu devolve `Io`; o estado antigo continua ancestral, então a
    /// próxima chamada não dá `Rollback` falso.
    async fn remember(
        &self,
        id: &ObjectId,
        lock: &Option<Arc<FolderLock>>,
    ) -> Result<(), EngineError> {
        let Some(path) = self.state.clone() else {
            return Ok(());
        };
        debug_assert!(lock.is_some());
        let state = DeviceState {
            key_epoch: self.keys.epoch(),
            last_accepted: Hash32(id.hash),
        };
        run_state_write(lock, path, move |path| state.save(path)).await
    }

    /// Como `remember`, para depois de uma operação que **já valeu** (`snapshot` que criou
    /// manifest, `merge`, `apply`): se gravar falha, o erro é `StateNotSaved` e não `Io`, para o
    /// chamador saber que refazer é seguro e que nada foi desfeito (P-31 item 3).
    async fn remember_after(
        &self,
        id: &ObjectId,
        lock: &Option<Arc<FolderLock>>,
    ) -> Result<(), EngineError> {
        self.remember(id, lock)
            .await
            .map_err(|_| EngineError::StateNotSaved)
    }

    /// Abre o manifest com as chaves do dispositivo (erro se for de outra época).
    async fn read_manifest(&self, id: &ObjectId) -> Result<Arc<Manifest>, EngineError> {
        let bytes = verified_get(&self.store, id)
            .await?
            .ok_or(EngineError::MissingObject)?;
        Ok(self.open_manifest(id, &bytes)?)
    }

    /// Abre (ou reaproveita do cache) um manifest da época das chaves cujos bytes já passaram por
    /// `verified_get` (`id` é o hash deles). Mesmas chaves neste `Engine`, mesmos bytes e mesma
    /// validação: o que abriu uma vez abre igual. Só `Ok` vai para o cache (P-45 (1b)). Em uso
    /// sequencial (o do `Engine`); duas chamadas concorrentes com cache frio podem abrir o mesmo
    /// manifest duas vezes, e o último `insert` vence.
    fn open_manifest(&self, id: &ObjectId, bytes: &[u8]) -> Result<Arc<Manifest>, Error> {
        if let Some(manifest) = self.opened.lock().unwrap().get(id) {
            return Ok(Arc::clone(manifest));
        }
        let manifest = Arc::new(Manifest::open(&self.keys, bytes)?);
        self.opened
            .lock()
            .unwrap()
            .insert(*id, Arc::clone(&manifest));
        Ok(manifest)
    }

    /// Para `heads`: abre o manifest se ele é da época das chaves; senão devolve só a época
    /// do cabeçalho.
    async fn classify_manifest(&self, id: &ObjectId) -> Result<Read, EngineError> {
        self.classify_manifest_bytes(id, verified_get(&self.store, id).await)
    }

    /// Como `classify_manifest`, a partir do resultado de `get`/`get_manifests` (bytes não
    /// verificados): confere o hash aqui, como `verified_get` faz, antes de abrir.
    fn classify_manifest_bytes(
        &self,
        id: &ObjectId,
        result: Result<Option<Vec<u8>>, StoreError>,
    ) -> Result<Read, EngineError> {
        let bytes = result?.ok_or(EngineError::MissingObject)?;
        if ObjectId::of(id.kind, &bytes) != *id {
            return Err(EngineError::Store(StoreError::Corrupt));
        }
        let (header, _) = Header::decode(&bytes)?;
        if header.key_epoch != self.keys.epoch() {
            return Ok(Read::OtherEpoch(header.key_epoch));
        }
        Ok(match self.open_manifest(id, &bytes) {
            Ok(manifest) => Read::Opened(manifest),
            Err(e) => Read::Unreadable(e.into()),
        })
    }

    /// Puxa de `remote` (não confiável) para o armazenamento deste dispositivo (confiável).
    /// Igual a `replicate(remote, store)`, mas um manifest da época das chaves que não abre com
    /// elas (forjado, corrompido ou de outro Vault) não é gravado e vem em `forged`: sem isso ele
    /// viraria `rejected` e travaria `snapshot` e `merge` (P-32). Manifest de **outra época**
    /// (maior ou menor) não pode ser verificado sem a chave dela: **nunca é gravado** e vem em
    /// `foreign_epochs`, classificado mesmo quando um blob ruim retém os manifests (ADR 0018, P-47b).
    /// As épocas maiores ainda não reconhecidas viram pendência e bloqueiam, com `NeedsNewKey`,
    /// as operações listadas em `foreign_epochs`, até `acknowledge_foreign` (em arquivo com
    /// `with_state`, senão só na memória deste `Engine`). Toma a trava do estado: ocupado é
    /// `Busy`. É o único caminho público para trazer objetos de fora; o inverso é `push`.
    ///
    /// O teto da rodada (`MAX_PULL_BYTES`, 1 GiB, valor de palpite) conta os bytes **lidos** da
    /// origem: os gravados e os descartados na gravação (blob corrompido, malformado, manifest
    /// forjado, de outra época ou corrompido; P-45). Um lixo persistente cuja soma passa do teto
    /// encerra a rodada, como o blob corrompido já fazia: os objetos bons listados depois dele
    /// ficam para a rodada seguinte (custo aceito). `missing` e `unreadable` não têm bytes
    /// contados (o `read_capped` do `HubStore` lê até o teto do tipo, até 256 MiB por blob, e
    /// devolve `Unavailable(InvalidData)`, que cai em `unreadable`; lido em `hub.rs`). Com
    /// os manifests retidos, lê manifests só para classificar épocas até o mesmo orçamento:
    /// este passa dele por no máximo um manifest que conte (até `MAX_MANIFEST_OBJECT_BYTES`);
    /// no `classify_foreign` o erro de leitura não conta, e o manifest cujo hash não bate conta
    /// os bytes lidos. Ver
    /// `ReplicateReport::byte_limit_reached` para o que o teto não cobre. **`Ok` com
    /// `byte_limit_reached`, `object_limit_reached` ou `manifests_withheld` ligado é rodada
    /// incompleta**: nenhum manifest foi gravado sem os blobs que ele cita. **O teto de objetos
    /// (`MAX_PULL_OBJECTS` = `MAX_FILES` = 100 000, palpite não medido)** tem dois orçamentos
    /// separados do mesmo tamanho. Na gravação gasta um por objeto gravado (blob ou manifest) e
    /// um por blob corrompido lido: `already`, o que o
    /// `known` pula, `malformed`, forjado, de outra época, manifest corrompido, `missing` e
    /// `unreadable` não gastam objeto (lixo listado antes não gasta o teto de objetos; o de
    /// bytes conta os bytes lidos desses descartados e pode encerrar a rodada); o
    /// objeto que não coube já foi lido e volta na rodada seguinte. Na classificação de época
    /// (`classify_foreign`), gasta um por manifest cuja leitura devolve bytes, **inclusive**
    /// forjado, de outra época e malformado com hash válido; não gastam o que os pulos filtram
    /// (`have`/`already`, `known`, `judged`, rejeitados) nem os que não devolvem bytes (`missing`,
    /// `unreadable`, hash que não bate; nesse último os bytes contam no teto de bytes, não o
    /// objeto); a conferência é antes da leitura, então o próximo que
    /// não coube nem foi lido. Ao estourar em qualquer fase, liga `object_limit_reached` e para
    /// a rodada (a seguinte continua); `manifests_withheld` liga como no teto de bytes. Quando
    /// os dois tetos impedem o mesmo objeto, só `byte_limit_reached` liga (o de bytes é
    /// conferido primeiro). Como o padrão é `MAX_FILES`, um snapshot cheio (`MAX_FILES` blobs
    /// mais ao menos 1 manifest) precisa de ao menos duas rodadas com o teto padrão.
    /// **Essas flags não cobrem tudo:** um
    /// manifest que a origem listou e não entregou só aparece em `ReplicateReport::missing`, sem
    /// ligar `manifests_withheld` (e, com blob pulado, nem em `missing`). Repetir o `pull` neste
    /// mesmo `Engine` continua a gravação de onde a rodada parou (ela é idempotente). A
    /// classificação **não tem garantia de progresso**: começa num ponto aleatório da lista,
    /// então cada rodada tem alguma chance de chegar à época nova (o Warden cria um `Engine` por
    /// ciclo). O mesmo `Engine` lembra, em memória e com teto, o que julgou e o que viu de outra
    /// época, inclusive numa rodada que aborta; entre `Engine`s, com
    /// `with_state`, os de época **antiga** são lembrados em `<estado>.seen` (P-55) e os de
    /// época maior (reconhecidos ou pendentes) em `<estado>.foreign` (P-56 (2)). Com
    /// `k` manifests cabendo no orçamento (`k >= 1`) e `n` na lista, a chance por rodada de um
    /// `Engine` novo é cerca de `k / n`, e um backend hostil que controla a ordem e o tamanho da
    /// lista pode torná-la arbitrariamente pequena.
    ///
    /// **Recusa sistêmica da origem aborta a rodada com `Err` (P-53 (d)):** `Unavailable(WouldBlock)`
    /// (o `429` do gateway/hub; com `Retry-After` ≤ 60 s houve a repetição única do `HubStore`,
    /// sem ele não) e, sendo origem remota como aqui, `Unavailable(PermissionDenied)` (`401`
    /// depois do refresh, `403`, `410`). O erro de leitura de UM objeto segue indo para
    /// `report.unreadable`, como antes.
    ///
    /// **`Origin::Remote` vale para qualquer `R: BlobStore`:** um `pull` com origem `DiskStore`
    /// ou `S3Store` também aborta no primeiro `PermissionDenied` (um arquivo local sem permissão
    /// ou um `403` de um objeto no S3), onde `push` o marcaria `unreadable`; limite registrado no
    /// P-53 (d).
    ///
    /// **Histórico de chave antiga entre `Engine`s (P-55):** com `with_state`, os ids de época
    /// menor que a da chave vão para `<estado>.seen` (até 65.536; cheio, para de anotar) e os
    /// anotados não são baixados de novo. A rodada que aborta depois de ler algum manifest (recusa
    /// ou outro erro da origem, `put` do destino) **também anota** o que já tinha lido (P-56), e
    /// devolve o mesmo erro; os ids aí anotados não saem em relatório nenhum. A rodada cancelada
    /// depois de chamar a gravação (o future solto) ainda termina essa gravação: o
    /// `spawn_blocking` não é cancelado e segura a guarda da trava do estado até acabar (P-56
    /// (6)); o que não chegou a chamar a gravação não é anotado. Não anota no `.seen` o `Engine`
    /// sem `with_state`. Na rodada `Ok` que falha ao ler ou gravar a pendência, o `.seen` é
    /// gravado antes de o erro sair. Falha ao gravar o arquivo é ignorada. Manifest forjado,
    /// malformado e de época mais nova não entram.
    ///
    /// **Época mais nova já anotada no `.foreign` (P-56 (2)):** o `pull` lê o `<estado>.foreign`
    /// (com `with_state`; sem ele, a memória deste `Engine`) antes da rodada e pula, nas duas
    /// fases, os ids de época **maior** que a das chaves já reconhecidos ou pendentes; eles não
    /// são baixados nem aparecem em `foreign_epochs` do relatório (os pendentes continuam
    /// bloqueando via `foreign_epochs()`; os reconhecidos seguem ignorados). Um id novo da mesma
    /// época segue sendo lido e classificado; um par de época `<=` à das chaves não entra neste
    /// pulo (pode ainda ser pulado pelo `.seen` ou pelos caches em memória). Se a leitura do
    /// `.foreign` falhar, o conjunto de pulos fica vazio e a rodada segue como antes (na rodada
    /// `Ok`, o `note_foreign` do fim devolve o erro do arquivo).
    ///
    /// **Época mais nova numa rodada que aborta (P-56):** a que foi lida antes do erro vira
    /// pendência como numa rodada `Ok` (e, como nela, as pendências de época até a da chave
    /// saem). Se a recusa vem antes da leitura dela (num blob, por exemplo), o aparelho não fica
    /// sabendo. Se ler ou gravar a pendência falhar, o `pull` devolve o erro da rodada, sem
    /// aviso dessa falha, e o id não é pulado na rodada seguinte. Com o arquivo ilegível, as
    /// operações que a pendência bloqueia falham com `CorruptState` ou `Io` (`push` e `restore`
    /// não o leem); se só a gravação falhar (disco cheio), elas seguem sem saber.
    ///
    /// **Rejeitados (P-56):** o forjado e o malformado são lembrados na memória deste `Engine`
    /// (até `seen::MAX_REJECTED`; cheio, para de anotar), mesmo numa rodada que aborta, e a fase
    /// de gravação não os baixa de novo: lista-os em `forged` e `malformed` quando chega a eles.
    /// Com os manifests retidos, a leitura para classificar também pula o que está nessa memória;
    /// ela não acusa forjado, então o pulado não aparece em `forged` nem em `malformed` nessa
    /// rodada. O que não coube na memória ainda pode ser lido outra vez.
    pub async fn pull<R: BlobStore>(&self, remote: &R) -> Result<ReplicateReport, EngineError> {
        // a trava do estado cobre a leitura, a rodada e a gravação da pendência (ADR 0018)
        let _state_lock = self.lock_state().await?;
        let mine = self.keys.epoch();
        // lido depois da trava e a cada `pull`: outro processo pode ter anotado entre dois
        let old = match self.state.clone() {
            Some(state) => run(move || Ok(OldSeen::load(&state))).await?,
            None => OldSeen::new(MAX_OLD),
        };
        // o que o `.foreign` já anota de época maior não é baixado de novo (P-56 (2)); se a
        // leitura falhar, o conjunto fica vazio e a rodada segue como antes (quem devolve o
        // erro do arquivo numa rodada `Ok` é o `note_foreign` no fim)
        let known_foreign: HashSet<ObjectId> = match self.load_acks().await {
            Ok(acks) => acks.known_above(mine).into_iter().collect(),
            Err(_) => HashSet::new(),
        };
        let known = |id: &ObjectId| {
            old.is_older(id, mine)
                || self.foreign_seen.lock().unwrap().contains(id)
                || known_foreign.contains(id)
        };
        let classify = |bytes: &[u8]| match Header::decode(bytes) {
            Ok((header, _)) if header.key_epoch == mine => {
                if Manifest::open(&self.keys, bytes).is_ok() {
                    Verdict::Accept
                } else {
                    Verdict::Forged
                }
            }
            Ok((header, _)) => Verdict::Foreign(header.key_epoch),
            Err(_) => Verdict::Forged,
        };
        let policy = SourcePolicy {
            known: &known,
            classify: &classify,
            origin: Origin::Remote,
            classify_foreign: true,
        };
        let (report, round) = replicate_partial(
            remote,
            &self.store,
            &policy,
            &Budget {
                max_bytes: self.pull_max_bytes,
                max_objects: self.pull_max_objects,
                judged: &self.judged_seen,
                rejected: &self.rejected_seen,
                start: self.pull_start,
            },
        )
        .await;
        if let Err(e) = round {
            // a pendência vale mesmo com a rodada abortada; a falha ao gravá-la não troca o erro
            // da rodada (P-56)
            let _ = self
                .note_foreign(mine, &report.foreign_epochs, &_state_lock)
                .await;
            self.note_old(old, mine, &report.foreign_epochs, &_state_lock)
                .await;
            return Err(e.into());
        }
        let foreign = self
            .note_foreign(mine, &report.foreign_epochs, &_state_lock)
            .await;
        // mesmo que a pendência falhe, o cache de época antiga é gravado antes do erro
        self.note_old(old, mine, &report.foreign_epochs, &_state_lock)
            .await;
        foreign?;
        Ok(report)
    }

    /// Anota no `<estado>.seen` os de época antiga (P-55). Só com `with_state`. **A falha de
    /// gravação é ignorada** (decisão do dono), sem aviso próprio: na rodada `Ok` o `pull`
    /// devolve o erro da pendência, se houver, e, na que aborta, o erro dela; nos dois casos os
    /// ids ficam só na memória deste `Engine` (se a pendência pôde ser lida e gravada), e o
    /// histórico volta a gastar o teto num `Engine` novo.
    async fn note_old(
        &self,
        mut old: OldSeen,
        mine: u32,
        seen: &[ForeignEpoch],
        lock: &Option<Arc<FolderLock>>,
    ) {
        let Some(state) = self.state.clone() else {
            return;
        };
        let mut new = false;
        for f in seen.iter().filter(|f| f.epoch < mine) {
            new |= old.add(f.epoch, &f.id);
        }
        if new {
            debug_assert!(lock.is_some());
            let _ = run_state_write(lock, state, move |path| {
                old.save(path).map_err(|e| EngineError::Io(e.kind()))
            })
            .await;
        }
    }

    /// Anota o que o `pull` viu de outra época: as maiores ainda não reconhecidas viram
    /// pendência (é o que passa a bloquear as operações listadas em `foreign_epochs`, já que o
    /// `pull` não grava mais o objeto); as menores e as já reconhecidas só entram no cache negativo. Um par
    /// que não coube no teto de pendências **não** entra no cache, para voltar na próxima rodada.
    async fn note_foreign(
        &self,
        mine: u32,
        seen: &[ForeignEpoch],
        lock: &Option<Arc<FolderLock>>,
    ) -> Result<(), EngineError> {
        let mut acks = self.load_acks().await?;
        let before = acks.clone();
        acks.drop_pending_up_to(mine);
        let mut cache = Vec::new();
        for f in seen {
            if f.epoch <= mine || acks.contains(f.epoch, &f.id) || acks.add_pending(f.epoch, &f.id)
            {
                cache.push(f.id);
            }
        }
        if acks != before {
            self.store_acks(acks, lock).await?;
        }
        let mut seen_ids = self.foreign_seen.lock().unwrap();
        for id in cache {
            seen_ids.insert(id);
        }
        Ok(())
    }

    /// Empurra o armazenamento deste dispositivo (confiável) para `remote`: copia os blobs e
    /// depois os manifests que o remoto não tem, sem apagar nada. Não filtra, porque a origem é
    /// local. `Ok` com `manifests_withheld` não é sucesso (um blob local não pôde ser lido,
    /// inclusive `Unavailable(PermissionDenied)` de um arquivo sem permissão: a origem é local,
    /// `Origin::Local`, e segue como `unreadable`), e
    /// um manifest local listado e não entregue só aparece em `ReplicateReport::missing`, sem
    /// ligar a flag. O caminho inverso é `pull`.
    ///
    /// **Teto de bytes da rodada (`MAX_PUSH_BYTES`, P-45):** conta o que é lido da origem local,
    /// gravado no remoto ou descartado (blob corrompido, malformado, manifest corrompido); ao
    /// estourar, `byte_limit_reached` e
    /// `manifests_withheld` ligam (`Ok` não é sucesso) e a próxima chamada continua do que o
    /// remoto ainda não tem (idempotente). O objeto que não coube já foi lido e volta na rodada
    /// seguinte. Sem contagem de bytes para `missing` e `unreadable` (o que não gastou o teto
    /// está em `ReplicateReport::byte_limit_reached`). O push não classifica época
    /// (`classify_foreign` não roda): os manifests
    /// retidos não são lidos só para isso, e um `Unavailable(WouldBlock)` de um deles não aborta
    /// o push (limite no P-45).
    pub async fn push<R: BlobStore>(&self, remote: &R) -> Result<ReplicateReport, StoreError> {
        replicate_limited(&self.store, remote, self.push_max_bytes).await
    }

    /// Os conflitos das fusões que `to` alcança e `from` (o manifest que a pasta reflete; `None`
    /// = nenhum) não alcança, recalculados a partir dos pais de cada manifest de fusão (M-1 b).
    /// Serve a quem perdeu um conflito sem fazer o merge: antes do `apply` sobrescrever o
    /// arquivo, o chamador passa o resultado a `save_conflict_losers` (idempotente). `merge_files`
    /// é determinística e simétrica, então o resultado é o mesmo que o dispositivo que fundiu
    /// obteve. Uma fusão cujos pais não estão no armazenamento (histórico parcial) é pulada.
    pub async fn conflicts_between(
        &self,
        from: Option<&ObjectId>,
        to: &ObjectId,
    ) -> Result<Vec<Conflict>, EngineError> {
        let Loaded { readable, .. } = self.load().await?;
        let graph: std::collections::HashMap<[u8; 32], &(ObjectId, Arc<Manifest>)> =
            readable.iter().map(|entry| (entry.0.hash, entry)).collect();
        let already = from.map_or_else(HashSet::new, |id| reachable(&graph, id.hash));
        let mut fresh: Vec<[u8; 32]> = reachable(&graph, to.hash)
            .into_iter()
            .filter(|hash| !already.contains(hash))
            .filter(|hash| {
                graph
                    .get(hash)
                    .is_some_and(|(_, manifest)| !manifest.merged_from.is_empty())
            })
            .collect();
        fresh.sort_unstable();

        let mut found = Vec::new();
        for hash in fresh {
            let (_, manifest) = graph[&hash];
            let parents: Vec<&(ObjectId, Arc<Manifest>)> = manifest
                .base_version
                .iter()
                .chain(&manifest.merged_from)
                .filter_map(|parent| graph.get(&parent.0).copied())
                .collect();
            let [left, right] = parents.as_slice() else {
                continue;
            };
            let base_files: &[FileEntry] = common_ancestor_arc(&readable, &left.0, &right.0)
                .and_then(|id| readable.iter().find(|(other, _)| *other == id))
                .map_or(&[], |(_, manifest)| &manifest.files);
            fn side(entry: &(ObjectId, Arc<Manifest>)) -> Side<'_> {
                Side {
                    id: entry.0,
                    manifest: &entry.1,
                }
            }
            let merged = merge_files(base_files, side(left), side(right)).map_err(|e| match e {
                Error::InvalidPath(_) => EngineError::ConflictCopyName,
                other => EngineError::Object(other),
            })?;
            found.extend(merged.conflicts);
        }
        Ok(found)
    }

    /// Como `merge`, mas grava os perdedores de conflito das classes `config` e `secret`
    /// (`save_conflict_losers`, em `dir`) **antes** de gravar o manifest de fusão (M-1). A fusão
    /// é determinística e a gravação é idempotente: se o save falhar ou o processo cair, nada
    /// da fusão foi gravado e a próxima chamada recalcula os mesmos conflitos. Se o save
    /// falhar, o erro volta e as pontas continuam como estavam. Classe sem raiz em `roots` não
    /// tem perdedor gravado (P-37). Uma fusão recusada pelo `seal` (teto ou validação) não grava
    /// perdedor nenhum (P-45).
    pub async fn merge_with_losers(
        &self,
        now_ms: u64,
        dir: &Path,
        roots: &Roots,
    ) -> Result<(MergeOutcome, SavedLosers), EngineError> {
        self.merge_inner(now_ms, Some((dir, roots))).await
    }

    /// Funde as duas primeiras pontas (ordem `(counter, hash)`) num manifest de fusão
    /// (`SPEC-TECNICA.md` §7, ADR 0014). Uma chamada resolve um par; repetir até `tips_after`
    /// chegar a 1. Os perdedores de `config` e `secret` só voltam em `conflicts`, em memória:
    /// quem os usa deve chamar `merge_with_losers`, que os grava antes do manifest. `now_ms` são
    /// milissegundos Unix (UTC) e viram o `created_at` do manifest de fusão.
    pub async fn merge(&self, now_ms: u64) -> Result<MergeOutcome, EngineError> {
        Ok(self.merge_inner(now_ms, None).await?.0)
    }

    async fn merge_inner(
        &self,
        now_ms: u64,
        losers_to: Option<(&Path, &Roots)>,
    ) -> Result<(MergeOutcome, SavedLosers), EngineError> {
        let mut saved = SavedLosers {
            saved: 0,
            already: 0,
        };
        let _state_lock = self.lock_state().await?;
        let state = self.load_state().await?;
        let loaded = self.load().await?;
        let Loaded {
            readable, rejected, ..
        } = self.with_accepted(loaded, state.as_ref()).await?;
        let heads = tips_ref(&readable);
        guard(state.as_ref(), &readable, &heads)?;
        // sem o grafo completo a base pode estar errada: mesma recusa do `snapshot`
        if !rejected.is_empty() {
            return Err(EngineError::Diverged {
                tips: heads.len(),
                rejected: rejected.len(),
            });
        }
        let [first, second, ..] = heads.as_slice() else {
            return Ok((
                MergeOutcome::Nothing {
                    head: heads.first().map(|h| h.id),
                },
                saved,
            ));
        };

        // `first` vem antes de `second` em (counter, hash): `second` é a maior ponta
        let base_files: &[FileEntry] = common_ancestor_arc(&readable, &first.id, &second.id)
            .and_then(|id| readable.iter().find(|(other, _)| *other == id))
            .map_or(&[], |(_, manifest)| &manifest.files);
        fn side(head: &Head) -> Side<'_> {
            Side {
                id: head.id,
                manifest: &head.manifest,
            }
        }
        let merged = merge_files(base_files, side(first), side(second)).map_err(|e| match e {
            Error::InvalidPath(_) => EngineError::ConflictCopyName,
            other => EngineError::Object(other),
        })?;

        // o manifest vai por último, e nunca cita um blob que não está aqui
        for file in &merged.files {
            let blob = ObjectId {
                kind: ObjectKind::Blob,
                hash: file.blob.0,
            };
            if !self.store.has(&blob).await? {
                return Err(EngineError::MissingObject);
            }
        }
        let manifest = Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: self.keys.epoch(),
            base_version: Some(Hash32(second.id.hash)),
            merged_from: vec![Hash32(first.id.hash)],
            counter: first
                .manifest
                .counter
                .max(second.manifest.counter)
                .saturating_add(1),
            device: self.device.clone(),
            created_at: now_ms,
            files: merged.files,
        };
        // a fusão de duas pontas que cabem cada uma pode passar do teto (ou cair na validação do
        // `to_vec`): apagar arquivos aqui não resolve (o `merge` só une os manifests), então o
        // texto é o do `merge`, sem essa promessa. O `seal` roda antes de gravar o perdedor: uma
        // fusão recusada não pode deixar cópia de `config`/`secret` no disco (P-45).
        let sealed = manifest.seal(&self.keys).map_err(|e| match e {
            Error::ManifestTooLarge => Error::MergedManifestTooLarge,
            other => other,
        })?;
        // M-1: o perdedor de `config`/`secret` não está em nenhum manifest; grava-se antes de
        // publicar o manifest de fusão, para que uma falha aqui deixe o armazenamento como estava
        if let Some((dir, roots)) = losers_to {
            saved = self
                .save_conflict_losers(&merged.conflicts, dir, roots)
                .await?;
        }
        self.store.put(&sealed.id, &sealed.bytes).await?;
        // o estado só avança: `guard` aceitou porque ALGUMA ponta continua o aceito, mas o par
        // fundido são as duas primeiras por (counter, hash) e pode não incluí-la. Gravar uma
        // fusão que não descende do aceito faria o estado recuar (achado C1 da auditoria).
        let advances = state.as_ref().is_none_or(|state| {
            descends(state, &readable, &first.id) || descends(state, &readable, &second.id)
        });
        if advances {
            self.remember_after(&sealed.id, &_state_lock).await?;
        }
        Ok((
            MergeOutcome::Merged {
                id: sealed.id,
                manifest,
                conflicts: merged.conflicts,
                // duas pontas viram uma
                tips_after: heads.len() - 1,
            },
            saved,
        ))
    }

    /// Fotografa as pastas de `roots` e grava o estado como um manifest novo (blobs primeiro,
    /// manifest por último). `now_ms` são milissegundos Unix (UTC), injetados para testes
    /// determinísticos; vira o `created_at` do manifest.
    pub async fn snapshot(&self, roots: &Roots, now_ms: u64) -> Result<Snapshot, EngineError> {
        self.snapshot_allowing_empty(roots, now_ms, &[]).await
    }

    /// Como `snapshot`, mas as classes em `allow_empty` podem ficar sem nenhuma entrada (a
    /// pessoa apagou tudo de propósito). Sem a autorização, uma classe ligada que tinha entradas
    /// na ponta e ficaria sem nenhuma dá `ClassEmptied`. Decidido na 1ª passada de leitura (a
    /// causa comum), isso não grava nada; se o arquivo some durante o envio e esvazia a classe, o
    /// 2º piso também recusa, mas aí blobs já enviados ficam órfãos (sem manifest).
    pub async fn snapshot_allowing_empty(
        &self,
        roots: &Roots,
        now_ms: u64,
        allow_empty: &[Class],
    ) -> Result<Snapshot, EngineError> {
        roots.check_disjoint()?;
        let _state_lock = self.lock_state().await?;
        ensure_not_interrupted(roots)?;
        let state = self.load_state().await?;
        let loaded = self.load().await?;
        let Loaded {
            readable, rejected, ..
        } = self.with_accepted(loaded, state.as_ref()).await?;
        let heads = match &state {
            // com proteção ligada o grafo é preciso depois do cálculo das pontas
            Some(_) => {
                let heads = tips_ref(&readable);
                guard(state.as_ref(), &readable, &heads)?;
                heads
            }
            None => tips_ref(&readable),
        };
        if heads.len() > 1 || !rejected.is_empty() {
            return Err(EngineError::Diverged {
                tips: heads.len(),
                rejected: rejected.len(),
            });
        }
        let prev = heads.into_iter().next();
        self.build_snapshot(prev, roots, now_ms, allow_empty, None, &_state_lock)
            .await
    }

    /// O manifest de um `snapshot` com `files`: cabeçalho derivado de `prev` (a ponta que ele
    /// continua; sem ela é o 1º, `counter` 1 e `base_version` nulo). É o construtor ÚNICO do
    /// manifest final e da projeção que confere o teto antes de gravar blobs (`build_snapshot`,
    /// passo 3b): se os dois montassem o cabeçalho por conta própria, a projeção podia sair
    /// menor que o final (`base_version` nulo custa 62 bytes a menos que um hash).
    fn snapshot_manifest(
        &self,
        prev: Option<&Head>,
        now_ms: u64,
        files: Vec<FileEntry>,
    ) -> Manifest {
        Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: self.keys.epoch(),
            base_version: prev.map(|h| Hash32(h.id.hash)),
            merged_from: vec![],
            counter: prev.map_or(1, |h| h.manifest.counter.saturating_add(1)),
            device: self.device.clone(),
            created_at: now_ms,
            files,
        }
    }

    /// O miolo do `snapshot`: varre as pastas, envia os blobs que mudaram em relação a `prev` e
    /// grava o manifest novo (com as chaves deste `Engine`), por último. Quem chama já tem a
    /// trava do estado e já checou as pré-condições (`ensure_not_interrupted`, `guard`,
    /// divergência): é o que o `begin_epoch` reaproveita com `prev` da época nova.
    ///
    /// `old_tip` só vem na **primeira** tentativa do `begin_epoch` (sem `prev`): o `Engine` da
    /// época anterior e a ponta única dela. Sem ele o piso `ClassEmptied` e o `carried` olhariam
    /// uma lista vazia (arca#198). Com ele, a ponta velha é a base dos dois, mas o manifest novo
    /// não a cita (`base_version` segue nulo) e o `carried` é **recifrado**: a época nova não
    /// referencia blobs da anterior (ADR 0018, item 5). Ordem: varre as pastas, **confere** o
    /// `carried` (`verify_carried`, nada gravado), **recusa** `carried` mais candidatos acima de
    /// `MAX_FILES` (passo 2b, sem ler nenhum arquivo), **lê** cada candidato (1ª passada: calcula
    /// `sha256` e `size`, compara com a ponta e descarta o texto) para saber quais sobrevivem à
    /// leitura, aplica o piso `ClassEmptied` com esses sobreviventes, e só então relê e envia os
    /// blobs que mudaram (2ª passada, só os que precisam de `put`), reaplica o piso com a lista
    /// final e recifra e grava o `carried` (`reseal_carried`).
    ///
    /// `ClassEmptied` decidido na 1ª passada (a causa comum) não grava nada. Qualquer erro depois
    /// do 1º `put` (`Io` na 2ª passada, o 2º piso por corrida, falha da loja, erro no
    /// `reseal_carried`) pode deixar blobs órfãos, inofensivos sem manifest que os cite. A
    /// memória é a de um arquivo por vez (até `MAX_FILE_BYTES`), sem teto novo para a pasta toda.
    /// O arquivo pode mudar entre as passadas: o que vai por `put` tem a entrada do manifest com
    /// o `sha256` e o `size` da **2ª** leitura (o enviado); o que a 1ª achou idêntico à ponta
    /// reaproveita o blob existente com o hash da 1ª, que é o desse blob.
    async fn build_snapshot(
        &self,
        prev: Option<Head>,
        roots: &Roots,
        now_ms: u64,
        allow_empty: &[Class],
        old_tip: Option<(&Engine<S>, &Head)>,
        lock: &Option<Arc<FolderLock>>,
    ) -> Result<Snapshot, EngineError> {
        // `old_tip` é da 1ª tentativa (sem manifest da época nova) e `prev` é da retomada
        debug_assert!(prev.is_none() || old_tip.is_none());
        let prev_files: &[FileEntry] = prev.as_ref().map_or(&[], |h| &h.manifest.files);
        // a base do piso e do `carried`; o atalho `unchanged` e o `base_version` seguem em `prev`,
        // porque os ids da época velha não valem na nova
        let base_files: &[FileEntry] = old_tip.map_or(prev_files, |(_, head)| &head.manifest.files);

        // 1. varrer as classes ligadas (nada é lido nem enviado ainda)
        let mut candidates = Vec::new();
        let mut skipped = Vec::new();
        for (class, root) in roots.enabled() {
            let root = root.to_path_buf();
            let accept = self
                .scan_filters
                .iter()
                .find(|(c, _)| *c == class)
                .map(|(_, accept)| *accept);
            let scan = run(move || scan_class_with(class, &root, accept).map_err(io_error)).await?;
            candidates.extend(scan.candidates);
            skipped.extend(scan.skipped);
        }

        // 2. entradas de classes desligadas vêm da ponta como estão
        let carried: Vec<&FileEntry> = base_files
            .iter()
            .filter(|f| !roots.is_enabled(f.class))
            .collect();
        if let Some((old, _)) = old_tip {
            old.verify_carried(&carried).await?;
        }
        let candidates = dedupe(candidates, &mut skipped);

        // 2b. contagem acima de `MAX_FILES` recusa AQUI, antes da 1ª passada (que lê e calcula o
        // sha256 de todo candidato: 3 a 5 s por ciclo com 100.001 arquivos, arca#502). Conta o
        // que o manifest final levaria se ninguém sumisse: `carried` (classes desligadas) mais os
        // candidatos já sem colisão de caixa. **Mais duro que a recusa do `seal` por um ciclo:** um
        // arquivo que some ou é pulado na 1ª passada deixaria o total em `MAX_FILES` e o snapshot
        // passaria; aqui ele recusa, e o ciclo seguinte passa se o arquivo não reaparecer. Vence
        // também o `ClassEmptied` (decidido na 1ª passada) e, com os bytes também estourados, a
        // frase com ação do 3b (a contagem é vista antes). Decisão do dono, P-45 (3b), Sessão 188.
        ensure_file_count(carried.len() + candidates.len())?;

        // piso: uma classe ligada que tinha entradas e ficaria sem nenhuma só passa se o
        // consumidor autorizou. Raiz ausente já parou no scan; vazia propagaria N remoções.
        // `present` diz se a classe tem alguma entrada na lista que está sendo julgada.
        let check_floor = |present: &dyn Fn(Class) -> bool| -> Result<(), EngineError> {
            for (class, _) in roots.enabled() {
                if allow_empty.contains(&class) {
                    continue;
                }
                // só conta o que este dispositivo aplicaria: uma entrada que o filtro recusa (um
                // nome estranho publicado por outro dispositivo, ou um nome legado com caractere de
                // formatação enganoso, que o `apply` pula) não faz da pasta vazia um "esvaziei a
                // classe"
                let had = base_files
                    .iter()
                    .filter(|f| {
                        f.class == class && self.accepts(f) && !is_legacy_spoofed_name(&f.path)
                    })
                    .count();
                if had > 0 && !present(class) {
                    return Err(EngineError::ClassEmptied { class, had });
                }
            }
            Ok(())
        };

        // 3. primeira passada: lê cada candidato, calcula sha256 e tamanho, compara com a ponta e
        // descarta o texto (um arquivo em memória por vez). Quem sobrevive à leitura (`read_file`
        // pula o arquivo que sumiu ou deixou de ser comum desde o scan; a pasta que sumiu aborta)
        // é tudo de que o piso
        // depende; decidi-lo aqui garante que a recusa `ClassEmptied` não grave nenhum blob.
        struct Survivor {
            candidate: Candidate,
            sha256: Hash32,
            size: u64,
            /// O blob da ponta, se o texto lido é idêntico ao dela (nada a enviar).
            existing: Option<Hash32>,
        }
        // índice da ponta por (classe, caminho): o manifest recusa duplicata (`validate`), então
        // é uma entrada por chave. Sem ele, cada candidato varreria `prev_files` inteira (N×M).
        let prev_by_key: HashMap<(Class, &str), &FileEntry> = prev_files
            .iter()
            .map(|f| ((f.class, f.path.as_str()), f))
            .collect();
        let mut survivors = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let root = roots
                .root_of(candidate.class)
                .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))?;
            let Some(data) = read_file(&candidate, root, &mut skipped).await? else {
                continue;
            };
            let sha256 = Hash32(Sha256::digest(data.as_slice()).into());
            let size = data.len() as u64;
            let existing = prev_by_key
                .get(&(candidate.class, candidate.path.as_str()))
                .filter(|f| f.sha256 == sha256 && f.size == size)
                .map(|f| f.blob);
            survivors.push(Survivor {
                candidate,
                sha256,
                size,
                existing,
            });
        }
        check_floor(&|class| survivors.iter().any(|s| s.candidate.class == class))?;

        // 3b. teto do manifest ANTES de gravar qualquer blob (`ensure_fits`: contagem acima de
        // `MAX_FILES` e JSON acima de `MAX_MANIFEST_JSON_BYTES`): sem isto, um vault cujo JSON
        // passa do teto, ou com mais de `MAX_FILES` arquivos, cifrava e gravava cada arquivo
        // novo (id novo a cada tentativa) e só o `seal` do fim recusava, a cada ciclo do Warden:
        // blobs órfãos sem fim
        // (arca#470). A contagem acima do teto já foi recusada no passo 2b (sem ler nada), então
        // aqui o que pega de fato é o JSON; a conferência da contagem do `ensure_fits` é rede.
        // A projeção usa o que a 1ª passada já sabe (caminho, classe, sha256, tamanho)
        // e um blob de 64 hex fixos no lugar do que ainda não existe, mais as entradas das classes
        // desligadas, que o manifest final também leva. O cabeçalho vem do MESMO construtor do
        // manifest final (`snapshot_manifest`): com `base_version` nulo e `counter` 0 a projeção
        // saía até ~81 bytes menor que o final em todo snapshot com ponta, e a faixa logo acima do
        // teto reabria o laço de órfãos (auditor, arca#470). O `to_vec` do `seal` continua sendo a
        // regra que vale: a projeção só diverge se um arquivo cruzar uma casa decimal entre as
        // passadas, se um arquivo sumir entre elas (neste caso a final só encolhe: a recusa
        // daqui nunca é mais frouxa que a do `seal`, só pode ser mais dura por um ciclo), ou se o
        // `created_at`/`device` mudarem (não mudam). Só roda se algo vai ser
        // gravado antes do `seal` (um blob novo, ou o `carried` recifrado da época nova): sem
        // isso o `seal` recusa sozinho sem deixar órfão, e o caso comum do Warden (nada mudou)
        // não paga a serialização nem a falsa recusa de uma ponta de outro dispositivo.
        if old_tip.is_some() || survivors.iter().any(|s| s.existing.is_none()) {
            self.snapshot_manifest(
                prev.as_ref(),
                now_ms,
                carried
                    .iter()
                    .copied()
                    .cloned()
                    .chain(survivors.iter().map(|s| FileEntry {
                        path: s.candidate.path.clone(),
                        class: s.candidate.class,
                        blob: Hash32([0; 32]),
                        size: s.size,
                        sha256: s.sha256,
                    }))
                    .collect(),
            )
            .ensure_fits()?;
        }

        // 4. segunda passada: só relê o que precisa de `put`. Os que a 1ª passada achou idênticos
        // à ponta reaproveitam o blob existente com o sha256 e o tamanho da 1ª leitura (o blob
        // existente tem esse hash, então a entrada continua descrevendo o blob; se o arquivo
        // mudou depois, é o mesmo que mudar logo após o snapshot). Os que mudaram são relidos, e a
        // entrada usa o sha256 e o tamanho do texto desta 2ª leitura, o **enviado**: o arquivo
        // pode ter mudado entre as passadas, e a entrada tem de descrever o blob gravado.
        let mut new_blobs = 0;
        let mut files: Vec<FileEntry> = match old_tip {
            None => carried.iter().copied().cloned().collect(),
            Some(_) => Vec::new(),
        };
        for survivor in survivors {
            let Survivor {
                candidate,
                sha256,
                size,
                existing,
            } = survivor;
            let (blob, sha256, size) = match existing {
                Some(blob) => (blob, sha256, size),
                None => {
                    let root = roots
                        .root_of(candidate.class)
                        .ok_or(EngineError::Io(io::ErrorKind::InvalidInput))?;
                    let Some(data) = read_file(&candidate, root, &mut skipped)
                        .await
                        .unwrap_or_default()
                    else {
                        continue;
                    };
                    let sealed = seal(&self.keys, ObjectKind::Blob, &data)?;
                    self.store.put(&sealed.id, &sealed.bytes).await?;
                    new_blobs += 1;
                    (
                        Hash32(sealed.id.hash),
                        Hash32(Sha256::digest(data.as_slice()).into()),
                        data.len() as u64,
                    )
                }
            };
            files.push(FileEntry {
                path: candidate.path,
                class: candidate.class,
                blob,
                size,
                sha256,
            });
        }

        // o piso de novo, agora com a lista final: um arquivo que sumiu entre as passadas pode
        // esvaziar uma classe que a primeira passada ainda via cheia, e publicá-la assim seria
        // pior que deixar blobs órfãos
        check_floor(&|class| files.iter().any(|f| f.class == class))?;

        if let Some((old, _)) = old_tip {
            let resealed = self.reseal_carried(old, &carried).await?;
            new_blobs += resealed.len();
            files.extend(resealed);
        }
        files.sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));

        if let Some(head) = &prev {
            if head.manifest.files == files {
                // a pasta já é igual à cabeça: o dispositivo a aceita como estado atual
                self.remember(&head.id, lock).await?;
                return Ok(Snapshot::Unchanged {
                    head: head.id,
                    skipped,
                });
            }
        }

        // 5. o manifest vai por último: sem ele, os blobs são lixo inofensivo
        let manifest = self.snapshot_manifest(prev.as_ref(), now_ms, files);
        let sealed = manifest.seal(&self.keys)?;
        self.store.put(&sealed.id, &sealed.bytes).await?;
        self.remember_after(&sealed.id, lock).await?;
        Ok(Snapshot::Created {
            id: sealed.id,
            manifest,
            new_blobs,
            skipped,
        })
    }

    /// Primeira volta do que a rotação faz com as entradas de classes sem pasta (`self` é o
    /// engine da época **velha**): recusa, **antes de qualquer leitura da loja**, uma entrada
    /// com `size` acima de `MAX_FILE_BYTES` ou uma soma de `size` acima de `MAX_CARRIED_BYTES`
    /// (`Integrity`: não há erro próprio de tamanho), e então lê, abre e confere (`size` e
    /// `sha256` da entrada) cada blob, descartando o texto a cada volta. Não grava nada. O teto
    /// vale para o `size` **declarado** no manifest; a loja devolve o objeto inteiro, então um
    /// blob maior que o declarado só é recusado depois de lido.
    async fn verify_carried(&self, carried: &[&FileEntry]) -> Result<(), EngineError> {
        let mut total: u64 = 0;
        for entry in carried {
            total = total.saturating_add(entry.size);
            if entry.size > MAX_FILE_BYTES || total > MAX_CARRIED_BYTES {
                return Err(EngineError::Integrity);
            }
        }
        for entry in carried {
            self.plain_blob(entry).await?;
        }
        Ok(())
    }

    /// Segunda volta (`self` é o engine da época **nova**): relê cada blob carried, abre com as
    /// chaves de `old` (conferindo de novo `size` e `sha256`), cifra com as chaves deste engine
    /// e grava, e a entrada sai com o blob novo. Só roda depois de `old.verify_carried` e do
    /// piso `ClassEmptied`. Um erro no meio deixa só blobs órfãos da época nova, que nenhum
    /// manifest cita e que uma nova tentativa não reaproveita (o nonce é aleatório: ela grava
    /// outros). O `path` de cada entrada vai **como está**, inclusive um nome legado com
    /// caractere de formatação (P-42b, opção A da etapa 2: tolerar na leitura): o nome some do
    /// manifest só quando um dispositivo com a classe ligada faz `snapshot`, já que o `scan` o
    /// pula.
    async fn reseal_carried(
        &self,
        old: &Engine<S>,
        carried: &[&FileEntry],
    ) -> Result<Vec<FileEntry>, EngineError> {
        let mut resealed = Vec::with_capacity(carried.len());
        for entry in carried {
            let plain = old.plain_blob(entry).await?;
            let sealed = seal(&self.keys, ObjectKind::Blob, &plain)?;
            self.store.put(&sealed.id, &sealed.bytes).await?;
            resealed.push(FileEntry {
                blob: Hash32(sealed.id.hash),
                ..(*entry).clone()
            });
        }
        Ok(resealed)
    }

    /// Inicia a época seguinte com `new_key` (ADR 0018, itens 4 e 5): publica um snapshot
    /// **completo** da pasta viva (`base_version = null`, todos os blobs recifrados) com as
    /// chaves da época atual + 1 e devolve um `Engine` novo com elas (as chaves de um `Engine`
    /// são imutáveis). `new_key` tem de derivar subchaves **diferentes** das atuais
    /// (`KeyNotRotated`); sem época seguinte, `EpochOverflow`. Pré-condições do `snapshot`:
    /// `Rollback`, `Diverged` (mais de uma ponta ou manifest ilegível), `Interrupted`, e nenhuma
    /// época mais nova sem reconhecer (`NeedsNewKey`). O estado, se ligado, passa para a época
    /// nova. **Retomável:** se uma tentativa anterior já publicou o manifest da época nova e
    /// caiu antes de gravar o estado, repetir com a mesma chave o adota (`Unchanged`) em vez de
    /// publicar outro; se a pasta mudou, o manifest novo vem sobre ele. **Primeira tentativa:** o
    /// manifest novo não tem base (`base_version = null`), mas a ponta velha (já validada) é a base
    /// do piso `ClassEmptied` e das entradas das classes **sem pasta** neste dispositivo, que vão
    /// para a época nova recifradas (decifradas com as chaves atuais e cifradas com as novas;
    /// `Integrity` ou `MissingObject` se um blob não confere, ou se a soma dos tamanhos passa de
    /// `MAX_CARRIED_BYTES`, sem gravar nada). **Só a ponta aceita:** se alguma entrada da ponta é
    /// de classe sem pasta, a ponta tem de ser o manifest que o dispositivo aceitou
    /// (`with_state`, `last_accepted`, ou fusão equivalente a ele); sem estado, ou com uma ponta
    /// que não é a aceita, `HeadNotAccepted { class }`, sem gravar nada (um consumidor deve tratá-lo
    /// como "sincronize primeiro"). **Exige `with_state`** quando há entrada de classe sem pasta;
    /// sem essa entrada o erro não existe (o Vault de um dispositivo que tem as três pastas
    /// rotaciona sem estado). `allow_empty` não
    /// existe aqui: uma classe esvaziada de propósito não tem saída (limite conhecido). O
    /// `Engine` antigo não deve mais ser usado depois do sucesso (ele vê a época nova como
    /// `NeedsNewKey`). **Reconhecimentos:** o `Engine` novo herda os **reconhecidos**
    /// (`acknowledge_foreign`) **e os pendentes** (anotados pelo `pull`) do velho, também sem
    /// `with_state` (onde vivem só na memória), então sem estado o comportamento é o mesmo de com
    /// estado **enquanto o processo vive**. Diferenças reais: (i) com estado `pull` e `begin_epoch`
    /// se serializam pela trava (o outro dá `Busy`), sem estado há a corrida; (ii) reiniciar o
    /// processo perde tudo sem estado, então a retomada depois de uma queda volta a ser fail-open
    /// até o próximo `pull`; (iii) depois do `begin_epoch` o velho e o novo têm cópias separadas
    /// (um `acknowledge_foreign` posterior em um não chega ao outro; com estado o arquivo é o
    /// mesmo). O reconhecimento segue por `(época, id)`: um id novo de época mais nova ainda
    /// veta, e um pendente não reconhecido também (inclusive na retomada).
    pub async fn begin_epoch(
        &self,
        new_key: &VaultKey,
        roots: &Roots,
        now_ms: u64,
    ) -> Result<(Engine<S>, Snapshot), EngineError>
    where
        S: Clone,
    {
        roots.check_disjoint()?;
        let next = Engine {
            store: self.store.clone(),
            keys: self.keys.next(new_key)?,
            device: self.device.clone(),
            state: self.state.clone(),
            filters: self.filters.clone(),
            scan_filters: self.scan_filters.clone(),
            foreign_memory: Mutex::new(ForeignAcks::default()),
            foreign_seen: Mutex::new(Seen::new(MAX_SEEN)),
            judged_seen: Mutex::new(Seen::new(MAX_SEEN)),
            rejected_seen: Mutex::new(RejectedCache::new(MAX_REJECTED)),
            pull_max_bytes: self.pull_max_bytes,
            pull_max_objects: self.pull_max_objects,
            pull_start: self.pull_start,
            push_max_bytes: self.push_max_bytes,
            opened: Mutex::new(HashMap::new()),
        };
        // uma trava só: pedi-la de novo (pelo `snapshot` do `next`) daria `Busy` contra mim mesmo
        let _state_lock = self.lock_state().await?;
        // Sem `with_state` os reconhecimentos vivem só na memória do `Engine` (ADR 0018, item 5):
        // o `next` herda **tudo** do velho (reconhecidos e pendentes, clone puro), senão um
        // forjado de época 3 já reconhecido vetaria a rotação. Os pendentes (vistos pelo `pull`,
        // não reconhecidos) também passam: descartá-los deixaria a retomada, em que só o
        // `next.load()` roda, sem o veto que o arquivo `.foreign` já dá com `with_state`.
        // Sem `with_state` não há trava (`lock_state` devolve `None`). O clone é um instante só
        // (o guarda do `Mutex` cai no `;`, sem `await` entre ler e atribuir). Corrida: um
        // reconhecimento feito depois do clone não chega ao `next`, e isso é fail-closed (veta).
        // Um pendente anotado por um `pull` concorrente **depois** do clone não vale para esta
        // chamada: na primeira tentativa o `self.load()` ainda o pega, se a anotação ocorrer antes
        // dele; na retomada só o `next.load()` roda e a rotação passa nesta chamada (fail-open por
        // esta chamada; o próximo `pull` só o traz de volta se o remoto ainda o mostrar, porque o
        // `foreign_seen` do `next` nasce vazio; o `judged_seen` também).
        let inherited = self.foreign_memory.lock().unwrap().clone();
        *next.foreign_memory.lock().unwrap() = inherited;
        ensure_not_interrupted(roots)?;

        // manifests da época nova que abrem com a chave nova (tentativa anterior que caiu)
        let Loaded { readable: own, .. } = next.load().await?;
        let (prev, old_tip) = if own.is_empty() {
            // as pré-condições do `snapshot`, com as chaves e o estado da época atual
            let state = self.load_state().await?;
            let loaded = self.load().await?;
            let Loaded {
                readable, rejected, ..
            } = self.with_accepted(loaded, state.as_ref()).await?;
            let heads = tips_ref(&readable);
            guard(state.as_ref(), &readable, &heads)?;
            if heads.len() > 1 || !rejected.is_empty() {
                return Err(EngineError::Diverged {
                    tips: heads.len(),
                    rejected: rejected.len(),
                });
            }
            // sem `prev` (o manifest novo não tem base), mas a ponta velha, já validada, é a base
            // do piso `ClassEmptied` e do `carried` recifrado (arca#198)
            let old_tip = heads.into_iter().next();
            // o que a rotação recifra só pode vir da ponta que o dispositivo aceitou; sem estado,
            // ninguém sabe qual foi
            if let Some(tip) = &old_tip {
                if let Some(class) = first_class_without_folder(tip, roots) {
                    let accepted = state
                        .as_ref()
                        .is_some_and(|state| is_accepted_tip(state, &readable, tip));
                    if !accepted {
                        return Err(EngineError::HeadNotAccepted { class });
                    }
                }
            }
            (None, old_tip)
        } else {
            // O `guard` não roda: o estado guarda uma ponta da época velha e `satisfied` sem
            // pontas dá `Rollback`. Objeto ilegível da época nova (forjado) não veta a rotação.
            let heads = tips_ref(&own);
            if heads.len() > 1 {
                return Err(EngineError::Diverged {
                    tips: heads.len(),
                    rejected: 0,
                });
            }
            (heads.into_iter().next(), None)
        };
        let old_tip = old_tip.as_ref().map(|head| (self, head));
        let snapshot = next
            .build_snapshot(prev, roots, now_ms, &[], old_tip, &_state_lock)
            .await?;
        Ok((next, snapshot))
    }

    /// Leva a pasta viva do estado `from` (o manifest que ela reflete; `None` = nenhum) ao de
    /// `to`: cria, atualiza e remove só o que difere, tudo ou nada. Recusa com `LocalChanges`
    /// se um arquivo do diff já foi alterado no disco, sem escrever nada. Com época estrangeira
    /// pendente (não reconhecida), recusa com `NeedsNewKey`, com ou sem `with_state` (ADR 0018
    /// item 3 e atualização item 1). Limite: sem `with_state` a pendência vive só na memória
    /// deste `Engine`, então só recusa depois de um `pull` na mesma instância (um `Engine` novo
    /// sem `pull` ainda aplica) e, sem a trava do estado, um `pull` concorrente pode anotá-la
    /// depois de o `apply` passar do `load()`. `from` e `to` são abertos com as chaves **deste**
    /// `Engine`: um `from` de outra época dá `WrongKeyEpoch` e nada é escrito (o `apply` não abre
    /// manifest de outra época). Quem troca de época (`begin_epoch`, troca de chave) passa
    /// `from = None`, e então: o que a época antiga tinha e a nova não tem **não** vira `Remove`;
    /// e tudo o que `to` lista é `Create`, de modo que um arquivo que já existe na pasta com texto
    /// diferente recusa o `apply` inteiro com `LocalChanges` (um igual conta como já aplicado).
    /// O Warden, na troca de chave, grava o ponteiro da pasta no 1º manifest da época nova
    /// (`arca_replace_key`), então o `from` seguinte é `Some(esse manifest)` e um arquivo
    /// existente vira `Update`, não `Create`. O erro não protege as remoções (quem passa `None` as perde do mesmo jeito): só obriga o
    /// chamador a escolher `None` de propósito.
    ///
    /// **Metadados que não sobrevivem (P-46 9):** todo arquivo criado ou atualizado é um arquivo
    /// novo (`write_atomic`, `0600`, depois posto no lugar), e o manifest só guarda caminho,
    /// classe, tamanho e `sha256` (`FileEntry` não tem campo de modo). Então um `Update` troca o
    /// modo do original por `0600` (o bit de execução some; o modo fixado por teste em
    /// `applied_files_are_0600_and_created_folders_0700`) e, por leitura (sem teste), ACLs e
    /// xattrs do original não passam para o novo, e os outros hardlinks do original seguem com o
    /// conteúdo antigo. Arquivo fora do diff não é tocado e mantém tudo.
    ///
    /// **O `plan` roda antes da trava das raízes (P-46 8):** as raízes a travar saem do resultado
    /// do `plan` (`distinct_roots`), então ele lê o disco sem trava. O que o `plan` marca para
    /// executar é conferido de novo no `commit` (`Update` e `Remove` contra `from_sha`, `Create`
    /// sem sobrescrever), então uma troca no meio-tempo vira `LocalChanges`. O que ele marca como
    /// já no estado de destino (`unchanged`) **não é relido**: se outro processo sobre as mesmas
    /// raízes, **sem o mesmo arquivo de estado** (com `with_state` os `apply` se serializam), desfaz
    /// o seu `apply` depois do nosso `plan`, o item segue contado como `unchanged` e o arquivo
    /// fica no estado antigo. O `plan` também pode pegar esse outro `apply` no meio e devolver
    /// `LocalChanges` à toa (repetir resolve). Limite lido no código, não reproduzido: não há
    /// gancho entre o `plan` e a trava.
    pub async fn apply(
        &self,
        from: Option<&ObjectId>,
        to: &ObjectId,
        roots: &Roots,
    ) -> Result<Applied, EngineError> {
        roots.check_disjoint()?;
        let _state_lock = self.lock_state().await?;
        ensure_not_interrupted(roots)?;
        let state = self.load_state().await?;
        let from_manifest = match from {
            Some(id) => Some(self.read_manifest(id).await?),
            None => None,
        };
        let to_manifest = self.read_manifest(to).await?;
        // época estrangeira pendente recusa (`NeedsNewKey`) com ou sem estado (ADR 0018 item 3 e
        // atualização item 1: sem estado a pendência vive na memória do `Engine`, então só vale
        // depois de um `pull` nesta instância)
        let loaded = self.load().await?;
        // adotar um manifest só vale se ele continua a história já aceita (voltar a uma versão
        // mais velha é `restore`)
        if let Some(state) = &state {
            let Loaded { readable, .. } = self.with_accepted(loaded, Some(state)).await?;
            if !descends(state, &readable, to) {
                return Err(EngineError::Rollback);
            }
        }
        let enabled = roots.enabled();

        // o diff por (classe, path), só das classes com pasta ligada
        let index = |files: &'_ [FileEntry]| -> BTreeMap<(Class, String), FileEntry> {
            files
                .iter()
                .map(|f| ((f.class, f.path.clone()), f.clone()))
                .collect()
        };
        let from_ix = index(from_manifest.as_ref().map_or(&[], |m| &m.files));
        let to_ix = index(&to_manifest.files);
        let keys: BTreeSet<&(Class, String)> = from_ix.keys().chain(to_ix.keys()).collect();
        let mut items = Vec::new();
        let mut same = 0;
        let mut skipped = 0;
        for key in keys {
            let Some((_, root)) = enabled.iter().find(|(class, _)| *class == key.0) else {
                continue;
            };
            let (f, t) = (from_ix.get(key), to_ix.get(key));
            // entrada que o filtro recusa (de um lado ou do outro): o arquivo local fica como está
            if f.is_some_and(|e| !self.accepts(e)) || t.is_some_and(|e| !self.accepts(e)) {
                continue;
            }
            // nome legado com caractere de formatação enganoso: nunca vira arquivo, e fica contado
            if is_legacy_spoofed_name(&key.1) {
                skipped += 1;
                continue;
            }
            // o nome de um temporário do próprio `apply` não pode ser destino nem origem
            if is_reserved_name(key.1.rsplit('/').next().unwrap_or(&key.1)) {
                return Err(EngineError::ReservedName);
            }
            let kind = match (f, t) {
                (Some(f), Some(t)) if f.sha256 == t.sha256 => {
                    same += 1;
                    continue;
                }
                (Some(_), Some(_)) => Kind::Update,
                (None, Some(_)) => Kind::Create,
                (Some(_), None) => Kind::Remove,
                (None, None) => continue,
            };
            items.push(Item {
                kind,
                root: root.to_path_buf(),
                dest: safe_join(root, &key.1)?,
                from: f.cloned(),
                to: t.cloned(),
            });
        }

        // 1. conferir o disco sem escrever
        let (planned, already) = run(move || plan(items)).await?;
        let counts = |kind: Kind| planned.iter().filter(|p| p.kind == kind).count();
        let applied = Applied {
            created: counts(Kind::Create),
            updated: counts(Kind::Update),
            removed: counts(Kind::Remove),
            unchanged: same + already,
            skipped,
        };

        // 2. diário em disco (P-27): se o processo morrer daqui em diante, `recover` sabe voltar
        let journal_roots = distinct_roots(&planned);
        let (p, r) = (planned.clone(), journal_roots.clone());
        // o mesmo id em todos os diários: a recuperação decide por `apply`, não por raiz (P-33 2)
        let group = ApplyGroup::new(journal_roots.len())?;
        let g = group.clone();
        // trava as raízes que já existem **antes** do diário: um `recover` de outro processo que
        // visse o diário `open` deste `apply` o desfaria no meio (P-33 item 7); a trava fica até o
        // fim da função, inclusive nos erros
        let lock_dirs = journal_roots.clone();
        let locks = run(move || lock_roots(&lock_dirs)).await?;
        // raiz que ainda não existe é criada aqui (o diário mora nela, e a trava dela também) e
        // sai de novo se falhar
        let (created, journal_dirs, _locks) = run(move || {
            let mut locks = locks;
            let opened = open_journals(&r, &p, &g, &mut locks)?;
            Ok((opened.created, opened.dirs, locks))
        })
        .await?;
        let journals = Journals {
            roots: journal_roots,
            created,
        };

        // 3. buscar, verificar e gravar o conteúdo novo ao lado dos destinos
        let mut log = Vec::new();
        for p in planned.iter().filter(|p| p.kind != Kind::Remove) {
            let Some(entry) = &p.to else { continue };
            let plain = match self.plain_blob(entry).await {
                Ok(plain) => plain,
                Err(e) => return Err(abandon(log, e, journals).await),
            };
            let one = p.clone();
            let (back, result) = with_log(log, move |log| stage(log, &one, &plain)).await;
            log = back;
            if let Err(e) = result {
                return Err(abandon(log, e, journals).await);
            }
        }

        // 4. trocar e marcar o diário como `committed`; qualquer falha devolve tudo como estava
        let (all, marked) = (planned.clone(), journals.roots.clone());
        let (log, result) = with_log(log, move |log| {
            commit(log, &all)?;
            let marks = mark_committed(&marked, &all, &group, &journal_dirs);
            if marks.is_err() {
                // o marcador `committed` não pode ficar no disco enquanto o desfazer corre (P-46 6)
                demote_committed(&marked);
            }
            marks
        })
        .await;
        if let Err(e) = result {
            return Err(abandon(log, e, journals).await);
        }
        run(move || {
            close_apply(&planned, &journals.roots);
            Ok(())
        })
        .await?;
        self.remember_after(to, &_state_lock).await?;
        Ok(applied)
    }

    /// Recupera um `apply` interrompido nas pastas ligadas de `roots` (P-27): desfaz a troca
    /// pela metade, ou termina a que já valeu. Nunca sobrescreve nem apaga o que não bate com
    /// o diário, **fora** os temporários órfãos do `write_atomic` (`.tmp-<16 hex minúsculo>`,
    /// arquivo regular). Depois de recuperar as raízes, ainda sob a mesma trava, varre a árvore
    /// inteira de cada raiz ligada e apaga esses temporários, com ou sem diário (P-44 5, P-25):
    /// sem seguir link, ignorando nome não-UTF-8 (e pasta com esse nome), link, pasta e outros
    /// tipos, e sem descer pasta cujo caminho relativo passe do teto do manifest
    /// (`MAX_PATH_BYTES`). Se a varredura falhar (erro ao abrir, listar ou apagar), devolve
    /// `Io(kind)` (P-44 (3): o Warden mostra o texto genérico) e **mantém os diários**, então a
    /// próxima tentativa reporta de novo `kept`/`completed`; os temporários vêm antes de os
    /// diários saírem, e a varredura para no primeiro erro. O `FileCredentialStore` do Warden
    /// grava login com o mesmo `.tmp-<16 hex>` na raiz `secret` sem a trava da arca: a varredura
    /// pode apagar esse temporário vivo, então o Warden precisa parar de usar esse nome (ou
    /// pegar a trava/retentar) antes de subir o `rev`. Idempotente. Se não conseguir apagar um
    /// original de lado já substituído (`unlink` ou `stat` com erro que não seja "não existe"),
    /// devolve `CleanupBlocked` (ou `FolderBlocked`, se nem a pasta do destino abre, nas duas
    /// fases) e **mantém todos os diários** (P-44): enquanto a causa durar, o `apply` e o
    /// `snapshot` seguem recusando com `Interrupted`; o que já tinha ido para `kept` nesta
    /// tentativa fica anotado no diário e volta a ser reportado quando o `recover` conseguir
    /// terminar (P-44 1).
    pub async fn recover(&self, roots: &Roots) -> Result<Recovered, EngineError> {
        // pastas iguais em duas classes são uma raiz só: o mesmo diário não entra duas vezes
        // (P-46 a). Mantém a ordem das classes; só tira a repetição exata.
        let mut dirs: Vec<PathBuf> = Vec::new();
        for (_, root) in roots.enabled() {
            if !dirs.iter().any(|d| d == root) {
                dirs.push(root.to_path_buf());
            }
        }
        run(move || {
            // um `apply` vivo (deste ou de outro processo) tem a trava: o diário dele não é de uma
            // queda, e desfazê-lo aqui quebraria o `apply` (P-33 item 7)
            let _locks = lock_roots(&dirs)?;
            let done = recover_all(&dirs)?;
            Ok(Recovered {
                rolled_back: done.rolled_back,
                completed: done.completed,
                kept: done.kept,
            })
        })
        .await
    }

    /// Grava, em `dir/<classe>/<path>.conflito-<dispositivo>-<16 hex do sha256>`, o texto claro
    /// dos perdedores de conflito das classes `config` e `secret` (ADR 0010), fora das pastas
    /// das classes. Idempotente; `dir` dentro de uma pasta de classe ligada é recusado.
    /// O perdedor de uma classe sem raiz em `roots` é pulado sem ser decifrado nem contado
    /// (P-37): quem não liga `secret` não guarda segredo em texto claro. Quem perdeu tem a
    /// raiz e grava a própria cópia ao aplicar (`conflicts_between`).
    ///
    /// No Unix, a descida pelas subpastas de `dir` e as gravações são ancoradas no `Folder` de
    /// `dir` (P-41). Limites: a conferência (`check_conflicts_dir`), a criação
    /// (`create_root_dir`) e a abertura do próprio `dir` são por caminho; quem puder criar ou
    /// renomear `dir` ou um ancestral dele (o mesmo usuário, ou outro se a pasta-pai for
    /// gravável por ele, o que não é conferido) pode pôr ali um link ou outra pasta entre elas.
    /// O dono de `dir` não é conferido, só o modo. Fora do Unix o `Folder` é um caminho, e a
    /// troca de uma subpasta também não é barrada.
    pub async fn save_conflict_losers(
        &self,
        conflicts: &[Conflict],
        dir: &Path,
        roots: &Roots,
    ) -> Result<SavedLosers, EngineError> {
        // `vault` já tem a cópia no manifest; remoção-vs-edição não tem perdedor com texto;
        // classe sem raiz neste dispositivo não recebe cópia
        let losers: Vec<(&Conflict, &FileEntry)> = conflicts
            .iter()
            .filter(|c| matches!(c.class, Class::Config | Class::Secret))
            .filter(|c| roots.is_enabled(c.class))
            .filter_map(|c| c.loser.as_ref().map(|loser| (c, loser)))
            .collect();
        if losers.is_empty() {
            return Ok(SavedLosers {
                saved: 0,
                already: 0,
            });
        }

        let live_roots: Vec<PathBuf> = roots
            .enabled()
            .into_iter()
            .map(|(_, root)| root.to_path_buf())
            .collect();
        let conflicts_dir = dir.to_path_buf();
        let (checked_dir, checked_roots) = (conflicts_dir.clone(), live_roots.clone());
        run(move || check_conflicts_dir(&checked_dir, &checked_roots)).await?;

        // busca e confere tudo antes de gravar qualquer coisa
        let mut to_write: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
        for (conflict, loser) in losers {
            validate_device(&conflict.loser_device)?;
            let plain = self.plain_blob(loser).await?;
            let class_dir = match conflict.class {
                Class::Config => "config",
                _ => "secret",
            };
            let hex: String = loser.sha256.0[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            // nome legado (P-42b): o disco não recebe o caractere recusado (o `list` e o `clear`
            // só leem com `validate_path_shape` as cópias antigas que já o têm).
            // Nome longo (P-46 11): o último componente é cortado para o sufixo caber em 255
            // bytes; o caminho inteiro com `<classe>/` e o sufixo acima de 4096 segue recusado
            // por `validate_path` (limite conhecido: derruba o lote).
            let relative = format!(
                "{class_dir}/{}",
                fit_copy_name(
                    &conflict_copy_base(&conflict.path),
                    &format!(".conflito-{}-{hex}", conflict.loser_device)
                )
            );
            // a mesma validação do `safe_join` de antes (sem `..`, sem componente vazio) e a
            // gravação é ancorada no `Folder` aberto de `dir` (P-41)
            validate_path(&relative)?;
            to_write.push((relative, plain));
        }

        run(move || {
            // depois do download dos blobs (que pode demorar): confere a pasta de novo
            check_conflicts_dir(&conflicts_dir, &live_roots)?;
            // passo 1: decide tudo, sem escrever. Um destino que já existe como arquivo conta
            // como já salvo (inclusive uma cópia que a pessoa editou: nunca é tocada); algo que
            // não é arquivo para o lote inteiro aqui, antes de gravar o primeiro.
            let mut root = open_conflicts_root(&conflicts_dir)?;
            let mut pending: Vec<&(String, Zeroizing<Vec<u8>>)> = Vec::new();
            let mut seen = HashSet::new();
            let mut saved = SavedLosers {
                saved: 0,
                already: 0,
            };
            for item in &to_write {
                if !seen.insert(item.0.clone()) {
                    saved.already += 1;
                    continue;
                }
                let needs = match &root {
                    None => true,
                    Some(root) => match open_loser_parent(root, &item.0, false)? {
                        None => true,
                        Some(parent) => needs_write_in(&parent, loser_name(&item.0))?,
                    },
                };
                if needs {
                    pending.push(item);
                } else {
                    saved.already += 1;
                }
            }
            #[cfg(all(test, unix))]
            run_conflicts_write_hooks(&conflicts_dir);
            // passo 2: grava, sempre pelo `Folder` (no Unix, trocar subpasta por link no meio não
            // redireciona a gravação)
            for (relative, plain) in pending {
                if root.is_none() {
                    let mut created = Vec::new();
                    create_root_dir(&conflicts_dir, &mut created).map_err(io_error)?;
                    root = open_conflicts_root(&conflicts_dir)?;
                    if root.is_none() {
                        return Err(EngineError::Io(io::ErrorKind::NotFound));
                    }
                }
                let root_folder = root
                    .as_ref()
                    .ok_or(EngineError::Io(io::ErrorKind::NotFound))?;
                let parent = open_loser_parent(root_folder, relative, true)?
                    .ok_or(EngineError::Io(io::ErrorKind::NotFound))?;
                // `false`: o destino apareceu depois do passo 1 e conta como já salvo
                if write_loser_in(&parent, loser_name(relative), plain)? {
                    saved.saved += 1;
                } else {
                    saved.already += 1;
                }
            }
            Ok(saved)
        })
        .await
    }

    /// As cópias de perdedores (`config` e `secret`) que `save_conflict_losers` gravou em `dir`
    /// (P-28). `dir` passa pelas mesmas recusas da gravação (`UnsafeConflictsDir`).
    pub async fn list_conflict_losers(
        &self,
        dir: &Path,
        roots: &Roots,
    ) -> Result<Vec<LoserCopy>, EngineError> {
        let (dir, live) = (dir.to_path_buf(), live_dirs(roots));
        run(move || {
            check_conflicts_dir(&dir, &live)?;
            losers::list(&dir)
        })
        .await
    }

    /// Aponta onde `list_conflict_losers` parou de descer: para cada árvore de `dir/config` e
    /// `dir/secret` mais funda que o corte da listagem, a pasta do primeiro nível que ela não lê
    /// (profundidade 65), em ordem estável. Só as que têm algo dentro; não desce além dela (uma
    /// que só tem pastas vazias dentro também é apontada).
    ///
    /// **Não prova que há uma cópia lá**: diz só "a listagem não olhou aqui". Quem mostra isto à
    /// pessoa deve dizer "pode haver" (uma cópia gravada a mais de 64 níveis fica em texto claro,
    /// mas esta pasta pode ter outra coisa). Nada no app faz o aviso sumir: só mover ou apagar a
    /// pasta por fora.
    ///
    /// O que está lá embaixo não é listado, então não chega ao `clear_conflict_losers` pelo fluxo
    /// `list_*` → `clear_*`. Mas o `clear_conflict_losers` **não tem teto de profundidade** (abre
    /// a pasta por `open_beneath`, sem `MAX_DEPTH`; lido, sem teste): uma `LoserCopy` montada à
    /// mão a 70 níveis seria apagada.
    ///
    /// Falha fechada: lê a própria pasta de profundidade 65, que `list_conflict_losers` nunca lê,
    /// e um erro de E/S nela (pasta sem permissão) devolve `Err` para a chamada inteira. Quem cai
    /// sempre nisso é quem tem uma pasta de corte ilegível; sai dando permissão a ela, movendo ou
    /// apagando a pasta por fora. `dir` passa pelas mesmas recusas da gravação
    /// (`UnsafeConflictsDir`).
    pub async fn list_conflict_losers_too_deep(
        &self,
        dir: &Path,
        roots: &Roots,
    ) -> Result<Vec<PathBuf>, EngineError> {
        let (dir, live) = (dir.to_path_buf(), live_dirs(roots));
        run(move || {
            check_conflicts_dir(&dir, &live)?;
            losers::list_too_deep(&dir)
        })
        .await
    }

    /// Apaga as cópias de `copies` que ainda são o que a arca gravou (P-28). Revalida cada item
    /// no disco: fora de `dir/config` e `dir/secret`, link, nome fora do padrão ou cópia que a
    /// pessoa editou nunca são apagados (ficam em `skipped`). Idempotente.
    pub async fn clear_conflict_losers(
        &self,
        dir: &Path,
        roots: &Roots,
        copies: &[LoserCopy],
    ) -> Result<ClearReport, EngineError> {
        let (dir, live, copies) = (dir.to_path_buf(), live_dirs(roots), copies.to_vec());
        run(move || {
            check_conflicts_dir(&dir, &live)?;
            losers::clear(&dir, &copies)
        })
        .await
    }

    /// Apaga os temporários órfãos (`.tmp-<16 hex minúsculo>`, arquivo regular) da pasta de
    /// conflitos `dir`, em toda a árvore até o limite de caminho do manifest (`MAX_PATH_BYTES`,
    /// ver `remove_orphan_temporaries`) (P-25). Dois lugares os deixam se o processo
    /// morre no meio: `save_conflict_losers` (grava o temporário e depois o move) e
    /// `clear_conflict_losers` (renomeia a cópia para `.tmp-<hex>` e depois a apaga). O `.tmp-`
    /// pode ter o texto claro de um perdedor (`config` ou `secret`) ou, no caso do `clear`, a
    /// versão que a pessoa editou. `list_conflict_losers` não o enxerga e o `recover` não varre
    /// esta pasta (ela fica fora das pastas de classe). Devolve quantos apagou.
    ///
    /// **Tem de rodar serializada com `save_conflict_losers`, `clear_conflict_losers` e
    /// `list_conflict_losers`** (no Warden, sob o `sync_lock`); a arca não impõe isso, pois a
    /// pasta de conflitos não tem trava de escrita. Só apaga o que tem idade (agora menos o
    /// mtime) **igual ou maior** que `min_age`, e a idade protege só o temporário do `save`, que
    /// nasce com o mtime de agora. O do `clear` é um `rename` e herda o mtime da cópia (o do
    /// `save` ou o da edição da pessoa), então pode já nascer "velho" (o comum, se a cópia tem
    /// mais de `min_age`): uma varredura concorrente o apaga antes de o `clear` devolver ou
    /// apagar a cópia.
    ///
    /// **Também apaga os arquivos que o `clear` deixou de propósito** (`ClearReport.kept`: o
    /// `clear` não conseguiu devolver a edição da pessoa e a deixou em `.tmp-<hex>`). Quem chama
    /// precisa ter avisado a pessoa antes (limite aceito, P-25).
    ///
    /// `min_age` tem de ser de horas, pelos mesmos limites do `DiskStore::sweep_orphans`
    /// (`SystemTime` não é monotônico; NFS, SMB e FAT deslocam a idade; processo congelado).
    /// Temporário com mtime no futuro, ou que o sistema não dá (`None`), não é apagado, nem com
    /// `min_age` zero. Ignora link, pasta e qualquer nome fora do padrão (vistos na listagem ou
    /// no `stat`), e não desce por link; o próprio `dir` é seguido se for um link, como em
    /// `save`/`list`/`clear`. `dir` passa pelas mesmas recusas da gravação
    /// (`UnsafeConflictsDir`); uma pasta que não existe devolve `Ok(0)`. Um erro de E/S ao ler a
    /// pasta, ao ler o mtime ou ao apagar sobe como `Err` e para a varredura, com duas classes de
    /// exceção que são puladas sem erro: o `NotFound` (um temporário, ou uma entrada da
    /// listagem, que sumiu no meio: o que sobra daquela pasta também é pulado, e a contagem sai
    /// menor) e uma subpasta que virou link ou arquivo no meio. Uma entrada trocada por pasta
    /// entre o `stat` e o `unlink` ainda dá `EISDIR` e para a varredura. Nada no código chama
    /// este método ainda.
    pub async fn sweep_conflict_orphans(
        &self,
        dir: &Path,
        roots: &Roots,
        min_age: Duration,
    ) -> Result<usize, EngineError> {
        self.sweep_conflict_orphans_at(SystemTime::now(), dir, roots, min_age)
            .await
    }

    /// O corpo de `sweep_conflict_orphans` com o relógio como parâmetro, para os testes fixarem o
    /// instante.
    async fn sweep_conflict_orphans_at(
        &self,
        now: SystemTime,
        dir: &Path,
        roots: &Roots,
        min_age: Duration,
    ) -> Result<usize, EngineError> {
        let (dir, live) = (dir.to_path_buf(), live_dirs(roots));
        run(move || {
            check_conflicts_dir(&dir, &live)?;
            remove_orphan_temporaries(&dir, Some((now, min_age)), true)
        })
        .await
    }

    /// Apaga os temporários órfãos (`.tmp-<16 hex minúsculo>`, arquivo regular) que o processo
    /// deixa na **pasta do arquivo de estado** (`with_state`) se morre no meio de uma gravação do
    /// estado, do `<estado>.foreign` ou do `<estado>.seen` (P-56 5). Só essa pasta: não desce em
    /// subpasta e não segue link nas entradas (a própria pasta é seguida se for um link, como na
    /// gravação). Sem `with_state`, devolve `Ok(0)` sem tocar em nada. Devolve quantos apagou.
    ///
    /// No Unix roda com a trava do estado (`Busy` se outro a segura) e, como as demais operações
    /// que a pegam, cria a pasta e o `<estado>.lock` se faltarem; a trava fica presa até o
    /// apagamento acabar, mesmo que a chamada seja cancelada. **Fora do Unix não há trava** (nunca
    /// dá `Busy`, não cria o `.lock`) e a pasta é acessada por caminho: só a idade protege. A
    /// trava também não cobre quem grava sem ela (`DeviceState::save` é público; uma chamada de
    /// `pull`, `snapshot`, `merge`, `apply`, `begin_epoch` ou `acknowledge_foreign` cancelada
    /// segura a trava até a gravação em andamento terminar, P-56 (6)): esses temporários vivos só
    /// a idade protege.
    ///
    /// `Io(InvalidInput)`, sem tocar em nada, se o caminho do estado não nomeia um arquivo (`""`,
    /// `/`, `..`) ou se o nome do arquivo é ele mesmo um `.tmp-<16 hex>`: a varredura o apagaria,
    /// e sem o estado a proteção contra rollback some sem erro.
    ///
    /// Só apaga o que tem idade (agora menos o mtime) **igual ou maior** que `min_age`, que tem de
    /// ser de horas, pelos limites do `DiskStore::sweep_orphans`. **Se a pasta é compartilhada com
    /// outros programas, um arquivo deles com esse mesmo nome e velho o bastante também é
    /// apagado.** Mtime no futuro, ou que o sistema não dá, fica. Um erro de E/S sobe e para a
    /// varredura, sem contar o que já saiu. Um `NotFound` de algo que sumiu no meio não é erro,
    /// mas, se é na listagem, a pasta inteira é pulada: `Ok(0)` não prova que não há órfão. Nada
    /// no código chama este método.
    pub async fn sweep_state_orphans(&self, min_age: Duration) -> Result<usize, EngineError> {
        self.sweep_state_orphans_at(SystemTime::now(), min_age)
            .await
    }

    async fn sweep_state_orphans_at(
        &self,
        now: SystemTime,
        min_age: Duration,
    ) -> Result<usize, EngineError> {
        let Some(state) = self.state.clone() else {
            return Ok(0);
        };
        // recusa antes da trava: `""`, `/` e `..` não nomeiam um arquivo (a pasta a varrer não
        // seria a do estado), e um estado com nome de temporário seria apagado pela varredura
        let dir = match (state.file_name(), state.parent()) {
            (Some(name), Some(parent)) if !name.to_str().is_some_and(is_temp_name) => parent,
            _ => return Err(EngineError::Io(io::ErrorKind::InvalidInput)),
        };
        // "estado.json" sem pasta: o pai é "", que não abre; a pasta é a atual
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir.to_path_buf()
        };
        let state_lock = self.lock_state().await?;
        run(move || {
            // a guarda vai junto com a thread: cancelar a chamada não solta a trava no meio
            let _state_lock = state_lock;
            remove_orphan_temporaries(&dir, Some((now, min_age)), false)
        })
        .await
    }

    /// Os originais que a recuperação de um `apply` interrompido não pôde devolver
    /// (`.arca-kept-<hex>`) nas pastas ligadas de `roots` (P-33 item 5), em ordem estável. Um
    /// arquivo que a pessoa editou vem com `edited: true`. Cada arquivo sai uma vez só, mesmo com
    /// pastas iguais ou aninhadas, com a classe da pasta mais funda que o contém (ver `Roots`).
    pub async fn list_kept(&self, roots: &Roots) -> Result<Vec<KeptOriginal>, EngineError> {
        let enabled = enabled_roots(roots);
        run(move || kept::list(&enabled)).await
    }

    /// Aponta onde `list_kept` parou de descer: para cada árvore das pastas ligadas de `roots`
    /// mais funda que o corte da listagem, a pasta do primeiro nível que ela não lê (profundidade
    /// 65), em ordem estável e sem repetir a mesma pasta (pastas iguais em duas classes). Só as
    /// que têm algo dentro; não desce além dela (uma que só tem pastas vazias dentro também é
    /// apontada).
    ///
    /// **Não prova que há um `.arca-kept-*` lá**: diz só "a listagem não olhou aqui". No `vault`
    /// é dado comum da pessoa que o scan aceita acima de 64 níveis (`scan.rs`, caminhos de até
    /// 4096 bytes). Quem mostra isto à pessoa deve dizer "pode haver" (na classe `secret` um
    /// `.arca-kept-*` pode ser um token antigo). Nada no app faz o aviso sumir: só mover ou apagar
    /// a pasta por fora (no `vault` isso é dado sincronizado da pessoa).
    ///
    /// O que está lá embaixo não é listado, então não chega ao `clear_kept` pelo fluxo
    /// `list_*` → `clear_*`. Mas o `clear_kept` **não tem teto de profundidade** (abre a pasta por
    /// `open_beneath`, sem `MAX_DEPTH`; lido, sem teste): um `KeptOriginal` montado à mão a 70
    /// níveis seria apagado.
    ///
    /// Falha fechada: lê a própria pasta de profundidade 65, que `list_kept` nunca lê, e um erro
    /// de E/S nela (pasta sem permissão) devolve `Err` para a chamada inteira. Quem cai sempre
    /// nisso é quem tem uma pasta de corte ilegível; sai dando permissão a ela, movendo ou
    /// apagando a pasta por fora.
    pub async fn list_kept_too_deep(&self, roots: &Roots) -> Result<Vec<PathBuf>, EngineError> {
        let enabled = enabled_roots(roots);
        run(move || kept::list_too_deep(&enabled)).await
    }

    /// Apaga os itens de `items` que ainda são o que a recuperação guardou (P-33 item 5).
    /// Revalida cada item no disco: fora das raízes ligadas, link, nome fora do padrão ou arquivo
    /// que a pessoa editou nunca são apagados (ficam em `skipped`). Idempotente. Apagar não
    /// sobrescreve o conteúdo (P-34).
    pub async fn clear_kept(
        &self,
        roots: &Roots,
        items: &[KeptOriginal],
    ) -> Result<ClearReport, EngineError> {
        let (enabled, items) = (enabled_roots(roots), items.to_vec());
        run(move || kept::clear(&enabled, &items)).await
    }

    /// Restaura o manifest `id` nas pastas de `roots`, que têm de não existir ou estar vazias.
    /// Nenhum arquivo é sobrescrito: um nome que aparece durante a restauração dá `LocalChanges`.
    ///
    /// **Metadados (P-46 9):** cada arquivo sai `0600` (fixado por teste em
    /// `restored_files_are_0600_and_created_folders_0700`), sem bit de execução, ACLs, xattrs
    /// nem hardlinks: o manifest não guarda nada disso (`FileEntry` só tem caminho, classe,
    /// tamanho e `sha256`), então a restauração não tem o que devolver.
    pub async fn restore(&self, id: &ObjectId, roots: &Roots) -> Result<Restored, EngineError> {
        roots.check_disjoint()?;
        let manifest = self.read_manifest(id).await?;
        let enabled = roots.enabled();

        // todos os destinos são conferidos antes de escrever qualquer coisa
        let mut touched: Vec<(PathBuf, bool)> = Vec::new();
        for (_, root) in &enabled {
            let root = root.to_path_buf();
            let existed = run({
                let root = root.clone();
                move || check_target(&root)
            })
            .await?;
            touched.push((root, existed));
        }

        self.restore_files(&manifest, &enabled, &touched).await
    }

    /// Busca o blob da entrada, decifra e confere `size` e `sha256` do texto claro.
    async fn plain_blob(&self, entry: &FileEntry) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        let blob = ObjectId {
            kind: ObjectKind::Blob,
            hash: entry.blob.0,
        };
        let bytes = verified_get(&self.store, &blob)
            .await?
            .ok_or(EngineError::MissingObject)?;
        let plain = open(&self.keys, ObjectKind::Blob, &bytes)?;
        if plain.len() as u64 != entry.size
            || Hash32(Sha256::digest(plain.as_slice()).into()) != entry.sha256
        {
            return Err(EngineError::Integrity);
        }
        Ok(plain)
    }

    /// Cria as raízes, trava-as (P-43) e grava os arquivos. Se falha, desfaz **só o que criou**
    /// (arquivos, pastas e raízes que não existiam), ainda com a trava: o que a pessoa pôs na
    /// pasta depois da conferência de "vazia" nunca é apagado.
    async fn restore_files(
        &self,
        manifest: &Manifest,
        enabled: &[(Class, &Path)],
        touched: &[(PathBuf, bool)],
    ) -> Result<Restored, EngineError> {
        let mut created = Created::default();
        // as travas só caem no fim desta função, depois do desfazer
        let mut locks: Vec<FolderLock> = Vec::new();
        let mut root_folders: Vec<(PathBuf, Folder)> = Vec::new();
        let result = async {
            for (root, _) in touched {
                let root = root.clone();
                let (made, outcome) = run(move || {
                    let mut made = Vec::new();
                    let outcome = create_root_dir(&root, &mut made);
                    Ok((made, outcome))
                })
                .await?;
                created.dirs.extend(made);
                outcome.map_err(io_error)?;
            }
            let roots: Vec<PathBuf> = touched.iter().map(|(root, _)| root.clone()).collect();
            let dirs = created.dirs.clone();
            let (folders, opened) = run(move || open_and_lock_restore_roots(&roots, &dirs)).await?;
            root_folders = folders;
            locks = opened;
            self.write_entries(manifest, enabled, &mut created, &root_folders)
                .await
        }
        .await;
        if result.is_err() {
            let folders = std::mem::take(&mut root_folders);
            let _ = run(move || {
                undo_restore(created, &folders);
                Ok(())
            })
            .await;
        }
        drop(locks);
        result
    }

    async fn write_entries(
        &self,
        manifest: &Manifest,
        enabled: &[(Class, &Path)],
        created: &mut Created,
        root_folders: &[(PathBuf, Folder)],
    ) -> Result<Restored, EngineError> {
        let mut files = 0;
        let mut skipped = 0;
        for entry in &manifest.files {
            let Some((_, root)) = enabled.iter().find(|(class, _)| *class == entry.class) else {
                continue;
            };
            if !self.accepts(entry) {
                continue;
            }
            if is_legacy_spoofed_name(&entry.path) {
                skipped += 1;
                continue;
            }
            let plain = self.plain_blob(entry).await?;
            let dest = safe_join(root, &entry.path)?;
            let Some((_, folder)) = root_folders.iter().find(|(r, _)| r.as_path() == *root) else {
                return Err(EngineError::Io(io::ErrorKind::NotFound));
            };
            let root_folder = folder.try_clone().map_err(io_error)?;
            let root = root.to_path_buf();
            let (steps, written) =
                run(move || Ok(place(&root, &root_folder, &dest, &plain))).await?;
            // as pastas entram na lista mesmo que a gravação tenha falhado
            created.steps.extend(steps);
            written?;
            files += 1;
        }
        Ok(Restored { files, skipped })
    }
}

/// Roda E/S bloqueante fora do executor.
async fn run<T, F>(f: F) -> Result<T, EngineError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, EngineError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| EngineError::Io(io::ErrorKind::Other))?
}

/// Roda a gravação de um arquivo de estado num `spawn_blocking` com uma cópia da guarda da
/// trava do estado (P-56 (6)): o `spawn_blocking` não é cancelado junto com o future que o
/// esperava, então cancelar a chamada não pode soltar a trava antes de a gravação terminar. `f`
/// recebe o caminho do estado.
async fn run_state_write<T, F>(
    lock: &Option<Arc<FolderLock>>,
    path: PathBuf,
    f: F,
) -> Result<T, EngineError>
where
    T: Send + 'static,
    F: FnOnce(&Path) -> Result<T, EngineError> + Send + 'static,
{
    let guard = lock.clone();
    run(move || {
        #[cfg(test)]
        run_state_write_hooks(&path, StateWriteStage::BeforeSave);
        let result = f(&path);
        #[cfg(test)]
        run_state_write_hooks(&path, StateWriteStage::AfterSave);
        // a guarda só sai depois da gravação: cancelar a chamada não solta a trava no meio
        drop(guard);
        #[cfg(test)]
        run_state_write_hooks(&path, StateWriteStage::AfterDrop);
        result
    })
    .await
}

/// Caminho com os links resolvidos: canonicaliza o ancestral existente mais próximo e reanexa
/// o resto (que ainda não existe). Compara-se isto, e não o texto, com as raízes das classes.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(mut resolved) => {
                resolved.extend(tail.iter().rev());
                return Ok(resolved);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
                    return Err(e);
                };
                tail.push(name);
                if !existing.pop() {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// A pasta de conflitos tem de ser uma pasta real fora de toda pasta de classe ligada: sem
/// `..`, sem resolver (por links) para dentro de uma raiz, e sem links nas pastas de classe.
fn check_conflicts_dir(dir: &Path, roots: &[PathBuf]) -> Result<(), EngineError> {
    use std::path::Component;
    if dir.components().any(|c| c == Component::ParentDir) {
        return Err(EngineError::UnsafeConflictsDir);
    }
    let absolute = std::path::absolute(dir).map_err(io_error)?;
    let resolved = resolve(&absolute).map_err(io_error)?;
    let mut live = Vec::with_capacity(roots.len());
    for root in roots {
        live.push(resolve(&std::path::absolute(root).map_err(io_error)?).map_err(io_error)?);
    }
    // 1. `dir` não pode estar dentro de uma pasta de classe viva
    if live.iter().any(|root| resolved.starts_with(root)) {
        return Err(EngineError::UnsafeConflictsDir);
    }
    for class_dir in ["config", "secret"] {
        let target = resolved.join(class_dir);
        match fs::symlink_metadata(&target) {
            Ok(meta) if !meta.file_type().is_dir() => return Err(EngineError::UnsafeConflictsDir),
            Ok(meta) if writable_by_others(&meta) => return Err(EngineError::UnsafeConflictsDir),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(e)),
        }
        // 2. o destino real é `dir/<classe>/...`: uma pasta viva dentro dele (ou igual) receberia
        //    o segredo, mesmo com `dir` fora da raiz
        if live.iter().any(|root| root.starts_with(&target)) {
            return Err(EngineError::UnsafeConflictsDir);
        }
    }
    // 3. pasta que grupo ou outros podem alterar permitiria trocar as cópias
    match fs::metadata(&resolved) {
        Ok(meta) if writable_by_others(&meta) => Err(EngineError::UnsafeConflictsDir),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_error(e)),
    }
}

/// Grupo ou outros podem criar, apagar ou renomear dentro da pasta (unix).
#[cfg(unix)]
fn writable_by_others(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o022 != 0
}

#[cfg(not(unix))]
fn writable_by_others(_meta: &fs::Metadata) -> bool {
    false
}

/// Abre a pasta de conflitos como `Folder` (a base pode passar por link, como antes); a
/// conferência de `check_conflicts_dir` já rodou. `Ok(None)` se `dir` não existe ainda.
fn open_conflicts_root(dir: &Path) -> Result<Option<Folder>, EngineError> {
    let base = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    match Folder::open_beneath(base, Path::new("")) {
        Ok(folder) => {
            if folder.writable_by_others().map_err(io_error)? {
                return Err(EngineError::UnsafeConflictsDir);
            }
            Ok(Some(folder))
        }
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(OpenError::NotAFolder) => Err(EngineError::Io(io::ErrorKind::NotADirectory)),
        Err(OpenError::Io(e)) => Err(io_error(e)),
    }
}

fn loser_name(relative: &str) -> &str {
    relative.rsplit('/').next().unwrap_or(relative)
}

/// Desce as pastas do `path` (o pai do perdedor em `relative`) a partir do `Folder` de `dir`,
/// sem seguir link e recusando pasta que grupo/outros podem alterar. Com `create == false`,
/// `Ok(None)` se alguma pasta ainda falta (o destino precisa ser escrito); com `create == true`,
/// cria as que faltam com `0700` (`Folder::create_child`).
fn open_loser_parent(
    root: &Folder,
    relative: &str,
    create: bool,
) -> Result<Option<Folder>, EngineError> {
    let mut parts: Vec<&str> = relative.split('/').collect();
    parts.pop();
    let mut current = root.try_clone().map_err(io_error)?;
    for name in parts {
        match current.open_child(OsStr::new(name)) {
            Ok(child) => {
                if child.writable_by_others().map_err(io_error)? {
                    return Err(EngineError::UnsafeConflictsDir);
                }
                current = child;
            }
            Err(OpenError::NotAFolder) => return Err(EngineError::UnsafeConflictsDir),
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                let child = current
                    .create_child(OsStr::new(name))
                    .map_err(|e| match e {
                        OpenError::NotAFolder => EngineError::UnsafeConflictsDir,
                        OpenError::Io(e) => io_error(e),
                    })?;
                if child.writable_by_others().map_err(io_error)? {
                    return Err(EngineError::UnsafeConflictsDir);
                }
                current = child;
            }
            Err(OpenError::Io(e)) => return Err(io_error(e)),
        }
    }
    Ok(Some(current))
}

/// Decide se um perdedor precisa ser gravado, sem escrever. `false` se o destino já é um
/// arquivo (o mesmo perdedor, ou a cópia que a pessoa editou: nunca é tocada). Algo que não é
/// arquivo no nome do destino é erro. O caminho até `parent` é conferido por `open_loser_parent`.
fn needs_write_in(parent: &Folder, name: &str) -> Result<bool, EngineError> {
    match parent.stat(name) {
        Ok(entry) if entry.is_file => Ok(false),
        Ok(_) => Err(EngineError::Io(io::ErrorKind::AlreadyExists)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(io_error(e)),
    }
}

/// Grava um perdedor (`needs_write_in` já decidiu), pelo `Folder` do pai (as pastas `0700` são
/// criadas por `open_loser_parent`/`create_child`): arquivo `0600`, atômico. Nunca sobrescreve
/// (P-30 (1)): o temporário entra no lugar por `hard_link`, que falha se o destino apareceu
/// depois da conferência. Devolve `false` nesse caso, com o destino intocado.
fn write_loser_in(parent: &Folder, name: &str, plain: &[u8]) -> Result<bool, EngineError> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|_| EngineError::Io(io::ErrorKind::Other))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = format!(".tmp-{suffix}");
    parent.write_atomic(&tmp, plain).map_err(io_error)?;

    let placed = match parent.link(&tmp, name) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        // sistema de arquivos sem hard link: confere e renomeia, como o `place` do `apply`
        Err(e) if e.kind() == io::ErrorKind::Unsupported => match parent.stat(name) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                parent.rename(&tmp, name).map(|()| true).map_err(io_error)
            }
            Err(e) => Err(io_error(e)),
        },
        Err(e) => Err(io_error(e)),
    };
    let _ = parent.unlink(&tmp);
    let placed = placed?;
    parent.sync().map_err(io_error)?;
    Ok(placed)
}

/// A primeira classe (na ordem do manifest) que `tip` lista e que `roots` não liga: o que a
/// rotação teria de recifrar.
fn first_class_without_folder(tip: &Head, roots: &Roots) -> Option<Class> {
    tip.manifest
        .files
        .iter()
        .map(|f| f.class)
        .find(|class| !roots.is_enabled(*class))
}

/// `tip` é o manifest que o dispositivo aceitou (`state.last_accepted`) ou uma fusão
/// **equivalente** a ele (ADR 0014): a regra de colapso escolhe a gêmea de menor hash como
/// ponta, e o dispositivo pode ter aceito a de maior hash. Igualdade, não descendência: uma ponta
/// à frente do aceito (um `pull` ainda não aplicado) não conta. O manifest aceito vem de
/// `graph` (o `with_accepted` o põe lá); ausente, só vale a igualdade de id.
fn is_accepted_tip(state: &DeviceState, graph: &[(ObjectId, Arc<Manifest>)], tip: &Head) -> bool {
    let accepted = state.last_accepted.0;
    tip.id.hash == accepted
        || graph
            .iter()
            .any(|(id, m)| id.hash == accepted && equivalent_merges(m, &tip.manifest))
}

/// Com estado: alguma das pontas tem de continuar a história aceita, senão `Rollback`.
fn guard(
    state: Option<&DeviceState>,
    graph: &[(ObjectId, Arc<Manifest>)],
    heads: &[Head],
) -> Result<(), EngineError> {
    let Some(state) = state else {
        return Ok(());
    };
    let ids: Vec<ObjectId> = heads.iter().map(|h| h.id).collect();
    if satisfied(state, graph, &ids) {
        Ok(())
    } else {
        Err(EngineError::Rollback)
    }
}

/// Como `run`, mas passa o diário de desfazer para dentro e o devolve junto com o resultado.
/// Se a tarefa morrer (pânico), o diário se perde: o erro é genérico.
async fn with_log<T, F>(log: Vec<Undo>, f: F) -> (Vec<Undo>, Result<T, EngineError>)
where
    T: Send + 'static,
    F: FnOnce(&mut Vec<Undo>) -> Result<T, EngineError> + Send + 'static,
{
    let task = tokio::task::spawn_blocking(move || {
        let mut log = log;
        let result = f(&mut log);
        (log, result)
    });
    match task.await {
        Ok(pair) => pair,
        Err(_) => (Vec::new(), Err(EngineError::Io(io::ErrorKind::Other))),
    }
}

/// As pastas das classes ligadas.
fn enabled_roots(roots: &Roots) -> Vec<(Class, PathBuf)> {
    roots
        .enabled()
        .into_iter()
        .map(|(class, root)| (class, root.to_path_buf()))
        .collect()
}

fn live_dirs(roots: &Roots) -> Vec<PathBuf> {
    roots
        .enabled()
        .into_iter()
        .map(|(_, root)| root.to_path_buf())
        .collect()
}

/// Alguma pasta ligada tem um diário de `apply` interrompido (P-27)?
fn ensure_not_interrupted(roots: &Roots) -> Result<(), EngineError> {
    if roots
        .enabled()
        .iter()
        .any(|(_, root)| Journal::exists(root))
    {
        return Err(EngineError::Interrupted);
    }
    Ok(())
}

/// As raízes com alguma operação planejada, sem repetir, na ordem em que aparecem.
fn distinct_roots(planned: &[Planned]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for p in planned {
        if !roots.contains(&p.root) {
            roots.push(p.root.clone());
        }
    }
    roots
}

/// As raízes que têm diário num `apply` e as que o `apply` precisou criar para isso.
struct Journals {
    roots: Vec<PathBuf>,
    created: Vec<PathBuf>,
}

/// Remove, sem seguir link em nenhum componente criado, as pastas que o `apply` criou
/// (`created`: a raiz primeiro, depois os ancestrais), da mais funda para a mais rasa — um
/// ancestral comum a duas raízes só sai depois das duas (limite: grafias misturadas do mesmo
/// ancestral, absoluto contra relativo ou `./`, não são reconhecidas, como em `check_disjoint`).
/// Cada pasta sai por `remove_created_dir` (P-45: um ancestral trocado por link faz a pasta
/// ficar, não apaga fora).
fn remove_created_dirs(created: &[PathBuf]) {
    #[cfg(all(test, unix))]
    run_created_dirs_hooks(created);
    remove_created_dirs_ordered(created);
}

/// A ordenação e a remoção de `remove_created_dirs`, sem o gancho de teste: usada também pelo
/// `undo_restore`, que não é um `apply`.
fn remove_created_dirs_ordered(created: &[PathBuf]) {
    let mut ordered: Vec<&Path> = created.iter().map(PathBuf::as_path).collect();
    ordered.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for path in ordered {
        remove_created_dir(path, created);
    }
}

/// Grava o diário `open` de cada raiz (criando a raiz, privada, se ela ainda não existe) e
/// devolve as raízes criadas. Se algum falhar, nenhum diário fica e as raízes criadas saem.
/// As pastas que `open_journals` vai criar abaixo de uma raiz, para o diário (P-33 4) e para o
/// `mark_committed` preservá-las (P-46 6).
struct JournalDirs {
    root: PathBuf,
    missing: Vec<String>,
}

/// O que `open_journals` criou: as raízes criadas e as pastas de cada raiz.
struct OpenedJournals {
    created: Vec<PathBuf>,
    dirs: Vec<JournalDirs>,
}

fn open_journals(
    roots: &[PathBuf],
    planned: &[Planned],
    group: &ApplyGroup,
    locks: &mut Vec<FolderLock>,
) -> Result<OpenedJournals, EngineError> {
    let mut created = Vec::new();
    let mut created_dirs = Vec::new();
    let mut made: Vec<&PathBuf> = Vec::new();
    for root in roots {
        let result = (|| {
            if fs::symlink_metadata(root).is_err() {
                // cada pasta que vai faltar, da folha para cima: a falha as tira nessa ordem
                let mut dir = Some(root.as_path());
                while let Some(d) =
                    dir.filter(|d| !d.as_os_str().is_empty() && fs::symlink_metadata(d).is_err())
                {
                    created.push(d.to_path_buf());
                    dir = d.parent();
                }
                create_private_dir(root).map_err(io_error)?;
                // a raiz criada agora ainda não tinha trava: pega antes de o diário existir
                locks.extend(lock_roots(std::slice::from_ref(root))?);
            }
            // sem sobrescrever: um diário que já existe é de outro `apply` ou de uma queda
            // as pastas que faltam agora, para a recuperação tirar as que uma queda deixou (P-33 4)
            let missing = missing_dirs(root, planned);
            Journal::open(root, planned)
                .with_dirs(missing.clone())
                .in_apply(group)
                .create(root)?;
            created_dirs.push(JournalDirs {
                root: root.clone(),
                missing,
            });
            made.push(root);
            Ok(())
        })();
        if let Err(e) = result {
            // só os diários que este `apply` criou; o de outro dono não é tocado
            made.iter().for_each(|r| Journal::remove(r));
            remove_created_dirs(&created);
            return Err(e);
        }
    }
    Ok(OpenedJournals {
        created,
        dirs: created_dirs,
    })
}

/// Só nos testes: ponto observável no início de `remove_created_dirs`, antes de apagar as
/// pastas que o `apply` criou; recebe a lista criada para o teste filtrar pela sua pasta
/// temporária (testes em paralelo). O `Drop` do guard tira o gancho.
#[cfg(all(test, unix))]
type CreatedDirsHook = Box<dyn FnMut(&[PathBuf]) + Send>;

#[cfg(all(test, unix))]
static CREATED_DIRS_HOOKS: Mutex<Vec<(usize, CreatedDirsHook)>> = Mutex::new(Vec::new());

#[cfg(all(test, unix))]
static NEXT_CREATED_DIRS_HOOK: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(all(test, unix))]
struct CreatedDirsHookGuard(usize);

#[cfg(all(test, unix))]
impl Drop for CreatedDirsHookGuard {
    fn drop(&mut self) {
        CREATED_DIRS_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != self.0);
    }
}

#[cfg(all(test, unix))]
#[must_use]
fn install_created_dirs_hook<F>(hook: F) -> CreatedDirsHookGuard
where
    F: FnMut(&[PathBuf]) + Send + 'static,
{
    let id = NEXT_CREATED_DIRS_HOOK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    CREATED_DIRS_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((id, Box::new(hook)));
    CreatedDirsHookGuard(id)
}

#[cfg(all(test, unix))]
fn run_created_dirs_hooks(created: &[PathBuf]) {
    let mut hooks = CREATED_DIRS_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    for (_, hook) in hooks.iter_mut() {
        hook(created);
    }
}

/// Só nos testes: ponto observável de `mark_committed` antes de gravar o diário de cada raiz;
/// devolver `Err` faz o `mark` falhar naquela raiz. O hook recebe todas as raízes e deve filtrar
/// pelo caminho (testes em paralelo); o `Drop` do guard tira o gancho.
#[cfg(test)]
type MarkHook = Box<dyn FnMut(&Path) -> Result<(), EngineError> + Send>;

#[cfg(test)]
static MARK_HOOKS: Mutex<Vec<(usize, MarkHook)>> = Mutex::new(Vec::new());

#[cfg(test)]
static NEXT_MARK_HOOK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Só nos testes: ponto observável no início de `rollback`, antes do `undo_all` (para provar a
/// ordem "rebaixar o diário antes de desfazer").
#[cfg(test)]
type RollbackHook = Box<dyn FnMut() + Send>;

#[cfg(test)]
static ROLLBACK_HOOKS: Mutex<Vec<(usize, RollbackHook)>> = Mutex::new(Vec::new());

#[cfg(test)]
static NEXT_ROLLBACK_HOOK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
struct RollbackHookGuard(usize);

#[cfg(test)]
impl Drop for RollbackHookGuard {
    fn drop(&mut self) {
        ROLLBACK_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != self.0);
    }
}

#[cfg(test)]
#[must_use]
fn install_rollback_hook<F>(hook: F) -> RollbackHookGuard
where
    F: FnMut() + Send + 'static,
{
    let id = NEXT_ROLLBACK_HOOK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    ROLLBACK_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((id, Box::new(hook)));
    RollbackHookGuard(id)
}

#[cfg(test)]
fn run_rollback_hooks() {
    let mut hooks = ROLLBACK_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    for (_, hook) in hooks.iter_mut() {
        hook();
    }
}

#[cfg(test)]
struct MarkHookGuard(usize);

#[cfg(test)]
impl Drop for MarkHookGuard {
    fn drop(&mut self) {
        MARK_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != self.0);
    }
}

#[cfg(test)]
#[must_use]
fn install_mark_hook<F>(hook: F) -> MarkHookGuard
where
    F: FnMut(&Path) -> Result<(), EngineError> + Send + 'static,
{
    let id = NEXT_MARK_HOOK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    MARK_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((id, Box::new(hook)));
    MarkHookGuard(id)
}

#[cfg(test)]
fn run_mark_hooks(root: &Path) -> Result<(), EngineError> {
    let mut hooks = MARK_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    for (_, hook) in hooks.iter_mut() {
        hook(root)?;
    }
    Ok(())
}

/// Só nos testes: ponto observável de `run_state_write` na thread bloqueante, antes da gravação
/// (`BeforeSave`, com a guarda da trava ainda presa), depois de a gravação terminar e antes de a
/// guarda sair (`AfterSave`) e depois que ela sai (`AfterDrop`). Recebe o caminho do estado; o
/// teste filtra o seu. Não segura o mutex de registro durante a chamada, porque um gancho pode
/// bloquear a thread.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StateWriteStage {
    BeforeSave,
    AfterSave,
    AfterDrop,
}

#[cfg(test)]
type StateWriteHook = Arc<dyn Fn(&Path, StateWriteStage) + Send + Sync>;

#[cfg(test)]
static STATE_WRITE_HOOKS: Mutex<Vec<(usize, StateWriteHook)>> = Mutex::new(Vec::new());

#[cfg(test)]
static NEXT_STATE_WRITE_HOOK: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
struct StateWriteHookGuard(usize);

#[cfg(test)]
impl Drop for StateWriteHookGuard {
    fn drop(&mut self) {
        STATE_WRITE_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != self.0);
    }
}

#[cfg(test)]
#[must_use]
fn install_state_write_hook<F>(hook: F) -> StateWriteHookGuard
where
    F: Fn(&Path, StateWriteStage) + Send + Sync + 'static,
{
    let id = NEXT_STATE_WRITE_HOOK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    STATE_WRITE_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((id, Arc::new(hook)));
    StateWriteHookGuard(id)
}

#[cfg(test)]
fn run_state_write_hooks(path: &Path, stage: StateWriteStage) {
    let hooks: Vec<StateWriteHook> = STATE_WRITE_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(_, hook)| hook.clone())
        .collect();
    for hook in hooks {
        hook(path, stage);
    }
}

/// Só nos testes: ponto observável de `save_conflict_losers` depois de decidir o lote e antes
/// de gravar; recebe a pasta de conflitos (o teste filtra pela sua). O `Drop` do guard tira o
/// gancho.
#[cfg(all(test, unix))]
type ConflictsWriteHook = Arc<dyn Fn(&Path) + Send + Sync>;

#[cfg(all(test, unix))]
static CONFLICTS_WRITE_HOOKS: Mutex<Vec<(usize, ConflictsWriteHook)>> = Mutex::new(Vec::new());

#[cfg(all(test, unix))]
static NEXT_CONFLICTS_WRITE_HOOK: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(all(test, unix))]
struct ConflictsWriteHookGuard(usize);

#[cfg(all(test, unix))]
impl Drop for ConflictsWriteHookGuard {
    fn drop(&mut self) {
        CONFLICTS_WRITE_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != self.0);
    }
}

#[cfg(all(test, unix))]
#[must_use]
fn install_conflicts_write_hook<F>(hook: F) -> ConflictsWriteHookGuard
where
    F: Fn(&Path) + Send + Sync + 'static,
{
    let id = NEXT_CONFLICTS_WRITE_HOOK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    CONFLICTS_WRITE_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((id, Arc::new(hook)));
    ConflictsWriteHookGuard(id)
}

#[cfg(all(test, unix))]
fn run_conflicts_write_hooks(dir: &Path) {
    let hooks: Vec<ConflictsWriteHook> = CONFLICTS_WRITE_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(_, hook)| hook.clone())
        .collect();
    for hook in hooks {
        hook(dir);
    }
}

/// Depois do `commit`: todos os arquivos já foram trocados, então a recuperação passa a
/// terminar em vez de desfazer. Recebe as pastas que `open_journals` calculou e as regrava em
/// `dirs` (P-33 4), para que a recuperação `open` as remova se o desfazer cair no meio (P-46 6),
/// sem reler o arquivo no disco (não muda a disponibilidade em FS sem `0600`/dono).
fn mark_committed(
    roots: &[PathBuf],
    planned: &[Planned],
    group: &ApplyGroup,
    dirs: &[JournalDirs],
) -> Result<(), EngineError> {
    for root in roots {
        let missing = dirs
            .iter()
            .find(|d| d.root == *root)
            .map(|d| d.missing.clone())
            .ok_or(EngineError::CorruptJournal)?;
        let mut journal = Journal::open(root, planned)
            .with_dirs(missing)
            .in_apply(group);
        journal.phase = Phase::Committed;
        #[cfg(test)]
        run_mark_hooks(root)?;
        journal.save(root)?;
    }
    Ok(())
}

/// `mark_committed` falhou numa raiz depois de gravar em outra: antes de a volta em memória
/// começar, tira o marcador `committed` do disco (P-46 6). Com ele no disco, uma queda no meio
/// do desfazer faria a recuperação terminar um `apply` que já voltava, e o original de um
/// arquivo já tirado iria para `kept` em vez de voltar ao lugar. Melhor esforço: um diário que
/// não puder ser relido ou regravado fica como está e o desfazer segue (nunca pior que antes);
/// um `mark_committed` que falhou por falta de espaço ou de permissão tende a derrubar este
/// também, e aí a janela continua aberta. Relê o diário em disco (e não o refaz de `planned`)
/// para manter entradas, id, número de raízes e as pastas criadas (`dirs`); assim uma raiz
/// marcada e depois despromovida ainda as tem e a recuperação `open` as remove (P-33 4).
fn demote_committed(roots: &[PathBuf]) {
    for root in roots {
        if let Ok(Some(mut journal)) = Journal::load(root) {
            if journal.phase == Phase::Committed {
                journal.phase = Phase::Open;
                let _ = journal.save(root);
            }
        }
    }
}

/// Fecha um `apply` que já trocou tudo: apaga os originais de lado e, só então, os diários.
/// Se algum original não saiu (P-44), os diários `committed` ficam e o `recover` termina.
fn close_apply(planned: &[Planned], roots: &[PathBuf]) {
    if finish(planned) {
        for root in roots {
            Journal::remove(root);
        }
    }
}

/// Desfaz o diário em memória e, se o disco ficou limpo, apaga o diário em disco. Se a tarefa
/// de troca morreu (pânico: `Io(Other)`), o disco pode estar pela metade e o diário **fica**
/// para o `recover`.
async fn abandon(log: Vec<Undo>, error: EngineError, journals: Journals) -> EngineError {
    let died = error == EngineError::Io(io::ErrorKind::Other);
    let error = rollback(log, error).await;
    if !died {
        let _ = tokio::task::spawn_blocking(move || {
            journals.roots.iter().for_each(|r| Journal::remove(r));
            // raiz que o `apply` criou: sai de novo se ficou vazia (não apaga o resto)
            remove_created_dirs(&journals.created);
        })
        .await;
    }
    error
}

/// Desfaz o diário e devolve o erro que causou a volta.
/// Se algum original não pôde voltar (o destino foi recriado), o erro passa a ser `OriginalKept`.
async fn rollback(log: Vec<Undo>, error: EngineError) -> EngineError {
    #[cfg(test)]
    run_rollback_hooks();
    match tokio::task::spawn_blocking(move || undo_all(log)).await {
        Ok(kept) if !kept.is_empty() => EngineError::OriginalKept,
        _ => error,
    }
}

fn io_error(e: io::Error) -> EngineError {
    EngineError::Io(e.kind())
}

/// Motivo em `skipped` quando, entre a varredura e a leitura, o arquivo virou link, FIFO ou
/// pasta, um componente do caminho virou link, ou ele passou do teto (P-41).
const NOT_REGULAR: &str = "not a regular file or too large";

/// Lê o arquivo inteiro, **sem seguir link e com o teto valendo antes de ler** (P-41): a pasta-pai
/// é aberta descendo da raiz da classe sem seguir link e o arquivo é lido por ela, com tipo e
/// tamanho conferidos no descritor aberto. O arquivo que some entre a varredura e a leitura, virou
/// outra coisa ou cresceu além do teto vai para `skipped` em vez de abortar o snapshot.
///
/// **A pasta que some aborta** (`Io(NotFound)`, o mesmo erro do scan; P-45 a1): o arquivo dela pode
/// só ter mudado de nome junto, e um manifest sem ele faria os outros dispositivos o apagarem.
/// **Limites:** o arquivo renomeado ou movido **sozinho**, com a pasta de pé, ainda vai para
/// `skipped` e sai do manifest; pasta apagada e pasta renomeada são indistinguíveis, e as duas
/// abortam. A pasta que some entre ser aberta e o arquivo ser lido conta como arquivo sumido
/// (fora do Unix o `Folder` é um caminho, então ali isso inclui o `rename`).
async fn read_file(
    candidate: &Candidate,
    root: &Path,
    skipped: &mut Vec<Skipped>,
) -> Result<Option<Zeroizing<Vec<u8>>>, EngineError> {
    let root = root.to_path_buf();
    let path = candidate.path.clone();
    let read = tokio::task::spawn_blocking(move || read_beneath(&root, &path))
        .await
        .map_err(|_| EngineError::Io(io::ErrorKind::Other))?;
    let reason = match read {
        Ok(Some(data)) => return Ok(Some(Zeroizing::new(data))),
        Ok(None) => "file disappeared",
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => NOT_REGULAR,
        Err(e) => return Err(io_error(e)),
    };
    skipped.push(Skipped {
        class: candidate.class,
        path: candidate.path.clone(),
        reason,
    });
    Ok(None)
}

/// Lê `relative` (caminho do manifest, separador `/`, já validado) sob `root`. Link, FIFO, pasta
/// ou arquivo acima do teto: `InvalidInput`; um componente do caminho que virou link ou arquivo
/// também. O arquivo não existe mais na pasta dele: `None`. A pasta não existe mais: `NotFound`.
fn read_beneath(root: &Path, relative: &str) -> io::Result<Option<Vec<u8>>> {
    let relative = Path::new(relative);
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let name = relative
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;
    let parent = relative.parent().unwrap_or(Path::new(""));
    let folder = Folder::open_beneath(root, parent).map_err(|e| match e {
        OpenError::NotAFolder => invalid(),
        OpenError::Io(e) if e.kind() == io::ErrorKind::NotADirectory => invalid(),
        OpenError::Io(e) => e,
    })?;
    match folder.read_limited(name, MAX_FILE_BYTES) {
        Ok(read) => Ok(Some(read.bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Ordena por `(classe, path em bytes)` e resolve as colisões por caixa, que o manifest não
/// representa: dentro de uma classe fica o primeiro e o outro vai para `skipped`. Classes
/// diferentes vivem em pastas diferentes e nunca colidem (P-23).
fn dedupe(mut candidates: Vec<Candidate>, skipped: &mut Vec<Skipped>) -> Vec<Candidate> {
    candidates.sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));
    let mut seen: HashSet<(Class, String)> = HashSet::new();
    let mut kept = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if seen.insert((candidate.class, candidate.path.to_lowercase())) {
            kept.push(candidate);
        } else {
            skipped.push(Skipped {
                class: candidate.class,
                path: candidate.path,
                reason: "differs only by case from another file",
            });
        }
    }
    kept
}

/// A pasta de destino tem de não existir ou estar vazia. Devolve se ela já existia. No Unix
/// abre a pasta como `Folder` (componente a componente, o caminho absoluto pode passar do
/// `PATH_MAX`) e lê a listagem pelo descritor.
#[cfg(unix)]
fn check_target(root: &Path) -> Result<bool, EngineError> {
    match Folder::open_beneath(root, Path::new("")) {
        Ok(folder) => match folder.is_empty() {
            Ok(true) => Ok(true),
            // ocupada ou erro ao listar, como o `Some(_)` do `read_dir().next()` de antes
            Ok(false) | Err(_) => Err(EngineError::TargetNotEmpty),
        },
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotADirectory => {
            Err(EngineError::TargetNotEmpty)
        }
        Err(OpenError::Io(e)) => Err(io_error(e)),
        Err(OpenError::NotAFolder) => Err(EngineError::TargetNotEmpty),
    }
}

/// Fora do Unix a pasta de destino continua aberta pelo caminho, como antes.
#[cfg(not(unix))]
fn check_target(root: &Path) -> Result<bool, EngineError> {
    match fs::read_dir(root) {
        Ok(mut entries) => match entries.next() {
            None => Ok(true),
            Some(_) => Err(EngineError::TargetNotEmpty),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => Err(EngineError::TargetNotEmpty),
        Err(e) => Err(io_error(e)),
    }
}

/// O que uma restauração criou, para desfazer só isso se ela falhar (P-43). A pasta de destino
/// foi conferida como vazia no início, mas a restauração leva tempo e a pasta não está
/// protegida de quem a edita: o que não está aqui nunca é apagado.
#[derive(Default)]
struct Created {
    /// Pastas que `create_root_dir` criou (a raiz e os ancestrais que faltavam), na ordem em que
    /// nasceram e em caminho absoluto (P-45 (B)): o desfazer remove só estas, sem seguir link.
    dirs: Vec<PathBuf>,
    /// Pastas criadas e arquivos gravados dentro das raízes, na ordem em que nasceram (a pasta
    /// antes do que vai nela). Cada passo leva a raiz da classe: o desfazer reabre a pasta-pai
    /// a partir do descritor da raiz aberto antes de gravar, sem seguir link, e não monta o
    /// caminho absoluto (ver `undo_restore` para o que acontece quando a pasta-pai não abre).
    steps: Vec<Undo>,
}

/// Abre a raiz de `restore` ancorada nas pastas criadas: se `root` (absoluto) está sob um
/// ancestral criado `top`, abre `base` (pai de `top`, que já existia e pode ter link no caminho,
/// escolha de quem configura a raiz) e desce `root` a partir dela sem seguir link nos
/// componentes criados; sem ancestral criado, abre `root` como antes. Assim uma troca por link
/// entre `create_root_dir` e a trava falha em vez de abrir outra pasta. No Linux/Android abre
/// `base` com `O_PATH`; nos demais Unix `Folder::open_anchored` cai em `open_beneath` e exige
/// leitura em `base`; no não-Unix o `Folder` é só caminho (sem ancoragem).
fn open_restore_root(root: &Path, created: &[PathBuf]) -> Result<Folder, EngineError> {
    let root_abs = std::path::absolute(root).map_err(io_error)?;
    let highest = created
        .iter()
        .filter(|c| root_abs.as_path() == c.as_path() || root_abs.starts_with(c.as_path()))
        .min_by_key(|c| c.components().count());
    let opened = match highest {
        Some(top) => {
            let Some(parent) = top.parent() else {
                return Err(EngineError::Io(io::ErrorKind::InvalidInput));
            };
            let base = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let relative = root_abs
                .strip_prefix(base)
                .map_err(|_| EngineError::Io(io::ErrorKind::InvalidInput))?;
            Folder::open_anchored(base, relative)
        }
        None => Folder::open_beneath(root, Path::new("")),
    };
    match opened {
        Ok(folder) => Ok(folder),
        Err(OpenError::NotAFolder) => Err(EngineError::LocalChanges),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotADirectory => {
            Err(EngineError::LocalChanges)
        }
        Err(OpenError::Io(e)) => Err(io_error(e)),
    }
}

/// As raízes abertas (`Folder`) e as travas das raízes da restauração.
type OpenedRoots = (Vec<(PathBuf, Folder)>, Vec<FolderLock>);

/// Abre e trava as raízes da restauração, guardando o `Folder` aberto de cada uma para gravar e
/// desfazer por ele (P-45/C1). Ordena os caminhos como `lock_roots` para a ordem das travas.
fn open_and_lock_restore_roots(
    roots: &[PathBuf],
    created: &[PathBuf],
) -> Result<OpenedRoots, EngineError> {
    let mut sorted: Vec<PathBuf> = roots.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut folders = Vec::with_capacity(sorted.len());
    let mut locks = Vec::with_capacity(sorted.len());
    for root in sorted {
        let folder = open_restore_root(&root, created)?;
        match folder.lock() {
            Ok(lock) => {
                locks.push(lock);
                folders.push((root, folder));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(EngineError::Busy),
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok((folders, locks))
}

/// Desfaz uma restauração que falhou: o que há dentro das raízes, do último criado para o
/// primeiro (`undo_all_with`: arquivo por `unlink` se ainda tem o conteúdo gravado, pasta por
/// `rmdir`, os dois pela pasta-pai
/// aberta a partir do `Folder` da raiz aberto antes de gravar, sem seguir link no Unix; no
/// não-Unix o `Folder` é só caminho), depois as pastas que `create_root_dir` criou (a raiz e os
/// ancestrais que faltavam), da mais funda para a mais rasa, por `remove_created_dir` (sem
/// seguir link nos componentes criados, como no `apply`; P-45 (B)). Só remove pasta **vazia**:
/// se a pessoa pôs algo dentro, a pasta e o conteúdo ficam.
///
/// Se a pasta-pai não abre (sumiu, virou link ou arquivo), `undo_all_with` não apaga o arquivo
/// nem a pasta criada dentro da raiz (ficam): a promessa "sem seguir link" vale para dentro da
/// raiz. Um ancestral criado e trocado por link faz a pasta criada ficar, não apaga fora; a
/// base (o primeiro ancestral que já existia) pode ter link no caminho (escolha de quem
/// configurou a raiz). Uma pasta que já existia não é registrada e nunca é removida.
///
/// **Limite (P-59):** o que o desfazer puser de lado como `.arca-kept-*` (edição que entrou
/// durante a remoção e não deu para devolver: disco sem `link`, nome recriado, ou pasta no
/// lugar) não é avisado: o erro devolvido é o da restauração.
fn undo_restore(created: Created, root_folders: &[(PathBuf, Folder)]) {
    let open_root = |root: &Path| -> Option<Folder> {
        root_folders
            .iter()
            .find(|(r, _)| r.as_path() == root)
            .and_then(|(_, folder)| folder.try_clone().ok())
    };
    let _ = undo_all_with(created.steps, &open_root);
    remove_created_dirs_ordered(&created.dirs);
}

/// Cria as pastas que faltam e grava `plain` em `dest`, tudo por descritor a partir do `Folder`
/// da raiz já aberto (`create_beneath_under` e `Folder::write_new`, um componente por vez):
/// o caminho absoluto de `dest` pode passar do `PATH_MAX`, o relativo do manifest não. Devolve o
/// que desfazer (mesmo se a gravação falhar) e o resultado da gravação.
fn place(
    root: &Path,
    root_folder: &Folder,
    dest: &Path,
    plain: &[u8],
) -> (Vec<Undo>, Result<(), EngineError>) {
    let mut steps = Vec::new();
    let result = place_into(root_folder, root, dest, plain, &mut steps);
    (steps, result)
}

fn place_into(
    root_folder: &Folder,
    root: &Path,
    dest: &Path,
    plain: &[u8],
    steps: &mut Vec<Undo>,
) -> Result<(), EngineError> {
    let invalid = || EngineError::Io(io::ErrorKind::InvalidInput);
    let parent = dest
        .strip_prefix(root)
        .map_err(|_| invalid())?
        .parent()
        .ok_or_else(invalid)?;
    let name = name_of(dest)?;
    let mut new_dirs = Vec::new();
    let folder = root_folder.create_beneath_under(root, parent, &mut new_dirs);
    // cada pasta entra no desfazer mesmo que uma seguinte falhe
    steps.extend(new_dirs.into_iter().map(|path| Undo::RemoveDir {
        root: root.to_path_buf(),
        path,
    }));
    let folder = match folder {
        Ok(folder) => folder,
        // link ou arquivo no caminho: nada é criado através dele
        Err(OpenError::NotAFolder) => return Err(EngineError::LocalChanges),
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotADirectory => {
            return Err(EngineError::LocalChanges)
        }
        Err(OpenError::Io(e)) => return Err(io_error(e)),
    };
    // a pasta estava vazia na conferência: um nome ocupado não foi criado por esta chamada
    folder.write_new(name, plain).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => EngineError::LocalChanges,
        _ => io_error(e),
    })?;
    steps.push(Undo::RemovePlaced {
        root: root.to_path_buf(),
        path: dest.to_path_buf(),
        sha: Hash32(Sha256::digest(plain).into()),
        size: plain.len() as u64,
    });
    // depois de anotar o desfazer: se o `fsync` da pasta falhar, o arquivo não fica para trás
    folder.sync().map_err(io_error)
}

/// O nome é válido para o manifest mas tem um caractere de formatação que engana a leitura
/// (P-42b): um manifest antigo o aceita, e o disco nunca o recebe. Só esse motivo conta; qualquer
/// outro erro de caminho segue sendo erro (`safe_join`).
fn is_legacy_spoofed_name(rel: &str) -> bool {
    validate_path(rel) == Err(Error::InvalidPath("format character"))
}

/// `root` + `rel` (separador `/`), recusando qualquer componente que possa sair da raiz.
/// Defesa em profundidade: o manifest já foi validado em `Manifest::from_slice`.
fn safe_join(root: &Path, rel: &str) -> Result<PathBuf, EngineError> {
    validate_path(rel)?;
    let mut path = root.to_path_buf();
    path.extend(rel.split('/'));
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use crate::crypto::{seal, VaultKey};
    use crate::disk::DiskStore;
    use crate::manifest::{open_count, Class, Hash32};
    use crate::object::ObjectKind;
    use crate::store::{verified_get, Capabilities};
    use crate::testutil::TempDir;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::fs;

    // ---------- ajudantes ----------

    fn keys(epoch: u32) -> EpochKeys {
        EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), epoch)
    }

    struct Rig {
        tmp: TempDir,
        store: Backend,
    }

    impl Rig {
        fn new() -> Rig {
            let tmp = TempDir::new();
            let store = Backend::Disk(DiskStore::open(tmp.path().join("store")).unwrap());
            Rig { tmp, store }
        }

        fn engine(&self, device: &str) -> Engine<Backend> {
            Engine::new(self.store.clone(), keys(1), device).unwrap()
        }

        /// Pasta nova (criada, vazia) dentro da pasta temporária do teste.
        fn dir(&self, name: &str) -> PathBuf {
            let p = self.tmp.path().join(name);
            fs::create_dir_all(&p).unwrap();
            p
        }

        fn store_dir(&self) -> PathBuf {
            self.tmp.path().join("store")
        }

        async fn count(&self, kind: ObjectKind) -> usize {
            self.store.list(kind).await.unwrap().len()
        }
    }

    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }

    fn vault_only(p: &Path) -> Roots {
        Roots {
            vault: Some(p.to_path_buf()),
            ..Roots::default()
        }
    }

    /// Todos os arquivos sob `root`: caminho relativo com `/` -> conteúdo.
    fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                if entry.file_type().unwrap().is_dir() {
                    walk(&entry.path(), &rel, out);
                } else {
                    out.insert(rel, fs::read(entry.path()).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, "", &mut out);
        out
    }

    fn copy_dir(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let to = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &to);
            } else {
                fs::copy(entry.path(), to).unwrap();
            }
        }
    }

    fn sha(data: &[u8]) -> Hash32 {
        Hash32(Sha256::digest(data).into())
    }

    fn created(s: Snapshot) -> (ObjectId, Manifest, usize, Vec<Skipped>) {
        match s {
            Snapshot::Created {
                id,
                manifest,
                new_blobs,
                skipped,
            } => (id, manifest, new_blobs, skipped),
            other => panic!("esperava Created, veio {other:?}"),
        }
    }

    fn file_paths(m: &Manifest) -> Vec<&str> {
        m.files.iter().map(|f| f.path.as_str()).collect()
    }

    /// Grava no armazenamento um manifest derivado da ponta atual, depois de `edit`.
    async fn put_forged(rig: &Rig, edit: impl FnOnce(&mut Manifest)) -> ObjectId {
        let m = forged_from_tip(rig, edit).await;
        let sealed = m.seal(&keys(1)).unwrap();
        rig.store.put(&sealed.id, &sealed.bytes).await.unwrap();
        sealed.id
    }

    /// Como `put_forged`, mas **sem** a validação do `Manifest::seal`: serializa e cifra direto,
    /// como faria quem tem a chave e publica o que `validate` recusa.
    async fn put_forged_raw(rig: &Rig, edit: impl FnOnce(&mut Manifest)) -> ObjectId {
        let m = forged_from_tip(rig, edit).await;
        let json = serde_json::to_vec(&m).unwrap();
        let sealed = seal(&keys(1), ObjectKind::Manifest, &json).unwrap();
        rig.store.put(&sealed.id, &sealed.bytes).await.unwrap();
        sealed.id
    }

    /// O manifest da ponta atual, filho dela, depois de `edit`.
    async fn forged_from_tip(rig: &Rig, edit: impl FnOnce(&mut Manifest)) -> Manifest {
        let heads = rig.engine("pc").heads().await.unwrap();
        let tip = heads.tips.last().unwrap();
        let mut m = tip.manifest.clone();
        m.base_version = Some(Hash32(tip.id.hash));
        m.counter += 1;
        edit(&mut m);
        m
    }

    /// Backend que recusa gravar manifests (para provar que o manifest vai por último).
    #[derive(Clone)]
    struct FailManifestPut(Backend);

    impl BlobStore for FailManifestPut {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            if id.kind == ObjectKind::Manifest {
                Err(StoreError::Unavailable(io::ErrorKind::TimedOut))
            } else {
                self.0.put(id, bytes).await
            }
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            self.0.get(id).await
        }
        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            self.0.has(id).await
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            self.0.list(kind).await
        }
        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            self.0.delete(id).await
        }
        fn capabilities(&self) -> Capabilities {
            self.0.capabilities()
        }
    }

    // ---------- new / heads ----------

    struct QuotaManifestGet;

    impl BlobStore for QuotaManifestGet {
        async fn put(&self, _: &ObjectId, _: &[u8]) -> Result<(), StoreError> {
            Ok(())
        }
        async fn get(&self, _: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            Err(StoreError::QuotaExceeded)
        }
        async fn has(&self, _: &ObjectId) -> Result<bool, StoreError> {
            Ok(false)
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            Ok(if kind == ObjectKind::Manifest {
                vec![ObjectId::of(ObjectKind::Manifest, b"x")]
            } else {
                Vec::new()
            })
        }
        async fn delete(&self, _: &ObjectId) -> Result<(), StoreError> {
            Ok(())
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                consistent_list: false,
            }
        }
    }

    #[tokio::test]
    async fn heads_aborts_when_the_store_says_quota_exceeded() {
        let engine = Engine::new(QuotaManifestGet, keys(1), "pc").unwrap();
        assert_eq!(
            engine.heads().await,
            Err(EngineError::Store(StoreError::QuotaExceeded))
        );
    }

    #[test]
    fn a_new_engine_starts_the_pull_classification_at_a_random_point() {
        let rig = Rig::new();
        assert_eq!(rig.engine("pc").pull_start, StartAt::Random);
    }

    #[test]
    fn new_applies_the_manifest_device_rules() {
        let rig = Rig::new();
        for bad in ["", ".oculto", "a b", "ação", "a/b"] {
            assert!(
                matches!(
                    Engine::new(rig.store.clone(), keys(1), bad),
                    Err(EngineError::Object(Error::InvalidManifest(_)))
                ),
                "{bad:?}"
            );
        }
        assert!(Engine::new(rig.store.clone(), keys(1), "portatil-fabio").is_ok());
    }

    #[tokio::test]
    async fn an_empty_store_has_no_tips() {
        let rig = Rig::new();
        let heads = rig.engine("pc").heads().await.unwrap();
        assert!(heads.tips.is_empty() && heads.rejected.is_empty());
    }

    // ---------- snapshot ----------

    #[tokio::test]
    async fn the_first_snapshot_of_an_empty_vault_creates_an_empty_manifest() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (id, m, new_blobs, skipped) = created(
            rig.engine("portatil")
                .snapshot(&vault_only(&vault), 1_000)
                .await
                .unwrap(),
        );
        assert!(m.files.is_empty() && skipped.is_empty());
        assert_eq!(new_blobs, 0);
        assert_eq!((m.base_version, m.counter, m.created_at), (None, 1, 1_000));
        assert_eq!((m.device.as_str(), m.key_epoch), ("portatil", 1));
        let heads = rig.engine("portatil").heads().await.unwrap();
        assert_eq!(heads.tips.len(), 1);
        assert_eq!(heads.tips[0].id, id);
        assert_eq!(heads.tips[0].manifest, m);
    }

    #[tokio::test]
    async fn the_first_snapshot_records_every_file_with_its_hash() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "b.md", b"segundo");
        write(&vault, "sub/a.md", b"primeiro");
        write(&vault, ".oculto/x", b"");
        let (_, m, new_blobs, _) = created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 5)
                .await
                .unwrap(),
        );
        assert_eq!(new_blobs, 3);
        assert_eq!(file_paths(&m), [".oculto/x", "b.md", "sub/a.md"]);
        for f in &m.files {
            let data = fs::read(vault.join(&f.path)).unwrap();
            assert_eq!(
                (f.class, f.size, f.sha256),
                (Class::Vault, data.len() as u64, sha(&data))
            );
            let blob = ObjectId {
                kind: ObjectKind::Blob,
                hash: f.blob.0,
            };
            assert_eq!(rig.store.has(&blob).await, Ok(true));
        }
        assert_eq!(rig.count(ObjectKind::Blob).await, 3);
        assert_eq!(rig.count(ObjectKind::Manifest).await, 1);
    }

    #[tokio::test]
    async fn a_second_snapshot_without_changes_writes_nothing() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let eng = rig.engine("pc");
        let (first, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        let again = eng.snapshot(&vault_only(&vault), 2).await.unwrap();
        assert_eq!(
            again,
            Snapshot::Unchanged {
                head: first,
                skipped: vec![]
            }
        );
        assert_eq!(rig.count(ObjectKind::Blob).await, 1);
        assert_eq!(rig.count(ObjectKind::Manifest).await, 1);
    }

    #[tokio::test]
    async fn changing_one_of_five_files_uploads_exactly_one_blob() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        for i in 0..5 {
            write(
                &vault,
                &format!("f{i}.md"),
                format!("conteudo {i}").as_bytes(),
            );
        }
        let eng = rig.engine("pc");
        let (id1, m1, n1, _) = created(eng.snapshot(&vault_only(&vault), 10).await.unwrap());
        assert_eq!(n1, 5);

        write(&vault, "f2.md", b"conteudo novo");
        let (_, m2, n2, _) = created(eng.snapshot(&vault_only(&vault), 20).await.unwrap());
        assert_eq!(n2, 1);
        assert_eq!(rig.count(ObjectKind::Blob).await, 6);
        assert_eq!(rig.count(ObjectKind::Manifest).await, 2);
        assert_eq!((m2.counter, m2.created_at), (2, 20));
        assert_eq!(m2.base_version, Some(Hash32(id1.hash)));
        for (old, new) in m1.files.iter().zip(&m2.files) {
            assert_eq!(old.path, new.path);
            assert_eq!(old.blob == new.blob, old.path != "f2.md", "{}", old.path);
        }
        let heads = eng.heads().await.unwrap();
        assert_eq!(heads.tips.len(), 1);
    }

    #[tokio::test]
    async fn deleted_created_and_renamed_files_follow_the_directory() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "apagar.md", b"x");
        write(&vault, "mover.md", b"y");
        write(&vault, "fica.md", b"z");
        let eng = rig.engine("pc");
        created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());

        fs::remove_file(vault.join("apagar.md")).unwrap();
        fs::create_dir(vault.join("novo")).unwrap();
        fs::rename(vault.join("mover.md"), vault.join("novo/lugar.md")).unwrap();
        write(&vault, "criar.md", b"w");
        let (_, m, _, _) = created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());
        assert_eq!(file_paths(&m), ["criar.md", "fica.md", "novo/lugar.md"]);
    }

    #[tokio::test]
    async fn a_disabled_class_keeps_the_entries_of_the_previous_tip() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let config = rig.dir("config");
        write(&vault, "nota.md", b"v1");
        write(&config, "config.toml", b"a = 1");
        let both = Roots {
            vault: Some(vault.clone()),
            config: Some(config.clone()),
            secret: None,
        };
        let eng = rig.engine("pc");
        let (_, m1, _, _) = created(eng.snapshot(&both, 1).await.unwrap());

        // só o vault ligado; a config mudou no disco mas ninguém está olhando para ela
        write(&vault, "nota.md", b"v2");
        write(&config, "config.toml", b"a = 2");
        let (_, m2, n, _) = created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());
        assert_eq!(n, 1);
        let cfg = |m: &Manifest| m.files.iter().find(|f| f.class == Class::Config).cloned();
        assert_eq!(cfg(&m2), cfg(&m1));
        assert_eq!(
            file_paths(&m2),
            ["nota.md", "config.toml"],
            "vault antes de config"
        );
    }

    #[tokio::test]
    async fn a_missing_root_is_an_error_and_writes_nothing() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let eng = rig.engine("pc");
        created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());

        let gone = rig.tmp.path().join("desmontado");
        assert_eq!(
            eng.snapshot(&vault_only(&gone), 2).await,
            Err(EngineError::Io(io::ErrorKind::NotFound))
        );
        assert_eq!(rig.count(ObjectKind::Manifest).await, 1);
    }

    #[tokio::test]
    async fn two_tips_make_snapshot_refuse() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let eng = rig.engine("pc");
        created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        // dois dispositivos enviaram a partir da mesma base: duas filhas da ponta
        let base = eng.heads().await.unwrap().tips.remove(0);
        for device in ["pc-a", "pc-b"] {
            let mut child = base.manifest.clone();
            child.base_version = Some(Hash32(base.id.hash));
            child.counter = 2;
            child.device = device.into();
            let sealed = child.seal(&keys(1)).unwrap();
            rig.store.put(&sealed.id, &sealed.bytes).await.unwrap();
        }

        assert_eq!(eng.heads().await.unwrap().tips.len(), 2);
        write(&vault, "a.md", b"2");
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 9).await,
            Err(EngineError::Diverged {
                tips: 2,
                rejected: 0
            })
        );
        assert_eq!(rig.count(ObjectKind::Manifest).await, 3);
    }

    #[tokio::test]
    async fn a_manifest_file_over_the_cap_is_rejected_with_its_id_and_does_not_abort_heads() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let eng = rig.engine("pc");
        let (real, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        // um arquivo esparso um byte acima do teto de manifest, no lugar de um objeto
        let huge = ObjectId::of(ObjectKind::Manifest, b"gigante");
        let file = fs::File::create(rig.store_dir().join(huge.to_string())).unwrap();
        file.set_len(crate::server::MAX_MANIFEST_OBJECT_BYTES + 1)
            .unwrap();

        let heads = eng
            .heads()
            .await
            .expect("o arquivo gigante não aborta heads");
        assert_eq!(
            heads.tips.iter().map(|tip| tip.id).collect::<Vec<_>>(),
            [real]
        );
        assert_eq!(
            heads.rejected,
            [Rejected {
                id: huge,
                error: EngineError::Store(StoreError::Unavailable(io::ErrorKind::InvalidData))
            }]
        );
    }

    #[tokio::test]
    async fn another_unavailable_get_of_a_manifest_still_aborts_heads() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let lag = LaggedList::new(&rig.store);
        let eng = Engine::new(lag.clone(), keys(1), "pc").unwrap();
        write(&vault, "a.md", b"1");
        let (id, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        assert_eq!(eng.heads().await.map(|h| h.tips.len()), Ok(1));

        // só o `InvalidData` do teto vira `rejected`: qualquer outro `Unavailable` ainda aborta
        lag.fail_get(&id);
        assert_eq!(
            eng.heads().await,
            Err(EngineError::Store(StoreError::Unavailable(
                io::ErrorKind::Other
            )))
        );
    }

    #[tokio::test]
    async fn an_unreadable_manifest_makes_snapshot_refuse_and_is_reported() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let eng = rig.engine("pc");
        let (id, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        fs::write(rig.store_dir().join(id.to_string()), b"adulterado").unwrap();

        let heads = eng.heads().await.unwrap();
        assert!(heads.tips.is_empty());
        assert_eq!(
            heads.rejected,
            [Rejected {
                id,
                error: EngineError::Store(StoreError::Corrupt)
            }]
        );
        write(&vault, "a.md", b"2");
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 2).await,
            Err(EngineError::Diverged {
                tips: 0,
                rejected: 1
            })
        );
        assert_eq!(rig.count(ObjectKind::Blob).await, 1);
    }

    #[tokio::test]
    async fn a_manifest_from_another_epoch_is_rejected_not_a_tip() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let (id, ..) = created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        let other = Engine::new(rig.store.clone(), keys(2), "pc").unwrap();
        let heads = other.heads().await.unwrap();
        assert!(heads.tips.is_empty());
        assert_eq!(
            heads.rejected,
            [Rejected {
                id,
                error: EngineError::Object(Error::WrongKeyEpoch {
                    found: 1,
                    expected: 2
                })
            }]
        );
    }

    // ---------- épocas (P-24) ----------

    /// Grava um manifest vazio da época `epoch` (como se fosse o primeiro de uma rotação, ou
    /// um publicado por um dispositivo que ficou na chave velha).
    async fn put_epoch_manifest(
        rig: &Rig,
        epoch: u32,
        base: Option<ObjectId>,
        counter: u64,
    ) -> ObjectId {
        let m = Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: epoch,
            base_version: base.map(|id| Hash32(id.hash)),
            merged_from: vec![],
            counter,
            device: "pc".to_string(),
            created_at: 1,
            files: vec![],
        };
        let sealed = m.seal(&keys(epoch)).unwrap();
        rig.store.put(&sealed.id, &sealed.bytes).await.unwrap();
        sealed.id
    }

    fn engine_at(rig: &Rig, epoch: u32) -> Engine<Backend> {
        Engine::new(rig.store.clone(), keys(epoch), "pc").unwrap()
    }

    /// Época 1 com um snapshot real e, depois da rotação, a época 2 (cadeia nova, base nula).
    async fn rotated(rig: &Rig, vault: &Path) -> (ObjectId, ObjectId) {
        write(vault, "a.md", b"1");
        let (old, ..) = created(
            rig.engine("pc")
                .snapshot(&vault_only(vault), 1)
                .await
                .unwrap(),
        );
        let new = put_epoch_manifest(rig, 2, None, 1).await;
        (old, new)
    }

    #[tokio::test]
    async fn after_a_rotation_only_the_newest_epoch_has_tips_and_the_old_ones_are_superseded() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (old, new) = rotated(&rig, &vault).await;

        let heads = engine_at(&rig, 2).heads().await.unwrap();
        assert_eq!(ids_of(&heads), [new]);
        assert!(heads.rejected.is_empty());
        assert_eq!(heads.superseded, [old]);
    }

    #[tokio::test]
    async fn snapshot_builds_on_the_new_epoch_despite_the_superseded_ones() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (_, new) = rotated(&rig, &vault).await;

        let (_, m, _, _) = created(
            engine_at(&rig, 2)
                .snapshot(&vault_only(&vault), 2)
                .await
                .unwrap(),
        );
        assert_eq!(m.key_epoch, 2);
        assert_eq!(m.base_version, Some(Hash32(new.hash)));
        assert_eq!(file_paths(&m), ["a.md"]);
    }

    /// Um dispositivo que ficou na chave velha (e publicou depois da rotação, com contador
    /// maior) nunca vira ponta nem desfaz a época nova.
    #[tokio::test]
    async fn an_old_epoch_manifest_published_after_the_rotation_never_becomes_a_tip() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (old, new) = rotated(&rig, &vault).await;
        let late = put_epoch_manifest(&rig, 1, Some(old), 99).await;

        let heads = engine_at(&rig, 2).heads().await.unwrap();
        assert_eq!(ids_of(&heads), [new]);
        let mut superseded = vec![old, late];
        superseded.sort_by_key(|id| id.hash);
        assert_eq!(heads.superseded, superseded);
    }

    #[tokio::test]
    async fn a_device_on_an_old_key_is_told_it_needs_the_new_key_and_writes_nothing() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        rotated(&rig, &vault).await;
        let before = rig.count(ObjectKind::Manifest).await;

        let stale = rig.engine("pc"); // chaves da época 1
        let expected = EngineError::NeedsNewKey { have: 1, found: 2 };
        assert_eq!(stale.heads().await, Err(expected.clone()));
        write(&vault, "b.md", b"2");
        assert_eq!(stale.snapshot(&vault_only(&vault), 3).await, Err(expected));
        assert_eq!(rig.count(ObjectKind::Manifest).await, before);
        assert_eq!(rig.count(ObjectKind::Blob).await, 1);
    }

    // ---------- épocas estrangeiras e reconhecimento (ADR 0018, P-47a) ----------

    fn foreign(epoch: u32, id: ObjectId) -> ForeignEpoch {
        ForeignEpoch { epoch, id }
    }

    fn needs_new_key() -> EngineError {
        EngineError::NeedsNewKey { have: 1, found: 2 }
    }

    #[tokio::test]
    async fn foreign_epochs_lists_only_manifests_of_a_newer_epoch() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (_, new) = rotated(&rig, &vault).await;

        assert_eq!(
            rig.engine("pc").foreign_epochs().await.unwrap(),
            [foreign(2, new)]
        );
        // com a chave da época 2 não há nada estrangeiro: a época 1 é histórico, a 2 é a dele
        assert!(engine_at(&rig, 2)
            .foreign_epochs()
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn an_acknowledged_foreign_epoch_stops_blocking_and_is_ignored() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (old, _) = rotated(&rig, &vault).await;
        let stale = guarded(&rig, "pc", &state_path(&rig));
        assert_eq!(stale.heads().await, Err(needs_new_key()));

        let seen = stale.foreign_epochs().await.unwrap();
        assert_eq!(seen.len(), 1);
        stale.acknowledge_foreign(&seen).await.unwrap();

        let heads = stale.heads().await.unwrap();
        assert_eq!(ids_of(&heads), [old]);
        // o objeto reconhecido não vira `rejected` nem `superseded`: é só ignorado
        assert!(heads.rejected.is_empty() && heads.superseded.is_empty());
        assert!(stale.foreign_epochs().await.unwrap().is_empty());

        write(&vault, "b.md", b"2");
        let (id, ..) = created(stale.snapshot(&vault_only(&vault), 3).await.unwrap());
        assert_ne!(id, old);
        assert_eq!(ids_of(&stale.heads().await.unwrap()), [id]);
    }

    /// A próxima época é previsível: reconhecer só pela época deixaria um objeto forjado
    /// esconder a rotação de verdade. Com o id, um manifest novo da mesma época bloqueia de novo.
    #[tokio::test]
    async fn a_new_manifest_of_the_same_foreign_epoch_blocks_again() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (_, new) = rotated(&rig, &vault).await;
        let stale = guarded(&rig, "pc", &state_path(&rig));
        let seen = stale.foreign_epochs().await.unwrap();
        stale.acknowledge_foreign(&seen).await.unwrap();
        stale.heads().await.unwrap();

        let later = put_epoch_manifest(&rig, 2, Some(new), 2).await;
        assert_eq!(stale.heads().await, Err(needs_new_key()));
        assert_eq!(stale.foreign_epochs().await.unwrap(), [foreign(2, later)]);
    }

    #[tokio::test]
    async fn acknowledging_another_id_or_another_epoch_does_not_unblock() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (old, new) = rotated(&rig, &vault).await;
        let stale = guarded(&rig, "pc", &state_path(&rig));

        stale
            .acknowledge_foreign(&[foreign(2, old), foreign(3, new)])
            .await
            .unwrap();
        assert_eq!(stale.heads().await, Err(needs_new_key()));
        assert_eq!(stale.foreign_epochs().await.unwrap(), [foreign(2, new)]);
    }

    #[tokio::test]
    async fn without_a_state_file_the_acknowledgement_lives_only_in_the_engine() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        rotated(&rig, &vault).await;
        let stale = rig.engine("pc");
        let seen = stale.foreign_epochs().await.unwrap();
        assert_eq!(seen.len(), 1);

        // P-47b: sem estado o reconhecimento vale na memória deste `Engine` (e só nela)
        stale.acknowledge_foreign(&seen).await.unwrap();
        assert!(stale.heads().await.is_ok());
        assert_eq!(rig.engine("pc").heads().await, Err(needs_new_key()));
    }

    /// O reconhecimento é de arquivo, não de memória; e o `snapshot` (que regrava o estado do
    /// dispositivo a cada vez) não o apaga.
    #[tokio::test]
    async fn the_acknowledgement_survives_a_restart_and_a_state_write() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        rotated(&rig, &vault).await;
        let path = state_path(&rig);
        let first = guarded(&rig, "pc", &path);
        let seen = first.foreign_epochs().await.unwrap();
        first.acknowledge_foreign(&seen).await.unwrap();

        let second = guarded(&rig, "pc", &path);
        second.heads().await.unwrap();
        write(&vault, "b.md", b"2");
        created(second.snapshot(&vault_only(&vault), 3).await.unwrap());
        assert!(fs::metadata(crate::foreign::path(&path)).is_ok());

        let third = guarded(&rig, "pc", &path);
        third.heads().await.unwrap();
        assert!(third.foreign_epochs().await.unwrap().is_empty());
    }

    /// Passou do teto (4096), sai o mais antigo: nunca é erro, e o que saiu bloqueia de novo.
    #[tokio::test]
    async fn past_the_cap_the_oldest_acknowledgements_leave_without_an_error() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        rotated(&rig, &vault).await;
        for counter in 2..=4140u64 {
            put_epoch_manifest(&rig, 2, None, counter).await;
        }
        let stale = guarded(&rig, "pc", &state_path(&rig));
        let all = stale.foreign_epochs().await.unwrap();
        assert_eq!(all.len(), 4140);

        stale.acknowledge_foreign(&all).await.unwrap();
        assert_eq!(stale.foreign_epochs().await.unwrap(), &all[..44]);
        assert_eq!(stale.heads().await, Err(needs_new_key()));
    }

    #[tokio::test]
    async fn a_corrupt_acknowledgement_file_always_fails_closed() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let path = state_path(&rig);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(crate::foreign::path(&path), b"lixo").unwrap();
        let stale = guarded(&rig, "pc", &path);
        // P-47b: o arquivo também guarda a pendência do `pull`, então é lido sempre; corrompido
        // nunca vale como "nenhuma pendência" (o 47a só o lia com época mais nova no disco)
        assert_eq!(stale.heads().await, Err(EngineError::CorruptState));
        assert_eq!(
            stale.snapshot(&vault_only(&vault), 1).await,
            Err(EngineError::CorruptState)
        );
    }

    #[tokio::test]
    async fn acknowledging_is_busy_while_another_process_holds_the_state() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        rotated(&rig, &vault).await;
        let path = state_path(&rig);
        let stale = guarded(&rig, "pc", &path);
        let seen = stale.foreign_epochs().await.unwrap();

        let held = state_busy(&path);
        assert_eq!(
            stale.acknowledge_foreign(&seen).await,
            Err(EngineError::Busy)
        );
        assert!(fs::metadata(crate::foreign::path(&path)).is_err());
        drop(held);
        stale.acknowledge_foreign(&seen).await.unwrap();
        stale.heads().await.unwrap();
    }

    /// A chave velha ainda lê o passado: restaurar uma versão da época 1 funciona depois da
    /// rotação (ADR 0006: o que foi publicado continua legível por quem tem a chave antiga).
    #[tokio::test]
    async fn restoring_an_old_epoch_version_still_works_with_the_old_keys() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (old, _) = rotated(&rig, &vault).await;

        let target = rig.tmp.path().join("restaurado");
        rig.engine("pc")
            .restore(&old, &vault_only(&target))
            .await
            .unwrap();
        assert_eq!(tree(&target), tree(&vault));
    }

    /// Um manifest ilegível dentro da maior época continua bloqueando o snapshot (P-14).
    #[tokio::test]
    async fn an_unreadable_manifest_in_the_newest_epoch_still_blocks() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (_, new) = rotated(&rig, &vault).await;
        let broken = put_epoch_manifest(&rig, 2, Some(new), 2).await;
        fs::write(rig.store_dir().join(broken.to_string()), b"adulterado").unwrap();

        let eng = engine_at(&rig, 2);
        let heads = eng.heads().await.unwrap();
        assert_eq!(ids_of(&heads), [new]);
        assert_eq!(heads.rejected.len(), 1);
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 2).await,
            Err(EngineError::Diverged {
                tips: 1,
                rejected: 1
            })
        );
    }

    // ---------- fusão (Fase 2a, PR 2) ----------

    /// Cópia do armazenamento de `rig` num `Rig` novo: outro dispositivo, outro disco.
    fn forked(rig: &Rig) -> Rig {
        let other = Rig::new();
        copy_dir(&rig.store_dir(), &other.store_dir());
        other
    }

    /// Junta os objetos de `from` no armazenamento de `into`, como uma replicação.
    fn absorb(into: &Rig, from: &Rig) {
        copy_dir(&from.store_dir(), &into.store_dir());
    }

    struct Diverged {
        rig: Rig,
        _others: Vec<Rig>,
        tips: Vec<ObjectId>,
    }

    type Branch<'a> = (&'a str, u64, Vec<(&'a str, &'a [u8])>);

    /// Um Vault base e vários dispositivos que partem dele sem se ver: cada ramo é
    /// `(dispositivo, created_at, edições)`. No fim, `rig` tem o base e todas as pontas.
    async fn diverge(base: &[(&str, &[u8])], branches: Vec<Branch<'_>>) -> Diverged {
        diverge_in(Class::Vault, base, branches).await
    }

    /// Só a pasta da classe `class` é ligada.
    fn roots_of(class: Class, path: &Path) -> Roots {
        let mut roots = Roots::default();
        match class {
            Class::Vault => roots.vault = Some(path.to_path_buf()),
            Class::Config => roots.config = Some(path.to_path_buf()),
            Class::Secret => roots.secret = Some(path.to_path_buf()),
        }
        roots
    }

    async fn diverge_in(
        class: Class,
        base: &[(&str, &[u8])],
        branches: Vec<Branch<'_>>,
    ) -> Diverged {
        let rig = Rig::new();
        let folder = rig.dir("pasta-da-classe");
        for (path, data) in base {
            write(&folder, path, data);
        }
        let (base_id, ..) = created(
            rig.engine("base")
                .snapshot(&roots_of(class, &folder), 1)
                .await
                .unwrap(),
        );
        let (mut others, mut tips) = (Vec::new(), Vec::new());
        for (device, at, edits) in branches {
            let other = forked(&rig);
            let dir = other.tmp.path().join("vault-ramo");
            let eng = other.engine(device);
            eng.restore(&base_id, &roots_of(class, &dir)).await.unwrap();
            for (path, data) in edits {
                write(&dir, path, data);
            }
            let (id, ..) = created(eng.snapshot(&roots_of(class, &dir), at).await.unwrap());
            tips.push(id);
            others.push(other);
        }
        for other in &others {
            absorb(&rig, other);
        }
        Diverged {
            rig,
            _others: others,
            tips,
        }
    }

    fn contents(pairs: &[(&str, &[u8])]) -> BTreeMap<String, Vec<u8>> {
        pairs
            .iter()
            .map(|(path, data)| (path.to_string(), data.to_vec()))
            .collect()
    }

    async fn restored_tree(rig: &Rig, id: &ObjectId, name: &str) -> BTreeMap<String, Vec<u8>> {
        let target = rig.tmp.path().join(name);
        rig.engine("pc")
            .restore(id, &vault_only(&target))
            .await
            .unwrap();
        tree(&target)
    }

    #[tokio::test]
    async fn merge_without_divergence_does_nothing() {
        let rig = Rig::new();
        let eng = rig.engine("pc");
        assert_eq!(
            eng.merge(5).await.unwrap(),
            MergeOutcome::Nothing { head: None }
        );
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let (id, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        assert_eq!(
            eng.merge(5).await.unwrap(),
            MergeOutcome::Nothing { head: Some(id) }
        );
        assert_eq!(rig.count(ObjectKind::Manifest).await, 1);
    }

    #[tokio::test]
    async fn merging_two_tips_with_disjoint_edits_joins_the_graph() {
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let eng = d.rig.engine("pc");
        let MergeOutcome::Merged {
            id,
            manifest,
            conflicts,
            tips_after,
        } = eng.merge(30).await.unwrap()
        else {
            panic!("esperava Merged");
        };
        assert!(conflicts.is_empty());
        assert_eq!(tips_after, 1);

        // a maior ponta por (counter, hash) é a base; a outra vem em `merged_from`
        let mut parents = d.tips.clone(); // os dois têm counter 2: decide o hash
        parents.sort_by_key(|i| i.hash);
        assert_eq!(manifest.base_version, Some(Hash32(parents[1].hash)));
        assert_eq!(manifest.merged_from, vec![Hash32(parents[0].hash)]);
        assert_eq!(
            (
                manifest.counter,
                manifest.created_at,
                manifest.device.as_str(),
                manifest.key_epoch
            ),
            (3, 30, "pc", 1)
        );

        let heads = eng.heads().await.unwrap();
        assert_eq!(ids_of(&heads), [id]);
        assert!(heads.rejected.is_empty());
        assert_eq!(
            restored_tree(&d.rig, &id, "restaurado").await,
            contents(&[("a.md", b"A"), ("b.md", b"B")])
        );
    }

    #[tokio::test]
    async fn merging_a_conflict_keeps_the_newer_and_a_dated_copy_of_the_other() {
        use crate::merge::ConflictKind;
        let d = diverge(
            &[("a.md", b"1")],
            vec![
                ("pa", 10_000, vec![("a.md", b"from-a")]),
                ("pb", 20_000, vec![("a.md", b"from-b")]),
            ],
        )
        .await;
        let MergeOutcome::Merged { id, conflicts, .. } =
            d.rig.engine("pc").merge(30_000).await.unwrap()
        else {
            panic!("esperava Merged");
        };
        // `created_at` e `now` são milissegundos: o selo é o do perdedor (10 s)
        let copy = "a.md.conflito-pa-19700101T000010Z.md";
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].kind, ConflictKind::BothEdited);
        assert_eq!(conflicts[0].loser_device, "pa");
        assert_eq!(conflicts[0].copy_path.as_deref(), Some(copy));
        // o mais novo (pb, 20) fica no lugar; nada se perde
        assert_eq!(
            restored_tree(&d.rig, &id, "restaurado").await,
            contents(&[("a.md", b"from-b"), (copy, b"from-a")])
        );
    }

    /// Três dispositivos publicaram sem se ver: cada chamada resolve um par.
    #[tokio::test]
    async fn three_tips_take_two_merge_calls() {
        let d = diverge(
            &[("a.md", b"1")],
            vec![
                ("pa", 10, vec![("x.md", b"X")]),
                ("pb", 20, vec![("y.md", b"Y")]),
                ("pc", 30, vec![("z.md", b"Z")]),
            ],
        )
        .await;
        let eng = d.rig.engine("pd");
        let heads = eng.heads().await.unwrap();
        assert_eq!(heads.tips.len(), 3);

        // o par é o das duas primeiras pontas na ordem (counter, hash)
        let lowest = (heads.tips[0].id, heads.tips[1].id);
        let MergeOutcome::Merged {
            manifest,
            tips_after,
            ..
        } = eng.merge(40).await.unwrap()
        else {
            panic!("esperava Merged");
        };
        assert_eq!(tips_after, 2);
        assert_eq!(manifest.base_version, Some(Hash32(lowest.1.hash)));
        assert_eq!(manifest.merged_from, vec![Hash32(lowest.0.hash)]);
        assert_eq!(eng.heads().await.unwrap().tips.len(), 2);

        let MergeOutcome::Merged { id, tips_after, .. } = eng.merge(41).await.unwrap() else {
            panic!("esperava Merged");
        };
        assert_eq!(tips_after, 1);
        assert_eq!(
            eng.merge(42).await.unwrap(),
            MergeOutcome::Nothing { head: Some(id) }
        );
        assert_eq!(
            restored_tree(&d.rig, &id, "restaurado").await,
            contents(&[
                ("a.md", b"1"),
                ("x.md", b"X"),
                ("y.md", b"Y"),
                ("z.md", b"Z")
            ])
        );
    }

    /// Dois dispositivos fundem o mesmo par ao mesmo tempo, em armazenamentos separados; ao
    /// juntar os objetos, o grafo tem uma ponta só (ADR 0014) e o snapshot seguinte funciona.
    #[tokio::test]
    async fn two_devices_merging_the_same_pair_converge_to_one_tip() {
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let other = forked(&d.rig);
        let merged = |out: MergeOutcome| match out {
            MergeOutcome::Merged { id, .. } => id,
            other => panic!("esperava Merged, veio {other:?}"),
        };
        let first = merged(d.rig.engine("pa").merge(30).await.unwrap());
        let second = merged(other.engine("pb").merge(31).await.unwrap());
        assert_ne!(first, second, "nonce aleatório: ids diferentes");
        absorb(&d.rig, &other);

        let eng = d.rig.engine("pc");
        let heads = eng.heads().await.unwrap();
        let expected = if first.hash < second.hash {
            first
        } else {
            second
        };
        assert_eq!(ids_of(&heads), [expected]);

        // quem continua a partir daí enxerga o estado fundido e constrói em cima dele
        let work = d.rig.dir("trabalho");
        eng.restore(&expected, &vault_only(&work)).await.unwrap();
        assert!(matches!(
            eng.snapshot(&vault_only(&work), 40).await.unwrap(),
            Snapshot::Unchanged { head, .. } if head == expected
        ));
        write(&work, "c.md", b"C");
        let (_, next, ..) = created(eng.snapshot(&vault_only(&work), 41).await.unwrap());
        assert_eq!(next.base_version, Some(Hash32(expected.hash)));
        assert_eq!(eng.heads().await.unwrap().tips.len(), 1);
    }

    #[tokio::test]
    async fn an_unreadable_manifest_blocks_the_merge() {
        let d = diverge(
            &[("a.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("a.md", b"B")]),
            ],
        )
        .await;
        fs::write(d.rig.store_dir().join(d.tips[0].to_string()), b"adulterado").unwrap();
        assert_eq!(
            d.rig.engine("pc").merge(30).await,
            Err(EngineError::Diverged {
                tips: 1,
                rejected: 1
            })
        );
        assert_eq!(d.rig.count(ObjectKind::Manifest).await, 3);
    }

    /// Um manifest que cita um blob que não está aqui nunca é publicado.
    #[tokio::test]
    async fn a_missing_blob_stops_the_merge_before_writing() {
        let d = diverge(
            &[("a.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let eng = d.rig.engine("pc");
        let heads = eng.heads().await.unwrap();
        let tip = heads.tips.iter().find(|h| h.id == d.tips[1]).unwrap();
        let blob = tip
            .manifest
            .files
            .iter()
            .find(|f| f.path == "b.md")
            .unwrap()
            .blob;
        let blob_id = ObjectId {
            kind: ObjectKind::Blob,
            hash: blob.0,
        };
        fs::remove_file(d.rig.store_dir().join(blob_id.to_string())).unwrap();

        assert_eq!(eng.merge(30).await, Err(EngineError::MissingObject));
        assert_eq!(d.rig.count(ObjectKind::Manifest).await, 3);
    }

    /// P-26: o nome da cópia não cabe num componente de caminho: a cópia sai com o nome
    /// encurtado e a fusão não trava.
    #[tokio::test]
    async fn a_conflict_copy_name_that_does_not_fit_is_shortened_and_the_merge_goes_through() {
        let name = format!("{}.md", "n".repeat(250));
        let d = diverge(
            &[(name.as_str(), b"1")],
            vec![
                ("pa", 10, vec![(name.as_str(), b"A")]),
                ("pb", 20, vec![(name.as_str(), b"B")]),
            ],
        )
        .await;
        let MergeOutcome::Merged {
            manifest,
            conflicts,
            tips_after,
            ..
        } = d.rig.engine("pc").merge(30).await.unwrap()
        else {
            panic!("esperava Merged");
        };
        assert_eq!(tips_after, 1);
        assert_eq!(d.rig.count(ObjectKind::Manifest).await, 4);
        let copy = conflicts[0].copy_path.clone().expect("copy_path");
        assert!(copy.len() <= 255 && copy.contains('~'), "{copy}");
        assert_eq!(manifest.files.len(), 2);
        assert!(manifest.files.iter().any(|f| f.path == copy));
    }

    #[test]
    fn the_diverged_error_points_to_merge() {
        let text = EngineError::Diverged {
            tips: 2,
            rejected: 0,
        }
        .to_string();
        assert!(text.contains("merge"), "{text}");
    }

    // ---------- último manifest aceito e rollback (Fase 2a, PR 4) ----------

    use crate::state::DeviceState;

    fn state_path(rig: &Rig) -> PathBuf {
        rig.tmp.path().join("estado/estado.json")
    }

    fn accepted(id: &ObjectId, epoch: u32) -> DeviceState {
        DeviceState {
            key_epoch: epoch,
            last_accepted: Hash32(id.hash),
        }
    }

    fn saved(path: &Path) -> Option<DeviceState> {
        DeviceState::load(path).unwrap()
    }

    /// Engine do `rig` com a proteção ligada no arquivo `state`.
    fn guarded(rig: &Rig, device: &str, state: &Path) -> Engine<Backend> {
        rig.engine(device).with_state(state)
    }

    #[tokio::test]
    async fn without_a_state_file_nothing_is_protected_and_nothing_is_written() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        let old = forked(&rig);
        write(&vault, "a.md", b"2");
        created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 2)
                .await
                .unwrap(),
        );
        // um armazenamento que voltou no tempo é aceito: é o comportamento sem `with_state`
        write(&vault, "a.md", b"3");
        created(
            old.engine("pc")
                .snapshot(&vault_only(&vault), 3)
                .await
                .unwrap(),
        );
        assert!(!state_path(&rig).exists());
    }

    #[tokio::test]
    async fn the_state_follows_snapshot_unchanged_snapshot_merge_and_apply() {
        // snapshot e snapshot sem mudança
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let eng = guarded(&rig, "pc", &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        assert_eq!(saved(&path), Some(accepted(&s1, 1)));
        write(&vault, "a.md", b"2");
        let (s2, ..) = created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());
        assert_eq!(saved(&path), Some(accepted(&s2, 1)));
        assert!(matches!(
            eng.snapshot(&vault_only(&vault), 3).await.unwrap(),
            Snapshot::Unchanged { head, .. } if head == s2
        ));
        assert_eq!(saved(&path), Some(accepted(&s2, 1)));

        // merge
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let merge_state = state_path(&d.rig);
        let MergeOutcome::Merged { id, .. } =
            guarded(&d.rig, "pc", &merge_state).merge(30).await.unwrap()
        else {
            panic!("esperava Merged");
        };
        assert_eq!(saved(&merge_state), Some(accepted(&id, 1)));

        // apply
        let h = hist().await;
        let apply_state = state_path(&h.rig);
        accepted(&h.v1, 1).save(&apply_state).unwrap();
        guarded(&h.rig, "pc", &apply_state)
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        assert_eq!(saved(&apply_state), Some(accepted(&h.v2, 1)));
    }

    // ---------- trava do arquivo de estado entre processos (P-31 item 4) ----------

    /// Outro processo do mesmo dispositivo está dentro de uma operação com este estado: um
    /// segundo `lock` do mesmo arquivo (abertura própria, como a de outro processo) o simula.
    fn state_busy(path: &Path) -> crate::dirfd::FolderLock {
        crate::state::lock(path).unwrap()
    }

    #[tokio::test]
    async fn a_snapshot_is_busy_while_another_process_holds_the_state_and_writes_nothing() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let eng = guarded(&rig, "pc", &path);
        write(&vault, "a.md", b"1");
        let held = state_busy(&path);
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 1).await,
            Err(EngineError::Busy)
        );
        assert_eq!(rig.count(ObjectKind::Manifest).await, 0);
        assert_eq!(saved(&path), None);
        // o `Busy` também vem do estado, não só de `apply`/`recover`: a mensagem não pode dizer
        // que a culpa é de um deles (um consumidor mostra este texto à pessoa)
        let message = EngineError::Busy.to_string();
        assert!(message.contains("device state"), "{message}");
        assert!(!message.contains(path.to_str().unwrap()), "{message}");
        // solta a trava: a mesma chamada passa
        drop(held);
        created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
    }

    #[tokio::test]
    async fn a_merge_is_busy_while_another_process_holds_the_state_and_writes_nothing() {
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let path = state_path(&d.rig);
        let eng = guarded(&d.rig, "pc", &path);
        let held = state_busy(&path);
        assert_eq!(eng.merge(30).await, Err(EngineError::Busy));
        assert_eq!(eng.heads().await.unwrap().tips.len(), 2);
        assert_eq!(saved(&path), None);
        drop(held);
        assert!(matches!(
            eng.merge(30).await.unwrap(),
            MergeOutcome::Merged { .. }
        ));
    }

    #[tokio::test]
    async fn an_apply_is_busy_while_another_process_holds_the_state_and_writes_nothing() {
        let h = hist().await;
        let path = state_path(&h.rig);
        accepted(&h.v1, 1).save(&path).unwrap();
        let eng = guarded(&h.rig, "pc", &path);
        let roots = vault_only(&h.target);
        let before = tree(&h.target);
        let held = state_busy(&path);
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &roots).await.map(|_| ()),
            Err(EngineError::Busy)
        );
        assert_eq!(tree(&h.target), before);
        assert_eq!(saved(&path), Some(accepted(&h.v1, 1)));
        drop(held);
        eng.apply(Some(&h.v1), &h.v2, &roots).await.unwrap();
        assert_eq!(tree(&h.target), h.v2_tree);
    }

    /// Backend que, a cada leitura e gravação, tenta pegar a trava do estado como um segundo
    /// processo faria e registra se ela estava ocupada: prova que a trava vale **durante** a
    /// operação, e não só no começo.
    #[derive(Clone)]
    struct StateLockSpy {
        inner: Backend,
        state: PathBuf,
        busy: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
    }

    impl StateLockSpy {
        fn new(inner: &Backend, state: &Path) -> StateLockSpy {
            StateLockSpy {
                inner: inner.clone(),
                state: state.to_path_buf(),
                busy: Default::default(),
            }
        }

        fn probe(&self) {
            let busy = crate::state::lock(&self.state).err() == Some(EngineError::Busy);
            self.busy.lock().unwrap().push(busy);
        }

        /// Ocupada em todas as sondagens, e houve ao menos uma.
        fn always_busy(&self) -> bool {
            let seen = self.busy.lock().unwrap();
            !seen.is_empty() && seen.iter().all(|busy| *busy)
        }
    }

    impl BlobStore for StateLockSpy {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.probe();
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            self.probe();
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

    #[tokio::test]
    async fn the_state_stays_locked_during_the_whole_snapshot_merge_and_apply() {
        // snapshot
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let spy = StateLockSpy::new(&rig.store, &path);
        let eng = Engine::new(spy.clone(), keys(1), "pc")
            .unwrap()
            .with_state(&path);
        write(&vault, "a.md", b"1");
        created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        assert!(spy.always_busy(), "snapshot");

        // merge
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let path = state_path(&d.rig);
        let spy = StateLockSpy::new(&d.rig.store, &path);
        let eng = Engine::new(spy.clone(), keys(1), "pc")
            .unwrap()
            .with_state(&path);
        assert!(matches!(
            eng.merge(30).await.unwrap(),
            MergeOutcome::Merged { .. }
        ));
        assert!(spy.always_busy(), "merge");

        // apply
        let h = hist().await;
        let path = state_path(&h.rig);
        accepted(&h.v1, 1).save(&path).unwrap();
        let spy = StateLockSpy::new(&h.rig.store, &path);
        let eng = Engine::new(spy.clone(), keys(1), "pc")
            .unwrap()
            .with_state(&path);
        eng.apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        assert!(spy.always_busy(), "apply");
    }

    /// A guarda sai de escopo também quando a operação falha: um erro não deixa o estado preso.
    #[tokio::test]
    async fn a_failed_operation_releases_the_state_lock() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"lixo").unwrap();
        let eng = guarded(&rig, "pc", &path);
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 1).await,
            Err(EngineError::CorruptState)
        );
        drop(state_busy(&path));
    }

    #[tokio::test]
    async fn two_different_state_files_do_not_block_each_other() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let other = rig.tmp.path().join("outro/estado.json");
        let held = state_busy(&state_path(&rig));
        write(&vault, "a.md", b"1");
        created(
            guarded(&rig, "pc", &other)
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        drop(held);
    }

    #[tokio::test]
    async fn an_engine_without_a_state_file_never_locks_and_never_creates_the_lock_file() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let held = state_busy(&path);
        write(&vault, "a.md", b"1");
        created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        drop(held);
        fs::remove_file(crate::state::lock_path(&path)).unwrap();
        write(&vault, "a.md", b"2");
        created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 2)
                .await
                .unwrap(),
        );
        assert!(!crate::state::lock_path(&path).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_lock_file_is_0600_next_to_the_state_in_a_0700_folder() {
        use std::os::unix::fs::PermissionsExt;
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        write(&vault, "a.md", b"1");
        created(
            guarded(&rig, "pc", &path)
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        let lock = crate::state::lock_path(&path);
        assert_eq!(lock.file_name().unwrap(), "estado.json.lock");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&lock), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    /// Um link no lugar do `.lock` não é seguido: a operação recusa antes de agir.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_where_the_lock_file_should_be_is_refused_before_anything_runs() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let elsewhere = rig.tmp.path().join("alvo");
        fs::write(&elsewhere, b"intacto").unwrap();
        std::os::unix::fs::symlink(&elsewhere, crate::state::lock_path(&path)).unwrap();
        write(&vault, "a.md", b"1");
        let result = guarded(&rig, "pc", &path)
            .snapshot(&vault_only(&vault), 1)
            .await;
        assert!(matches!(result, Err(EngineError::Io(_))), "{result:?}");
        assert_eq!(rig.count(ObjectKind::Manifest).await, 0);
        assert_eq!(fs::read(&elsewhere).unwrap(), b"intacto");
    }

    /// As duas travas são independentes e nenhuma fica presa pela tentativa que falhou na outra.
    #[tokio::test]
    async fn the_state_lock_and_the_root_lock_do_not_hold_each_other() {
        let h = hist().await;
        let path = state_path(&h.rig);
        accepted(&h.v1, 1).save(&path).unwrap();
        let eng = guarded(&h.rig, "pc", &path);
        let roots = vault_only(&h.target);

        // estado ocupado: a raiz não pode ter ficado presa
        let held = state_busy(&path);
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &roots).await.map(|_| ()),
            Err(EngineError::Busy)
        );
        drop(lock_roots(std::slice::from_ref(&h.target)).unwrap());
        drop(held);

        // raiz ocupada: o estado não pode ter ficado preso
        let held = lock_roots(std::slice::from_ref(&h.target)).unwrap();
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &roots).await.map(|_| ()),
            Err(EngineError::Busy)
        );
        drop(state_busy(&path));
        drop(held);
    }

    // ---------- cancelamento durante a gravação do estado (P-56 (6)) ----------

    /// Manifest só com cabeçalho válido de outra época (o `pull` não o abre; o hash confere).
    fn foreign_manifest(epoch: u32) -> (ObjectId, Vec<u8>) {
        let header = Header {
            format_version: FORMAT_VERSION as u16,
            alg: crate::envelope::Alg::XChaCha20Poly1305,
            kind: ObjectKind::Manifest,
            key_epoch: epoch,
            nonce: [7u8; crate::envelope::NONCE_LEN],
        };
        let mut bytes = header.encode().to_vec();
        bytes.extend_from_slice(b"nao da para verificar");
        (ObjectId::of(ObjectKind::Manifest, &bytes), bytes)
    }

    /// Pausa a thread de `run_state_write` antes da gravação (`BeforeSave`), solta quando o
    /// teste manda, e avisa depois que a guarda da trava do estado saiu (`AfterDrop`).
    #[cfg(unix)]
    struct PauseOnStateWrite {
        target: PathBuf,
        entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        done: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        released: Mutex<bool>,
        release_cv: std::sync::Condvar,
        after_save: Mutex<Vec<bool>>,
    }

    #[cfg(unix)]
    impl PauseOnStateWrite {
        fn new(
            target: &Path,
        ) -> (
            Arc<PauseOnStateWrite>,
            StateWriteHookGuard,
            tokio::sync::oneshot::Receiver<()>,
            tokio::sync::oneshot::Receiver<()>,
        ) {
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let pause = Arc::new(PauseOnStateWrite {
                target: target.to_path_buf(),
                entered: Mutex::new(Some(entered_tx)),
                done: Mutex::new(Some(done_tx)),
                released: Mutex::new(false),
                release_cv: std::sync::Condvar::new(),
                after_save: Mutex::new(Vec::new()),
            });
            let hook_pause = pause.clone();
            let guard = install_state_write_hook(move |path, stage| {
                if path != hook_pause.target.as_path() {
                    return;
                }
                match stage {
                    StateWriteStage::BeforeSave => {
                        if let Some(tx) = hook_pause.entered.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        let mut released = hook_pause.released.lock().unwrap();
                        while !*released {
                            released = hook_pause.release_cv.wait(released).unwrap();
                        }
                    }
                    StateWriteStage::AfterSave => {
                        let busy =
                            crate::state::lock(&hook_pause.target).err() == Some(EngineError::Busy);
                        hook_pause.after_save.lock().unwrap().push(busy);
                    }
                    StateWriteStage::AfterDrop => {
                        if let Some(tx) = hook_pause.done.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    }
                }
            });
            (pause, guard, entered_rx, done_rx)
        }

        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.release_cv.notify_all();
        }

        /// A trava estava presa depois de a gravação terminar e antes de a guarda sair.
        fn after_save_busy(&self) -> bool {
            let seen = self.after_save.lock().unwrap();
            !seen.is_empty() && seen.iter().all(|busy| *busy)
        }
    }

    /// Solta a thread pausada mesmo quando a asserção falha.
    #[cfg(unix)]
    struct ReleaseOnDrop(Arc<PauseOnStateWrite>);

    #[cfg(unix)]
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_pull_keeps_the_state_lock_until_the_seen_save_finishes() {
        let rig = Rig::new();
        let path = state_path(&rig);
        let remote = Backend::Disk(DiskStore::open(rig.tmp.path().join("remoto")).unwrap());
        let old = foreign_manifest(0);
        let old_id = old.0;
        remote.put(&old.0, &old.1).await.unwrap();
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(&path);
        let _release = ReleaseOnDrop(pause.clone());
        let eng = guarded(&rig, "pc", &path);
        let handle = tokio::spawn(async move {
            let _ = eng.pull(&remote).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        // a gravação em andamento ainda segura a trava do estado
        assert_eq!(crate::state::lock(&path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        // a guarda saiu depois da gravação: a trava está livre e o `.seen` foi gravado
        assert!(crate::state::lock(&path).is_ok());
        assert!(crate::seen::OldSeen::load(&path).is_older(&old_id, 1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_pull_keeps_the_state_lock_until_the_foreign_save_finishes() {
        let rig = Rig::new();
        let path = state_path(&rig);
        let remote = Backend::Disk(DiskStore::open(rig.tmp.path().join("remoto")).unwrap());
        let newer = foreign_manifest(2);
        let newer_id = newer.0;
        remote.put(&newer.0, &newer.1).await.unwrap();
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(&path);
        let _release = ReleaseOnDrop(pause.clone());
        let eng = guarded(&rig, "pc", &path);
        let handle = tokio::spawn(async move {
            let _ = eng.pull(&remote).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert_eq!(crate::state::lock(&path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        assert!(crate::state::lock(&path).is_ok());
        // a pendência foi gravada apesar do cancelamento
        let eng = guarded(&rig, "pc", &path);
        assert_eq!(
            eng.foreign_epochs().await.unwrap(),
            vec![ForeignEpoch {
                epoch: 2,
                id: newer_id
            }]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_acknowledge_foreign_keeps_the_state_lock_until_the_save_finishes() {
        let rig = Rig::new();
        let path = state_path(&rig);
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(&path);
        let _release = ReleaseOnDrop(pause.clone());
        let item = ForeignEpoch {
            epoch: 2,
            id: ObjectId::of(ObjectKind::Manifest, b"ack"),
        };
        let eng = guarded(&rig, "pc", &path);
        let handle = tokio::spawn(async move {
            let _ = eng.acknowledge_foreign(&[item]).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert_eq!(crate::state::lock(&path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        assert!(crate::state::lock(&path).is_ok());
        let acks = crate::foreign::ForeignAcks::load(&path).unwrap();
        assert!(acks.contains(2, &item.id));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_merge_keeps_the_state_lock_until_the_state_save_finishes() {
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let path = state_path(&d.rig);
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(&path);
        let _release = ReleaseOnDrop(pause.clone());
        let eng = guarded(&d.rig, "pc", &path);
        let handle = tokio::spawn(async move {
            let _ = eng.merge(30).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert_eq!(crate::state::lock(&path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        assert!(crate::state::lock(&path).is_ok());
        let saved_state = saved(&path).expect("estado gravado");
        assert!(d
            .rig
            .store
            .list(ObjectKind::Manifest)
            .await
            .unwrap()
            .iter()
            .any(|id| id.hash == saved_state.last_accepted.0));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_snapshot_keeps_the_state_lock_until_the_state_save_finishes() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let path = state_path(&rig);
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(&path);
        let _release = ReleaseOnDrop(pause.clone());
        let eng = guarded(&rig, "pc", &path);
        let roots = vault_only(&vault);
        let handle = tokio::spawn(async move {
            let _ = eng.snapshot(&roots, 1).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert_eq!(crate::state::lock(&path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        assert!(crate::state::lock(&path).is_ok());
        let ids = rig.store.list(ObjectKind::Manifest).await.unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(saved(&path), Some(accepted(&ids[0], 1)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_unchanged_snapshot_keeps_the_state_lock_until_the_save_finishes() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let path = state_path(&rig);
        let eng = guarded(&rig, "pc", &path);
        let roots = vault_only(&vault);
        let first = created(eng.snapshot(&roots, 1).await.unwrap()).0;
        // sem o arquivo, o estado só volta se esta chamada gravar; o manifest único no fim mostra
        // que foi o ramo `Unchanged`
        fs::remove_file(&path).unwrap();
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(&path);
        let _release = ReleaseOnDrop(pause.clone());
        let handle = tokio::spawn(async move {
            let _ = eng.snapshot(&roots, 2).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert_eq!(crate::state::lock(&path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        assert!(crate::state::lock(&path).is_ok());
        assert_eq!(rig.count(ObjectKind::Manifest).await, 1);
        assert_eq!(saved(&path), Some(accepted(&first, 1)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_begin_epoch_keeps_the_state_lock_until_the_state_save_finishes() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let path = state_path(&rig);
        let eng = guarded(&rig, "pc", &path);
        let roots = vault_only(&vault);
        let first = created(eng.snapshot(&roots, 1).await.unwrap()).0;
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(&path);
        let _release = ReleaseOnDrop(pause.clone());
        let handle = tokio::spawn(async move {
            let _ = eng.begin_epoch(&new_key(), &roots, 5).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert_eq!(crate::state::lock(&path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        assert!(crate::state::lock(&path).is_ok());
        let state = saved(&path).expect("estado gravado");
        assert_eq!(state.key_epoch, 2);
        assert_ne!(state.last_accepted.0, first.hash);
        let manifests = rig.store.list(ObjectKind::Manifest).await.unwrap();
        assert!(manifests.iter().any(|id| id.hash == state.last_accepted.0));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_apply_keeps_the_state_lock_until_the_state_save_finishes() {
        let h = hist().await;
        let path = state_path(&h.rig);
        accepted(&h.v1, 1).save(&path).unwrap();
        let eng = guarded(&h.rig, "pc", &path);
        let roots = vault_only(&h.target);
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(&path);
        let _release = ReleaseOnDrop(pause.clone());
        let (v1, v2) = (h.v1, h.v2);
        let handle = tokio::spawn(async move {
            let _ = eng.apply(Some(&v1), &v2, &roots).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert_eq!(crate::state::lock(&path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        assert!(crate::state::lock(&path).is_ok());
        assert_eq!(saved(&path), Some(accepted(&h.v2, 1)));
    }

    /// Remoto que lista `first` e depois `refused`, e recusa o `get` deste como limite de taxa:
    /// a rodada lê o primeiro e aborta no segundo.
    #[cfg(unix)]
    #[derive(Clone)]
    struct AbortsOnSecondManifest {
        inner: Backend,
        first: ObjectId,
        refused: ObjectId,
    }

    #[cfg(unix)]
    impl BlobStore for AbortsOnSecondManifest {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            if *id == self.refused {
                return Err(StoreError::Unavailable(io::ErrorKind::WouldBlock));
            }
            self.inner.get(id).await
        }
        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            self.inner.has(id).await
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            Ok(match kind {
                ObjectKind::Manifest => vec![self.first, self.refused],
                ObjectKind::Blob => Vec::new(),
            })
        }
        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            self.inner.delete(id).await
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
    }

    /// Roda um `pull` que lê um manifest de época `epoch` e aborta em seguida, cancela-o com a
    /// gravação do estado pausada e confere a trava. Devolve o id lido.
    #[cfg(unix)]
    async fn cancel_an_aborted_pull(rig: &Rig, path: &Path, epoch: u32) -> ObjectId {
        let inner = Backend::Disk(DiskStore::open(rig.tmp.path().join("remoto")).unwrap());
        let (first, bytes) = foreign_manifest(epoch);
        inner.put(&first, &bytes).await.unwrap();
        let remote = AbortsOnSecondManifest {
            inner,
            first,
            refused: ObjectId::of(ObjectKind::Manifest, b"recusado"),
        };
        let (pause, _hook, entered, done) = PauseOnStateWrite::new(path);
        let _release = ReleaseOnDrop(pause.clone());
        let eng = guarded(rig, "pc", path);
        let source = remote.clone();
        let handle = tokio::spawn(async move {
            let _ = eng.pull(&source).await;
        });
        entered.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert_eq!(crate::state::lock(path).err(), Some(EngineError::Busy));
        pause.release();
        done.await.unwrap();
        assert!(pause.after_save_busy());
        assert!(crate::state::lock(path).is_ok());
        // este remoto aborta a rodada: sem cancelamento, o `pull` devolve a recusa
        assert_eq!(
            guarded(rig, "pc", path).pull(&remote).await.map(|_| ()),
            Err(EngineError::Store(StoreError::Unavailable(
                io::ErrorKind::WouldBlock
            )))
        );
        first
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_aborted_pull_keeps_the_state_lock_until_the_seen_save_finishes() {
        let rig = Rig::new();
        let path = state_path(&rig);
        let old = cancel_an_aborted_pull(&rig, &path, 0).await;
        assert!(crate::seen::OldSeen::load(&path).is_older(&old, 1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_aborted_pull_keeps_the_state_lock_until_the_foreign_save_finishes() {
        let rig = Rig::new();
        let path = state_path(&rig);
        let newer = cancel_an_aborted_pull(&rig, &path, 2).await;
        let acks = crate::foreign::ForeignAcks::load(&path).unwrap();
        assert_eq!(acks.known_above(1), vec![newer]);
    }

    // ---------- o estado não grava depois da operação valer (P-31 item 3) ----------

    /// Cria (se faltar) a pasta do estado e a deixa sem escrita (`0o500`): o arquivo existente
    /// ainda lê, mas gravar um novo falha com `PermissionDenied`.
    #[cfg(unix)]
    fn lock_state_dir(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir).unwrap();
        // a trava do estado (P-31 item 4) precisa existir antes da pasta perder a escrita: abrir
        // um arquivo que já existe funciona, criar um novo não
        fs::File::create(crate::state::lock_path(path)).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
    }

    #[cfg(unix)]
    fn unlock_state_dir(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_snapshot_that_created_a_manifest_says_so_when_the_state_cannot_be_saved() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let eng = guarded(&rig, "pc", &path);
        write(&vault, "a.md", b"1");
        lock_state_dir(&path);
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 1).await,
            Err(EngineError::StateNotSaved)
        );
        // a operação valeu: o manifest está no armazenamento, só o estado não foi gravado
        let tips = eng.heads().await.unwrap().tips;
        assert_eq!(tips.len(), 1);
        assert_eq!(saved(&path), None);

        // refazer é seguro: vira `Unchanged` e grava o estado
        unlock_state_dir(&path);
        assert!(matches!(
            eng.snapshot(&vault_only(&vault), 2).await.unwrap(),
            Snapshot::Unchanged { head, .. } if head == tips[0].id
        ));
        assert_eq!(saved(&path), Some(accepted(&tips[0].id, 1)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unchanged_snapshot_that_cannot_save_the_state_is_a_plain_io_error() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let eng = guarded(&rig, "pc", &path);
        write(&vault, "a.md", b"1");
        created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        lock_state_dir(&path);
        // nada aconteceu além de aceitar a ponta como estado: não é "a operação valeu"
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 2).await,
            Err(EngineError::Io(io::ErrorKind::PermissionDenied))
        );
        unlock_state_dir(&path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_apply_that_took_effect_says_so_when_the_state_cannot_be_saved() {
        let h = hist().await;
        let path = state_path(&h.rig);
        accepted(&h.v1, 1).save(&path).unwrap();
        let eng = guarded(&h.rig, "pc", &path);
        let roots = vault_only(&h.target);
        lock_state_dir(&path);
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &roots).await.map(|_| ()),
            Err(EngineError::StateNotSaved)
        );
        // a pasta já é a nova, sem sobras e sem diário
        assert_eq!(tree(&h.target), h.v2_tree);
        assert!(!crate::journal::Journal::exists(&h.target));
        assert_eq!(saved(&path), Some(accepted(&h.v1, 1)));

        // refazer é seguro: nada a mudar, e o estado avança
        unlock_state_dir(&path);
        let again = eng.apply(Some(&h.v1), &h.v2, &roots).await.unwrap();
        assert_eq!(again.created + again.updated + again.removed, 0);
        assert_eq!(saved(&path), Some(accepted(&h.v2, 1)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_merge_that_was_written_says_so_when_the_state_cannot_be_saved() {
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let path = state_path(&d.rig);
        let eng = guarded(&d.rig, "pc", &path);
        lock_state_dir(&path);
        assert_eq!(eng.merge(30).await, Err(EngineError::StateNotSaved));
        // a fusão existe: as duas pontas viraram uma
        let tips = eng.heads().await.unwrap().tips;
        assert_eq!(tips.len(), 1);
        // refazer é seguro
        unlock_state_dir(&path);
        assert_eq!(
            eng.merge(31).await.unwrap(),
            MergeOutcome::Nothing {
                head: Some(tips[0].id)
            }
        );
    }

    /// O ataque: o armazenamento volta a uma cópia velha. Nada é escrito, em nenhuma operação.
    #[tokio::test]
    async fn a_storage_that_went_back_in_time_is_a_rollback_everywhere() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let eng = guarded(&rig, "pc", &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        let old = forked(&rig); // só tem s1
        write(&vault, "a.md", b"2");
        let (s2, ..) = created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());

        let stale = guarded(&old, "pc", &path);
        let manifests = old.count(ObjectKind::Manifest).await;
        let blobs = old.count(ObjectKind::Blob).await;

        write(&vault, "a.md", b"3");
        assert_eq!(
            stale.snapshot(&vault_only(&vault), 3).await,
            Err(EngineError::Rollback)
        );
        assert_eq!(stale.merge(4).await, Err(EngineError::Rollback));
        let fresh = old.dir("destino");
        assert_eq!(
            stale.apply(None, &s1, &vault_only(&fresh)).await,
            Err(EngineError::Rollback)
        );
        assert_eq!(fs::read_dir(&fresh).unwrap().count(), 0);

        assert_eq!(old.count(ObjectKind::Manifest).await, manifests);
        assert_eq!(old.count(ObjectKind::Blob).await, blobs);
        assert_eq!(saved(&path), Some(accepted(&s2, 1)), "o estado não recua");
    }

    #[tokio::test]
    async fn an_empty_or_unrelated_storage_is_a_rollback() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        write(&vault, "a.md", b"1");
        created(
            guarded(&rig, "pc", &path)
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );

        // armazenamento vazio: o backend apagou tudo (ou o disco está vazio por engano)
        let empty = Rig::new();
        let eng = guarded(&empty, "pc", &path);
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 2).await,
            Err(EngineError::Rollback)
        );
        assert_eq!(eng.merge(3).await, Err(EngineError::Rollback));

        // armazenamento com outra história, sem o manifest aceito
        let other = Rig::new();
        let other_vault = other.dir("vault");
        write(&other_vault, "x.md", b"outro");
        created(
            other
                .engine("pd")
                .snapshot(&vault_only(&other_vault), 1)
                .await
                .unwrap(),
        );
        assert_eq!(
            guarded(&other, "pc", &path)
                .snapshot(&vault_only(&vault), 4)
                .await,
            Err(EngineError::Rollback)
        );
        assert_eq!(other.count(ObjectKind::Manifest).await, 1);
    }

    #[tokio::test]
    async fn a_storage_that_moved_forward_is_accepted_and_remembered() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        write(&vault, "a.md", b"1");
        created(
            guarded(&rig, "pc", &path)
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        // outro dispositivo avança a história
        write(&vault, "b.md", b"2");
        let (s2, ..) = created(
            rig.engine("pd")
                .snapshot(&vault_only(&vault), 2)
                .await
                .unwrap(),
        );
        assert!(matches!(
            guarded(&rig, "pc", &path)
                .snapshot(&vault_only(&vault), 3)
                .await
                .unwrap(),
            Snapshot::Unchanged { head, .. } if head == s2
        ));
        assert_eq!(saved(&path), Some(accepted(&s2, 1)));
    }

    // ---------- `list` atrasado (P-31 item 2) ----------

    /// Backend de `list` atrasado, como um S3-compatível de listagem eventual: `put` e `get`
    /// são fiéis, mas o `list` de manifests não mostra o que está em `hidden` (ou nada, com
    /// `list_empty`). Declara `consistent_list: false`. Também simula o backend que perdeu o
    /// objeto de verdade (`gone`), o hostil (`forged`) e o fora do ar (`failing`), e conta os
    /// `get` de manifest por hash.
    #[derive(Clone)]
    struct LaggedList {
        inner: Backend,
        script: std::sync::Arc<std::sync::Mutex<LagScript>>,
    }

    type OnGetHook = ([u8; 32], Box<dyn FnOnce() + Send>);

    #[derive(Default)]
    struct LagScript {
        hidden: Vec<[u8; 32]>,
        list_empty: bool,
        gone: Vec<[u8; 32]>,
        forged: Vec<([u8; 32], Vec<u8>)>,
        failing: Vec<[u8; 32]>,
        manifest_gets: Vec<[u8; 32]>,
        /// Na primeira leitura de um blob, grava este arquivo (a pessoa mexendo na pasta durante
        /// uma restauração). Só roda uma vez.
        drop_in: Option<(PathBuf, Vec<u8>)>,
        /// Roda uma vez quando o `get` do blob em `failing` vai falhar, antes de devolver o
        /// erro: o teste simula uma troca na pasta criada nesse meio-tempo.
        on_failing_get: Option<Box<dyn FnOnce() + Send>>,
        /// Roda uma vez no `get` bem-sucedido do blob `id`, antes de devolver os bytes.
        on_get: Option<OnGetHook>,
    }

    impl LaggedList {
        fn new(inner: &Backend) -> LaggedList {
            LaggedList {
                inner: inner.clone(),
                script: Default::default(),
            }
        }

        /// O `list` não mostra `id` (o `get` continua entregando).
        fn hide(&self, id: &ObjectId) {
            self.script.lock().unwrap().hidden.push(id.hash);
        }

        /// O `list` de manifests volta vazio.
        fn hide_every_manifest(&self) {
            self.script.lock().unwrap().list_empty = true;
        }

        /// O objeto sumiu de verdade: `get` devolve `None` e `has` devolve `false`.
        fn lose(&self, id: &ObjectId) {
            self.script.lock().unwrap().gone.push(id.hash);
        }

        /// O `get` de `id` devolve `bytes` (que não têm o hash do id).
        fn forge(&self, id: &ObjectId, bytes: &[u8]) {
            self.script
                .lock()
                .unwrap()
                .forged
                .push((id.hash, bytes.to_vec()));
        }

        /// O `get` de `id` falha com `Unavailable`.
        fn fail_get(&self, id: &ObjectId) {
            self.script.lock().unwrap().failing.push(id.hash);
        }

        /// Na primeira leitura de um blob, grava `bytes` em `path`.
        fn drop_file_on_first_blob_get(&self, path: &Path, bytes: &[u8]) {
            self.script.lock().unwrap().drop_in = Some((path.to_path_buf(), bytes.to_vec()));
        }

        /// Na leitura que falha de um blob, roda `action` uma vez antes de devolver o erro.
        fn on_failing_get(&self, action: impl FnOnce() + Send + 'static) {
            self.script.lock().unwrap().on_failing_get = Some(Box::new(action));
        }

        /// No `get` de `id`, roda `action` uma vez antes de devolver o conteúdo.
        fn on_get(&self, id: &ObjectId, action: impl FnOnce() + Send + 'static) {
            self.script.lock().unwrap().on_get = Some((id.hash, Box::new(action)));
        }

        fn gets_of(&self, id: &ObjectId) -> usize {
            let script = self.script.lock().unwrap();
            script
                .manifest_gets
                .iter()
                .filter(|hash| **hash == id.hash)
                .count()
        }
    }

    impl BlobStore for LaggedList {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            {
                let mut script = self.script.lock().unwrap();
                if id.kind == ObjectKind::Manifest {
                    script.manifest_gets.push(id.hash);
                }
                if id.kind == ObjectKind::Blob {
                    if let Some((path, bytes)) = script.drop_in.take() {
                        fs::write(path, bytes).unwrap();
                    }
                    if script
                        .on_get
                        .as_ref()
                        .is_some_and(|(hash, _)| *hash == id.hash)
                    {
                        let (_, action) = script.on_get.take().unwrap();
                        action();
                    }
                }
                if script.failing.contains(&id.hash) {
                    if let Some(action) = script.on_failing_get.take() {
                        action();
                    }
                    return Err(StoreError::Unavailable(std::io::ErrorKind::Other));
                }
                if script.gone.contains(&id.hash) {
                    return Ok(None);
                }
                if let Some((_, bytes)) = script.forged.iter().find(|(hash, _)| *hash == id.hash) {
                    return Ok(Some(bytes.clone()));
                }
            }
            self.inner.get(id).await
        }
        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            if self.script.lock().unwrap().gone.contains(&id.hash) {
                return Ok(false);
            }
            self.inner.has(id).await
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            let all = self.inner.list(kind).await?;
            if kind != ObjectKind::Manifest {
                return Ok(all);
            }
            let script = self.script.lock().unwrap();
            if script.list_empty {
                return Ok(Vec::new());
            }
            Ok(all
                .into_iter()
                .filter(|id| !script.hidden.contains(&id.hash))
                .collect())
        }
        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            self.inner.delete(id).await
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                consistent_list: false,
            }
        }
    }

    /// Engine sobre o `LaggedList`, com a proteção ligada no arquivo `state`.
    fn lagged(lag: &LaggedList, state: &Path) -> Engine<LaggedList> {
        Engine::new(lag.clone(), keys(1), "pc")
            .unwrap()
            .with_state(state)
    }

    #[tokio::test]
    async fn a_list_that_does_not_show_the_accepted_manifest_is_not_a_rollback_for_snapshot() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        assert_eq!(saved(&path), Some(accepted(&s1, 1)));

        // o `list` ainda não mostra o s1 que acabamos de gravar; o `get` o entrega
        lag.hide(&s1);
        assert!(matches!(
            eng.snapshot(&vault_only(&vault), 2).await,
            Ok(Snapshot::Unchanged { head, .. }) if head == s1
        ));
        assert_eq!(saved(&path), Some(accepted(&s1, 1)));
        assert_eq!(rig.count(ObjectKind::Manifest).await, 1);
    }

    #[tokio::test]
    async fn an_empty_list_with_the_accepted_manifest_in_the_store_is_not_a_rollback() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());

        lag.hide_every_manifest();
        assert!(matches!(
            eng.snapshot(&vault_only(&vault), 2).await,
            Ok(Snapshot::Unchanged { head, .. }) if head == s1
        ));
    }

    #[tokio::test]
    async fn the_next_snapshot_builds_on_the_accepted_manifest_the_list_did_not_show() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());

        lag.hide(&s1);
        write(&vault, "a.md", b"2");
        let (s2, m2, ..) = created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());
        // a história continua em linha reta (sem dois ramos) e o estado avança
        assert_eq!(m2.base_version, Some(Hash32(s1.hash)));
        assert_eq!(saved(&path), Some(accepted(&s2, 1)));
    }

    #[tokio::test]
    async fn a_list_that_does_not_show_the_accepted_manifest_is_not_a_rollback_for_merge() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());

        lag.hide(&s1);
        assert_eq!(
            eng.merge(3).await,
            Ok(MergeOutcome::Nothing { head: Some(s1) })
        );
    }

    #[tokio::test]
    async fn a_list_that_does_not_show_the_accepted_manifest_is_not_a_rollback_for_apply() {
        let h = hist().await;
        let path = state_path(&h.rig);
        // o aceito é a ponta (v2): ninguém o cita, então só o `get` o mostra
        accepted(&h.v2, 1).save(&path).unwrap();
        let lag = LaggedList::new(&h.rig.store);
        lag.hide(&h.v2);
        let eng = lagged(&lag, &path);

        eng.apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        assert_eq!(tree(&h.target), h.v2_tree);
        assert_eq!(saved(&path), Some(accepted(&h.v2, 1)));
    }

    /// O cenário do PENDING: dois dispositivos fundiram o mesmo par; a gêmea de menor hash está
    /// no `list`, a de maior hash (a que este dispositivo aceitou) ainda não.
    #[tokio::test]
    async fn a_twin_merge_accepted_but_not_yet_listed_is_not_a_rollback() {
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let other = forked(&d.rig);
        let merged = |out: MergeOutcome| match out {
            MergeOutcome::Merged { id, .. } => id,
            other => panic!("esperava Merged, veio {other:?}"),
        };
        let first = merged(d.rig.engine("pa").merge(30).await.unwrap());
        let second = merged(other.engine("pb").merge(31).await.unwrap());
        absorb(&d.rig, &other);
        let (smaller, larger) = if first.hash < second.hash {
            (first, second)
        } else {
            (second, first)
        };

        let path = state_path(&d.rig);
        accepted(&larger, 1).save(&path).unwrap();
        let lag = LaggedList::new(&d.rig.store);
        lag.hide(&larger);
        let eng = lagged(&lag, &path);
        assert_eq!(
            eng.merge(40).await,
            Ok(MergeOutcome::Nothing {
                head: Some(smaller)
            })
        );
    }

    /// Rollback de verdade: o aceito sumiu do armazenamento (também do `get`), não é atraso.
    #[tokio::test]
    async fn an_accepted_manifest_that_is_really_gone_is_still_a_rollback() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &path);
        write(&vault, "a.md", b"1");
        created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        write(&vault, "a.md", b"2");
        let (s2, ..) = created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());

        lag.hide(&s2);
        lag.lose(&s2);
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 3).await,
            Err(EngineError::Rollback)
        );
        assert_eq!(eng.merge(4).await, Err(EngineError::Rollback));
        assert_eq!(saved(&path), Some(accepted(&s2, 1)), "o estado não recua");
    }

    /// Um backend hostil que serve outros bytes sob o id aceito não passa: o hash não bate.
    #[tokio::test]
    async fn bytes_that_do_not_match_the_accepted_hash_are_still_a_rollback() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());

        lag.hide(&s1);
        lag.forge(&s1, b"lixo que nao e o manifest");
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 2).await,
            Err(EngineError::Rollback)
        );
        assert_eq!(saved(&path), Some(accepted(&s1, 1)));
    }

    /// Backend fora do ar na leitura do aceito: é erro de armazenamento (tentar de novo), não
    /// uma acusação de rollback.
    #[tokio::test]
    async fn an_unavailable_get_of_the_accepted_manifest_is_a_store_error_not_a_rollback() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());

        lag.hide(&s1);
        lag.fail_get(&s1);
        assert_eq!(
            eng.snapshot(&vault_only(&vault), 2).await,
            Err(EngineError::Store(StoreError::Unavailable(
                std::io::ErrorKind::Other
            )))
        );
    }

    /// O estado é de outra época que as chaves: não se tenta ler o aceito (rotação segue o
    /// caminho de sempre) e nenhum `get` extra sai.
    #[tokio::test]
    async fn a_state_from_another_epoch_does_not_read_the_accepted_manifest_by_id() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        accepted(&s1, 2).save(&path).unwrap();

        lag.hide(&s1);
        assert_eq!(
            lagged(&lag, &path).snapshot(&vault_only(&vault), 2).await,
            Err(EngineError::Rollback)
        );
        assert_eq!(lag.gets_of(&s1), 0);
    }

    /// Com o aceito no `list` não há leitura extra: o `get` que a listagem já faz basta.
    #[tokio::test]
    async fn a_listed_accepted_manifest_is_read_once_not_twice() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &path);
        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());

        let before = lag.gets_of(&s1);
        assert_eq!(
            eng.merge(2).await,
            Ok(MergeOutcome::Nothing { head: Some(s1) })
        );
        assert_eq!(lag.gets_of(&s1) - before, 1);
    }

    /// Falso `Rollback` seria o pior efeito prático: dois dispositivos fundiram o mesmo par, a
    /// regra de colapso escolheu a gêmea de menor hash como ponta, e este dispositivo tinha
    /// aceito a de **maior** hash (a que ele próprio gerou).
    #[tokio::test]
    async fn accepting_the_larger_hash_twin_of_a_merge_is_not_a_rollback() {
        let d = diverge(
            &[("a.md", b"1"), ("b.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"A")]),
                ("pb", 20, vec![("b.md", b"B")]),
            ],
        )
        .await;
        let other = forked(&d.rig);
        let merged = |out: MergeOutcome| match out {
            MergeOutcome::Merged { id, .. } => id,
            other => panic!("esperava Merged, veio {other:?}"),
        };
        let first = merged(d.rig.engine("pa").merge(30).await.unwrap());
        let second = merged(other.engine("pb").merge(31).await.unwrap());
        absorb(&d.rig, &other);
        let (smaller, larger) = if first.hash < second.hash {
            (first, second)
        } else {
            (second, first)
        };

        let path = state_path(&d.rig);
        accepted(&larger, 1).save(&path).unwrap();
        let eng = guarded(&d.rig, "pc", &path);
        assert_eq!(ids_of(&eng.heads().await.unwrap()), [smaller]);
        let work = d.rig.dir("trabalho");
        eng.restore(&smaller, &vault_only(&work)).await.unwrap();
        assert!(matches!(
            eng.snapshot(&vault_only(&work), 40).await.unwrap(),
            Snapshot::Unchanged { head, .. } if head == smaller
        ));
        assert_eq!(saved(&path), Some(accepted(&smaller, 1)));
    }

    #[tokio::test]
    async fn a_rotation_to_a_newer_epoch_is_accepted_and_an_older_epoch_is_a_rollback() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        write(&vault, "a.md", b"1");
        created(
            guarded(&rig, "pc", &path)
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        // rotação: a cadeia da época 2 começa com `base_version = null`
        put_epoch_manifest(&rig, 2, None, 1).await;
        let (next, ..) = created(
            engine_at(&rig, 2)
                .with_state(&path)
                .snapshot(&vault_only(&vault), 5)
                .await
                .unwrap(),
        );
        assert_eq!(saved(&path), Some(accepted(&next, 2)));

        // o estado é da época 2; um armazenamento só com a época 1 não é aceito
        let old = Rig::new();
        let old_vault = old.dir("vault");
        write(&old_vault, "a.md", b"1");
        created(
            old.engine("pc")
                .snapshot(&vault_only(&old_vault), 1)
                .await
                .unwrap(),
        );
        assert_eq!(
            guarded(&old, "pc", &path)
                .snapshot(&vault_only(&old_vault), 6)
                .await,
            Err(EngineError::Rollback)
        );
    }

    /// O estado só avança (achado C1 da auditoria). `merge` junta as duas primeiras pontas por
    /// `(counter, hash)`, que podem não incluir a que o dispositivo aceitou; gravar a fusão como
    /// "aceita" faria o estado **recuar**, e um backend que escondesse a ponta aceita depois
    /// passaria sem `Rollback`.
    #[tokio::test]
    async fn a_merge_that_does_not_include_the_accepted_tip_leaves_the_state_where_it_was() {
        for accepted_index in [2usize, 1] {
            let d = diverge(
                &[("a.md", b"1")],
                vec![
                    ("pa", 10, vec![("x.md", b"X")]),
                    ("pb", 20, vec![("y.md", b"Y")]),
                    ("pc", 30, vec![("z.md", b"Z")]),
                ],
            )
            .await;
            let path = state_path(&d.rig);
            let eng = guarded(&d.rig, "pd", &path);
            let tips: Vec<ObjectId> = eng
                .heads()
                .await
                .unwrap()
                .tips
                .iter()
                .map(|h| h.id)
                .collect();
            // `merge` funde tips[0] e tips[1]; o índice 2 fica de fora, o 1 entra
            let accepted_id = tips[accepted_index];
            accepted(&accepted_id, 1).save(&path).unwrap();

            let MergeOutcome::Merged { id: merged, .. } = eng.merge(40).await.unwrap() else {
                panic!("esperava Merged");
            };
            if accepted_index == 2 {
                assert_eq!(saved(&path), Some(accepted(&accepted_id, 1)), "não recua");
                // o backend esconde a ponta aceita: o que sobra não a continua
                fs::remove_file(d.rig.store_dir().join(accepted_id.to_string())).unwrap();
                assert_eq!(eng.merge(41).await, Err(EngineError::Rollback));
                let vault = d.rig.dir("vault-do-teste");
                assert_eq!(
                    eng.snapshot(&vault_only(&vault), 42).await,
                    Err(EngineError::Rollback)
                );
            } else {
                // controle: a fusão inclui o aceito, então o estado avança para ela
                assert_eq!(saved(&path), Some(accepted(&merged, 1)));
            }
        }
    }

    /// `apply` adota um manifest: só um que continue a história aceita. Voltar a uma versão
    /// mais velha é `restore`, que não mexe no estado.
    #[tokio::test]
    async fn applying_a_manifest_that_does_not_descend_from_the_accepted_one_is_a_rollback() {
        let h = hist().await;
        let path = state_path(&h.rig);
        accepted(&h.v2, 1).save(&path).unwrap();
        let before = tree(&h.target);
        assert_eq!(
            guarded(&h.rig, "pc", &path)
                .apply(Some(&h.v1), &h.v1, &vault_only(&h.target))
                .await,
            Err(EngineError::Rollback)
        );
        assert_eq!(tree(&h.target), before);
        assert_eq!(saved(&path), Some(accepted(&h.v2, 1)));

        // restaurar a versão velha continua permitido e não mexe no estado
        let elsewhere = h.rig.tmp.path().join("versao-antiga");
        guarded(&h.rig, "pc", &path)
            .restore(&h.v1, &vault_only(&elsewhere))
            .await
            .unwrap();
        assert_eq!(saved(&path), Some(accepted(&h.v2, 1)));
    }

    #[tokio::test]
    async fn a_failed_operation_does_not_touch_the_state() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let path = state_path(&rig);
        let eng = guarded(&rig, "pc", &path);
        // falha antes de existir estado: nenhum arquivo nasce
        let gone = rig.tmp.path().join("sumiu");
        assert_eq!(
            eng.snapshot(&vault_only(&gone), 1).await,
            Err(EngineError::Io(io::ErrorKind::NotFound))
        );
        assert!(!path.exists());

        write(&vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());
        assert_eq!(
            eng.snapshot(&vault_only(&gone), 3).await,
            Err(EngineError::Io(io::ErrorKind::NotFound))
        );
        assert_eq!(saved(&path), Some(accepted(&s1, 1)));
    }

    /// Estado corrompido nunca desliga a proteção, e o arquivo não é apagado.
    #[tokio::test]
    async fn a_corrupt_state_blocks_every_operation_and_is_kept() {
        let h = hist().await;
        let path = state_path(&h.rig);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"lixo").unwrap();
        let eng = guarded(&h.rig, "pc", &path);
        assert_eq!(
            eng.snapshot(&vault_only(&h.target), 9).await,
            Err(EngineError::CorruptState)
        );
        assert_eq!(eng.merge(9).await, Err(EngineError::CorruptState));
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &vault_only(&h.target)).await,
            Err(EngineError::CorruptState)
        );
        assert_eq!(fs::read(&path).unwrap(), b"lixo");
    }

    // ---------- perdedores de config e secret (Fase 2a, PR 3b) ----------

    /// Grava um blob no armazenamento e devolve a entrada que o descreve (o perdedor).
    async fn stored_loser(rig: &Rig, class: Class, path: &str, data: &[u8]) -> FileEntry {
        let sealed = seal(&keys(1), ObjectKind::Blob, data).unwrap();
        rig.store.put(&sealed.id, &sealed.bytes).await.unwrap();
        FileEntry {
            path: path.to_string(),
            class,
            blob: Hash32(sealed.id.hash),
            size: data.len() as u64,
            sha256: sha(data),
        }
    }

    fn conflict(class: Class, path: &str, device: &str, loser: Option<FileEntry>) -> Conflict {
        Conflict {
            class,
            path: path.to_string(),
            kind: if loser.is_some() {
                crate::merge::ConflictKind::BothEdited
            } else {
                crate::merge::ConflictKind::DeletedVsEdited
            },
            loser,
            loser_device: device.to_string(),
            copy_path: None,
        }
    }

    /// Primeiros 8 bytes do sha256 do texto claro, em hex: o sufixo do nome gravado.
    fn short_hex(data: &[u8]) -> String {
        Sha256::digest(data)[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Duas pastas de classe vivas e uma pasta de conflitos fora delas.
    struct Vault3 {
        rig: Rig,
        roots: Roots,
        dir: PathBuf,
    }

    fn vault3() -> Vault3 {
        let rig = Rig::new();
        let roots = Roots {
            vault: None,
            config: Some(rig.dir("cfg-vivo")),
            secret: Some(rig.dir("sec-vivo")),
        };
        let dir = rig.tmp.path().join("conflitos");
        Vault3 { rig, roots, dir }
    }

    /// P-42b (a): o perdedor de um conflito cujo nome é legado (caractere de formatação enganoso,
    /// em arquivo ou em pasta) não pode abortar o salvamento, porque `merge_with_losers` grava o
    /// perdedor antes do manifest de fusão e o aborto travaria o `merge`. O texto do perdedor (pode
    /// ser um segredo) é gravado sob o nome sem o caractere, de forma idempotente, e a cópia
    /// aparece em `list_conflict_losers`.
    #[tokio::test]
    async fn a_loser_with_a_legacy_spoofing_name_is_saved_under_the_name_without_the_character() {
        let data = b"perdedor";
        for (class, class_dir, legacy, clean) in [
            (Class::Config, "config", "app\u{200B}.toml", "app.toml"),
            (
                Class::Config,
                "config",
                "fatura-\u{202E}fdp.exe",
                "fatura-fdp.exe",
            ),
            (
                Class::Secret,
                "secret",
                "oauth/sub\u{FEFF}/x.json",
                "oauth/sub/x.json",
            ),
            // ZWJ e ZWNJ são nomes legítimos e ficam como estão: o filtro não tira a mais
            (
                Class::Config,
                "config",
                "a\u{200D}b\u{200C}.toml",
                "a\u{200D}b\u{200C}.toml",
            ),
        ] {
            let v = vault3();
            let loser = stored_loser(&v.rig, class, legacy, data).await;
            let conflicts = [conflict(class, legacy, "pa", Some(loser))];
            let eng = v.rig.engine("pc");

            let saved = eng.save_conflict_losers(&conflicts, &v.dir, &v.roots).await;
            assert_eq!(
                saved,
                Ok(SavedLosers {
                    saved: 1,
                    already: 0
                }),
                "{legacy:?}"
            );
            let name = format!("{class_dir}/{clean}.conflito-pa-{}", short_hex(data));
            assert_eq!(fs::read(v.dir.join(&name)).unwrap(), data, "{legacy:?}");
            let on_disk = tree(&v.dir);
            assert!(
                on_disk
                    .keys()
                    .all(|k| !k.contains(['\u{200B}', '\u{202E}', '\u{FEFF}'])),
                "{legacy:?}: {:?}",
                on_disk.keys().collect::<Vec<_>>()
            );

            // repetir não regrava
            let again = eng.save_conflict_losers(&conflicts, &v.dir, &v.roots).await;
            assert_eq!(
                again,
                Ok(SavedLosers {
                    saved: 0,
                    already: 1
                }),
                "{legacy:?}"
            );

            // e a cópia é enxergada pelo `list` com o nome limpo
            let listed = eng.list_conflict_losers(&v.dir, &v.roots).await.unwrap();
            assert_eq!(listed.len(), 1, "{legacy:?}");
            assert_eq!(listed[0].path, clean, "{legacy:?}");
        }
    }

    /// Nome da cópia como o P-26 o escreve quando o componente não cabe: `path` cortado, `~`, 8 hex
    /// do sha256 do path completo e o sufixo inteiro (escrito aqui de novo, de propósito, para o
    /// teste não repetir o código que prova). Só para path ASCII.
    fn cut_copy_name(path: &str, tail: &str) -> String {
        let (dir, name) = path
            .rsplit_once('/')
            .map_or(("", path), |(d, f)| (&path[..=d.len()], f));
        if name.len() + tail.len() <= 255 {
            return format!("{dir}{name}{tail}");
        }
        let hash: String = Sha256::digest(path.as_bytes())[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let keep = 255 - (tail.len() + 1 + hash.len());
        format!("{dir}{}~{hash}{tail}", &name[..keep])
    }

    /// P-46 11: o nome da cópia leva `.conflito-<dispositivo>-<16 hex>`; um componente aceito pelo
    /// manifest (até 255 bytes) que com o sufixo passa de 255 derrubava o lote no passo de gravar,
    /// e como a fusão grava a cópia antes do manifest (M-1) o par ficava travado. A cópia agora
    /// leva o nome cortado (como a do `vault`, P-26): grava as duas, repetir não regrava, `list`
    /// enxerga e `clear` apaga.
    #[tokio::test]
    async fn a_loser_whose_name_does_not_fit_beside_the_suffix_is_saved_under_a_cut_name() {
        let data = b"perdedor longo";
        let device_64 = "d".repeat(64);
        let mut wrong: Vec<String> = Vec::new();
        for (class, class_dir) in [(Class::Config, "config"), (Class::Secret, "secret")] {
            for device in ["pa", device_64.as_str()] {
                for len in [227usize, 240, 255] {
                    // uma fixture nova por volta: a pasta de conflitos não é herdada
                    let v = vault3();
                    let long = format!("{}.toml", "x".repeat(len - 5));
                    let nested = format!("sub/{}", "y".repeat(len));
                    let eng = v.rig.engine("pc");
                    let mut conflicts = Vec::new();
                    for path in [long.as_str(), nested.as_str(), "curto.toml"] {
                        let loser = stored_loser(&v.rig, class, path, data).await;
                        conflicts.push(conflict(class, path, device, Some(loser)));
                    }
                    let case =
                        format!("{class_dir} dispositivo {} bytes, nome {len}", device.len());

                    let saved = eng.save_conflict_losers(&conflicts, &v.dir, &v.roots).await;
                    if saved
                        != Ok(SavedLosers {
                            saved: 3,
                            already: 0,
                        })
                    {
                        wrong.push(format!("{case}: gravou {saved:?}"));
                        continue;
                    }
                    let tail = format!(".conflito-{device}-{}", short_hex(data));
                    for path in [long.as_str(), nested.as_str(), "curto.toml"] {
                        let name = format!("{class_dir}/{}", cut_copy_name(path, &tail));
                        match fs::read(v.dir.join(&name)) {
                            Ok(bytes) if bytes == data => {}
                            other => wrong.push(format!("{case}: {name:?} lido {other:?}")),
                        }
                    }
                    // repetir não regrava
                    let again = eng.save_conflict_losers(&conflicts, &v.dir, &v.roots).await;
                    if again
                        != Ok(SavedLosers {
                            saved: 0,
                            already: 3,
                        })
                    {
                        wrong.push(format!("{case}: repetir deu {again:?}"));
                    }
                    // `list` enxerga as 3 e `clear` as apaga
                    let listed = eng.list_conflict_losers(&v.dir, &v.roots).await.unwrap();
                    if listed.len() != 3 || listed.iter().any(|c| c.edited || c.device != device) {
                        wrong.push(format!("{case}: list deu {listed:?}"));
                        continue;
                    }
                    // o `list` devolve o nome gravado (cortado, com `~`), não o do manifest
                    let cut = listed.iter().filter(|c| c.path.contains('~')).count();
                    if cut != 2 {
                        wrong.push(format!("{case}: {cut} nomes cortados no list: {listed:?}"));
                    }
                    let cleared = eng.clear_conflict_losers(&v.dir, &v.roots, &listed).await;
                    let left = tree(&v.dir).len();
                    if cleared.is_err() || left != 0 {
                        wrong.push(format!("{case}: clear deu {cleared:?}, sobraram {left}"));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// P-46 11: dois nomes longos que só diferem no trecho cortado não podem cair na mesma cópia
    /// (o hash do nome é do path completo).
    #[tokio::test]
    async fn two_long_names_that_differ_only_in_the_cut_part_get_two_copies() {
        let v = vault3();
        let eng = v.rig.engine("pc");
        let (a, b) = (
            format!("{}a.toml", "x".repeat(240)),
            format!("{}b.toml", "x".repeat(240)),
        );
        let mut conflicts = Vec::new();
        // o mesmo texto nos dois: só o hash do path pode separar os nomes
        for path in [&a, &b] {
            let loser = stored_loser(&v.rig, Class::Config, path, b"mesmo texto").await;
            conflicts.push(conflict(Class::Config, path, "pa", Some(loser)));
        }
        let saved = eng.save_conflict_losers(&conflicts, &v.dir, &v.roots).await;
        assert_eq!(
            saved,
            Ok(SavedLosers {
                saved: 2,
                already: 0
            })
        );
        assert_eq!(tree(&v.dir).len(), 2);
    }

    /// P-46 11, caracterização (verde de primeira): o nome que cabe exatamente em 255 bytes com o
    /// sufixo fica como sempre foi, sem corte nem `~`.
    #[tokio::test]
    async fn a_name_that_fits_exactly_beside_the_suffix_is_not_cut() {
        let data = b"cabe";
        let tail = format!(".conflito-pa-{}", short_hex(data));
        let path = "z".repeat(255 - tail.len());
        let v = vault3();
        let loser = stored_loser(&v.rig, Class::Config, &path, data).await;
        let conflicts = [conflict(Class::Config, &path, "pa", Some(loser))];
        let saved = v
            .rig
            .engine("pc")
            .save_conflict_losers(&conflicts, &v.dir, &v.roots)
            .await;
        assert_eq!(
            saved,
            Ok(SavedLosers {
                saved: 1,
                already: 0
            })
        );
        let name = format!("config/{path}{tail}");
        assert_eq!(name.len() - "config/".len(), 255);
        assert_eq!(fs::read(v.dir.join(name)).unwrap(), data);
    }

    /// P-42b (auditoria, item 1): quando o nome sem os caracteres enganosos seria inválido
    /// (componente vazio, termina em ponto, nome reservado), o salvamento não pode abortar (o
    /// `merge_with_losers` travaria) nem gravar uma cópia que `list` e `clear` não enxergam (texto
    /// claro, possivelmente um segredo, preso no disco). Grava sob `conflito~<8 hex>`, a cópia
    /// aparece no `list` e o `clear` a apaga.
    #[tokio::test]
    async fn a_loser_whose_cleaned_name_would_be_invalid_is_saved_under_a_reserve_name_and_can_be_cleared(
    ) {
        let data = b"perdedor";
        for (class, legacy) in [
            (Class::Config, "d/\u{200B}/x.toml"),
            (Class::Config, "CO\u{200B}N.toml"),
            (Class::Config, "x.\u{200B}"),
            (Class::Config, "d/\u{200B}"),
            (Class::Secret, "oauth/\u{200B}"),
        ] {
            let v = vault3();
            let loser = stored_loser(&v.rig, class, legacy, data).await;
            let conflicts = [conflict(class, legacy, "pa", Some(loser))];
            let eng = v.rig.engine("pc");

            let saved = eng.save_conflict_losers(&conflicts, &v.dir, &v.roots).await;
            assert_eq!(
                saved,
                Ok(SavedLosers {
                    saved: 1,
                    already: 0
                }),
                "{legacy:?}"
            );
            let listed = eng.list_conflict_losers(&v.dir, &v.roots).await.unwrap();
            assert_eq!(
                listed.len(),
                1,
                "a cópia tem de aparecer no list: {legacy:?}"
            );
            assert!(
                listed[0].path.starts_with("conflito~"),
                "{legacy:?}: {:?}",
                listed[0].path
            );

            let report = eng
                .clear_conflict_losers(&v.dir, &v.roots, &listed)
                .await
                .unwrap();
            assert_eq!(report.removed, 1, "{legacy:?}");
            assert!(tree(&v.dir).is_empty(), "{legacy:?}: {:?}", tree(&v.dir));
        }
    }

    #[tokio::test]
    async fn config_and_secret_losers_are_saved_outside_the_class_folders() {
        let v = vault3();
        let a = stored_loser(&v.rig, Class::Config, "settings.toml", b"perdedor A").await;
        let b = stored_loser(&v.rig, Class::Secret, "oauth/slack.json", b"{token-b}").await;
        let conflicts = [
            conflict(Class::Config, "settings.toml", "pa", Some(a)),
            conflict(Class::Secret, "oauth/slack.json", "pb", Some(b)),
        ];
        let saved = v
            .rig
            .engine("pc")
            .save_conflict_losers(&conflicts, &v.dir, &v.roots)
            .await
            .unwrap();
        assert_eq!(
            saved,
            SavedLosers {
                saved: 2,
                already: 0
            }
        );

        let name_a = format!(
            "config/settings.toml.conflito-pa-{}",
            short_hex(b"perdedor A")
        );
        let name_b = format!(
            "secret/oauth/slack.json.conflito-pb-{}",
            short_hex(b"{token-b}")
        );
        assert_eq!(fs::read(v.dir.join(&name_a)).unwrap(), b"perdedor A");
        assert_eq!(fs::read(v.dir.join(&name_b)).unwrap(), b"{token-b}");
        // nada caiu nas pastas vivas das classes
        assert_eq!(
            fs::read_dir(v.roots.config.as_ref().unwrap())
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            fs::read_dir(v.roots.secret.as_ref().unwrap())
                .unwrap()
                .count(),
            0
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn saved_losers_are_0600_and_their_folders_0700() {
        use std::os::unix::fs::PermissionsExt;
        let v = vault3();
        let loser = stored_loser(&v.rig, Class::Secret, "oauth/x.json", b"segredo").await;
        v.rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "oauth/x.json", "pa", Some(loser))],
                &v.dir,
                &v.roots,
            )
            .await
            .unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let file = v.dir.join(format!(
            "secret/oauth/x.json.conflito-pa-{}",
            short_hex(b"segredo")
        ));
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&v.dir), 0o700);
        assert_eq!(mode(&v.dir.join("secret")), 0o700);
        assert_eq!(mode(&v.dir.join("secret/oauth")), 0o700);
    }

    /// `vault` já tem a cópia dentro do manifest; remoção vs edição não tem perdedor com texto.
    #[tokio::test]
    async fn vault_conflicts_and_deletions_have_nothing_to_save() {
        let v = vault3();
        let entry = stored_loser(&v.rig, Class::Vault, "a.md", b"x").await;
        let conflicts = [
            conflict(Class::Vault, "a.md", "pa", Some(entry)),
            conflict(Class::Config, "settings.toml", "pb", None),
        ];
        let saved = v
            .rig
            .engine("pc")
            .save_conflict_losers(&conflicts, &v.dir, &v.roots)
            .await
            .unwrap();
        assert_eq!(
            saved,
            SavedLosers {
                saved: 0,
                already: 0
            }
        );
        assert!(!v.dir.exists(), "não cria a pasta sem ter o que gravar");
    }

    #[tokio::test]
    async fn saving_twice_is_harmless() {
        let v = vault3();
        let loser = stored_loser(&v.rig, Class::Config, "settings.toml", b"A").await;
        let conflicts = [conflict(Class::Config, "settings.toml", "pa", Some(loser))];
        let eng = v.rig.engine("pc");
        eng.save_conflict_losers(&conflicts, &v.dir, &v.roots)
            .await
            .unwrap();
        let again = eng
            .save_conflict_losers(&conflicts, &v.dir, &v.roots)
            .await
            .unwrap();
        assert_eq!(
            again,
            SavedLosers {
                saved: 0,
                already: 1
            }
        );
    }

    /// A pessoa resolveu o conflito editando a cópia: o nome já está tomado, e a cópia dela
    /// vale. Conta como já salvo e **nunca** é sobrescrita.
    #[tokio::test]
    async fn a_copy_the_person_edited_is_left_alone_and_counted_as_saved() {
        let v = vault3();
        let loser = stored_loser(&v.rig, Class::Config, "settings.toml", b"A").await;
        let name = format!("settings.toml.conflito-pa-{}", short_hex(b"A"));
        write(&v.dir.join("config"), &name, b"conteudo de outra pessoa");
        let result = v
            .rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Config, "settings.toml", "pa", Some(loser))],
                &v.dir,
                &v.roots,
            )
            .await;
        assert_eq!(
            result,
            Ok(SavedLosers {
                saved: 0,
                already: 1
            })
        );
        assert_eq!(
            fs::read(v.dir.join("config").join(&name)).unwrap(),
            b"conteudo de outra pessoa"
        );
    }

    /// Uma cópia editada não pode travar o resto do lote (achado 3 da auditoria).
    #[tokio::test]
    async fn an_edited_copy_does_not_stop_the_rest_of_the_batch() {
        let v = vault3();
        let a = stored_loser(&v.rig, Class::Config, "a.toml", b"A").await;
        let b = stored_loser(&v.rig, Class::Secret, "b.json", b"B").await;
        let conflicts = [
            conflict(Class::Config, "a.toml", "pa", Some(a)),
            conflict(Class::Secret, "b.json", "pb", Some(b)),
        ];
        let eng = v.rig.engine("pc");
        eng.save_conflict_losers(&conflicts, &v.dir, &v.roots)
            .await
            .unwrap();
        let a_copy = v
            .dir
            .join(format!("config/a.toml.conflito-pa-{}", short_hex(b"A")));
        let b_copy = v
            .dir
            .join(format!("secret/b.json.conflito-pb-{}", short_hex(b"B")));
        fs::write(&a_copy, b"editada pela pessoa").unwrap();
        fs::remove_file(&b_copy).unwrap();

        let again = eng
            .save_conflict_losers(&conflicts, &v.dir, &v.roots)
            .await
            .unwrap();
        assert_eq!(
            again,
            SavedLosers {
                saved: 1,
                already: 1
            }
        );
        assert_eq!(fs::read(&a_copy).unwrap(), b"editada pela pessoa");
        assert_eq!(fs::read(&b_copy).unwrap(), b"B");
    }

    /// Algo que não é arquivo no nome do destino (uma pasta) para o lote **antes** de gravar
    /// o primeiro.
    #[tokio::test]
    async fn a_directory_at_a_destination_name_stops_the_batch_before_writing() {
        let v = vault3();
        let a = stored_loser(&v.rig, Class::Config, "a.toml", b"A").await;
        let b = stored_loser(&v.rig, Class::Secret, "b.json", b"B").await;
        fs::create_dir_all(
            v.dir
                .join(format!("secret/b.json.conflito-pb-{}", short_hex(b"B"))),
        )
        .unwrap();
        let conflicts = [
            conflict(Class::Config, "a.toml", "pa", Some(a)),
            conflict(Class::Secret, "b.json", "pb", Some(b)),
        ];
        let result = v
            .rig
            .engine("pc")
            .save_conflict_losers(&conflicts, &v.dir, &v.roots)
            .await;
        assert_eq!(result, Err(EngineError::Io(io::ErrorKind::AlreadyExists)));
        assert!(
            !v.dir.join("config").exists(),
            "o primeiro perdedor não pode ter sido gravado"
        );
    }

    /// Nomes e dispositivos de um `Conflict` montado à mão passam pelas mesmas validações.
    #[tokio::test]
    async fn hand_made_conflicts_with_unsafe_names_are_refused() {
        let v = vault3();
        let loser = stored_loser(&v.rig, Class::Config, "a.toml", b"A").await;
        let eng = v.rig.engine("pc");
        let bad_device = conflict(Class::Config, "a.toml", "pa/../x", Some(loser.clone()));
        assert!(matches!(
            eng.save_conflict_losers(&[bad_device], &v.dir, &v.roots)
                .await,
            Err(EngineError::Object(_))
        ));
        let bad_path = conflict(Class::Config, "../fora.toml", "pa", Some(loser));
        assert!(matches!(
            eng.save_conflict_losers(&[bad_path], &v.dir, &v.roots)
                .await,
            Err(EngineError::Object(_))
        ));
        assert!(!v.dir.exists());
    }

    /// Verifica tudo antes de gravar: um blob ausente ou adulterado não deixa nada para trás.
    #[tokio::test]
    async fn a_missing_or_tampered_loser_stops_everything_before_writing() {
        for tamper in [false, true] {
            let v = vault3();
            let good = stored_loser(&v.rig, Class::Config, "a.toml", b"bom").await;
            let mut bad = stored_loser(&v.rig, Class::Secret, "b.json", b"ruim").await;
            if tamper {
                bad.sha256 = sha(b"outro texto"); // o manifest mentiria sobre o conteúdo
            } else {
                bad.blob = Hash32([9; 32]); // blob que não existe
            }
            let conflicts = [
                conflict(Class::Config, "a.toml", "pa", Some(good)),
                conflict(Class::Secret, "b.json", "pb", Some(bad)),
            ];
            let result = v
                .rig
                .engine("pc")
                .save_conflict_losers(&conflicts, &v.dir, &v.roots)
                .await;
            let expected = if tamper {
                EngineError::Integrity
            } else {
                EngineError::MissingObject
            };
            assert_eq!(result, Err(expected));
            assert!(!v.dir.exists(), "nada gravado, nem o que estava bom");
        }
    }

    // ---------- perdedores: a pasta de conflitos nunca pode cair nas classes ----------

    async fn save_into(v: &Vault3, dir: &Path) -> Result<SavedLosers, EngineError> {
        let loser = stored_loser(&v.rig, Class::Secret, "x.json", b"segredo").await;
        v.rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "x.json", "pa", Some(loser))],
                dir,
                &v.roots,
            )
            .await
    }

    #[tokio::test]
    async fn a_conflicts_folder_inside_or_equal_to_a_class_folder_is_refused() {
        let v = vault3();
        let sec = v.roots.secret.clone().unwrap();
        for dir in [
            sec.clone(),
            sec.join("conflitos"),
            sec.join("a/b/c"),
            v.roots.config.clone().unwrap().join("x"),
        ] {
            assert_eq!(
                save_into(&v, &dir).await,
                Err(EngineError::UnsafeConflictsDir),
                "{dir:?}"
            );
        }
        assert_eq!(fs::read_dir(&sec).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn dot_dot_in_the_conflicts_folder_is_refused() {
        let v = vault3();
        let sneaky = v.rig.tmp.path().join("conflitos/../sec-vivo/dentro");
        assert_eq!(
            save_into(&v, &sneaky).await,
            Err(EngineError::UnsafeConflictsDir)
        );
        assert_eq!(
            fs::read_dir(v.roots.secret.as_ref().unwrap())
                .unwrap()
                .count(),
            0
        );
    }

    /// `link` parece estar fora do Vault, mas aponta para dentro da pasta de logins.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_that_leads_into_a_class_folder_is_refused() {
        let v = vault3();
        let link = v.rig.tmp.path().join("link");
        std::os::unix::fs::symlink(v.roots.secret.as_ref().unwrap(), &link).unwrap();
        assert_eq!(
            save_into(&v, &link.join("conflitos")).await,
            Err(EngineError::UnsafeConflictsDir)
        );
        assert_eq!(
            fs::read_dir(v.roots.secret.as_ref().unwrap())
                .unwrap()
                .count(),
            0
        );
    }

    /// `dir/secret` já existe como link para outro lugar: não se segue.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_class_subfolder_in_the_conflicts_folder_is_refused() {
        let v = vault3();
        let elsewhere = v.rig.dir("outro-lugar");
        fs::create_dir_all(&v.dir).unwrap();
        std::os::unix::fs::symlink(&elsewhere, v.dir.join("secret")).unwrap();
        assert_eq!(
            save_into(&v, &v.dir).await,
            Err(EngineError::UnsafeConflictsDir)
        );
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    /// O destino real é `dir/<classe>/...`: uma pasta de classe VIVA dentro de `dir/config` ou
    /// `dir/secret` (ou igual a elas) receberia o segredo, mesmo com `dir` fora da raiz
    /// (achado 1 da auditoria). Layout comum: `~/arca/{vault,config,secret}` com `dir = ~/arca`.
    #[tokio::test]
    async fn a_live_class_folder_inside_the_conflicts_class_folders_is_refused() {
        let rig = Rig::new();
        let dir = rig.dir("arca");
        let live_secret = rig.dir("arca/secret");
        for root in [
            live_secret.clone(),
            live_secret.join("oauth"),
            dir.join("config"),
        ] {
            let roots = Roots {
                vault: None,
                config: None,
                secret: Some(root.clone()),
            };
            let loser = stored_loser(&rig, Class::Secret, "oauth/x.json", b"segredo").await;
            let result = rig
                .engine("pc")
                .save_conflict_losers(
                    &[conflict(Class::Secret, "oauth/x.json", "pa", Some(loser))],
                    &dir,
                    &roots,
                )
                .await;
            assert_eq!(result, Err(EngineError::UnsafeConflictsDir), "{root:?}");
        }
        assert_eq!(fs::read_dir(&live_secret).unwrap().count(), 0);
    }

    /// Uma pasta viva em outro lugar de `dir` (nem `config` nem `secret`) não é afetada.
    #[tokio::test]
    async fn a_live_folder_elsewhere_inside_the_conflicts_parent_is_fine() {
        let rig = Rig::new();
        let dir = rig.dir("arca");
        let roots = Roots {
            vault: None,
            config: None,
            secret: Some(rig.dir("arca/logins-vivos")),
        };
        let loser = stored_loser(&rig, Class::Secret, "x.json", b"segredo").await;
        let saved = rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "x.json", "pa", Some(loser))],
                &dir,
                &roots,
            )
            .await
            .unwrap();
        assert_eq!(saved.saved, 1);
        assert_eq!(
            fs::read_dir(rig.tmp.path().join("arca/logins-vivos"))
                .unwrap()
                .count(),
            0
        );
    }

    /// A raiz viva é um link para `dir/secret`.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_live_class_folder_that_links_to_the_conflicts_folder_is_refused() {
        let rig = Rig::new();
        let dir = rig.dir("arca");
        let real = rig.dir("arca/secret");
        let live = rig.tmp.path().join("logins-vivos");
        std::os::unix::fs::symlink(&real, &live).unwrap();
        let roots = Roots {
            vault: None,
            config: None,
            secret: Some(live),
        };
        let loser = stored_loser(&rig, Class::Secret, "x.json", b"segredo").await;
        let result = rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "x.json", "pa", Some(loser))],
                &dir,
                &roots,
            )
            .await;
        assert_eq!(result, Err(EngineError::UnsafeConflictsDir));
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
    }

    /// `dir/config` como link, e subpasta do `path` como link (só `dir/secret` era testado).
    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_in_the_config_folder_and_in_the_path_subfolders_are_refused() {
        let v = vault3();
        let elsewhere = v.rig.dir("outro-lugar");
        fs::create_dir_all(&v.dir).unwrap();
        std::os::unix::fs::symlink(&elsewhere, v.dir.join("config")).unwrap();
        let loser = stored_loser(&v.rig, Class::Config, "a.toml", b"A").await;
        let result = v
            .rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Config, "a.toml", "pa", Some(loser))],
                &v.dir,
                &v.roots,
            )
            .await;
        assert_eq!(result, Err(EngineError::UnsafeConflictsDir));

        // subpasta do `path` (dir/secret/oauth) é um link
        fs::remove_file(v.dir.join("config")).unwrap();
        fs::create_dir_all(v.dir.join("secret")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, v.dir.join("secret/oauth")).unwrap();
        let loser = stored_loser(&v.rig, Class::Secret, "oauth/x.json", b"S").await;
        let result = v
            .rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "oauth/x.json", "pa", Some(loser))],
                &v.dir,
                &v.roots,
            )
            .await;
        assert_eq!(result, Err(EngineError::UnsafeConflictsDir));
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    /// Pasta de conflitos que outros usuários podem alterar permitiria trocar ou renomear as
    /// cópias (achado 5). Leitura é aceita (os nomes aparecem); escrita por grupo/outros não.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_conflicts_folder_that_others_can_write_to_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        for (relative, mode) in [("", 0o777), ("", 0o775), ("secret", 0o770)] {
            let v = vault3();
            fs::create_dir_all(v.dir.join("secret")).unwrap();
            fs::set_permissions(v.dir.join(relative), fs::Permissions::from_mode(mode)).unwrap();
            let loser = stored_loser(&v.rig, Class::Secret, "x.json", b"segredo").await;
            let result = v
                .rig
                .engine("pc")
                .save_conflict_losers(
                    &[conflict(Class::Secret, "x.json", "pa", Some(loser))],
                    &v.dir,
                    &v.roots,
                )
                .await;
            assert_eq!(
                result,
                Err(EngineError::UnsafeConflictsDir),
                "{relative:?} {mode:o}"
            );
            assert_eq!(fs::read_dir(v.dir.join("secret")).unwrap().count(), 0);
        }
    }

    /// Pastas só legíveis por outros (0755) são aceitas: nada pode ser trocado.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_conflicts_folder_readable_by_others_but_not_writable_is_accepted() {
        use std::os::unix::fs::PermissionsExt;
        let v = vault3();
        fs::create_dir_all(&v.dir).unwrap();
        fs::set_permissions(&v.dir, fs::Permissions::from_mode(0o755)).unwrap();
        let loser = stored_loser(&v.rig, Class::Secret, "x.json", b"segredo").await;
        let saved = v
            .rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "x.json", "pa", Some(loser))],
                &v.dir,
                &v.roots,
            )
            .await
            .unwrap();
        assert_eq!(saved.saved, 1);
    }

    /// Ponta a ponta: dois dispositivos editam o mesmo `config`; a fusão real devolve o
    /// perdedor, e é esse texto que acaba gravado.
    #[tokio::test]
    async fn a_real_merge_conflict_in_config_ends_up_saved() {
        let d = diverge_in(
            Class::Config,
            &[("settings.toml", b"1")],
            vec![
                ("pa", 10, vec![("settings.toml", b"perdedor A")]),
                ("pb", 20, vec![("settings.toml", b"vencedor B")]),
            ],
        )
        .await;
        let eng = d.rig.engine("pc");
        let MergeOutcome::Merged { id, conflicts, .. } = eng.merge(30).await.unwrap() else {
            panic!("esperava Merged");
        };
        let live = d.rig.dir("cfg-vivo");
        let roots = roots_of(Class::Config, &live);
        let dir = d.rig.tmp.path().join("conflitos");
        let saved = eng
            .save_conflict_losers(&conflicts, &dir, &roots)
            .await
            .unwrap();
        assert_eq!(
            saved,
            SavedLosers {
                saved: 1,
                already: 0
            }
        );
        let name = format!(
            "config/settings.toml.conflito-pa-{}",
            short_hex(b"perdedor A")
        );
        assert_eq!(fs::read(dir.join(name)).unwrap(), b"perdedor A");

        // o vencedor é o que a pasta viva recebe; o perdedor não aparece nela
        eng.restore(&id, &roots).await.unwrap();
        assert_eq!(tree(&live), contents(&[("settings.toml", b"vencedor B")]));
    }

    // ---------- aplicar numa pasta viva (Fase 2a, PR 3) ----------

    /// Dois estados do mesmo Vault e uma pasta `target` que reflete o primeiro.
    ///
    /// v1: a.md, b.md, sub/c.md, sub/other.md, gone/z.md, keep.md
    /// v2: a.md muda; b.md, sub/c.md e gone/z.md somem; new.md e deep/new/x.md aparecem;
    ///     sub/other.md e keep.md ficam iguais.
    struct Hist {
        rig: Rig,
        v1: ObjectId,
        v2: ObjectId,
        /// Pasta que reflete v1 (é onde o `apply` roda).
        target: PathBuf,
        /// Árvore esperada depois de aplicar v2.
        v2_tree: BTreeMap<String, Vec<u8>>,
    }

    async fn hist() -> Hist {
        let rig = Rig::new();
        let work = rig.dir("work");
        for (path, data) in [
            ("a.md", b"1" as &[u8]),
            ("b.md", b"1"),
            ("sub/c.md", b"1"),
            ("sub/other.md", b"1"),
            ("gone/z.md", b"1"),
            ("keep.md", b"1"),
        ] {
            write(&work, path, data);
        }
        let eng = rig.engine("pc");
        let (v1, ..) = created(eng.snapshot(&vault_only(&work), 1).await.unwrap());
        let target = rig.tmp.path().join("target");
        copy_dir(&work, &target);

        write(&work, "a.md", b"2");
        fs::remove_file(work.join("b.md")).unwrap();
        fs::remove_file(work.join("sub/c.md")).unwrap();
        fs::remove_dir_all(work.join("gone")).unwrap();
        write(&work, "new.md", b"N");
        write(&work, "deep/new/x.md", b"X");
        let (v2, ..) = created(eng.snapshot(&vault_only(&work), 2).await.unwrap());
        let v2_tree = tree(&work);
        Hist {
            rig,
            v1,
            v2,
            target,
            v2_tree,
        }
    }

    fn no_leftovers(tree: &BTreeMap<String, Vec<u8>>) {
        assert!(
            tree.keys().all(|k| !k.contains(".arca-")),
            "sobras temporárias: {:?}",
            tree.keys().collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn apply_takes_the_folder_from_one_manifest_to_the_next() {
        let h = hist().await;
        let applied = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        assert_eq!(
            applied,
            Applied {
                created: 2,
                updated: 1,
                removed: 3,
                unchanged: 2,
                skipped: 0
            }
        );
        let after = tree(&h.target);
        no_leftovers(&after);
        assert_eq!(after, h.v2_tree);
        // pasta esvaziada pela remoção some; a que ainda tem arquivo e a raiz ficam
        assert!(!h.target.join("gone").exists());
        assert!(h.target.join("sub/other.md").exists());
        assert!(h.target.is_dir());
    }

    #[tokio::test]
    async fn applying_the_same_change_twice_changes_nothing_the_second_time() {
        let h = hist().await;
        let eng = h.rig.engine("pc");
        let roots = vault_only(&h.target);
        eng.apply(Some(&h.v1), &h.v2, &roots).await.unwrap();
        let second = eng.apply(Some(&h.v1), &h.v2, &roots).await.unwrap();
        assert_eq!(
            second,
            Applied {
                created: 0,
                updated: 0,
                removed: 0,
                unchanged: 8,
                skipped: 0
            }
        );
        assert_eq!(tree(&h.target), h.v2_tree);
    }

    #[tokio::test]
    async fn applying_to_nothing_creates_everything() {
        let h = hist().await;
        let fresh = h.rig.tmp.path().join("novo");
        let applied = h
            .rig
            .engine("pc")
            .apply(None, &h.v2, &vault_only(&fresh))
            .await
            .unwrap();
        assert_eq!(
            applied,
            Applied {
                created: 5, // a.md, sub/other.md, keep.md, new.md, deep/new/x.md
                updated: 0,
                removed: 0,
                unchanged: 0,
                skipped: 0
            }
        );
        assert_eq!(tree(&fresh), h.v2_tree);
    }

    #[tokio::test]
    async fn applying_a_manifest_onto_itself_touches_nothing() {
        let h = hist().await;
        let before = tree(&h.target);
        let applied = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v1, &vault_only(&h.target))
            .await
            .unwrap();
        assert_eq!(applied.created + applied.updated + applied.removed, 0);
        assert_eq!(tree(&h.target), before);
    }

    // ---------- aplicar: edição local ----------

    /// Recusa e a pasta fica exatamente como estava, sem nenhuma sobra temporária.
    async fn assert_refused_and_untouched(h: &Hist) {
        let before = tree(&h.target);
        let result = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await;
        assert_eq!(result, Err(EngineError::LocalChanges));
        let after = tree(&h.target);
        no_leftovers(&after);
        assert_eq!(after, before);
    }

    #[tokio::test]
    async fn a_local_edit_in_a_file_the_apply_would_update_is_refused() {
        let h = hist().await;
        write(&h.target, "a.md", b"edicao local");
        assert_refused_and_untouched(&h).await;
    }

    #[tokio::test]
    async fn a_local_edit_in_a_file_the_apply_would_remove_is_refused() {
        let h = hist().await;
        write(&h.target, "b.md", b"edicao local");
        assert_refused_and_untouched(&h).await;
    }

    #[tokio::test]
    async fn a_file_deleted_locally_that_the_apply_would_update_is_refused() {
        let h = hist().await;
        fs::remove_file(h.target.join("a.md")).unwrap();
        assert_refused_and_untouched(&h).await;
    }

    #[tokio::test]
    async fn a_file_deleted_locally_that_the_apply_would_remove_is_fine() {
        let h = hist().await;
        fs::remove_file(h.target.join("b.md")).unwrap();
        h.rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        assert_eq!(tree(&h.target), h.v2_tree);
    }

    #[tokio::test]
    async fn a_local_edit_outside_the_diff_is_kept() {
        let h = hist().await;
        write(&h.target, "keep.md", b"minha edicao");
        write(&h.target, "extra.md", b"arquivo que ninguem sincronizou");
        h.rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        let after = tree(&h.target);
        assert_eq!(after["keep.md"], b"minha edicao");
        assert_eq!(after["extra.md"], b"arquivo que ninguem sincronizou");
        assert_eq!(after["a.md"], b"2");
    }

    #[tokio::test]
    async fn a_file_to_create_that_already_exists_is_fine_only_with_the_same_content() {
        let h = hist().await;
        write(&h.target, "new.md", b"N"); // mesmo conteúdo de v2
        let applied = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        assert_eq!((applied.created, applied.unchanged), (1, 3));

        let h = hist().await;
        write(&h.target, "new.md", b"outro conteudo");
        assert_refused_and_untouched(&h).await;
    }

    #[tokio::test]
    async fn a_disabled_class_is_not_touched() {
        let h = hist().await;
        let before = tree(&h.target);
        let applied = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &Roots::default())
            .await
            .unwrap();
        assert_eq!(
            applied,
            Applied {
                created: 0,
                updated: 0,
                removed: 0,
                unchanged: 0,
                skipped: 0
            }
        );
        assert_eq!(tree(&h.target), before);
    }

    // ---------- aplicar: symlinks (nunca sair da pasta) ----------

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_in_place_of_a_file_to_update_is_refused() {
        let h = hist().await;
        let outside = h.rig.dir("fora");
        write(&outside, "alvo.md", b"nao mexa");
        fs::remove_file(h.target.join("a.md")).unwrap();
        std::os::unix::fs::symlink(outside.join("alvo.md"), h.target.join("a.md")).unwrap();
        let result = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await;
        assert_eq!(result, Err(EngineError::LocalChanges));
        assert_eq!(fs::read(outside.join("alvo.md")).unwrap(), b"nao mexa");
    }

    /// `deep` aponta para fora: escrever `deep/new/x.md` iria parar fora do Vault.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_folder_on_the_way_is_refused_and_nothing_leaks_outside() {
        let h = hist().await;
        let outside = h.rig.dir("fora");
        std::os::unix::fs::symlink(&outside, h.target.join("deep")).unwrap();
        let result = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await;
        assert_eq!(result, Err(EngineError::LocalChanges));
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
        // e nada do resto foi aplicado
        assert_eq!(fs::read(h.target.join("a.md")).unwrap(), b"1");
    }

    // ---------- aplicar: blob ruim e falha no commit ----------

    /// Um manifest autenticado com uma entrada chamada `.arca-old-0` colidiria com os
    /// temporários do próprio `apply`: recusa clara, antes de tocar no disco. Desde o P-42 quem
    /// recusa é o `validate_path` ao abrir o manifest (o `seal` já não o produz, por isso o
    /// `put_forged_raw`); a checagem do `apply` fica como defesa na fronteira do disco.
    #[tokio::test]
    async fn an_entry_named_like_an_arca_temporary_is_refused_before_touching_anything() {
        let h = hist().await;
        let forged = put_forged_raw(&h.rig, |m| {
            m.files.push(FileEntry {
                path: ".arca-old-0".to_string(),
                class: Class::Vault,
                blob: Hash32([1; 32]),
                size: 1,
                sha256: Hash32([1; 32]),
            });
            m.files
                .sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));
        })
        .await;
        let before = tree(&h.target);
        let result = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &forged, &vault_only(&h.target))
            .await;
        assert_eq!(
            result,
            Err(EngineError::Object(Error::InvalidPath("reserved name")))
        );
        assert_eq!(tree(&h.target), before);
    }

    /// P-42: o `restore` de um manifest autenticado com `.arca-apply-journal` gravava um diário
    /// falso na pasta do usuário (e o próximo `apply` ou `snapshot` dava `Interrupted` para
    /// sempre). A entrada aponta para um blob de verdade, então só o nome a denuncia. O nome
    /// reservado vale em qualquer componente: nome do arquivo e nome de pasta.
    #[tokio::test]
    async fn a_reserved_name_in_any_component_is_never_restored() {
        let h = hist().await;
        for reserved in [
            ".arca-apply-journal",
            ".arca-new-3/c.md",
            "sub/.tmp-0123456789abcdef",
        ] {
            let forged = put_forged_raw(&h.rig, |m| {
                m.files[0].path = reserved.to_string();
                m.files
                    .sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));
            })
            .await;
            let target = h.rig.dir("restaurado");
            let result = h
                .rig
                .engine("pc")
                .restore(&forged, &vault_only(&target))
                .await;
            assert_eq!(
                result.err(),
                Some(EngineError::Object(Error::InvalidPath("reserved name"))),
                "{reserved}"
            );
            assert!(tree(&target).is_empty(), "{reserved}: {:?}", tree(&target));
        }
    }

    /// Nomes que enganam a leitura (P-42b), em qualquer componente, para os testes da etapa 2.
    const SPOOFED_NAMES: [&str; 3] = [
        "fatura-\u{202E}fdp.exe",
        "sub\u{200B}/c.md",
        "a/b\u{FEFF}.md",
    ];

    /// Um manifest legado: o da ponta mais uma entrada com `spoofed` no nome (o blob é o de um
    /// arquivo de verdade, então só o nome a denuncia).
    async fn put_legacy_spoofed(rig: &Rig, spoofed: &str) -> ObjectId {
        put_forged_raw(rig, |m| {
            let mut extra = m.files[0].clone();
            extra.path = spoofed.to_string();
            m.files.push(extra);
            m.files
                .sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));
        })
        .await
    }

    /// P-42b etapa 2: o `restore` de um manifest já gravado com um nome que engana a leitura
    /// (controle de direção, invisível) não recusa o manifest: restaura o resto, não grava essa
    /// entrada em lugar nenhum e a conta em `skipped`.
    #[tokio::test]
    async fn restore_skips_and_counts_a_legacy_name_with_a_spoofing_format_character() {
        for spoofed in SPOOFED_NAMES {
            // um histórico novo por volta: a ponta da anterior já carregaria o nome dela
            let h = hist().await;
            let legacy = put_legacy_spoofed(&h.rig, spoofed).await;
            let target = h.rig.dir("restaurado");
            let restored = h
                .rig
                .engine("pc")
                .restore(&legacy, &vault_only(&target))
                .await
                .unwrap();
            assert_eq!(
                restored,
                Restored {
                    files: h.v2_tree.len(),
                    skipped: 1
                },
                "{spoofed:?}"
            );
            assert_eq!(tree(&target), h.v2_tree, "{spoofed:?}");
        }
    }

    /// P-42b etapa 2: o `apply` aplica o que o manifest legado tem de normal e pula, contando, a
    /// entrada com nome enganoso. Antes, o `safe_join` abortava o `apply` inteiro.
    #[tokio::test]
    async fn apply_skips_and_counts_a_legacy_name_with_a_spoofing_format_character() {
        for spoofed in SPOOFED_NAMES {
            let h = hist().await;
            let legacy = put_legacy_spoofed(&h.rig, spoofed).await;
            let applied = h
                .rig
                .engine("pc")
                .apply(Some(&h.v1), &legacy, &vault_only(&h.target))
                .await
                .unwrap();
            assert_eq!(
                applied,
                Applied {
                    created: 2,
                    updated: 1,
                    removed: 3,
                    unchanged: 2,
                    skipped: 1
                },
                "{spoofed:?}"
            );
            assert_eq!(tree(&h.target), h.v2_tree, "{spoofed:?}");
        }
    }

    /// P-42b (auditoria, item 3): o piso `ClassEmptied` só conta o que este dispositivo aplicaria.
    /// Uma ponta cujas entradas Vault são todas de nome legado (que o `apply` nunca grava) não faz
    /// de uma pasta vazia um "esvaziei a classe": o `snapshot` segue e não leva o nome adiante.
    #[tokio::test]
    async fn a_tip_with_only_legacy_named_entries_does_not_make_an_empty_folder_a_class_emptied() {
        let h = hist().await;
        put_forged_raw(&h.rig, |m| {
            let mut only = m.files[0].clone();
            only.path = "nota\u{200B}.md".to_string();
            m.files = vec![only];
        })
        .await;
        let empty = h.rig.dir("vazia");
        let snapshot = h
            .rig
            .engine("pc")
            .snapshot(&vault_only(&empty), 3)
            .await
            .unwrap_or_else(|e| panic!("o piso contou uma entrada que o apply nunca grava: {e:?}"));
        let (_, manifest, ..) = created(snapshot);
        assert!(manifest.files.is_empty(), "{:?}", file_paths(&manifest));
    }

    /// O reverso do anterior: a entrada legada não conta, mas as normais continuam contando.
    /// Com a ponta de `hist()` (arquivos normais) mais uma entrada legada, a pasta vazia segue
    /// sendo `ClassEmptied`, e `had` é o número de entradas normais, sem a legada.
    #[tokio::test]
    async fn the_floor_still_counts_the_normal_entries_next_to_a_legacy_one() {
        let h = hist().await;
        put_legacy_spoofed(&h.rig, "nota\u{200B}.md").await;
        let empty = h.rig.dir("vazia");
        let result = h.rig.engine("pc").snapshot(&vault_only(&empty), 3).await;
        assert_eq!(
            result.err(),
            Some(EngineError::ClassEmptied {
                class: Class::Vault,
                had: h.v2_tree.len()
            })
        );
    }

    /// P-42b etapa 2: um manifest legado como ponta não é `rejected` (isso travaria `snapshot`,
    /// `merge` e `begin_epoch`), e o `snapshot` seguinte funciona e não carrega o nome enganoso.
    #[tokio::test]
    async fn a_legacy_tip_is_not_rejected_and_the_next_snapshot_drops_the_name() {
        for spoofed in SPOOFED_NAMES {
            let h = hist().await;
            let legacy = put_legacy_spoofed(&h.rig, spoofed).await;
            let eng = h.rig.engine("pc");
            let heads = eng.heads().await.unwrap();
            assert!(
                heads.rejected.is_empty(),
                "{spoofed:?}: {:?}",
                heads.rejected
            );
            assert!(heads.tips.iter().any(|t| t.id == legacy), "{spoofed:?}");
            let (_, manifest, ..) = created(eng.snapshot(&vault_only(&h.target), 3).await.unwrap());
            assert!(
                manifest.files.iter().all(|f| f.path != spoofed),
                "{spoofed:?}: {:?}",
                file_paths(&manifest)
            );
        }
    }

    /// Se o desfazer não pôde devolver o original porque a pessoa recriou o arquivo, o erro
    /// diz isso (e o original continua ao lado), em vez do erro que provocou a volta.
    #[tokio::test]
    async fn a_rollback_that_had_to_keep_an_original_says_so() {
        let rig = Rig::new();
        let dir = rig.dir("pasta");
        write(&dir, ".arca-old-0", b"original");
        write(&dir, "a.md", b"da pessoa");
        let log = vec![Undo::RenameBack {
            root: dir.clone(),
            aside: dir.join(".arca-old-0"),
            orig: dir.join("a.md"),
        }];
        assert_eq!(
            rollback(log, EngineError::LocalChanges).await,
            EngineError::OriginalKept
        );
        assert_eq!(fs::read(dir.join("a.md")).unwrap(), b"da pessoa");
        let aside = format!(".arca-kept-{}", &sha(b"original").to_string()[..16]);
        assert_eq!(fs::read(dir.join(aside)).unwrap(), b"original");
        assert!(!dir.join(".arca-old-0").exists());

        // sem nada a manter, o erro original é preservado
        assert_eq!(
            rollback(Vec::new(), EngineError::LocalChanges).await,
            EngineError::LocalChanges
        );
    }

    #[tokio::test]
    async fn a_corrupt_or_missing_blob_stops_the_apply_before_touching_anything() {
        for corrupt in [true, false] {
            let h = hist().await;
            let eng = h.rig.engine("pc");
            let heads = eng.heads().await.unwrap();
            let tip = &heads.tips[0];
            let blob = tip
                .manifest
                .files
                .iter()
                .find(|f| f.path == "new.md")
                .unwrap()
                .blob;
            let blob_path = h.rig.store_dir().join(
                ObjectId {
                    kind: ObjectKind::Blob,
                    hash: blob.0,
                }
                .to_string(),
            );
            if corrupt {
                fs::write(&blob_path, b"adulterado").unwrap();
            } else {
                fs::remove_file(&blob_path).unwrap();
            }
            let before = tree(&h.target);
            let result = eng.apply(Some(&h.v1), &h.v2, &vault_only(&h.target)).await;
            let expected = if corrupt {
                EngineError::Store(StoreError::Corrupt)
            } else {
                EngineError::MissingObject
            };
            assert_eq!(result, Err(expected));
            let after = tree(&h.target);
            no_leftovers(&after);
            assert_eq!(after, before);
        }
    }

    // ---------- limpeza das cópias de perdedores (P-28) ----------

    #[tokio::test]
    async fn saved_losers_can_be_listed_and_cleared_and_the_folder_ends_empty() {
        let v = vault3();
        let a = stored_loser(&v.rig, Class::Config, "settings.toml", b"perdedor A").await;
        let b = stored_loser(&v.rig, Class::Secret, "oauth/slack.json", b"{token-b}").await;
        let eng = v.rig.engine("pc");
        eng.save_conflict_losers(
            &[
                conflict(Class::Config, "settings.toml", "pa", Some(a)),
                conflict(Class::Secret, "oauth/slack.json", "pb", Some(b)),
            ],
            &v.dir,
            &v.roots,
        )
        .await
        .unwrap();

        let listed = eng.list_conflict_losers(&v.dir, &v.roots).await.unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(
            (
                listed[0].class,
                listed[0].path.as_str(),
                listed[0].device.as_str()
            ),
            (Class::Config, "settings.toml", "pa")
        );
        assert_eq!(
            (
                listed[1].class,
                listed[1].path.as_str(),
                listed[1].device.as_str()
            ),
            (Class::Secret, "oauth/slack.json", "pb")
        );
        assert!(listed.iter().all(|c| !c.edited));
        assert_eq!(fs::read(&listed[1].file).unwrap(), b"{token-b}");

        let report = eng
            .clear_conflict_losers(&v.dir, &v.roots, &listed)
            .await
            .unwrap();
        assert_eq!(report.removed, 2);
        assert!(report.skipped.is_empty());
        assert_eq!(
            eng.list_conflict_losers(&v.dir, &v.roots).await.unwrap(),
            vec![]
        );
        // a pasta de conflitos e a da classe ficam; as subpastas esvaziadas somem
        assert!(v.dir.join("config").is_dir() && v.dir.join("secret").is_dir());
        assert!(!v.dir.join("secret/oauth").exists());
    }

    #[tokio::test]
    async fn list_and_clear_refuse_an_unsafe_conflicts_folder() {
        let v = vault3();
        let eng = v.rig.engine("pc");
        let inside_live = v.roots.config.clone().unwrap().join("conflitos");
        let fake = LoserCopy {
            class: Class::Config,
            path: "a".to_string(),
            device: "pa".to_string(),
            sha_prefix: [0; 8],
            file: inside_live.join("config/a.conflito-pa-0000000000000000"),
            edited: false,
        };
        for bad in [inside_live.clone(), v.dir.join("../conflitos")] {
            assert_eq!(
                eng.list_conflict_losers(&bad, &v.roots).await,
                Err(EngineError::UnsafeConflictsDir),
                "{bad:?}"
            );
            assert_eq!(
                eng.clear_conflict_losers(&bad, &v.roots, std::slice::from_ref(&fake))
                    .await
                    .map(|_| ()),
                Err(EngineError::UnsafeConflictsDir),
                "{bad:?}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::create_dir_all(&v.dir).unwrap();
            fs::set_permissions(&v.dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(
                eng.list_conflict_losers(&v.dir, &v.roots).await,
                Err(EngineError::UnsafeConflictsDir)
            );
        }
    }

    // ---------- varredura de temporários órfãos da pasta de conflitos (P-25) ----------

    const HOUR: Duration = Duration::from_secs(3600);

    /// Instante fixo para os testes de idade (sem o relógio de verdade).
    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000)
    }

    /// Grava `path` (e as pastas que faltam, com `0700`) e põe o mtime em `when`; confere, lendo
    /// de volta, que o mtime ficou (premissa dos testes de idade).
    fn write_aged(path: &Path, when: SystemTime) {
        create_private_dir(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(when).unwrap();
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), when);
    }

    /// Um perdedor salvo de verdade (a pasta de conflitos existe, com a forma que a arca grava).
    async fn saved_vault3() -> Vault3 {
        let v = vault3();
        let a = stored_loser(&v.rig, Class::Config, "settings.toml", b"perdedor A").await;
        let b = stored_loser(&v.rig, Class::Secret, "oauth/slack.json", b"{token-b}").await;
        v.rig
            .engine("pc")
            .save_conflict_losers(
                &[
                    conflict(Class::Config, "settings.toml", "pa", Some(a)),
                    conflict(Class::Secret, "oauth/slack.json", "pb", Some(b)),
                ],
                &v.dir,
                &v.roots,
            )
            .await
            .unwrap();
        v
    }

    #[tokio::test]
    async fn sweep_conflict_orphans_removes_old_temporaries_at_any_depth_and_keeps_the_rest() {
        let v = saved_vault3().await;
        let eng = v.rig.engine("pc");
        let old = t0() - 2 * HOUR;
        let doomed = [
            v.dir.join("config/.tmp-0123456789abcdef"),
            v.dir.join("secret/oauth/deep/er/.tmp-ffffffffffffffff"),
        ];
        for path in &doomed {
            write_aged(path, old);
        }
        // fica: temporário novo, nomes fora do padrão e pasta com nome de temporário
        let fresh = v.dir.join("secret/oauth/.tmp-aaaaaaaaaaaaaaaa");
        write_aged(&fresh, t0() - Duration::from_secs(10));
        let keep = [
            v.dir.join("config/.tmp-notes"),
            v.dir.join("config/.arca-new-1"),
            v.dir.join("secret/.tmp-0123456789abcde"),
        ];
        for path in &keep {
            write_aged(path, old);
        }

        assert_eq!(
            eng.sweep_conflict_orphans_at(t0(), &v.dir, &v.roots, HOUR)
                .await,
            Ok(2)
        );

        assert!(doomed.iter().all(|p| !p.exists()), "{doomed:?}");
        assert!(fresh.exists());
        assert!(keep.iter().all(|p| p.exists()), "{keep:?}");
        // as cópias de verdade seguem listadas e intactas
        let listed = eng.list_conflict_losers(&v.dir, &v.roots).await.unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(fs::read(&listed[1].file).unwrap(), b"{token-b}");
    }

    #[tokio::test]
    async fn sweep_conflict_orphans_age_limit_is_inclusive_and_a_future_mtime_stays() {
        let v = saved_vault3().await;
        let eng = v.rig.engine("pc");
        let exact = v.dir.join("config/.tmp-0000000000000001");
        let younger = v.dir.join("config/.tmp-0000000000000002");
        let future = v.dir.join("config/.tmp-0000000000000003");
        write_aged(&exact, t0() - HOUR);
        write_aged(&younger, t0() - HOUR + Duration::from_secs(1));
        write_aged(&future, t0() + HOUR);

        assert_eq!(
            eng.sweep_conflict_orphans_at(t0(), &v.dir, &v.roots, HOUR)
                .await,
            Ok(1)
        );
        assert!(!exact.exists());
        assert!(younger.exists() && future.exists());
        // com `min_age` zero o mtime no futuro continua ficando
        assert_eq!(
            eng.sweep_conflict_orphans_at(t0(), &v.dir, &v.roots, Duration::ZERO)
                .await,
            Ok(1)
        );
        assert!(!younger.exists() && future.exists());
    }

    #[tokio::test]
    async fn sweep_conflict_orphans_refuses_an_unsafe_conflicts_folder_and_deletes_nothing() {
        let v = vault3();
        let eng = v.rig.engine("pc");
        let inside_live = v.roots.config.clone().unwrap().join("conflitos");
        let orphan = inside_live.join("config/.tmp-0123456789abcdef");
        write_aged(&orphan, t0() - 2 * HOUR);
        for bad in [inside_live.clone(), v.dir.join("../conflitos")] {
            assert_eq!(
                eng.sweep_conflict_orphans_at(t0(), &bad, &v.roots, HOUR)
                    .await,
                Err(EngineError::UnsafeConflictsDir),
                "{bad:?}"
            );
        }
        assert!(orphan.exists());
    }

    #[tokio::test]
    async fn sweep_conflict_orphans_of_a_missing_folder_is_zero() {
        let v = vault3();
        let eng = v.rig.engine("pc");
        assert!(!v.dir.exists());
        assert_eq!(
            eng.sweep_conflict_orphans_at(t0(), &v.dir, &v.roots, HOUR)
                .await,
            Ok(0)
        );
        assert!(!v.dir.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_conflict_orphans_only_removes_regular_files_even_when_everything_is_old_enough()
    {
        let v = saved_vault3().await;
        let eng = v.rig.engine("pc");
        // 24 h à frente do relógio de verdade: o link e a pasta, criados agora, ficam "velhos"
        // demais, então só o TIPO os protege (com `t0()` o mtime de agora cairia no futuro e a
        // idade os pouparia, sem provar nada sobre o tipo)
        let now = SystemTime::now() + 24 * HOUR;
        let old = t0() - 2 * HOUR;
        let outside = v.rig.tmp.path().join("fora");
        let outside_tmp = outside.join(".tmp-0123456789abcdef");
        write_aged(&outside_tmp, old);
        let outside_file = v.rig.tmp.path().join("fora-arquivo");
        write_aged(&outside_file, old);
        // link de arquivo com nome de temporário, link de pasta para fora e pasta com nome de
        // temporário (com algo dentro)
        let file_link = v.dir.join("config/.tmp-ffffffffffffffff");
        std::os::unix::fs::symlink(&outside_file, &file_link).unwrap();
        std::os::unix::fs::symlink(&outside, v.dir.join("config/escapa")).unwrap();
        let folder = v.dir.join("config/.tmp-bbbbbbbbbbbbbbbb");
        write_aged(&folder.join("dentro"), old);
        // um órfão de verdade ao lado: a varredura rodou
        let orphan = v.dir.join("config/.tmp-1111111111111111");
        write_aged(&orphan, old);
        // premissa: o link e a pasta existem e são do tipo que o teste diz
        assert!(fs::symlink_metadata(&file_link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::symlink_metadata(&folder).unwrap().file_type().is_dir());

        assert_eq!(
            eng.sweep_conflict_orphans_at(now, &v.dir, &v.roots, HOUR)
                .await,
            Ok(1)
        );
        assert!(!orphan.exists());
        assert!(outside_tmp.exists() && outside_file.exists());
        assert!(fs::symlink_metadata(&file_link).is_ok());
        assert!(folder.join("dentro").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_conflict_orphans_keeps_a_temporary_whose_mtime_the_system_cannot_give() {
        let v = saved_vault3().await;
        let eng = v.rig.engine("pc");
        // mtime anterior a 1970: no Unix vira `None` ("não sei"), e não se apaga
        let before_1970 = SystemTime::UNIX_EPOCH - HOUR;
        let unknown = v.dir.join("config/.tmp-0123456789abcdef");
        write_aged(&unknown, before_1970);

        assert_eq!(
            eng.sweep_conflict_orphans_at(t0(), &v.dir, &v.roots, Duration::ZERO)
                .await,
            Ok(0)
        );
        assert!(unknown.exists());
    }

    #[tokio::test]
    async fn sweep_conflict_orphans_with_the_real_clock_keeps_a_fresh_one_and_removes_an_old_one() {
        let v = saved_vault3().await;
        let eng = v.rig.engine("pc");
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        // segundos inteiros e a 60 s de cada lado do limite: `min_age` multiplicado, dividido ou
        // deslocado no método público não passa
        let old = v.dir.join("config/.tmp-0123456789abcdef");
        let fresh = v.dir.join("config/.tmp-fedcba9876543210");
        write_aged(&old, base - HOUR - Duration::from_secs(60));
        write_aged(&fresh, base - HOUR + Duration::from_secs(60));

        assert_eq!(
            eng.sweep_conflict_orphans(&v.dir, &v.roots, HOUR).await,
            Ok(1)
        );
        assert!(!old.exists() && fresh.exists());
    }

    // ---------- varredura de temporários órfãos da pasta do estado (P-56 5) ----------

    /// Rig com a pasta do estado já criada e o engine protegido por ela.
    fn swept_state() -> (Rig, Engine<Backend>, PathBuf) {
        let rig = Rig::new();
        let state = state_path(&rig);
        let dir = state.parent().unwrap().to_path_buf();
        create_private_dir(&dir).unwrap();
        let eng = guarded(&rig, "pc", &state);
        (rig, eng, dir)
    }

    #[tokio::test]
    async fn sweep_state_orphans_removes_old_temporaries_and_keeps_the_rest() {
        let (_rig, eng, dir) = swept_state();
        let old = t0() - 2 * HOUR;
        let doomed = [
            dir.join(".tmp-0123456789abcdef"),
            dir.join(".tmp-ffffffffffffffff"),
        ];
        for path in &doomed {
            write_aged(path, old);
        }
        let fresh = dir.join(".tmp-aaaaaaaaaaaaaaaa");
        write_aged(&fresh, t0() - Duration::from_secs(10));
        // os arquivos do próprio estado e nomes parecidos, todos velhos
        let keep = [
            "estado.json",
            "estado.json.lock",
            "estado.json.foreign",
            "estado.json.seen",
            ".tmp-notes",
            ".tmp-0123456789abcde",
            ".tmp-0123456789abcdef0",
            ".tmp-0123456789ABCDEF",
            ".tmp-0123456789abcdeg",
            "tmp-0123456789abcdef",
        ]
        .map(|name| dir.join(name));
        for path in &keep {
            write_aged(path, old);
        }

        assert_eq!(eng.sweep_state_orphans_at(t0(), HOUR).await, Ok(2));

        assert!(doomed.iter().all(|p| !p.exists()), "{doomed:?}");
        assert!(fresh.exists());
        assert!(keep.iter().all(|p| p.exists()), "{keep:?}");
    }

    #[tokio::test]
    async fn sweep_state_orphans_age_limit_is_inclusive_and_a_future_mtime_stays() {
        let (_rig, eng, dir) = swept_state();
        let exact = dir.join(".tmp-0000000000000001");
        let younger = dir.join(".tmp-0000000000000002");
        let future = dir.join(".tmp-0000000000000003");
        write_aged(&exact, t0() - HOUR);
        write_aged(&younger, t0() - HOUR + Duration::from_secs(1));
        write_aged(&future, t0() + HOUR);

        assert_eq!(eng.sweep_state_orphans_at(t0(), HOUR).await, Ok(1));
        assert!(!exact.exists() && younger.exists() && future.exists());
        assert_eq!(
            eng.sweep_state_orphans_at(t0(), Duration::ZERO).await,
            Ok(1)
        );
        assert!(!younger.exists() && future.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_state_orphans_only_removes_regular_files_and_does_not_descend() {
        let (rig, eng, dir) = swept_state();
        // 24 h à frente: o link e as pastas, criados agora, ficam "velhos"; só o tipo os protege
        let now = SystemTime::now() + 24 * HOUR;
        let old = t0() - 2 * HOUR;
        let outside = rig.tmp.path().join("fora");
        let outside_tmp = outside.join(".tmp-0123456789abcdef");
        write_aged(&outside_tmp, old);
        let outside_file = rig.tmp.path().join("fora-arquivo");
        write_aged(&outside_file, old);
        let file_link = dir.join(".tmp-ffffffffffffffff");
        std::os::unix::fs::symlink(&outside_file, &file_link).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("escapa")).unwrap();
        let folder = dir.join(".tmp-bbbbbbbbbbbbbbbb");
        write_aged(&folder.join("dentro"), old);
        let nested = dir.join("arca-store/.tmp-2222222222222222");
        write_aged(&nested, old);
        let orphan = dir.join(".tmp-1111111111111111");
        write_aged(&orphan, old);
        assert!(fs::symlink_metadata(&file_link)
            .unwrap()
            .file_type()
            .is_symlink());

        assert_eq!(eng.sweep_state_orphans_at(now, HOUR).await, Ok(1));

        assert!(!orphan.exists());
        assert!(outside_tmp.exists() && outside_file.exists());
        assert!(fs::symlink_metadata(&file_link).is_ok());
        assert!(folder.join("dentro").exists());
        assert!(nested.exists());
    }

    #[tokio::test]
    async fn sweep_state_orphans_without_a_state_file_removes_nothing() {
        let (rig, _, dir) = swept_state();
        let orphan = dir.join(".tmp-0123456789abcdef");
        write_aged(&orphan, t0() - 2 * HOUR);

        let eng = rig.engine("pc");
        assert_eq!(eng.sweep_state_orphans_at(t0(), HOUR).await, Ok(0));
        assert!(orphan.exists());
    }

    #[tokio::test]
    async fn sweep_state_orphans_is_busy_while_another_process_holds_the_state() {
        let (rig, eng, dir) = swept_state();
        let orphan = dir.join(".tmp-0123456789abcdef");
        write_aged(&orphan, t0() - 2 * HOUR);

        let held = state_busy(&state_path(&rig));
        assert_eq!(
            eng.sweep_state_orphans_at(t0(), HOUR).await,
            Err(EngineError::Busy)
        );
        assert!(orphan.exists());
        drop(held);
        assert_eq!(eng.sweep_state_orphans_at(t0(), HOUR).await, Ok(1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_state_orphans_of_an_unreadable_folder_fails() {
        use std::os::unix::fs::PermissionsExt;
        let (rig, eng, dir) = swept_state();
        let orphan = dir.join(".tmp-0123456789abcdef");
        write_aged(&orphan, t0() - 2 * HOUR);
        drop(state_busy(&state_path(&rig)));
        // escreve e atravessa, mas não lista
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o300)).unwrap();
        if fs::read_dir(&dir).is_ok() {
            // como root a permissão não barra: nada a provar
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }

        let swept = eng.sweep_state_orphans_at(t0(), HOUR).await;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(swept, Err(EngineError::Io(io::ErrorKind::PermissionDenied)));
        assert!(orphan.exists());
    }

    #[tokio::test]
    async fn sweep_state_orphans_with_the_real_clock_keeps_a_fresh_one_and_removes_an_old_one() {
        let (_rig, eng, dir) = swept_state();
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        let old = dir.join(".tmp-0123456789abcdef");
        let fresh = dir.join(".tmp-fedcba9876543210");
        write_aged(&old, base - HOUR - Duration::from_secs(60));
        write_aged(&fresh, base - HOUR + Duration::from_secs(60));

        assert_eq!(eng.sweep_state_orphans(HOUR).await, Ok(1));
        assert!(!old.exists() && fresh.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_state_orphans_of_a_missing_folder_creates_it_with_the_lock() {
        let rig = Rig::new();
        let state = state_path(&rig);
        assert!(!state.parent().unwrap().exists());

        let eng = guarded(&rig, "pc", &state);
        assert_eq!(eng.sweep_state_orphans_at(t0(), HOUR).await, Ok(0));
        assert!(crate::state::lock_path(&state).exists());
    }

    #[tokio::test]
    async fn sweep_state_orphans_refuses_a_state_path_that_names_no_file() {
        let rig = Rig::new();
        // o último é um temporário sem pasta: não pode cair no ramo da pasta atual
        let mut errados = Vec::new();
        for bad in ["", "/", "..", ".tmp-0123456789abcdef"] {
            let eng = rig.engine("pc").with_state(bad);
            let got = eng.sweep_state_orphans_at(t0(), HOUR).await;
            if got != Err(EngineError::Io(io::ErrorKind::InvalidInput)) {
                errados.push(format!("{bad:?}: {got:?}"));
            }
        }
        assert!(errados.is_empty(), "{errados:#?}");
    }

    #[tokio::test]
    async fn sweep_state_orphans_refuses_a_state_file_named_like_a_temporary() {
        let (rig, _, dir) = swept_state();
        let state = dir.join(".tmp-0123456789abcdef");
        write_aged(&state, t0() - 2 * HOUR);

        let eng = guarded(&rig, "pc", &state);
        assert_eq!(
            eng.sweep_state_orphans_at(t0(), HOUR).await,
            Err(EngineError::Io(io::ErrorKind::InvalidInput))
        );
        assert!(state.exists());
        assert!(!crate::state::lock_path(&state).exists());
    }

    // ---------- recuperação de um `apply` interrompido (PR 3c, P-27) ----------

    /// Backend que registra, a cada leitura de blob, se o diário já existia na raiz.
    #[derive(Clone)]
    struct JournalSpy {
        inner: Backend,
        root: PathBuf,
        seen: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
    }

    impl BlobStore for JournalSpy {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            if id.kind == ObjectKind::Blob {
                let exists = crate::journal::Journal::exists(&self.root);
                self.seen.lock().unwrap().push(exists);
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

    #[tokio::test]
    async fn apply_writes_the_journal_before_it_stages_and_removes_it_at_the_end() {
        let h = hist().await;
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let spy = JournalSpy {
            inner: h.rig.store.clone(),
            root: h.target.clone(),
            seen: seen.clone(),
        };
        let eng = Engine::new(spy, keys(1), "pc").unwrap();
        eng.apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        let seen = seen.lock().unwrap().clone();
        assert!(
            !seen.is_empty() && seen.iter().all(|exists| *exists),
            "{seen:?}"
        );
        assert!(!crate::journal::Journal::exists(&h.target));
        no_leftovers(&tree(&h.target));
    }

    // ---------- trava entre processos (P-33 item 7) ----------

    /// Backend que, a cada leitura de blob, tenta travar a raiz como outro `Engine` faria e anota
    /// se estava ocupada.
    #[derive(Clone)]
    struct LockSpy {
        inner: Backend,
        root: PathBuf,
        busy: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
    }

    impl BlobStore for LockSpy {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            if id.kind == ObjectKind::Blob {
                let busy =
                    lock_roots(std::slice::from_ref(&self.root)).err() == Some(EngineError::Busy);
                self.busy.lock().unwrap().push(busy);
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

    #[cfg(unix)]
    #[tokio::test]
    async fn recover_is_busy_while_another_operation_holds_the_folder_and_touches_nothing() {
        let h = hist().await;
        interrupt_apply(&h.target);
        let before = tree(&h.target);
        let eng = h.rig.engine("pc");
        let roots = vault_only(&h.target);

        let held = lock_roots(std::slice::from_ref(&h.target)).unwrap();
        assert_eq!(eng.recover(&roots).await, Err(EngineError::Busy));
        assert_eq!(tree(&h.target), before);
        assert!(crate::journal::Journal::exists(&h.target));

        // solta a trava: a mesma recuperação passa
        drop(held);
        let recovered = eng.recover(&roots).await.unwrap();
        assert!(recovered.rolled_back > 0);
        assert!(!crate::journal::Journal::exists(&h.target));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn apply_is_busy_while_another_operation_holds_the_folder_and_creates_no_journal() {
        let h = hist().await;
        let before = tree(&h.target);
        let eng = h.rig.engine("pc");
        let roots = vault_only(&h.target);

        let held = lock_roots(std::slice::from_ref(&h.target)).unwrap();
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &roots).await.map(|_| ()),
            Err(EngineError::Busy)
        );
        assert_eq!(tree(&h.target), before);
        assert!(!crate::journal::Journal::exists(&h.target));

        drop(held);
        eng.apply(Some(&h.v1), &h.v2, &roots).await.unwrap();
        assert_eq!(tree(&h.target), h.v2_tree);
    }

    /// O `apply` segura a trava durante o `stage` (quando outro processo, vendo o diário `open`,
    /// o confundiria com uma queda) e a solta ao terminar, com sucesso ou com erro.
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_holds_the_lock_while_it_works_and_releases_it_at_the_end() {
        let h = hist().await;
        let busy = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let spy = LockSpy {
            inner: h.rig.store.clone(),
            root: h.target.clone(),
            busy: busy.clone(),
        };
        let eng = Engine::new(spy, keys(1), "pc").unwrap();
        let roots = vault_only(&h.target);

        eng.apply(Some(&h.v1), &h.v2, &roots).await.unwrap();
        let seen = busy.lock().unwrap().clone();
        assert!(!seen.is_empty() && seen.iter().all(|b| *b), "{seen:?}");
        // terminou: a trava está livre
        drop(lock_roots(std::slice::from_ref(&h.target)).unwrap());

        // um `apply` que falha (edição local no meio do caminho) também solta
        let h = hist().await;
        fs::write(h.target.join("a.md"), b"da pessoa").unwrap();
        let eng = h.rig.engine("pc");
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
                .await
                .map(|_| ()),
            Err(EngineError::LocalChanges)
        );
        drop(lock_roots(std::slice::from_ref(&h.target)).unwrap());
    }

    /// A raiz que o próprio `apply` cria também fica travada enquanto ele trabalha.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_root_an_apply_creates_is_locked_while_it_works() {
        let h = hist().await;
        let fresh = h.rig.tmp.path().join("nova");
        let busy = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let spy = LockSpy {
            inner: h.rig.store.clone(),
            root: fresh.clone(),
            busy: busy.clone(),
        };
        let eng = Engine::new(spy, keys(1), "pc").unwrap();
        eng.apply(None, &h.v2, &vault_only(&fresh)).await.unwrap();
        let seen = busy.lock().unwrap().clone();
        assert!(!seen.is_empty() && seen.iter().all(|b| *b), "{seen:?}");
        drop(lock_roots(std::slice::from_ref(&fresh)).unwrap());
    }

    /// Com duas raízes e uma ocupada: `Busy`, e a outra não fica presa pela tentativa.
    #[cfg(unix)]
    #[tokio::test]
    async fn with_two_roots_one_busy_recover_is_busy_and_leaves_the_other_free() {
        let h = hist().await;
        let config = h.rig.tmp.path().join("config");
        copy_dir(&h.target, &config);
        let roots = Roots {
            vault: Some(h.target.clone()),
            config: Some(config.clone()),
            ..Roots::default()
        };
        let held = lock_roots(std::slice::from_ref(&config)).unwrap();
        assert_eq!(
            h.rig.engine("pc").recover(&roots).await,
            Err(EngineError::Busy)
        );
        // o `vault` (pego primeiro, em ordem de caminho) foi solto ao desistir
        drop(lock_roots(std::slice::from_ref(&h.target)).unwrap());
        drop(held);
    }

    /// P-33 item 2: os diários de todas as raízes de um `apply` levam o mesmo id e o número de
    /// raízes, tanto ao abrir quanto ao marcar `committed` (que reescreve o diário).
    #[tokio::test]
    async fn the_journals_of_all_roots_of_an_apply_share_one_id_and_the_root_count() {
        let h = hist().await;
        let config = h.rig.tmp.path().join("config");
        copy_dir(&h.target, &config);
        let roots = vec![h.target.clone(), config.clone()];
        let mut items: Vec<Item> = roots
            .iter()
            .map(|root| {
                let entry = |data: &[u8]| FileEntry {
                    path: "a.md".to_string(),
                    class: Class::Vault,
                    blob: Hash32([0u8; 32]),
                    size: data.len() as u64,
                    sha256: sha(data),
                };
                Item {
                    kind: Kind::Update,
                    root: root.clone(),
                    dest: root.join("a.md"),
                    from: Some(entry(b"1")),
                    to: Some(entry(b"2")),
                }
            })
            .collect();
        for (i, root) in roots.iter().enumerate() {
            let dir = if i == 0 { "novo-vault" } else { "novo-config" };
            items.push(Item {
                kind: Kind::Create,
                root: root.clone(),
                dest: root.join(dir).join("b.md"),
                from: None,
                to: Some(FileEntry {
                    path: format!("{dir}/b.md"),
                    class: Class::Vault,
                    blob: Hash32([0u8; 32]),
                    size: 1,
                    sha256: sha(b"b"),
                }),
            });
        }
        let (planned, _) = plan(items).unwrap();
        let group = ApplyGroup::new(roots.len()).unwrap();
        let opened_journals = open_journals(&roots, &planned, &group, &mut Vec::new()).unwrap();
        let dirs = &opened_journals.dirs;
        let ids = |phase| {
            let journals: Vec<_> = roots
                .iter()
                .map(|r| Journal::load(r).unwrap().unwrap())
                .collect();
            assert!(journals.iter().all(|j| j.phase == phase));
            assert!(journals.iter().all(|j| j.peers == Some(2)));
            assert_eq!(journals[0].apply_id, journals[1].apply_id);
            journals[0].apply_id.clone().unwrap()
        };
        let opened = ids(Phase::Open);
        mark_committed(&roots, &planned, &group, dirs).unwrap();
        assert_eq!(ids(Phase::Committed), opened);
        assert_eq!(
            Journal::load(&roots[0]).unwrap().unwrap().dirs,
            vec!["novo-vault"]
        );
        assert_eq!(
            Journal::load(&roots[1]).unwrap().unwrap().dirs,
            vec!["novo-config"]
        );
        assert_eq!(opened.len(), 32);
        // um `apply` novo tem outro id
        assert_ne!(ApplyGroup::new(2).unwrap(), group);
    }

    /// P-46 6: `mark_committed` gravou a raiz A e falhou na B; antes de desfazer, o marcador de A
    /// tem de sair do disco, senão uma queda no meio do desfazer faz a recuperação terminar
    /// um `apply` que já voltava. E as pastas que o `apply` criaria (P-33 4) têm de sobreviver
    /// ao `mark_committed`/`demote_committed`, senão a recuperação `open` deixa de removê-las.
    #[tokio::test]
    async fn demoting_after_a_failed_mark_puts_every_journal_back_to_open() {
        let h = hist().await;
        let config = h.rig.tmp.path().join("config");
        copy_dir(&h.target, &config);
        let roots = vec![h.target.clone(), config.clone()];
        let mut items: Vec<Item> = roots
            .iter()
            .map(|root| {
                let entry = |data: &[u8]| FileEntry {
                    path: "a.md".to_string(),
                    class: Class::Vault,
                    blob: Hash32([0u8; 32]),
                    size: data.len() as u64,
                    sha256: sha(data),
                };
                Item {
                    kind: Kind::Update,
                    root: root.clone(),
                    dest: root.join("a.md"),
                    from: Some(entry(b"1")),
                    to: Some(entry(b"2")),
                }
            })
            .collect();
        for (i, root) in roots.iter().enumerate() {
            let dir = if i == 0 { "novo-vault" } else { "novo-config" };
            let to = FileEntry {
                path: format!("{dir}/b.md"),
                class: Class::Vault,
                blob: Hash32([0u8; 32]),
                size: 1,
                sha256: sha(b"b"),
            };
            items.push(Item {
                kind: Kind::Create,
                root: root.clone(),
                dest: root.join(dir).join("b.md"),
                from: None,
                to: Some(to),
            });
        }
        let (planned, _) = plan(items).unwrap();
        let group = ApplyGroup::new(roots.len()).unwrap();
        let opened = open_journals(&roots, &planned, &group, &mut Vec::new()).unwrap();
        let load = |root: &PathBuf| Journal::load(root).unwrap().unwrap();
        // só a primeira raiz foi marcada (a segunda falhou)
        mark_committed(&roots[..1], &planned, &group, &opened.dirs).unwrap();
        let before: Vec<Journal> = roots.iter().map(load).collect();
        assert_eq!(before[0].phase, Phase::Committed);
        assert_eq!(before[1].phase, Phase::Open);
        assert_eq!(before[0].peers, Some(2));
        assert_eq!(before[0].dirs, vec!["novo-vault"]);
        assert_eq!(before[1].dirs, vec!["novo-config"]);

        demote_committed(&roots);
        // só a fase muda: entradas, id do `apply`, número de raízes e pastas ficam como estavam,
        // e a recuperação ainda junta os dois diários
        let expected: Vec<Journal> = before
            .into_iter()
            .map(|j| Journal {
                phase: Phase::Open,
                ..j
            })
            .collect();
        let after: Vec<Journal> = roots.iter().map(load).collect();
        assert_eq!(after, expected);
        assert_eq!(after[0].dirs, vec!["novo-vault"]);
        assert_eq!(after[1].dirs, vec!["novo-config"]);

        // ponta a ponta do resíduo: uma queda no meio do desfazer (sem o undo em memória) e a
        // recuperação `open` remove as pastas vazias que o `apply` criou nas duas raízes
        fs::create_dir(roots[0].join("novo-vault")).unwrap();
        fs::create_dir(roots[1].join("novo-config")).unwrap();
        recover_all(&roots).unwrap();
        assert!(!roots[0].join("novo-vault").exists());
        assert!(!roots[1].join("novo-config").exists());
    }

    /// O `mark_committed` recebe de `open_journals` um `JournalDirs` por raiz; sem a entrada, falha
    /// fechado antes de gravar em vez de regravar o diário sem `dirs` (P-46 6).
    #[tokio::test]
    async fn mark_committed_without_journal_dirs_for_a_root_fails_closed() {
        let h = hist().await;
        let config = h.rig.tmp.path().join("config");
        copy_dir(&h.target, &config);
        let roots = vec![h.target.clone(), config.clone()];
        let items: Vec<Item> = roots
            .iter()
            .map(|root| {
                let entry = |data: &[u8]| FileEntry {
                    path: "a.md".to_string(),
                    class: Class::Vault,
                    blob: Hash32([0u8; 32]),
                    size: data.len() as u64,
                    sha256: sha(data),
                };
                Item {
                    kind: Kind::Update,
                    root: root.clone(),
                    dest: root.join("a.md"),
                    from: Some(entry(b"1")),
                    to: Some(entry(b"2")),
                }
            })
            .collect();
        let (planned, _) = plan(items).unwrap();
        let group = ApplyGroup::new(roots.len()).unwrap();
        open_journals(&roots, &planned, &group, &mut Vec::new()).unwrap();
        assert_eq!(
            mark_committed(&roots, &planned, &group, &[]),
            Err(EngineError::CorruptJournal)
        );
        for root in &roots {
            assert_eq!(Journal::load(root).unwrap().unwrap().phase, Phase::Open);
        }
    }

    /// P-46 6: a fiação do `apply` — `mark_committed` grava `committed` no vault e no config e
    /// falha no secret; **antes** de `rollback`/`undo_all`, `demote_committed` tem de voltar as
    /// duas raízes já marcadas para `open` (o gancho de rollback lê as fases nesse instante).
    /// O erro é `Io(Other)` para o `abandon` tratá-lo como queda de tarefa e manter os diários no
    /// disco (com outro erro ele os apagaria, e a fase não daria para observar).
    #[tokio::test]
    async fn apply_demotes_marked_roots_before_undoing_when_marking_a_later_root_fails() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let config = rig.dir("config");
        let secret = rig.dir("secret");
        write(&vault, "a.md", b"1");
        write(&config, "c.toml", b"1");
        write(&secret, "s.json", b"1");
        let roots = Roots {
            vault: Some(vault.clone()),
            config: Some(config.clone()),
            secret: Some(secret.clone()),
        };
        let eng = rig.engine("pc");
        let (v1, ..) = created(eng.snapshot(&roots, 1).await.unwrap());
        write(&vault, "a.md", b"2");
        write(&config, "c.toml", b"2");
        write(&secret, "s.json", b"2");
        let (v2, ..) = created(eng.snapshot(&roots, 2).await.unwrap());
        // o `apply` roda nas pastas vivas, que precisam estar no estado de v1
        write(&vault, "a.md", b"1");
        write(&config, "c.toml", b"1");
        write(&secret, "s.json", b"1");

        let failing = secret.clone();
        let _mark = install_mark_hook(move |root| {
            if root == failing.as_path() {
                Err(EngineError::Io(io::ErrorKind::Other))
            } else {
                Ok(())
            }
        });
        let phases = Arc::new(Mutex::new(Vec::new()));
        let seen = phases.clone();
        let watched = [vault.clone(), config.clone(), secret.clone()];
        let _rollback = install_rollback_hook(move || {
            let now: Vec<Phase> = watched
                .iter()
                .map(|root| Journal::load(root).unwrap().unwrap().phase)
                .collect();
            seen.lock().unwrap().push(now);
        });

        let error = eng.apply(Some(&v1), &v2, &roots).await.unwrap_err();
        assert_eq!(error, EngineError::Io(io::ErrorKind::Other));
        // no início do rollback as três já eram `open` (as duas marcadas foram rebaixadas antes)
        assert_eq!(*phases.lock().unwrap(), vec![vec![Phase::Open; 3]]);
        // o desfazer em memória rodou nos três lados
        assert_eq!(fs::read(vault.join("a.md")).unwrap(), b"1");
        assert_eq!(fs::read(config.join("c.toml")).unwrap(), b"1");
        assert_eq!(fs::read(secret.join("s.json")).unwrap(), b"1");
        // os diários ficaram (erro de "tarefa morta") e o `apply` ainda não os removeu
        for root in [vault.as_path(), config.as_path(), secret.as_path()] {
            let journal = Journal::load(root).unwrap().unwrap();
            assert_eq!(journal.phase, Phase::Open);
            assert_eq!(journal.peers, Some(3));
        }
    }

    /// Achado 9: raiz aninhada que o próprio `apply` criou (`p1/p2/raiz`) sai inteira se falhar.
    #[tokio::test]
    async fn a_failed_apply_removes_every_folder_it_created_for_a_nested_root() {
        let h = hist().await;
        let eng = h.rig.engine("pc");
        let heads = eng.heads().await.unwrap();
        let blob = heads.tips[0]
            .manifest
            .files
            .iter()
            .find(|f| f.path == "new.md")
            .unwrap()
            .blob;
        let id = ObjectId {
            kind: ObjectKind::Blob,
            hash: blob.0,
        };
        fs::remove_file(h.rig.store_dir().join(id.to_string())).unwrap();
        let top = h.rig.tmp.path().join("p1");
        let root = top.join("p2").join("raiz");
        assert!(eng.apply(None, &h.v2, &vault_only(&root)).await.is_err());
        assert!(!top.exists(), "sobrou {:?}", tree_dirs(h.rig.tmp.path()));
    }

    /// P-45: a limpeza do `open_journals` quando uma raiz seguinte falha não pode seguir um
    /// link que trocou um ancestral criado: a pasta de fora (com a mesma estrutura `p2/raiz`)
    /// fica intacta. O gancho roda no início de `remove_created_dirs`, depois de o diário da
    /// primeira raiz já ter sido removido.
    #[cfg(unix)]
    #[test]
    fn open_journals_cleanup_does_not_remove_an_ancestor_through_a_swapped_symlink() {
        let tmp = TempDir::new();
        let top = tmp.path().join("p1");
        let root = top.join("p2").join("raiz");
        let blocker = tmp.path().join("arquivo");
        fs::write(&blocker, b"x").unwrap();
        let bad = blocker.join("sub");
        let outside = tmp.path().join("fora");
        fs::create_dir_all(outside.join("p2").join("raiz")).unwrap();
        let moved = tmp.path().join("p1-original");
        let target_root = root.clone();
        let hook_top = top.clone();
        let hook_outside = outside.clone();
        let hook_moved = moved.clone();
        let _hook = install_created_dirs_hook(move |created| {
            if created.contains(&target_root)
                && fs::symlink_metadata(&hook_top).is_ok_and(|m| m.file_type().is_dir())
            {
                fs::rename(&hook_top, &hook_moved).unwrap();
                std::os::unix::fs::symlink(&hook_outside, &hook_top).unwrap();
            }
        });
        let group = ApplyGroup::new(2).unwrap();
        let result = open_journals(&[root, bad], &[], &group, &mut Vec::new());
        assert!(result.is_err());
        assert!(fs::symlink_metadata(&top).unwrap().file_type().is_symlink());
        assert!(moved.join("p2").join("raiz").is_dir());
        assert!(outside.join("p2").join("raiz").is_dir());
        assert!(outside.join("p2").is_dir());
    }

    /// P-45: o `abandon` de um `apply` que falhou no meio também não pode apagar, pela pasta
    /// criada, um diretório de fora alcançado por um ancestral trocado por link; a limpeza
    /// normal das pastas criadas já tem controle no teste vizinho.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_apply_does_not_remove_an_ancestor_through_a_swapped_symlink() {
        let h = hist().await;
        let eng = h.rig.engine("pc");
        let heads = eng.heads().await.unwrap();
        let blob = heads.tips[0]
            .manifest
            .files
            .iter()
            .find(|f| f.path == "new.md")
            .unwrap()
            .blob;
        let id = ObjectId {
            kind: ObjectKind::Blob,
            hash: blob.0,
        };
        fs::remove_file(h.rig.store_dir().join(id.to_string())).unwrap();
        let top = h.rig.tmp.path().join("p1");
        let root = top.join("p2").join("raiz");
        let outside = h.rig.tmp.path().join("fora");
        fs::create_dir_all(outside.join("p2").join("raiz")).unwrap();
        let moved = h.rig.tmp.path().join("p1-original");
        let target_root = root.clone();
        let hook_top = top.clone();
        let hook_outside = outside.clone();
        let hook_moved = moved.clone();
        let _hook = install_created_dirs_hook(move |created| {
            if created.contains(&target_root)
                && fs::symlink_metadata(&hook_top).is_ok_and(|m| m.file_type().is_dir())
            {
                fs::rename(&hook_top, &hook_moved).unwrap();
                std::os::unix::fs::symlink(&hook_outside, &hook_top).unwrap();
            }
        });
        assert!(eng.apply(None, &h.v2, &vault_only(&root)).await.is_err());
        assert!(fs::symlink_metadata(&top).unwrap().file_type().is_symlink());
        assert!(moved.join("p2").join("raiz").is_dir());
        assert!(outside.join("p2").join("raiz").is_dir());
        assert!(outside.join("p2").is_dir());
    }

    /// Controle positivo do ramo de erro de `open_journals`: sem troca de link, as pastas e o
    /// diário criados para a primeira raiz saem quando a segunda raiz falha; o gancho exige
    /// que a pasta existisse antes da limpeza.
    #[cfg(unix)]
    #[test]
    fn open_journals_failure_removes_the_created_folders_of_the_first_root() {
        let tmp = TempDir::new();
        let top = tmp.path().join("p1");
        let root = top.join("p2").join("raiz");
        let blocker = tmp.path().join("arquivo");
        fs::write(&blocker, b"x").unwrap();
        let bad = blocker.join("sub");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None::<Vec<PathBuf>>));
        let hook_seen = seen.clone();
        let hook_root = root.clone();
        let _hook = install_created_dirs_hook(move |created| {
            if created.contains(&hook_root) {
                assert!(fs::symlink_metadata(&hook_root)
                    .unwrap()
                    .file_type()
                    .is_dir());
                *hook_seen.lock().unwrap() = Some(created.to_vec());
            }
        });
        let group = ApplyGroup::new(2).unwrap();
        let result = open_journals(&[root.clone(), bad], &[], &group, &mut Vec::new());
        let seen = seen.lock().unwrap().clone().expect("gancho não rodou");
        assert!(result.is_err());
        assert!(seen.contains(&root));
        assert!(!Journal::exists(&root));
        assert!(!top.exists(), "sobrou {:?}", tree_dirs(tmp.path()));
    }

    /// Raiz relativa: `open_journals` não guarda o caminho vazio como pasta criada, e a
    /// limpeza tira a raiz e os ancestrais relativos (o pai de topo é `""`, que vira `.`);
    /// o gancho exige que a pasta existisse antes da limpeza e que `created` não tenha `""`.
    #[cfg(unix)]
    #[test]
    fn open_journals_cleanup_removes_created_folders_for_a_relative_root() {
        let unique = format!(
            ".arca-p45-rel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let top = PathBuf::from(&unique);
        let root = top.join("p2").join("raiz");
        let blocker = PathBuf::from(format!("{unique}-arquivo"));
        fs::write(&blocker, b"x").unwrap();
        let bad = blocker.join("sub");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None::<Vec<PathBuf>>));
        let hook_seen = seen.clone();
        let hook_root = root.clone();
        let _hook = install_created_dirs_hook(move |created| {
            if created.contains(&hook_root) {
                assert!(fs::symlink_metadata(&hook_root)
                    .unwrap()
                    .file_type()
                    .is_dir());
                assert!(created.iter().all(|p| !p.as_os_str().is_empty()));
                *hook_seen.lock().unwrap() = Some(created.to_vec());
            }
        });
        let group = ApplyGroup::new(2).unwrap();
        let result = open_journals(&[root.clone(), bad], &[], &group, &mut Vec::new());
        let seen = seen.lock().unwrap().clone();
        let top_exists = fs::symlink_metadata(&top).is_ok();
        let journal_exists = Journal::exists(&root);
        let _ = fs::remove_dir_all(&top);
        let _ = fs::remove_file(&blocker);
        assert!(result.is_err());
        let seen = seen.expect("gancho não rodou");
        assert!(seen.contains(&root));
        assert!(!journal_exists);
        assert!(!top_exists, "sobrou a pasta relativa criada");
    }

    /// Ancestral comum a duas raízes criado pelo `apply`: a limpeza mais funda primeiro tira
    /// as duas raízes e depois o ancestral vazio; a terceira raiz falha em `open_journals`; o
    /// gancho exige as três pastas criadas antes da limpeza.
    #[cfg(unix)]
    #[test]
    fn open_journals_cleanup_removes_a_shared_ancestor_after_its_children() {
        let tmp = TempDir::new();
        let shared = tmp.path().join("shared");
        let vault = shared.join("vault");
        let config = shared.join("config");
        let blocker = tmp.path().join("arquivo");
        fs::write(&blocker, b"x").unwrap();
        let bad = blocker.join("sub");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None::<Vec<PathBuf>>));
        let hook_seen = seen.clone();
        let hook_vault = vault.clone();
        let hook_shared = shared.clone();
        let _hook = install_created_dirs_hook(move |created| {
            if created.contains(&hook_vault) {
                assert!(fs::symlink_metadata(&hook_shared)
                    .unwrap()
                    .file_type()
                    .is_dir());
                assert!(fs::symlink_metadata(&hook_vault)
                    .unwrap()
                    .file_type()
                    .is_dir());
                *hook_seen.lock().unwrap() = Some(created.to_vec());
            }
        });
        let group = ApplyGroup::new(3).unwrap();
        let result = open_journals(
            &[vault.clone(), config.clone(), bad],
            &[],
            &group,
            &mut Vec::new(),
        );
        let seen = seen.lock().unwrap().clone().expect("gancho não rodou");
        assert!(result.is_err());
        assert!(seen.contains(&vault) && seen.contains(&config));
        assert!(!shared.exists(), "sobrou {:?}", tree_dirs(tmp.path()));
    }

    fn tree_dirs(root: &Path) -> Vec<String> {
        fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn a_failed_apply_removes_its_journal() {
        let h = hist().await;
        let eng = h.rig.engine("pc");
        let heads = eng.heads().await.unwrap();
        let blob = heads.tips[0]
            .manifest
            .files
            .iter()
            .find(|f| f.path == "new.md")
            .unwrap()
            .blob;
        let id = ObjectId {
            kind: ObjectKind::Blob,
            hash: blob.0,
        };
        fs::remove_file(h.rig.store_dir().join(id.to_string())).unwrap();
        assert!(eng
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .is_err());
        assert!(!crate::journal::Journal::exists(&h.target));
    }

    /// Deixa `target` como uma queda deixaria no meio da troca de `a.md` (atualizado) e `b.md`
    /// (removido): diário `open`, `.arca-new-*`, `a.md` já trocado, `b.md` de lado.
    fn interrupt_apply(target: &Path) {
        interrupt_apply_in(target, None);
    }

    /// Como `interrupt_apply`, com o diário gravado por um `apply` de `peers` raízes (com
    /// `apply_id`), como o `apply` de verdade faz; `None` grava o diário sem id (formato antigo).
    fn interrupt_apply_in(target: &Path, peers: Option<usize>) {
        let item = |kind, rel: &str, from: &[u8], to: Option<&[u8]>| {
            let entry = |data: &[u8]| FileEntry {
                path: rel.to_string(),
                class: Class::Vault,
                blob: Hash32([0u8; 32]),
                size: data.len() as u64,
                sha256: sha(data),
            };
            Item {
                kind,
                root: target.to_path_buf(),
                dest: target.join(rel),
                from: Some(entry(from)),
                to: to.map(entry),
            }
        };
        let (planned, _) = plan(vec![
            item(Kind::Update, "a.md", b"1", Some(b"2")),
            item(Kind::Remove, "b.md", b"1", None),
        ])
        .unwrap();
        let journal = crate::journal::Journal::open(target, &planned);
        let journal = match peers {
            Some(n) => journal.in_apply(&crate::journal::ApplyGroup::new(n).unwrap()),
            None => journal,
        };
        journal.save(target).unwrap();
        let mut log = Vec::new();
        stage(&mut log, &planned[0], b"2").unwrap();
        commit(&mut log, &planned).unwrap();
        // o processo morreu aqui: nada de `finish`, nada de desfazer
    }

    #[tokio::test]
    async fn apply_and_snapshot_refuse_while_a_journal_is_there_and_write_nothing() {
        let h = hist().await;
        interrupt_apply(&h.target);
        let eng = h.rig.engine("pc");
        let roots = vault_only(&h.target);
        let before = tree(&h.target);
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &roots).await,
            Err(EngineError::Interrupted)
        );
        assert_eq!(
            eng.snapshot(&roots, 9).await.map(|_| ()),
            Err(EngineError::Interrupted)
        );
        assert_eq!(tree(&h.target), before);
    }

    #[tokio::test]
    async fn recover_puts_the_folder_back_and_the_next_apply_works() {
        let h = hist().await;
        let origin = tree(&h.target);
        interrupt_apply(&h.target);
        assert_ne!(tree(&h.target), origin);
        let eng = h.rig.engine("pc");
        let roots = vault_only(&h.target);

        let recovered = eng.recover(&roots).await.unwrap();
        assert_eq!(recovered.kept, Vec::<PathBuf>::new());
        assert_eq!(recovered.completed, 0);
        assert_eq!(recovered.rolled_back, 2);
        assert_eq!(tree(&h.target), origin);

        // idempotente
        assert_eq!(eng.recover(&roots).await, Ok(Recovered::default()));
        assert_eq!(tree(&h.target), origin);
        // e a pasta voltou a ser aplicável
        eng.apply(Some(&h.v1), &h.v2, &roots).await.unwrap();
        assert_eq!(tree(&h.target), h.v2_tree);
    }

    #[tokio::test]
    async fn recover_without_a_journal_does_nothing_and_ignores_disabled_classes() {
        let h = hist().await;
        let before = tree(&h.target);
        let eng = h.rig.engine("pc");
        assert_eq!(
            eng.recover(&vault_only(&h.target)).await,
            Ok(Recovered::default())
        );
        assert_eq!(
            eng.recover(&Roots::default()).await,
            Ok(Recovered::default())
        );
        assert_eq!(tree(&h.target), before);
    }

    #[tokio::test]
    async fn recover_removes_orphan_temporaries_only_in_enabled_roots() {
        let h = hist().await;
        let config = h.rig.tmp.path().join("config");
        fs::create_dir_all(&config).unwrap();
        let vault_tmp = h.target.join(".tmp-0123456789abcdef");
        let config_tmp = config.join(".tmp-fedcba9876543210");
        fs::write(&vault_tmp, b"sobra").unwrap();
        fs::write(&config_tmp, b"sobra").unwrap();
        let eng = h.rig.engine("pc");

        assert_eq!(
            eng.recover(&vault_only(&h.target)).await,
            Ok(Recovered::default())
        );
        assert!(!vault_tmp.exists());
        assert_eq!(fs::read(&config_tmp).unwrap(), b"sobra");

        let roots = Roots {
            vault: Some(h.target.clone()),
            config: Some(config.clone()),
            secret: None,
        };
        assert_eq!(eng.recover(&roots).await, Ok(Recovered::default()));
        assert!(!config_tmp.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recover_removes_temporaries_only_while_holding_the_folder_lock() {
        let h = hist().await;
        let tmp = h.target.join(".tmp-0123456789abcdef");
        fs::write(&tmp, b"sobra").unwrap();
        let eng = h.rig.engine("pc");
        let roots = vault_only(&h.target);

        let held = lock_roots(std::slice::from_ref(&h.target)).unwrap();
        assert_eq!(eng.recover(&roots).await, Err(EngineError::Busy));
        assert!(tmp.exists());
        drop(held);

        assert_eq!(eng.recover(&roots).await, Ok(Recovered::default()));
        assert!(!tmp.exists());
    }

    /// P-44 (5): a trava das raízes não é só adquirida antes da varredura, fica viva durante
    /// `recover_all` — uma segunda trava na mesma pasta, aberta por outro fd (`flock` é por
    /// descrição de arquivo aberto, `dirfd.rs`), dá `Busy` no gancho da varredura de temporários.
    #[cfg(unix)]
    #[tokio::test]
    async fn recover_holds_the_folder_lock_while_sweeping_temporaries() {
        use crate::journal::install_before_open_hook;
        use std::sync::{Arc, Mutex};

        let h = hist().await;
        let tmp = h.target.join(".tmp-0123456789abcdef");
        fs::write(&tmp, b"sobra").unwrap();
        let eng = h.rig.engine("pc");
        let roots = vault_only(&h.target);

        let target = h.target.clone();
        let busy = Arc::new(Mutex::new(Vec::new()));
        let seen = busy.clone();
        let _hook = install_before_open_hook(move |path| {
            if path == target.as_path() {
                let locked = matches!(
                    lock_roots(std::slice::from_ref(&target)),
                    Err(EngineError::Busy)
                );
                seen.lock().unwrap().push(locked);
            }
        });

        assert_eq!(eng.recover(&roots).await, Ok(Recovered::default()));
        assert_eq!(*busy.lock().unwrap(), vec![true]);
        assert!(!tmp.exists());
    }

    #[tokio::test]
    async fn recover_reports_what_it_would_not_touch() {
        let h = hist().await;
        interrupt_apply(&h.target);
        fs::write(h.target.join("a.md"), b"da pessoa").unwrap();
        let recovered = h
            .rig
            .engine("pc")
            .recover(&vault_only(&h.target))
            .await
            .unwrap();
        assert_eq!(
            recovered.kept,
            vec![h
                .target
                .join(format!(".arca-kept-{}", &sha(b"1").to_string()[..16]))]
        );
        assert_eq!(fs::read(h.target.join("a.md")).unwrap(), b"da pessoa");
    }

    /// P-44: deixa `target` logo depois do commit de `sub/c.md` (1 → 2), com o diário `committed`
    /// na raiz e o original em `sub/.arca-old-0`; falta só o que `close_apply` faz. O arquivo fica
    /// numa subpasta para um teste poder travar só ela: o diário mora na raiz, e travar a raiz
    /// faria o `Journal::remove` falhar junto e esconderia o que se quer provar.
    fn committed_apply(target: &Path) -> Vec<Planned> {
        let entry = |data: &[u8]| FileEntry {
            path: "sub/c.md".to_string(),
            class: Class::Vault,
            blob: Hash32([0u8; 32]),
            size: data.len() as u64,
            sha256: sha(data),
        };
        let (planned, _) = plan(vec![Item {
            kind: Kind::Update,
            root: target.to_path_buf(),
            dest: target.join("sub/c.md"),
            from: Some(entry(b"1")),
            to: Some(entry(b"2")),
        }])
        .unwrap();
        let mut journal = Journal::open(target, &planned);
        journal.phase = Phase::Committed;
        journal.save(target).unwrap();
        let mut log = Vec::new();
        stage(&mut log, &planned[0], b"2").unwrap();
        commit(&mut log, &planned).unwrap();
        planned
    }

    /// P-44 (1): dois arquivos no mesmo `apply` `committed`, para o primeiro ir para `kept` e o
    /// segundo ainda poder falhar na limpeza.
    fn committed_apply_two(target: &Path) {
        let entry = |rel: &str, data: &[u8]| FileEntry {
            path: rel.to_string(),
            class: Class::Vault,
            blob: Hash32([0u8; 32]),
            size: data.len() as u64,
            sha256: sha(data),
        };
        let item = |rel: &str, from: &[u8], to: &[u8]| Item {
            kind: Kind::Update,
            root: target.to_path_buf(),
            dest: target.join(rel),
            from: Some(entry(rel, from)),
            to: Some(entry(rel, to)),
        };
        let (planned, _) = plan(vec![
            item("a.md", b"A0", b"A1"),
            item("sub/c.md", b"1", b"2"),
        ])
        .unwrap();
        let mut journal = Journal::open(target, &planned);
        journal.phase = Phase::Committed;
        journal.save(target).unwrap();
        let mut log = Vec::new();
        for (p, new) in planned.iter().zip([&b"A1"[..], b"2"]) {
            stage(&mut log, p, new).unwrap();
        }
        commit(&mut log, &planned).unwrap();
    }

    /// Tira a escrita da pasta; `false` se rodando como root (a permissão não barra nada).
    #[cfg(unix)]
    fn lock_folder(dir: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::write(dir.join("sonda"), b"").is_ok() {
            fs::remove_file(dir.join("sonda")).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            return false;
        }
        true
    }

    #[cfg(unix)]
    fn unlock_folder(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// P-44, caminho feliz: nada falhou, o original de lado e o diário saem.
    #[test]
    fn close_apply_removes_the_old_file_and_the_journal_when_nothing_fails() {
        let dir = TempDir::new();
        let target = dir.path();
        write(target, "sub/c.md", b"1");
        let planned = committed_apply(target);
        close_apply(&planned, &[target.to_path_buf()]);
        assert!(!Journal::exists(target), "o diário devia ter saído");
        assert_eq!(fs::read(target.join("sub/c.md")).unwrap(), b"2");
        no_leftovers(&tree(target));
        assert!(!target.join("sub/.arca-old-0").exists());
    }

    /// P-44: o `unlink` do original de lado falhou, então o diário `committed` FICA (é o único
    /// atestado de que o `.arca-old-0` é nosso); o `apply` seguinte é `Interrupted` e não toca em
    /// nada; o `recover` termina a limpeza quando a pasta volta a deixar, e a pasta volta a
    /// ser aplicável.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_cleanup_keeps_the_journal_and_recover_finishes_it() {
        let h = hist().await;
        let target = h.target.clone();
        let planned = committed_apply(&target);
        let sub = target.join("sub");
        if !lock_folder(&sub) {
            return;
        }
        close_apply(&planned, std::slice::from_ref(&target));
        unlock_folder(&sub);

        assert!(Journal::exists(&target), "o diário devia ter ficado");
        assert_eq!(fs::read(sub.join(".arca-old-0")).unwrap(), b"1");
        let eng = h.rig.engine("pc");
        let roots = vault_only(&target);
        let before = tree(&target);
        assert_eq!(
            eng.apply(Some(&h.v1), &h.v2, &roots).await,
            Err(EngineError::Interrupted)
        );
        assert_eq!(tree(&target), before, "o apply recusado não toca em nada");

        let recovered = eng.recover(&roots).await.unwrap();
        assert_eq!(recovered.completed, 1);
        assert_eq!(recovered.kept, Vec::<PathBuf>::new());
        assert!(!Journal::exists(&target));
        assert!(!sub.join(".arca-old-0").exists());
        assert_eq!(fs::read(sub.join("c.md")).unwrap(), b"2");
        assert_eq!(eng.recover(&roots).await, Ok(Recovered::default()));
    }

    /// P-44: se a causa do `unlink` falho continua quando o `recover` roda (pasta ainda sem
    /// escrita), o `recover` recusa e o diário FICA com a sobra; sem isso a sobra ficaria sem
    /// diário e sem aviso. Quando a pasta volta a deixar, o `recover` seguinte termina.
    #[cfg(unix)]
    #[tokio::test]
    async fn recover_keeps_the_journal_while_the_old_file_still_cannot_be_removed() {
        let h = hist().await;
        let target = h.target.clone();
        let planned = committed_apply(&target);
        let sub = target.join("sub");
        if !lock_folder(&sub) {
            return;
        }
        close_apply(&planned, std::slice::from_ref(&target));
        let eng = h.rig.engine("pc");
        let roots = vault_only(&target);

        let result = eng.recover(&roots).await;
        unlock_folder(&sub);
        assert_eq!(
            result,
            Err(EngineError::CleanupBlocked(io::ErrorKind::PermissionDenied))
        );
        assert!(Journal::exists(&target), "o diário devia ter ficado");
        assert_eq!(fs::read(sub.join(".arca-old-0")).unwrap(), b"1");

        let recovered = eng.recover(&roots).await.unwrap();
        assert_eq!(recovered.completed, 1);
        assert!(!Journal::exists(&target));
        assert!(!sub.join(".arca-old-0").exists());
    }

    /// P-44 (1): o `recover` guarda A0 em `.arca-kept-*` e falha na limpeza de `sub/c.md`; o
    /// diário fica com o caminho guardado e o `recover` seguinte, já sem o `.arca-old-0`, ainda
    /// reporta A0 em `Recovered.kept`.
    #[cfg(unix)]
    #[tokio::test]
    async fn recover_reports_kept_from_a_previous_failed_attempt() {
        let h = hist().await;
        let target = h.target.clone();
        write(&target, "a.md", b"A0");
        write(&target, "sub/c.md", b"1");
        committed_apply_two(&target);
        // a pessoa editou a.md depois do commit: A1 não está no lugar, A0 vai para `kept`
        fs::write(target.join("a.md"), b"da pessoa").unwrap();
        let sub = target.join("sub");
        let target_kept = target.join(format!(".arca-kept-{}", &sha(b"A0").to_string()[..16]));
        if !lock_folder(&sub) {
            return;
        }
        let eng = h.rig.engine("pc");
        let roots = vault_only(&target);

        let first = eng.recover(&roots).await;
        assert_eq!(
            first,
            Err(EngineError::CleanupBlocked(io::ErrorKind::PermissionDenied))
        );
        assert!(Journal::exists(&target), "o diário devia ter ficado");
        assert_eq!(fs::read(&target_kept).unwrap(), b"A0");
        assert!(!target.join(".arca-old-0").exists());

        unlock_folder(&sub);
        let recovered = eng.recover(&roots).await.unwrap();
        assert_eq!(recovered.completed, 2);
        assert_eq!(recovered.kept, vec![target_kept.clone()]);
        assert_eq!(fs::read(target.join("a.md")).unwrap(), b"da pessoa");
        assert_eq!(fs::read(sub.join("c.md")).unwrap(), b"2");
        assert!(!Journal::exists(&target));
        // não sobrou original de lado e o próximo apply volta a poder rodar
        assert!(!target.join("sub/.arca-old-1").exists());
    }

    /// P-44: se nem dá para conferir se o original de lado existe (`stat` falha com erro que não
    /// é "não existe", aqui a subpasta sem permissão de busca), o `recover` recusa e o diário
    /// FICA; tratar o erro como "não há original" apagaria o diário e deixaria a sobra sem aviso.
    #[cfg(unix)]
    #[tokio::test]
    async fn recover_keeps_the_journal_when_the_old_file_cannot_even_be_checked() {
        use std::os::unix::fs::PermissionsExt;
        let h = hist().await;
        let target = h.target.clone();
        let _ = committed_apply(&target);
        let sub = target.join("sub");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o600)).unwrap();
        if fs::metadata(sub.join("c.md")).is_ok() {
            // rodando como root: a permissão não barra o `stat`, o teste não prova nada
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let eng = h.rig.engine("pc");
        let roots = vault_only(&target);
        let result = eng.recover(&roots).await;
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            result,
            Err(EngineError::CleanupBlocked(io::ErrorKind::PermissionDenied))
        );
        assert!(Journal::exists(&target), "o diário devia ter ficado");
        assert_eq!(fs::read(sub.join(".arca-old-0")).unwrap(), b"1");

        let recovered = eng.recover(&roots).await.unwrap();
        assert_eq!(recovered.completed, 1);
        assert!(!Journal::exists(&target));
        assert!(!sub.join(".arca-old-0").exists());
    }

    /// P-44 etapa 3: só a limpeza do original de lado vira `CleanupBlocked`. Uma pasta que o
    /// `recover` nem consegue abrir vira `FolderBlocked` (causa diferente, texto próprio que não
    /// afirma que há original de lado), e o diário também fica.
    #[cfg(unix)]
    #[tokio::test]
    async fn recover_that_cannot_open_the_folder_is_folder_blocked_and_keeps_the_journal() {
        use std::os::unix::fs::PermissionsExt;
        let h = hist().await;
        let target = h.target.clone();
        let _ = committed_apply(&target);
        let sub = target.join("sub");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&sub).is_ok() {
            // rodando como root: a permissão não barra a abertura, o teste não prova nada
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let result = h.rig.engine("pc").recover(&vault_only(&target)).await;
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        let error = result.unwrap_err();
        assert_eq!(
            error,
            EngineError::FolderBlocked(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(
            error.to_string(),
            "an interrupted apply could not be finished: a folder it touched cannot be opened \
             (permission denied); nothing was lost, the journal was kept. Fix the folder's \
             permissions (or the disk error) and the next recover finishes it"
        );
        assert!(Journal::exists(&target), "o diário devia ter ficado");
        assert_eq!(fs::read(sub.join(".arca-old-0")).unwrap(), b"1");
        // a promessa do texto: com a pasta de volta, o `recover` seguinte termina
        let recovered = h
            .rig
            .engine("pc")
            .recover(&vault_only(&target))
            .await
            .unwrap();
        assert_eq!(recovered.completed, 1);
        assert!(!Journal::exists(&target));
        assert!(!sub.join(".arca-old-0").exists());
    }

    /// Caracterização (verde de primeira): numa entrada `Update`, a pasta virada link no lugar
    /// continua `LocalChanges` no `recover`; só o `Io` de abertura vira `FolderBlocked`. O caso
    /// `Create` com link é coberto em `journal::tests` (na fase `committed` o `Create` é pulado).
    #[cfg(unix)]
    #[tokio::test]
    async fn recover_with_a_link_where_the_folder_was_stays_local_changes() {
        let h = hist().await;
        let target = h.target.clone();
        let _ = committed_apply(&target);
        let sub = target.join("sub");
        let elsewhere = target.join("elsewhere");
        fs::rename(&sub, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &sub).unwrap();
        let result = h.rig.engine("pc").recover(&vault_only(&target)).await;
        assert_eq!(result, Err(EngineError::LocalChanges));
        assert!(Journal::exists(&target), "o diário devia ter ficado");
    }

    /// P-44: se a pessoa editou o destino entre a falha e o `recover`, a recuperação não apaga o
    /// original de lado: move para `.arca-kept-*` e deixa o arquivo dela.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_cleanup_then_an_edited_destination_is_kept_not_deleted() {
        let h = hist().await;
        let target = h.target.clone();
        let planned = committed_apply(&target);
        let sub = target.join("sub");
        if !lock_folder(&sub) {
            return;
        }
        close_apply(&planned, std::slice::from_ref(&target));
        unlock_folder(&sub);
        fs::write(sub.join("c.md"), b"da pessoa").unwrap();

        let recovered = h
            .rig
            .engine("pc")
            .recover(&vault_only(&target))
            .await
            .unwrap();
        assert_eq!(
            recovered.kept,
            vec![sub.join(format!(".arca-kept-{}", &sha(b"1").to_string()[..16]))]
        );
        assert_eq!(fs::read(sub.join("c.md")).unwrap(), b"da pessoa");
        assert!(!sub.join(".arca-old-0").exists());
    }

    /// P-33 item 5, ponta a ponta: o que a recuperação deixou em `.arca-kept-*` aparece em
    /// `list_kept` (mesmo depois de reiniciar) e `clear_kept` o apaga; a segunda vez não há nada.
    #[tokio::test]
    async fn what_recover_kept_can_be_listed_and_cleared() {
        let h = hist().await;
        interrupt_apply(&h.target);
        fs::write(h.target.join("a.md"), b"da pessoa").unwrap();
        let eng = h.rig.engine("pc");
        let roots = vault_only(&h.target);
        let recovered = eng.recover(&roots).await.unwrap();
        assert_eq!(recovered.kept.len(), 1);

        let listed = eng.list_kept(&roots).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].file, recovered.kept[0]);
        assert_eq!(listed[0].class, Class::Vault);
        assert!(!listed[0].edited);

        let report = eng.clear_kept(&roots, &listed).await.unwrap();
        assert_eq!(report.removed, 1);
        assert!(!recovered.kept[0].exists());
        // o arquivo da pessoa não foi tocado
        assert_eq!(fs::read(h.target.join("a.md")).unwrap(), b"da pessoa");
        assert_eq!(eng.list_kept(&roots).await.unwrap(), vec![]);
        // idempotente: apagar de novo o que já foi é `Gone`, sem erro
        let again = eng.clear_kept(&roots, &listed).await.unwrap();
        assert_eq!(again.removed, 0);
    }

    fn equal_folders(p: &Path) -> Roots {
        Roots {
            vault: Some(p.to_path_buf()),
            config: Some(p.to_path_buf()),
            ..Roots::default()
        }
    }

    /// P-46 (a): o mesmo diário de um `apply` de uma raiz só, com `apply_id`, não vira duas
    /// cópias só porque duas classes apontam para a mesma pasta: a recuperação é a de uma raiz.
    #[tokio::test]
    async fn recover_with_equal_folders_recovers_a_one_root_apply_with_id() {
        let h = hist().await;
        let origin = tree(&h.target);
        interrupt_apply_in(&h.target, Some(1));
        // premissa: há diário e o disco está no meio da troca
        assert!(crate::journal::Journal::exists(&h.target));
        assert_ne!(tree(&h.target), origin);
        let eng = h.rig.engine("pc");

        let recovered = eng.recover(&equal_folders(&h.target)).await.unwrap();
        assert_eq!(recovered.rolled_back, 2);
        assert_eq!(recovered.completed, 0);
        assert_eq!(recovered.kept, Vec::<PathBuf>::new());
        assert_eq!(tree(&h.target), origin);
        assert!(!crate::journal::Journal::exists(&h.target));
    }

    /// P-46 (a), diário sem `apply_id` (formato antigo): pastas iguais não recuperam a mesma
    /// raiz duas vezes (a contagem seria a de duas raízes; nenhum cenário aqui produz `kept`).
    #[tokio::test]
    async fn recover_with_equal_folders_recovers_an_old_format_journal_once() {
        let h = hist().await;
        let origin = tree(&h.target);
        interrupt_apply(&h.target);
        assert!(crate::journal::Journal::exists(&h.target));
        let eng = h.rig.engine("pc");

        let recovered = eng.recover(&equal_folders(&h.target)).await.unwrap();
        assert_eq!(recovered.rolled_back, 2);
        assert_eq!(recovered.completed, 0);
        assert_eq!(recovered.kept, Vec::<PathBuf>::new());
        assert_eq!(tree(&h.target), origin);
    }

    /// P-46 (a), caracterização (verde de primeira): duas pastas distintas continuam recuperando
    /// cada uma o seu diário, do mesmo `apply` de 2 raízes. Protege o dedup contra "recuperar só
    /// uma".
    #[tokio::test]
    async fn recover_still_recovers_both_distinct_folders_of_a_two_root_apply() {
        let h = hist().await;
        let config = h.rig.tmp.path().join("config");
        copy_dir(&h.target, &config);
        let origin = tree(&h.target);
        let group = crate::journal::ApplyGroup::new(2).unwrap();
        interrupt_apply_in(&h.target, None);
        interrupt_apply_in(&config, None);
        // regrava os dois diários como um `apply` só, de 2 raízes
        for dir in [&h.target, &config] {
            let mut journal = crate::journal::Journal::load(dir).unwrap().unwrap();
            journal = journal.in_apply(&group);
            journal.save(dir).unwrap();
        }
        let roots = Roots {
            vault: Some(h.target.clone()),
            config: Some(config.clone()),
            ..Roots::default()
        };
        let eng = h.rig.engine("pc");

        let recovered = eng.recover(&roots).await.unwrap();
        assert_eq!(recovered.rolled_back, 4);
        assert_eq!(tree(&h.target), origin);
        assert_eq!(tree(&config), origin);
    }

    fn kept_file(dir: &Path) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let file = dir.join(format!(".arca-kept-{}", &sha(b"1").to_string()[..16]));
        fs::write(&file, b"1").unwrap();
        file
    }

    /// P-46 (b): pastas iguais em duas classes listam o mesmo `.arca-kept-*` uma vez só, com a
    /// classe de menor ordem (vault).
    #[tokio::test]
    async fn list_kept_with_equal_folders_lists_each_file_once() {
        let h = hist().await;
        let file = kept_file(&h.target);
        let eng = h.rig.engine("pc");

        let listed = eng.list_kept(&equal_folders(&h.target)).await.unwrap();
        // premissa: o arquivo existe e a listagem o enxerga
        assert!(listed.iter().any(|k| k.file == file));
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].class, Class::Vault);
    }

    /// P-46 (b): com a pasta de uma classe dentro da de outra, o `.arca-kept-*` da pasta de
    /// dentro aparece uma vez só (a varredura da de fora também o alcança) e com a classe da
    /// pasta de dentro, qualquer que seja a ordem das classes: `secret` dentro de `vault` não
    /// vira `vault`, e `vault` dentro de `config` não vira `config`.
    #[tokio::test]
    async fn list_kept_with_nested_folders_lists_each_file_once_with_the_inner_class() {
        let mut wrong = Vec::new();
        for (outer, inner_class) in [(Class::Vault, Class::Secret), (Class::Config, Class::Vault)] {
            let h = hist().await;
            let inner = h.target.join("inner");
            let file = kept_file(&inner);
            let mut roots = Roots::default();
            for (class, dir) in [(outer, h.target.clone()), (inner_class, inner)] {
                match class {
                    Class::Vault => roots.vault = Some(dir),
                    Class::Config => roots.config = Some(dir),
                    Class::Secret => roots.secret = Some(dir),
                }
            }
            let listed = h.rig.engine("pc").list_kept(&roots).await.unwrap();
            let got: Vec<(&PathBuf, Class)> = listed.iter().map(|k| (&k.file, k.class)).collect();
            if got != vec![(&file, inner_class)] {
                wrong.push(format!("{outer:?} fora, {inner_class:?} dentro: {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// P-46 (b), três níveis (a regra "a mais funda" não é só para pares): vault fora, secret no
    /// meio e config dentro; cada `.arca-kept-*` sai uma vez, com a classe da pasta que o contém.
    #[tokio::test]
    async fn list_kept_with_three_nested_folders_gives_each_file_its_own_folder_class() {
        let h = hist().await;
        let middle = h.target.join("a");
        let inner = middle.join("b");
        let (in_middle, in_inner) = (kept_file(&middle), kept_file(&inner));
        let roots = Roots {
            vault: Some(h.target.clone()),
            secret: Some(middle),
            config: Some(inner),
        };

        let listed = h.rig.engine("pc").list_kept(&roots).await.unwrap();
        let mut got: Vec<(PathBuf, Class)> =
            listed.into_iter().map(|k| (k.file, k.class)).collect();
        got.sort();
        let mut want = vec![(in_middle, Class::Secret), (in_inner, Class::Config)];
        want.sort();
        assert_eq!(got, want);
    }

    /// P-46 (a), o que o dedup muda para um diário de `apply` de 2 raízes quando só uma pasta
    /// (repetida) está configurada: a outra raiz não está presente, então a recuperação recusa
    /// com `IncompleteApply` sem tocar em nada (antes, a mesma pasta contava como as duas).
    #[tokio::test]
    async fn recover_with_equal_folders_refuses_a_two_root_apply_it_cannot_complete() {
        let h = hist().await;
        interrupt_apply_in(&h.target, Some(2));
        assert!(crate::journal::Journal::exists(&h.target));
        let before = tree(&h.target);
        let eng = h.rig.engine("pc");

        assert_eq!(
            eng.recover(&equal_folders(&h.target)).await,
            Err(EngineError::IncompleteApply)
        );
        assert_eq!(tree(&h.target), before);
        assert!(crate::journal::Journal::exists(&h.target));
    }

    /// P-33 item 2: um diário corrompido em qualquer raiz recusa a recuperação **antes** de tocar
    /// em qualquer raiz. Hoje a primeira raiz (vault) já foi recuperada quando a segunda falha, e
    /// o conjunto fica meio voltado.
    #[tokio::test]
    async fn a_corrupt_journal_in_a_later_root_stops_the_recovery_before_touching_any_root() {
        let h = hist().await;
        let config = h.rig.tmp.path().join("config");
        copy_dir(&h.target, &config);
        interrupt_apply(&h.target);
        interrupt_apply(&config);
        fs::write(crate::journal::Journal::path(&config), b"lixo").unwrap();
        let (before_vault, before_config) = (tree(&h.target), tree(&config));
        let roots = Roots {
            vault: Some(h.target.clone()),
            config: Some(config.clone()),
            ..Roots::default()
        };
        assert_eq!(
            h.rig.engine("pc").recover(&roots).await,
            Err(EngineError::CorruptJournal)
        );
        assert_eq!(tree(&h.target), before_vault);
        assert_eq!(tree(&config), before_config);
    }

    /// Uma pasta somente leitura faz o commit falhar no meio: tudo volta como estava.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failure_in_the_middle_of_the_commit_undoes_everything() {
        use std::os::unix::fs::PermissionsExt;
        let h = hist().await;
        let sub = h.target.join("sub");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).unwrap();
        // como root a permissão não vale: o teste não prova nada, então não roda
        if fs::File::create(sub.join("sonda")).is_ok() {
            fs::remove_file(sub.join("sonda")).unwrap();
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let before = tree(&h.target);
        let result = h
            .rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await;
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            result,
            Err(EngineError::Io(io::ErrorKind::PermissionDenied))
        );
        let after = tree(&h.target);
        no_leftovers(&after);
        assert_eq!(after, before);
        assert!(
            !h.target.join("deep").exists(),
            "pastas criadas são desfeitas"
        );
        assert!(h.target.join("gone/z.md").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn applied_files_are_0600_and_created_folders_0700() {
        use std::os::unix::fs::PermissionsExt;
        let h = hist().await;
        h.rig
            .engine("pc")
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        let mode = |p: &str| fs::metadata(h.target.join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("a.md"), 0o600);
        assert_eq!(mode("new.md"), 0o600);
        assert_eq!(mode("deep/new/x.md"), 0o600);
        assert_eq!(mode("deep"), 0o700);
        assert_eq!(mode("deep/new"), 0o700);
    }

    fn ids_of(heads: &Heads) -> Vec<ObjectId> {
        heads.tips.iter().map(|h| h.id).collect()
    }

    #[tokio::test]
    async fn the_same_path_in_two_classes_is_backed_up_and_restored_to_each_class() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let config = rig.dir("config");
        let secret = rig.dir("secret");
        write(&vault, "config.toml", b"nota com nome de config");
        write(&config, "config.toml", b"a = 1");
        write(&secret, "config.toml", b"{}");
        // caixa diferente entre classes também não colide: são pastas diferentes
        write(&vault, "Slack.json", b"nota");
        write(&secret, "slack.json", b"token");
        let roots = Roots {
            vault: Some(vault.clone()),
            config: Some(config.clone()),
            secret: Some(secret.clone()),
        };
        let eng = rig.engine("pc");
        let (id, m, new_blobs, skipped) = created(eng.snapshot(&roots, 1).await.unwrap());
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(new_blobs, 5);
        let entries: Vec<(Class, &str)> =
            m.files.iter().map(|f| (f.class, f.path.as_str())).collect();
        assert_eq!(
            entries,
            [
                (Class::Vault, "Slack.json"),
                (Class::Vault, "config.toml"),
                (Class::Config, "config.toml"),
                (Class::Secret, "config.toml"),
                (Class::Secret, "slack.json"),
            ]
        );

        let target = rig.dir("restaurado");
        let restored_roots = Roots {
            vault: Some(target.join("vault")),
            config: Some(target.join("config")),
            secret: Some(target.join("secret")),
        };
        assert_eq!(
            eng.restore(&id, &restored_roots).await.unwrap(),
            Restored {
                files: 5,
                skipped: 0
            }
        );
        assert_eq!(tree(&target.join("vault")), tree(&vault));
        assert_eq!(tree(&target.join("config")), tree(&config));
        assert_eq!(tree(&target.join("secret")), tree(&secret));
    }

    /// Um segundo snapshot sem mudança não pode tratar o mesmo `path` de outra classe como
    /// "já visto": a entrada carregada da ponta é por `(classe, path)`.
    #[tokio::test]
    async fn an_unchanged_two_class_vault_snapshots_as_unchanged() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let config = rig.dir("config");
        write(&vault, "config.toml", b"nota");
        write(&config, "config.toml", b"a = 1");
        let roots = Roots {
            vault: Some(vault),
            config: Some(config),
            secret: None,
        };
        let eng = rig.engine("pc");
        created(eng.snapshot(&roots, 1).await.unwrap());
        assert!(matches!(
            eng.snapshot(&roots, 2).await.unwrap(),
            Snapshot::Unchanged { .. }
        ));
    }

    #[tokio::test]
    async fn editing_one_class_keeps_the_same_path_of_the_other_class() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let config = rig.dir("config");
        write(&vault, "config.toml", b"nota");
        write(&config, "config.toml", b"a = 1");
        let roots = Roots {
            vault: Some(vault.clone()),
            config: Some(config.clone()),
            secret: None,
        };
        let eng = rig.engine("pc");
        created(eng.snapshot(&roots, 1).await.unwrap());
        write(&config, "config.toml", b"a = 2");
        let (id, m, new_blobs, _) = created(eng.snapshot(&roots, 2).await.unwrap());
        assert_eq!(new_blobs, 1, "só o config mudou");

        let target = rig.dir("restaurado");
        let restored_roots = Roots {
            vault: Some(target.join("vault")),
            config: Some(target.join("config")),
            secret: None,
        };
        eng.restore(&id, &restored_roots).await.unwrap();
        assert_eq!(m.files.len(), 2);
        assert_eq!(fs::read(target.join("vault/config.toml")).unwrap(), b"nota");
        assert_eq!(
            fs::read(target.join("config/config.toml")).unwrap(),
            b"a = 2"
        );
    }

    #[tokio::test]
    async fn paths_differing_only_by_case_keep_the_first_and_skip_the_other() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "A.md", b"1");
        write(&vault, "a.md", b"2");
        if fs::read_dir(&vault).unwrap().count() != 2 {
            return; // sistema de arquivos que ignora caixa: o caso não existe aqui
        }
        let (_, m, _, skipped) = created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        assert_eq!(file_paths(&m), ["A.md"]);
        assert_eq!(skipped.len(), 1);
        assert_eq!(
            (skipped[0].path.as_str(), skipped[0].class),
            ("a.md", Class::Vault)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn files_that_cannot_enter_are_skipped_and_do_not_block_the_snapshot() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let outside = rig.dir("fora");
        write(&outside, "segredo.txt", b"nao deve entrar");
        write(&vault, "ok.md", b"1");
        write(&vault, "CON.md", b"2");
        write(&vault, "cafe\u{301}.md", b"3");
        std::os::unix::fs::symlink(outside.join("segredo.txt"), vault.join("link.md")).unwrap();
        fs::File::create(vault.join("grande.bin"))
            .unwrap()
            .set_len(crate::scan::MAX_FILE_BYTES + 1)
            .unwrap();

        let (_, m, new_blobs, mut skipped) = created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        assert_eq!(file_paths(&m), ["ok.md"]);
        assert_eq!(new_blobs, 1);
        skipped.sort_by(|a, b| a.path.cmp(&b.path));
        let names: Vec<&str> = skipped.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(names, ["CON.md", "cafe\u{301}.md", "grande.bin", "link.md"]);
        assert!(skipped
            .iter()
            .all(|s| s.class == Class::Vault && !s.reason.is_empty()));
    }

    // ---------- snapshot: leitura sem seguir link, com teto antes de ler (P-41) ----------
    //
    // O candidato é montado à mão, como o `scan` o viu; o disco já está diferente (a troca
    // acontece entre a varredura e a leitura).

    fn seen_by_scan(rel: &str) -> Candidate {
        Candidate {
            class: Class::Vault,
            path: rel.to_string(),
            len: 1,
        }
    }

    #[tokio::test]
    async fn read_file_returns_a_regular_file_whole() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "sub/a.md", b"conteudo");
        let mut skipped = Vec::new();
        let data = read_file(&seen_by_scan("sub/a.md"), &vault, &mut skipped)
            .await
            .unwrap();
        assert_eq!(
            data.as_deref().map(|d| d.as_slice()),
            Some(&b"conteudo"[..])
        );
        assert!(skipped.is_empty());
    }

    #[tokio::test]
    async fn read_file_skips_a_file_that_vanished_after_the_scan() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let mut skipped = Vec::new();
        let data = read_file(&seen_by_scan("a.md"), &vault, &mut skipped)
            .await
            .unwrap();
        assert!(data.is_none());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].reason, "file disappeared");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_file_never_follows_a_link_put_in_place_of_the_file() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let outside = rig.dir("fora");
        write(&outside, "id_ed25519", b"chave privada");
        std::os::unix::fs::symlink(outside.join("id_ed25519"), vault.join("a.md")).unwrap();
        let mut skipped = Vec::new();
        let data = read_file(&seen_by_scan("a.md"), &vault, &mut skipped)
            .await
            .unwrap();
        assert!(data.is_none(), "leu o alvo do link: {data:?}");
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].reason, NOT_REGULAR);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_file_never_follows_a_link_put_in_place_of_a_parent_folder() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let outside = rig.dir("fora");
        write(&outside, "a.md", b"segredo de fora da raiz");
        std::os::unix::fs::symlink(&outside, vault.join("sub")).unwrap();
        let mut skipped = Vec::new();
        let data = read_file(&seen_by_scan("sub/a.md"), &vault, &mut skipped)
            .await
            .unwrap();
        assert!(data.is_none(), "leu fora da raiz: {data:?}");
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].reason, NOT_REGULAR);
    }

    /// Um FIFO no lugar do arquivo não pode travar a leitura nem entregar o que se escreve nele.
    /// A thread que escreve fica solta de propósito: com o `read_file` certo ninguém lê o FIFO.
    #[cfg(unix)]
    #[tokio::test]
    async fn read_file_skips_a_fifo_instead_of_blocking_or_reading_it() {
        use rustix::fs::{mknodat, FileType, Mode, CWD};
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let fifo = vault.join("a.md");
        mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        std::thread::spawn(move || {
            let _ = fs::write(fifo, b"x");
        });
        let mut skipped = Vec::new();
        let data = read_file(&seen_by_scan("a.md"), &vault, &mut skipped)
            .await
            .unwrap();
        assert!(data.is_none(), "leu o FIFO: {data:?}");
        assert_eq!(skipped[0].reason, NOT_REGULAR);
    }

    /// O arquivo cresceu depois da varredura: o teto vale antes de ler, não depois. (Guarda de
    /// regressão: o `fs::read` antigo já devolvia "file too large", só que depois de ler tudo.)
    #[cfg(unix)]
    #[tokio::test]
    async fn read_file_skips_a_file_that_grew_past_the_cap_after_the_scan() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        fs::File::create(vault.join("a.md"))
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        let mut skipped = Vec::new();
        let data = read_file(&seen_by_scan("a.md"), &vault, &mut skipped)
            .await
            .unwrap();
        assert!(data.is_none());
        assert_eq!(skipped.len(), 1);
    }

    #[tokio::test]
    async fn the_manifest_goes_last_so_a_failed_send_leaves_no_new_tip() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        write(&vault, "b.md", b"2");
        let failing = Engine::new(FailManifestPut(rig.store.clone()), keys(1), "pc").unwrap();
        assert_eq!(
            failing.snapshot(&vault_only(&vault), 1).await,
            Err(EngineError::Store(StoreError::Unavailable(
                io::ErrorKind::TimedOut
            )))
        );
        // os blobs foram, o manifest não: o armazenamento segue válido e sem ponta
        assert_eq!(rig.count(ObjectKind::Blob).await, 2);
        assert_eq!(rig.count(ObjectKind::Manifest).await, 0);
        assert!(rig.engine("pc").heads().await.unwrap().tips.is_empty());

        // e um envio saudável depois funciona
        let (id, m, _, _) = created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 2)
                .await
                .unwrap(),
        );
        assert_eq!(m.base_version, None);
        assert_eq!(rig.engine("pc").heads().await.unwrap().tips[0].id, id);
    }

    // ---------- pasta renomeada entre o scan e a leitura (P-45 item 3, a1) ----------

    /// `(arquivo-gatilho, de, para)`: renomeação a fazer no meio do scan.
    #[cfg(unix)]
    type Rename = (String, PathBuf, PathBuf);

    /// Renomeações pendentes. O `ScanFilter` é um ponteiro de função sem captura e roda numa thread
    /// de `spawn_blocking`, então o estado vai num `static` chaveado pelo gatilho: cada teste usa
    /// uma pasta de nome próprio, e os testes em paralelo não se atropelam.
    #[cfg(unix)]
    static RENAMES: std::sync::Mutex<Vec<Rename>> = std::sync::Mutex::new(Vec::new());

    /// Aceita tudo, mas na 1ª vez que vê o gatilho de uma renomeação registrada a executa: o scan
    /// já listou a pasta do gatilho e não tem subpasta pendente (a conferência do I-1 não
    /// aborta), então só a leitura percebe. A renomeação roda fora do `lock`, para um `unwrap`
    /// que falhe não envenená-lo para os outros testes.
    #[cfg(unix)]
    fn rename_on_trigger(rel: &str) -> bool {
        let hit = {
            let mut renames = RENAMES.lock().unwrap();
            let at = renames.iter().position(|(trigger, ..)| trigger == rel);
            at.map(|i| renames.remove(i))
        };
        if let Some((_, from, to)) = hit {
            fs::rename(from, to).unwrap();
        }
        true
    }

    /// Um dispositivo que já sincronizou o v1 e, no snapshot seguinte, tem a pasta `<dir>`
    /// renomeada para `<dir>_novo` entre o scan e a leitura. `keep.md` fica de fora da pasta.
    #[cfg(unix)]
    struct Raced {
        rig: Rig,
        eng: Engine<Backend>,
        work: PathBuf,
        /// O outro dispositivo, com a cópia do que o v1 tinha.
        other: PathBuf,
        v1: ObjectId,
        /// O que o snapshot da corrida devolveu.
        second: Result<Snapshot, EngineError>,
    }

    #[cfg(unix)]
    async fn raced(dir: &str) -> Raced {
        let rig = Rig::new();
        let work = rig.dir("work");
        let (x, y) = (format!("{dir}/x.md"), format!("{dir}/y.md"));
        for (path, data) in [
            ("keep.md", b"k" as &[u8]),
            (x.as_str(), b"x"),
            (y.as_str(), b"y"),
        ] {
            write(&work, path, data);
        }
        let eng = rig
            .engine("pc")
            .with_scan_filter(Class::Vault, rename_on_trigger);
        let (v1, first, ..) = created(eng.snapshot(&vault_only(&work), 1).await.unwrap());
        // premissa: o v1 tem os 3 arquivos, e o outro dispositivo tem a cópia deles
        assert_eq!(first.files.len(), 3);
        let other = rig.tmp.path().join("other");
        copy_dir(&work, &other);
        assert!(other.join(&x).exists());

        RENAMES
            .lock()
            .unwrap()
            .push((x, work.join(dir), work.join(format!("{dir}_novo"))));
        let second = eng.snapshot(&vault_only(&work), 2).await;
        // o efeito existe: a pasta mudou de nome no meio do scan, com os arquivos dentro
        assert!(!work.join(dir).exists());
        assert!(work.join(format!("{dir}_novo/x.md")).exists());
        Raced {
            rig,
            eng,
            work,
            other,
            v1,
            second,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_renamed_between_the_scan_and_the_read_aborts_the_snapshot() {
        let r = raced("r1").await;
        assert_eq!(
            r.second.map(|_| ()),
            Err(EngineError::Io(io::ErrorKind::NotFound))
        );
        // nada publicado: a ponta continua sendo o v1
        let heads = r.rig.engine("pc").heads().await.unwrap();
        assert_eq!(heads.tips.len(), 1);
        assert_eq!(heads.tips[0].id, r.v1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_next_snapshot_after_the_abort_carries_the_renamed_folder_to_the_other_device() {
        let r = raced("r2").await;
        assert_eq!(
            r.second.map(|_| ()),
            Err(EngineError::Io(io::ErrorKind::NotFound))
        );
        // sem corrida, o ciclo seguinte já leva o nome novo, sem passo em que os arquivos somem
        let (v2, manifest, _, skipped) =
            created(r.eng.snapshot(&vault_only(&r.work), 3).await.unwrap());
        assert_eq!(
            file_paths(&manifest),
            ["keep.md", "r2_novo/x.md", "r2_novo/y.md"]
        );
        assert!(skipped.is_empty());
        r.rig
            .engine("laptop")
            .apply(Some(&r.v1), &v2, &vault_only(&r.other))
            .await
            .unwrap();
        assert_eq!(tree(&r.other), tree(&r.work));
        assert!(tree(&r.other).contains_key("r2_novo/x.md"));
    }

    #[tokio::test]
    async fn read_file_fails_when_the_folder_the_scan_listed_is_gone() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let mut skipped = Vec::new();
        let read = read_file(&seen_by_scan("sub/a.md"), &vault, &mut skipped).await;
        assert_eq!(
            read.map(|_| ()),
            Err(EngineError::Io(io::ErrorKind::NotFound))
        );
        assert!(skipped.is_empty());
    }

    /// A raiz da classe vale como pasta listada: sem ela, o arquivo solto nela não "sumiu".
    #[tokio::test]
    async fn read_file_fails_when_the_class_folder_itself_is_gone() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        fs::remove_dir(&vault).unwrap();
        let mut skipped = Vec::new();
        let read = read_file(&seen_by_scan("a.md"), &vault, &mut skipped).await;
        assert_eq!(
            read.map(|_| ()),
            Err(EngineError::Io(io::ErrorKind::NotFound))
        );
        assert!(skipped.is_empty());
    }

    /// Caracterização: só o arquivo sumiu, a pasta dele continua lá.
    #[tokio::test]
    async fn read_file_skips_a_file_removed_from_a_folder_that_is_still_there() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        fs::create_dir(vault.join("sub")).unwrap();
        let mut skipped = Vec::new();
        let data = read_file(&seen_by_scan("sub/a.md"), &vault, &mut skipped)
            .await
            .unwrap();
        assert!(data.is_none());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].reason, "file disappeared");
    }

    /// Controle: o mesmo filtro e o mesmo fluxo, sem renomeação registrada. Caracterização.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_same_scan_filter_without_the_rename_keeps_every_file() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        for path in ["keep.md", "r4/x.md", "r4/y.md"] {
            write(&vault, path, b"1");
        }
        let eng = rig
            .engine("pc")
            .with_scan_filter(Class::Vault, rename_on_trigger);
        created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        write(&vault, "keep.md", b"2");
        let (_, manifest, _, skipped) =
            created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());
        assert_eq!(file_paths(&manifest), ["keep.md", "r4/x.md", "r4/y.md"]);
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    // ---------- restore ----------

    async fn snapshot_tree(rig: &Rig, vault: &Path) -> ObjectId {
        created(
            rig.engine("pc")
                .snapshot(&vault_only(vault), 1)
                .await
                .unwrap(),
        )
        .0
    }

    /// O blob do arquivo `index` da ponta atual (para o `LaggedList` o fazer falhar).
    async fn blob_at(rig: &Rig, index: usize) -> ObjectId {
        let tip = rig.engine("pc").heads().await.unwrap().tips.remove(0);
        ObjectId {
            kind: ObjectKind::Blob,
            hash: tip.manifest.files[index].blob.0,
        }
    }

    /// O blob do primeiro arquivo da ponta atual.
    async fn first_blob(rig: &Rig) -> ObjectId {
        blob_at(rig, 0).await
    }

    fn sample_tree(vault: &Path) {
        write(vault, "vazio.md", b"");
        write(vault, "notas/ação.md", "olá, ação\n".as_bytes());
        write(vault, ".dotfile", b"oculto");
        write(vault, "a/b/c/fundo.md", b"fundo");
        let big: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        write(vault, "grande.bin", &big);
    }

    #[tokio::test]
    async fn restore_gives_back_every_byte() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        sample_tree(&vault);
        let id = snapshot_tree(&rig, &vault).await;

        let target = rig.tmp.path().join("restaurado");
        let restored = rig
            .engine("pc")
            .restore(&id, &vault_only(&target))
            .await
            .unwrap();
        assert_eq!(
            restored,
            Restored {
                files: 5,
                skipped: 0
            }
        );
        assert_eq!(tree(&target), tree(&vault));
    }

    #[tokio::test]
    async fn restore_into_an_existing_empty_folder_works() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let id = snapshot_tree(&rig, &vault).await;
        let target = rig.dir("vazia");
        rig.engine("pc")
            .restore(&id, &vault_only(&target))
            .await
            .unwrap();
        assert_eq!(tree(&target), tree(&vault));
    }

    #[tokio::test]
    async fn restore_of_an_older_version_gives_the_older_content() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"antigo");
        let eng = rig.engine("pc");
        let (first, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        write(&vault, "a.md", b"novo");
        write(&vault, "b.md", b"extra");
        created(eng.snapshot(&vault_only(&vault), 2).await.unwrap());

        let target = rig.tmp.path().join("v1");
        eng.restore(&first, &vault_only(&target)).await.unwrap();
        assert_eq!(
            tree(&target),
            BTreeMap::from([("a.md".to_string(), b"antigo".to_vec())])
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restored_files_are_0600_and_created_folders_0700() {
        use std::os::unix::fs::PermissionsExt;
        let rig = Rig::new();
        let secret = rig.dir("logins");
        write(&secret, "oauth/token.json", b"{\"t\":1}");
        let roots = Roots {
            secret: Some(secret),
            ..Roots::default()
        };
        let eng = rig.engine("pc");
        let (id, ..) = created(eng.snapshot(&roots, 1).await.unwrap());

        let target = rig.tmp.path().join("novos-logins");
        eng.restore(
            &id,
            &Roots {
                secret: Some(target.clone()),
                ..Roots::default()
            },
        )
        .await
        .unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&target), 0o700);
        assert_eq!(mode(&target.join("oauth")), 0o700);
        assert_eq!(mode(&target.join("oauth/token.json")), 0o600);
    }

    #[tokio::test]
    async fn a_non_empty_target_is_refused_and_nothing_is_written_anywhere() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let config = rig.dir("config");
        write(&vault, "a.md", b"1");
        write(&config, "config.toml", b"x");
        let both = Roots {
            vault: Some(vault.clone()),
            config: Some(config),
            secret: None,
        };
        let eng = rig.engine("pc");
        let (id, ..) = created(eng.snapshot(&both, 1).await.unwrap());

        let busy = rig.dir("ocupada");
        write(&busy, "dono.txt", b"nao mexa");
        let fresh = rig.tmp.path().join("nova-config");
        let roots = Roots {
            vault: Some(busy.clone()),
            config: Some(fresh.clone()),
            secret: None,
        };
        assert_eq!(
            eng.restore(&id, &roots).await,
            Err(EngineError::TargetNotEmpty)
        );
        assert_eq!(
            tree(&busy),
            BTreeMap::from([("dono.txt".to_string(), b"nao mexa".to_vec())])
        );
        assert!(!fresh.exists());
    }

    #[tokio::test]
    async fn a_tampered_blob_fails_the_restore_and_leaves_the_target_clean() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        write(&vault, "b.md", b"2");
        let id = snapshot_tree(&rig, &vault).await;
        let tip = rig.engine("pc").heads().await.unwrap().tips.remove(0);
        let last = &tip.manifest.files[1];
        let blob = ObjectId {
            kind: ObjectKind::Blob,
            hash: last.blob.0,
        };
        fs::write(rig.store_dir().join(blob.to_string()), b"lixo").unwrap();

        let fresh = rig.tmp.path().join("novo");
        assert_eq!(
            rig.engine("pc").restore(&id, &vault_only(&fresh)).await,
            Err(EngineError::Store(StoreError::Corrupt))
        );
        assert!(
            !fresh.exists(),
            "a pasta criada pela restauração é removida"
        );

        let empty = rig.dir("ja-existia-vazia");
        assert!(rig
            .engine("pc")
            .restore(&id, &vault_only(&empty))
            .await
            .is_err());
        assert_eq!(
            fs::read_dir(&empty).unwrap().count(),
            0,
            "e a que já existia volta vazia"
        );
    }

    /// P-45 (B): a restauração que falha desfaz as pastas que `create_root_dir` fez acima da
    /// raiz, mas uma pasta que já existia (mesmo vazia) fica.
    #[tokio::test]
    async fn a_failed_restore_removes_the_created_ancestors_and_keeps_the_existing_ones() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let id = snapshot_tree(&rig, &vault).await;
        let blob = first_blob(&rig).await;
        let lag = LaggedList::new(&rig.store);
        lag.fail_get(&blob);
        let base = rig.dir("base");
        let kept = base.join("ja");
        fs::create_dir(&kept).unwrap();
        let target = kept.join("novo/raiz");
        let eng = Engine::new(lag, keys(1), "pc").unwrap();
        assert_eq!(
            eng.restore(&id, &vault_only(&target)).await,
            Err(EngineError::Store(StoreError::Unavailable(
                std::io::ErrorKind::Other
            )))
        );
        assert!(kept.is_dir(), "pasta que já existia fica");
        assert!(!kept.join("novo").exists(), "ancestral criado sai");
        assert!(!target.exists());
    }

    /// P-45 (B): um ancestral criado e trocado por link antes do desfazer não leva o desfazer
    /// a remover a pasta do outro lado do link.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_restore_does_not_remove_an_ancestor_through_a_swapped_symlink() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let id = snapshot_tree(&rig, &vault).await;
        let blob = first_blob(&rig).await;
        let lag = LaggedList::new(&rig.store);
        lag.fail_get(&blob);
        let base = rig.dir("base");
        let outside = TempDir::new();
        fs::create_dir(outside.path().join("raiz")).unwrap();
        let novo = base.join("novo");
        let target = novo.join("raiz");
        let novo_real = base.join("novo-real");
        let novo_closure = novo.clone();
        let outside_closure = outside.path().to_path_buf();
        lag.on_failing_get(move || {
            fs::rename(&novo_closure, &novo_real).unwrap();
            std::os::unix::fs::symlink(&outside_closure, &novo_closure).unwrap();
        });
        let eng = Engine::new(lag, keys(1), "pc").unwrap();
        assert!(eng.restore(&id, &vault_only(&target)).await.is_err());
        assert!(fs::symlink_metadata(&novo)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::canonicalize(&novo).unwrap(),
            fs::canonicalize(outside.path()).unwrap()
        );
        assert!(
            outside.path().join("raiz").is_dir(),
            "o desfazer não pode seguir o link"
        );
    }

    /// P-45 (B): se `create_root_dir` falha depois de criar uma pasta do caminho, o desfazer
    /// ainda remove o que ele já tinha criado.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_restore_that_fails_while_creating_a_root_removes_the_folders_already_created() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let id = snapshot_tree(&rig, &vault).await;
        let base = rig.dir("base");
        let target = base.join("novo").join("x".repeat(300));
        let outcome = rig.engine("pc").restore(&id, &vault_only(&target)).await;
        assert!(
            matches!(
                &outcome,
                Err(EngineError::Io(e)) if *e == io::ErrorKind::InvalidFilename
            ),
            "{outcome:?}"
        );
        assert!(
            !base.join("novo").exists(),
            "a pasta criada antes da falha sai"
        );
    }

    /// C1 da revisão (P-45 (B)): se o ancestral criado é trocado por link depois de o primeiro
    /// arquivo ser gravado, o desfazer não apaga o arquivo homônimo do outro lado do link.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_restore_does_not_delete_files_outside_through_a_swapped_ancestor() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        write(&vault, "b.md", b"2");
        let id = snapshot_tree(&rig, &vault).await;
        let failing = blob_at(&rig, 1).await;
        let lag = LaggedList::new(&rig.store);
        lag.fail_get(&failing);
        let base = rig.dir("base");
        let outside = TempDir::new();
        fs::create_dir(outside.path().join("raiz")).unwrap();
        fs::write(outside.path().join("raiz/a.md"), b"da pessoa").unwrap();
        let novo = base.join("novo");
        let target = novo.join("raiz");
        let novo_real = base.join("novo-real");
        let (n, nr, o) = (
            novo.clone(),
            novo_real.clone(),
            outside.path().to_path_buf(),
        );
        lag.on_failing_get(move || {
            fs::rename(&n, &nr).unwrap();
            std::os::unix::fs::symlink(&o, &n).unwrap();
        });
        let eng = Engine::new(lag, keys(1), "pc").unwrap();
        assert!(eng.restore(&id, &vault_only(&target)).await.is_err());
        assert_eq!(
            fs::read(outside.path().join("raiz/a.md")).unwrap(),
            b"da pessoa",
            "o arquivo de fora não é da restauração"
        );
        assert!(
            !novo_real.join("raiz/a.md").exists(),
            "o arquivo gravado pela restauração some da pasta aberta"
        );
        assert!(fs::symlink_metadata(&novo)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    /// C1 da revisão: trocar o ancestral por link antes da gravação do segundo arquivo não
    /// redireciona a gravação para fora; ela vai para a raiz aberta e travada antes.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_restore_keeps_writing_into_the_opened_root_after_an_ancestor_is_swapped() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        write(&vault, "b.md", b"2");
        let id = snapshot_tree(&rig, &vault).await;
        let second = blob_at(&rig, 1).await;
        let lag = LaggedList::new(&rig.store);
        let base = rig.dir("base");
        let outside = TempDir::new();
        fs::create_dir(outside.path().join("raiz")).unwrap();
        fs::write(outside.path().join("raiz/fora.txt"), b"da pessoa").unwrap();
        let novo = base.join("novo");
        let target = novo.join("raiz");
        let novo_real = base.join("novo-real");
        let (n, nr, o) = (
            novo.clone(),
            novo_real.clone(),
            outside.path().to_path_buf(),
        );
        lag.on_get(&second, move || {
            fs::rename(&n, &nr).unwrap();
            std::os::unix::fs::symlink(&o, &n).unwrap();
        });
        let eng = Engine::new(lag, keys(1), "pc").unwrap();
        let outcome = eng.restore(&id, &vault_only(&target)).await;
        assert_eq!(
            outcome,
            Ok(Restored {
                files: 2,
                skipped: 0
            })
        );
        assert!(
            !outside.path().join("raiz/b.md").exists(),
            "gravou fora pelo link"
        );
        assert_eq!(
            fs::read(outside.path().join("raiz/fora.txt")).unwrap(),
            b"da pessoa"
        );
        assert_eq!(fs::read(novo_real.join("raiz/b.md")).unwrap(), b"2");
    }

    /// Duas classes: a primeira raiz (com ancestrais) e criada e a segunda falha no nome longo
    /// de `create_root_dir`; o desfazer tira as pastas das duas.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_restore_that_fails_creating_the_second_root_removes_the_created_folders() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let config = rig.dir("config");
        write(&vault, "a.md", b"1");
        write(&config, "config.toml", b"x");
        let both = Roots {
            vault: Some(vault.clone()),
            config: Some(config),
            secret: None,
        };
        let eng = rig.engine("pc");
        let (id, ..) = created(eng.snapshot(&both, 1).await.unwrap());
        let base = rig.dir("base");
        let roots = Roots {
            vault: Some(base.join("novo/vault")),
            config: Some(base.join("novo2").join("x".repeat(300))),
            secret: None,
        };
        // `Roots::enabled` põe Vault antes de Config: a 1ª raiz é criada antes da falha da 2ª.
        let outcome = eng.restore(&id, &roots).await;
        assert!(
            matches!(
                &outcome,
                Err(EngineError::Io(e)) if *e == io::ErrorKind::InvalidFilename
            ),
            "{outcome:?}"
        );
        assert_eq!(
            fs::read_dir(&base).unwrap().count(),
            0,
            "sobrou pasta criada nos caminhos da restauração"
        );
    }

    /// P-43: a restauração baixa blob por blob e pode levar minutos. Um arquivo que a pessoa
    /// criou na pasta depois da conferência de "vazia" não é dela para apagar quando falha.
    #[tokio::test]
    async fn a_failed_restore_never_deletes_a_file_the_user_created_in_the_target() {
        /// Envolve o `LaggedList` e anota, quando o blob que falha é pedido, se `watch`
        /// (`a/x.md`) já era um arquivo: a premissa de que havia o que desfazer.
        struct Probe {
            inner: LaggedList,
            failing: ObjectId,
            watch: PathBuf,
            seen: std::sync::Arc<Mutex<Option<bool>>>,
        }

        impl BlobStore for Probe {
            async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
                self.inner.put(id, bytes).await
            }
            async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
                if *id == self.failing {
                    let existed = fs::metadata(&self.watch).is_ok_and(|m| m.is_file());
                    *self.seen.lock().unwrap() = Some(existed);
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

        for existed in [false, true] {
            let rig = Rig::new();
            let vault = rig.dir("vault");
            write(&vault, "a/x.md", b"1");
            write(&vault, "b.md", b"2");
            let id = snapshot_tree(&rig, &vault).await;
            let tip = rig.engine("pc").heads().await.unwrap().tips.remove(0);
            let last = &tip.manifest.files[1];
            let lag = LaggedList::new(&rig.store);
            let failing = ObjectId {
                kind: ObjectKind::Blob,
                hash: last.blob.0,
            };
            lag.fail_get(&failing);

            let target = if existed {
                rig.dir("ja-existia-vazia")
            } else {
                rig.tmp.path().join("nova")
            };
            // o blob do primeiro arquivo é lido depois de a pasta existir: a pessoa cria um arquivo
            lag.drop_file_on_first_blob_get(&target.join("dono.txt"), b"nao mexa");
            let seen = std::sync::Arc::new(Mutex::new(None));
            let probe = Probe {
                inner: lag.clone(),
                failing,
                watch: target.join("a/x.md"),
                seen: std::sync::Arc::clone(&seen),
            };
            let eng = Engine::new(probe, keys(1), "pc").unwrap();

            assert!(eng.restore(&id, &vault_only(&target)).await.is_err());
            assert_eq!(
                *seen.lock().unwrap(),
                Some(true),
                "premissa: `a/x.md` já estava gravado quando o blob de `b.md` falhou, ou não há \
                 nada a desfazer (pasta que já existia: {existed})"
            );
            assert_eq!(
                tree(&target),
                BTreeMap::from([("dono.txt".to_string(), b"nao mexa".to_vec())]),
                "o arquivo da pessoa fica (pasta que já existia: {existed}) e o que a restauração \
                 gravou some"
            );
            // `tree` só lista arquivos: a pasta `a`, que a restauração criou para gravar `a/x.md`
            // antes de o blob de `b.md` falhar, também tem de ter sumido
            let entries: Vec<String> = fs::read_dir(&target)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            assert_eq!(
                entries,
                ["dono.txt"],
                "só o arquivo da pessoa fica na pasta (pasta que já existia: {existed})"
            );
            assert!(
                !target.join("a").exists(),
                "a pasta que a restauração criou some (pasta que já existia: {existed})"
            );
        }
    }

    /// P-60: o `fsync` da pasta roda depois de o arquivo estar no nome final (o do temporário
    /// roda antes do `link`).
    #[cfg(unix)]
    #[test]
    fn place_syncs_the_folder_after_the_file_has_its_final_name() {
        let dir = TempDir::new();
        let folder = Folder::open_beneath(dir.path(), Path::new("")).unwrap();
        let before = crate::dirfd::probe::syncs();
        let at_link = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = std::rc::Rc::clone(&at_link);
        let _hook = crate::dirfd::probe::install_link_hook(move |_| {
            seen.set(Some(crate::dirfd::probe::syncs()));
            None
        });

        let (steps, result) = place(dir.path(), &folder, &dir.path().join("a.md"), b"um");

        result.unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(
            at_link.get(),
            Some(before),
            "a pasta só sincroniza depois do link"
        );
        assert_eq!(crate::dirfd::probe::syncs() - before, 1);
    }

    /// P-60: um arquivo que a pessoa criou na pasta durante a restauração, com o nome de um que
    /// ia ser restaurado, fica como está; a restauração falha e desfaz o que ela mesma gravou.
    #[tokio::test]
    async fn a_restore_never_overwrites_a_file_created_while_it_downloads() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        write(&vault, "b.md", b"2");
        let id = snapshot_tree(&rig, &vault).await;
        let lag = LaggedList::new(&rig.store);
        let target = rig.dir("vazia");
        // aparece no 1º download, com o nome do 2º arquivo: `a.md` já terá sido gravado
        lag.drop_file_on_first_blob_get(&target.join("b.md"), b"da pessoa");
        let eng = Engine::new(lag, keys(1), "pc").unwrap();

        let result = eng.restore(&id, &vault_only(&target)).await;

        assert_eq!(
            tree(&target),
            BTreeMap::from([("b.md".to_string(), b"da pessoa".to_vec())]),
            "resultado: {result:?}"
        );
        assert_eq!(result.map(|_| ()), Err(EngineError::LocalChanges));
    }

    /// P-59: a restauração falha depois de a pessoa ter salvo por cima de um arquivo já
    /// restaurado: o desfazer deixa a edição onde está.
    #[tokio::test]
    async fn a_failed_restore_keeps_a_restored_file_the_person_edited() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        write(&vault, "b.md", b"2");
        write(&vault, "c.md", b"3");
        let id = snapshot_tree(&rig, &vault).await;
        let third = blob_at(&rig, 2).await;
        let lag = LaggedList::new(&rig.store);
        // `a.md` e `b.md` já foram gravados; só o `a.md` é editado
        lag.fail_get(&third);
        let target = rig.dir("vazia");
        let restored = target.join("a.md");
        lag.on_failing_get(move || {
            assert_eq!(fs::read(&restored).unwrap(), b"1");
            fs::write(&restored, b"da pessoa").unwrap();
        });
        let eng = Engine::new(lag, keys(1), "pc").unwrap();

        let result = eng.restore(&id, &vault_only(&target)).await;

        assert!(result.is_err(), "{result:?}");
        assert_eq!(
            tree(&target),
            BTreeMap::from([("a.md".to_string(), b"da pessoa".to_vec())])
        );
    }

    /// P-43: enquanto uma restauração roda, a raiz está travada; outra operação (aqui, a trava de
    /// um `apply`) recebe `Busy`, e nada é escrito.
    #[tokio::test]
    async fn a_restore_into_a_locked_root_is_busy_and_writes_nothing() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let id = snapshot_tree(&rig, &vault).await;
        let target = rig.dir("vazia");

        let held = lock_roots(std::slice::from_ref(&target)).unwrap();
        assert_eq!(
            rig.engine("pc").restore(&id, &vault_only(&target)).await,
            Err(EngineError::Busy)
        );
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        drop(held);
        rig.engine("pc")
            .restore(&id, &vault_only(&target))
            .await
            .unwrap();
        assert_eq!(tree(&target), tree(&vault));
    }

    #[tokio::test]
    async fn a_manifest_that_lies_about_size_or_sha256_is_an_integrity_error() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"conteudo");
        snapshot_tree(&rig, &vault).await;
        let bad_sha = put_forged(&rig, |m| m.files[0].sha256 = Hash32([9; 32])).await;
        let bad_size = put_forged(&rig, |m| m.files[0].size += 1).await;

        for id in [bad_sha, bad_size] {
            let fresh = rig.tmp.path().join("nova");
            assert_eq!(
                rig.engine("pc").restore(&id, &vault_only(&fresh)).await,
                Err(EngineError::Integrity)
            );
            assert!(!fresh.exists());
        }
    }

    #[tokio::test]
    async fn a_missing_blob_or_manifest_is_missing_object() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let id = snapshot_tree(&rig, &vault).await;
        let tip = rig.engine("pc").heads().await.unwrap().tips.remove(0);
        let blob = ObjectId {
            kind: ObjectKind::Blob,
            hash: tip.manifest.files[0].blob.0,
        };
        rig.store.delete(&blob).await.unwrap();

        let fresh = rig.tmp.path().join("novo");
        assert_eq!(
            rig.engine("pc").restore(&id, &vault_only(&fresh)).await,
            Err(EngineError::MissingObject)
        );
        assert!(!fresh.exists());
        let unknown = ObjectId::of(ObjectKind::Manifest, b"nunca existiu");
        assert_eq!(
            rig.engine("pc")
                .restore(&unknown, &vault_only(&fresh))
                .await,
            Err(EngineError::MissingObject)
        );
    }

    #[tokio::test]
    async fn the_wrong_epoch_or_the_wrong_key_cannot_restore() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let id = snapshot_tree(&rig, &vault).await;
        let fresh = rig.tmp.path().join("novo");

        let other_epoch = Engine::new(rig.store.clone(), keys(2), "pc").unwrap();
        assert_eq!(
            other_epoch.restore(&id, &vault_only(&fresh)).await,
            Err(EngineError::Object(Error::WrongKeyEpoch {
                found: 1,
                expected: 2
            }))
        );
        let other_key = Engine::new(
            rig.store.clone(),
            EpochKeys::derive(&VaultKey::from_bytes([4u8; 32]), 1),
            "pc",
        )
        .unwrap();
        assert_eq!(
            other_key.restore(&id, &vault_only(&fresh)).await,
            Err(EngineError::Object(Error::Decrypt))
        );
        assert!(!fresh.exists());
    }

    #[tokio::test]
    async fn a_forged_manifest_with_an_escaping_path_is_refused_and_nothing_escapes() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        snapshot_tree(&rig, &vault).await;
        // contorna `Manifest::to_vec`/`seal` (que validam): serializa e cifra direto
        let tip = rig.engine("pc").heads().await.unwrap().tips.remove(0);
        let mut m = tip.manifest.clone();
        m.counter += 1;
        m.files[0].path = "../escapou.md".to_string();
        let json = serde_json::to_vec(&m).unwrap();
        let sealed = seal(&keys(1), ObjectKind::Manifest, &json).unwrap();
        rig.store.put(&sealed.id, &sealed.bytes).await.unwrap();

        let target = rig.dir("destino");
        let result = rig
            .engine("pc")
            .restore(&sealed.id, &vault_only(&target))
            .await;
        assert!(
            matches!(result, Err(EngineError::Object(Error::InvalidPath(_)))),
            "{result:?}"
        );
        assert!(!rig.tmp.path().join("escapou.md").exists());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    }

    #[test]
    fn safe_join_accepts_normal_paths_and_stays_inside_the_root() {
        let root = Path::new("/tmp/raiz");
        for rel in ["a.md", "sub/dir/arquivo.md", ".oculto/x", "notas/ação.md"] {
            let joined = safe_join(root, rel).unwrap();
            assert!(joined.starts_with(root), "{rel}");
            assert_eq!(joined, root.join(rel));
        }
    }

    #[test]
    fn safe_join_refuses_anything_that_could_leave_the_root() {
        let root = Path::new("/tmp/raiz");
        for rel in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a/..",
            "a//b",
            "./a",
            "a/./b",
            "a\\b",
            "a\0b",
        ] {
            assert!(
                matches!(
                    safe_join(root, rel),
                    Err(EngineError::Object(Error::InvalidPath(_)))
                ),
                "{rel:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_class_without_a_target_is_not_restored() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let secret = rig.dir("logins");
        write(&vault, "nota.md", b"1");
        write(&secret, "token.json", b"{}");
        let both = Roots {
            vault: Some(vault),
            config: None,
            secret: Some(secret),
        };
        let eng = rig.engine("pc");
        let (id, ..) = created(eng.snapshot(&both, 1).await.unwrap());

        let only_vault = rig.tmp.path().join("so-vault");
        let never = rig.tmp.path().join("nunca-logins");
        let restored = eng.restore(&id, &vault_only(&only_vault)).await.unwrap();
        assert_eq!(
            restored,
            Restored {
                files: 1,
                skipped: 0
            }
        );
        assert_eq!(tree(&only_vault).keys().collect::<Vec<_>>(), ["nota.md"]);
        assert!(!never.exists());
    }

    /// O critério da Fase 1: perder a máquina e restaurar do zero em outra, só com o
    /// armazenamento copiado e a chave.
    #[tokio::test]
    async fn restore_from_zero_on_a_clean_machine() {
        let a = Rig::new();
        let vault = a.dir("vault");
        let config = a.dir("config");
        let secret = a.dir("logins");
        sample_tree(&vault);
        write(&config, "config.toml", b"modelo = \"x\"");
        write(&secret, "mcp/token.json", b"{\"t\":\"abc\"}");
        let roots = Roots {
            vault: Some(vault.clone()),
            config: Some(config.clone()),
            secret: Some(secret.clone()),
        };
        let (id, ..) = created(a.engine("maquina-a").snapshot(&roots, 1).await.unwrap());

        // máquina B: só a cópia do diretório do armazenamento e a chave
        let b = TempDir::new();
        copy_dir(&a.store_dir(), &b.path().join("store"));
        let store_b = Backend::Disk(DiskStore::open(b.path().join("store")).unwrap());
        let engine_b = Engine::new(store_b.clone(), keys(1), "maquina-b").unwrap();

        // a ponta aparece sem ninguém dizer o id
        let heads = engine_b.heads().await.unwrap();
        assert_eq!(heads.tips.iter().map(|t| t.id).collect::<Vec<_>>(), [id]);

        let targets = Roots {
            vault: Some(b.path().join("vault")),
            config: Some(b.path().join("config")),
            secret: Some(b.path().join("logins")),
        };
        let restored = engine_b.restore(&heads.tips[0].id, &targets).await.unwrap();
        assert_eq!(restored.files, 7);
        assert_eq!(tree(&b.path().join("vault")), tree(&vault));
        assert_eq!(tree(&b.path().join("config")), tree(&config));
        assert_eq!(tree(&b.path().join("logins")), tree(&secret));
        // tudo o que veio do armazenamento passou pela verificação de hash
        let manifest_id = heads.tips[0].id;
        assert!(verified_get(&store_b, &manifest_id)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn engine_errors_never_leak_paths_or_file_names() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "nome-secreto.md", b"1");
        let eng = rig.engine("pc");
        let (id, ..) = created(eng.snapshot(&vault_only(&vault), 1).await.unwrap());
        let busy = rig.dir("pasta-ocupada");
        write(&busy, "x", b"1");

        let errors = [
            eng.restore(&id, &vault_only(&busy)).await.unwrap_err(),
            eng.snapshot(&vault_only(&rig.tmp.path().join("sumiu-daqui")), 2)
                .await
                .unwrap_err(),
            EngineError::Diverged {
                tips: 2,
                rejected: 0,
            },
            EngineError::Integrity,
            EngineError::MissingObject,
            EngineError::ConflictCopyName,
            EngineError::LocalChanges,
            EngineError::ReservedName,
            EngineError::NoState,
            EngineError::OriginalKept,
            EngineError::UnsafeConflictsDir,
            EngineError::Rollback,
            EngineError::CorruptState,
            EngineError::NeedsNewKey { have: 1, found: 2 },
        ];
        for e in errors {
            let text = format!("{e} {e:?}");
            for forbidden in [
                "arca-test",
                "nome-secreto",
                "pasta-ocupada",
                "sumiu-daqui",
                "/tmp",
            ] {
                assert!(!text.contains(forbidden), "{forbidden} em {text}");
            }
        }
    }

    // ---------- filtro de entradas por classe (I-2, P-36) ----------

    /// O filtro do Warden para os logins, em miniatura: nome simples `*.json` e até 10 bytes.
    fn small_flat_json(entry: &FileEntry) -> bool {
        !entry.path.contains('/') && entry.path.ends_with(".json") && entry.size <= 10
    }

    /// Um manifest com a nota do Vault e, na classe `secret`, `ok.json` e duas entradas que o filtro recusa.
    async fn manifest_with_strays(rig: &Rig) -> ObjectId {
        let (vault, secret) = (rig.dir("src-vault"), rig.dir("src-secret"));
        write(&vault, "nota.md", b"N");
        write(&secret, "ok.json", b"{}");
        write(&secret, "x/y.json", b"{}");
        write(&secret, "y.bak", b"b");
        let roots = Roots {
            vault: Some(vault),
            secret: Some(secret),
            ..Roots::default()
        };
        created(rig.engine("origin").snapshot(&roots, 1).await.unwrap()).0
    }

    fn flat_json_name(rel: &str) -> bool {
        !rel.contains('/') && rel.ends_with(".json")
    }

    #[tokio::test]
    async fn snapshot_leaves_out_the_local_files_the_scan_filter_refuses() {
        let rig = Rig::new();
        let secret = rig.dir("src-secret");
        write(&secret, "ok.json", b"{}");
        write(&secret, "ok.json.bak", b"old-token");
        write(&secret, "x/y.json", b"{}");
        let engine = rig
            .engine("pc")
            .with_scan_filter(Class::Secret, flat_json_name);

        let (_, manifest, _, skipped) = created(
            engine
                .snapshot(&roots_of(Class::Secret, &secret), 1)
                .await
                .unwrap(),
        );

        assert_eq!(file_paths(&manifest), ["ok.json"]);
        let mut left_out: Vec<&str> = skipped.iter().map(|s| s.path.as_str()).collect();
        left_out.sort();
        assert_eq!(left_out, ["ok.json.bak", "x/y.json"]);
        assert_eq!(
            rig.count(ObjectKind::Blob).await,
            1,
            "só o ok.json vira blob: o conteúdo do .bak não chega ao armazenamento"
        );
    }

    #[tokio::test]
    async fn the_scan_filter_does_not_touch_other_classes() {
        let rig = Rig::new();
        let (vault, secret) = (rig.dir("src-vault"), rig.dir("src-secret"));
        write(&vault, "nota.txt", b"N");
        write(&secret, "ok.json", b"{}");
        let engine = rig
            .engine("pc")
            .with_scan_filter(Class::Secret, flat_json_name);
        let roots = Roots {
            vault: Some(vault),
            secret: Some(secret),
            ..Roots::default()
        };

        let (_, manifest, _, skipped) = created(engine.snapshot(&roots, 1).await.unwrap());

        assert_eq!(file_paths(&manifest), ["nota.txt", "ok.json"]);
        assert!(skipped.is_empty());
    }

    #[tokio::test]
    async fn apply_never_deletes_nor_overwrites_a_local_file_the_scan_filter_refuses() {
        let rig = Rig::new();
        let src = rig.dir("src-secret");
        write(&src, "ok.json", b"a");
        let origin = rig.engine("origin");
        let (v1, ..) = created(
            origin
                .snapshot(&roots_of(Class::Secret, &src), 1)
                .await
                .unwrap(),
        );
        write(&src, "ok.json", b"b");
        let (v2, ..) = created(
            origin
                .snapshot(&roots_of(Class::Secret, &src), 2)
                .await
                .unwrap(),
        );

        let dst = rig.dir("dst-secret");
        let roots = roots_of(Class::Secret, &dst);
        let pc = rig
            .engine("pc")
            .with_scan_filter(Class::Secret, flat_json_name);
        pc.apply(None, &v1, &roots).await.unwrap();
        write(&dst, "forgotten.json.bak", b"old-token");

        pc.apply(Some(&v1), &v2, &roots).await.unwrap();

        let files = tree(&dst);
        assert_eq!(files["ok.json"], b"b");
        assert_eq!(files["forgotten.json.bak"], b"old-token");
    }

    #[tokio::test]
    async fn apply_ignores_the_entries_the_filter_refuses_and_applies_the_rest() {
        let rig = Rig::new();
        let to = manifest_with_strays(&rig).await;
        let (vault, secret) = (rig.dir("dst-vault"), rig.dir("dst-secret"));
        let roots = Roots {
            vault: Some(vault.clone()),
            secret: Some(secret.clone()),
            ..Roots::default()
        };
        let engine = rig
            .engine("pc")
            .with_entry_filter(Class::Secret, small_flat_json);

        let applied = engine.apply(None, &to, &roots).await.unwrap();

        assert_eq!(applied.created, 2, "nota.md e ok.json");
        assert_eq!(
            tree(&secret).keys().collect::<Vec<_>>(),
            ["ok.json"],
            "nem x/y.json nem y.bak"
        );
        assert_eq!(
            tree(&vault).keys().collect::<Vec<_>>(),
            ["nota.md"],
            "o Vault não é barrado por uma entrada estranha de outra classe"
        );
    }

    #[tokio::test]
    async fn a_refused_new_version_neither_updates_nor_deletes_the_local_file() {
        let rig = Rig::new();
        let secret = rig.dir("src-secret");
        write(&secret, "login.json", b"ab");
        let eng = rig.engine("origin");
        let roots = roots_of(Class::Secret, &secret);
        let (v1, ..) = created(eng.snapshot(&roots, 1).await.unwrap());
        write(&secret, "login.json", b"0123456789ABCDEF"); // 16 bytes: o filtro recusa
        let (v2, ..) = created(eng.snapshot(&roots, 2).await.unwrap());

        let target = rig.dir("dst-secret");
        let target_roots = roots_of(Class::Secret, &target);
        rig.engine("pc")
            .apply(None, &v1, &target_roots)
            .await
            .unwrap();
        let before = tree(&target);

        let applied = rig
            .engine("pc")
            .with_entry_filter(Class::Secret, small_flat_json)
            .apply(Some(&v1), &v2, &target_roots)
            .await
            .unwrap();

        assert_eq!(applied.created + applied.updated + applied.removed, 0);
        assert_eq!(tree(&target), before, "o login local não mudou nem sumiu");
    }

    #[tokio::test]
    async fn the_next_snapshot_drops_the_refused_entries_from_the_lineage() {
        let rig = Rig::new();
        let to = manifest_with_strays(&rig).await;
        let (vault, secret) = (rig.dir("dst-vault"), rig.dir("dst-secret"));
        let roots = Roots {
            vault: Some(vault),
            secret: Some(secret),
            ..Roots::default()
        };
        let engine = rig
            .engine("pc")
            .with_entry_filter(Class::Secret, small_flat_json);
        engine.apply(None, &to, &roots).await.unwrap();

        let (_, manifest, ..) = created(engine.snapshot(&roots, 2).await.unwrap());

        assert_eq!(file_paths(&manifest), ["nota.md", "ok.json"]);
    }

    #[tokio::test]
    async fn restore_writes_only_the_entries_the_filter_accepts() {
        let rig = Rig::new();
        let to = manifest_with_strays(&rig).await;
        let (vault, secret) = (
            rig.tmp.path().join("r-vault"),
            rig.tmp.path().join("r-secret"),
        );
        let roots = Roots {
            vault: Some(vault.clone()),
            secret: Some(secret.clone()),
            ..Roots::default()
        };

        let restored = rig
            .engine("pc")
            .with_entry_filter(Class::Secret, small_flat_json)
            .restore(&to, &roots)
            .await
            .unwrap();

        assert_eq!(restored.files, 2);
        assert_eq!(tree(&secret).keys().collect::<Vec<_>>(), ["ok.json"]);
        assert_eq!(tree(&vault).keys().collect::<Vec<_>>(), ["nota.md"]);
    }

    #[tokio::test]
    async fn a_refused_entry_that_the_next_manifest_drops_is_not_removed_from_disk() {
        let rig = Rig::new();
        let secret = rig.dir("src-secret");
        write(&secret, "ok.json", b"{}");
        write(&secret, "y.bak", b"b");
        let eng = rig.engine("origin");
        let roots = roots_of(Class::Secret, &secret);
        let (v1, ..) = created(eng.snapshot(&roots, 1).await.unwrap());
        fs::remove_file(secret.join("y.bak")).unwrap();
        let (v2, ..) = created(eng.snapshot(&roots, 2).await.unwrap());

        // aqui `y.bak` é um arquivo da pessoa, que nunca foi aplicado pela arca
        let target = rig.dir("dst-secret");
        write(&target, "ok.json", b"{}");
        write(&target, "y.bak", b"da pessoa");

        let applied = rig
            .engine("pc")
            .with_entry_filter(Class::Secret, small_flat_json)
            .apply(Some(&v1), &v2, &roots_of(Class::Secret, &target))
            .await
            .unwrap();

        assert_eq!(applied.created + applied.updated + applied.removed, 0);
        assert_eq!(fs::read(target.join("y.bak")).unwrap(), b"da pessoa");
    }

    // ---- M-1: o perdedor é gravado antes do manifest de fusão ----

    /// Dois dispositivos editaram o mesmo `settings.toml` da classe `config`: `pa` (10) perde
    /// para `pb` (20). Devolve também as raízes ligadas e uma pasta de conflitos segura.
    async fn config_conflict() -> (Diverged, Roots, PathBuf) {
        let d = diverge_in(
            Class::Config,
            &[("settings.toml", b"base")],
            vec![
                ("pa", 10, vec![("settings.toml", b"from-a")]),
                ("pb", 20, vec![("settings.toml", b"from-b")]),
            ],
        )
        .await;
        let roots = roots_of(Class::Config, &d.rig.dir("cfg-vivo"));
        let safe = d.rig.tmp.path().join("conflitos");
        (d, roots, safe)
    }

    fn loser_copy(dir: &Path) -> PathBuf {
        dir.join(format!(
            "config/settings.toml.conflito-pa-{}",
            short_hex(b"from-a")
        ))
    }

    #[tokio::test]
    async fn merge_with_losers_saves_the_loser_and_the_merge_manifest() {
        let (d, roots, dir) = config_conflict().await;
        let eng = d.rig.engine("pc");
        let (outcome, saved) = eng.merge_with_losers(30, &dir, &roots).await.unwrap();
        assert!(matches!(
            outcome,
            MergeOutcome::Merged { tips_after: 1, .. }
        ));
        assert_eq!(
            saved,
            SavedLosers {
                saved: 1,
                already: 0
            }
        );
        assert_eq!(fs::read(loser_copy(&dir)).unwrap(), b"from-a");
        assert_eq!(eng.heads().await.unwrap().tips.len(), 1);
    }

    /// P-42b (a): ponta a ponta do `merge_with_losers` com um perdedor de nome legado (com
    /// caractere de formatação enganoso). A cópia sai com o nome limpo e aparece em `list`.
    #[tokio::test]
    async fn merge_with_losers_saves_a_legacy_spoofing_loser_under_the_clean_name() {
        let rig = Rig::new();
        let base_dir = rig.dir("cfg-base");
        write(&base_dir, "keep.toml", b"base");
        let (base_id, ..) = created(
            rig.engine("base")
                .snapshot(&roots_of(Class::Config, &base_dir), 1)
                .await
                .unwrap(),
        );
        let legacy = "app\u{200B}.toml";
        let clean = "app.toml";
        let data_a: &[u8] = b"from-a";
        let data_b: &[u8] = b"from-b";
        // os dois ramos saem da mesma base, antes de qualquer um ser absorvido
        let pa = forked(&rig);
        let pb = forked(&rig);
        for (other, device, at, data) in [(&pa, "pa", 10u64, data_a), (&pb, "pb", 20u64, data_b)] {
            let entry = stored_loser(other, Class::Config, legacy, data).await;
            let forged = put_forged_raw(other, |m| {
                m.device = device.to_string();
                m.created_at = at;
                m.files.push(entry.clone());
                m.files
                    .sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));
            })
            .await;
            assert_ne!(forged, base_id);
        }
        absorb(&rig, &pa);
        absorb(&rig, &pb);
        // premissa: as duas pontas divergentes estão no armazenamento principal
        let eng = rig.engine("pc");
        let heads = eng.heads().await.unwrap();
        assert_eq!(heads.tips.len(), 2);

        let roots = roots_of(Class::Config, &rig.dir("cfg-vivo"));
        let dir = rig.tmp.path().join("conflitos");
        let (outcome, saved) = eng.merge_with_losers(30, &dir, &roots).await.unwrap();
        assert!(matches!(
            outcome,
            MergeOutcome::Merged { tips_after: 1, .. }
        ));
        assert_eq!(
            saved,
            SavedLosers {
                saved: 1,
                already: 0
            }
        );

        // `pa` tem `created_at` menor e perde: a cópia do perdedor sai com o nome limpo
        let copy = dir.join(format!("config/{clean}.conflito-pa-{}", short_hex(data_a)));
        assert_eq!(fs::read(&copy).unwrap(), data_a);
        let on_disk = tree(&dir);
        assert_eq!(on_disk.len(), 1);
        assert!(
            on_disk.keys().all(|k| !k.contains('\u{200B}')),
            "{on_disk:?}"
        );

        // `list` enxerga a cópia com o nome limpo (sem o caractere de formatação)
        let listed = eng.list_conflict_losers(&dir, &roots).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].path, clean);
        assert_eq!(listed[0].class, Class::Config);
        assert_eq!(eng.heads().await.unwrap().tips.len(), 1);
    }

    #[tokio::test]
    async fn an_unsafe_conflicts_dir_stops_the_merge_before_the_manifest_is_stored() {
        let (d, roots, _) = config_conflict().await;
        let inside_a_live_root = d.rig.tmp.path().join("cfg-vivo/conflitos");
        let eng = d.rig.engine("pc");
        let err = eng
            .merge_with_losers(30, &inside_a_live_root, &roots)
            .await
            .unwrap_err();
        assert!(matches!(err, EngineError::UnsafeConflictsDir));
        // nada foi gravado: as duas pontas seguem lá e a fusão pode ser refeita
        assert_eq!(eng.heads().await.unwrap().tips.len(), 2);
        assert!(!loser_copy(&inside_a_live_root).exists());
    }

    #[tokio::test]
    async fn after_a_refused_merge_the_next_one_still_sees_the_conflict() {
        let (d, roots, dir) = config_conflict().await;
        let eng = d.rig.engine("pc");
        let inside_a_live_root = d.rig.tmp.path().join("cfg-vivo/conflitos");
        eng.merge_with_losers(30, &inside_a_live_root, &roots)
            .await
            .unwrap_err();

        let (outcome, saved) = eng.merge_with_losers(31, &dir, &roots).await.unwrap();
        assert!(matches!(
            outcome,
            MergeOutcome::Merged { tips_after: 1, .. }
        ));
        assert_eq!(saved.saved, 1);
        assert_eq!(fs::read(loser_copy(&dir)).unwrap(), b"from-a");
        assert_eq!(eng.heads().await.unwrap().tips.len(), 1);
    }

    #[tokio::test]
    async fn a_loser_already_saved_before_a_crash_is_not_duplicated() {
        let (d, roots, dir) = config_conflict().await;
        let eng = d.rig.engine("pc");
        // a queda aconteceu depois do save e antes do manifest: a cópia já está lá
        let copy = loser_copy(&dir);
        fs::create_dir_all(copy.parent().unwrap()).unwrap();
        fs::write(&copy, b"from-a").unwrap();

        let (outcome, saved) = eng.merge_with_losers(30, &dir, &roots).await.unwrap();
        assert!(matches!(outcome, MergeOutcome::Merged { .. }));
        assert_eq!(
            saved,
            SavedLosers {
                saved: 0,
                already: 1
            }
        );
        assert_eq!(fs::read(&copy).unwrap(), b"from-a");
    }

    #[tokio::test]
    async fn a_vault_conflict_has_nothing_to_save_and_merges_as_before() {
        let d = diverge(
            &[("a.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"from-a")]),
                ("pb", 20, vec![("a.md", b"from-b")]),
            ],
        )
        .await;
        let roots = vault_only(&d.rig.dir("vault-vivo"));
        let dir = d.rig.tmp.path().join("conflitos");
        let (outcome, saved) = d
            .rig
            .engine("pc")
            .merge_with_losers(30, &dir, &roots)
            .await
            .unwrap();
        let MergeOutcome::Merged { conflicts, .. } = outcome else {
            panic!("esperava Merged");
        };
        assert_eq!(conflicts.len(), 1);
        assert_eq!(
            saved,
            SavedLosers {
                saved: 0,
                already: 0
            }
        );
        assert!(!dir.exists());
    }

    // ---- P-37 (2): classe sem raiz não tem cópia do perdedor ----

    /// Um dispositivo que não liga `secret` (sem aceite dos logins) não grava o segredo em
    /// texto claro, nem cria `dir`.
    #[tokio::test]
    async fn a_secret_loser_is_not_saved_without_a_secret_root() {
        let rig = Rig::new();
        let roots = roots_of(Class::Config, &rig.dir("cfg-vivo"));
        let dir = rig.tmp.path().join("conflitos");
        let loser = stored_loser(&rig, Class::Secret, "oauth/slack.json", b"{token-b}").await;
        let saved = rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(
                    Class::Secret,
                    "oauth/slack.json",
                    "pb",
                    Some(loser),
                )],
                &dir,
                &roots,
            )
            .await
            .unwrap();
        assert_eq!(
            saved,
            SavedLosers {
                saved: 0,
                already: 0
            }
        );
        assert!(!dir.exists());
    }

    /// No mesmo lote, o perdedor da classe ligada é gravado e o da classe sem raiz não.
    #[tokio::test]
    async fn only_the_loser_of_a_class_with_a_root_is_saved() {
        let rig = Rig::new();
        let roots = roots_of(Class::Config, &rig.dir("cfg-vivo"));
        let dir = rig.tmp.path().join("conflitos");
        let a = stored_loser(&rig, Class::Config, "settings.toml", b"perdedor A").await;
        let b = stored_loser(&rig, Class::Secret, "oauth/slack.json", b"{token-b}").await;
        let saved = rig
            .engine("pc")
            .save_conflict_losers(
                &[
                    conflict(Class::Config, "settings.toml", "pa", Some(a)),
                    conflict(Class::Secret, "oauth/slack.json", "pb", Some(b)),
                ],
                &dir,
                &roots,
            )
            .await
            .unwrap();
        assert_eq!(
            saved,
            SavedLosers {
                saved: 1,
                already: 0
            }
        );
        let name_a = format!(
            "config/settings.toml.conflito-pa-{}",
            short_hex(b"perdedor A")
        );
        assert_eq!(fs::read(dir.join(name_a)).unwrap(), b"perdedor A");
        assert!(!dir.join("secret").exists());
    }

    /// Quem funde um conflito `secret` sem raiz `secret` funde, mas não guarda o perdedor.
    #[tokio::test]
    async fn merging_a_secret_conflict_without_a_secret_root_saves_no_copy() {
        let d = diverge_in(
            Class::Secret,
            &[("oauth/slack.json", b"base")],
            vec![
                ("pa", 10, vec![("oauth/slack.json", b"from-a")]),
                ("pb", 20, vec![("oauth/slack.json", b"from-b")]),
            ],
        )
        .await;
        let roots = roots_of(Class::Config, &d.rig.dir("cfg-vivo"));
        let dir = d.rig.tmp.path().join("conflitos");
        let eng = d.rig.engine("pc");
        let (outcome, saved) = eng.merge_with_losers(30, &dir, &roots).await.unwrap();
        assert!(matches!(
            outcome,
            MergeOutcome::Merged { tips_after: 1, .. }
        ));
        assert_eq!(
            saved,
            SavedLosers {
                saved: 0,
                already: 0
            }
        );
        assert!(!dir.exists());
    }

    /// Sem nada a gravar, `dir` nem é conferido: o filtro de raiz vem antes de tudo (antes de
    /// decifrar o perdedor e de checar a pasta).
    #[tokio::test]
    async fn without_a_root_the_loser_is_dropped_before_the_conflicts_dir_is_checked() {
        let rig = Rig::new();
        let roots = roots_of(Class::Config, &rig.dir("cfg-vivo"));
        let inside_a_live_root = rig.tmp.path().join("cfg-vivo/conflitos");
        let loser = stored_loser(&rig, Class::Secret, "x.json", b"segredo").await;
        let saved = rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "x.json", "pa", Some(loser))],
                &inside_a_live_root,
                &roots,
            )
            .await
            .unwrap();
        assert_eq!(
            saved,
            SavedLosers {
                saved: 0,
                already: 0
            }
        );
        assert!(!inside_a_live_root.exists());
    }

    // ---- P-30 (1): o perdedor nunca sobrescreve o que apareceu no destino ----

    /// Quantos temporários `.tmp-*` sobraram em `dir`.
    fn leftover_temps(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".tmp-")
            })
            .count()
    }

    /// P-41 (mesma classe, menores): a subpasta do `path` vira link entre a decisão do lote e a
    /// gravação; o `write_loser` por caminho seguia o link e gravava o segredo fora de `dir`.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_parent_swapped_for_a_link_before_writing_the_loser_is_refused() {
        let rig = Rig::new();
        let roots = roots_of(Class::Secret, &rig.dir("logins-vivo"));
        let dir = rig.tmp.path().join("conflitos");
        create_private_dir(&dir.join("secret/oauth")).unwrap();
        let outside = rig.dir("outro-lugar");
        let loser = stored_loser(&rig, Class::Secret, "oauth/x.json", b"segredo").await;
        let (hook_dir, hook_outside) = (dir.clone(), outside.clone());
        let _hook = install_conflicts_write_hook(move |d| {
            if d == hook_dir {
                let oauth = hook_dir.join("secret/oauth");
                fs::remove_dir(&oauth).unwrap();
                std::os::unix::fs::symlink(&hook_outside, &oauth).unwrap();
            }
        });
        let result = rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "oauth/x.json", "pa", Some(loser))],
                &dir,
                &roots,
            )
            .await;
        assert_eq!(result, Err(EngineError::UnsafeConflictsDir));
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    /// P-41: a pasta do `path` que `create_child` vê sumir e reaparecer como link entre o
    /// `open_child` e o `mkdirat` (`EXIST` -> `open_subfolder` -> `NotAFolder`) vira
    /// `UnsafeConflictsDir`, sem gravar nada pelo link.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_parent_recreated_as_a_link_by_create_child_is_refused() {
        let rig = Rig::new();
        let roots = roots_of(Class::Secret, &rig.dir("logins-vivo"));
        let dir = rig.tmp.path().join("conflitos");
        create_private_dir(&dir.join("secret")).unwrap();
        let outside = rig.dir("outro-lugar");
        let loser = stored_loser(&rig, Class::Secret, "nova_corrida/x.json", b"segredo").await;
        let (hook_dir, hook_outside) = (dir.clone(), outside.clone());
        let _hook = crate::dirfd::probe::install_create_child_hook(move |name| {
            if name == OsStr::new("nova_corrida") {
                std::os::unix::fs::symlink(&hook_outside, hook_dir.join("secret/nova_corrida"))
                    .unwrap();
            }
        });
        let result = rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(
                    Class::Secret,
                    "nova_corrida/x.json",
                    "pa",
                    Some(loser),
                )],
                &dir,
                &roots,
            )
            .await;
        assert_eq!(result, Err(EngineError::UnsafeConflictsDir));
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    /// P-41: pasta criada por outro processo na janela entre o `open_child` e o `mkdirat` do
    /// `create_child` também é conferida: gravável por grupo ou por outros é recusada.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_appears_while_creating_the_loser_parent_is_checked() {
        use std::os::unix::fs::PermissionsExt;
        // o gancho é global: o nome da subpasta é só deste teste
        for mode in [0o702, 0o720] {
            let tmp = TempDir::new();
            let dir = tmp.path().join("conflitos");
            create_private_dir(&dir.join("secret")).unwrap();
            let root = Folder::open_beneath(&dir, Path::new("")).unwrap();
            let raced = dir.join("secret/janela_alheia");
            let _hook = crate::dirfd::probe::install_create_child_hook(move |name| {
                if name == OsStr::new("janela_alheia") {
                    create_private_dir(&raced).unwrap();
                    fs::set_permissions(&raced, fs::Permissions::from_mode(mode)).unwrap();
                }
            });
            let result = open_loser_parent(&root, "secret/janela_alheia/x.json", true);
            assert!(
                matches!(result, Err(EngineError::UnsafeConflictsDir)),
                "mode={mode:o}"
            );
        }
    }

    /// P-41: `dir` criado gravável por outros por outro processo, depois da decisão do lote, é
    /// recusado quando é aberto para gravar.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_conflicts_dir_that_appears_writable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let rig = Rig::new();
        let roots = roots_of(Class::Secret, &rig.dir("logins-vivo"));
        let dir = rig.tmp.path().join("conflitos");
        let loser = stored_loser(&rig, Class::Secret, "oauth/x.json", b"segredo").await;
        let hook_dir = dir.clone();
        let _hook = install_conflicts_write_hook(move |d| {
            if d == hook_dir {
                create_private_dir(&hook_dir).unwrap();
                fs::set_permissions(&hook_dir, fs::Permissions::from_mode(0o777)).unwrap();
            }
        });
        let result = rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Secret, "oauth/x.json", "pa", Some(loser))],
                &dir,
                &roots,
            )
            .await;
        assert_eq!(result, Err(EngineError::UnsafeConflictsDir));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }

    /// P-41: pasta do `path` que aparece entre a decisão do lote e a gravação é conferida do
    /// mesmo jeito que uma já existente: gravável por grupo/outros ou link vira
    /// `UnsafeConflictsDir`, sem gravar fora nem dentro da pasta alheia.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_parent_created_by_another_process_before_writing_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        for link in [false, true] {
            let rig = Rig::new();
            let roots = roots_of(Class::Secret, &rig.dir("logins-vivo"));
            let dir = rig.tmp.path().join("conflitos");
            create_private_dir(&dir.join("secret")).unwrap();
            let outside = rig.dir("outro-lugar");
            let loser = stored_loser(&rig, Class::Secret, "oauth/x.json", b"segredo").await;
            let (hook_dir, hook_outside) = (dir.clone(), outside.clone());
            let _hook = install_conflicts_write_hook(move |d| {
                if d == hook_dir {
                    let oauth = hook_dir.join("secret/oauth");
                    if link {
                        std::os::unix::fs::symlink(&hook_outside, &oauth).unwrap();
                    } else {
                        create_private_dir(&oauth).unwrap();
                        fs::set_permissions(&oauth, fs::Permissions::from_mode(0o777)).unwrap();
                    }
                }
            });
            let result = rig
                .engine("pc")
                .save_conflict_losers(
                    &[conflict(Class::Secret, "oauth/x.json", "pa", Some(loser))],
                    &dir,
                    &roots,
                )
                .await;
            assert_eq!(result, Err(EngineError::UnsafeConflictsDir), "link={link}");
            assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "link={link}");
            if !link {
                let inside = fs::read_dir(dir.join("secret/oauth")).unwrap().count();
                assert_eq!(inside, 0);
            }
        }
    }

    /// P-41: subpasta interna do `path` gravável por grupo/outros é recusada antes de gravar
    /// (como o `needs_write` antigo fazia ao descer as pastas por caminho).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_nested_conflicts_folder_writable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let rig = Rig::new();
        let roots = roots_of(Class::Config, &rig.dir("cfg-vivo"));
        let dir = rig.tmp.path().join("conflitos");
        create_private_dir(&dir.join("config/app")).unwrap();
        fs::set_permissions(dir.join("config/app"), fs::Permissions::from_mode(0o770)).unwrap();
        let loser = stored_loser(&rig, Class::Config, "app/x.toml", b"perdedor").await;
        let result = rig
            .engine("pc")
            .save_conflict_losers(
                &[conflict(Class::Config, "app/x.toml", "pa", Some(loser))],
                &dir,
                &roots,
            )
            .await;
        assert_eq!(result, Err(EngineError::UnsafeConflictsDir));
        assert_eq!(fs::read_dir(dir.join("config/app")).unwrap().count(), 0);
    }

    /// Um arquivo criado no destino depois de `needs_write_in` (a cópia que a pessoa editou, ou
    /// outro processo) fica como está: gravar o perdedor não o substitui.
    #[test]
    fn a_loser_never_overwrites_a_file_that_appeared_after_the_check() {
        let tmp = TempDir::new();
        let dest = tmp
            .path()
            .join("conflitos/secret/oauth/slack.json.conflito-pb-0011223344556677");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"da pessoa").unwrap();
        let parent = Folder::open_beneath(dest.parent().unwrap(), Path::new("")).unwrap();
        let name = dest.file_name().unwrap().to_str().unwrap();

        let _ = write_loser_in(&parent, name, b"perdedor");

        assert_eq!(fs::read(&dest).unwrap(), b"da pessoa");
        assert_eq!(leftover_temps(dest.parent().unwrap()), 0);
    }

    /// Destino livre: o perdedor é gravado e nenhum temporário sobra.
    #[test]
    fn a_loser_is_written_when_the_destination_is_free() {
        let tmp = TempDir::new();
        let dest = tmp
            .path()
            .join("conflitos/secret/oauth/slack.json.conflito-pb-0011223344556677");

        create_private_dir(dest.parent().unwrap()).unwrap();
        let parent = Folder::open_beneath(dest.parent().unwrap(), Path::new("")).unwrap();
        let name = dest.file_name().unwrap().to_str().unwrap();
        write_loser_in(&parent, name, b"perdedor").unwrap();

        assert_eq!(fs::read(&dest).unwrap(), b"perdedor");
        assert_eq!(leftover_temps(dest.parent().unwrap()), 0);
    }

    #[tokio::test]
    async fn plain_merge_still_works_without_a_conflicts_dir() {
        let (d, _, _) = config_conflict().await;
        let eng = d.rig.engine("pc");
        let MergeOutcome::Merged { conflicts, .. } = eng.merge(30).await.unwrap() else {
            panic!("esperava Merged");
        };
        assert_eq!(conflicts.len(), 1);
        assert_eq!(eng.heads().await.unwrap().tips.len(), 1);
    }

    // ---- M-1 (b): quem perdeu sem fazer o merge deriva o perdedor do manifest de fusão ----

    /// `pc` funde o conflito de `config` (`pa` perde) e devolve o id da fusão.
    async fn merged_by_another_device() -> (Diverged, Roots, PathBuf, ObjectId) {
        let (d, roots, dir) = config_conflict().await;
        let MergeOutcome::Merged { id, .. } = d.rig.engine("pc").merge(30).await.unwrap() else {
            panic!("esperava Merged");
        };
        (d, roots, dir, id)
    }

    #[tokio::test]
    async fn the_device_that_lost_without_merging_gets_the_conflict_from_the_merge_manifest() {
        let (d, _, _, merged) = merged_by_another_device().await;
        // `pa` está em tips[0] (created_at 10) e perdeu para `pb`
        let found = d
            .rig
            .engine("pa")
            .conflicts_between(Some(&d.tips[0]), &merged)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, "settings.toml");
        assert_eq!(found[0].loser_device, "pa");
        assert_eq!(found[0].loser.as_ref().unwrap().sha256, sha(b"from-a"));
    }

    #[tokio::test]
    async fn the_derived_loser_is_saved_once_and_matches_what_the_merging_device_saves() {
        let (d, roots, dir, merged) = merged_by_another_device().await;
        let eng = d.rig.engine("pa");
        let found = eng
            .conflicts_between(Some(&d.tips[0]), &merged)
            .await
            .unwrap();
        let first = eng
            .save_conflict_losers(&found, &dir, &roots)
            .await
            .unwrap();
        assert_eq!(
            first,
            SavedLosers {
                saved: 1,
                already: 0
            }
        );
        assert_eq!(fs::read(loser_copy(&dir)).unwrap(), b"from-a");
        let again = eng
            .save_conflict_losers(&found, &dir, &roots)
            .await
            .unwrap();
        assert_eq!(
            again,
            SavedLosers {
                saved: 0,
                already: 1
            }
        );
    }

    #[tokio::test]
    async fn a_merge_the_folder_already_reflects_has_nothing_to_derive() {
        let (d, _, _, merged) = merged_by_another_device().await;
        let found = d
            .rig
            .engine("pa")
            .conflicts_between(Some(&merged), &merged)
            .await
            .unwrap();
        assert!(found.is_empty());
    }

    #[tokio::test]
    async fn a_vault_conflict_derives_but_has_nothing_to_save() {
        let d = diverge(
            &[("a.md", b"1")],
            vec![
                ("pa", 10, vec![("a.md", b"from-a")]),
                ("pb", 20, vec![("a.md", b"from-b")]),
            ],
        )
        .await;
        let MergeOutcome::Merged { id, .. } = d.rig.engine("pc").merge(30).await.unwrap() else {
            panic!("esperava Merged");
        };
        let eng = d.rig.engine("pa");
        let found = eng.conflicts_between(Some(&d.tips[0]), &id).await.unwrap();
        assert_eq!(found.len(), 1);
        let dir = d.rig.tmp.path().join("conflitos");
        let saved = eng
            .save_conflict_losers(&found, &dir, &vault_only(&d.rig.dir("vault-vivo")))
            .await
            .unwrap();
        assert_eq!(
            saved,
            SavedLosers {
                saved: 0,
                already: 0
            }
        );
    }

    #[tokio::test]
    async fn a_merge_whose_parent_is_missing_is_skipped_without_error() {
        let (d, _, _, merged) = merged_by_another_device().await;
        d.rig.store.delete(&d.tips[0]).await.unwrap();
        let found = d
            .rig
            .engine("pa")
            .conflicts_between(None, &merged)
            .await
            .unwrap();
        assert!(found.is_empty());
    }

    // ---------- piso: o snapshot não esvazia uma classe sem autorização ----------

    /// Ponta com `files` em `class` (pasta `src`), vinda do dispositivo `pc`.
    async fn tip_with(rig: &Rig, class: Class, files: &[&str]) -> (PathBuf, Engine<Backend>) {
        let folder = rig.dir("pasta");
        for name in files {
            write(&folder, name, name.as_bytes());
        }
        let engine = rig.engine("pc");
        created(engine.snapshot(&roots_of(class, &folder), 1).await.unwrap());
        (folder, engine)
    }

    fn empty_the_folder(folder: &Path) {
        for entry in fs::read_dir(folder).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
    }

    #[tokio::test]
    async fn a_class_recreated_empty_is_refused_and_nothing_is_written() {
        let rig = Rig::new();
        let (folder, engine) = tip_with(&rig, Class::Secret, &["a.json", "b.json"]).await;
        empty_the_folder(&folder);

        assert_eq!(
            engine.snapshot(&roots_of(Class::Secret, &folder), 2).await,
            Err(EngineError::ClassEmptied {
                class: Class::Secret,
                had: 2
            })
        );
        assert_eq!(rig.count(ObjectKind::Manifest).await, 1);
    }

    #[tokio::test]
    async fn the_same_class_can_be_emptied_when_the_consumer_allows_it() {
        let rig = Rig::new();
        let (folder, engine) = tip_with(&rig, Class::Secret, &["a.json", "b.json"]).await;
        empty_the_folder(&folder);

        let (_, manifest, _, _) = created(
            engine
                .snapshot_allowing_empty(&roots_of(Class::Secret, &folder), 2, &[Class::Secret])
                .await
                .unwrap(),
        );
        assert!(file_paths(&manifest).is_empty());
    }

    #[tokio::test]
    async fn removing_only_some_of_the_files_is_not_blocked() {
        let rig = Rig::new();
        let (folder, engine) = tip_with(&rig, Class::Secret, &["a.json", "b.json", "c.json"]).await;
        fs::remove_file(folder.join("a.json")).unwrap();
        fs::remove_file(folder.join("b.json")).unwrap();

        let (_, manifest, _, _) = created(
            engine
                .snapshot(&roots_of(Class::Secret, &folder), 2)
                .await
                .unwrap(),
        );
        assert_eq!(file_paths(&manifest), ["c.json"]);
    }

    #[tokio::test]
    async fn a_class_that_was_already_empty_stays_empty_without_error() {
        let rig = Rig::new();
        let (folder, engine) = tip_with(&rig, Class::Secret, &[]).await;

        assert!(matches!(
            engine.snapshot(&roots_of(Class::Secret, &folder), 2).await,
            Ok(Snapshot::Unchanged { .. })
        ));
    }

    #[tokio::test]
    async fn the_first_snapshot_of_an_empty_folder_is_allowed() {
        let rig = Rig::new();
        let folder = rig.dir("pasta");
        let (_, manifest, _, _) = created(
            rig.engine("pc")
                .snapshot(&roots_of(Class::Secret, &folder), 1)
                .await
                .unwrap(),
        );
        assert!(file_paths(&manifest).is_empty());
    }

    #[tokio::test]
    async fn a_folder_left_with_only_files_the_scan_filter_refuses_counts_as_emptied() {
        let rig = Rig::new();
        let (folder, engine) = tip_with(&rig, Class::Secret, &["a.json"]).await;
        let engine = engine.with_scan_filter(Class::Secret, flat_json_name);
        fs::remove_file(folder.join("a.json")).unwrap();
        write(&folder, "a.json.bak", b"old-token");

        assert_eq!(
            engine.snapshot(&roots_of(Class::Secret, &folder), 2).await,
            Err(EngineError::ClassEmptied {
                class: Class::Secret,
                had: 1
            })
        );
    }

    #[tokio::test]
    async fn allowing_one_class_does_not_allow_another() {
        let rig = Rig::new();
        let (config, secret) = (rig.dir("cfg"), rig.dir("sec"));
        write(&config, "c.toml", b"c");
        write(&secret, "s.json", b"s");
        let roots = Roots {
            config: Some(config.clone()),
            secret: Some(secret.clone()),
            ..Roots::default()
        };
        let engine = rig.engine("pc");
        created(engine.snapshot(&roots, 1).await.unwrap());
        fs::remove_file(secret.join("s.json")).unwrap();

        assert_eq!(
            engine
                .snapshot_allowing_empty(&roots, 2, &[Class::Config])
                .await,
            Err(EngineError::ClassEmptied {
                class: Class::Secret,
                had: 1
            })
        );
    }

    /// Um outro dispositivo publicou `files` na classe `secret` (sem filtro); devolve a pasta, vazia, de um segundo
    /// dispositivo no mesmo armazenamento, que tem o filtro de entradas `small_flat_json`.
    async fn tip_from_a_peer_with_secret(rig: &Rig, files: &[&str]) -> (PathBuf, Engine<Backend>) {
        let theirs = rig.dir("src-secret");
        for name in files {
            write(&theirs, name, b"{}");
        }
        created(
            rig.engine("peer")
                .snapshot(&roots_of(Class::Secret, &theirs), 1)
                .await
                .unwrap(),
        );
        let mine = rig.dir("my-secret");
        let engine = rig
            .engine("pc")
            .with_entry_filter(Class::Secret, small_flat_json);
        (mine, engine)
    }

    #[tokio::test]
    async fn entries_the_entry_filter_refuses_do_not_count_as_a_class_that_had_entries() {
        // o dispositivo nunca aplicaria `y.bak`: a pasta vazia dele não é "esvaziei a classe"
        let rig = Rig::new();
        let (mine, engine) = tip_from_a_peer_with_secret(&rig, &["y.bak"]).await;

        let (_, manifest, _, _) = created(
            engine
                .snapshot(&roots_of(Class::Secret, &mine), 2)
                .await
                .unwrap(),
        );
        assert!(file_paths(&manifest).is_empty());
    }

    #[tokio::test]
    async fn an_entry_the_filter_accepts_still_counts_when_the_class_is_emptied() {
        let rig = Rig::new();
        let (mine, engine) = tip_from_a_peer_with_secret(&rig, &["ok.json", "y.bak"]).await;

        assert_eq!(
            engine.snapshot(&roots_of(Class::Secret, &mine), 2).await,
            Err(EngineError::ClassEmptied {
                class: Class::Secret,
                had: 1
            })
        );
    }

    #[tokio::test]
    async fn a_disabled_class_is_carried_and_never_counts_as_emptied() {
        let rig = Rig::new();
        let (vault, secret) = (rig.dir("vault"), rig.dir("sec"));
        write(&vault, "v.md", b"v");
        write(&secret, "s.json", b"s");
        let both = Roots {
            vault: Some(vault.clone()),
            secret: Some(secret),
            ..Roots::default()
        };
        let engine = rig.engine("pc");
        created(engine.snapshot(&both, 1).await.unwrap());
        write(&vault, "v.md", b"v2");

        let (_, manifest, _, _) = created(engine.snapshot(&vault_only(&vault), 2).await.unwrap());
        assert_eq!(file_paths(&manifest), ["v.md", "s.json"]);
    }

    // ---------- begin_epoch (ADR 0018, itens 4 e 5; P-48) ----------

    fn new_key() -> VaultKey {
        VaultKey::from_bytes([4u8; 32])
    }

    fn new_keys(epoch: u32) -> EpochKeys {
        EpochKeys::derive(&new_key(), epoch)
    }

    /// Um Vault da época 1 com `a.md` e `b.md`, e o id da ponta.
    async fn old_vault(rig: &Rig) -> (PathBuf, ObjectId) {
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        write(&vault, "b.md", b"2");
        let (head, ..) = created(
            rig.engine("pc")
                .snapshot(&vault_only(&vault), 1)
                .await
                .unwrap(),
        );
        (vault, head)
    }

    async fn stored(rig: &Rig) -> (usize, usize) {
        (
            rig.count(ObjectKind::Blob).await,
            rig.count(ObjectKind::Manifest).await,
        )
    }

    #[tokio::test]
    async fn a_new_engine_has_the_default_limits_and_begin_epoch_inherits_lowered_ones() {
        let rig = Rig::new();
        let fresh = rig.engine("pc");
        assert_eq!(fresh.pull_max_bytes, MAX_PULL_BYTES);
        assert_eq!(fresh.pull_max_objects, MAX_PULL_OBJECTS);
        assert_eq!(fresh.push_max_bytes, MAX_PUSH_BYTES);
        let (vault, _) = old_vault(&rig).await;
        let engine = rig
            .engine("pc")
            .with_pull_limit(7)
            .with_pull_object_limit(13)
            .with_push_limit(11);
        let (next, _) = engine
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .unwrap();
        assert_eq!(
            (
                next.pull_max_bytes,
                next.pull_max_objects,
                next.push_max_bytes
            ),
            (7, 13, 11)
        );
    }

    #[tokio::test]
    async fn begin_epoch_publishes_a_full_snapshot_that_only_the_new_key_opens() {
        let rig = Rig::new();
        let (vault, old_head) = old_vault(&rig).await;
        let old = rig.store.get(&old_head).await.unwrap().unwrap();
        let old_manifest = Manifest::open(&keys(1), &old).unwrap();

        let (next, snap) = rig
            .engine("pc")
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .unwrap();
        let (id, manifest, new_blobs, _) = created(snap);

        assert_eq!(manifest.key_epoch, 2);
        assert_eq!(manifest.base_version, None);
        assert_eq!(manifest.counter, 1);
        assert_eq!(file_paths(&manifest), ["a.md", "b.md"]);
        assert_eq!(new_blobs, 2);
        let bytes = rig.store.get(&id).await.unwrap().unwrap();
        assert_eq!(Manifest::open(&new_keys(2), &bytes), Ok(manifest.clone()));
        assert!(Manifest::open(&keys(1), &bytes).is_err());
        // a época nova não cita blob da anterior: todos recifrados, com ids novos
        for file in &manifest.files {
            assert!(old_manifest.files.iter().all(|o| o.blob != file.blob));
        }
        let heads = next.heads().await.unwrap();
        assert_eq!(heads.tips.iter().map(|t| t.id).collect::<Vec<_>>(), [id]);
        assert_eq!(next.keys.epoch(), 2);
    }

    #[tokio::test]
    async fn begin_epoch_refuses_the_same_vault_key_and_writes_nothing() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        let before = stored(&rig).await;

        let same = VaultKey::from_bytes([3u8; 32]);
        let refused = rig
            .engine("pc")
            .begin_epoch(&same, &vault_only(&vault), 5)
            .await;
        assert_eq!(
            refused.map(|_| ()),
            Err(EngineError::Object(Error::KeyNotRotated))
        );
        assert_eq!(stored(&rig).await, before);
    }

    #[tokio::test]
    async fn begin_epoch_refuses_when_there_is_no_next_epoch() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let top = Engine::new(rig.store.clone(), keys(u32::MAX), "pc").unwrap();
        assert_eq!(
            top.begin_epoch(&new_key(), &vault_only(&vault), 5)
                .await
                .map(|_| ()),
            Err(EngineError::Object(Error::EpochOverflow))
        );
        assert_eq!(stored(&rig).await, (0, 0));
    }

    #[tokio::test]
    async fn begin_epoch_keeps_the_snapshot_preconditions_and_writes_nothing() {
        // duas pontas
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        put_epoch_manifest(&rig, 1, None, 1).await;
        let before = stored(&rig).await;
        assert_eq!(
            rig.engine("pc")
                .begin_epoch(&new_key(), &vault_only(&vault), 5)
                .await
                .map(|_| ()),
            Err(EngineError::Diverged {
                tips: 2,
                rejected: 0
            })
        );
        assert_eq!(stored(&rig).await, before);

        // apply interrompido
        let h = hist().await;
        interrupt_apply(&h.target);
        let before = stored(&h.rig).await;
        assert_eq!(
            h.rig
                .engine("pc")
                .begin_epoch(&new_key(), &vault_only(&h.target), 9)
                .await
                .map(|_| ()),
            Err(EngineError::Interrupted)
        );
        assert_eq!(stored(&h.rig).await, before);
    }

    #[tokio::test]
    async fn begin_epoch_refuses_a_store_that_went_back_in_time() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let path = state_path(&rig);
        let engine = guarded(&rig, "pc", &path);
        let (head, ..) = created(engine.snapshot(&vault_only(&vault), 1).await.unwrap());
        rig.store.delete(&head).await.unwrap();
        let before = stored(&rig).await;

        assert_eq!(
            engine
                .begin_epoch(&new_key(), &vault_only(&vault), 5)
                .await
                .map(|_| ()),
            Err(EngineError::Rollback)
        );
        assert_eq!(stored(&rig).await, before);
    }

    #[tokio::test]
    async fn begin_epoch_waits_for_a_newer_epoch_the_person_has_not_acknowledged() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        // alguém já rotacionou com outra chave: o objeto da época 2 não abre com a nossa
        let theirs = put_epoch_manifest(&rig, 2, None, 1).await;
        let before = stored(&rig).await;
        let engine = rig.engine("pc");
        assert_eq!(
            engine
                .begin_epoch(&new_key(), &vault_only(&vault), 5)
                .await
                .map(|_| ()),
            Err(EngineError::NeedsNewKey { have: 1, found: 2 })
        );
        assert_eq!(stored(&rig).await, before);

        // reconhecido como forjado, ele convive sem vetar a rotação (nunca abre com a chave nova)
        engine
            .acknowledge_foreign(&[ForeignEpoch {
                epoch: 2,
                id: theirs,
            }])
            .await
            .unwrap();
        let (next, snap) = engine
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .unwrap();
        let (id, ..) = created(snap);
        let heads = next.heads().await.unwrap();
        assert_eq!(heads.tips.iter().map(|t| t.id).collect::<Vec<_>>(), [id]);
    }

    #[tokio::test]
    async fn begin_epoch_moves_the_state_to_the_new_epoch() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let path = state_path(&rig);
        let engine = guarded(&rig, "pc", &path);
        created(engine.snapshot(&vault_only(&vault), 1).await.unwrap());

        let (next, snap) = engine
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .unwrap();
        let (id, ..) = created(snap);
        assert_eq!(saved(&path), Some(accepted(&id, 2)));
        // o engine novo usa o mesmo estado e não dá `Rollback`
        write(&vault, "b.md", b"2");
        created(next.snapshot(&vault_only(&vault), 6).await.unwrap());
    }

    /// A tentativa caiu depois de gravar o manifest e antes de gravar o estado: repetir com a
    /// mesma chave adota o manifest que já existe, em vez de publicar outro.
    #[tokio::test]
    async fn begin_epoch_is_resumable_and_adopts_the_manifest_already_published() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        let (_, first) = rig
            .engine("pc")
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .unwrap();
        let (first_id, ..) = created(first);
        let before = stored(&rig).await;

        let path = state_path(&rig);
        let retried = rig.engine("pc").with_state(&path);
        let (_, snap) = retried
            .begin_epoch(&new_key(), &vault_only(&vault), 6)
            .await
            .unwrap();
        match snap {
            Snapshot::Unchanged { head, .. } => assert_eq!(head, first_id),
            other => panic!("esperava Unchanged, veio {other:?}"),
        }
        assert_eq!(stored(&rig).await, before);
        assert_eq!(saved(&path), Some(accepted(&first_id, 2)));
    }

    #[tokio::test]
    async fn a_retry_after_the_folder_changed_builds_on_the_manifest_already_published() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        let (_, first) = rig
            .engine("pc")
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .unwrap();
        let (first_id, ..) = created(first);
        write(&vault, "c.md", b"3");

        let (_, snap) = rig
            .engine("pc")
            .begin_epoch(&new_key(), &vault_only(&vault), 6)
            .await
            .unwrap();
        let (_, manifest, ..) = created(snap);
        assert_eq!(manifest.key_epoch, 2);
        assert_eq!(manifest.counter, 2);
        assert_eq!(manifest.base_version, Some(Hash32(first_id.hash)));
    }

    #[tokio::test]
    async fn the_new_engine_keeps_the_device_name_the_state_and_the_scan_filters() {
        fn no_skip(path: &str) -> bool {
            path != "skip.md"
        }
        let rig = Rig::new();
        let vault = rig.dir("vault");
        write(&vault, "a.md", b"1");
        let path = state_path(&rig);
        let engine = rig
            .engine("meu-pc")
            .with_state(&path)
            .with_scan_filter(Class::Vault, no_skip);
        created(engine.snapshot(&vault_only(&vault), 1).await.unwrap());

        let (next, snap) = engine
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .unwrap();
        let (_, manifest, ..) = created(snap);
        assert_eq!(manifest.device, "meu-pc");
        write(&vault, "skip.md", b"x");
        write(&vault, "ok.md", b"y");
        let (_, later, ..) = created(next.snapshot(&vault_only(&vault), 6).await.unwrap());
        assert_eq!(file_paths(&later), ["a.md", "ok.md"]);
        assert_eq!(saved(&path).map(|s| s.key_epoch), Some(2));
    }

    // ---------- pastas de classes que se sobrepõem (P-46 item 7) ----------

    /// As classes dadas ligadas, cada uma na sua pasta; as outras ficam desligadas.
    fn roots_in(folders: &[(Class, &Path)]) -> Roots {
        let mut roots = Roots::default();
        for (class, path) in folders {
            let folder = Some(path.to_path_buf());
            match class {
                Class::Vault => roots.vault = folder,
                Class::Config => roots.config = folder,
                Class::Secret => roots.secret = folder,
            }
        }
        roots
    }

    /// `vault` dentro de `secret`, e nenhuma das duas existe: quem as tocar as cria ou falha com
    /// `Io`, então só a checagem prévia devolve `OverlappingRoots`. Devolve também a pasta de
    /// fora, para o teste conferir que continua sem existir.
    fn overlapping_missing(rig: &Rig) -> (Roots, PathBuf) {
        let outer = rig.tmp.path().join("nada");
        let secret = outer.join("secret");
        let vault = secret.join("vault");
        (
            roots_in(&[
                (Class::Secret, secret.as_path()),
                (Class::Vault, vault.as_path()),
            ]),
            outer,
        )
    }

    /// A recusa é a de `vault` com `secret`, com o texto que a pessoa lê.
    fn assert_refused_vault_and_secret(result: Result<(), EngineError>) {
        assert_eq!(
            result,
            Err(EngineError::OverlappingRoots {
                first: Class::Vault,
                second: Class::Secret
            })
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "the folders of classes Vault and Secret overlap; use separate folders"
        );
    }

    #[test]
    fn overlapping_folders_are_refused_in_both_directions_and_when_equal() {
        use Class::{Config, Secret, Vault};
        // (nome, pastas, as duas classes que o erro cita, o texto)
        type Case<'a> = (&'a str, Vec<(Class, &'a str)>, (Class, Class), &'a str);
        let cases: Vec<Case> = vec![
            (
                "vault inside secret",
                vec![(Secret, "/r/secret"), (Vault, "/r/secret/vault")],
                (Vault, Secret),
                "the folders of classes Vault and Secret overlap; use separate folders",
            ),
            (
                "secret inside vault",
                vec![(Vault, "/r/vault"), (Secret, "/r/vault/secret")],
                (Vault, Secret),
                "the folders of classes Vault and Secret overlap; use separate folders",
            ),
            (
                "equal folders",
                vec![(Vault, "/r/x"), (Config, "/r/x")],
                (Vault, Config),
                "the folders of classes Vault and Config overlap; use separate folders",
            ),
            (
                "equal folders, one with a trailing slash",
                vec![(Config, "/r/x/"), (Secret, "/r/x")],
                (Config, Secret),
                "the folders of classes Config and Secret overlap; use separate folders",
            ),
            (
                "config inside vault, secret apart",
                vec![(Vault, "/r/v"), (Config, "/r/v/c"), (Secret, "/r/s")],
                (Vault, Config),
                "the folders of classes Vault and Config overlap; use separate folders",
            ),
            (
                "only the last two overlap",
                vec![(Vault, "/r/v"), (Config, "/r/c"), (Secret, "/r/c/s")],
                (Config, Secret),
                "the folders of classes Config and Secret overlap; use separate folders",
            ),
            (
                "config enabled in the middle, the overlap is between vault and secret",
                vec![(Vault, "/r/v"), (Config, "/r/c"), (Secret, "/r/v/s")],
                (Vault, Secret),
                "the folders of classes Vault and Secret overlap; use separate folders",
            ),
            (
                "two overlaps: the first pair in class order is cited",
                vec![(Vault, "/r/v"), (Config, "/r/v/c"), (Secret, "/r/v/c/s")],
                (Vault, Config),
                "the folders of classes Vault and Config overlap; use separate folders",
            ),
            (
                "config disabled, vault and secret overlap",
                vec![(Vault, "/r/x"), (Secret, "/r/x/y")],
                (Vault, Secret),
                "the folders of classes Vault and Secret overlap; use separate folders",
            ),
        ];
        let mut failures = Vec::new();
        for (name, folders, (first, second), text) in cases {
            let folders: Vec<(Class, &Path)> = folders
                .into_iter()
                .map(|(class, path)| (class, Path::new(path)))
                .collect();
            let want = EngineError::OverlappingRoots { first, second };
            match roots_in(&folders).check_disjoint() {
                Err(got) if got == want && got.to_string() == text => {}
                other => failures.push(format!("{name}: {other:?}")),
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[tokio::test]
    async fn sibling_folders_with_a_common_text_prefix_do_not_overlap() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let sibling = rig.dir("vault2");
        write(&vault, "a.md", b"1");
        write(&sibling, "s.json", b"2");
        let roots = roots_in(&[
            (Class::Vault, vault.as_path()),
            (Class::Secret, sibling.as_path()),
        ]);

        assert_eq!(roots.check_disjoint(), Ok(()));
        let (_, manifest, ..) = created(rig.engine("pc").snapshot(&roots, 1).await.unwrap());
        assert_eq!(file_paths(&manifest), ["a.md", "s.json"]);
    }

    #[test]
    fn a_disabled_class_never_overlaps() {
        let cases: Vec<(&str, Roots)> = vec![
            ("no class enabled", Roots::default()),
            ("only vault", roots_in(&[(Class::Vault, Path::new("/r/x"))])),
            (
                "config off between vault and secret",
                roots_in(&[
                    (Class::Vault, Path::new("/r/x")),
                    (Class::Secret, Path::new("/r/y")),
                ]),
            ),
            (
                "vault off next to config and secret",
                roots_in(&[
                    (Class::Config, Path::new("/r/c")),
                    (Class::Secret, Path::new("/r/s")),
                ]),
            ),
        ];
        let mut failures = Vec::new();
        for (name, roots) in cases {
            if let Err(error) = roots.check_disjoint() {
                failures.push(format!("{name}: {error:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[tokio::test]
    async fn snapshot_refuses_overlapping_folders_before_touching_the_disk() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        let before = stored(&rig).await;
        let (roots, outer) = overlapping_missing(&rig);
        let state = state_path(&rig);
        let engine = guarded(&rig, "pc", &state);

        assert_refused_vault_and_secret(engine.snapshot(&roots, 2).await.map(|_| ()));

        assert_eq!(stored(&rig).await, before);
        assert!(!outer.exists(), "a pasta sobreposta foi criada");
        assert!(
            !crate::state::lock_path(&state).exists(),
            "a trava do estado foi tomada antes da recusa"
        );
        // as mesmas operações com a pasta separada seguem funcionando
        assert!(engine.snapshot(&vault_only(&vault), 3).await.is_ok());
        // a chamada válida cria a trava: a ausência de antes não era só o arquivo nunca nascer
        assert!(
            !cfg!(unix) || crate::state::lock_path(&state).exists(),
            "a chamada válida não criou a trava do estado"
        );
    }

    #[tokio::test]
    async fn snapshot_allowing_empty_refuses_overlapping_folders() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        let before = stored(&rig).await;
        let (roots, outer) = overlapping_missing(&rig);
        let engine = rig.engine("pc");

        assert_refused_vault_and_secret(
            engine
                .snapshot_allowing_empty(&roots, 2, &[Class::Vault])
                .await
                .map(|_| ()),
        );

        assert_eq!(stored(&rig).await, before);
        assert!(!outer.exists(), "a pasta sobreposta foi criada");
        assert!(engine
            .snapshot_allowing_empty(&vault_only(&vault), 3, &[Class::Vault])
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn begin_epoch_refuses_overlapping_folders_and_writes_nothing() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        let before = stored(&rig).await;
        let (roots, outer) = overlapping_missing(&rig);
        let state = state_path(&rig);
        let engine = guarded(&rig, "pc", &state);

        assert_refused_vault_and_secret(
            engine.begin_epoch(&new_key(), &roots, 5).await.map(|_| ()),
        );

        assert_eq!(stored(&rig).await, before);
        assert!(!outer.exists(), "a pasta sobreposta foi criada");
        assert!(
            !crate::state::lock_path(&state).exists(),
            "a trava do estado foi tomada antes da recusa"
        );
        assert!(engine
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .is_ok());
        // a chamada válida cria a trava: a ausência de antes não era só o arquivo nunca nascer
        assert!(
            !cfg!(unix) || crate::state::lock_path(&state).exists(),
            "a chamada válida não criou a trava do estado"
        );
    }

    #[tokio::test]
    async fn apply_refuses_overlapping_folders_and_creates_nothing() {
        let rig = Rig::new();
        let (_, head) = old_vault(&rig).await;
        let (roots, outer) = overlapping_missing(&rig);
        let state = state_path(&rig);
        let engine = guarded(&rig, "pc", &state);

        assert_refused_vault_and_secret(engine.apply(None, &head, &roots).await.map(|_| ()));

        assert!(!outer.exists(), "a pasta sobreposta foi criada");
        assert!(
            !crate::state::lock_path(&state).exists(),
            "a trava do estado foi tomada antes da recusa"
        );
        let target = rig.dir("alvo");
        let applied = engine
            .apply(None, &head, &vault_only(&target))
            .await
            .unwrap();
        assert_eq!(applied.created, 2);
        // a chamada válida cria a trava: a ausência de antes não era só o arquivo nunca nascer
        assert!(
            !cfg!(unix) || crate::state::lock_path(&state).exists(),
            "a chamada válida não criou a trava do estado"
        );
    }

    /// Com um diário pendente numa das pastas, as pastas sobrepostas ainda dão
    /// `OverlappingRoots`, não `Interrupted`: a checagem vem antes de `ensure_not_interrupted`.
    #[tokio::test]
    async fn apply_refuses_overlapping_folders_before_it_looks_for_an_interrupted_apply() {
        let h = hist().await;
        interrupt_apply(&h.target);
        let inner = h.target.join("secret");
        let roots = roots_in(&[
            (Class::Secret, inner.as_path()),
            (Class::Vault, h.target.as_path()),
        ]);
        // o diário pendente existe de fato: sem a sobreposição, a recusa seria `Interrupted`
        assert_eq!(
            h.rig
                .engine("pc")
                .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
                .await
                .map(|_| ()),
            Err(EngineError::Interrupted)
        );

        assert_refused_vault_and_secret(
            h.rig
                .engine("pc")
                .apply(Some(&h.v1), &h.v2, &roots)
                .await
                .map(|_| ()),
        );
    }

    #[tokio::test]
    async fn restore_refuses_overlapping_folders_and_creates_nothing() {
        let rig = Rig::new();
        let (_, head) = old_vault(&rig).await;
        let (roots, outer) = overlapping_missing(&rig);

        assert_refused_vault_and_secret(rig.engine("pc").restore(&head, &roots).await.map(|_| ()));

        assert!(!outer.exists(), "a pasta sobreposta foi criada");
        let fresh = rig.tmp.path().join("restaurado");
        rig.engine("pc")
            .restore(&head, &vault_only(&fresh))
            .await
            .unwrap();
        assert_eq!(
            tree(&fresh),
            contents(&[("a.md", b"1".as_slice()), ("b.md", b"2".as_slice())])
        );
    }

    // ---------- `..` na pasta de uma classe ----------

    #[test]
    fn a_parent_dir_component_in_a_folder_is_refused_before_the_overlap_check() {
        use Class::{Config, Secret, Vault};
        // (nome, pastas, a classe que o erro cita)
        type Case<'a> = (&'a str, Vec<(Class, &'a str)>, Class);
        let cases: Vec<Case> = vec![
            (
                "leaves the vault, so no real overlap (false positive today)",
                vec![(Vault, "/r/v"), (Secret, "/r/v/../s")],
                Secret,
            ),
            (
                "comes back into the vault",
                vec![(Vault, "/r/v"), (Secret, "/r/v/../v/s")],
                Secret,
            ),
            (
                "real overlap that the textual comparison misses (false negative today)",
                vec![(Vault, "/r/v"), (Secret, "/r/w/../v/s")],
                Secret,
            ),
            (
                "in vault",
                vec![(Vault, "/r/v/../w"), (Secret, "/r/s")],
                Vault,
            ),
            (
                "in config",
                vec![(Vault, "/r/v"), (Config, "/r/c/../d")],
                Config,
            ),
            (
                "in secret, far from every other folder",
                vec![(Config, "/r/c"), (Secret, "/r/s/../t")],
                Secret,
            ),
            ("relative, starting with it", vec![(Vault, "../v")], Vault),
            (
                "as the last component",
                vec![(Vault, "/r/v"), (Config, "/r/c/..")],
                Config,
            ),
            (
                "in config and in secret: the lowest class",
                vec![(Config, "/r/c/../d"), (Secret, "/r/s/../t")],
                Config,
            ),
            (
                "wins over an overlap of earlier classes",
                vec![(Vault, "/r/v"), (Config, "/r/v/c"), (Secret, "/r/s/../t")],
                Secret,
            ),
        ];
        let mut failures = Vec::new();
        for (name, folders, class) in cases {
            let folders: Vec<(Class, &Path)> = folders
                .into_iter()
                .map(|(class, path)| (class, Path::new(path)))
                .collect();
            let want = EngineError::ParentDirInRoot { class };
            let text =
                format!("the folder of class {class:?} must not contain `..`; use a plain path");
            match roots_in(&folders).check_disjoint() {
                Err(got) if got == want && got.to_string() == text => {}
                other => failures.push(format!("{name}: {other:?}")),
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn a_name_that_only_looks_like_a_parent_dir_is_accepted() {
        use Class::{Config, Secret, Vault};
        let cases: Vec<(&str, Vec<(Class, &str)>)> = vec![
            (
                "two dots inside a name",
                vec![(Vault, "/r/a..b"), (Secret, "/r/c")],
            ),
            (
                "three dots as a whole component",
                vec![(Vault, "/r/v"), (Secret, "/r/x/.../s")],
            ),
            (
                "dots at the start and at the end of a name",
                vec![(Vault, "/r/..v"), (Config, "/r/v..")],
            ),
        ];
        let mut failures = Vec::new();
        for (name, folders) in cases {
            let folders: Vec<(Class, &Path)> = folders
                .into_iter()
                .map(|(class, path)| (class, Path::new(path)))
                .collect();
            if let Err(error) = roots_in(&folders).check_disjoint() {
                failures.push(format!("{name}: {error:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[tokio::test]
    async fn apply_refuses_a_parent_dir_in_a_folder_and_creates_nothing() {
        let rig = Rig::new();
        let (_, head) = old_vault(&rig).await;
        let outer = rig.tmp.path().join("nada");
        let roots = roots_in(&[(Class::Vault, outer.join("v/../w").as_path())]);

        let refused = rig.engine("pc").apply(None, &head, &roots).await;

        assert_eq!(
            refused.map(|_| ()),
            Err(EngineError::ParentDirInRoot {
                class: Class::Vault
            })
        );
        assert!(!outer.exists(), "a pasta foi criada");
        let target = rig.dir("alvo");
        let applied = rig
            .engine("pc")
            .apply(None, &head, &vault_only(&target))
            .await
            .unwrap();
        assert_eq!(applied.created, 2);
    }

    /// `vault` com `..` no meio, numa pasta que **não existe**: quem a tocar a cria ou falha com
    /// `Io`, então só a checagem prévia devolve `ParentDirInRoot`. Devolve também a pasta de fora.
    fn parent_dir_missing(rig: &Rig) -> (Roots, PathBuf) {
        let outer = rig.tmp.path().join("nada");
        let vault = outer.join("v/../w");
        (roots_in(&[(Class::Vault, vault.as_path())]), outer)
    }

    /// A recusa é a de `..` na pasta do `vault`, com o texto que a pessoa lê.
    fn assert_refused_parent_dir_in_vault(result: Result<(), EngineError>) {
        assert_eq!(
            result,
            Err(EngineError::ParentDirInRoot {
                class: Class::Vault
            })
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "the folder of class Vault must not contain `..`; use a plain path"
        );
    }

    #[tokio::test]
    async fn snapshot_refuses_a_parent_dir_in_a_folder_before_touching_the_disk() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        let before = stored(&rig).await;
        let (roots, outer) = parent_dir_missing(&rig);

        assert_refused_parent_dir_in_vault(rig.engine("pc").snapshot(&roots, 2).await.map(|_| ()));

        assert_eq!(stored(&rig).await, before);
        assert!(!outer.exists(), "a pasta foi criada");
        assert!(rig
            .engine("pc")
            .snapshot(&vault_only(&vault), 3)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn begin_epoch_refuses_a_parent_dir_in_a_folder_and_writes_nothing() {
        let rig = Rig::new();
        let (vault, _) = old_vault(&rig).await;
        let before = stored(&rig).await;
        let (roots, outer) = parent_dir_missing(&rig);

        assert_refused_parent_dir_in_vault(
            rig.engine("pc")
                .begin_epoch(&new_key(), &roots, 5)
                .await
                .map(|_| ()),
        );

        assert_eq!(stored(&rig).await, before);
        assert!(!outer.exists(), "a pasta foi criada");
        assert!(rig
            .engine("pc")
            .begin_epoch(&new_key(), &vault_only(&vault), 5)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn restore_refuses_a_parent_dir_in_a_folder_and_creates_nothing() {
        let rig = Rig::new();
        let (_, head) = old_vault(&rig).await;
        let (roots, outer) = parent_dir_missing(&rig);

        assert_refused_parent_dir_in_vault(
            rig.engine("pc").restore(&head, &roots).await.map(|_| ()),
        );

        assert!(!outer.exists(), "a pasta foi criada");
        let fresh = rig.tmp.path().join("restaurado");
        rig.engine("pc")
            .restore(&head, &vault_only(&fresh))
            .await
            .unwrap();
        assert_eq!(
            tree(&fresh),
            contents(&[("a.md", b"1".as_slice()), ("b.md", b"2".as_slice())])
        );
    }

    // ---------- P-45 (1b): o mesmo Engine não reabre manifest ----------

    /// Dois snapshots (s1, s2) no mesmo `DiskStore`, feitos por um `Engine` do `Rig`.
    async fn two_manifests(rig: &Rig, vault: &Path) -> (ObjectId, ObjectId) {
        let eng = rig.engine("pc");
        write(vault, "a.md", b"1");
        let (s1, ..) = created(eng.snapshot(&vault_only(vault), 1).await.unwrap());
        write(vault, "b.md", b"2");
        let (s2, ..) = created(eng.snapshot(&vault_only(vault), 2).await.unwrap());
        (s1, s2)
    }

    #[tokio::test]
    async fn heads_in_the_same_engine_opens_each_manifest_once() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (_s1, s2) = two_manifests(&rig, &vault).await;
        let eng = rig.engine("pc");
        let before = open_count();
        let first = eng.heads().await.unwrap();
        assert_eq!(
            open_count() - before,
            2,
            "a 1ª chamada abre os dois manifests"
        );
        assert_eq!(first.tips.len(), 1);
        assert_eq!(first.tips[0].id, s2);
        let second = eng.heads().await.unwrap();
        assert_eq!(first, second);
        assert_eq!(
            open_count() - before,
            2,
            "a 2ª chamada no mesmo Engine não reabre"
        );
    }

    #[tokio::test]
    async fn a_new_manifest_is_opened_once_and_the_old_ones_are_not_reopened() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (_s1, s2) = two_manifests(&rig, &vault).await;
        let eng = rig.engine("pc");
        let before = open_count();
        let first = eng.heads().await.unwrap();
        assert_eq!(first.tips[0].id, s2);
        assert_eq!(open_count() - before, 2);
        // outro dispositivo grava um manifest novo no mesmo store
        let other = rig.engine("portatil");
        write(&vault, "c.md", b"3");
        let (s3, ..) = created(other.snapshot(&vault_only(&vault), 3).await.unwrap());
        let mid = open_count();
        let after = eng.heads().await.unwrap();
        assert_eq!(after.tips.len(), 1);
        assert_eq!(after.tips[0].id, s3);
        assert_eq!(open_count() - mid, 1, "só o manifest novo foi aberto");
    }

    #[tokio::test]
    async fn merge_and_conflicts_between_after_heads_do_not_reopen_manifests() {
        let h = hist().await;
        let eng = h.rig.engine("pc");
        let before = open_count();
        let _ = eng.heads().await.unwrap();
        assert_eq!(open_count() - before, 2);
        assert_eq!(
            eng.merge(3).await,
            Ok(MergeOutcome::Nothing { head: Some(h.v2) })
        );
        assert_eq!(open_count() - before, 2, "merge não reabre");
        assert!(eng
            .conflicts_between(Some(&h.v1), &h.v2)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(open_count() - before, 2, "conflicts_between não reabre");
    }

    #[tokio::test]
    async fn apply_after_heads_does_not_reopen_from_or_to() {
        let h = hist().await;
        let eng = h.rig.engine("pc");
        let before = open_count();
        let _ = eng.heads().await.unwrap();
        assert_eq!(open_count() - before, 2);
        let applied = eng
            .apply(Some(&h.v1), &h.v2, &vault_only(&h.target))
            .await
            .unwrap();
        assert_eq!(
            applied,
            Applied {
                created: 2,
                updated: 1,
                removed: 3,
                unchanged: 2,
                skipped: 0
            }
        );
        assert_eq!(
            open_count() - before,
            2,
            "apply não reabre from/to nem o grafo"
        );
    }

    #[tokio::test]
    async fn a_store_failure_between_heads_is_not_masked_by_the_cache() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (_s1, s2) = two_manifests(&rig, &vault).await;
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &state_path(&rig));
        let before = open_count();
        let _ = eng.heads().await.unwrap();
        assert_eq!(open_count() - before, 2);
        lag.fail_get(&s2);
        assert_eq!(
            eng.heads().await,
            Err(EngineError::Store(StoreError::Unavailable(
                std::io::ErrorKind::Other
            )))
        );
    }

    #[tokio::test]
    async fn a_store_failure_between_read_manifest_calls_is_not_masked_by_the_cache() {
        let h = hist().await;
        let lag = LaggedList::new(&h.rig.store);
        let eng = lagged(&lag, &state_path(&h.rig));
        let before = open_count();
        let _ = eng.heads().await.unwrap();
        assert_eq!(open_count() - before, 2);
        lag.fail_get(&h.v2);
        assert_eq!(
            eng.verify_restore(&h.v2).await,
            Err(EngineError::Store(StoreError::Unavailable(
                std::io::ErrorKind::Other
            )))
        );
    }

    #[tokio::test]
    async fn a_manifest_gone_from_the_store_after_heads_is_rejected_not_a_tip() {
        let rig = Rig::new();
        let vault = rig.dir("vault");
        let (s1, s2) = two_manifests(&rig, &vault).await;
        let lag = LaggedList::new(&rig.store);
        let eng = lagged(&lag, &state_path(&rig));
        let before = open_count();
        let warm = eng.heads().await.unwrap();
        assert_eq!(warm.tips[0].id, s2);
        assert_eq!(open_count() - before, 2);
        lag.lose(&s2);
        let heads = eng.heads().await.unwrap();
        assert_eq!(heads.tips.iter().map(|h| h.id).collect::<Vec<_>>(), [s1]);
        assert_eq!(heads.rejected.len(), 1);
        assert_eq!(heads.rejected[0].id, s2);
        assert_eq!(heads.rejected[0].error, EngineError::MissingObject);
    }

    #[tokio::test]
    async fn begin_epoch_does_not_reopen_the_old_manifests_and_the_new_engine_caches_its_own() {
        let h = hist().await;
        let eng = h.rig.engine("pc");
        let before = open_count();
        let heads = eng.heads().await.unwrap();
        assert_eq!(heads.tips.len(), 1);
        assert_eq!(open_count() - before, 2);
        let (next, _) = eng
            .begin_epoch(&new_key(), &vault_only(&h.target), 3)
            .await
            .unwrap();
        assert_eq!(
            open_count() - before,
            2,
            "begin_epoch não reabre os manifests do velho"
        );
        assert!(
            !next
                .opened
                .lock()
                .unwrap()
                .keys()
                .any(|id| id == &h.v1 || id == &h.v2),
            "o cache do Engine novo não herda os manifests do velho"
        );
        // o Engine novo abre o manifest da época nova uma vez e o reaproveita
        let after_epoch = open_count();
        let fresh = next.heads().await.unwrap();
        assert_eq!(fresh.tips.len(), 1);
        assert_eq!(open_count() - after_epoch, 1);
        let again = next.heads().await.unwrap();
        assert_eq!(fresh, again);
        assert_eq!(open_count() - after_epoch, 1);
        assert!(
            !next
                .opened
                .lock()
                .unwrap()
                .keys()
                .any(|id| id == &h.v1 || id == &h.v2),
            "o cache do Engine novo segue sem os manifests do velho"
        );
    }

    struct BatchSpy {
        inner: DiskStore,
        batches: Arc<Mutex<Vec<usize>>>,
        single_gets: Arc<Mutex<usize>>,
        limit: usize,
        short: bool,
        out_of_memory_from: Option<usize>,
        batch_error: Option<StoreError>,
    }

    impl BatchSpy {
        fn new(inner: DiskStore, limit: usize) -> BatchSpy {
            BatchSpy {
                inner,
                batches: Arc::default(),
                single_gets: Arc::default(),
                limit,
                short: false,
                out_of_memory_from: None,
                batch_error: None,
            }
        }
    }

    impl BlobStore for BatchSpy {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner.put(id, bytes).await
        }

        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            *self.single_gets.lock().unwrap() += 1;
            self.inner.get(id).await
        }

        fn manifest_batch_limit(&self) -> usize {
            self.limit
        }

        async fn get_manifests(
            &self,
            ids: &[ObjectId],
        ) -> Vec<Result<Option<Vec<u8>>, StoreError>> {
            self.batches.lock().unwrap().push(ids.len());
            if let Some(error) = &self.batch_error {
                return vec![Err(error.clone()); ids.len()];
            }
            let mut out = Vec::with_capacity(ids.len());
            for (index, id) in ids.iter().enumerate() {
                if self.out_of_memory_from.is_some_and(|first| index >= first) {
                    out.push(Err(StoreError::Unavailable(io::ErrorKind::OutOfMemory)));
                } else {
                    out.push(self.inner.get(id).await);
                }
            }
            if self.short && !out.is_empty() {
                out.pop();
            }
            out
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

    #[tokio::test]
    async fn heads_reads_the_manifests_through_get_manifests_in_batches() {
        let h = hist().await;
        let disk = DiskStore::open(h.rig.store_dir()).unwrap();
        let spy = BatchSpy::new(disk, 32);
        let batches = Arc::clone(&spy.batches);
        let eng = Engine::new(spy, keys(1), "reader").unwrap();

        let heads = eng.heads().await.unwrap();

        assert_eq!(heads.tips.len(), 1);
        assert_eq!(*batches.lock().unwrap(), vec![2]);
    }

    #[tokio::test]
    async fn heads_respects_the_store_batch_limit_and_caps_it_at_32() {
        let rig = Rig::new();
        let work = rig.dir("work");
        let eng = rig.engine("pc");
        for i in 0..33u8 {
            write(&work, "a.md", &[i]);
            let _ = created(
                eng.snapshot(&vault_only(&work), u64::from(i) + 1)
                    .await
                    .unwrap(),
            );
        }
        let disk = DiskStore::open(rig.store_dir()).unwrap();

        let by_two = BatchSpy::new(disk.clone(), 2);
        let two_batches = Arc::clone(&by_two.batches);
        let heads = Engine::new(by_two, keys(1), "reader")
            .unwrap()
            .heads()
            .await
            .unwrap();
        assert_eq!(heads.tips.len(), 1);
        let mut expected_two = vec![2; 16];
        expected_two.push(1);
        assert_eq!(*two_batches.lock().unwrap(), expected_two);

        let by_hundred = BatchSpy::new(disk.clone(), 100);
        let hundred_batches = Arc::clone(&by_hundred.batches);
        let heads = Engine::new(by_hundred, keys(1), "reader")
            .unwrap()
            .heads()
            .await
            .unwrap();
        assert_eq!(heads.tips.len(), 1);
        assert_eq!(*hundred_batches.lock().unwrap(), vec![32, 1]);
    }

    #[tokio::test]
    async fn heads_fails_when_get_manifests_returns_fewer_results_than_ids() {
        let h = hist().await;
        let disk = DiskStore::open(h.rig.store_dir()).unwrap();
        let mut spy = BatchSpy::new(disk, 32);
        spy.short = true;
        let eng = Engine::new(spy, keys(1), "reader").unwrap();

        let result = eng.heads().await;

        assert_eq!(
            result.err(),
            Some(EngineError::Store(StoreError::Unavailable(
                io::ErrorKind::Other
            )))
        );
    }

    #[tokio::test]
    async fn heads_falls_back_to_single_get_when_the_batch_reports_out_of_memory() {
        let h = hist().await;
        let disk = DiskStore::open(h.rig.store_dir()).unwrap();
        let mut spy = BatchSpy::new(disk, 32);
        spy.out_of_memory_from = Some(1);
        let single_gets = Arc::clone(&spy.single_gets);
        let eng = Engine::new(spy, keys(1), "reader").unwrap();

        let heads = eng.heads().await.unwrap();

        assert_eq!(heads.tips.len(), 1);
        assert!(heads.rejected.is_empty(), "{:?}", heads.rejected);
        assert_eq!(*single_gets.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn heads_does_not_fall_back_on_other_batch_errors() {
        let h = hist().await;
        let disk = DiskStore::open(h.rig.store_dir()).unwrap();
        let mut denied = BatchSpy::new(disk.clone(), 32);
        denied.batch_error = Some(StoreError::Unavailable(io::ErrorKind::PermissionDenied));
        let denied_gets = Arc::clone(&denied.single_gets);
        let denied_result = Engine::new(denied, keys(1), "reader")
            .unwrap()
            .heads()
            .await;
        assert_eq!(
            denied_result.err(),
            Some(EngineError::Store(StoreError::Unavailable(
                io::ErrorKind::PermissionDenied
            )))
        );
        assert_eq!(*denied_gets.lock().unwrap(), 0);

        let mut invalid = BatchSpy::new(disk, 32);
        invalid.batch_error = Some(StoreError::Unavailable(io::ErrorKind::InvalidData));
        let invalid_gets = Arc::clone(&invalid.single_gets);
        let heads = Engine::new(invalid, keys(1), "reader")
            .unwrap()
            .heads()
            .await
            .unwrap();
        assert_eq!(heads.tips.len(), 0);
        assert_eq!(heads.rejected.len(), 2);
        assert_eq!(*invalid_gets.lock().unwrap(), 0);
    }
}
