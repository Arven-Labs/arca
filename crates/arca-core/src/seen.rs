//! Cache negativo do `pull` (ADR 0018, item 2b): ids de manifests de outra época já
//! classificados, para não baixar de novo, a cada rodada, o histórico estrangeiro (até 64 MiB
//! por manifest).
//!
//! `Seen` é a memória de um `Engine`, com teto: passou dele, sai o mais antigo. `OldSeen` é o
//! arquivo `<estado>.seen` (P-55): só os de época **antiga**, para um `Engine` novo por ciclo não
//! gastar o teto de bytes de cada rodada no mesmo histórico. `RejectedCache` é a memória do que a
//! fase de gravação rejeitou (forjado ou malformado), também de um `Engine` só (P-56).

use crate::disk::{create_private_dir, write_atomic};
use crate::manifest::Hash32;
use crate::object::ObjectId;
use crate::state::read_state_file;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};

/// Teto de ids lembrados na memória de um `Engine`.
pub(crate) const MAX_SEEN: usize = 4096;

/// Quantos rejeitados um `Engine` lembra (palpite, não medido).
pub(crate) const MAX_REJECTED: usize = 65_536;

/// Por que a fase de gravação rejeitou um objeto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    Forged,
    Malformed,
}

/// O que a fase de gravação do `pull` já rejeitou, para não baixar de novo (P-56): o id é o hash
/// dos bytes e as chaves de um `Engine` não mudam, então o veredito não muda. A chave é o
/// `ObjectId` inteiro: os mesmos bytes podem ser lixo como blob e bons como manifest. Só memória.
/// Cheio, **para de anotar**: expulsar o mais antigo, com a lista da origem em ordem fixa,
/// recomeçaria o ciclo. Quem escreve na origem o enche com poucos MB, e o que não cabe volta a
/// gastar o teto. Um `Engine` novo nasce vazio e, com a mesma lista, enche igual: a saída é limpar
/// a origem.
pub(crate) struct RejectedCache {
    cap: usize,
    reasons: HashMap<ObjectId, Reason>,
}

impl RejectedCache {
    pub(crate) fn new(cap: usize) -> RejectedCache {
        RejectedCache {
            cap,
            reasons: HashMap::new(),
        }
    }

    pub(crate) fn get(&self, id: &ObjectId) -> Option<Reason> {
        self.reasons.get(id).copied()
    }

    pub(crate) fn insert(&mut self, id: ObjectId, reason: Reason) {
        if self.reasons.len() < self.cap {
            self.reasons.insert(id, reason);
        }
    }
}

const OLD_VERSION: u8 = 1;
/// Quantos ids o `<estado>.seen` guarda (palpite, não medido). Cheio, **para de anotar**: expulsar
/// o mais antigo, com a lista da origem em ordem fixa, recomeçaria o ciclo do P-55. Nada tira
/// entradas: quem escreve na origem pode enchê-lo com poucos MB, e a saída é apagar o arquivo.
pub(crate) const MAX_OLD: usize = 65_536;
/// Cheio, com épocas de 10 dígitos, o arquivo tem uns 5,8 MiB; acima disto não é nosso.
const MAX_OLD_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OldEntry {
    epoch: u32,
    id: Hash32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OldFile {
    version: u8,
    seen: Vec<OldEntry>,
}

/// Id → época do cabeçalho. O id é o hash dos bytes, então a época dele nunca muda; o que muda é
/// a época da chave, e por isso a comparação é feita na **leitura** (`is_older`).
#[derive(Debug)]
pub(crate) struct OldSeen {
    cap: usize,
    epochs: HashMap<[u8; 32], u32>,
}

impl OldSeen {
    pub(crate) fn new(cap: usize) -> OldSeen {
        OldSeen {
            cap,
            epochs: HashMap::new(),
        }
    }

    /// O arquivo: `<nome do estado>.seen`, ao lado dele.
    fn path(state: &Path) -> PathBuf {
        let mut name = state.file_name().unwrap_or_default().to_os_string();
        name.push(".seen");
        state.with_file_name(name)
    }

    /// É só cache: ausente, ilegível, fora do formato, grande demais, com mais do que o teto, link
    /// ou pasta no lugar valem como **vazio** (o pior caso é baixar de novo). Diferente do
    /// `.foreign`, que é um bloqueio e falha fechado.
    pub(crate) fn load(state: &Path) -> OldSeen {
        let mut old = OldSeen::new(MAX_OLD);
        let file = Self::path(state);
        let _ = read_state_file;
        let ours = std::fs::symlink_metadata(&file)
            .is_ok_and(|meta| meta.is_file() && meta.len() <= MAX_OLD_BYTES);
        if !ours {
            return old;
        }
        #[cfg(all(test, unix))]
        crate::state::run_state_load_hook();
        let parsed = std::fs::read(&file)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<OldFile>(&bytes).ok())
            .filter(|f| f.version == OLD_VERSION && f.seen.len() <= old.cap);
        if let Some(parsed) = parsed {
            old.epochs = parsed.seen.iter().map(|e| (e.id.0, e.epoch)).collect();
        }
        old
    }

    /// `id` foi anotado com época **menor** que a da chave atual? Anotado com época igual ou maior
    /// (a chave voltou atrás) conta como nunca visto, para ser lido de novo.
    pub(crate) fn is_older(&self, id: &ObjectId, mine: u32) -> bool {
        self.epochs.get(&id.hash).is_some_and(|epoch| *epoch < mine)
    }

    /// Anota. `true` se entrou um id novo (há o que gravar); cheio ou repetido: `false`.
    pub(crate) fn add(&mut self, epoch: u32, id: &ObjectId) -> bool {
        if self.epochs.len() >= self.cap || self.epochs.contains_key(&id.hash) {
            return false;
        }
        self.epochs.insert(id.hash, epoch);
        true
    }

    /// Grava de forma atômica (`0600`; a pasta, se faltar, `0700`).
    pub(crate) fn save(&self, state: &Path) -> io::Result<()> {
        let file = Self::path(state);
        let body = OldFile {
            version: OLD_VERSION,
            seen: self
                .epochs
                .iter()
                .map(|(hash, epoch)| OldEntry {
                    epoch: *epoch,
                    id: Hash32(*hash),
                })
                .collect(),
        };
        let json = serde_json::to_vec(&body).map_err(io::Error::other)?;
        if let Some(parent) = file.parent() {
            create_private_dir(parent)?;
        }
        write_atomic(&file, &json)
    }
}

#[derive(Debug)]
pub(crate) struct Seen {
    cap: usize,
    order: VecDeque<ObjectId>,
    set: HashSet<ObjectId>,
}

impl Seen {
    pub(crate) fn new(cap: usize) -> Seen {
        Seen {
            cap,
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    pub(crate) fn contains(&self, id: &ObjectId) -> bool {
        self.set.contains(id)
    }

    /// Lembra `id`. Já lembrado: nada muda (não ocupa outro lugar nem renova a posição).
    pub(crate) fn insert(&mut self, id: ObjectId) {
        if !self.set.insert(id) {
            return;
        }
        self.order.push_back(id);
        if self.order.len() > self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::ObjectKind;
    use crate::testutil::TempDir;

    fn id(n: u8) -> ObjectId {
        ObjectId {
            kind: ObjectKind::Manifest,
            hash: [n; 32],
        }
    }

    #[test]
    fn what_was_inserted_is_remembered_and_the_rest_is_not() {
        let mut seen = Seen::new(3);
        seen.insert(id(1));
        assert!(seen.contains(&id(1)));
        assert!(!seen.contains(&id(2)));
    }

    #[test]
    fn inserting_the_same_id_twice_does_not_use_two_slots() {
        let mut seen = Seen::new(2);
        seen.insert(id(1));
        seen.insert(id(1));
        seen.insert(id(2));
        assert!(seen.contains(&id(1)) && seen.contains(&id(2)));
    }

    #[test]
    fn a_full_old_cache_stops_noting_and_keeps_the_first_ones() {
        let mut old = OldSeen::new(2);
        assert!(old.add(0, &id(1)));
        assert!(!old.add(0, &id(1)));
        assert!(old.add(0, &id(2)));
        assert!(!old.add(0, &id(3)));
        assert!(old.is_older(&id(1), 1) && old.is_older(&id(2), 1));
        assert!(!old.is_older(&id(3), 1));
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_swapped_for_a_link_between_the_check_and_the_read_is_empty() {
        let tmp = TempDir::new();
        let state = tmp.path().join("estado.json");
        let mut old = OldSeen::new(3);
        old.add(0, &id(1));
        old.save(&state).unwrap();
        let outside = tmp.path().join("fora.seen");
        std::fs::write(
            &outside,
            format!(
                r#"{{"version":1,"seen":[{{"epoch":0,"id":"{}"}}]}}"#,
                "0a".repeat(32)
            ),
        )
        .unwrap();
        let (hook_file, hook_outside) = (OldSeen::path(&state), outside);
        let _hook = crate::state::install_state_load_hook(move || {
            std::fs::remove_file(&hook_file).unwrap();
            std::os::unix::fs::symlink(&hook_outside, &hook_file).unwrap();
        });
        let loaded = OldSeen::load(&state);
        assert!(!loaded.is_older(&id(10), 1));
        assert!(!loaded.is_older(&id(1), 1), "o gancho não trocou o arquivo");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_a_folder_in_place_of_the_cache_is_empty() {
        let tmp = TempDir::new();
        let state = tmp.path().join("estado.json");
        let mut old = OldSeen::new(3);
        old.add(0, &id(1));
        old.save(&state).unwrap();
        let outside = tmp.path().join("fora.seen");
        std::fs::rename(OldSeen::path(&state), &outside).unwrap();
        std::os::unix::fs::symlink(&outside, OldSeen::path(&state)).unwrap();
        assert!(!OldSeen::load(&state).is_older(&id(1), 1));

        let tmp = TempDir::new();
        let state = tmp.path().join("estado.json");
        std::fs::create_dir(OldSeen::path(&state)).unwrap();
        assert!(!OldSeen::load(&state).is_older(&id(1), 1));
    }

    /// O teto de bytes da leitura tem de caber o arquivo cheio do pior caso, senão ele se apaga
    /// sozinho ao encher.
    #[test]
    fn a_full_old_cache_at_its_largest_is_read_back_whole() {
        let tmp = TempDir::new();
        let state = tmp.path().join("estado.json");
        let many = |n: u32| {
            let mut hash = [0xAB; 32];
            hash[..4].copy_from_slice(&n.to_le_bytes());
            ObjectId {
                kind: ObjectKind::Manifest,
                hash,
            }
        };
        let mut old = OldSeen::new(MAX_OLD);
        for n in 0..MAX_OLD as u32 {
            assert!(old.add(u32::MAX - 1, &many(n)));
        }
        old.save(&state).unwrap();

        let read = OldSeen::load(&state);

        let lost = (0..MAX_OLD as u32)
            .filter(|n| !read.is_older(&many(*n), u32::MAX))
            .count();
        assert_eq!(lost, 0);
    }

    #[test]
    fn an_old_cache_file_of_another_version_or_past_the_limits_counts_as_empty() {
        let tmp = TempDir::new();
        let state = tmp.path().join("estado.json");
        let body = |version: u8, entries: usize| {
            let seen: Vec<String> = (0..entries)
                .map(|n| format!("{{\"epoch\":0,\"id\":\"{n:064x}\"}}"))
                .collect();
            format!("{{\"version\":{version},\"seen\":[{}]}}", seen.join(","))
        };
        let first = ObjectId {
            kind: ObjectKind::Manifest,
            hash: [0; 32],
        };
        let mut padded = body(1, 1);
        padded.push_str(&" ".repeat(MAX_OLD_BYTES as usize));
        let cases = [
            ("aceito", body(1, 1), true),
            ("versao 2", body(2, 1), false),
            ("entradas demais", body(1, MAX_OLD + 1), false),
            ("grande demais", padded, false),
        ];

        let wrong: Vec<&str> = cases
            .iter()
            .filter(|(_, text, read)| {
                std::fs::write(OldSeen::path(&state), text).unwrap();
                OldSeen::load(&state).is_older(&first, 1) != *read
            })
            .map(|(name, _, _)| *name)
            .collect();

        assert!(wrong.is_empty(), "{wrong:?}");
    }

    #[test]
    fn a_full_rejected_cache_stops_noting_and_keeps_the_first_ones() {
        let mut rejected = RejectedCache::new(2);
        rejected.insert(id(1), Reason::Forged);
        rejected.insert(id(2), Reason::Malformed);
        rejected.insert(id(3), Reason::Forged);

        assert_eq!(rejected.get(&id(1)), Some(Reason::Forged));
        assert_eq!(rejected.get(&id(2)), Some(Reason::Malformed));
        assert_eq!(rejected.get(&id(3)), None);
    }

    #[test]
    fn past_the_cap_the_oldest_is_forgotten_and_the_newest_stay() {
        let mut seen = Seen::new(3);
        for n in 1..=4 {
            seen.insert(id(n));
        }
        assert!(!seen.contains(&id(1)));
        assert!(seen.contains(&id(2)) && seen.contains(&id(3)) && seen.contains(&id(4)));
    }
}
