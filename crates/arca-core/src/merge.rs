//! Fusão de duas pontas (Fase 2, `SPEC-TECNICA.md` §7): ancestral comum no grafo de manifests
//! e regra de conflito por arquivo, em três vias. Funções puras: não leem nem gravam nada.

use crate::error::Error;
use crate::manifest::{
    conflict_copy_base, validate_path, Class, FileEntry, Manifest, MAX_COMPONENT_BYTES,
};
use crate::object::ObjectId;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Ancestral comum mais próximo de `a` e `b` no grafo (`base_version` e `merged_from`).
/// Cada manifest conta como ancestral de si mesmo. Entre vários candidatos, só valem os
/// maximais (nenhum é ancestral de outro candidato); empate: maior `(counter, hash)`.
/// `None` se não há ancestral comum na lista (raízes distintas ou histórico parcial).
pub fn common_ancestor(
    all: &[(ObjectId, Manifest)],
    a: &ObjectId,
    b: &ObjectId,
) -> Option<ObjectId> {
    common_ancestor_by(all, a, b)
}

/// Como `common_ancestor`, mas sobre o grafo de manifests já abertos compartilhados (`Arc`,
/// P-45 (1b)).
pub(crate) fn common_ancestor_arc(
    all: &[(ObjectId, Arc<Manifest>)],
    a: &ObjectId,
    b: &ObjectId,
) -> Option<ObjectId> {
    common_ancestor_by(all, a, b)
}

/// Quem o grafo de manifests dá: o `Manifest` próprio (API pública) ou o `Arc` do `Engine`.
pub(crate) trait ManifestEntry {
    fn manifest(&self) -> &Manifest;
}

impl ManifestEntry for Manifest {
    fn manifest(&self) -> &Manifest {
        self
    }
}

impl ManifestEntry for Arc<Manifest> {
    fn manifest(&self) -> &Manifest {
        &**self
    }
}

fn common_ancestor_by<M: ManifestEntry>(
    all: &[(ObjectId, M)],
    a: &ObjectId,
    b: &ObjectId,
) -> Option<ObjectId> {
    let graph: HashMap<[u8; 32], &(ObjectId, M)> =
        all.iter().map(|entry| (entry.0.hash, entry)).collect();
    let reach_a = reachable(&graph, a.hash);
    let reach_b = reachable(&graph, b.hash);
    // só pode ser devolvido quem está na lista (pais ausentes são histórico parcial)
    let common: Vec<[u8; 32]> = reach_a
        .intersection(&reach_b)
        .filter(|hash| graph.contains_key(*hash))
        .copied()
        .collect();
    // maximais: ninguém mais, entre os comuns, os tem como ancestral próprio
    let maximal = common.iter().filter(|candidate| {
        !common
            .iter()
            .any(|other| other != *candidate && reachable(&graph, *other).contains(*candidate))
    });
    maximal
        .filter_map(|hash| graph.get(hash))
        .max_by_key(|(id, manifest)| (manifest.manifest().counter, id.hash))
        .map(|(id, _)| *id)
}

/// Hashes alcançáveis a partir de `from` (ele mesmo incluso) por `base_version`/`merged_from`.
pub(crate) fn reachable<M: ManifestEntry>(
    graph: &HashMap<[u8; 32], &(ObjectId, M)>,
    from: [u8; 32],
) -> HashSet<[u8; 32]> {
    let mut seen = HashSet::new();
    let mut stack = vec![from];
    while let Some(hash) = stack.pop() {
        if !seen.insert(hash) {
            continue;
        }
        if let Some((_, manifest)) = graph.get(&hash) {
            let manifest = manifest.manifest();
            stack.extend(
                manifest
                    .base_version
                    .iter()
                    .chain(&manifest.merged_from)
                    .map(|parent| parent.0),
            );
        }
    }
    seen
}

/// Uma ponta que entra na fusão.
#[derive(Debug, Clone, Copy)]
pub struct Side<'a> {
    pub id: ObjectId,
    pub manifest: &'a Manifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictKind {
    /// Mudou nos dois lados, com conteúdos diferentes (inclui criado nos dois).
    BothEdited,
    /// Removido de um lado e editado do outro: a edição fica.
    DeletedVsEdited,
}

/// Um conflito. O `Debug` não mostra o caminho de conflito `secret` (P-46 3). O do perdedor
/// (`loser`) é escondido pelo `Debug` de `FileEntry`; com `loser: None` (remoção contra edição) o
/// `path` deste conflito é o único que leva o nome do arquivo. `copy_path` só existe no `vault`.
#[derive(Clone, PartialEq, Eq)]
pub struct Conflict {
    pub class: Class,
    /// Mesma regra de `FileEntry::path`: pode ser um nome legado com caracteres de formatação
    /// enganosos; quem o mostra a uma pessoa deve sanitizá-lo.
    pub path: String,
    pub kind: ConflictKind,
    /// A entrada que perdeu o lugar; `None` quando o perdedor é uma remoção.
    pub loser: Option<FileEntry>,
    /// Dispositivo do manifest de onde veio o perdedor.
    pub loser_device: String,
    /// Só na classe `vault`: caminho da cópia `.conflito-*` que entrou nos `files`.
    pub copy_path: Option<String>,
}

impl std::fmt::Debug for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // sem `..`: um campo novo na struct é erro de compilação aqui, não omissão calada
        let Conflict {
            class,
            path,
            kind,
            loser,
            loser_device,
            copy_path,
        } = self;
        f.debug_struct("Conflict")
            .field("class", class)
            .field("path", &crate::manifest::shown_path(*class, path))
            .field("kind", kind)
            .field("loser", loser)
            .field("loser_device", loser_device)
            .field("copy_path", copy_path)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// Estado fundido, em ordem estrita `(classe, path)`, já com as cópias `.conflito-*`.
    pub files: Vec<FileEntry>,
    pub conflicts: Vec<Conflict>,
}

/// Regra de decisão por arquivo da spec §7, comparando o `sha256` do texto claro. É simétrica:
/// `merge_files(b, x, y)` e `merge_files(b, y, x)` dão o mesmo resultado.
pub fn merge_files(base: &[FileEntry], left: Side, right: Side) -> Result<Merged, Error> {
    type Key<'a> = (Class, &'a str);
    fn index(files: &[FileEntry]) -> BTreeMap<Key<'_>, &FileEntry> {
        files
            .iter()
            .map(|f| ((f.class, f.path.as_str()), f))
            .collect()
    }
    /// Mesmo estado para a decisão: os dois ausentes, ou o mesmo texto claro.
    fn same(x: Option<&FileEntry>, y: Option<&FileEntry>) -> bool {
        match (x, y) {
            (None, None) => true,
            (Some(x), Some(y)) => x.sha256 == y.sha256,
            _ => false,
        }
    }

    let (base_ix, left_ix, right_ix) = (
        index(base),
        index(&left.manifest.files),
        index(&right.manifest.files),
    );
    let keys: BTreeSet<Key> = base_ix
        .keys()
        .chain(left_ix.keys())
        .chain(right_ix.keys())
        .copied()
        .collect();
    // quem leva o lugar num conflito: created_at maior, depois id maior (simétrico)
    let left_wins =
        (left.manifest.created_at, left.id.hash) > (right.manifest.created_at, right.id.hash);

    let mut files: Vec<FileEntry> = Vec::new();
    let mut conflicts: Vec<Conflict> = Vec::new();
    for key in keys {
        let (b, l, r) = (
            base_ix.get(&key).copied(),
            left_ix.get(&key).copied(),
            right_ix.get(&key).copied(),
        );
        if same(l, r) {
            // mesmo texto claro: com blobs diferentes (nonce), fica o de menor hash
            if let (Some(l), Some(r)) = (l, r) {
                files.push(if r.blob.0 < l.blob.0 { r } else { l }.clone());
            }
        } else if same(l, b) {
            files.extend(r.cloned());
        } else if same(r, b) {
            files.extend(l.cloned());
        } else {
            match (l, r) {
                (Some(l), Some(r)) => {
                    let (winner, loser, loser_side) = if left_wins {
                        (l, r, right)
                    } else {
                        (r, l, left)
                    };
                    files.push(winner.clone());
                    conflicts.push(Conflict {
                        class: key.0,
                        path: key.1.to_string(),
                        kind: ConflictKind::BothEdited,
                        loser: Some(loser.clone()),
                        loser_device: loser_side.manifest.device.clone(),
                        copy_path: None,
                    });
                }
                // removido de um lado, editado do outro: a edição fica
                (Some(kept), None) | (None, Some(kept)) => {
                    let remover = if l.is_none() { left } else { right };
                    files.push(kept.clone());
                    conflicts.push(Conflict {
                        class: key.0,
                        path: key.1.to_string(),
                        kind: ConflictKind::DeletedVsEdited,
                        loser: None,
                        loser_device: remover.manifest.device.clone(),
                        copy_path: None,
                    });
                }
                // os dois ausentes já caiu em `same(l, r)`
                (None, None) => {}
            }
        }
    }

    // cópias `.conflito-*` da classe vault, em ordem fixa (os conflitos já vêm ordenados)
    let mut taken: HashSet<(Class, String)> = files
        .iter()
        .map(|f| (f.class, f.path.to_lowercase()))
        .collect();
    let mut copies = Vec::new();
    for conflict in &mut conflicts {
        let (Class::Vault, ConflictKind::BothEdited, Some(loser)) =
            (conflict.class, &conflict.kind, &conflict.loser)
        else {
            continue;
        };
        let loser_at = if left_wins {
            right.manifest.created_at
        } else {
            left.manifest.created_at
        };
        let stamp = utc_stamp(loser_at);
        let base = conflict_copy_base(&conflict.path);
        let mut candidate = copy_path(&base, &conflict.loser_device, &stamp, None);
        let mut n = 2;
        while taken.contains(&(Class::Vault, candidate.to_lowercase())) {
            candidate = copy_path(&base, &conflict.loser_device, &stamp, Some(n));
            n += 1;
        }
        validate_path(&candidate)?;
        taken.insert((Class::Vault, candidate.to_lowercase()));
        copies.push(FileEntry {
            path: candidate.clone(),
            class: Class::Vault,
            ..loser.clone()
        });
        conflict.copy_path = Some(candidate);
    }
    files.extend(copies);
    files.sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));
    Ok(Merged { files, conflicts })
}

/// Caminho da cópia do perdedor: `<path>.conflito-<dispositivo>-<data>[-<n>].md` (corte em
/// `fit_copy_name`).
fn copy_path(path: &str, device: &str, stamp: &str, n: Option<usize>) -> String {
    let tail = match n {
        None => format!(".conflito-{device}-{stamp}.md"),
        Some(n) => format!(".conflito-{device}-{stamp}-{n}.md"),
    };
    fit_copy_name(path, &tail)
}

/// `<path><tail>`, com o nome cortado se o último componente não cabe em `MAX_COMPONENT_BYTES`
/// (P-26; também a cópia `config`/`secret` do `save_conflict_losers`, P-46 11).
///
/// O nome original é cortado numa fronteira de caractere e ganha `~<8 hex do sha256 do path
/// completo>` antes do sufixo, que fica inteiro. O hash é do `path` recebido (não do conteúdo; na
/// cópia `config`/`secret` já sem os caracteres de formatação enganosos) para o nome ser o mesmo
/// em qualquer dispositivo que funda o mesmo par (ADR 0014) e para dois
/// nomes longos que só diferem no trecho cortado não colidirem. Quando cabe, o nome é o de
/// sempre. A pasta não muda: um caminho inteiro acima de `MAX_PATH_BYTES` segue recusado por
/// `validate_path`.
pub(crate) fn fit_copy_name(path: &str, tail: &str) -> String {
    let (dir, name) = path
        .rsplit_once('/')
        .map_or(("", path), |(d, f)| (&path[..=d.len()], f));
    if name.len() + tail.len() <= MAX_COMPONENT_BYTES {
        return format!("{dir}{name}{tail}");
    }
    let digest = Sha256::digest(path.as_bytes());
    let hash: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    // sobra para o nome: o componente menos o sufixo, o `~` e os 8 hex
    let mut cut = MAX_COMPONENT_BYTES
        .saturating_sub(tail.len() + 1 + hash.len())
        .min(name.len());
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{dir}{}~{hash}{tail}", &name[..cut])
}

/// `AAAAMMDDTHHMMSSZ` em UTC a partir de milissegundos Unix (os ms são descartados; calendário
/// gregoriano proléptico, algoritmo `civil_from_days` de Howard Hinnant).
fn utc_stamp(millis: u64) -> String {
    let secs = millis / 1_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Hash32;
    use crate::FORMAT_VERSION;
    use std::collections::HashSet;

    // ---------- ajudantes (fusão) ----------

    fn h(b: u8) -> Hash32 {
        Hash32([b; 32])
    }

    /// Entrada cujo conteúdo é identificado por `content` (sha, blob e tamanho derivam dele).
    fn e(class: Class, path: &str, content: u8) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            class,
            blob: h(content.wrapping_add(100)),
            size: u64::from(content),
            sha256: h(content),
        }
    }

    fn v(path: &str, content: u8) -> FileEntry {
        e(Class::Vault, path, content)
    }

    fn mid(name: &str) -> ObjectId {
        ObjectId::of(crate::object::ObjectKind::Manifest, name.as_bytes())
    }

    fn manifest(device: &str, created_at: u64, mut files: Vec<FileEntry>) -> Manifest {
        files.sort_by(|a, b| (a.class, &a.path).cmp(&(b.class, &b.path)));
        Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: 1,
            base_version: None,
            merged_from: vec![],
            counter: 1,
            device: device.to_string(),
            created_at,
            files,
        }
    }

    type Spec<'a> = (&'a str, u64, Vec<FileEntry>);

    /// Funde `l` e `r` sobre `base`, e confere que a ordem dos lados não muda o resultado.
    fn run(base: &[FileEntry], l: Spec, r: Spec) -> Merged {
        try_run(base, l, r).unwrap()
    }

    fn try_run(base: &[FileEntry], l: Spec, r: Spec) -> Result<Merged, Error> {
        let (ml, mr) = (manifest(l.0, l.1, l.2), manifest(r.0, r.1, r.2));
        let left = Side {
            id: mid("left"),
            manifest: &ml,
        };
        let right = Side {
            id: mid("right"),
            manifest: &mr,
        };
        let forward = merge_files(base, left, right);
        assert_eq!(forward, merge_files(base, right, left), "simetria");
        forward
    }

    fn paths(m: &Merged) -> Vec<(Class, &str, u8)> {
        m.files
            .iter()
            .map(|f| (f.class, f.path.as_str(), f.sha256.0[0]))
            .collect()
    }

    // ---------- fusão: a tabela da spec §7 ----------

    #[test]
    fn unchanged_files_are_kept() {
        let base = [v("a.md", 1)];
        let m = run(&base, ("pa", 10, base.to_vec()), ("pb", 20, base.to_vec()));
        assert_eq!(paths(&m), [(Class::Vault, "a.md", 1)]);
        assert!(m.conflicts.is_empty());
    }

    #[test]
    fn a_change_on_only_one_side_is_applied() {
        let base = [v("a.md", 1), v("b.md", 1)];
        let m = run(
            &base,
            ("pa", 10, vec![v("a.md", 2), v("b.md", 1)]),
            ("pb", 20, vec![v("a.md", 1), v("b.md", 3)]),
        );
        assert_eq!(
            paths(&m),
            [(Class::Vault, "a.md", 2), (Class::Vault, "b.md", 3)]
        );
        assert!(m.conflicts.is_empty());
    }

    #[test]
    fn a_file_created_on_one_side_only_is_applied() {
        let m = run(&[], ("pa", 10, vec![v("novo.md", 5)]), ("pb", 20, vec![]));
        assert_eq!(paths(&m), [(Class::Vault, "novo.md", 5)]);
        assert!(m.conflicts.is_empty());
    }

    #[test]
    fn a_removal_on_one_side_is_applied_when_the_other_did_not_touch_it() {
        let base = [v("a.md", 1), v("b.md", 1)];
        let m = run(
            &base,
            ("pa", 10, vec![v("b.md", 1)]),
            ("pb", 20, base.to_vec()),
        );
        assert_eq!(paths(&m), [(Class::Vault, "b.md", 1)]);
        assert!(m.conflicts.is_empty());
    }

    #[test]
    fn removed_on_both_sides_stays_removed() {
        let m = run(&[v("a.md", 1)], ("pa", 10, vec![]), ("pb", 20, vec![]));
        assert!(m.files.is_empty() && m.conflicts.is_empty());
    }

    #[test]
    fn the_same_change_on_both_sides_is_not_a_conflict() {
        let m = run(
            &[v("a.md", 1)],
            ("pa", 10, vec![v("a.md", 2)]),
            ("pb", 20, vec![v("a.md", 2)]),
        );
        assert_eq!(paths(&m), [(Class::Vault, "a.md", 2)]);
        assert!(m.conflicts.is_empty());
    }

    /// Mesmo texto claro, blobs diferentes (nonce aleatório): fica o de menor hash de blob,
    /// qualquer que seja o lado.
    #[test]
    fn the_same_content_with_different_blobs_keeps_the_smaller_blob() {
        let mut a = v("a.md", 2);
        let mut b = v("a.md", 2);
        a.blob = h(9);
        b.blob = h(4);
        let m = run(&[v("a.md", 1)], ("pa", 10, vec![a]), ("pb", 20, vec![b]));
        assert_eq!(m.files.len(), 1);
        assert_eq!(m.files[0].blob, h(4));
        assert!(m.conflicts.is_empty());
    }

    #[test]
    fn both_created_the_same_path_with_different_content_is_a_conflict() {
        let m = run(
            &[],
            ("pa", 10, vec![v("a.md", 1)]),
            ("pb", 20, vec![v("a.md", 2)]),
        );
        assert_eq!(m.conflicts.len(), 1);
        assert_eq!(m.conflicts[0].kind, ConflictKind::BothEdited);
    }

    // ---------- fusão: conflito na classe vault ----------

    #[test]
    fn both_edited_in_the_vault_keeps_the_newer_in_place_and_a_conflict_copy_of_the_other() {
        let m = run(
            &[v("a.md", 1)],
            ("pc-a", 200_000, vec![v("a.md", 2)]),
            ("pc-b", 100_000, vec![v("a.md", 3)]),
        );
        // o vencedor é o de created_at maior (200 s, em ms); o perdedor (100 s) vira cópia
        let copy = "a.md.conflito-pc-b-19700101T000140Z.md";
        assert_eq!(
            paths(&m),
            [(Class::Vault, "a.md", 2), (Class::Vault, copy, 3)]
        );
        // a cópia reaproveita o blob do perdedor (sem recifrar)
        assert_eq!(m.files[1].blob, v("x", 3).blob);
        assert_eq!(
            m.conflicts,
            [Conflict {
                class: Class::Vault,
                path: "a.md".to_string(),
                kind: ConflictKind::BothEdited,
                loser: Some(v("a.md", 3)),
                loser_device: "pc-b".to_string(),
                copy_path: Some(copy.to_string()),
            }]
        );
    }

    #[test]
    fn the_conflict_copy_date_is_the_losers_created_at_in_utc() {
        // `created_at` é em milissegundos Unix
        let m = run(
            &[v("a.md", 1)],
            ("pc-a", 1_793_455_331_000, vec![v("a.md", 2)]),
            ("pc-b", 1_793_455_332_000, vec![v("a.md", 3)]),
        );
        assert_eq!(
            m.conflicts[0].copy_path.as_deref(),
            Some("a.md.conflito-pc-a-20261031T140211Z.md")
        );
        // ano bissexto: 2000-02-29T00:00:00Z
        let m = run(
            &[v("a.md", 1)],
            ("pc-a", 951_782_400_000, vec![v("a.md", 2)]),
            ("pc-b", 951_782_401_000, vec![v("a.md", 3)]),
        );
        assert_eq!(
            m.conflicts[0].copy_path.as_deref(),
            Some("a.md.conflito-pc-a-20000229T000000Z.md")
        );
    }

    /// 1_700_000_000_000 ms = 2023-11-14T22:13:20Z. Lido como segundos, o mesmo valor daria um
    /// ano de 5 dígitos no selo do `.conflito-*`.
    #[test]
    fn a_created_at_in_milliseconds_gives_a_four_digit_year_in_the_copy_name() {
        let m = run(
            &[v("a.md", 1)],
            ("pc-a", 1_700_000_000_000, vec![v("a.md", 2)]),
            ("pc-b", 1_700_000_005_000, vec![v("a.md", 3)]),
        );
        assert_eq!(
            m.conflicts[0].copy_path.as_deref(),
            Some("a.md.conflito-pc-a-20231114T221320Z.md")
        );
    }

    /// Os milissegundos do perdedor são descartados (truncamento, não arredondamento): nada de
    /// 22:13:21 para 22:13:20.999.
    #[test]
    fn the_milliseconds_of_the_loser_are_truncated_in_the_copy_name() {
        let m = run(
            &[v("a.md", 1)],
            ("pc-a", 1_700_000_000_999, vec![v("a.md", 2)]),
            ("pc-b", 1_700_000_002_000, vec![v("a.md", 3)]),
        );
        assert_eq!(
            m.conflicts[0].copy_path.as_deref(),
            Some("a.md.conflito-pc-a-20231114T221320Z.md")
        );
    }

    /// `utc_stamp` direto, nas bordas de segundo e de dia (entrada em ms).
    #[test]
    fn utc_stamp_reads_milliseconds_at_the_second_and_day_edges() {
        for (ms, expected) in [
            (0, "19700101T000000Z"),
            (999, "19700101T000000Z"),
            (1_000, "19700101T000001Z"),
            (86_399_999, "19700101T235959Z"),
            (86_400_000, "19700102T000000Z"),
            (1_700_000_000_000, "20231114T221320Z"),
            (1_793_455_331_999, "20261031T140211Z"),
        ] {
            assert_eq!(utc_stamp(ms), expected, "{ms} ms");
        }
    }

    /// O vencedor do conflito é decidido em ms: 1 ms de diferença basta, e a cópia leva o
    /// selo do perdedor. Os dois lados caem no mesmo segundo. O mesmo conflito roda nas duas
    /// orientações (cada manifest ora como `left`, ora como `right`, com ids diferentes): se o
    /// desempate fosse em segundos, o id decidiria e uma das orientações elegeria o outro.
    #[test]
    fn a_one_millisecond_difference_decides_the_winner_of_a_conflict() {
        let newer = || ("pc-a", 1_700_000_000_001, vec![v("a.md", 2)]);
        let older = || ("pc-b", 1_700_000_000_000, vec![v("a.md", 3)]);
        for (orientation, m) in [
            ("pc-a em left", run(&[v("a.md", 1)], newer(), older())),
            ("pc-a em right", run(&[v("a.md", 1)], older(), newer())),
        ] {
            // pc-a (…001) fica no lugar; pc-b (…000) vira cópia
            assert_eq!(m.files[0].sha256, h(2), "{orientation}");
            assert_eq!(m.conflicts[0].loser_device, "pc-b", "{orientation}");
            assert_eq!(
                m.conflicts[0].copy_path.as_deref(),
                Some("a.md.conflito-pc-b-20231114T221320Z.md"),
                "{orientation}"
            );
        }
    }

    /// Valor extremo que o parse do manifest aceita: o selo sai sem pânico.
    #[test]
    fn utc_stamp_does_not_panic_on_the_largest_created_at() {
        assert!(!utc_stamp(u64::MAX).is_empty());
    }

    #[test]
    fn the_copy_goes_next_to_the_original_in_its_folder() {
        let m = run(
            &[v("notas/x.md", 1)],
            ("pa", 20_000, vec![v("notas/x.md", 2)]),
            ("pb", 10_000, vec![v("notas/x.md", 3)]),
        );
        assert_eq!(
            m.conflicts[0].copy_path.as_deref(),
            Some("notas/x.md.conflito-pb-19700101T000010Z.md")
        );
    }

    /// Mesmo `created_at`: ganha o manifest de id maior; o resultado é o mesmo nos dois sentidos.
    #[test]
    fn a_created_at_tie_is_broken_by_the_larger_manifest_id() {
        let m = run(
            &[v("a.md", 1)],
            ("pa", 1_700_000_000_500, vec![v("a.md", 2)]),
            ("pb", 1_700_000_000_500, vec![v("a.md", 3)]),
        );
        let left_wins = mid("left").hash > mid("right").hash;
        let (winner, loser_device) = if left_wins { (2, "pb") } else { (3, "pa") };
        assert_eq!(m.files[0].sha256, h(winner));
        assert_eq!(m.conflicts[0].loser_device, loser_device);
    }

    #[test]
    fn a_taken_copy_name_gets_a_numeric_suffix_case_insensitively() {
        let taken = "a.md.conflito-pb-19700101T000010Z.md";
        let upper = taken.to_uppercase();
        let base = [v("a.md", 1), v(taken, 7), v(&upper, 8)];
        let m = run(
            &base,
            ("pa", 20_000, vec![v("a.md", 2), v(taken, 7), v(&upper, 8)]),
            ("pb", 10_000, vec![v("a.md", 3), v(taken, 7), v(&upper, 8)]),
        );
        assert_eq!(
            m.conflicts[0].copy_path.as_deref(),
            Some("a.md.conflito-pb-19700101T000010Z-2.md")
        );
        assert_eq!(m.files.len(), 4);
    }

    #[test]
    fn two_conflicts_get_independent_copies() {
        let base = [v("a.md", 1), v("b.md", 1)];
        let m = run(
            &base,
            ("pa", 20, vec![v("a.md", 2), v("b.md", 2)]),
            ("pb", 10, vec![v("a.md", 3), v("b.md", 3)]),
        );
        assert_eq!(m.conflicts.len(), 2);
        assert_eq!(m.files.len(), 4);
    }

    /// Funde um conflito `BothEdited` em `name` (o perdedor é `pa`, de `created_at` menor) e
    /// devolve o caminho da cópia.
    fn copy_of(name: &str, loser_device: &str) -> String {
        let m = run(
            &[v(name, 1)],
            (loser_device, 10_000, vec![v(name, 2)]),
            ("pb", 20_000, vec![v(name, 3)]),
        );
        assert_eq!(m.conflicts.len(), 1);
        let copy = m.conflicts[0].copy_path.clone().expect("copy_path");
        assert!(m.files.iter().any(|f| f.path == copy && f.sha256 == h(2)));
        validate_path(&copy).unwrap();
        copy
    }

    fn last_component(path: &str) -> &str {
        path.rsplit('/').next().unwrap()
    }

    // P-26: o nome da cópia não cabe num componente (255 bytes): encurta e acrescenta hash.

    #[test]
    fn a_long_name_gets_a_copy_that_fits_in_a_component() {
        let name = format!("{}.md", "n".repeat(250));
        let copy = copy_of(&name, "pa");
        let component = last_component(&copy);
        assert!(component.len() <= 255, "{}", component.len());
        assert!(
            component.ends_with(".conflito-pa-19700101T000010Z.md"),
            "{copy}"
        );
        let (prefix, _) = component.split_once(".conflito-").unwrap();
        let (kept, hash) = prefix.rsplit_once('~').expect("~<hash>");
        assert!(kept.starts_with("nnnn") && kept.len() > 100, "{kept}");
        assert!(
            hash.len() == 8 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "{hash}"
        );
    }

    #[test]
    fn a_short_name_keeps_the_copy_name_it_always_had() {
        assert_eq!(
            copy_of("a.md", "pa"),
            "a.md.conflito-pa-19700101T000010Z.md"
        );
        assert_eq!(
            copy_of("notas/x.md", "pa"),
            "notas/x.md.conflito-pa-19700101T000010Z.md"
        );
    }

    #[test]
    fn a_name_that_exactly_fits_is_not_shortened() {
        // 10 (`.conflito-`) + 2 + 1 + 16 + 3 (`.md`) = 32 bytes de sufixo
        let name = format!("{}.md", "n".repeat(255 - 32 - 3));
        let copy = copy_of(&name, "pa");
        assert_eq!(copy.len(), 255);
        assert_eq!(copy, format!("{name}.conflito-pa-19700101T000010Z.md"));
    }

    #[test]
    fn two_long_names_that_differ_only_at_the_end_get_different_copies() {
        let (a, b) = (
            format!("{}1.md", "x".repeat(250)),
            format!("{}2.md", "x".repeat(250)),
        );
        let m = run(
            &[v(&a, 1), v(&b, 1)],
            ("pa", 10, vec![v(&a, 2), v(&b, 2)]),
            ("pb", 20, vec![v(&a, 3), v(&b, 3)]),
        );
        let copies: Vec<_> = m
            .conflicts
            .iter()
            .filter_map(|c| c.copy_path.clone())
            .collect();
        assert_eq!(copies.len(), 2);
        assert!(copies.iter().all(|c| c.len() <= 255));
        // a distinção vem do hash do caminho, não do `-2` do laço de nomes ocupados
        assert!(copies.iter().all(|c| !c.ends_with("-2.md")), "{copies:?}");
        let hash_of = |c: &str| {
            let (stem, _) = c.split_once(".conflito-").unwrap();
            stem.rsplit('~').next().unwrap().to_string()
        };
        assert_ne!(hash_of(&copies[0]), hash_of(&copies[1]));
    }

    #[test]
    fn the_cut_never_splits_a_multibyte_character_and_keeps_the_directory() {
        // `é` tem 2 bytes: o corte cai ora numa fronteira, ora no meio de um caractere
        for extra in ["", "a"] {
            let name = format!("{extra}{}.md", "é".repeat(125));
            let copy = copy_of(&format!("notas/{name}"), "pa");
            assert!(copy.starts_with("notas/"), "{copy}");
            assert!(last_component(&copy).len() <= 255);
        }
    }

    #[test]
    fn a_taken_name_with_a_suffix_still_fits_with_the_longest_device() {
        let device = "d".repeat(64);
        // sem `-n` a cópia cabe em exatos 255 bytes; o `-2` estouraria
        let name = format!("{}.md", "n".repeat(255 - (10 + 64 + 1 + 16 + 3) - 3));
        let first = format!("{name}.conflito-{device}-19700101T000010Z.md");
        assert_eq!(first.len(), 255);
        let m = run(
            &[v(&name, 1), v(&first, 7)],
            (device.as_str(), 10_000, vec![v(&name, 2), v(&first, 7)]),
            ("pb", 20_000, vec![v(&name, 3), v(&first, 7)]),
        );
        let copy = m.conflicts[0].copy_path.clone().unwrap();
        assert_ne!(copy, first);
        assert!(copy.len() <= 255, "{}", copy.len());
        assert!(copy.ends_with("-2.md"), "{copy}");
        assert_eq!(m.files.len(), 3);
    }

    #[test]
    fn a_whole_path_over_the_limit_is_still_an_error_not_a_lost_file() {
        // o componente cabe; é o caminho inteiro que passa de 4096 com o sufixo
        let dir = vec!["d".repeat(203); 20].join("/");
        let name = format!("{dir}/a.md");
        assert!(name.len() <= 4096);
        let result = try_run(
            &[v(&name, 1)],
            ("pa", 10, vec![v(&name, 2)]),
            ("pb", 20, vec![v(&name, 3)]),
        );
        assert!(matches!(result, Err(Error::InvalidPath(_))), "{result:?}");
    }

    /// P-42b (auditoria, item 2): o manifest aceita um nome legado com caractere enganoso, e o
    /// `merge` não pode travar por causa dele. O vencedor mantém o nome que já tinha; a **cópia de
    /// conflito** é um nome novo e sai sem o caractere. (`try_run` já confere que as duas
    /// orientações dão o mesmo resultado: é o que faz dois dispositivos chegarem ao mesmo nome.)
    #[test]
    fn a_conflict_copy_of_a_legacy_spoofing_name_is_saved_without_the_character() {
        let name = "nota\u{200B}.md";
        let m = run(
            &[v(name, 1)],
            ("pa", 10, vec![v(name, 2)]),
            ("pb", 20, vec![v(name, 3)]),
        );
        let copy = m.conflicts[0].copy_path.clone().unwrap();
        assert!(copy.starts_with("nota.md.conflito-pa-"), "{copy}");
        validate_path(&copy).unwrap();
        assert!(
            m.files.iter().any(|f| f.path == name),
            "o vencedor mantém o nome"
        );
        assert!(m.files.iter().any(|f| f.path == copy), "{copy}");
    }

    /// Item 2, o caso em que o nome limpo seria inválido: a cópia vai para um nome de reserva
    /// `conflito~<8 hex>` na raiz, em vez de travar o `merge`.
    #[test]
    fn a_conflict_copy_whose_cleaned_name_would_be_invalid_gets_a_reserve_name() {
        for name in ["d/\u{200B}/x.md", "CO\u{200B}N.md", "x.\u{200B}"] {
            let m = run(
                &[v(name, 1)],
                ("pa", 10, vec![v(name, 2)]),
                ("pb", 20, vec![v(name, 3)]),
            );
            let copy = m.conflicts[0].copy_path.clone().unwrap();
            assert!(copy.starts_with("conflito~"), "{name:?} -> {copy}");
            assert!(copy.contains(".conflito-pa-"), "{name:?} -> {copy}");
            validate_path(&copy).unwrap();
            assert!(m.files.iter().any(|f| f.path == name), "{name:?}");
        }
    }

    // ---------- fusão: classes config e secret (ADR 0010) ----------

    #[test]
    fn config_and_secret_conflicts_keep_the_winner_and_make_no_copy_entry() {
        for class in [Class::Config, Class::Secret] {
            let m = run(
                &[e(class, "x.json", 1)],
                ("pa", 20, vec![e(class, "x.json", 2)]),
                ("pb", 10, vec![e(class, "x.json", 3)]),
            );
            assert_eq!(paths(&m), [(class, "x.json", 2)], "{class:?}");
            assert_eq!(
                m.conflicts,
                [Conflict {
                    class,
                    path: "x.json".to_string(),
                    kind: ConflictKind::BothEdited,
                    loser: Some(e(class, "x.json", 3)),
                    loser_device: "pb".to_string(),
                    copy_path: None,
                }]
            );
        }
    }

    // ---------- fusão: removido de um lado, editado do outro ----------

    #[test]
    fn deleted_on_one_side_and_edited_on_the_other_keeps_the_edit_and_records_it() {
        let m = run(
            &[v("a.md", 1)],
            ("pa", 10, vec![]),
            ("pb", 20, vec![v("a.md", 2)]),
        );
        assert_eq!(paths(&m), [(Class::Vault, "a.md", 2)]);
        assert_eq!(
            m.conflicts,
            [Conflict {
                class: Class::Vault,
                path: "a.md".to_string(),
                kind: ConflictKind::DeletedVsEdited,
                loser: None,
                loser_device: "pa".to_string(),
                copy_path: None,
            }]
        );
    }

    #[test]
    fn the_edit_wins_over_the_deletion_even_when_the_deletion_is_newer() {
        let m = run(
            &[v("a.md", 1)],
            ("pa", 999, vec![]),
            ("pb", 1, vec![v("a.md", 2)]),
        );
        assert_eq!(paths(&m), [(Class::Vault, "a.md", 2)]);
        assert_eq!(m.conflicts[0].kind, ConflictKind::DeletedVsEdited);
    }

    // ---------- fusão: classes e ordem ----------

    #[test]
    fn the_same_path_in_different_classes_is_independent() {
        let base = [v("config.toml", 1), e(Class::Config, "config.toml", 1)];
        let m = run(
            &base,
            (
                "pa",
                10,
                vec![v("config.toml", 2), e(Class::Config, "config.toml", 1)],
            ),
            (
                "pb",
                20,
                vec![v("config.toml", 1), e(Class::Config, "config.toml", 3)],
            ),
        );
        assert_eq!(
            paths(&m),
            [
                (Class::Vault, "config.toml", 2),
                (Class::Config, "config.toml", 3)
            ]
        );
        assert!(m.conflicts.is_empty());
    }

    #[test]
    fn an_empty_base_makes_every_difference_a_conflict() {
        // histórico parcial: sem ancestral, nada pode ser dado como "só um lado mudou"
        let m = run(
            &[],
            ("pa", 10, vec![v("a.md", 1), v("b.md", 5)]),
            ("pb", 20, vec![v("a.md", 2), v("b.md", 5)]),
        );
        assert_eq!(m.conflicts.len(), 1);
        assert_eq!(m.conflicts[0].path, "a.md");
        assert_eq!(m.files.len(), 3); // a.md, a.md.conflito-*, b.md
    }

    // ---------- fusão: propriedades ----------

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn random_files(rng: &mut Rng) -> Vec<FileEntry> {
        let mut out = Vec::new();
        for class in [Class::Vault, Class::Config, Class::Secret] {
            for path in ["a.md", "b.md", "d/c.md"] {
                if !rng.next().is_multiple_of(3) {
                    out.push(e(class, path, 1 + (rng.next() % 3) as u8));
                }
            }
        }
        out
    }

    fn key(f: &FileEntry) -> (Class, &str) {
        (f.class, f.path.as_str())
    }

    /// Sobre bases e lados aleatórios: simétrica (já conferido por `run`), válida como
    /// manifest, idempotente e, acima de tudo, **nenhum conteúdo some em silêncio**.
    #[test]
    fn random_merges_are_valid_and_never_lose_content() {
        let mut rng = Rng(0x00C0_FFEE_1234_5678);
        for round in 0..500 {
            let base = random_files(&mut rng);
            let left = random_files(&mut rng);
            let right = random_files(&mut rng);
            let ts = |rng: &mut Rng| [10u64, 20, 20][(rng.next() % 3) as usize];
            let (lt, rt) = (ts(&mut rng), ts(&mut rng));
            let m = run(&base, ("pa", lt, left.clone()), ("pb", rt, right.clone()));

            // 1. o resultado cabe num manifest válido (ordem, unicidade, nomes)
            let candidate = manifest("pa", 1, m.files.clone());
            assert_eq!(candidate.validate(), Ok(()), "round {round}");
            assert_eq!(candidate.files, m.files, "round {round}: ordem");

            // 2. nenhum conteúdo some: todo sha de um lado está no resultado, é um perdedor
            //    registrado, ou é igual à base (esse lado não mexeu, e o outro lado decidiu
            //    mudar ou remover)
            let kept: HashSet<Hash32> = m
                .files
                .iter()
                .map(|f| f.sha256)
                .chain(
                    m.conflicts
                        .iter()
                        .filter_map(|c| c.loser.as_ref().map(|f| f.sha256)),
                )
                .collect();
            for mine in [&left, &right] {
                for f in mine {
                    if kept.contains(&f.sha256) {
                        continue;
                    }
                    let in_base = base
                        .iter()
                        .any(|b| key(b) == key(f) && b.sha256 == f.sha256);
                    assert!(in_base, "round {round}: perdeu {f:?}");
                }
            }

            // 3. cada cópia citada num conflito existe nos files com o blob do perdedor
            for c in &m.conflicts {
                if let Some(copy) = &c.copy_path {
                    let entry = m.files.iter().find(|f| f.path == *copy).unwrap();
                    assert_eq!(Some(entry.blob), c.loser.as_ref().map(|l| l.blob));
                }
            }

            // 4. idempotente: dois lados iguais não geram conflito e dão o próprio estado
            let same = run(&base, ("pa", lt, left.clone()), ("pb", rt, left.clone()));
            assert!(same.conflicts.is_empty(), "round {round}");
            assert_eq!(same.files, manifest("pa", 1, left.clone()).files);
        }
    }

    // ---------- ancestral comum ----------

    fn g(name: &str, counter: u64, base: Option<&str>, merged: &[&str]) -> (ObjectId, Manifest) {
        let mut m = manifest("d", 0, vec![]);
        m.counter = counter;
        m.base_version = base.map(|b| Hash32(mid(b).hash));
        m.merged_from = merged.iter().map(|x| Hash32(mid(x).hash)).collect();
        (mid(name), m)
    }

    fn anc(all: &[(ObjectId, Manifest)], a: &str, b: &str) -> Option<ObjectId> {
        let forward = common_ancestor(all, &mid(a), &mid(b));
        assert_eq!(forward, common_ancestor(all, &mid(b), &mid(a)), "simetria");
        forward
    }

    #[test]
    fn two_children_of_the_same_base_meet_at_the_base() {
        let all = [
            g("a", 1, None, &[]),
            g("b", 2, Some("a"), &[]),
            g("c", 2, Some("a"), &[]),
        ];
        assert_eq!(anc(&all, "b", "c"), Some(mid("a")));
    }

    #[test]
    fn a_manifest_and_its_descendant_meet_at_the_manifest_itself() {
        let all = [
            g("a", 1, None, &[]),
            g("b", 2, Some("a"), &[]),
            g("c", 3, Some("b"), &[]),
        ];
        assert_eq!(anc(&all, "b", "c"), Some(mid("b")));
        assert_eq!(anc(&all, "c", "c"), Some(mid("c")));
    }

    #[test]
    fn unrelated_roots_or_a_missing_history_have_no_common_ancestor() {
        let all = [g("a", 1, None, &[]), g("b", 1, None, &[])];
        assert_eq!(anc(&all, "a", "b"), None);
        let partial = [
            g("x", 5, Some("nunca-visto"), &[]),
            g("y", 5, Some("nunca-visto"), &[]),
        ];
        assert_eq!(anc(&partial, "x", "y"), None);
    }

    #[test]
    fn merge_parents_count_as_ancestors() {
        // m funde b e c; d sai de b: o mais próximo de m e d é b
        let all = [
            g("a", 1, None, &[]),
            g("b", 2, Some("a"), &[]),
            g("c", 2, Some("a"), &[]),
            g("m", 3, Some("b"), &["c"]),
            g("d", 3, Some("b"), &[]),
        ];
        assert_eq!(anc(&all, "m", "d"), Some(mid("b")));
        // e c só é alcançado por `merged_from`
        assert_eq!(anc(&all, "m", "c"), Some(mid("c")));
    }

    /// Fusões cruzadas: m1 e m2 fundem b e c em sentidos opostos. b e c são ancestrais comuns
    /// maximais; o desempate é fixo, qualquer que seja a ordem dos argumentos.
    #[test]
    fn criss_cross_merges_pick_one_maximal_ancestor_deterministically() {
        let all = [
            g("a", 1, None, &[]),
            g("b", 2, Some("a"), &[]),
            g("c", 2, Some("a"), &[]),
            g("m1", 3, Some("b"), &["c"]),
            g("m2", 3, Some("c"), &["b"]),
            g("x", 4, Some("m1"), &[]),
            g("y", 4, Some("m2"), &[]),
        ];
        let expected = if mid("b").hash > mid("c").hash {
            mid("b")
        } else {
            mid("c")
        };
        assert_eq!(anc(&all, "x", "y"), Some(expected));
    }

    /// O `counter` é conveniência, não causalidade: um ancestral com contador maior que o do
    /// descendente não pode ser escolhido no lugar do mais próximo.
    #[test]
    fn counter_does_not_decide_which_ancestor_is_closest() {
        let all = [
            g("a", 9, None, &[]),
            g("b", 1, Some("a"), &[]),
            g("c", 2, Some("b"), &[]),
            g("d", 2, Some("b"), &[]),
        ];
        assert_eq!(anc(&all, "c", "d"), Some(mid("b")));
    }

    /// Grafos aleatórios: o resultado, quando existe, é ancestral dos dois e maximal; é `None`
    /// só quando não há ancestral comum; e não depende da ordem da lista nem dos argumentos.
    #[test]
    fn random_graphs_give_a_maximal_common_ancestor_in_any_order() {
        fn reach(all: &[(ObjectId, Manifest)], from: &ObjectId) -> HashSet<[u8; 32]> {
            let mut seen = HashSet::new();
            let mut stack = vec![from.hash];
            while let Some(hash) = stack.pop() {
                if !seen.insert(hash) {
                    continue;
                }
                if let Some((_, m)) = all.iter().find(|(id, _)| id.hash == hash) {
                    stack.extend(m.base_version.iter().chain(&m.merged_from).map(|p| p.0));
                }
            }
            seen
        }
        let mut rng = Rng(0xBADC_0DE5_1357_9BDF);
        for round in 0..200 {
            let n = 2 + (rng.next() % 10) as usize;
            let names: Vec<String> = (0..n).map(|i| format!("g{round}-{i}")).collect();
            let mut all = Vec::new();
            for i in 0..n {
                let base = (i > 0 && !rng.next().is_multiple_of(4))
                    .then(|| names[(rng.next() as usize) % i].as_str());
                let merged: Vec<&str> = if i > 1 && rng.next().is_multiple_of(3) {
                    vec![names[(rng.next() as usize) % i].as_str()]
                } else {
                    vec![]
                };
                // contadores embaralhados de propósito: não coincidem com a causalidade
                all.push(g(&names[i], rng.next() % 5, base, &merged));
            }
            for _ in 0..6 {
                let a = &names[(rng.next() as usize) % n];
                let b = &names[(rng.next() as usize) % n];
                let (ra, rb) = (reach(&all, &mid(a)), reach(&all, &mid(b)));
                let common: HashSet<_> = ra.intersection(&rb).copied().collect();
                let got = anc(&all, a, b);
                match got {
                    None => assert!(
                        !common
                            .iter()
                            .any(|h| all.iter().any(|(id, _)| id.hash == *h)),
                        "round {round}: havia ancestral comum"
                    ),
                    Some(id) => {
                        assert!(common.contains(&id.hash), "round {round}: não é comum");
                        // maximal: nenhum outro ancestral comum o tem como ancestral
                        for other in common.iter().filter(|h| **h != id.hash) {
                            let other_id = ObjectId {
                                kind: crate::object::ObjectKind::Manifest,
                                hash: *other,
                            };
                            assert!(
                                !reach(&all, &other_id).contains(&id.hash),
                                "round {round}: {id:?} não é maximal"
                            );
                        }
                    }
                }
                let mut shuffled = all.clone();
                for k in (1..shuffled.len()).rev() {
                    shuffled.swap(k, (rng.next() as usize) % (k + 1));
                }
                assert_eq!(anc(&shuffled, a, b), got, "round {round}: ordem da lista");
            }
        }
    }

    /// P-46 3: o `Debug` de um conflito `secret` não mostra o caminho (nem o do perdedor), e o de
    /// um conflito `vault` o mostra.
    #[test]
    fn debug_of_a_conflict_hides_the_path_only_for_the_secret_class() {
        let mut wrong: Vec<String> = Vec::new();
        for (class, hidden) in [
            (Class::Secret, true),
            (Class::Config, false),
            (Class::Vault, false),
        ] {
            let path = "oauth/token-github.json";
            let conflict = Conflict {
                class,
                path: path.to_string(),
                kind: ConflictKind::BothEdited,
                loser: Some(e(class, path, 7)),
                loser_device: "pa".to_string(),
                copy_path: None,
            };
            let text = format!("{conflict:?}");
            if text.contains("token-github") == hidden {
                wrong.push(format!("{class:?}: {text}"));
            }
            // o perdedor é um `FileEntry`: o `sha256` dele (`h(7)`) segue a mesma regra do caminho
            if text.contains(&format!("sha256: {:?}", h(7))) == hidden {
                wrong.push(format!("{class:?}: sha256 do perdedor: {text}"));
            }
            for must in [
                "loser_device: \"pa\"",
                "BothEdited",
                &format!("class: {class:?}"),
                "loser: Some(",
                "copy_path: None",
            ] {
                if !text.contains(must) {
                    wrong.push(format!("{class:?}: falta {must:?}: {text}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// P-46 3: conflito de remoção contra edição não tem perdedor com texto (`loser: None`): o
    /// `path` do próprio conflito é o único que leva o nome do arquivo, e o `secret` não o mostra.
    #[test]
    fn debug_of_a_deleted_vs_edited_secret_conflict_hides_the_only_path_it_has() {
        let conflict = Conflict {
            class: Class::Secret,
            path: "oauth/token-github.json".to_string(),
            kind: ConflictKind::DeletedVsEdited,
            loser: None,
            loser_device: "pa".to_string(),
            copy_path: None,
        };
        let text = format!("{conflict:?}");
        assert!(!text.contains("token-github"), "{text}");
        assert!(
            text.contains("DeletedVsEdited") && text.contains("loser: None"),
            "{text}"
        );
    }
}
