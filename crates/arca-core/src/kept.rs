//! Listar e apagar os originais que a recuperação de um `apply` interrompido não pôde devolver
//! (`.arca-kept-<16 hex do sha256>`, P-33 item 5). `Engine::recover` deixa o arquivo na pasta da
//! classe e devolve só o caminho; na classe `secret` pode ser um token antigo. Aqui se vê o que
//! existe e se apaga o que o consumidor escolher.
//!
//! O `clear` **não confia no que o chamador mandou**: refaz tudo a partir do disco e só apaga um
//! arquivo regular, sob uma raiz ligada, com nome no padrão e conteúdo que ainda tem o hash do
//! nome. Um arquivo que a pessoa editou nunca é apagado.

use crate::apply::sha_in_limited;
use crate::dirfd::{Folder, ListedKind, OpenError};
use crate::engine::EngineError;
use crate::losers::{cut_folders, remove_in, ClearReport, Skip, MAX_DEPTH};
use crate::manifest::Class;
use crate::scan::MAX_FILE_BYTES;
use std::collections::HashSet;
use std::io;
use std::path::{Component, Path, PathBuf};

fn io_error(e: io::Error) -> EngineError {
    EngineError::Io(e.kind())
}

/// `.arca-kept-<16 hex minúsculos>` -> os 8 bytes do hash do nome (o mesmo critério de
/// `is_reserved_name`).
fn parse_name(name: &str) -> Option<[u8; 8]> {
    let hex = name.strip_prefix(".arca-kept-")?;
    if hex.len() != 16 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut prefix = [0u8; 8];
    for (byte, pair) in prefix.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(prefix)
}

fn collect(
    class: Class,
    root: &Path,
    folder: &Folder,
    rel: &Path,
    depth: usize,
    out: &mut Vec<KeptOriginal>,
) -> Result<(), EngineError> {
    // mais fundo que o teto de um `path` do manifest não é nosso (e uma árvore profunda de
    // propósito estouraria a pilha)
    if depth > MAX_DEPTH {
        return Ok(());
    }
    // a pasta é lida pelo descritor aberto (`Folder::list_skipping_gone` não segue link em cada
    // entrada e pula a que sumiu entre a listagem e o `statat`, como antes; P-41)
    let listed = folder.list_skipping_gone().map_err(io_error)?;
    for entry in listed {
        let name = entry.name;
        let child_rel = rel.join(&name);
        match entry.kind {
            ListedKind::Folder => match folder.open_child(&name) {
                Ok(child) => collect(class, root, &child, &child_rel, depth + 1, out)?,
                Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
                Err(OpenError::NotAFolder) => {}
                Err(OpenError::Io(e)) => return Err(io_error(e)),
            },
            ListedKind::File { len } => {
                let Some(name) = name.to_str() else {
                    continue;
                };
                let Some(prefix) = parse_name(name) else {
                    continue;
                };
                // acima do teto da arca não é um original dela: não se lê (seria só custo)
                let edited = if len > MAX_FILE_BYTES {
                    true
                } else {
                    // some entre a listagem e a leitura: não está mais lá; no Unix, link, pasta,
                    // FIFO, maior que o teto ou arquivo que cresce: `LocalChanges`, sem seguir
                    // link (fora do Unix, como o `sha256_limited` do `Folder` por caminho)
                    match sha_in_limited(folder, name, MAX_FILE_BYTES - 1)? {
                        Some(sha) => sha.0[..8] != prefix,
                        None => continue,
                    }
                };
                out.push(KeptOriginal {
                    class,
                    file: root.join(&child_rel),
                    sha_prefix: prefix,
                    edited,
                });
            }
            ListedKind::Link | ListedKind::Other => {}
        }
    }
    Ok(())
}

/// Um original guardado que existe em disco. O `Debug` não mostra `file` nem `sha_prefix` de
/// original `secret` (o nome `.arca-kept-<hex>` leva o mesmo prefixo; P-46 3).
#[derive(Clone, PartialEq, Eq)]
pub struct KeptOriginal {
    pub class: Class,
    /// Onde o arquivo está.
    pub file: PathBuf,
    /// Primeiros 8 bytes do `sha256` do conteúdo, como no nome.
    pub sha_prefix: [u8; 8],
    /// O conteúdo atual não bate mais com o hash do nome: a pessoa editou. Nunca é apagado.
    pub edited: bool,
}

impl std::fmt::Debug for KeptOriginal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // sem `..`: um campo novo na struct é erro de compilação aqui, não omissão calada
        let KeptOriginal {
            class,
            file,
            sha_prefix,
            edited,
        } = self;
        let secret = *class == Class::Secret;
        let file: &dyn std::fmt::Debug = if secret {
            &crate::manifest::REDACTED
        } else {
            file
        };
        let sha_prefix: &dyn std::fmt::Debug = if secret {
            &crate::manifest::REDACTED
        } else {
            sha_prefix
        };
        f.debug_struct("KeptOriginal")
            .field("class", class)
            .field("file", file)
            .field("sha_prefix", sha_prefix)
            .field("edited", edited)
            .finish()
    }
}

/// Os originais guardados sob as raízes ligadas, em ordem estável (por caminho).
pub(crate) fn list(roots: &[(Class, PathBuf)]) -> Result<Vec<KeptOriginal>, EngineError> {
    let mut out = Vec::new();
    // pastas iguais ou aninhadas fazem a varredura alcançar o mesmo arquivo mais de uma vez
    // (P-46 b): fica uma entrada por arquivo, a da raiz mais funda (a classe mais específica;
    // `secret` dentro de `vault` continua `secret`). Raízes iguais: a de menor ordem, porque o
    // `sort_by_key` é estável e `roots` vem na ordem das classes.
    let mut deepest_first: Vec<&(Class, PathBuf)> = roots.iter().collect();
    deepest_first.sort_by_key(|(_, root)| std::cmp::Reverse(root.components().count()));
    for (class, root) in deepest_first {
        // a raiz escolhida pelo consumidor pode passar por link (`open_beneath` segue a base);
        // a árvore abaixo dela é lida pelo descritor, sem seguir link em cada entrada
        match Folder::open_beneath(root, Path::new("")) {
            Ok(folder) => collect(*class, root, &folder, Path::new(""), 0, &mut out)?,
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(OpenError::NotAFolder) => {
                return Err(EngineError::Io(io::ErrorKind::NotADirectory))
            }
            Err(OpenError::Io(e)) => return Err(io_error(e)),
        }
    }
    let mut seen = HashSet::new();
    out.retain(|item| seen.insert(item.file.clone()));
    out.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(out)
}

/// As pastas onde `list` parou de descer sob as raízes ligadas (ver `losers::cut_folders`, que
/// também diz o que a pasta anotada **não** prova e que o erro de E/S falha fechado), em ordem
/// estável. Duas classes com a mesma pasta a percorrem duas vezes: o `dedup` tira a repetição.
pub(crate) fn list_too_deep(roots: &[(Class, PathBuf)]) -> Result<Vec<PathBuf>, EngineError> {
    let mut out = Vec::new();
    for (_, root) in roots {
        cut_folders(root, 0, &mut out)?;
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Apaga os itens de `items` que ainda são o que a recuperação guardou. Nada do que o chamador
/// mandou vale (`class`, `sha_prefix`, `edited`): a raiz, o nome e o hash vêm do caminho e do
/// disco.
pub(crate) fn clear(
    roots: &[(Class, PathBuf)],
    items: &[KeptOriginal],
) -> Result<ClearReport, EngineError> {
    let mut report = ClearReport::default();
    for item in items {
        let file = &item.file;
        let skip = |report: &mut ClearReport, why| report.skipped.push((file.clone(), why));
        // sob alguma raiz ligada, só com componentes normais (sem `..`)
        let found = roots.iter().find_map(|(_, root)| {
            let relative = file.strip_prefix(root).ok()?;
            let normal = relative
                .components()
                .all(|c| matches!(c, Component::Normal(_)));
            (normal && relative.components().count() >= 1).then_some((root, relative))
        });
        let Some((root, relative)) = found else {
            skip(&mut report, Skip::NotACopy);
            continue;
        };
        let Some(name) = file.file_name().and_then(|n| n.to_str()) else {
            skip(&mut report, Skip::NotACopy);
            continue;
        };
        let Some(prefix) = parse_name(name) else {
            skip(&mut report, Skip::NotACopy);
            continue;
        };
        // a pasta é aberta uma vez, sem seguir link, e tudo o que vem depois age nela
        let parent_relative = relative.parent().unwrap_or(Path::new(""));
        let folder = match Folder::open_beneath(root, parent_relative) {
            Ok(folder) => folder,
            Err(OpenError::NotAFolder) => {
                skip(&mut report, Skip::NotACopy);
                continue;
            }
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                skip(&mut report, Skip::Gone);
                continue;
            }
            Err(OpenError::Io(e)) => {
                skip(&mut report, Skip::Failed(e.kind()));
                continue;
            }
        };
        match folder.stat(name) {
            Ok(entry) if entry.is_file => {}
            Ok(_) => {
                skip(&mut report, Skip::NotACopy);
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                skip(&mut report, Skip::Gone);
                continue;
            }
            Err(e) => {
                skip(&mut report, Skip::Failed(e.kind()));
                continue;
            }
        }
        let parent = file.parent().unwrap_or(root);
        // mover, conferir o hash do que moveu e só então apagar; o que não bate volta
        match remove_in(&folder, name, parent, prefix, &mut report.kept) {
            Ok(None) => report.removed += 1,
            Ok(Some(why)) => skip(&mut report, why),
            Err(EngineError::Io(kind)) => skip(&mut report, Skip::Failed(kind)),
            Err(_) => skip(&mut report, Skip::Failed(io::ErrorKind::Other)),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::losers::Skip;
    use crate::testutil::TempDir;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::Path;

    fn prefix(content: &[u8]) -> [u8; 8] {
        Sha256::digest(content)[..8].try_into().unwrap()
    }

    fn kept_name(content: &[u8]) -> String {
        let hex: String = prefix(content).iter().map(|b| format!("{b:02x}")).collect();
        format!(".arca-kept-{hex}")
    }

    /// Grava um original guardado como a recuperação o deixa: `<pasta>/.arca-kept-<hex>`.
    fn put(dir: &Path, content: &[u8]) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let file = dir.join(kept_name(content));
        fs::write(&file, content).unwrap();
        file
    }

    fn roots(vault: &Path, secret: &Path) -> Vec<(Class, PathBuf)> {
        vec![
            (Class::Vault, vault.to_path_buf()),
            (Class::Secret, secret.to_path_buf()),
        ]
    }

    fn item(class: Class, file: &Path, content: &[u8]) -> KeptOriginal {
        KeptOriginal {
            class,
            file: file.to_path_buf(),
            sha_prefix: prefix(content),
            edited: false,
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut out: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        out.sort();
        out
    }

    // ---------- list ----------

    #[test]
    fn list_finds_the_kept_files_of_every_enabled_root_in_stable_order() {
        let tmp = TempDir::new();
        let (vault, secret) = (tmp.path().join("vault"), tmp.path().join("secret"));
        let in_secret = put(&secret, b"token-velho");
        let in_sub = put(&vault.join("sub"), b"nota-velha");
        let listed = list(&roots(&vault, &secret)).unwrap();
        assert_eq!(
            listed,
            // por caminho: `secret/...` vem antes de `vault/...`, qualquer que seja a ordem das raízes
            vec![
                item(Class::Secret, &in_secret, b"token-velho"),
                item(Class::Vault, &in_sub, b"nota-velha"),
            ]
        );
    }

    #[test]
    fn list_flags_a_file_the_person_edited() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"token-velho");
        fs::write(&file, b"editado pela pessoa").unwrap();
        let listed = list(&[(Class::Secret, secret)]).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].edited);
        assert_eq!(listed[0].sha_prefix, prefix(b"token-velho"));
    }

    /// P-41 (mesma classe, menores): o nome vira link entre o `symlink_metadata` e a leitura por
    /// caminho; a leitura antiga seguia o link e dava o original por não editado.
    #[cfg(unix)]
    #[test]
    fn a_kept_file_swapped_for_a_link_between_the_listing_and_the_read_is_refused() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"token-velho");
        let target = outside.path().join("fora");
        fs::write(&target, b"token-velho").unwrap();
        let (hook_file, hook_target) = (file, target);
        let _hook = crate::apply::install_hash_pre_open_hook(move || {
            fs::remove_file(&hook_file).unwrap();
            std::os::unix::fs::symlink(&hook_target, &hook_file).unwrap();
        });
        assert_eq!(
            list(&[(Class::Secret, secret)]),
            Err(EngineError::LocalChanges)
        );
    }

    /// P-41: a cópia que some entre a listagem e a leitura é pulada, e a vizinha que some entre
    /// o `readdir` e o `statat` não derruba a listagem.
    #[cfg(unix)]
    #[test]
    fn a_file_that_vanishes_during_the_listing_does_not_fail_it() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"token-velho");
        fs::write(secret.join("vizinho"), b"x").unwrap();
        {
            let gone = secret.join("vizinho");
            crate::dirfd::probe::set_list_entry_hook(Some(Box::new(move |name| {
                if name == std::ffi::OsStr::new("vizinho") {
                    let _ = fs::remove_file(&gone);
                }
            })));
            let listed = list(&[(Class::Secret, secret.clone())]);
            crate::dirfd::probe::set_list_entry_hook(None);
            assert_eq!(listed.unwrap().len(), 1);
            assert!(!secret.join("vizinho").exists());
        }
        let hook_file = file.clone();
        let _hook = crate::apply::install_hash_pre_open_hook(move || {
            fs::remove_file(&hook_file).unwrap();
        });
        assert_eq!(list(&[(Class::Secret, secret)]).unwrap(), vec![]);
        assert!(!file.exists());
    }

    /// P-41: original acima do teto da arca entra como editado, sem ser lido.
    #[cfg(unix)]
    #[test]
    fn a_kept_file_above_the_size_cap_is_edited_and_never_read() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"token-velho");
        fs::File::create(&file)
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        // nem a abertura para hash acontece: o tamanho da listagem já decide
        let opens = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = opens.clone();
        let _hook = crate::apply::install_hash_pre_open_hook(move || count.set(count.get() + 1));
        let listed = list(&[(Class::Secret, secret)]).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].edited);
        assert_eq!(opens.get(), 0);
    }

    /// P-41: com o tamanho EXATO do teto ainda é um original da arca e é lido. O gancho esvazia o
    /// arquivo depois da conferência de tamanho no descritor, então o teste não lê 256 MiB; o nome
    /// leva o hash do vazio, e `edited == false` só sai se a leitura aconteceu.
    #[cfg(unix)]
    #[test]
    fn a_kept_file_of_exactly_the_size_cap_is_still_read() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"");
        fs::File::create(&file)
            .unwrap()
            .set_len(MAX_FILE_BYTES)
            .unwrap();
        let hook_path = file.clone();
        crate::dirfd::probe::set_hash_read_hook(Some(Box::new(move || {
            fs::File::create(&hook_path).unwrap();
        })));
        let listed = list(&[(Class::Secret, secret)]);
        crate::dirfd::probe::set_hash_read_hook(None);
        let listed = listed.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].edited);
    }

    /// P-41: o original pequeno vira um arquivo acima do teto depois da listagem; o teto no
    /// descritor recusa sem ler o conteúdo.
    #[cfg(unix)]
    #[test]
    fn a_kept_file_grown_past_the_cap_after_the_listing_is_refused_without_hashing_it() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"token-velho");
        let hook_path = file.clone();
        let _hook = crate::apply::install_hash_pre_open_hook(move || {
            fs::File::create(&hook_path)
                .unwrap()
                .set_len(MAX_FILE_BYTES + 1)
                .unwrap();
        });
        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = reads.clone();
        crate::dirfd::probe::set_hash_read_hook(Some(Box::new(move || count.set(count.get() + 1))));
        let listed = list(&[(Class::Secret, secret)]);
        crate::dirfd::probe::set_hash_read_hook(None);
        assert_eq!(listed, Err(EngineError::LocalChanges));
        assert_eq!(reads.get(), 0);
    }

    /// P-41: raiz que ainda não existe é lista vazia (não erro). No Linux é caracterização; o
    /// ramo não-Unix (`open_beneath` confere a base) não é compilado pelo CI.
    #[test]
    fn list_of_a_missing_root_is_empty() {
        let tmp = TempDir::new();
        let missing = tmp.path().join("nao-existe");
        assert_eq!(list(&[(Class::Secret, missing.clone())]).unwrap(), vec![]);
        assert_eq!(
            list_too_deep(&[(Class::Secret, missing)]).unwrap(),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn list_ignores_names_that_are_not_ours_and_things_that_are_not_files() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        let secret = tmp.path().join("secret");
        fs::create_dir_all(&secret).unwrap();
        for bad in [
            ".arca-kept-zzzzzzzzzzzzzzzz",  // não é hex
            ".arca-kept-0123456789ABCDEF",  // maiúsculo
            ".arca-kept-0123456789abcde",   // curto
            ".arca-kept-0123456789abcdef0", // longo
            "arca-kept-0123456789abcdef",   // sem o ponto
        ] {
            fs::write(secret.join(bad), b"x").unwrap();
        }
        // pasta com o nome certo, e link para fora com o nome certo
        fs::create_dir_all(secret.join(".arca-kept-0000000000000000")).unwrap();
        let target = put(outside.path(), b"de fora");
        std::os::unix::fs::symlink(&target, secret.join(".arca-kept-1111111111111111")).unwrap();
        // pasta que é link para fora, com um kept de verdade dentro
        std::os::unix::fs::symlink(outside.path(), secret.join("link")).unwrap();
        assert_eq!(list(&[(Class::Secret, secret)]).unwrap(), vec![]);
    }

    // ---------- clear ----------

    #[test]
    fn clear_deletes_a_valid_item_and_leaves_no_work_file() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"token-velho");
        fs::write(secret.join("fica.json"), b"{}").unwrap();
        let r = [(Class::Secret, secret.clone())];
        let listed = list(&r).unwrap();
        let report = clear(&r, &listed).unwrap();
        assert_eq!(report.removed, 1);
        assert!(report.skipped.is_empty() && report.kept.is_empty());
        assert!(!file.exists());
        assert_eq!(names(&secret), vec!["fica.json"]);
    }

    #[test]
    fn clear_never_deletes_what_the_person_edited() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"token-velho");
        let r = [(Class::Secret, secret.clone())];
        let listed = list(&r).unwrap();
        // editado depois do `list`, e o chamador ainda diz `edited: false`
        fs::write(&file, b"editado depois").unwrap();
        let report = clear(&r, &listed).unwrap();
        assert_eq!(report.removed, 0);
        assert_eq!(report.skipped, vec![(file.clone(), Skip::Edited)]);
        assert_eq!(fs::read(&file).unwrap(), b"editado depois");
        assert_eq!(names(&secret), vec![kept_name(b"token-velho")]);
    }

    #[test]
    fn clear_refuses_a_path_outside_the_enabled_roots() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        let (vault, secret) = (tmp.path().join("vault"), tmp.path().join("secret"));
        fs::create_dir_all(&vault).unwrap();
        let elsewhere = put(outside.path(), b"de fora");
        let in_vault = put(&vault, b"da raiz desligada");
        // só `secret` está ligada agora
        let r = [(Class::Secret, secret.clone())];
        fs::create_dir_all(&secret).unwrap();
        let dotdot = secret
            .join("..")
            .join("vault")
            .join(kept_name(b"da raiz desligada"));
        let items = [
            item(Class::Secret, &elsewhere, b"de fora"),
            item(Class::Secret, &in_vault, b"da raiz desligada"),
            item(Class::Secret, &dotdot, b"da raiz desligada"),
            item(Class::Secret, Path::new("relativo"), b"x"),
        ];
        let report = clear(&r, &items).unwrap();
        assert_eq!(report.removed, 0);
        assert!(report.skipped.iter().all(|(_, why)| *why == Skip::NotACopy));
        assert_eq!(report.skipped.len(), 4);
        assert!(elsewhere.exists() && in_vault.exists());
    }

    #[test]
    fn clear_reports_a_file_that_is_gone() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let file = put(&secret, b"token-velho");
        let r = [(Class::Secret, secret)];
        let listed = list(&r).unwrap();
        fs::remove_file(&file).unwrap();
        let report = clear(&r, &listed).unwrap();
        assert_eq!(report.removed, 0);
        assert_eq!(report.skipped, vec![(file, Skip::Gone)]);
    }

    #[test]
    fn clear_never_acts_through_a_link_in_the_path() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        let secret = tmp.path().join("secret");
        fs::create_dir_all(&secret).unwrap();
        let target = put(outside.path(), b"de fora");
        std::os::unix::fs::symlink(outside.path(), secret.join("link")).unwrap();
        let through = secret.join("link").join(kept_name(b"de fora"));
        let report = clear(
            &[(Class::Secret, secret)],
            &[item(Class::Secret, &through, b"de fora")],
        )
        .unwrap();
        assert_eq!(report.removed, 0);
        assert_eq!(report.skipped, vec![(through, Skip::NotACopy)]);
        assert_eq!(fs::read(&target).unwrap(), b"de fora");
    }

    #[test]
    fn clear_refuses_a_name_that_is_a_folder_or_a_link() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        let secret = tmp.path().join("secret");
        fs::create_dir_all(&secret).unwrap();
        let folder = secret.join(".arca-kept-0000000000000000");
        fs::create_dir_all(&folder).unwrap();
        let target = put(outside.path(), b"de fora");
        let link = secret.join(kept_name(b"de fora"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let report = clear(
            &[(Class::Secret, secret)],
            &[
                KeptOriginal {
                    class: Class::Secret,
                    file: folder.clone(),
                    sha_prefix: [0; 8],
                    edited: false,
                },
                item(Class::Secret, &link, b"de fora"),
            ],
        )
        .unwrap();
        assert_eq!(report.removed, 0);
        assert!(report.skipped.iter().all(|(_, why)| *why == Skip::NotACopy));
        assert!(folder.is_dir());
        assert_eq!(fs::read(&target).unwrap(), b"de fora");
    }

    #[test]
    fn clear_goes_on_after_an_invalid_item() {
        let tmp = TempDir::new();
        let secret = tmp.path().join("secret");
        let good = put(&secret, b"token-velho");
        let r = [(Class::Secret, secret.clone())];
        let bad = secret.join("nao-e-nosso.json");
        fs::write(&bad, b"{}").unwrap();
        let report = clear(
            &r,
            &[
                item(Class::Secret, &bad, b"{}"),
                item(Class::Secret, &good, b"token-velho"),
            ],
        )
        .unwrap();
        assert_eq!(report.removed, 1);
        assert_eq!(report.skipped, vec![(bad.clone(), Skip::NotACopy)]);
        assert!(!good.exists() && bad.exists());
    }

    /// P-46 3: o `Debug` de um original guardado `secret` não mostra o prefixo do `sha256` nem o
    /// caminho do arquivo (o nome `.arca-kept-<hex>` leva o mesmo prefixo); `vault` os mostra.
    #[test]
    fn debug_of_a_kept_original_hides_the_hash_and_the_file_only_for_the_secret_class() {
        let mut wrong: Vec<String> = Vec::new();
        for (class, hidden) in [(Class::Secret, true), (Class::Vault, false)] {
            let content = b"token-velho";
            let original = item(class, Path::new("/tmp/cofre/oauth/x"), content);
            let text = format!("{original:?}");
            let (shown_prefix, shown_file) = (
                format!("sha_prefix: {:?}", prefix(content)),
                "file: \"/tmp/cofre/oauth/x\"",
            );
            for (what, found) in [
                ("sha_prefix", text.contains(&shown_prefix)),
                ("file", text.contains(shown_file)),
            ] {
                if found == hidden {
                    wrong.push(format!("{class:?}: {what} {}: {text}", !hidden));
                }
            }
            for must in [
                "edited: false",
                &format!("class: {class:?}"),
                if hidden {
                    "sha_prefix: \"<redacted>\""
                } else {
                    "sha_prefix: ["
                },
            ] {
                if !text.contains(must) {
                    wrong.push(format!("{class:?}: falta {must:?}: {text}"));
                }
            }
            if hidden && !text.contains("file: \"<redacted>\"") {
                wrong.push(format!("{class:?}: file sem <redacted>: {text}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
