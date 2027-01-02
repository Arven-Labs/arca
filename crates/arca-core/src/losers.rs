//! Listar e limpar as cópias de perdedores de conflito das classes `config` e `secret`
//! (Fase 2a, P-28, ADR 0010). `Engine::save_conflict_losers` grava o texto claro do perdedor em
//! `dir/<classe>/<path>.conflito-<dispositivo>-<16 hex do sha256>`; aqui se vê o que existe e se
//! apaga o que o consumidor escolher.
//!
//! O `clear` **não confia no que o chamador mandou**: refaz tudo a partir do disco, e só apaga
//! um arquivo regular, dentro de `dir/config` ou `dir/secret`, com nome no padrão e conteúdo que
//! ainda tem o hash do nome. Uma cópia que a pessoa editou nunca é apagada.

use crate::apply::sha_in_limited;
use crate::dirfd::{Folder, ListedKind, OpenError};
use crate::engine::EngineError;
use crate::manifest::{validate_device, validate_path_shape, Class};
use crate::scan::MAX_FILE_BYTES;
use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Uma cópia de perdedor que existe em disco. O `Debug` não mostra `path`, `file` nem
/// `sha_prefix` de cópia `secret` (os dois primeiros levam o nome do arquivo secreto; o último,
/// 8 bytes do `sha256` do texto claro; P-46 3).
#[derive(Clone, PartialEq, Eq)]
pub struct LoserCopy {
    pub class: Class,
    /// Caminho do arquivo em conflito **como a cópia o grava**, que nem sempre é o do manifest:
    /// sem os caracteres de formatação enganosos (P-42b), `conflito~<hex>` se o nome limpo seria
    /// inválido, ou com o último componente cortado e `~<8 hex>` no fim se ele não cabia ao lado
    /// do sufixo (P-46 11). O caminho do manifest não é guardado e não dá para recuperá-lo.
    /// Pode ter caractere de formatação que engana a leitura, se a cópia foi gravada antes da
    /// regra do P-42b. **Quem mostra este nome a uma pessoa deve sanitizá-lo** (como o
    /// `FileEntry.path`).
    pub path: String,
    /// Dispositivo cuja versão perdeu.
    pub device: String,
    /// Primeiros 8 bytes do `sha256` do texto claro, como no nome.
    pub sha_prefix: [u8; 8],
    /// Onde a cópia está.
    pub file: PathBuf,
    /// O conteúdo atual não bate mais com o hash do nome: a pessoa editou. Nunca é apagada.
    pub edited: bool,
}

impl std::fmt::Debug for LoserCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // sem `..`: um campo novo na struct é erro de compilação aqui, não omissão calada
        let LoserCopy {
            class,
            path,
            device,
            sha_prefix,
            file,
            edited,
        } = self;
        let file: &dyn std::fmt::Debug = if *class == Class::Secret {
            &crate::manifest::REDACTED
        } else {
            file
        };
        // 8 bytes do `sha256` do texto claro: em `secret` somem, como o caminho
        let sha_prefix: &dyn std::fmt::Debug = if *class == Class::Secret {
            &crate::manifest::REDACTED
        } else {
            sha_prefix
        };
        f.debug_struct("LoserCopy")
            .field("class", class)
            .field("path", &crate::manifest::shown_path(*class, path))
            .field("device", device)
            .field("sha_prefix", sha_prefix)
            .field("file", file)
            .field("edited", edited)
            .finish()
    }
}

/// Por que o `clear` não apagou um item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// A pessoa editou a cópia (o conteúdo não tem mais o hash do nome).
    Edited,
    /// Não é uma cópia que a arca gravou: fora de `dir/config` e `dir/secret`, nome fora do
    /// padrão, link, pasta, ou caminho com link no meio.
    NotACopy,
    /// Já não existe.
    Gone,
    /// Erro de E/S neste item (permissão, sistema de arquivos sem hard link...): os outros
    /// itens seguem. Se o conteúdo ficou num arquivo de trabalho, o caminho está em `kept`.
    Failed(io::ErrorKind),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClearReport {
    pub removed: usize,
    pub skipped: Vec<(PathBuf, Skip)>,
    /// Arquivos de trabalho (`.tmp-<hex>`) que guardam conteúdo que não pôde ser devolvido nem
    /// apagado. O `list` não os mostra: quem chama precisa avisar a pessoa. Pode ser um segredo.
    pub kept: Vec<PathBuf>,
}

/// Profundidade máxima de subpastas percorrida (o `path` do manifest tem teto de tamanho).
pub(crate) const MAX_DEPTH: usize = 64;

/// As duas pastas de classe onde `save_conflict_losers` grava.
const CLASS_DIRS: [(&str, Class); 2] = [("config", Class::Config), ("secret", Class::Secret)];

fn io_error(e: io::Error) -> EngineError {
    EngineError::Io(e.kind())
}

/// `<base>.conflito-<dispositivo>-<16 hex minúsculos>` -> (base, dispositivo, 8 bytes do hash).
fn parse_name(name: &str) -> Option<(&str, &str, [u8; 8])> {
    let split = name.len().checked_sub(16)?;
    // o sufixo é ASCII; um nome cujo corte cai no meio de um caractere não é uma cópia
    // (`split_at` entraria em pânico)
    if !name.is_char_boundary(split) {
        return None;
    }
    let (rest, hex) = name.split_at(split);
    let rest = rest.strip_suffix('-')?;
    let mut prefix = [0u8; 8];
    for (byte, pair) in prefix.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    let (base, device) = rest.rsplit_once(".conflito-")?;
    if base.is_empty() || validate_device(device).is_err() {
        return None;
    }
    Some((base, device, prefix))
}

fn collect(
    class_dir: &Path,
    class: Class,
    folder: &Folder,
    rel: &Path,
    rel_utf8: Option<&str>,
    depth: usize,
    out: &mut Vec<LoserCopy>,
) -> Result<(), EngineError> {
    // o `path` do manifest tem teto de componentes; mais fundo que isso não é cópia da arca
    // (e uma árvore profunda de propósito estouraria a pilha)
    if depth > MAX_DEPTH {
        return Ok(());
    }
    // a pasta é lida pelo descritor aberto (`Folder::list_skipping_gone` não segue link; P-41)
    // e a entrada que sumiu entre a listagem e o `statat` é pulada, como antes
    let listed = folder.list_skipping_gone().map_err(io_error)?;
    for entry in listed {
        let name = entry.name;
        let child_rel = rel.join(&name);
        match entry.kind {
            ListedKind::Folder => {
                // pasta com nome que não é UTF-8 não vira `path` de manifest: não é cópia da arca
                let child_utf8 = match (rel_utf8, name.to_str()) {
                    (Some(""), Some(name)) => Some(name.to_string()),
                    (Some(parent), Some(name)) => Some(format!("{parent}/{name}")),
                    _ => None,
                };
                match folder.open_child(&name) {
                    Ok(child) => collect(
                        class_dir,
                        class,
                        &child,
                        &child_rel,
                        child_utf8.as_deref(),
                        depth + 1,
                        out,
                    )?,
                    Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(OpenError::NotAFolder) => {}
                    Err(OpenError::Io(e)) => return Err(io_error(e)),
                }
            }
            ListedKind::File { len } => {
                let Some(name) = name.to_str() else {
                    continue;
                };
                let Some((base, device, prefix)) = parse_name(name) else {
                    continue;
                };
                let Some(parent_utf8) = rel_utf8 else {
                    continue;
                };
                let original = if parent_utf8.is_empty() {
                    base.to_string()
                } else {
                    format!("{parent_utf8}/{base}")
                };
                // a cópia já está em disco: uma gravada antes da regra do P-42b pode ter
                // caractere de formatação no nome, e continua visível ao `list` e ao `clear` (só
                // a forma vale)
                if validate_path_shape(&original).is_err() {
                    continue;
                }
                // acima do teto da arca não é cópia dela: não se lê (seria só custo), conta como
                // editada
                let edited = if len > MAX_FILE_BYTES
                    && sha_in_limited(folder, name, MAX_FILE_BYTES).is_err()
                {
                    true
                } else {
                    // some entre a listagem e a leitura: não está mais lá; no Unix, link, pasta,
                    // FIFO, maior que o teto ou arquivo que cresce: `LocalChanges`, sem seguir
                    // link (fora do Unix, como o `sha256_limited` do `Folder` por caminho)
                    match sha_in_limited(folder, name, MAX_FILE_BYTES)? {
                        Some(sha) => sha.0[..8] != prefix,
                        None => continue,
                    }
                };
                out.push(LoserCopy {
                    class,
                    path: original,
                    device: device.to_string(),
                    sha_prefix: prefix,
                    file: class_dir.join(&child_rel),
                    edited,
                });
            }
            ListedKind::Link | ListedKind::Other => {}
        }
    }
    Ok(())
}

/// As cópias que existem em `dir`, em ordem estável (por caminho do arquivo).
pub(crate) fn list(dir: &Path) -> Result<Vec<LoserCopy>, EngineError> {
    let mut out = Vec::new();
    // `dir` é a pasta escolhida pelo consumidor e pode passar por link; as classes e o que está
    // abaixo são lidos pelo descritor, sem seguir link
    let base = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let root = match Folder::open_beneath(base, Path::new("")) {
        Ok(folder) => folder,
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(OpenError::NotAFolder) => return Err(EngineError::Io(io::ErrorKind::NotADirectory)),
        Err(OpenError::Io(e)) => return Err(io_error(e)),
    };
    for (name, class) in CLASS_DIRS {
        let class_dir = dir.join(name);
        let folder = match root.open_child(OsStr::new(name)) {
            Ok(folder) => folder,
            Err(OpenError::NotAFolder) => continue,
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(OpenError::Io(e)) => return Err(io_error(e)),
        };
        collect(
            &class_dir,
            class,
            &folder,
            Path::new(""),
            Some(""),
            0,
            &mut out,
        )?;
    }
    out.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(out)
}

/// As pastas onde o `collect` (daqui e de `kept.rs`) parou de descer, para quem lista saber que
/// há o que ele não viu. Percorre sob `current` do mesmo jeito que o `collect` (só pasta de
/// verdade, nunca link) e, ao chegar à profundidade `MAX_DEPTH + 1`, que o `collect` não lê,
/// anota a pasta **se ela tem alguma coisa dentro** e não desce mais: o que há lá embaixo não é
/// olhado (pode ser só pastas vazias, e não se sabe). Pasta vazia no corte não é anotada: não há
/// o que ver, e o aviso nunca sumiria.
///
/// A pasta anotada **não prova** que há uma cópia ou um `.arca-kept-*` nela: é só "a listagem não
/// olhou aqui" (no `vault` pode ser dado comum da pessoa).
///
/// Falha fechada, e **não "como o `collect`"**: esta função lê (`Folder::list_skipping_gone` e
/// `Folder::is_empty`) a pasta de profundidade `MAX_DEPTH + 1`, que o `collect` nunca lê. Erro de
/// E/S nela (que não seja "não existe"), como pasta sem permissão, devolve `Err` para o percurso
/// inteiro, mesmo com um corte válido ao lado. Quem cai sempre nisso é quem tem uma pasta de corte
/// ilegível, e sai dando permissão a ela, movendo ou apagando a pasta por fora.
pub(crate) fn cut_folders(
    root: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), EngineError> {
    let folder = match Folder::open_beneath(root, Path::new("")) {
        Ok(folder) => folder,
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(OpenError::NotAFolder) => return Err(EngineError::Io(io::ErrorKind::NotADirectory)),
        Err(OpenError::Io(e)) => return Err(io_error(e)),
    };
    cut_folders_in(root, &folder, Path::new(""), depth, out)
}

pub(crate) fn cut_folders_in(
    root: &Path,
    folder: &Folder,
    rel: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), EngineError> {
    if depth > MAX_DEPTH {
        if !folder.is_empty().map_err(io_error)? {
            out.push(root.join(rel));
        }
        return Ok(());
    }
    for entry in folder.list_skipping_gone().map_err(io_error)? {
        if matches!(entry.kind, ListedKind::Folder) {
            let child_rel = rel.join(&entry.name);
            match folder.open_child(&entry.name) {
                Ok(child) => cut_folders_in(root, &child, &child_rel, depth + 1, out)?,
                Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
                Err(OpenError::NotAFolder) => {}
                Err(OpenError::Io(e)) => return Err(io_error(e)),
            }
        }
    }
    Ok(())
}

/// As pastas onde `list` parou de descer em `dir/config` e `dir/secret` (ver `cut_folders`), em
/// ordem estável.
pub(crate) fn list_too_deep(dir: &Path) -> Result<Vec<PathBuf>, EngineError> {
    let mut out = Vec::new();
    let base = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let root = match Folder::open_beneath(base, Path::new("")) {
        Ok(folder) => folder,
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(OpenError::NotAFolder) => return Err(EngineError::Io(io::ErrorKind::NotADirectory)),
        Err(OpenError::Io(e)) => return Err(io_error(e)),
    };
    for (name, _) in CLASS_DIRS {
        let class_dir = dir.join(name);
        // a mesma regra do `list`: a pasta da classe tem de ser uma pasta de verdade
        let folder = match root.open_child(OsStr::new(name)) {
            Ok(folder) => folder,
            Err(OpenError::NotAFolder) => continue,
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(OpenError::Io(e)) => return Err(io_error(e)),
        };
        cut_folders_in(&class_dir, &folder, Path::new(""), 0, &mut out)?;
    }
    out.sort();
    Ok(out)
}

/// Apaga as cópias de `copies` que ainda são o que a arca gravou.
pub(crate) fn clear(dir: &Path, copies: &[LoserCopy]) -> Result<ClearReport, EngineError> {
    let mut report = ClearReport::default();
    let mut tidy: Vec<(PathBuf, PathBuf)> = Vec::new(); // (pasta da classe, pasta do arquivo)
    for copy in copies {
        // tudo vem do disco e do nome; `class`, `sha_prefix` e `edited` do chamador não valem
        let file = &copy.file;
        let skip = |report: &mut ClearReport, why| report.skipped.push((file.clone(), why));
        let Ok(relative) = file.strip_prefix(dir) else {
            skip(&mut report, Skip::NotACopy);
            continue;
        };
        let parts: Vec<_> = relative.components().collect();
        let normal = parts.iter().all(|c| matches!(c, Component::Normal(_)));
        let class_dir = match parts.first() {
            Some(Component::Normal(first)) if parts.len() >= 2 && normal => {
                CLASS_DIRS.iter().find(|(name, _)| first == name)
            }
            _ => None,
        };
        let Some((class_name, _)) = class_dir else {
            skip(&mut report, Skip::NotACopy);
            continue;
        };
        let Some(name) = file.file_name().and_then(|n| n.to_str()) else {
            skip(&mut report, Skip::NotACopy);
            continue;
        };
        let Some((base, _, prefix)) = parse_name(name) else {
            skip(&mut report, Skip::NotACopy);
            continue;
        };
        // o mesmo critério do `list`: o que ele não mostraria, o `clear` também não apaga
        if validate_path_shape(base).is_err() {
            skip(&mut report, Skip::NotACopy);
            continue;
        }
        // um erro de E/S num item não aborta o lote: os já apagados continuam no relatório
        let parent_relative = relative.parent().unwrap_or(Path::new(""));
        // P-34 (2): a pasta é aberta uma vez, sem seguir link, e tudo o que vem depois (conferir,
        // mover, apagar, devolver) age nela e não num caminho que o sistema resolveria de novo
        let folder = match Folder::open_beneath(dir, parent_relative) {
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
        let parent = file.parent().unwrap_or(dir);
        match remove_in(&folder, name, parent, prefix, &mut report.kept) {
            Ok(None) => {
                report.removed += 1;
                if let Some(parent) = file.parent() {
                    tidy.push((dir.join(class_name), parent.to_path_buf()));
                }
            }
            Ok(Some(why)) => skip(&mut report, why),
            Err(EngineError::Io(kind)) => skip(&mut report, Skip::Failed(kind)),
            Err(_) => skip(&mut report, Skip::Failed(io::ErrorKind::Other)),
        }
    }
    // subpastas esvaziadas, de baixo para cima; nunca `dir` nem a pasta da classe
    for (class_dir, mut folder) in tidy {
        while folder != class_dir && folder.starts_with(&class_dir) {
            // abre a pasta-pai sem seguir link e remove o nome dentro dela, não por caminho
            let (Some(parent), Some(name)) = (
                folder.parent().and_then(|p| p.strip_prefix(dir).ok()),
                folder.file_name().and_then(|n| n.to_str()),
            ) else {
                break;
            };
            let removed = Folder::open_beneath(dir, parent)
                .ok()
                .is_some_and(|parent_folder| parent_folder.rmdir(name).is_ok());
            if !removed || !folder.pop() {
                break;
            }
        }
    }
    Ok(report)
}

/// Apaga `name` (dentro de `folder`) se, e só se, o que está lá agora tem `sha_prefix` como início
/// do `sha256`. Move para um nome de trabalho, confere o que moveu e só então apaga; o que não
/// bate volta sem sobrescrever nada. `Ok(None)` = apagado. O que ficou num arquivo de trabalho
/// (não pôde ser devolvido nem apagado) vai para `kept`, com o caminho `parent/<nome>` (só para
/// avisar a pessoa: nenhuma operação usa esse caminho).
///
/// Tudo age em `folder`, aberta sem seguir link (P-34 item 2): trocar o caminho da pasta por um
/// link no meio da operação não muda onde ela age.
pub(crate) fn remove_in(
    folder: &Folder,
    name: &str,
    parent: &Path,
    sha_prefix: [u8; 8],
    kept: &mut Vec<PathBuf>,
) -> Result<Option<Skip>, EngineError> {
    // a arca nunca grava uma cópia acima do teto: maior que isso não é cópia nossa, e movê-la
    // e hasheá-la só alargaria a janela contra uma edição da pessoa
    match folder.stat(name) {
        Ok(entry) if entry.len > MAX_FILE_BYTES => return Ok(Some(Skip::Edited)),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Some(Skip::Gone)),
        Err(e) => return Err(io_error(e)),
    }
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|_| EngineError::Io(io::ErrorKind::Other))?;
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    // nome de trabalho reservado (`.tmp-<16 hex>`): nem o snapshot nem o `list` o enxergam
    let scratch = format!(".tmp-{hex}");
    match folder.stat(&scratch) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => return Err(EngineError::Io(io::ErrorKind::AlreadyExists)),
        Err(e) => return Err(io_error(e)),
    }
    match folder.rename(name, &scratch) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Some(Skip::Gone)),
        Err(e) => return Err(io_error(e)),
    }
    if matches!(folder.sha256(&scratch), Ok(sha) if sha.0[..8] == sha_prefix) {
        return match folder.unlink(&scratch) {
            Ok(()) => Ok(None),
            // não apagou: o segredo continua em disco, e quem chamou precisa saber onde
            Err(e) => {
                kept.push(parent.join(&scratch));
                Ok(Some(Skip::Failed(e.kind())))
            }
        };
    }
    Ok(Some(give_back(folder, &scratch, name, parent, kept)))
}

/// Devolve `scratch` a `name` sem sobrescrever. Se o nome foi recriado no meio-tempo (um editor
/// que salva por rename) ou o sistema de arquivos não tem hard link, o conteúdo **fica em
/// `scratch`** e o caminho vai para `kept`: nada se perde e nada fica sem aviso.
fn give_back(
    folder: &Folder,
    scratch: &str,
    name: &str,
    parent: &Path,
    kept: &mut Vec<PathBuf>,
) -> Skip {
    match folder.link(scratch, name) {
        Ok(()) => {
            if folder.unlink(scratch).is_err() {
                kept.push(parent.join(scratch));
            }
            Skip::Edited
        }
        Err(e) => {
            kept.push(parent.join(scratch));
            Skip::Failed(e.kind())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::{create_private_dir, write_atomic};
    use crate::testutil::TempDir;
    use sha2::{Digest, Sha256};
    use std::fs;

    fn prefix(content: &[u8]) -> [u8; 8] {
        Sha256::digest(content)[..8].try_into().unwrap()
    }

    fn hex(content: &[u8]) -> String {
        prefix(content).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Grava uma cópia como o `save_conflict_losers` grava: `dir/<classe>/<path>.conflito-...`.
    fn put(dir: &Path, class_dir: &str, path: &str, device: &str, content: &[u8]) -> PathBuf {
        let file = dir
            .join(class_dir)
            .join(format!("{path}.conflito-{device}-{}", hex(content)));
        create_private_dir(file.parent().unwrap()).unwrap();
        write_atomic(&file, content).unwrap();
        file
    }

    fn files_under(dir: &Path) -> Vec<String> {
        fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
            for e in fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                let name = e.file_name().into_string().unwrap();
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                if e.file_type().unwrap().is_dir() {
                    out.push(format!("{rel}/"));
                    walk(&e.path(), &rel, out);
                } else {
                    out.push(rel);
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, "", &mut out);
        out.sort();
        out
    }

    // ---------- list ----------

    #[test]
    fn list_finds_the_copies_in_a_stable_order_and_ignores_everything_else() {
        let tmp = TempDir::new();
        let dir = tmp.path();
        let a = put(dir, "config", "settings.toml", "pa", b"perdedor A");
        let b = put(dir, "secret", "oauth/slack.json", "pb", b"{token}");
        // o que não é uma cópia da arca
        fs::write(dir.join("config/anotacao-da-pessoa.txt"), b"x").unwrap();
        fs::write(dir.join("config/settings.toml.conflito-pa-nao-e-hex"), b"x").unwrap();
        fs::write(dir.join("config/.tmp-0123456789abcdef"), b"x").unwrap();
        fs::write(
            dir.join("config/sem-dispositivo.conflito--0011223344556677"),
            b"x",
        )
        .unwrap();
        fs::write(
            dir.join("fora-das-classes.conflito-pa-0011223344556677"),
            b"x",
        )
        .unwrap();
        create_private_dir(&dir.join("config/pasta.conflito-pa-0011223344556677")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&a, dir.join("config/link.conflito-pa-0011223344556677"))
            .unwrap();

        let found = list(dir).unwrap();
        assert_eq!(
            found,
            vec![
                LoserCopy {
                    class: Class::Config,
                    path: "settings.toml".to_string(),
                    device: "pa".to_string(),
                    sha_prefix: prefix(b"perdedor A"),
                    file: a,
                    edited: false,
                },
                LoserCopy {
                    class: Class::Secret,
                    path: "oauth/slack.json".to_string(),
                    device: "pb".to_string(),
                    sha_prefix: prefix(b"{token}"),
                    file: b,
                    edited: false,
                },
            ]
        );
        assert_eq!(list(dir).unwrap(), found, "ordem estável");
    }

    #[test]
    fn list_of_a_missing_or_empty_folder_is_empty() {
        let tmp = TempDir::new();
        assert_eq!(list(&tmp.path().join("nao-existe")).unwrap(), vec![]);
        assert_eq!(list(tmp.path()).unwrap(), vec![]);
    }

    /// P-41 (mesma classe, menores): o nome vira link entre o `symlink_metadata` e a leitura por
    /// caminho; a leitura antiga seguia o link e dava a cópia por não editada.
    #[cfg(unix)]
    #[test]
    fn a_copy_swapped_for_a_link_between_the_listing_and_the_read_is_refused() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        let dir = tmp.path();
        let file = put(dir, "config", "a.toml", "pa", b"original");
        let target = outside.path().join("fora");
        fs::write(&target, b"original").unwrap();
        let (hook_file, hook_target) = (file, target);
        let _hook = crate::apply::install_hash_pre_open_hook(move || {
            fs::remove_file(&hook_file).unwrap();
            std::os::unix::fs::symlink(&hook_target, &hook_file).unwrap();
        });
        assert_eq!(list(dir), Err(EngineError::LocalChanges));
    }

    /// P-41: o arquivo pequeno vira um arquivo esparso acima de `MAX_FILE_BYTES` depois da
    /// listagem; o teto no descritor recusa sem ler o conteúdo (a leitura por caminho sem teto
    /// leria 256 MiB).
    #[cfg(unix)]
    #[test]
    fn an_oversized_file_swapped_in_after_the_listing_is_refused_without_hashing_it() {
        let tmp = TempDir::new();
        let dir = tmp.path();
        let file = put(dir, "config", "a.toml", "pa", b"original");
        let hook_path = file.clone();
        let _hook = crate::apply::install_hash_pre_open_hook(move || {
            fs::remove_file(&hook_path).unwrap();
            fs::File::create(&hook_path)
                .unwrap()
                .set_len(MAX_FILE_BYTES + 1)
                .unwrap();
        });
        // a recusa vem do tamanho no descritor, antes da leitura: o gancho de leitura não roda
        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = reads.clone();
        crate::dirfd::probe::set_hash_read_hook(Some(Box::new(move || count.set(count.get() + 1))));
        let listed = list(dir);
        crate::dirfd::probe::set_hash_read_hook(None);
        assert_eq!(listed, Err(EngineError::LocalChanges));
        assert_eq!(reads.get(), 0);
    }

    /// P-41: entrada que some no meio não derruba a listagem das cópias nem a das pastas fundas.
    #[cfg(unix)]
    #[test]
    fn a_neighbor_that_vanishes_during_the_listing_does_not_fail_it() {
        let tmp = TempDir::new();
        let dir = tmp.path();
        let file = put(dir, "config", "a.toml", "pa", b"original");
        let mut deep = dir.join("config");
        for _ in 0..(MAX_DEPTH + 2) {
            deep.push("d");
        }
        create_private_dir(&deep).unwrap();
        fs::write(deep.join("fundo"), b"y").unwrap();
        let neighbor = dir.join("config/vizinho");
        let hook = |gone: PathBuf| -> Box<dyn FnMut(&OsStr)> {
            Box::new(move |name| {
                if name == OsStr::new("vizinho") {
                    let _ = fs::remove_file(&gone);
                }
            })
        };

        fs::write(&neighbor, b"x").unwrap();
        crate::dirfd::probe::set_list_entry_hook(Some(hook(neighbor.clone())));
        let listed = list(dir);
        crate::dirfd::probe::set_list_entry_hook(None);
        assert_eq!(listed.unwrap().len(), 1);
        assert!(!neighbor.exists());

        fs::write(&neighbor, b"x").unwrap();
        crate::dirfd::probe::set_list_entry_hook(Some(hook(neighbor.clone())));
        let cut = list_too_deep(dir);
        crate::dirfd::probe::set_list_entry_hook(None);
        assert_eq!(cut.unwrap().len(), 1);
        assert!(!neighbor.exists());

        let hook_file = file.clone();
        let _hook = crate::apply::install_hash_pre_open_hook(move || {
            fs::remove_file(&hook_file).unwrap();
        });
        assert_eq!(list(dir).unwrap(), vec![]);
        assert!(!file.exists());
    }

    #[test]
    fn a_copy_the_person_edited_is_listed_as_edited() {
        let tmp = TempDir::new();
        let file = put(tmp.path(), "config", "a.toml", "pa", b"original");
        fs::write(&file, b"resolvido pela pessoa").unwrap();
        let found = list(tmp.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].edited);
    }

    // ---------- clear ----------

    #[test]
    fn clear_removes_only_what_was_passed_and_tidies_the_emptied_folders() {
        let tmp = TempDir::new();
        let dir = tmp.path();
        put(dir, "secret", "oauth/slack.json", "pa", b"um");
        put(dir, "secret", "oauth/github.json", "pa", b"dois");
        put(dir, "config", "a.toml", "pa", b"tres");
        let all = list(dir).unwrap();
        let (slack, rest): (Vec<_>, Vec<_>) = all
            .iter()
            .cloned()
            .partition(|c| c.path.ends_with("slack.json"));

        let report = clear(dir, &slack).unwrap();
        assert_eq!(
            report,
            ClearReport {
                removed: 1,
                ..ClearReport::default()
            }
        );
        assert_eq!(list(dir).unwrap(), rest);

        // a última de `oauth/` sai: a subpasta some, a pasta da classe e `dir` ficam
        let github: Vec<_> = rest
            .iter()
            .filter(|c| c.path.ends_with("github.json"))
            .cloned()
            .collect();
        clear(dir, &github).unwrap();
        let left = files_under(dir);
        assert!(
            !left.iter().any(|p| p.starts_with("secret/oauth")),
            "{left:?}"
        );
        assert!(left.contains(&"secret/".to_string()) && left.contains(&"config/".to_string()));
        assert!(dir.is_dir());
    }

    #[test]
    fn clear_is_idempotent_and_reports_what_is_gone() {
        let tmp = TempDir::new();
        put(tmp.path(), "config", "a.toml", "pa", b"x");
        let all = list(tmp.path()).unwrap();
        assert_eq!(clear(tmp.path(), &all).unwrap().removed, 1);
        let again = clear(tmp.path(), &all).unwrap();
        assert_eq!(again.removed, 0);
        assert_eq!(again.skipped, vec![(all[0].file.clone(), Skip::Gone)]);
    }

    #[test]
    fn an_edited_copy_is_never_removed_even_when_the_caller_asks() {
        let tmp = TempDir::new();
        let file = put(tmp.path(), "secret", "a.json", "pa", b"original");
        let mut listed = list(tmp.path()).unwrap();
        fs::write(&file, b"resolvido pela pessoa").unwrap();
        // o chamador mente dizendo que não foi editada
        listed[0].edited = false;
        let report = clear(tmp.path(), &listed).unwrap();
        assert_eq!(
            report,
            ClearReport {
                removed: 0,
                skipped: vec![(file.clone(), Skip::Edited)],
                kept: vec![]
            }
        );
        assert_eq!(fs::read(&file).unwrap(), b"resolvido pela pessoa");
    }

    #[test]
    fn a_forged_list_removes_nothing_outside_the_copies_the_arca_wrote() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("conflitos");
        let valid = put(&dir, "config", "a.toml", "pa", b"x");
        let outside = tmp.path().join("importante.txt");
        fs::write(&outside, b"importante").unwrap();
        let named_ok_outside = tmp
            .path()
            .join(format!("fora.conflito-pa-{}", hex(b"importante")));
        fs::write(&named_ok_outside, b"importante").unwrap();
        // um arquivo de nome certo dentro de `dir`, mas na pasta `vault` (não é classe de perdedor)
        let in_vault = dir.join(format!("vault/n.md.conflito-pa-{}", hex(b"v")));
        create_private_dir(in_vault.parent().unwrap()).unwrap();
        fs::write(&in_vault, b"v").unwrap();
        // e um diretório com nome de cópia
        let folder = dir.join("config/pasta.conflito-pa-0011223344556677");
        create_private_dir(&folder).unwrap();

        let base = list(&dir).unwrap().remove(0);
        let forge = |file: PathBuf| LoserCopy {
            file,
            ..base.clone()
        };
        let mut forged = vec![
            forge(outside.clone()),
            forge(named_ok_outside.clone()),
            forge(dir.join("config/../../importante.txt")),
            forge(dir.join("config/../../fora.conflito-pa-0011223344556677")),
            forge(in_vault.clone()),
            forge(folder.clone()),
            forge(dir.clone()),
            forge(PathBuf::from("/etc/passwd")),
            forge(PathBuf::from(
                "config/relativo.conflito-pa-0011223344556677",
            )),
        ];
        #[cfg(unix)]
        {
            // link com nome de cópia apontando para uma cópia válida, e pasta-link no caminho
            let link = dir.join(format!("config/atalho.conflito-pa-{}", hex(b"x")));
            std::os::unix::fs::symlink(&valid, &link).unwrap();
            forged.push(forge(link));
            let real = dir.join("config/real");
            create_private_dir(&real).unwrap();
            let inside = real.join(format!("b.toml.conflito-pa-{}", hex(b"y")));
            fs::write(&inside, b"y").unwrap();
            std::os::unix::fs::symlink(&real, dir.join("config/via-link")).unwrap();
            forged.push(forge(
                dir.join("config/via-link")
                    .join(inside.file_name().unwrap()),
            ));
        }
        let before_outside = files_under(tmp.path());

        let report = clear(&dir, &forged).unwrap();
        assert_eq!(report.removed, 0, "{report:?}");
        assert!(report
            .skipped
            .iter()
            .all(|(_, why)| matches!(why, Skip::NotACopy | Skip::Gone)));
        assert_eq!(
            files_under(tmp.path()),
            before_outside,
            "nada pode ter mudado"
        );
        assert_eq!(fs::read(&outside).unwrap(), b"importante");
        assert_eq!(fs::read(&named_ok_outside).unwrap(), b"importante");
        assert_eq!(fs::read(&valid).unwrap(), b"x");
    }

    // ---------- mover e conferir ----------

    /// `remove_in` na pasta de `file`, aberta como o `clear` a abre.
    fn remove_if_unchanged(
        file: &Path,
        sha_prefix: [u8; 8],
        kept: &mut Vec<PathBuf>,
    ) -> Result<Option<Skip>, EngineError> {
        let parent = file.parent().unwrap();
        let name = file.file_name().unwrap().to_str().unwrap();
        let folder = Folder::open_beneath(parent, Path::new("")).unwrap();
        remove_in(&folder, name, parent, sha_prefix, kept)
    }

    #[test]
    fn remove_if_unchanged_removes_what_matches_and_puts_back_what_does_not() {
        let tmp = TempDir::new();
        let file = tmp.path().join("c.conflito-pa-0011223344556677");

        let mut kept = Vec::new();
        fs::write(&file, b"igual").unwrap();
        assert_eq!(
            remove_if_unchanged(&file, prefix(b"igual"), &mut kept).unwrap(),
            None
        );
        assert!(!file.exists());

        // o conteúdo mudou entre a conferência de quem chamou e a remoção
        fs::write(&file, b"edicao da pessoa").unwrap();
        assert_eq!(
            remove_if_unchanged(&file, prefix(b"igual"), &mut kept).unwrap(),
            Some(Skip::Edited)
        );
        assert_eq!(fs::read(&file).unwrap(), b"edicao da pessoa");
        // nenhum arquivo de trabalho sobrou
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);

        fs::remove_file(&file).unwrap();
        assert_eq!(
            remove_if_unchanged(&file, prefix(b"igual"), &mut kept).unwrap(),
            Some(Skip::Gone)
        );
        assert!(kept.is_empty());
    }

    // ---------- auditoria do P-28 ----------

    /// Achado 1: um nome não ASCII cujo corte cai no meio de um caractere fazia `split_at`
    /// entrar em pânico, e com ele `list` e `clear` inteiros.
    #[test]
    fn a_non_ascii_file_name_is_not_a_copy_and_never_panics() {
        assert_eq!(parse_name("ç123456789012345"), None);
        assert_eq!(parse_name("notaçãoção-final"), None);
        let tmp = TempDir::new();
        let valid = put(tmp.path(), "config", "a.toml", "pa", b"x");
        fs::write(tmp.path().join("config/ç123456789012345"), b"nota").unwrap();
        fs::write(tmp.path().join("config/anotação-importante-ção"), b"nota").unwrap();
        let found = list(tmp.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].file, valid);

        let mut forged = found[0].clone();
        forged.file = tmp.path().join("config/ç123456789012345");
        let report = clear(tmp.path(), &[forged, found[0].clone()]).unwrap();
        assert_eq!(report.removed, 1);
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].1, Skip::NotACopy);
    }

    /// Achado 4: o `..` tem de ser barrado pela validação, e não por acaso (o hash do arquivo
    /// de fora bate com o do nome, então só a checagem do caminho o protege).
    #[test]
    fn a_dotdot_path_to_a_file_with_the_right_name_and_hash_is_not_removed() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("conflitos");
        put(&dir, "config", "a.toml", "pa", b"x");
        let target = tmp
            .path()
            .join(format!("fora.conflito-pa-{}", hex(b"importante")));
        fs::write(&target, b"importante").unwrap();
        let mut forged = list(&dir).unwrap().remove(0);
        forged.file = dir.join(format!(
            "config/../../fora.conflito-pa-{}",
            hex(b"importante")
        ));
        assert!(
            forged.file.exists(),
            "o caminho forjado chega mesmo ao arquivo"
        );

        let report = clear(&dir, &[forged.clone()]).unwrap();
        assert_eq!(report.removed, 0);
        assert_eq!(report.skipped, vec![(forged.file, Skip::NotACopy)]);
        assert_eq!(fs::read(&target).unwrap(), b"importante");
    }

    /// Achado 2: se não dá para devolver (o nome foi recriado, ou o sistema de arquivos não tem
    /// hard link), o conteúdo da pessoa fica no arquivo de trabalho e o caminho é reportado.
    #[test]
    fn what_cannot_be_given_back_is_reported_instead_of_lost() {
        let tmp = TempDir::new();
        let file = tmp.path().join("c.conflito-pa-0011223344556677");
        let scratch = tmp.path().join(".tmp-aaaaaaaaaaaaaaaa");
        fs::write(&scratch, b"edicao da pessoa").unwrap();
        fs::write(&file, b"salvamento novo do editor").unwrap(); // o nome foi recriado
        let mut kept = Vec::new();
        let folder = Folder::open_beneath(tmp.path(), Path::new("")).unwrap();
        assert_eq!(
            give_back(
                &folder,
                ".tmp-aaaaaaaaaaaaaaaa",
                "c.conflito-pa-0011223344556677",
                tmp.path(),
                &mut kept
            ),
            Skip::Failed(io::ErrorKind::AlreadyExists)
        );
        assert_eq!(kept, vec![scratch.clone()]);
        assert_eq!(fs::read(&scratch).unwrap(), b"edicao da pessoa");
        assert_eq!(fs::read(&file).unwrap(), b"salvamento novo do editor");
    }

    /// Achado 3: um erro de E/S num item não pode esconder o que o `clear` já apagou.
    #[cfg(unix)]
    #[test]
    fn an_io_error_on_one_item_does_not_abort_the_batch() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let dir = tmp.path();
        put(dir, "config", "a.toml", "pa", b"x");
        let locked = dir.join("config/trancada");
        create_private_dir(&locked).unwrap();
        let hidden = put(dir, "config", "trancada/b.toml", "pa", b"y");
        let copies = list(dir).unwrap();
        assert_eq!(copies.len(), 2);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        // como root a permissão não vale: o teste não prova nada, então não roda
        if fs::symlink_metadata(&hidden).is_ok() {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let report = clear(dir, &copies).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(report.removed, 1);
        assert_eq!(
            report.skipped,
            vec![(
                hidden.clone(),
                Skip::Failed(io::ErrorKind::PermissionDenied)
            )]
        );
        assert!(hidden.exists());
    }

    /// Achado 6: acima do teto da arca não é cópia dela; não se lê, não se move, não se apaga.
    #[test]
    fn a_file_above_the_size_cap_is_edited_and_never_read_or_moved() {
        let tmp = TempDir::new();
        let name = format!("grande.conflito-pa-{}", hex(b"x"));
        let file = tmp.path().join("config").join(&name);
        create_private_dir(file.parent().unwrap()).unwrap();
        let big = fs::File::create(&file).unwrap();
        big.set_len(MAX_FILE_BYTES + 1).unwrap(); // esparso: não ocupa disco
        let found = list(tmp.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].edited);

        let report = clear(tmp.path(), &found).unwrap();
        assert_eq!(report.removed, 0);
        assert_eq!(report.skipped, vec![(file.clone(), Skip::Edited)]);
        assert_eq!(fs::metadata(&file).unwrap().len(), MAX_FILE_BYTES + 1);
        assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
    }

    /// Acima do teto o tamanho da listagem já decide: nem a abertura para hash acontece.
    #[cfg(unix)]
    #[test]
    fn a_copy_above_the_size_cap_is_listed_without_being_opened() {
        let tmp = TempDir::new();
        let file = put(tmp.path(), "config", "grande", "pa", b"x");
        fs::File::create(&file)
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        let opens = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = opens.clone();
        let _hook = crate::apply::install_hash_pre_open_hook(move || count.set(count.get() + 1));
        let found = list(tmp.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].edited);
        assert_eq!(opens.get(), 0);
    }

    /// Com o tamanho EXATO do teto ainda é uma cópia da arca e é lida. O gancho esvazia o arquivo
    /// depois da conferência de tamanho no descritor, então o teste não lê 256 MiB; o nome leva o
    /// hash do vazio, e `edited == false` só sai se a leitura aconteceu.
    #[cfg(unix)]
    #[test]
    fn a_copy_of_exactly_the_size_cap_is_still_read() {
        let tmp = TempDir::new();
        let file = put(tmp.path(), "config", "grande", "pa", b"");
        fs::File::create(&file)
            .unwrap()
            .set_len(MAX_FILE_BYTES)
            .unwrap();
        let hook_path = file.clone();
        crate::dirfd::probe::set_hash_read_hook(Some(Box::new(move || {
            fs::File::create(&hook_path).unwrap();
        })));
        let found = list(tmp.path());
        crate::dirfd::probe::set_hash_read_hook(None);
        let found = found.unwrap();
        assert_eq!(found.len(), 1);
        assert!(!found[0].edited);
    }

    /// Achado 5: árvore funda de propósito não pode estourar a pilha nem esconder as cópias.
    #[test]
    fn a_very_deep_folder_tree_is_cut_off_and_the_shallow_copies_are_still_found() {
        let tmp = TempDir::new();
        let near = put(tmp.path(), "config", "a/b/c.toml", "pa", b"x");
        let mut deep = tmp.path().join("config");
        for _ in 0..(MAX_DEPTH + 20) {
            deep.push("d");
        }
        create_private_dir(&deep).unwrap();
        fs::write(deep.join(format!("fundo.conflito-pa-{}", hex(b"y"))), b"y").unwrap();
        let found = list(tmp.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].file, near);
    }

    /// Achado 8: pasta com nome que não é UTF-8 não vira `path`; a cópia dentro dela é ignorada
    /// em vez de ganhar um `path` errado que poderia colidir com outro conflito.
    #[cfg(unix)]
    #[test]
    fn a_copy_under_a_non_utf8_folder_is_ignored_by_list() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let tmp = TempDir::new();
        put(tmp.path(), "config", "a.toml", "pa", b"x");
        let odd = tmp.path().join("config").join(OsStr::from_bytes(b"x\xff"));
        create_private_dir(&odd).unwrap();
        fs::write(odd.join(format!("b.toml.conflito-pa-{}", hex(b"y"))), b"y").unwrap();
        let found = list(tmp.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, "a.toml");
    }

    // ---------- cópias legadas (P-42b): gravadas antes de o nome com Cf ser recusado ----------

    #[test]
    fn a_legacy_copy_with_a_spoofed_name_is_listed_and_cleared() {
        for (class_dir, class, path) in [
            ("config", Class::Config, "nota\u{200B}.toml"),
            ("secret", Class::Secret, "oauth\u{2061}/slack.json"),
            ("config", Class::Config, "a/b\u{206F}c.toml"),
            ("secret", Class::Secret, "fatura-\u{202E}fdp.json"),
        ] {
            // uma pasta nova por volta: nada herdado da anterior
            let tmp = TempDir::new();
            let file = put(tmp.path(), class_dir, path, "pa", b"perdedor");
            let found = list(tmp.path()).unwrap();
            assert_eq!(
                found,
                vec![LoserCopy {
                    class,
                    path: path.to_string(),
                    device: "pa".to_string(),
                    sha_prefix: prefix(b"perdedor"),
                    file: file.clone(),
                    edited: false,
                }],
                "{path:?}"
            );
            let report = clear(tmp.path(), &found).unwrap();
            assert_eq!(
                report,
                ClearReport {
                    removed: 1,
                    ..ClearReport::default()
                },
                "{path:?}"
            );
            assert!(!file.exists(), "{path:?}");
            assert_eq!(list(tmp.path()).unwrap(), vec![], "{path:?}");
        }
    }

    #[test]
    fn a_legacy_copy_the_person_edited_is_never_removed() {
        let tmp = TempDir::new();
        let file = put(tmp.path(), "config", "nota\u{200B}.toml", "pa", b"original");
        let mut listed = list(tmp.path()).unwrap();
        assert_eq!(listed.len(), 1, "a cópia legada tem de aparecer no list");
        fs::write(&file, b"resolvido pela pessoa").unwrap();
        // o chamador mente dizendo que não foi editada
        listed[0].edited = false;
        let report = clear(tmp.path(), &listed).unwrap();
        assert_eq!(
            report,
            ClearReport {
                removed: 0,
                skipped: vec![(file.clone(), Skip::Edited)],
                kept: vec![]
            }
        );
        assert_eq!(fs::read(&file).unwrap(), b"resolvido pela pessoa");
    }

    /// O caractere de formatação não é salvo-conduto: o resto da forma do nome continua valendo
    /// (o valor mais próximo do válido que viola uma regra só).
    #[test]
    fn a_spoofed_name_with_a_bad_shape_is_still_not_a_copy() {
        let tmp = TempDir::new();
        // a operação válida primeiro: uma cópia legada boa, para o efeito existir
        let good = put(tmp.path(), "config", "ok\u{200B}.toml", "pa", b"bom");
        // controle, `:` e NFD (`e` + U+0301 compõe em `é`, então não está em NFC)
        for (i, bad) in [
            "a\u{200B}\n.toml",
            "a\u{200B}:b.toml",
            "a\u{200B}e\u{0301}.toml",
        ]
        .into_iter()
        .enumerate()
        {
            let file = tmp
                .path()
                .join("config")
                .join(format!("{bad}.conflito-pa-{}", hex(b"x")));
            create_private_dir(file.parent().unwrap()).unwrap();
            write_atomic(&file, b"x").unwrap();
            let listed = list(tmp.path()).unwrap();
            assert_eq!(
                listed.iter().map(|c| c.file.clone()).collect::<Vec<_>>(),
                vec![good.clone()],
                "{i}: {bad:?}: só a cópia boa aparece"
            );
            let forged = LoserCopy {
                class: Class::Config,
                path: bad.to_string(),
                device: "pa".to_string(),
                sha_prefix: prefix(b"x"),
                file: file.clone(),
                edited: false,
            };
            let report = clear(tmp.path(), &[forged]).unwrap();
            assert_eq!(report.removed, 0, "{i}: {bad:?}");
            assert_eq!(report.skipped, vec![(file.clone(), Skip::NotACopy)], "{i}");
            assert!(file.exists(), "{i}: {bad:?}");
        }
    }

    /// P-46 3: o `Debug` de uma cópia `secret` não mostra o caminho nem o nome do arquivo onde ela
    /// está (os dois levam o nome do arquivo secreto); `config` os mostra.
    #[test]
    fn debug_of_a_loser_copy_hides_the_path_and_the_file_only_for_the_secret_class() {
        let mut wrong: Vec<String> = Vec::new();
        for (class, hidden) in [(Class::Secret, true), (Class::Config, false)] {
            let copy = LoserCopy {
                class,
                path: "oauth/token-github.json".to_string(),
                device: "pa".to_string(),
                sha_prefix: prefix(b"x"),
                file: PathBuf::from("/tmp/conflitos/secret/oauth/token-github.json.conflito-pa-00"),
                edited: false,
            };
            let text = format!("{copy:?}");
            if text.contains("token-github") == hidden {
                wrong.push(format!("{class:?}: {text}"));
            }
            // o prefixo é 8 bytes do `sha256` do texto claro: some em `secret`, como o caminho
            let shown = format!("sha_prefix: {:?}", prefix(b"x"));
            if text.contains(&shown) == hidden {
                wrong.push(format!("{class:?}: sha_prefix {}: {text}", !hidden));
            }
            if hidden && !text.contains("sha_prefix: \"<redacted>\"") {
                wrong.push(format!("{class:?}: sha_prefix sem <redacted>: {text}"));
            }
            for must in [
                "device: \"pa\"",
                "edited: false",
                &format!("class: {class:?}"),
                "file: ",
            ] {
                if !text.contains(must) {
                    wrong.push(format!("{class:?}: falta {must:?}: {text}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
