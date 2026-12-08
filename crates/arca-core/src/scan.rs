//! Varredura da pasta de uma classe: lista os arquivos que entram no snapshot, sem ler o
//! conteúdo. Nunca segue symlink. O que não pode entrar vai para `skipped`, com motivo fixo,
//! em vez de derrubar o backup inteiro.

use crate::apply::is_reserved_name;
use crate::dirfd::{Folder, ListedKind, OpenError};
use crate::error::Error;
use crate::manifest::{validate_path, Class, MAX_PATH_BYTES};
use std::fs;
use std::io;
use std::path::Path;

/// Teto de um arquivo, em bytes (o arquivo inteiro é lido e cifrado de uma vez). Palpite a
/// revisar na Fase 3/4.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Arquivo que entra no snapshot. O `Debug` não mostra o caminho de arquivo `secret` (P-46 3).
#[derive(Clone, PartialEq, Eq)]
pub struct Candidate {
    pub class: Class,
    /// Relativo à raiz da classe, separador `/`, já válido para o manifest.
    pub path: String,
    /// Tamanho visto na varredura.
    pub len: u64,
}

impl std::fmt::Debug for Candidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // sem `..`: um campo novo na struct é erro de compilação aqui, não omissão calada
        let Candidate { class, path, len } = self;
        f.debug_struct("Candidate")
            .field("class", class)
            .field("path", &crate::manifest::shown_path(*class, path))
            .field("len", len)
            .finish()
    }
}

/// Arquivo que ficou de fora do snapshot, e por quê. O `Debug` não mostra o caminho de arquivo
/// `secret` (P-46 3): o `Snapshot` leva a lista dos que ficaram de fora.
#[derive(Clone, PartialEq, Eq)]
pub struct Skipped {
    pub class: Class,
    /// Caminho relativo (local, para o usuário ver); não vai para o manifest.
    pub path: String,
    pub reason: &'static str,
}

impl std::fmt::Debug for Skipped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Skipped {
            class,
            path,
            reason,
        } = self;
        f.debug_struct("Skipped")
            .field("class", class)
            .field("path", &crate::manifest::shown_path(*class, path))
            .field("reason", reason)
            .finish()
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// Em ordem crescente de `path` (bytes).
    pub candidates: Vec<Candidate>,
    pub skipped: Vec<Skipped>,
}

/// Varre `root` (que tem de existir e ser uma pasta: uma raiz ausente é erro, não "vazia",
/// para um disco desmontado não apagar a classe inteira no próximo manifest).
pub fn scan_class(class: Class, root: &Path) -> io::Result<Scan> {
    scan_class_with(class, root, None)
}

/// Decide se um arquivo (caminho relativo, separador `/`) pode ser levado no snapshot.
pub type ScanFilter = fn(&str) -> bool;

/// Como `scan_class`, mas `accept` (se houver) recusa arquivos antes de qualquer leitura.
pub fn scan_class_with(class: Class, root: &Path, accept: Option<ScanFilter>) -> io::Result<Scan> {
    if !fs::metadata(root)?.is_dir() {
        return Err(io::Error::from(io::ErrorKind::NotADirectory));
    }
    let mut scan = Scan::default();
    let skip = |scan: &mut Scan, path: String, reason: &'static str| {
        scan.skipped.push(Skipped {
            class,
            path,
            reason,
        });
    };
    // Pilha em vez de recursão: a profundidade vem do disco. Cada pasta é aberta a partir da raiz,
    // um componente por vez, e lida pelo descritor: nenhum caminho absoluto chega ao kernel, então
    // o `PATH_MAX` não limita o caminho absoluto (P-45 item 3). Guardar só o caminho relativo (e
    // não os descritores dos pais) mantém poucos descritores abertos (a pasta, a listagem e, na
    // descida, o pai), sem crescer com o disco; o custo é reabrir os ancestrais de cada pasta. O
    // teto de comprimento do caminho **relativo** (o do manifest) limita isso a ~2048 níveis.
    let mut stack = vec![String::new()];
    while let Some(prefix) = stack.pop() {
        let folder = Folder::open_beneath(root, Path::new(&prefix)).map_err(|e| match e {
            // uma pasta vista na listagem virou link ou arquivo antes de abrir: nunca se segue
            OpenError::NotAFolder => io::Error::from(io::ErrorKind::NotADirectory),
            OpenError::Io(e) => e,
        })?;
        for entry in folder.list()? {
            let name = entry.name;
            let Some(name) = name.to_str() else {
                let lossy = name.to_string_lossy();
                skip(&mut scan, join(&prefix, &lossy), "name is not UTF-8");
                continue;
            };
            let rel = join(&prefix, name);
            match entry.kind {
                ListedKind::Link => skip(&mut scan, rel, "symlink"),
                // Dentro desta pasta o menor caminho possível é `rel` + `/` + 1 byte: se nem
                // esse cabe no manifest, nenhum arquivo dela pode entrar, e descer só custaria
                // reaberturas e memória (auditoria do #374, I-1). Falha fechada: a pasta
                // aparece em `skipped`, a classe não perde nada que o manifest aceitaria.
                ListedKind::Folder if rel.len() + 2 > MAX_PATH_BYTES => {
                    skip(&mut scan, rel, "folder path too long");
                }
                ListedKind::Folder => stack.push(rel),
                ListedKind::File { len } => {
                    if is_reserved_name(name) {
                        // sobra do `apply` ou do `write_atomic`: pode ter a versão antiga de um
                        // segredo
                        skip(&mut scan, rel, "reserved name");
                    } else if accept.is_some_and(|accept| !accept(&rel)) {
                        skip(&mut scan, rel, "not accepted by this device");
                    } else if len > MAX_FILE_BYTES {
                        skip(&mut scan, rel, "file too large");
                    } else {
                        match validate_path(&rel) {
                            Ok(()) => scan.candidates.push(Candidate {
                                class,
                                path: rel,
                                len,
                            }),
                            Err(Error::InvalidPath(reason)) => skip(&mut scan, rel, reason),
                            Err(_) => skip(&mut scan, rel, "invalid path"),
                        }
                    }
                }
                ListedKind::Other => skip(&mut scan, rel, "not a regular file"),
            }
        }
    }
    scan.candidates.sort_by(|a, b| a.path.cmp(&b.path));
    scan.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(scan)
}

fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::fs;

    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }

    /// Sobras do `apply` e do `write_atomic` nunca entram no snapshot: poderiam carregar a
    /// versão antiga de um segredo para o manifest e para os outros dispositivos.
    #[test]
    fn leftover_temporaries_are_skipped_not_backed_up() {
        let tmp = TempDir::new();
        write(tmp.path(), "ok.md", b"1");
        write(tmp.path(), ".arca-old-3", b"segredo antigo");
        write(tmp.path(), "sub/.arca-new-1", b"2");
        write(tmp.path(), ".tmp-0123456789abcdef", b"3");
        // parecidos, mas não são nossos: entram normalmente
        write(tmp.path(), ".arca-new-x", b"4");
        write(tmp.path(), ".tmp-notes", b"5");
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), [".arca-new-x", ".tmp-notes", "ok.md"]);
        assert_eq!(
            reasons(&scan),
            [
                (".arca-old-3", "reserved name"),
                (".tmp-0123456789abcdef", "reserved name"),
                ("sub/.arca-new-1", "reserved name"),
            ]
        );
    }

    /// P-42: um arquivo comum dentro de uma pasta com nome reservado também fica de fora (o nome
    /// da pasta colidiria com o temporário do `apply`, ou com o diário, na restauração).
    #[test]
    fn a_folder_with_a_reserved_name_is_skipped_with_its_files() {
        let tmp = TempDir::new();
        write(tmp.path(), "ok.md", b"1");
        write(tmp.path(), ".arca-new-1/x.md", b"2");
        write(tmp.path(), "sub/.tmp-0123456789abcdef/y.md", b"3");
        // pasta que só parece reservada: entra
        write(tmp.path(), ".arca-new-x/z.md", b"4");
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), [".arca-new-x/z.md", "ok.md"]);
        assert_eq!(
            reasons(&scan),
            [
                (".arca-new-1/x.md", "reserved name"),
                ("sub/.tmp-0123456789abcdef/y.md", "reserved name"),
            ]
        );
    }

    fn paths(scan: &Scan) -> Vec<&str> {
        scan.candidates.iter().map(|c| c.path.as_str()).collect()
    }

    fn reasons(scan: &Scan) -> Vec<(&str, &str)> {
        scan.skipped
            .iter()
            .map(|s| (s.path.as_str(), s.reason))
            .collect()
    }

    #[test]
    fn lists_files_recursively_with_slash_paths_sorted_by_bytes() {
        let tmp = TempDir::new();
        write(tmp.path(), "b.md", b"1");
        write(tmp.path(), "a/z.md", b"22");
        write(tmp.path(), "a/y/deep.md", b"333");
        write(tmp.path(), ".oculto", b"4");
        write(tmp.path(), "B.md", b"5");
        fs::create_dir(tmp.path().join("vazia")).unwrap();

        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(
            paths(&scan),
            [".oculto", "B.md", "a/y/deep.md", "a/z.md", "b.md"]
        );
        assert!(scan.skipped.is_empty());
        assert!(scan.candidates.iter().all(|c| c.class == Class::Vault));
        let deep = scan
            .candidates
            .iter()
            .find(|c| c.path == "a/y/deep.md")
            .unwrap();
        assert_eq!(deep.len, 3);
    }

    #[test]
    fn the_class_is_carried_into_every_candidate() {
        let tmp = TempDir::new();
        write(tmp.path(), "login.json", b"{}");
        let scan = scan_class(Class::Secret, tmp.path()).unwrap();
        assert_eq!(scan.candidates[0].class, Class::Secret);
    }

    fn flat_json(rel: &str) -> bool {
        !rel.contains('/') && rel.ends_with(".json")
    }

    #[test]
    fn the_host_filter_skips_what_it_refuses_without_listing_it_as_a_candidate() {
        let tmp = TempDir::new();
        write(tmp.path(), "ok.json", b"{}");
        write(tmp.path(), "login.json.bak", b"old-token");
        write(tmp.path(), "notes.txt", b"n");
        write(tmp.path(), "sub/deep.json", b"{}");
        let scan = scan_class_with(Class::Secret, tmp.path(), Some(flat_json)).unwrap();
        let candidates: Vec<&str> = scan.candidates.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(candidates, ["ok.json"]);
        let skipped: Vec<(&str, &str)> = scan
            .skipped
            .iter()
            .map(|s| (s.path.as_str(), s.reason))
            .collect();
        assert_eq!(
            skipped,
            [
                ("login.json.bak", "not accepted by this device"),
                ("notes.txt", "not accepted by this device"),
                ("sub/deep.json", "not accepted by this device"),
            ]
        );
    }

    #[test]
    fn without_a_host_filter_the_scan_is_the_same_as_before() {
        let tmp = TempDir::new();
        write(tmp.path(), "ok.json", b"{}");
        write(tmp.path(), "login.json.bak", b"b");
        assert_eq!(
            scan_class_with(Class::Secret, tmp.path(), None).unwrap(),
            scan_class(Class::Secret, tmp.path()).unwrap()
        );
        assert_eq!(
            scan_class(Class::Secret, tmp.path())
                .unwrap()
                .candidates
                .len(),
            2
        );
    }

    #[test]
    fn a_reserved_work_file_keeps_its_own_reason_even_with_a_host_filter() {
        let tmp = TempDir::new();
        write(tmp.path(), ".tmp-0123456789abcdef", b"old-secret");
        let scan = scan_class_with(Class::Secret, tmp.path(), Some(flat_json)).unwrap();
        assert!(scan.candidates.is_empty());
        assert_eq!(scan.skipped[0].reason, "reserved name");
    }

    #[test]
    fn an_empty_root_is_an_empty_scan() {
        let tmp = TempDir::new();
        assert_eq!(
            scan_class(Class::Vault, tmp.path()).unwrap(),
            Scan::default()
        );
    }

    #[test]
    fn a_missing_root_or_a_file_as_root_is_an_error() {
        let tmp = TempDir::new();
        let err = scan_class(Class::Vault, &tmp.path().join("nao-existe")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        write(tmp.path(), "arquivo", b"x");
        assert!(scan_class(Class::Vault, &tmp.path().join("arquivo")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_never_followed_and_are_reported() {
        let tmp = TempDir::new();
        let outside = TempDir::new();
        write(outside.path(), "segredo.txt", b"nao deve entrar");
        write(outside.path(), "dir/dentro.md", b"nem este");
        write(tmp.path(), "real.md", b"ok");
        std::os::unix::fs::symlink(
            outside.path().join("segredo.txt"),
            tmp.path().join("link.md"),
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.path().join("dir"), tmp.path().join("linkdir")).unwrap();

        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), ["real.md"]);
        assert_eq!(
            reasons(&scan),
            [("link.md", "symlink"), ("linkdir", "symlink")]
        );
    }

    #[test]
    fn names_the_manifest_would_refuse_are_skipped_with_the_reason() {
        let tmp = TempDir::new();
        write(tmp.path(), "ok.md", b"1");
        write(tmp.path(), "CON.md", b"2");
        write(tmp.path(), "cafe\u{301}.md", b"3");
        write(tmp.path(), "termina-com-ponto.", b"4");
        write(tmp.path(), "dir/aux", b"5");

        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), ["ok.md"]);
        let mut skipped = reasons(&scan);
        skipped.sort();
        assert_eq!(skipped.len(), 4);
        assert!(skipped.iter().any(|(p, _)| *p == "CON.md"));
        assert!(skipped.iter().all(|(_, r)| !r.is_empty()));
    }

    /// P-42b: um arquivo local cujo nome tem um caractere de direção ou invisível não entra no
    /// snapshot (o manifest recusaria o nome): é pulado com o motivo, sem derrubar a varredura.
    #[test]
    fn a_name_with_a_spoofing_format_character_is_skipped_with_its_own_reason() {
        let tmp = TempDir::new();
        write(tmp.path(), "ok.md", b"1");
        write(tmp.path(), "fatura-\u{202E}fdp.exe", b"2");
        write(tmp.path(), "sub/a\u{200B}b.md", b"3");

        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), ["ok.md"]);
        assert_eq!(
            reasons(&scan),
            [
                ("fatura-\u{202E}fdp.exe", "format character"),
                ("sub/a\u{200B}b.md", "format character")
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_is_skipped_not_fatal() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let tmp = TempDir::new();
        write(tmp.path(), "ok.md", b"1");
        fs::write(tmp.path().join(OsStr::from_bytes(b"ruim-\xff.md")), b"2").unwrap();

        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), ["ok.md"]);
        assert_eq!(scan.skipped.len(), 1);
        assert_eq!(scan.skipped[0].reason, "name is not UTF-8");
    }

    #[test]
    fn a_file_over_the_limit_is_skipped_and_one_at_the_limit_is_not() {
        let tmp = TempDir::new();
        // arquivos esparsos: não ocupam disco de verdade
        let big = fs::File::create(tmp.path().join("grande.bin")).unwrap();
        big.set_len(MAX_FILE_BYTES + 1).unwrap();
        let edge = fs::File::create(tmp.path().join("no-limite.bin")).unwrap();
        edge.set_len(MAX_FILE_BYTES).unwrap();

        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), ["no-limite.bin"]);
        assert_eq!(reasons(&scan), [("grande.bin", "file too large")]);
    }

    /// P-46 3: o `Debug` de um arquivo `secret` varrido, ou deixado de fora, não mostra o nome
    /// (o `Snapshot` leva `skipped`); `vault` e `config` o mostram.
    #[test]
    fn debug_of_a_scanned_or_skipped_file_hides_the_path_only_for_the_secret_class() {
        let mut wrong: Vec<String> = Vec::new();
        for (class, hidden) in [
            (Class::Secret, true),
            (Class::Config, false),
            (Class::Vault, false),
        ] {
            let path = "oauth/token-github.json".to_string();
            let candidate = Candidate {
                class,
                path: path.clone(),
                len: 7,
            };
            let skipped = Skipped {
                class,
                path,
                reason: "file too large",
            };
            let scan = Scan {
                candidates: vec![candidate.clone()],
                skipped: vec![skipped.clone()],
            };
            for (name, text, must) in [
                ("Candidate", format!("{candidate:?}"), "len: 7"),
                ("Skipped", format!("{skipped:?}"), "file too large"),
                ("Scan", format!("{scan:?}"), "file too large"),
            ] {
                if text.contains("token-github") == hidden {
                    wrong.push(format!("{name} {class:?}: {text}"));
                }
                if !text.contains(must) || !text.contains(&format!("class: {class:?}")) {
                    wrong.push(format!("{name} {class:?}: faltam campos: {text}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
