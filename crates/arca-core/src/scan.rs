//! Varredura da pasta de uma classe: lista os arquivos que entram no snapshot, sem ler o
//! conteúdo. Nunca segue symlink. O que não pode entrar vai para `skipped`, com motivo fixo,
//! em vez de derrubar o backup inteiro. Pasta com mais de `MAX_DEPTH` componentes no caminho
//! relativo não é aberta e vai para `skipped` ("too deep").

use crate::apply::is_reserved_name;
use crate::error::Error;
use crate::losers::MAX_DEPTH;
use crate::manifest::{validate_path, Class};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Teto de um arquivo, em bytes (o arquivo inteiro é lido e cifrado de uma vez). Palpite a
/// revisar na Fase 3/4.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Arquivo que entra no snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub class: Class,
    /// Relativo à raiz da classe, separador `/`, já válido para o manifest.
    pub path: String,
    /// Caminho no disco, para ler o conteúdo.
    pub abs: PathBuf,
    /// Tamanho visto na varredura.
    pub len: u64,
}

/// Arquivo (ou pasta) que ficou de fora do snapshot, e por quê.
///
/// A pasta que passou do teto de profundidade (`reason` "too deep") vem como **uma** linha, com o
/// caminho da pasta, e não uma por arquivo dentro dela. O `snapshot` mantém no manifest as
/// entradas que a ponta já tinha sob essa pasta (o arquivo continua no backup, só deixa de ser
/// atualizado) e os arquivos novos dentro dela não entram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub class: Class,
    /// Caminho relativo (local, para o usuário ver); não vai para o manifest.
    pub path: String,
    /// Motivo fixo, nunca com o caminho ou o conteúdo.
    pub reason: &'static str,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// Em ordem crescente de `path` (bytes).
    pub candidates: Vec<Candidate>,
    pub skipped: Vec<Skipped>,
    /// Caminho relativo (separador `/`) de cada pasta que o teto de profundidade impediu de
    /// abrir, em ordem crescente. É a mesma pasta que aparece em `skipped` com "too deep", mas
    /// em forma que o `snapshot` consegue usar sem comparar texto de motivo.
    pub too_deep: Vec<String>,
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
    // Pilha em vez de recursão: a profundidade vem do disco. Cada pasta carrega a sua (a raiz é
    // 0; uma pasta com `n` componentes no caminho relativo é `n`).
    let mut stack = vec![(root.to_path_buf(), String::new(), 0usize)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                let lossy = name.to_string_lossy();
                skip(&mut scan, join(&prefix, &lossy), "name is not UTF-8");
                continue;
            };
            let rel = join(&prefix, name);
            // `file_type` e `metadata` da entrada não seguem symlink.
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                skip(&mut scan, rel, "symlink");
            } else if kind.is_dir() {
                if depth + 1 > MAX_DEPTH {
                    // nem é aberta: uma árvore funda demais não entra no snapshot e não pode
                    // derrubar o scan (mesmo teto de `losers` e `kept`)
                    scan.too_deep.push(rel.clone());
                    skip(&mut scan, rel, "too deep");
                } else {
                    stack.push((entry.path(), rel, depth + 1));
                }
            } else if kind.is_file() {
                let len = entry.metadata()?.len();
                if is_reserved_name(name) {
                    // sobra do `apply` ou do `write_atomic`: pode ter a versão antiga de um segredo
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
                            abs: entry.path(),
                            len,
                        }),
                        Err(Error::InvalidPath(reason)) => skip(&mut scan, rel, reason),
                        Err(_) => skip(&mut scan, rel, "invalid path"),
                    }
                }
            } else {
                skip(&mut scan, rel, "not a regular file");
            }
        }
    }
    scan.candidates.sort_by(|a, b| a.path.cmp(&b.path));
    scan.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    scan.too_deep.sort();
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
        assert_eq!(deep.abs, tmp.path().join("a/y/deep.md"));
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

    /// Teto de subpastas do scan: o mesmo de `losers` e `kept`.
    const LIMIT: usize = crate::losers::MAX_DEPTH;

    /// Caminho relativo de uma pasta com `components` componentes, todos de 1 byte depois do
    /// primeiro (`top/x/x/...`), para a árvore do teste caber folgada no limite do SO.
    fn nested(top: &str, components: usize) -> String {
        let mut path = top.to_string();
        for _ in 1..components {
            path.push_str("/x");
        }
        path
    }

    /// Uma pasta com mais subpastas que o teto não é lida: vai para `skipped` (a pasta, não os
    /// arquivos dentro dela), o scan devolve `Ok` e o arquivo raso ao lado entra normalmente.
    #[test]
    fn a_folder_deeper_than_the_limit_is_skipped_and_the_scan_still_succeeds() {
        let tmp = TempDir::new();
        write(tmp.path(), "raso.md", b"1");
        // 6 níveis além do teto: o scan para no primeiro nível proibido e não conhece o resto
        let deep = nested("fundo", LIMIT + 6);
        write(tmp.path(), &format!("{deep}/fundo.md"), b"2");

        let scan = scan_class(Class::Vault, tmp.path()).expect("tree too deep must not abort");
        assert_eq!(paths(&scan), ["raso.md"]);
        assert_eq!(
            reasons(&scan),
            [(nested("fundo", LIMIT + 1).as_str(), "too deep")]
        );
    }

    /// Borda: uma pasta com exatamente `LIMIT` componentes ainda é lida (o arquivo dentro dela
    /// entra); com `LIMIT + 1`, não.
    #[test]
    fn a_folder_at_the_limit_is_read_and_one_level_below_it_is_not() {
        let tmp = TempDir::new();
        let at_limit = nested("a64", LIMIT);
        let past_limit = nested("b65", LIMIT + 1);
        write(tmp.path(), &format!("{at_limit}/dentro.md"), b"1");
        write(tmp.path(), &format!("{past_limit}/fora.md"), b"2");
        write(tmp.path(), "raso.md", b"3");

        let scan = scan_class(Class::Vault, tmp.path()).expect("tree too deep must not abort");
        assert_eq!(
            paths(&scan),
            [format!("{at_limit}/dentro.md").as_str(), "raso.md"]
        );
        assert_eq!(reasons(&scan), [(past_limit.as_str(), "too deep")]);
    }

    /// `too_deep` traz uma linha por pasta que o teto impediu de abrir (a primeira acima do
    /// teto, não as de dentro dela), e nada quando nenhuma pasta passou do teto.
    #[test]
    fn too_deep_lists_each_folder_the_limit_refused_to_open_as_a_prefix() {
        let tmp = TempDir::new();
        write(tmp.path(), "raso/ok.md", b"1");
        write(tmp.path(), &format!("{}/f.md", nested("a64", LIMIT)), b"2");
        let none = scan_class(Class::Vault, tmp.path()).unwrap();
        assert!(none.too_deep.is_empty());

        write(
            tmp.path(),
            &format!("{}/f.md", nested("c70", LIMIT + 6)),
            b"3",
        );
        write(
            tmp.path(),
            &format!("{}/g.md", nested("b65", LIMIT + 1)),
            b"4",
        );
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(
            scan.too_deep,
            [nested("b65", LIMIT + 1), nested("c70", LIMIT + 1)]
        );
    }
}
