//! Varredura da pasta de uma classe: lista os arquivos que entram no snapshot, sem ler o
//! conteúdo. Nunca segue symlink. O que não pode entrar vai para `skipped`, com motivo fixo,
//! em vez de derrubar o backup inteiro.

use crate::apply::is_reserved_name;
use crate::dirfd::{Folder, ListedKind, OpenError};
use crate::error::Error;
use crate::manifest::{Class, PathPrefix, MAX_PATH_BYTES};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::Path;

/// Teto de um arquivo, em bytes (o arquivo inteiro é lido e cifrado de uma vez). Palpite a
/// revisar na Fase 3/4.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Quantas pastas do caminho atual o scan mantém abertas ao mesmo tempo (P-45 item 3). O teto
/// protege o `ulimit -n` (1024 por padrão) da profundidade do disco, que chega a ~2048 níveis. O
/// scan usa até `OPEN_CHAIN` + 2 descritores (a cadeia, a raiz fixa que confere os ancestrais e a
/// listagem da pasta atual, que o `Dir::read_from` abre de novo): antes eram ~3. Um processo com menos que isso livre no `ulimit`
/// falha o scan inteiro com `EMFILE`, a cada ciclo.
const OPEN_CHAIN: usize = 32;

// Só nos testes: o maior número de pastas que o scan manteve abertas ao mesmo tempo, nesta thread.
#[cfg(test)]
thread_local!(static CHAIN_MAX: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

// Só nos testes: chamado depois de listar cada pasta, com o caminho relativo dela. O teste o usa para
// mudar o disco no meio do scan (renomear um ancestral cujas subpastas ainda estão pendentes).
#[cfg(test)]
type ListHook = Box<dyn FnMut(&str)>;
#[cfg(test)]
thread_local!(static AFTER_LIST: std::cell::RefCell<Option<ListHook>> = const { std::cell::RefCell::new(None) });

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
    // Pilha em vez de recursão: a profundidade vem do disco. Cada pasta é aberta por descritor, um
    // componente por vez (`openat` com `O_NOFOLLOW`), e lida pelo descritor: nenhum caminho
    // absoluto chega ao kernel, então o `PATH_MAX` não limita o caminho absoluto (P-45 item 3). A
    // pilha guarda só o caminho relativo das pastas pendentes (não cresce em descritores com o
    // disco); os descritores abertos são os do caminho atual, `chain`, no máximo `OPEN_CHAIN`.
    // Como a pilha é LIFO, a próxima pasta quase sempre é filha ou irmã da última: o pai está na
    // cadeia e custa 1 `openat`, em vez de reabrir os ancestrais da raiz (custo pastas x
    // profundidade, 80 s para 40 mil pastas a 1.500 níveis, medido na Sessão 180). O teto de
    // comprimento do caminho **relativo** (o do manifest) limita a profundidade a ~2048 níveis.
    // Cada pasta pendente leva o que o manifest já recusa nos componentes dela (`PathPrefix`),
    // calculado uma vez ao empilhar: por arquivo só o nome é validado, e não o caminho inteiro
    // (~3 KB em árvore funda). No arca#449 `validate_path` rodado à parte sobre os N caminhos
    // custou 81 a 84% do tempo do `scan_class` (build debug, runner compartilhado, 1 medição por
    // caso, 1.500 níveis com as folhas no fundo); não é fração perfilada de dentro do scan.
    let mut stack = vec![(String::new(), PathPrefix::root())];
    let mut chain: Vec<(String, Folder)> = Vec::new();
    // a raiz, fora da cadeia (que a despeja): referência dos `statat` que conferem os ancestrais
    let base = Folder::open_beneath(root, Path::new("")).map_err(|e| match e {
        OpenError::NotAFolder => io::Error::from(io::ErrorKind::NotADirectory),
        OpenError::Io(e) => e,
    })?;
    while let Some((prefix, validated)) = stack.pop() {
        let folder = open_in_chain(root, &base, &prefix, &mut chain).map_err(|e| match e {
            // uma pasta vista na listagem virou link ou arquivo antes de abrir: nunca se segue
            OpenError::NotAFolder => io::Error::from(io::ErrorKind::NotADirectory),
            OpenError::Io(e) => e,
        })?;
        let listed = folder.list()?;
        #[cfg(test)]
        AFTER_LIST.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(&prefix);
            }
        });
        for entry in listed {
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
                ListedKind::Folder => {
                    let child = validated.child(name);
                    stack.push((rel, child));
                }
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
                        let verdict = validated.check(&rel, name);
                        // só nos testes UNITÁRIOS (os de `tests/` compilam a lib sem `cfg(test)`):
                        // cada arquivo varrido confere com a regra do caminho inteiro. Rede
                        // parcial: só cai se algum teste varrer um arquivo que a fase nova recusa
                        #[cfg(test)]
                        assert_eq!(verdict, crate::manifest::validate_path(&rel), "{rel:?}");
                        match verdict {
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

/// `ancestor` (caminho relativo, `""` é a raiz) é `path` ou uma pasta acima dele. Compara por
/// componente: `a` não é ancestral de `ab`.
fn is_ancestor(ancestor: &str, path: &str) -> bool {
    ancestor.is_empty()
        || path == ancestor
        || path
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Abre `prefix` reusando a pasta aberta mais funda de `chain` que é ancestral dele; o que falta
/// desce com `open_child`, um componente por vez e sem seguir link. A cadeia guarda o caminho
/// aberto por último, no máximo `OPEN_CHAIN` pastas (as mais fundas): sem ancestral nela, reabre
/// da raiz, como antes. A pasta aberta é a última de `chain`.
///
/// Um ancestral em cache não é reaberto, e o descritor continuaria na pasta original mesmo depois
/// de um `rename`, de uma remoção ou de uma troca por outra pasta; sem conferência, os arquivos
/// dessa subárvore sairiam do scan com o nome antigo. Se a pasta do arquivo não existir mais no
/// caminho, a leitura aborta, só que mais tarde; se existir (recriada, ou trocada por outra com as
/// mesmas subpastas), a leitura os manda para `skipped` ("file disappeared") e o snapshot vai sem
/// a subárvore (o `apply` dos outros dispositivos a removeria até o ciclo seguinte). Por isso o
/// ancestral reusado é conferido contra o caminho por
/// `Folder::is_still_at` (1 `statat` do caminho relativo a partir de `base`, dispositivo e inode),
/// e a divergência é `NotFound`, como o scan antigo dava. **Isso fecha só a janela DENTRO do scan:**
/// um ancestral renomeado depois do scan é visto por `read_file`, se ainda houver arquivo dele a
/// ler: ele reabre a pasta por caminho e aborta o snapshot se ela não existe mais (P-45 a1); sem
/// mais leitura, os arquivos ficam com o nome antigo até o ciclo seguinte. Ficam de fora, e ainda
/// tiram arquivos do manifest: a pasta trocada por link ou arquivo, ou recriada com o mesmo nome;
/// o arquivo movido sozinho; a pasta desmontada cujo ponto de montagem continua lá; e a pasta
/// movida DURANTE o scan para dentro de outra já listada (não aparece nem em `skipped`).
/// Limite: só o ÚLTIMO componente do caminho
/// não segue link, então um ancestral NÃO imediato trocado por link para a mesma pasta passa; a
/// leitura do arquivo (`NOFOLLOW`) o manda para `skipped`. A pasta que vai ser aberta é sempre
/// aberta com `O_NOFOLLOW` a partir do pai.
///
/// Fora do Unix `open_child` e a listagem abrem por caminho e reresolvem a cada uso: já falham.
///
/// Custo: reabre da raiz (`n` aberturas) toda vez que a pasta seguinte não tem ancestral nos
/// `OPEN_CHAIN` mais fundos, por exemplo um irmão raso depois de um ramo mais fundo que a cadeia:
/// o ganho é ~`OPEN_CHAIN` vezes, não assintótico.
pub(crate) fn open_in_chain<'a>(
    root: &Path,
    base: &Folder,
    prefix: &str,
    chain: &'a mut Vec<(String, Folder)>,
) -> Result<&'a Folder, OpenError> {
    match chain.iter().rposition(|(rel, _)| is_ancestor(rel, prefix)) {
        Some(deepest) => {
            chain.truncate(deepest + 1);
            let (rel, folder) = &chain[deepest];
            // a raiz (`""`) é a escolhida pelo consumidor e pode passar por links: não se confere
            if !rel.is_empty()
                && !folder
                    .is_still_at(base, Path::new(rel))
                    .map_err(OpenError::Io)?
            {
                return Err(OpenError::Io(io::ErrorKind::NotFound.into()));
            }
        }
        None => {
            chain.clear();
            chain.push((String::new(), Folder::open_beneath(root, Path::new(""))?));
        }
    }
    // `is_ancestor` garante que o que está na cadeia é prefixo de `prefix`, por componente
    debug_assert!(is_ancestor(&chain[chain.len() - 1].0, prefix));
    let known = chain[chain.len() - 1].0.len();
    let rest = prefix.get(known..).unwrap_or("").trim_start_matches('/');
    for part in rest.split('/').filter(|part| !part.is_empty()) {
        // abre o lugar antes de abrir a filha: o pico é `OPEN_CHAIN` descritores, não +1 (o pai é
        // o último, nunca o primeiro, porque `OPEN_CHAIN` > 1)
        if chain.len() == OPEN_CHAIN {
            chain.remove(0);
        }
        let (rel, folder) = &chain[chain.len() - 1];
        let child = folder.open_child(OsStr::new(part))?;
        let rel = join(rel, part);
        chain.push((rel, child));
        #[cfg(test)]
        CHAIN_MAX.with(|max| max.set(max.get().max(chain.len())));
    }
    Ok(&chain[chain.len() - 1].1)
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

    /// Árvore funda e larga (P-45 item 3): `depth` pastas `d` aninhadas e, no fundo, `leaves`
    /// pastas com um arquivo vazio cada. Montada por descritor (`mkdirat`/`openat`), porque o
    /// caminho inteiro passaria do `PATH_MAX`. O caminho relativo mais longo tem `2*depth + 7`
    /// bytes, dentro dos 4096 do manifest.
    #[cfg(unix)]
    fn deep_and_wide(root: &Path, depth: usize, leaves: usize) {
        use rustix::fs::{mkdirat, openat, Mode, OFlags, CWD};
        let dir = OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC;
        let enter = |fd: &std::os::fd::OwnedFd, name: &str| {
            mkdirat(fd, name, Mode::RWXU).unwrap();
            openat(fd, name, dir, Mode::empty()).unwrap()
        };
        let mut fd = openat(CWD, root, dir, Mode::empty()).unwrap();
        for _ in 0..depth {
            fd = enter(&fd, "d");
        }
        for i in 0..leaves {
            let leaf = enter(&fd, &format!("l{i:03}"));
            openat(
                &leaf,
                "f",
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        }
    }

    /// P-45 (3): pastas com 4094 bytes de caminho: o arquivo `a` fica em 4096 (entra) e `ab` em
    /// 4097 (pulado com "too long"). O que a asserção PRÓPRIA deste teste prende: a ligação do
    /// veredito com `skipped` (o motivo e o caminho) e a borda da poda de pasta (`rel.len() + 2 >`:
    /// uma poda a mais esvaziaria `candidates`). Uma conta errada do tamanho dentro de `check` cai
    /// antes, no `assert_eq!` do scan contra `validate_path`, não aqui.
    #[cfg(unix)]
    #[test]
    fn a_file_one_byte_over_the_manifest_limit_is_skipped_with_its_own_reason() {
        use rustix::fs::{mkdirat, openat, Mode, OFlags, CWD};
        let dir = OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC;
        // componentes de até 254 bytes, `/` entre eles, 4094 bytes ao todo (nunca sobra 1 byte)
        let mut folders = Vec::new();
        let mut rem = 4094_usize;
        loop {
            let mut take = rem.min(254);
            if rem - take == 1 {
                take -= 1;
            }
            folders.push("a".repeat(take));
            rem -= take;
            if rem == 0 {
                break;
            }
            rem -= 1;
        }
        let folder_rel = folders.join("/");
        assert_eq!(folder_rel.len(), 4094, "premissa: pasta de 4094 bytes");

        let tmp = TempDir::new();
        let mut fd = openat(CWD, tmp.path(), dir, Mode::empty()).unwrap();
        for name in &folders {
            mkdirat(&fd, name.as_str(), Mode::RWXU).unwrap();
            fd = openat(&fd, name.as_str(), dir, Mode::empty()).unwrap();
        }
        for file in ["a", "ab"] {
            openat(
                &fd,
                file,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        }

        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        let at_limit = format!("{folder_rel}/a");
        let over = format!("{folder_rel}/ab");
        assert_eq!((at_limit.len(), over.len()), (4096, 4097), "premissa");
        assert_eq!(paths(&scan), [at_limit.as_str()], "candidatos");
        assert_eq!(reasons(&scan), [(over.as_str(), "too long")], "pulados");
    }

    const DEPTH: usize = 1500;
    const LEAVES: usize = 200;

    /// Custo do scan (P-45 item 3), medido em aberturas de subpasta e não em segundos: abrir cada
    /// pasta a partir do pai em cache custa ~DEPTH + LEAVES; reabrir da raiz custava ~1,4 milhão.
    /// O limite é hipótese até a 1ª rodada imprimir o valor medido.
    #[cfg(unix)]
    #[test]
    fn a_deep_and_wide_tree_is_scanned_without_reopening_every_ancestor() {
        let tmp = TempDir::new();
        deep_and_wide(tmp.path(), DEPTH, LEAVES);
        let before = crate::dirfd::probe::opens();
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        let opens = crate::dirfd::probe::opens() - before;
        // premissas: o scan viu os arquivos do fundo e não pulou nada
        assert_eq!(scan.candidates.len(), LEAVES, "candidatos");
        assert!(scan.skipped.is_empty(), "{:?}", scan.skipped);
        assert!(
            opens <= 4_000,
            "{opens} aberturas de subpasta para {} pastas",
            DEPTH + LEAVES
        );
    }

    /// O que mantém o `ulimit` a salvo: a cadeia enche até `OPEN_CHAIN` na descida e não passa
    /// disso. `==` e não `<=`: com a cadeia ausente o máximo é 0, e `<=` passaria sobre o esqueleto.
    #[cfg(unix)]
    #[test]
    fn the_open_chain_fills_to_its_cap_and_never_passes_it() {
        let tmp = TempDir::new();
        deep_and_wide(tmp.path(), DEPTH, 3);
        CHAIN_MAX.with(|c| c.set(0));
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(scan.candidates.len(), 3, "candidatos");
        assert_eq!(CHAIN_MAX.with(std::cell::Cell::get), OPEN_CHAIN);
    }

    /// 40 níveis (mais que a cadeia de `OPEN_CHAIN`), um ramo lateral em cada nível (volta acima da
    /// janela) e famílias de nomes em que um é prefixo do outro (`m`, `mm`, ...): um ancestral só
    /// vale se o caminho continua depois de `/`. Cada `mm..` tem uma subpasta `m` com arquivo
    /// próprio, para que abrir `m/m` no lugar de `mm` dê um resultado diferente, não um erro.
    /// Caracterização: o resultado tem de ser o mesmo de abrir cada pasta da raiz.
    #[test]
    fn every_file_is_found_through_backtracking_deeper_than_the_open_chain() {
        let tmp = TempDir::new();
        let mut expected: Vec<String> = Vec::new();
        let mut put = |rel: String| {
            write(tmp.path(), &rel, b"x");
            expected.push(rel);
        };
        let mut dir = String::new();
        for level in 0..40 {
            dir = if dir.is_empty() {
                format!("n{level}")
            } else {
                format!("{dir}/n{level}")
            };
            put(format!("{dir}/f{level}.md"));
            put(format!("{dir}/s{level}/x.md"));
        }
        for len in 1..=5 {
            let m = "m".repeat(len);
            put(format!("{m}/own{len}.md"));
            put(format!("{m}/m/u{len}.md"));
        }
        expected.sort();
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        let found: Vec<String> = paths(&scan).iter().map(ToString::to_string).collect();
        assert_eq!(found, expected);
        assert!(scan.skipped.is_empty(), "{:?}", scan.skipped);
    }

    /// O formato que a cadeia NÃO resolve (auditoria do P-45 item 3, I-2): um prefixo fundo e,
    /// debaixo dele, irmãos cujo ramo é mais fundo que `OPEN_CHAIN`. Depois de cada ramo a cadeia só
    /// tem os 32 níveis do ramo, sem o pai do próximo irmão, e o scan reabre o prefixo da raiz. A
    /// conta (hipótese até a rodada medir): descida 200 + 1ª pasta 1 + 40 do ramo, e 49 irmãos x
    /// (201 + 40) = ~12.050; o scan antigo fazia ~473.000. O limite fixa o ganho de ~32x deste
    /// formato e deixa dito que ele existe.
    #[cfg(unix)]
    #[test]
    fn branches_deeper_than_the_open_chain_reopen_the_prefix_once_per_branch() {
        const PREFIX: usize = 200;
        const BRANCHES: usize = 50;
        const BRANCH_DEPTH: usize = 40;
        let tmp = TempDir::new();
        let prefix = vec!["d"; PREFIX].join("/");
        let branch = vec!["n"; BRANCH_DEPTH].join("/");
        for i in 0..BRANCHES {
            write(tmp.path(), &format!("{prefix}/s{i:02}/{branch}/f"), b"x");
        }
        let before = crate::dirfd::probe::opens();
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        let opens = crate::dirfd::probe::opens() - before;
        assert_eq!(scan.candidates.len(), BRANCHES, "candidatos");
        assert!(scan.skipped.is_empty(), "{:?}", scan.skipped);
        assert!(
            opens <= 20_000,
            "{opens} aberturas de subpasta para {} pastas",
            PREFIX + BRANCHES * (1 + BRANCH_DEPTH)
        );
    }

    /// Liga o gancho de `AFTER_LIST` até o fim do teste (o `Drop` o desliga).
    struct Hook;

    impl Hook {
        fn on(hook: impl FnMut(&str) + 'static) -> Hook {
            AFTER_LIST.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
            Hook
        }
    }

    impl Drop for Hook {
        fn drop(&mut self) {
            AFTER_LIST.with(|slot| *slot.borrow_mut() = None);
        }
    }

    /// Um ancestral que muda DEPOIS de listado, com subpastas ainda pendentes (P-45 item 3, I-1 do
    /// auditor do #429): antes da cadeia de fds o scan reresolvia o caminho a cada pasta e abortava
    /// com `NotFound`; com o descritor em cache ele seguiria na pasta movida, e só a leitura
    /// abortaria (P-45 a1). Se a pasta nova tivesse as mesmas subpastas, nem ela: os arquivos
    /// iriam para `skipped` e o snapshot sairia sem a subárvore (o `apply` dos outros
    /// dispositivos a removeria); este teste não monta esse caso. Cada caso monta a mudança no
    /// gancho e afirma o erro EXATO, não só `is_err()`.
    #[cfg(unix)]
    #[test]
    fn an_ancestor_that_changes_while_its_subfolders_are_pending_aborts_the_scan() {
        // (nome do caso, árvore, pasta cujo fim de listagem dispara a mudança, a mudança)
        type Change = fn(&Path);
        let renamed: Change = |root| fs::rename(root.join("a"), root.join("a2")).unwrap();
        let replaced: Change = |root| {
            fs::rename(root.join("a"), root.join("a2")).unwrap();
            fs::create_dir(root.join("a")).unwrap();
        };
        let cases: [(&str, &[&str], &str, Change); 3] = [
            ("pai renomeado", &["a/x/f.md", "a/y/g.md"], "a", renamed),
            (
                "avô renomeado (o reusado é a/x)",
                &["a/x/z/f.md", "a/x/w/g.md"],
                "a/x",
                renamed,
            ),
            (
                "pai trocado por outra pasta",
                &["a/x/f.md", "a/y/g.md"],
                "a",
                replaced,
            ),
        ];
        let mut errors = Vec::new();
        for (name, files, when, change) in cases {
            let tmp = TempDir::new();
            for file in files {
                write(tmp.path(), file, b"x");
            }
            let root = tmp.path().to_path_buf();
            let _hook = Hook::on(move |listed| {
                if listed == when {
                    change(&root);
                }
            });
            match scan_class(Class::Vault, tmp.path()) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                other => errors.push(format!("{name}: {other:?}")),
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// Uma pasta vista na listagem vira arquivo ou link antes de ser aberta: o scan aborta. Pulá-la
    /// publicaria, nesta rodada, um snapshot sem a subárvore, sem erro nem `skipped` (P-45 (3)). O
    /// teste confere só o erro do scan.
    #[cfg(unix)]
    #[test]
    fn a_pending_folder_that_turns_into_a_file_or_a_link_aborts_the_scan() {
        type Change = fn(&Path, &Path);
        let into_file: Change = |root, _| {
            fs::rename(root.join("a"), root.join("a2")).unwrap();
            fs::write(root.join("a"), b"x").unwrap();
        };
        let into_link: Change = |root, outside| {
            fs::rename(root.join("a"), root.join("a2")).unwrap();
            std::os::unix::fs::symlink(outside, root.join("a")).unwrap();
        };
        let mut errors = Vec::new();
        for (name, change) in [("arquivo", into_file), ("link", into_link)] {
            let tmp = TempDir::new();
            let outside = TempDir::new();
            write(outside.path(), "f.md", b"fora");
            write(tmp.path(), "a/f.md", b"x");
            let (root, target) = (tmp.path().to_path_buf(), outside.path().to_path_buf());
            let _hook = Hook::on(move |listed| {
                if listed.is_empty() {
                    change(&root, &target);
                }
            });
            match scan_class(Class::Vault, tmp.path()) {
                Err(e) if e.kind() == io::ErrorKind::NotADirectory => {}
                other => errors.push(format!("{name}: {other:?}")),
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// LIMITE conhecido, fixado como caracterização: um ancestral NÃO imediato trocado por link para a
    /// mesma pasta passa pela conferência (o `statat` segue link em componente intermediário; só o
    /// último é `NOFOLLOW`), e o scan termina com o que listou pelos descritores originais. A
    /// leitura do arquivo (`read_beneath`, `NOFOLLOW`) é quem o manda para `skipped`. Se a conferência
    /// um dia pegar este caso (`openat2` com `RESOLVE_NO_SYMLINKS`), este teste passa a falhar de
    /// propósito e vira o teste da melhoria.
    #[cfg(unix)]
    #[test]
    fn a_non_adjacent_ancestor_swapped_for_a_link_to_itself_is_a_known_limit() {
        let tmp = TempDir::new();
        for file in ["a/x/z/f.md", "a/x/w/g.md"] {
            write(tmp.path(), file, b"x");
        }
        let root = tmp.path().to_path_buf();
        let _hook = Hook::on(move |listed| {
            if listed == "a/x" {
                fs::rename(root.join("a"), root.join("a2")).unwrap();
                std::os::unix::fs::symlink(root.join("a2"), root.join("a")).unwrap();
            }
        });
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), ["a/x/w/g.md", "a/x/z/f.md"]);
    }

    /// Controle do teste acima, a mesma árvore sem mudar nada: o scan lista tudo. Caracterização.
    #[cfg(unix)]
    #[test]
    fn the_same_tree_without_a_change_is_scanned_whole() {
        let tmp = TempDir::new();
        for file in ["a/x/f.md", "a/y/g.md", "a/x/z/h.md"] {
            write(tmp.path(), file, b"x");
        }
        let _hook = Hook::on(|_| {});
        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), ["a/x/f.md", "a/x/z/h.md", "a/y/g.md"]);
        assert!(scan.skipped.is_empty(), "{:?}", scan.skipped);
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

    /// P-45 (3), caracterização: o nome inválido está na PASTA, não no arquivo. Cada arquivo de
    /// dentro é pulado com o motivo que o caminho inteiro dava (`validate_path`), inclusive quando
    /// a pasta e o arquivo falham em fases diferentes (vence a de menor número: proibido antes de
    /// NFC).
    #[test]
    fn a_file_under_a_folder_the_manifest_refuses_is_skipped_with_the_whole_path_reason() {
        let tmp = TempDir::new();
        write(tmp.path(), "ok/ok.md", b"1");
        write(tmp.path(), "CON/ok.md", b"2");
        write(tmp.path(), "a./b.md", b"3");
        write(tmp.path(), "cafe\u{301}/ok.md", b"4");
        write(tmp.path(), "dir:x/ok.md", b"5");
        write(tmp.path(), "e\u{301}/a:b", b"6");
        write(tmp.path(), "x/CON/y/z/ok.md", b"7");

        let scan = scan_class(Class::Vault, tmp.path()).unwrap();
        assert_eq!(paths(&scan), ["ok/ok.md"]);
        let mut got = reasons(&scan);
        got.sort_unstable();
        let mut expected = vec![
            ("CON/ok.md", "reserved name"),
            ("a./b.md", "component ends with dot or space"),
            ("cafe\u{301}/ok.md", "not in Unicode NFC"),
            ("dir:x/ok.md", "forbidden character"),
            ("e\u{301}/a:b", "forbidden character"),
            ("x/CON/y/z/ok.md", "reserved name"),
        ];
        expected.sort_unstable();
        assert_eq!(got, expected);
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
