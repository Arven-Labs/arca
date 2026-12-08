//! Investigação do P-45 (3), a outra metade: `list_kept` e `list_conflict_losers` ficam
//! **calados** diante de uma pasta funda? (o PENDING dizia "abortam".)
//!
//! O que foi lido para montar o cenário (nada aqui é escrito de memória):
//! - `kept.rs` e `losers.rs`, função `collect`: `if depth > MAX_DEPTH { return Ok(()) }` (com
//!   `MAX_DEPTH = 64`, `losers.rs`) devolve `Ok` sem registrar nada; a raiz é `depth = 0`, então a
//!   pasta com 64 pastas entre a raiz e o arquivo ainda é lida e a de 65 não é.
//! - `Engine::save_conflict_losers` (`engine.rs`): grava a cópia em
//!   `dir/<classe>/<path>.conflito-<dispositivo>-<16 hex>` com as pastas do `path` do conflito,
//!   ou seja, **na profundidade do arquivo**, e o `path` do manifest aceita até 4096 bytes
//!   (`MAX_PATH_BYTES`), então 70 níveis cabem. Aqui o `Conflict` é montado à mão (os campos são
//!   públicos; é a entrada do `save_conflict_losers`) e é o `save_conflict_losers` de verdade que
//!   grava o arquivo.
//! - `keep` (`journal.rs`): quando a recuperação não devolve um original, o renomeia para
//!   `.arca-kept-<16 hex do sha256>` **na pasta do destino**, também na profundidade do arquivo.
//!   Quem o cria é `Engine::recover` (público). O que a API pública não oferece é matar um `apply`
//!   no meio: o diário (`<raiz>/.arca-apply-journal`, JSON, `0600`, formato lido em `journal.rs`:
//!   `Journal` e `Entry`) e o original de lado (`.arca-old-<n>`, `apply.rs`) são escritos à mão
//!   aqui, igual ao estado que uma queda deixa, e a pessoa "editou" o destino (conteúdo que não é
//!   nem o `from` nem o `to` do diário), que é o caso do teste `recover_reports_what_it_would_not_touch`
//!   de `engine.rs`. **Limite:** a queda é simulada; o nome e o lugar do `.arca-kept-*` são os do
//!   código de produção.
//!
//! É teste de **caracterização** (o código já existe e este PR ainda não o muda): cada teste
//! afirma primeiro a premissa (a cópia existe em disco, naquela profundidade, e foi criada pelo
//! `save_conflict_losers` ou pelo `recover`) e depois o que a listagem devolve **hoje**. Por isso
//! passa de primeira: não há rodada vermelha por asserção. Os dois primeiros testes **continuam
//! valendo** depois da correção: `list_kept` e `list_conflict_losers` não mudaram (decisão do
//! dono: o silêncio vira visível por um método novo e separado, `list_kept_too_deep` e
//! `list_conflict_losers_too_deep`, que devolvem a pasta de profundidade 65 de cada árvore cortada).
//! Os dois testes seguintes (`*_too_deep_*`) são do método novo e têm rodada vermelha.
//!
//! Sem `chdir`: o caminho absoluto de 70 níveis de 1 byte cabe folgado no limite do sistema, então
//! os dois testes podem rodar em paralelo.
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, EngineError, Roots, SavedLosers};
use arca_core::manifest::{Class, FileEntry, Hash32};
use arca_core::merge::{Conflict, ConflictKind};
use arca_core::store::BlobStore;
use arca_core::{seal, EpochKeys, ObjectKind, VaultKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Pasta única em `temp_dir()`, removida no `Drop` (o `testutil` do crate não é visível aqui).
struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("arca-it-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Tmp(path)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Profundidades: o último nível lido (64), o primeiro que o `collect` corta (65) e um bem acima
/// (70, o caso do PENDING).
const DEPTHS: [usize; 3] = [64, 65, 70];

/// `d` pastas `d/d/d/...` e o arquivo `name` dentro da última.
fn deep_rel(depth: usize, name: &str) -> String {
    format!("{}{name}", "d/".repeat(depth))
}

fn sha(data: &[u8]) -> Hash32 {
    Hash32(Sha256::digest(data).into())
}

fn short_hex(data: &[u8]) -> String {
    sha(data).to_string()[..16].to_string()
}

fn engine(base: &Path) -> (Engine<DiskStore>, DiskStore) {
    let store = DiskStore::open(base.join("store")).unwrap();
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    (Engine::new(store.clone(), keys, "pc").unwrap(), store)
}

/// O perdedor de um conflito, com o blob já no armazenamento (é o que `merge` deixa para o
/// `save_conflict_losers` buscar).
async fn conflict(store: &DiskStore, path: &str, data: &[u8]) -> Conflict {
    conflict_of(Class::Config, store, path, data).await
}

async fn conflict_of(class: Class, store: &DiskStore, path: &str, data: &[u8]) -> Conflict {
    let sealed = seal(
        &EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1),
        ObjectKind::Blob,
        data,
    )
    .unwrap();
    store.put(&sealed.id, &sealed.bytes).await.unwrap();
    Conflict {
        class,
        path: path.to_string(),
        kind: ConflictKind::BothEdited,
        loser: Some(FileEntry {
            path: path.to_string(),
            class,
            blob: Hash32(sealed.id.hash),
            size: data.len() as u64,
            sha256: sha(data),
        }),
        loser_device: "pa".to_string(),
        copy_path: None,
    }
}

/// Número de pastas entre `base` e o arquivo `file`.
fn folders_below(base: &Path, file: &Path) -> usize {
    file.strip_prefix(base)
        .unwrap()
        .parent()
        .unwrap()
        .components()
        .count()
}

#[tokio::test]
async fn losers_deeper_than_the_depth_cap_are_not_listed_and_nothing_says_so() {
    let mut wrong: Vec<String> = Vec::new();
    for depth in DEPTHS {
        // uma pasta nova por volta: nada herdado da anterior
        let tmp = Tmp::new();
        let (eng, store) = engine(&tmp.0);
        let live = tmp.0.join("config-vivo");
        fs::create_dir_all(&live).unwrap();
        let roots = Roots {
            vault: None,
            config: Some(live),
            secret: None,
        };
        let dir = tmp.0.join("conflitos");

        let deep_path = deep_rel(depth, "f.toml");
        let (deep_data, top_data) = (b"perdedor fundo".as_slice(), b"perdedor raso".as_slice());
        let conflicts = [
            conflict(&store, "top.toml", top_data).await,
            conflict(&store, &deep_path, deep_data).await,
        ];
        // premissa 1: o produto gravou as duas
        assert_eq!(
            eng.save_conflict_losers(&conflicts, &dir, &roots).await,
            Ok(SavedLosers {
                saved: 2,
                already: 0
            }),
            "depth {depth}"
        );
        // premissa 2: a cópia funda está em disco, nesta profundidade, com o texto do perdedor
        let deep_file = dir.join("config").join(format!(
            "{}.conflito-pa-{}",
            deep_path,
            short_hex(deep_data)
        ));
        assert_eq!(
            fs::read(&deep_file).unwrap(),
            deep_data,
            "depth {depth}: a cópia funda não está em disco"
        );
        assert_eq!(
            folders_below(&dir.join("config"), &deep_file),
            depth,
            "depth {depth}"
        );

        // o que a listagem devolve hoje: a rasa sempre; a funda só até 64
        let mut listed: Vec<String> = eng
            .list_conflict_losers(&dir, &roots)
            .await
            .unwrap()
            .into_iter()
            .map(|c| c.path)
            .collect();
        listed.sort();
        let mut expected = vec!["top.toml".to_string()];
        if depth <= 64 {
            expected.push(deep_path);
        }
        expected.sort();
        if listed != expected {
            wrong.push(format!(
                "depth {depth}: listou {listed:?}, esperado {expected:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Diário `open` de um `apply` que ia trocar `entries` (`(caminho, de, para)`), como a queda o
/// deixa: JSON em `<raiz>/.arca-apply-journal`, `0600`.
fn write_journal(root: &Path, entries: &[(&str, &[u8], &[u8])]) {
    let items: Vec<String> = entries
        .iter()
        .enumerate()
        .map(|(n, (path, from, to))| {
            format!(
                r#"{{"n":{n},"kind":"update","path":"{path}","from_sha":"{}","to_sha":"{}"}}"#,
                sha(from),
                sha(to)
            )
        })
        .collect();
    let json = format!(
        r#"{{"version":1,"phase":"open","entries":[{}]}}"#,
        items.join(",")
    );
    let file = root.join(".arca-apply-journal");
    fs::write(&file, json).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A pessoa mexeu no destino depois da queda; o original (`from`) ficou de lado em
/// `.arca-old-<n>`.
fn leave_interrupted(root: &Path, rel: &str, n: usize, from: &[u8]) {
    let dest = root.join(rel);
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(dest.parent().unwrap().join(format!(".arca-old-{n}")), from).unwrap();
    fs::write(&dest, b"da pessoa").unwrap();
}

#[tokio::test]
async fn kept_originals_deeper_than_the_depth_cap_are_not_listed_and_nothing_says_so() {
    let mut wrong: Vec<String> = Vec::new();
    for depth in DEPTHS {
        let tmp = Tmp::new();
        let (eng, _store) = engine(&tmp.0);
        let root = tmp.0.join("vault");
        fs::create_dir_all(&root).unwrap();
        let roots = Roots {
            vault: Some(root.clone()),
            config: None,
            secret: None,
        };

        let rel_deep = deep_rel(depth, "f.md");
        let (deep_from, top_from) = (b"original fundo".as_slice(), b"original raso".as_slice());
        leave_interrupted(&root, "top.md", 0, top_from);
        leave_interrupted(&root, &rel_deep, 1, deep_from);
        write_journal(
            &root,
            &[
                ("top.md", top_from, b"novo raso".as_slice()),
                (rel_deep.as_str(), deep_from, b"novo fundo".as_slice()),
            ],
        );

        // premissa 1: o produto devolveu os dois à pessoa (`kept`) e renomeou cada um para
        // `.arca-kept-<hash>` na pasta do destino, na profundidade do arquivo
        let top_kept = root.join(format!(".arca-kept-{}", short_hex(top_from)));
        let deep_kept = root
            .join(&rel_deep)
            .parent()
            .unwrap()
            .join(format!(".arca-kept-{}", short_hex(deep_from)));
        let recovered = eng.recover(&roots).await.unwrap();
        let mut kept = recovered.kept.clone();
        kept.sort();
        let mut expected_kept = vec![top_kept.clone(), deep_kept.clone()];
        expected_kept.sort();
        assert_eq!(
            (recovered.rolled_back, recovered.completed, kept),
            (2, 0, expected_kept),
            "depth {depth}"
        );
        // premissa 2: o arquivo guardado está em disco, com o original, nesta profundidade
        assert_eq!(
            fs::read(&deep_kept).unwrap(),
            deep_from,
            "depth {depth}: o .arca-kept fundo não está em disco"
        );
        assert_eq!(folders_below(&root, &deep_kept), depth, "depth {depth}");

        // o que a listagem devolve hoje: o raso sempre; o fundo só até 64
        let listed: Vec<PathBuf> = eng
            .list_kept(&roots)
            .await
            .unwrap()
            .into_iter()
            .map(|k| k.file)
            .collect();
        let mut expected = vec![top_kept];
        if depth <= 64 {
            expected.push(deep_kept);
        }
        expected.sort();
        if listed != expected {
            wrong.push(format!(
                "depth {depth}: listou {listed:?}, esperado {expected:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// ---------- as pastas onde a descida parou (`list_kept_too_deep`, `list_conflict_losers_too_deep`) ----------
//
// Os métodos novos não listam arquivos: devolvem a pasta de profundidade 65 (a primeira que a
// listagem não lê) de cada árvore que passa do corte, para a pessoa saber que há o que olhar fora
// do alcance da listagem. Não descem além dela.

/// Cadeias `nome/nome/...`: `(nome, quantas pastas)`.
type Chains = &'static [(&'static str, usize)];

/// (rótulo, cadeias na 1ª raiz, cadeias na 2ª raiz, cortes esperados na 1ª, cortes esperados na
/// 2ª). A 1ª raiz é `vault` (kept) ou `config` (losers); a 2ª é `secret` nos dois. O corte
/// esperado é sempre a cadeia de 65 pastas. Em cada raiz há também um arquivo raso (`top`), que
/// nunca pode aparecer.
type Case = (&'static str, Chains, Chains, Chains, Chains);

const CASES: &[Case] = &[
    ("64 níveis: lido, nada cortado", &[("d", 64)], &[], &[], &[]),
    ("65 níveis", &[("d", 65)], &[], &[("d", 65)], &[]),
    (
        "70 níveis: corta no 65",
        &[("d", 70)],
        &[],
        &[("d", 65)],
        &[],
    ),
    (
        "duas pastas cortadas na mesma raiz, uma de 64 que não conta",
        &[("x", 65), ("y", 70), ("z", 64)],
        &[],
        &[("x", 65), ("y", 65)],
        &[],
    ),
    (
        "uma pasta cortada em cada classe",
        &[("d", 65)],
        &[("e", 70)],
        &[("d", 65)],
        &[("e", 65)],
    ),
    (
        "só a classe secret corta",
        &[("d", 64)],
        &[("e", 65)],
        &[],
        &[("e", 65)],
    ),
];

/// Cadeia só de pastas vazias, criada na 1ª raiz de todo caso. Nome que nenhum caso usa. Este
/// guarda ("pasta de corte vazia não conta") passa também sobre o esqueleto: só uma mutação (tirar
/// o filtro de `cut_folders`) o prova.
const EMPTY: (&str, usize) = ("w", 65);

fn chain(name: &str, depth: usize) -> String {
    [name].repeat(depth).join("/")
}

/// Deixa, em `root`, um `apply` interrompido que ia trocar `top.md` e cada `rels`, e a pessoa
/// mexeu em todos os destinos. Devolve onde a recuperação vai guardar cada original
/// (`.arca-kept-<hash>`, na pasta do destino) e o conteúdo dele.
fn interrupt(root: &Path, rels: &[String]) -> Vec<(PathBuf, Vec<u8>)> {
    let items: Vec<(&str, Vec<u8>)> = std::iter::once("top.md")
        .chain(rels.iter().map(String::as_str))
        .map(|rel| (rel, format!("original de {rel}").into_bytes()))
        .collect();
    for (n, (rel, from)) in items.iter().enumerate() {
        leave_interrupted(root, rel, n, from);
    }
    let journal: Vec<(&str, &[u8], &[u8])> = items
        .iter()
        .map(|(rel, from)| (*rel, from.as_slice(), b"novo".as_slice()))
        .collect();
    write_journal(root, &journal);
    items
        .iter()
        .map(|(rel, from)| {
            let kept = root
                .join(rel)
                .parent()
                .unwrap()
                .join(format!(".arca-kept-{}", short_hex(from)));
            (kept, from.clone())
        })
        .collect()
}

#[tokio::test]
async fn list_kept_too_deep_returns_the_folder_where_the_listing_stopped() {
    let mut wrong: Vec<String> = Vec::new();
    for (label, first, second, cut_first, cut_second) in CASES {
        // uma pasta nova por volta: nada herdado da anterior
        let tmp = Tmp::new();
        let (eng, _store) = engine(&tmp.0);
        let (vault, secret) = (tmp.0.join("vault"), tmp.0.join("secret"));
        fs::create_dir_all(&vault).unwrap();
        fs::create_dir_all(&secret).unwrap();
        let roots = Roots {
            vault: Some(vault.clone()),
            config: None,
            secret: Some(secret.clone()),
        };

        let mut planted = Vec::new();
        for (root, chains) in [(&vault, first), (&secret, second)] {
            let rels: Vec<String> = chains
                .iter()
                .map(|(name, depth)| format!("{}/f.md", chain(name, *depth)))
                .collect();
            planted.extend(interrupt(root, &rels));
        }
        // premissa: o produto guardou todos os originais, cada um onde o diário mandava
        let recovered = eng.recover(&roots).await.unwrap();
        let mut kept = recovered.kept;
        let mut expected_kept: Vec<PathBuf> = planted.iter().map(|(p, _)| p.clone()).collect();
        kept.sort();
        expected_kept.sort();
        assert_eq!(kept, expected_kept, "{label}");
        for (file, content) in &planted {
            assert_eq!(&fs::read(file).unwrap(), content, "{label}: {file:?}");
        }

        // uma árvore de 65 pastas vazias na 1ª raiz: a pasta do corte não tem nada dentro, então
        // não pode aparecer (senão o aviso nunca sumiria)
        fs::create_dir_all(vault.join(chain(EMPTY.0, EMPTY.1))).unwrap();

        // sem ordenar aqui: a ordem estável é do método, e o `expected` já vem ordenado
        let cut = eng.list_kept_too_deep(&roots).await.unwrap();
        let mut expected: Vec<PathBuf> = cut_first
            .iter()
            .map(|(name, depth)| vault.join(chain(name, *depth)))
            .chain(
                cut_second
                    .iter()
                    .map(|(name, depth)| secret.join(chain(name, *depth))),
            )
            .collect();
        expected.sort();
        if cut != expected {
            wrong.push(format!("{label}: devolveu {cut:?}, esperado {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn list_conflict_losers_too_deep_returns_the_folder_where_the_listing_stopped() {
    let mut wrong: Vec<String> = Vec::new();
    for (label, first, second, cut_first, cut_second) in CASES {
        let tmp = Tmp::new();
        let (eng, store) = engine(&tmp.0);
        let (live_config, live_secret) = (tmp.0.join("config-vivo"), tmp.0.join("secret-vivo"));
        fs::create_dir_all(&live_config).unwrap();
        fs::create_dir_all(&live_secret).unwrap();
        let roots = Roots {
            vault: None,
            config: Some(live_config),
            secret: Some(live_secret),
        };
        let dir = tmp.0.join("conflitos");

        let mut conflicts = Vec::new();
        let mut planted = Vec::new();
        for (class, class_dir, chains) in [
            (Class::Config, "config", first),
            (Class::Secret, "secret", second),
        ] {
            let mut paths = vec!["top.toml".to_string()];
            paths.extend(
                chains
                    .iter()
                    .map(|(name, depth)| format!("{}/f.toml", chain(name, *depth))),
            );
            for path in paths {
                let data = format!("perdedor de {path}").into_bytes();
                let file = dir
                    .join(class_dir)
                    .join(format!("{path}.conflito-pa-{}", short_hex(&data)));
                conflicts.push(conflict_of(class, &store, &path, &data).await);
                planted.push((file, data));
            }
        }
        // premissa: o produto gravou todas as cópias, cada uma na profundidade do seu `path`
        assert_eq!(
            eng.save_conflict_losers(&conflicts, &dir, &roots).await,
            Ok(SavedLosers {
                saved: conflicts.len(),
                already: 0
            }),
            "{label}"
        );
        for (file, content) in &planted {
            assert_eq!(&fs::read(file).unwrap(), content, "{label}: {file:?}");
        }

        // uma árvore de 65 pastas vazias em `config`: a pasta do corte não tem nada dentro, então
        // não pode aparecer (senão o aviso nunca sumiria)
        fs::create_dir_all(dir.join("config").join(chain(EMPTY.0, EMPTY.1))).unwrap();

        // sem ordenar aqui: a ordem estável é do método, e o `expected` já vem ordenado
        let cut = eng
            .list_conflict_losers_too_deep(&dir, &roots)
            .await
            .unwrap();
        let mut expected: Vec<PathBuf> = cut_first
            .iter()
            .map(|(name, depth)| dir.join("config").join(chain(name, *depth)))
            .chain(
                cut_second
                    .iter()
                    .map(|(name, depth)| dir.join("secret").join(chain(name, *depth))),
            )
            .collect();
        expected.sort();
        if cut != expected {
            wrong.push(format!("{label}: devolveu {cut:?}, esperado {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// ---------- bordas dos métodos novos ----------

/// Deixa `.arca-kept-*` em `rels` (e em `top.md`), sob `root`, pelo `Engine::recover` de verdade, e
/// confere que ficaram em disco com o conteúdo.
async fn keep_under(eng: &Engine<DiskStore>, root: &Path, rels: &[String]) {
    let planted = interrupt(root, rels);
    let only_root = Roots {
        vault: Some(root.to_path_buf()),
        config: None,
        secret: None,
    };
    let recovered = eng.recover(&only_root).await.unwrap();
    assert_eq!(recovered.kept.len(), planted.len());
    for (file, content) in &planted {
        assert_eq!(&fs::read(file).unwrap(), content, "{file:?}");
    }
}

/// Grava, com o `save_conflict_losers` de verdade, uma cópia (classe `config`) por `paths`, e
/// confere que ficaram em disco com o conteúdo.
async fn save_under(
    eng: &Engine<DiskStore>,
    store: &DiskStore,
    dir: &Path,
    roots: &Roots,
    paths: &[String],
) {
    let mut conflicts = Vec::new();
    for path in paths {
        let data = format!("perdedor de {path}").into_bytes();
        conflicts.push((conflict(store, path, &data).await, data));
    }
    let list: Vec<Conflict> = conflicts.iter().map(|(c, _)| c.clone()).collect();
    assert_eq!(
        eng.save_conflict_losers(&list, dir, roots).await,
        Ok(SavedLosers {
            saved: paths.len(),
            already: 0
        })
    );
    for (c, data) in &conflicts {
        let file = dir
            .join("config")
            .join(format!("{}.conflito-pa-{}", c.path, short_hex(data)));
        assert_eq!(&fs::read(&file).unwrap(), data, "{file:?}");
    }
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Falha fechada de propósito: `cut_folders` lê a pasta de profundidade 65, que a listagem
/// existente nunca lê, e um erro de E/S nela devolve `Err` para o método inteiro, **mesmo com um
/// corte válido ao lado** (o que cai sempre nisso é quem tem uma pasta de corte ilegível; sai
/// dando permissão a ela, movendo ou apagando por fora). Caracteriza o que o código já faz; passa
/// de primeira. Como root a permissão não vale e o teste não prova nada (mesmo critério de
/// `an_io_error_on_one_item_does_not_abort_the_batch`, em `losers.rs`).
#[tokio::test]
async fn an_unreadable_cut_folder_fails_the_whole_listing_closed() {
    let tmp = Tmp::new();
    let (eng, store) = engine(&tmp.0);

    let vault = tmp.0.join("vault");
    fs::create_dir_all(&vault).unwrap();
    keep_under(&eng, &vault, &[format!("{}/f.md", chain("d", 65))]).await;
    let locked_kept = vault.join(chain("e", 65));
    fs::create_dir_all(&locked_kept).unwrap();

    let live = tmp.0.join("config-vivo");
    fs::create_dir_all(&live).unwrap();
    let dir = tmp.0.join("conflitos");
    let losers_roots = Roots {
        vault: None,
        config: Some(live),
        secret: None,
    };
    save_under(
        &eng,
        &store,
        &dir,
        &losers_roots,
        &[format!("{}/f.toml", chain("d", 65))],
    )
    .await;
    let locked_loser = dir.join("config").join(chain("e", 65));
    fs::create_dir_all(&locked_loser).unwrap();

    set_mode(&locked_kept, 0o000);
    set_mode(&locked_loser, 0o000);
    if fs::read_dir(&locked_kept).is_ok() {
        // rodando como root: a permissão não barra a leitura
        set_mode(&locked_kept, 0o700);
        set_mode(&locked_loser, 0o700);
        return;
    }
    let kept_roots = Roots {
        vault: Some(vault),
        config: None,
        secret: None,
    };
    let kept = eng.list_kept_too_deep(&kept_roots).await;
    let losers = eng.list_conflict_losers_too_deep(&dir, &losers_roots).await;
    set_mode(&locked_kept, 0o700);
    set_mode(&locked_loser, 0o700);
    let denied = Err(EngineError::Io(std::io::ErrorKind::PermissionDenied));
    assert_eq!(kept, denied);
    assert_eq!(losers, denied);
}

/// Link nunca é seguido (`a -> .` e um link para a pasta funda reabririam a árvore por dentro do
/// link e achariam um corte que não existe), e uma cadeia de pastas **vazias** mais funda que o
/// corte aparece (limite escrito no doc de `cut_folders`: a pasta de corte tem algo dentro, a
/// próxima pasta, e não se desce para ver que é só pasta vazia). Caracteriza o que o código já
/// faz; passa de primeira.
#[tokio::test]
async fn too_deep_does_not_follow_links_and_reports_a_chain_of_empty_folders_past_the_cut() {
    use std::os::unix::fs::symlink;
    let tmp = Tmp::new();
    let (eng, store) = engine(&tmp.0);

    let vault = tmp.0.join("vault");
    fs::create_dir_all(&vault).unwrap();
    keep_under(&eng, &vault, &[format!("{}/f.md", chain("d", 70))]).await;
    symlink(".", vault.join("a")).unwrap();
    symlink("d", vault.join("lnk")).unwrap();
    fs::create_dir_all(vault.join(chain("z", 70))).unwrap();
    // premissa: os links existem e, seguidos, abririam árvore com conteúdo
    assert!(fs::symlink_metadata(vault.join("a"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(fs::metadata(vault.join("lnk/d")).unwrap().is_dir());
    let kept_roots = Roots {
        vault: Some(vault.clone()),
        config: None,
        secret: None,
    };
    assert_eq!(
        eng.list_kept_too_deep(&kept_roots).await,
        Ok(vec![vault.join(chain("d", 65)), vault.join(chain("z", 65))])
    );

    let live = tmp.0.join("config-vivo");
    fs::create_dir_all(&live).unwrap();
    let dir = tmp.0.join("conflitos");
    let losers_roots = Roots {
        vault: None,
        config: Some(live),
        secret: None,
    };
    save_under(
        &eng,
        &store,
        &dir,
        &losers_roots,
        &[format!("{}/f.toml", chain("d", 70))],
    )
    .await;
    let class_dir = dir.join("config");
    symlink(".", class_dir.join("a")).unwrap();
    symlink("d", class_dir.join("lnk")).unwrap();
    fs::create_dir_all(class_dir.join(chain("z", 70))).unwrap();
    assert!(fs::metadata(class_dir.join("lnk/d")).unwrap().is_dir());
    assert_eq!(
        eng.list_conflict_losers_too_deep(&dir, &losers_roots).await,
        Ok(vec![
            class_dir.join(chain("d", 65)),
            class_dir.join(chain("z", 65))
        ])
    );
}

/// Duas classes apontando para a mesma pasta (o `Roots` não as recusa em `list_kept`): a pasta de
/// corte aparece uma vez, não uma por classe. O `recover` roda com uma raiz só (o caso de duas
/// pastas iguais no `recover` é coberto em `engine.rs`, P-46 a).
#[tokio::test]
async fn the_same_root_twice_lists_each_cut_folder_once() {
    let tmp = Tmp::new();
    let (eng, _store) = engine(&tmp.0);
    let vault = tmp.0.join("vault");
    fs::create_dir_all(&vault).unwrap();
    keep_under(&eng, &vault, &[format!("{}/f.md", chain("d", 65))]).await;
    let roots = Roots {
        vault: Some(vault.clone()),
        config: Some(vault.clone()),
        secret: None,
    };
    assert_eq!(
        eng.list_kept_too_deep(&roots).await,
        Ok(vec![vault.join(chain("d", 65))])
    );
}
