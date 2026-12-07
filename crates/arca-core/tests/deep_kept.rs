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
//! passa de primeira: não há rodada vermelha por asserção. Quando a correção decidir o que a
//! listagem faz acima de 64, este arquivo muda junto.
//!
//! Sem `chdir`: o caminho absoluto de 70 níveis de 1 byte cabe folgado no limite do sistema, então
//! os dois testes podem rodar em paralelo.
#![cfg(target_os = "linux")]

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, Roots, SavedLosers};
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
    let sealed = seal(
        &EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1),
        ObjectKind::Blob,
        data,
    )
    .unwrap();
    store.put(&sealed.id, &sealed.bytes).await.unwrap();
    Conflict {
        class: Class::Config,
        path: path.to_string(),
        kind: ConflictKind::BothEdited,
        loser: Some(FileEntry {
            path: path.to_string(),
            class: Class::Config,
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
