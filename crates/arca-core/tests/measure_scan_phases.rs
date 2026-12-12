//! MEDIÇÃO DESCARTÁVEL, NÃO MESCLAR (P-45 item 3: de onde vem o custo que sobra no scan).
//!
//! Hipótese a testar (do PENDING, não medida): o que sobra do custo do scan em árvore funda e
//! larga (~0,5 ms por arquivo, L4 = 1.500 níveis + 40 mil folhas com 1 arquivo) é `validate_path`
//! sobre um caminho relativo de ~3 KB. PREVISÃO (hipótese): `validate_path` sozinho >= 50% do
//! `scan_class` inteiro. Outros candidatos medidos à parte: a alocação do caminho (`join`, aqui
//! um `clone` do mesmo tamanho) e o `sort_by` final (aqui sobre os mesmos caminhos embaralhados).
//!
//! O `scan_class` inteiro roda na `main` atual, ou seja, COM a conferência do ancestral do #436
//! (`is_still_at`, já medida à parte: L4 19,71 -> 29,11 s no #444 e #445). Cada fase é medida
//! separadamente, sobre os caminhos que o próprio scan devolveu; a soma das fases não precisa
//! bater com o total (o total tem também `openat`, `getdents` e `statat`).
//!
//! Condição: build de teste (debug), Linux, runner compartilhado, 1 medição por caso. O teste
//! termina com `panic!` carregando a tabela (o `cargo test` captura a saída de um teste verde).
#![cfg(target_os = "linux")]

use arca_core::manifest::{validate_path, Class};
use arca_core::scan::scan_class;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Case {
    name: &'static str,
    chain: usize,
    leaves: usize,
}

fn temp_root() -> PathBuf {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).unwrap();
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("arca-measure-phases-{hex}"));
    fs::create_dir_all(&path).unwrap();
    path
}

/// Cadeia de pastas `a/a/a/...` e, no fim, `leaves` pastas hex com 1 arquivo `f` cada. A árvore
/// é montada por `chdir` e nomes relativos (um `create_dir_all` do caminho inteiro estouraria).
fn build(root: &Path, case: &Case) {
    std::env::set_current_dir(root).unwrap();
    for _ in 0..case.chain {
        fs::create_dir("a").unwrap();
        std::env::set_current_dir("a").unwrap();
    }
    for i in 0..case.leaves {
        let name = format!("{i:x}");
        fs::create_dir(&name).unwrap();
        fs::write(Path::new(&name).join("f"), b"1").unwrap();
    }
    std::env::set_current_dir(root).unwrap();
}

/// Embaralha por um gerador congruencial fixo (o scan devolve na ordem da listagem, não ordenado).
fn shuffled(mut paths: Vec<String>) -> Vec<String> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for i in (1..paths.len()).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let j = (state >> 33) as usize % (i + 1);
        paths.swap(i, j);
    }
    paths
}

#[test]
fn measure_scan_phases() {
    let cases = [
        Case {
            name: "L1 fundo 1500 + 5k folhas",
            chain: 1500,
            leaves: 5_000,
        },
        Case {
            name: "L2 fundo 1500 + 10k folhas",
            chain: 1500,
            leaves: 10_000,
        },
        Case {
            name: "L3 fundo 1500 + 20k folhas",
            chain: 1500,
            leaves: 20_000,
        },
        Case {
            name: "L4 fundo 1500 + 40k folhas",
            chain: 1500,
            leaves: 40_000,
        },
    ];

    let mut out = String::new();
    writeln!(
        out,
        "### Fases do custo do scan na main 4430cd8 (com #436), debug, Linux, runner compartilhado, 1 medição por caso\n"
    )
    .unwrap();
    writeln!(
        out,
        "| caso | candidates | skipped | rel médio (B) | scan_class inteiro (s) | validate_path x N (s) | clone x N (s) | sort_by x N (s) | validate / scan |"
    )
    .unwrap();
    writeln!(out, "|---|---|---|---|---|---|---|---|---|").unwrap();

    let mut premise_errors = Vec::new();
    for case in &cases {
        let root = temp_root();
        build(&root, case);

        let started = Instant::now();
        let scan = scan_class(Class::Vault, &root).unwrap();
        let scan_secs = started.elapsed().as_secs_f64();

        if scan.candidates.len() != case.leaves || !scan.skipped.is_empty() {
            premise_errors.push(format!(
                "{}: esperava {} candidates e 0 skipped, veio {} e {}",
                case.name,
                case.leaves,
                scan.candidates.len(),
                scan.skipped.len()
            ));
        }
        let paths: Vec<String> = scan.candidates.iter().map(|c| c.path.clone()).collect();
        let mean_len = paths.iter().map(String::len).sum::<usize>() / paths.len().max(1);

        let started = Instant::now();
        let refused = paths.iter().filter(|p| validate_path(p).is_err()).count();
        let validate_secs = started.elapsed().as_secs_f64();
        if refused != 0 {
            premise_errors.push(format!("{}: validate_path recusou {refused}", case.name));
        }

        let started = Instant::now();
        let cloned: Vec<String> = paths.to_vec();
        let clone_secs = started.elapsed().as_secs_f64();
        assert_eq!(cloned.len(), paths.len());

        let mut to_sort = shuffled(paths);
        let started = Instant::now();
        to_sort.sort();
        let sort_secs = started.elapsed().as_secs_f64();

        writeln!(
            out,
            "| {} | {} | {} | {} | {:.2} | {:.2} | {:.2} | {:.2} | {:.0}% |",
            case.name,
            scan.candidates.len(),
            scan.skipped.len(),
            mean_len,
            scan_secs,
            validate_secs,
            clone_secs,
            sort_secs,
            100.0 * validate_secs / scan_secs
        )
        .unwrap();
    }

    eprintln!("{out}");
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
        writeln!(file, "{out}").unwrap();
    }
    // Falha de propósito: o `cargo test` captura a saída de um teste verde e o summary não chega
    // ao log. Medição descartável, o PR nunca é mesclado.
    panic!("MEDICAO (premissas violadas: {premise_errors:#?})\n{out}");
}
