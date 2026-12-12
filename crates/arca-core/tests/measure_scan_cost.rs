//! MEDIÇÃO DESCARTÁVEL, NÃO MESCLAR (P-45 item 3, I-1, DEPOIS: branch `p45-3-i1-ancestral-que-muda`
//! `d8c339a`, que confere o ancestral reusado por 1 `statat` do caminho relativo).
//!
//! Mesmo teste da #431 (nomes `t{i}`), rodado sobre a branch do I-1 para a comparação com a `main`
//! (#429, sem a conferência). As colunas "openat de componente" e "ns por
//! openat" continuam sendo a CONTA DO ALGORITMO ANTIGO (pastas x profundidade): com o scan novo o
//! número de aberturas é outro (~pastas), então "ns por openat" não vale mais; compare só "scan (s)"
//! e o pico de memória.
//!
//! Um único teste: a árvore é montada com `chdir` e nomes relativos (um `create_dir_all` do caminho
//! inteiro estouraria), e o diretório atual é do processo. Não apaga as árvores: o runner é
//! descartável. O resultado sai em `$GITHUB_STEP_SUMMARY` e em stderr; o teste termina com `panic!`
//! carregando a tabela (o `cargo test` captura a saída de um teste verde).
//!
//! Condição: build de teste (debug), Linux, runner compartilhado, 1 medição por caso.
#![cfg(target_os = "linux")]

use arca_core::manifest::Class;
use arca_core::scan::scan_class;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Se um caso passar disto, os seguintes (maiores) são pulados.
const BUDGET: Duration = Duration::from_secs(60);

struct Case {
    name: &'static str,
    /// Níveis de pasta de 1 byte (`a/a/a/...`) antes do ponto onde ficam os arquivos e as folhas.
    chain: usize,
    /// Arquivos soltos na pasta do fim da cadeia.
    tip_files: usize,
    /// Pastas-folha no fim da cadeia, com nome hex curto e distinto.
    leaves: usize,
    /// Cada folha leva 1 arquivo (senão fica vazia).
    leaf_file: bool,
}

impl Case {
    fn expected_files(&self) -> usize {
        self.tip_files + if self.leaf_file { self.leaves } else { 0 }
    }

    /// Quantos `openat` de componente o scan ANTIGO fazia: cada pasta percorrida a profundidade
    /// `d` custa `d` (a raiz custa 0). Cadeia: 1 + 2 + ... + chain. Folhas: `chain + 1` cada.
    fn component_opens(&self) -> u64 {
        let chain = self.chain as u64;
        chain * (chain + 1) / 2 + self.leaves as u64 * (chain + 1)
    }

    /// Maior caminho relativo de pasta que existe na árvore, em bytes.
    fn longest_folder_rel(&self) -> usize {
        let leaf = if self.leaves == 0 {
            0
        } else {
            1 + format!("{:x}", self.leaves - 1).len()
        };
        (self.chain * 2).saturating_sub(1) + leaf
    }
}

fn temp_root() -> PathBuf {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).unwrap();
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("arca-measure-{hex}"));
    fs::create_dir_all(&path).unwrap();
    path
}

fn build(root: &Path, case: &Case) {
    std::env::set_current_dir(root).unwrap();
    for _ in 0..case.chain {
        fs::create_dir("a").unwrap();
        std::env::set_current_dir("a").unwrap();
    }
    for i in 0..case.tip_files {
        // `t` não é dígito hex: `f0` colidiria com a folha `f0` (índice 240) dos casos M
        fs::write(format!("t{i}"), b"1").unwrap();
    }
    for i in 0..case.leaves {
        let name = format!("{i:x}");
        fs::create_dir(&name).unwrap();
        if case.leaf_file {
            fs::write(Path::new(&name).join("f"), b"1").unwrap();
        }
    }
    std::env::set_current_dir(root).unwrap();
}

/// `VmHWM` (pico de memória residente), em KiB.
fn peak_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Zera o pico (Linux 4.0 ou mais); `false` se não deu.
fn reset_peak() -> bool {
    fs::write("/proc/self/clear_refs", "5").is_ok()
}

#[test]
fn measure_scan_cost() {
    let cases = [
        Case {
            name: "C0 controle: 2000 arquivos soltos",
            chain: 0,
            tip_files: 2000,
            leaves: 0,
            leaf_file: false,
        },
        Case {
            name: "C1 cadeia de 2000 níveis",
            chain: 2000,
            tip_files: 1,
            leaves: 0,
            leaf_file: false,
        },
        Case {
            name: "L1 fundo 1500 + 5k folhas com arquivo",
            chain: 1500,
            tip_files: 0,
            leaves: 5_000,
            leaf_file: true,
        },
        Case {
            name: "L2 fundo 1500 + 10k folhas com arquivo",
            chain: 1500,
            tip_files: 0,
            leaves: 10_000,
            leaf_file: true,
        },
        Case {
            name: "L3 fundo 1500 + 20k folhas com arquivo",
            chain: 1500,
            tip_files: 0,
            leaves: 20_000,
            leaf_file: true,
        },
        Case {
            name: "L4 fundo 1500 + 40k folhas com arquivo",
            chain: 1500,
            tip_files: 0,
            leaves: 40_000,
            leaf_file: true,
        },
        Case {
            name: "M1 fundo 1500 + 20k folhas vazias",
            chain: 1500,
            tip_files: 1,
            leaves: 20_000,
            leaf_file: false,
        },
        Case {
            name: "M2 fundo 1500 + 50k folhas vazias",
            chain: 1500,
            tip_files: 1,
            leaves: 50_000,
            leaf_file: false,
        },
        Case {
            name: "M3 fundo 1500 + 100k folhas vazias",
            chain: 1500,
            tip_files: 1,
            leaves: 100_000,
            leaf_file: false,
        },
    ];

    let mut out = String::new();
    writeln!(
        out,
        "### Custo do scan DEPOIS do I-1 (d8c339a, confere o ancestral por statat), debug, Linux, runner compartilhado, 1 medição por caso\n"
    )
    .unwrap();
    writeln!(
        out,
        "| caso | cadeia | folhas | arquivos | openat de componente (conta do algoritmo antigo) | candidates | skipped | rel de pasta máx (B) | scan (s) | ns por openat (so vale no antigo) | pico acima do início (MiB) | pico zerado |"
    )
    .unwrap();
    writeln!(out, "|---|---|---|---|---|---|---|---|---|---|---|---|").unwrap();

    let mut premise_errors = Vec::new();
    let mut over_budget = false;
    for case in &cases {
        if over_budget {
            writeln!(
                out,
                "| {} | PULADO: um caso anterior passou de 60 s |",
                case.name
            )
            .unwrap();
            continue;
        }
        let root = temp_root();
        build(&root, case);

        let reset = reset_peak();
        let before = peak_kib();
        let started = Instant::now();
        let scan = scan_class(Class::Vault, &root).unwrap();
        let elapsed = started.elapsed();
        let after = peak_kib();

        let opens = case.component_opens();
        let ns_per_open = if opens == 0 {
            0
        } else {
            elapsed.as_nanos() / u128::from(opens)
        };
        let peak_mib = match (before, after) {
            (Some(b), Some(a)) => format!("{:.1}", a.saturating_sub(b) as f64 / 1024.0),
            _ => "?".to_string(),
        };
        if scan.candidates.len() != case.expected_files() || !scan.skipped.is_empty() {
            premise_errors.push(format!(
                "{}: esperava {} candidates e 0 skipped, veio {} e {}",
                case.name,
                case.expected_files(),
                scan.candidates.len(),
                scan.skipped.len()
            ));
        }
        writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {:.2} | {} | {} | {} |",
            case.name,
            case.chain,
            case.leaves,
            case.expected_files(),
            opens,
            scan.candidates.len(),
            scan.skipped.len(),
            case.longest_folder_rel(),
            elapsed.as_secs_f64(),
            ns_per_open,
            peak_mib,
            reset
        )
        .unwrap();
        if elapsed > BUDGET {
            over_budget = true;
        }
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
