//! MEDIÇÃO DESCARTÁVEL, NÃO MESCLAR (P-45 item 3: custo de `Manifest::validate` em caminho fundo).
//!
//! Contexto: o arca#450 tirou o `validate_path` do scan. `Manifest::validate` ainda roda
//! `validate_path_shape` (a mesma varredura do caminho inteiro, sem a fase Cf) por arquivo, e
//! `Engine::load` (que `snapshot`, `merge` e `heads` chamam) abre TODOS os manifests do histórico.
//! PREVISÃO (hipótese, marcada como tal até a rodada): `Manifest::validate` de N caminhos de
//! ~3 KB custa a mesma ordem de `validate_path` x N medido no arca#465 (30,5 s no L4, debug).
//! Segunda hipótese (lida no código, nunca reproduzida): `to_vec` (usado por `seal`) NÃO confere
//! `MAX_MANIFEST_JSON_BYTES`, só `from_slice` confere; um manifest gravável pode ser ilegível.
//!
//! Mede, sobre o mesmo `Manifest` em memória: `validate`, `validate_path` x N (referência; tem a
//! fase Cf a mais), `to_vec` (inclui um `validate`) e `from_slice` do JSON (inclui outro).
//! Condição: o perfil do CI (debug), Linux, runner compartilhado, 1 medição por caso. Termina com
//! `panic!` carregando a tabela (o `cargo test` captura a saída de um teste verde).
use arca_core::manifest::{
    validate_path, Class, FileEntry, Hash32, Manifest, MAX_MANIFEST_JSON_BYTES,
};
use arca_core::FORMAT_VERSION;
use std::fmt::Write as _;
use std::time::Instant;

struct Case {
    name: &'static str,
    chain: usize,
    leaves: usize,
}

fn manifest_of(case: &Case) -> Manifest {
    let prefix = "a/".repeat(case.chain);
    let mut paths: Vec<String> = (0..case.leaves)
        .map(|i| format!("{prefix}{i:x}/f"))
        .collect();
    paths.sort();
    Manifest {
        format_version: FORMAT_VERSION as u16,
        key_epoch: 1,
        base_version: None,
        merged_from: vec![],
        counter: 1,
        device: "medicao".to_string(),
        created_at: 1_793_455_331_000,
        files: paths
            .into_iter()
            .map(|path| FileEntry {
                path,
                class: Class::Vault,
                blob: Hash32([0xAA; 32]),
                size: 1,
                sha256: Hash32([0xBB; 32]),
            })
            .collect(),
    }
}

#[test]
fn manifest_validate_cost_in_a_deep_tree() {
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
        Case {
            name: "R1 raso 1 + 40k folhas",
            chain: 1,
            leaves: 40_000,
        },
    ];
    let mut table = String::new();
    writeln!(
        table,
        "| caso | arquivos | caminho médio (B) | validate (s) | validate_path x N (s) | to_vec (s) | JSON (B) | JSON > teto | from_slice (s) | from_slice resultado |"
    )
    .unwrap();
    writeln!(table, "|---|---|---|---|---|---|---|---|---|---|").unwrap();
    let mut premises = Vec::new();
    for case in &cases {
        let manifest = manifest_of(case);
        let n = manifest.files.len();
        if n != case.leaves {
            premises.push(format!(
                "{}: {n} arquivos, esperava {}",
                case.name, case.leaves
            ));
        }
        let avg = manifest.files.iter().map(|f| f.path.len()).sum::<usize>() / n.max(1);

        let t = Instant::now();
        let validated = manifest.validate();
        let validate_s = t.elapsed().as_secs_f64();
        if validated.is_err() {
            premises.push(format!("{}: validate recusou: {validated:?}", case.name));
        }

        let t = Instant::now();
        let refused = manifest
            .files
            .iter()
            .filter(|f| validate_path(&f.path).is_err())
            .count();
        let path_s = t.elapsed().as_secs_f64();
        if refused != 0 {
            premises.push(format!("{}: validate_path recusou {refused}", case.name));
        }

        let t = Instant::now();
        let json = manifest.to_vec();
        let to_vec_s = t.elapsed().as_secs_f64();
        let (json_len, over, from_s, from_result) = match &json {
            Ok(bytes) => {
                let t = Instant::now();
                let parsed = Manifest::from_slice(bytes);
                (
                    bytes.len(),
                    bytes.len() > MAX_MANIFEST_JSON_BYTES,
                    t.elapsed().as_secs_f64(),
                    match parsed {
                        Ok(_) => "Ok".to_string(),
                        Err(e) => format!("Err({e:?})"),
                    },
                )
            }
            Err(e) => (0, false, 0.0, format!("to_vec Err({e:?})")),
        };
        writeln!(
            table,
            "| {} | {n} | {avg} | {validate_s:.2} | {path_s:.2} | {to_vec_s:.2} | {json_len} | {over} | {from_s:.2} | {from_result} |",
            case.name
        )
        .unwrap();
    }
    panic!(
        "MEDICAO (premissas violadas: {premises:?}; teto = {MAX_MANIFEST_JSON_BYTES} B)\n{table}"
    );
}
