//! MEDIÇÃO DESCARTÁVEL (P-45 (1)). NÃO MESCLAR. Falha de propósito para o tempo sair no log do CI.
//! Mede o `snapshot` com N arquivos: o 1º (sem ponta: `prev_files` vazio) e o 2º (sem mudança:
//! cada candidato procura a própria entrada em `prev_files`).

use arca_core::disk::DiskStore;
use arca_core::engine::{Engine, Roots, Snapshot};
use arca_core::{EpochKeys, VaultKey};
use std::fs;
use std::time::Instant;

#[tokio::test]
async fn medicao() {
    let mut linhas = Vec::new();
    for n in [5_000usize, 10_000, 20_000, 40_000] {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let base = std::env::temp_dir().join(format!("arca-medicao-{hex}"));
        let vault = base.join("vault");
        fs::create_dir_all(&vault).unwrap();
        for i in 0..n {
            fs::write(vault.join(format!("f{i:06}.md")), format!("arquivo {i}")).unwrap();
        }
        let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
        let engine = Engine::new(DiskStore::open(base.join("store")).unwrap(), keys, "p").unwrap();
        let roots = Roots {
            vault: Some(vault),
            config: None,
            secret: None,
        };

        let t = Instant::now();
        let first = engine.snapshot(&roots, 1).await.unwrap();
        let t1 = t.elapsed();
        assert!(matches!(first, Snapshot::Created { .. }));

        let t = Instant::now();
        let second = engine.snapshot(&roots, 2).await.unwrap();
        let t2 = t.elapsed();
        assert!(matches!(second, Snapshot::Unchanged { .. }), "{second:?}");

        linhas.push(format!("N={n} primeiro={t1:?} segundo={t2:?}"));
        let _ = fs::remove_dir_all(&base);
    }
    panic!("MEDICAO\n{}", linhas.join("\n"));
}
