//! `with_state("estado.json")`, sem pasta: a varredura dos temporários órfãos olha a pasta atual
//! do processo. Em binário próprio (processo à parte) porque `set_current_dir` é estado global;
//! o teste unitário antigo dividia a pasta do pacote com `state::tests`, que cria e apaga arquivos
//! ali, e podia receber `Ok(0)` por corrida.

use arca_core::backend::Backend;
use arca_core::disk::DiskStore;
use arca_core::engine::Engine;
use arca_core::{EpochKeys, VaultKey};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const HOUR: Duration = Duration::from_secs(3600);

/// Pasta única em `temp_dir()`, removida no `Drop`.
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

/// Volta a pasta atual do processo ao lugar de antes do teste, antes de a pasta temporária sair.
struct RestoreDir(PathBuf);

impl Drop for RestoreDir {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

fn engine(base: &Path) -> Engine<Backend> {
    let store = Backend::Disk(DiskStore::open(base.join("store")).unwrap());
    let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
    Engine::new(store, keys, "pc").unwrap()
}

#[tokio::test]
async fn sweep_state_orphans_with_a_bare_file_name_sweeps_the_current_folder() {
    let tmp = Tmp::new();
    let restore = RestoreDir(std::env::current_dir().unwrap());
    std::env::set_current_dir(&tmp.0).unwrap();

    let orphan = PathBuf::from(".tmp-5eed5eed5eed5eed");
    fs::write(&orphan, b"x").unwrap();
    let file = fs::OpenOptions::new().write(true).open(&orphan).unwrap();
    let old = SystemTime::now() - 2 * HOUR;
    file.set_modified(old).unwrap();
    assert_eq!(fs::metadata(&orphan).unwrap().modified().unwrap(), old);
    drop(file);

    let unprotected = engine(&tmp.0).sweep_state_orphans(HOUR).await;
    let kept_without_state = orphan.exists();
    let eng = engine(&tmp.0).with_state("estado.json");
    let swept = eng.sweep_state_orphans(HOUR).await;
    let left = orphan.exists();

    drop(restore);
    assert_eq!(unprotected, Ok(0));
    assert!(kept_without_state);
    assert_eq!(swept, Ok(1));
    assert!(!left);
    assert!(tmp.0.join("estado.json.lock").exists());
}
