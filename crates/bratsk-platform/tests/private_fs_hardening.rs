//! B07 (#15), PR #42: защита `private_fs` от подмены пути и специальных файлов.
//!
//! Проверяются только публичные функции `bratsk_platform::private_fs` на
//! синтетических данных во временных каталогах. Реальные настройки, сеть,
//! sudo и зависимости не используются.

#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use bratsk_platform::private_fs;

const DECOY_TEXT: &[u8] = b"synthetic-private-fs-decoy-keep";

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap_or_else(|e| panic!("нет {}: {e}", path.display())).permissions().mode()
        & 0o777
}

fn make_decoy(dir: &Path) -> PathBuf {
    private_dir(dir);
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, DECOY_TEXT).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();
    decoy
}

fn assert_decoy_untouched(decoy: &Path, label: &str) {
    assert_eq!(
        fs::read(decoy).unwrap_or_else(|e| panic!("{label}: нет {}: {e}", decoy.display())),
        DECOY_TEXT,
        "{label}: содержимое цели символической ссылки изменилось"
    );
    assert_eq!(mode_of(decoy), 0o644, "{label}: права цели символической ссылки изменились");
}

fn make_fifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().expect("для проверки нужен mkfifo (Unix)");
    assert!(status.success(), "mkfifo завершился ошибкой для {}", path.display());
}

fn call_with_timeout<T: Send + 'static>(
    label: &str,
    timeout: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(timeout) {
        Ok(value) => {
            handle.join().unwrap();
            value
        }
        Err(_) => panic!("{label}: операция заблокировалась или не завершилась за {timeout:?}"),
    }
}

/// Глубокая цепочка существующих каталогов увеличивает окно между
/// `validate_file()` и `open()`: `create_file`/`open_lock_file` заново обходят
/// компоненты родителя в `ensure_dir()` уже после проверки файла.
fn deep_parent(root: &Path) -> PathBuf {
    let mut parent = root.to_path_buf();
    for i in 0..96 {
        parent.push(format!("d{i:02}"));
    }
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    parent
}

fn toggle_symlink_and_regular(
    path: PathBuf,
    decoy: PathBuf,
    stop: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    let stage = path.with_file_name(".race-stage");
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            // Атомарно подменяем путь символической ссылкой, затем обычным файлом:
            // между состояниями нет окна «путь отсутствует».
            let _ = fs::remove_file(&stage);
            if symlink(&decoy, &stage).is_ok() {
                let _ = fs::rename(&stage, &path);
            }
            let _ = fs::remove_file(&stage);
            if fs::write(&stage, b"regular").is_ok() {
                let _ = fs::rename(&stage, &path);
            }
        }
    })
}

#[test]
fn symlink_targets_are_rejected_by_all_private_fs_operations() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    private_dir(&work);
    let decoy = make_decoy(&root.path().join("decoy"));
    let link = work.join("settings.toml");
    symlink(&decoy, &link).unwrap();

    for (label, res) in [
        ("validate_file", private_fs::validate_file(&link)),
        ("read_file", private_fs::read_file(&link).map(|_| ())),
        ("create_file", private_fs::create_file(&link).map(|_| ())),
        ("open_lock_file", private_fs::open_lock_file(&link).map(|_| ())),
        ("tighten_file", private_fs::tighten_file(&link)),
    ] {
        assert!(res.is_err(), "{label}: символическая ссылка должна отклоняться");
    }
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "ссылка не должна подменяться");
    assert_decoy_untouched(&decoy, "прямая ссылка");
}

#[test]
fn validate_file_rejects_fifo() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("work");
    private_dir(&dir);
    let fifo = dir.join("pipe");
    make_fifo(&fifo);

    let mode_before = mode_of(&fifo);
    assert!(private_fs::validate_file(&fifo).is_err(), "FIFO должен отклоняться как не-обычный файл");
    assert_eq!(mode_of(&fifo), mode_before, "права FIFO не должны меняться");
}

#[test]
fn fifo_does_not_block_private_fs_operations() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("work");
    private_dir(&dir);
    let dir_for_worker = dir.clone();
    let results =
        call_with_timeout("операции private_fs с FIFO", Duration::from_secs(5), move || {
            let fifo = dir_for_worker.join("pipe");
            make_fifo(&fifo);
            let read = private_fs::read_file(&fifo).map(|_| ());
            let create = private_fs::create_file(&fifo).map(|_| ());
            let lock = private_fs::open_lock_file(&fifo).map(|_| ());
            (read.map_err(|e| e.kind()), create.map_err(|e| e.kind()), lock.map_err(|e| e.kind()))
        });
    assert!(results.0.is_err(), "read_file на FIFO должен возвращать ошибку, а не читать/блокироваться");
    assert!(results.1.is_err(), "create_file на FIFO должен возвращать ошибку");
    assert!(results.2.is_err(), "open_lock_file на FIFO должен возвращать ошибку");
    assert!(dir.join("pipe").exists(), "FIFO не должен удаляться или подменяться");
}

#[test]
fn create_file_does_not_follow_symlink_swapped_after_validation() {
    let root = tempfile::tempdir().unwrap();
    let parent = deep_parent(root.path());
    let path = parent.join("settings.toml");
    fs::write(&path, b"regular-init").unwrap();
    let decoy = make_decoy(&root.path().join("decoy"));

    let stop = Arc::new(AtomicBool::new(false));
    let attacker = toggle_symlink_and_regular(path.clone(), decoy.clone(), stop.clone());
    for _ in 0..1500 {
        if let Ok(mut file) = private_fs::create_file(&path) {
            let _ = file.write_all(b"synthetic");
        }
    }
    stop.store(true, Ordering::Relaxed);
    attacker.join().unwrap();

    assert_decoy_untouched(&decoy, "create_file подмена на ссылку");
}

#[test]
fn open_lock_file_does_not_follow_symlink_swapped_after_validation() {
    let root = tempfile::tempdir().unwrap();
    let parent = deep_parent(root.path());
    let path = parent.join("bratsk.lock");
    fs::write(&path, b"regular-init").unwrap();
    let decoy = make_decoy(&root.path().join("decoy"));

    let stop = Arc::new(AtomicBool::new(false));
    let attacker = toggle_symlink_and_regular(path.clone(), decoy.clone(), stop.clone());
    for _ in 0..1500 {
        let _ = private_fs::open_lock_file(&path);
    }
    stop.store(true, Ordering::Relaxed);
    attacker.join().unwrap();

    assert_decoy_untouched(&decoy, "open_lock_file подмена на ссылку");
}

#[test]
fn read_file_does_not_follow_symlink_swapped_after_validation() {
    let root = tempfile::tempdir().unwrap();
    private_dir(&root.path().join("work"));
    let path = root.path().join("work/settings.toml");
    fs::write(&path, b"synthetic-regular").unwrap();
    let decoy = make_decoy(&root.path().join("decoy"));

    let stop = Arc::new(AtomicBool::new(false));
    let attacker = toggle_symlink_and_regular(path.clone(), decoy.clone(), stop.clone());
    let mut read_decoy = false;
    for _ in 0..40_000 {
        if let Ok(bytes) = private_fs::read_file(&path) {
            if bytes == DECOY_TEXT {
                read_decoy = true;
                break;
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    attacker.join().unwrap();

    assert!(!read_decoy, "read_file прочитал цель символической ссылки после проверки пути");
    assert_decoy_untouched(&decoy, "read_file подмена на ссылку");
}

#[test]
fn read_file_rejects_symlink_repeatedly() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    private_dir(&work);
    let decoy = make_decoy(&root.path().join("decoy"));
    let link = work.join("settings.toml");
    symlink(&decoy, &link).unwrap();
    // Повторные вызовы не должны начинать следовать по ссылке.
    for _ in 0..10 {
        assert!(private_fs::read_file(&link).is_err());
    }
    assert_decoy_untouched(&decoy, "повторное чтение ссылки");
}
