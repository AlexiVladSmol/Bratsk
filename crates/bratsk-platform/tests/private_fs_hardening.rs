//! B07 (#15), PR #42: защита `private_fs` от подмены пути и специальных файлов.
//!
//! Проверяются только публичные функции `bratsk_platform::private_fs` на
//! синтетических данных во временных каталогах. Реальные настройки, сеть,
//! sudo и зависимости не используются.

#![cfg(unix)]

use std::fs;
use std::io::{ErrorKind, Write};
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

/// Имитирует отказ `validate_open_file()` после успешного `open()` без
/// необходимости во втором uid: `statx`/`fstat` открытого дескриптора
/// возвращает `EBADF`, а проверки пути (`statx` с путём) продолжают работать.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn fail_open_fd_metadata_in_current_thread() {
    const BPF_LD_W_ABS: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    const BPF_JEQ_K: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    const BPF_JSET_K: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
    const BPF_RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
    const ERRNO_EBADF: u32 = libc::SECCOMP_RET_ERRNO | libc::EBADF as u32;
    // seccomp_data: args[2] (flags) начинается со смещения 16 + 2 * 8 = 32.
    const STATX_FLAGS_OFFSET: u32 = 32;
    let filter = [
        libc::sock_filter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 },
        libc::sock_filter { code: BPF_JEQ_K, jt: 0, jf: 1, k: libc::SYS_fstat as u32 },
        libc::sock_filter { code: BPF_RET_K, jt: 0, jf: 0, k: ERRNO_EBADF },
        libc::sock_filter { code: BPF_JEQ_K, jt: 0, jf: 3, k: libc::SYS_statx as u32 },
        libc::sock_filter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: STATX_FLAGS_OFFSET },
        libc::sock_filter { code: BPF_JSET_K, jt: 0, jf: 1, k: libc::AT_EMPTY_PATH as u32 },
        libc::sock_filter { code: BPF_RET_K, jt: 0, jf: 0, k: ERRNO_EBADF },
        libc::sock_filter { code: BPF_RET_K, jt: 0, jf: 0, k: libc::SECCOMP_RET_ALLOW },
    ];
    let program =
        libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr() as *mut libc::sock_filter };
    // SAFETY: `filter` живёт до конца вызова, ядро копирует программу при установке.
    let rc = unsafe {
        assert_eq!(
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
            0,
            "PR_SET_NO_NEW_PRIVS недоступен: {}",
            std::io::Error::last_os_error()
        );
        libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &program)
    };
    assert_eq!(rc, 0, "seccomp-фильтр недоступен: {}", std::io::Error::last_os_error());
}

#[cfg(target_os = "linux")]
fn exchange_paths(first: &Path, second: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let first = CString::new(first.as_os_str().as_bytes()).expect("путь без NUL");
    let second = CString::new(second.as_os_str().as_bytes()).expect("путь без NUL");
    // SAFETY: обе строки — корректные NUL-terminated пути, остальные аргументы валидны.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            first.as_ptr(),
            libc::AT_FDCWD,
            second.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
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
            let tighten = private_fs::tighten_file(&fifo);
            (
                read.map_err(|e| e.kind()),
                create.map_err(|e| e.kind()),
                lock.map_err(|e| e.kind()),
                tighten.map_err(|e| e.kind()),
            )
        });
    assert!(results.0.is_err(), "read_file на FIFO должен возвращать ошибку, а не читать/блокироваться");
    assert!(results.1.is_err(), "create_file на FIFO должен возвращать ошибку");
    assert!(results.2.is_err(), "open_lock_file на FIFO должен возвращать ошибку");
    assert_eq!(
        results.3,
        Err(ErrorKind::InvalidInput),
        "tighten_file на FIFO должен возвращать InvalidInput, не блокируясь и не отдавая сырой ENXIO"
    );
    assert!(dir.join("pipe").exists(), "FIFO не должен удаляться или подменяться");
}

#[test]
fn tighten_file_tightens_owned_read_only_files() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("work");
    private_dir(&dir);

    for (name, mode) in [("owner-read-only.toml", 0o400), ("world-read-only.toml", 0o444)] {
        let path = dir.join(name);
        let original = b"synthetic-read-only-settings";
        fs::write(&path, original).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();

        private_fs::tighten_file(&path).unwrap_or_else(|err| {
            panic!("{name}: tighten_file не должен требовать права записи на файл владельца: {err}")
        });
        assert_eq!(mode_of(&path), 0o600, "{name}: права read-only файла владельца должны стать 0600");
        assert_eq!(fs::read(&path).unwrap(), original, "{name}: содержимое файла не должно меняться");
    }
}

/// Гонка `validate_file()` → `open()`: путь атомарно переставляется между
/// обычным файлом и FIFO без читателя. Сырой `ENXIO` из `O_WRONLY|O_NONBLOCK`
/// не должен просачиваться наружу.
#[cfg(target_os = "linux")]
#[test]
fn tighten_file_fifo_swap_does_not_expose_raw_enxio() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("work");
    private_dir(&dir);
    let active = dir.join("settings.toml");
    let fifo = dir.join("pipe");
    fs::write(&active, b"synthetic-settings").unwrap();
    make_fifo(&fifo);

    let stop = Arc::new(AtomicBool::new(false));
    let swap_active = active.clone();
    let swap_fifo = fifo.clone();
    let swap_stop = stop.clone();
    let swapper = thread::spawn(move || {
        while !swap_stop.load(Ordering::Relaxed) {
            if exchange_paths(&swap_active, &swap_fifo).is_err() {
                break;
            }
        }
    });

    let result = call_with_timeout(
        "tighten_file при подмене на FIFO",
        Duration::from_secs(5),
        move || {
            for _ in 0..50_000 {
                if let Err(err) = private_fs::tighten_file(&active) {
                    if err.raw_os_error() == Some(libc::ENXIO) {
                        return Some(err);
                    }
                }
            }
            None
        },
    );
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();

    assert!(
        result.is_none(),
        "tighten_file вернул сырой ENXIO при подмене на FIFO без читателя: {:?}",
        result
    );
}

#[test]
fn create_file_truncates_existing_owned_file_and_tightens_mode() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("work");
    private_dir(&dir);
    let path = dir.join("settings.toml");
    fs::write(&path, b"synthetic-previous-settings").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    {
        let mut file = private_fs::create_file(&path).expect("create_file должен открыть собственный файл");
        file.write_all(b"fresh").unwrap();
    }

    assert_eq!(fs::read(&path).unwrap(), b"fresh", "create_file должен усечь прежнее содержимое до записи");
    assert_eq!(mode_of(&path), 0o600, "create_file должен выставлять права 0600");
}

/// Отказ проверки открытого дескриптора (как при подмене на чужой файл)
/// не должен усекать или менять права уже существующего файла: усечение
/// допустимо только после успешной проверки владельца и типа.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn create_file_does_not_truncate_before_validation() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("work");
    private_dir(&dir);
    let path = dir.join("settings.toml");
    let original = b"synthetic-validation-failure";
    fs::write(&path, original).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    let worker_path = path.clone();
    let result = call_with_timeout(
        "create_file с отказом проверки открытого дескриптора",
        Duration::from_secs(5),
        move || {
            fail_open_fd_metadata_in_current_thread();
            private_fs::create_file(&worker_path).map(|_| ())
        },
    );

    assert!(result.is_err(), "create_file должен вернуть ошибку проверки открытого дескриптора");
    assert_eq!(fs::read(&path).unwrap(), original, "ошибка проверки после open не должна усечь файл");
    assert_eq!(mode_of(&path), 0o644, "ошибка проверки после open не должна менять права файла");
}

#[test]
fn create_file_rejects_owned_read_only_file_without_truncation() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("work");
    private_dir(&dir);
    let path = dir.join("settings.toml");
    let original = b"synthetic-read-only-settings";
    fs::write(&path, original).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();

    let err = private_fs::create_file(&path).expect_err("read-only файл нельзя открыть на запись");
    assert_eq!(err.kind(), ErrorKind::PermissionDenied, "ожидается отказ доступа");
    assert_eq!(fs::read(&path).unwrap(), original, "содержимое read-only файла должно сохраниться");
    assert_eq!(mode_of(&path), 0o400, "права read-only файла не должны меняться");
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
