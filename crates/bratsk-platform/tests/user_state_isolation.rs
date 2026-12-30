//! B07 (#15): изоляция пользовательского каталога состояния, журнала и блокировки.
//!
//! Проверяются только публичные функции `bratsk_platform` и подменные
//! `SystemOps`/временные каталоги. Реальные настройки ОС, сеть и sudo не
//! используются. Переменные окружения задаются только дочерним worker-процессам,
//! поэтому тесты не влияют друг на друга при параллельном запуске.

#![cfg(unix)]

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use bratsk_platform::{Change, RouteSpec, SystemChanges, SystemOps, SystemProxyState};
use serde::Serialize;

fn run_worker(
    worker: &str,
    root: &Path,
    envs: &[(&str, &str)],
    cwd: Option<&Path>,
    umask: Option<u32>,
) -> Output {
    let exe = std::env::current_exe().expect("текущий исполняемый файл теста");
    let mut cmd = match umask {
        Some(mask) => {
            let mut c = Command::new("sh");
            c.arg("-c").arg(format!("umask {:03o}; exec \"$0\" \"$@\"", mask & 0o777));
            c.arg(&exe);
            c
        }
        None => Command::new(&exe),
    };
    cmd.args(["--ignored", "--exact", worker, "--nocapture"]);
    cmd.env("BRATSK_TEST_ROOT", root);
    for key in ["HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"] {
        cmd.env_remove(key);
    }
    for (key, value) in envs {
        cmd.env(key, value);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.output().unwrap_or_else(|e| panic!("не удалось запустить worker {worker}: {e}"))
}

fn assert_worker_ok(out: Output, label: &str) {
    assert!(
        out.status.success(),
        "{label}: worker завершился с {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn worker_root() -> PathBuf {
    PathBuf::from(std::env::var_os("BRATSK_TEST_ROOT").expect("BRATSK_TEST_ROOT"))
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap_or_else(|e| panic!("нет {}: {e}", path.display())).permissions().mode()
        & 0o777
}

fn uid_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap_or_else(|e| panic!("нет {}: {e}", path.display())).uid()
}

struct FakeOps {
    state: Mutex<SystemProxyState>,
    writes: Mutex<Vec<SystemProxyState>>,
}

impl FakeOps {
    fn new(initial: SystemProxyState) -> Arc<Self> {
        Arc::new(Self { state: Mutex::new(initial), writes: Mutex::new(Vec::new()) })
    }

    fn current(&self) -> SystemProxyState {
        self.state.lock().unwrap().clone()
    }

    fn writes(&self) -> Vec<SystemProxyState> {
        self.writes.lock().unwrap().clone()
    }
}

impl SystemOps for FakeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        Ok(self.current())
    }

    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        self.writes.lock().unwrap().push(s.clone());
        *self.state.lock().unwrap() = s.clone();
        Ok(())
    }

    fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }

    fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }

    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
}

fn prior_proxy() -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some("corp-proxy.test:8080".into()),
        bypass: Some("<local>".into()),
        auto_config_url: None,
        ..Default::default()
    }
}

fn installed_proxy() -> SystemProxyState {
    SystemProxyState { enabled: true, server: Some("127.0.0.1:18080".into()), ..Default::default() }
}

#[derive(Serialize)]
struct JournalFile<'a> {
    version: u32,
    pid: u32,
    created_unix: u64,
    changes: &'a [Change],
}

/// Пишет журнал в публичном формате синтетического прошлого сеанса.
fn write_recovery_journal(dir: &Path, previous: SystemProxyState, pid: u32) {
    fs::create_dir_all(dir).unwrap();
    let changes = vec![Change::SystemProxy { previous }];
    let text =
        serde_json::to_vec_pretty(&JournalFile { version: 1, pid, created_unix: 0, changes: &changes })
            .unwrap();
    fs::write(dir.join("journal.json"), text).unwrap();
}

fn expect_clean_recovery(dir: &Path, prior: &SystemProxyState, pid: u32) {
    let ops = FakeOps::new(installed_proxy());
    let (session, report) =
        SystemChanges::begin(dir, ops.clone()).expect("begin не должен падать на корректном каталоге");
    let report = report.expect("журнал прошлого сеанса должен быть найден");
    assert!(report.is_clean(), "{:?}", report.failed);
    assert_eq!(report.undone.len(), 1);
    assert_eq!(report.previous_pid, Some(pid));
    assert_eq!(ops.current(), *prior);
    assert_eq!(ops.writes(), vec![prior.clone()]);
    assert!(!dir.join("journal.json").exists());
    drop(session);
}

#[test]
fn absolute_xdg_state_dir_is_used_and_previous_journal_recovers() {
    let root = tempfile::tempdir().unwrap();
    let xdg = root.path().join("xdg-state");
    let home = root.path().join("home");
    let envs = [("XDG_STATE_HOME", xdg.to_str().unwrap()), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_state_dir_absolute_xdg", root.path(), &envs, None, None);
    assert_worker_ok(out, "абсолютный XDG_STATE_HOME");
}

#[test]
fn relative_xdg_state_dir_is_ignored() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("XDG_STATE_HOME", "relative/state"), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_state_dir_relative_xdg", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "относительный XDG_STATE_HOME");
}

#[test]
fn empty_xdg_state_dir_is_ignored() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let envs = [("XDG_STATE_HOME", ""), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_state_dir_empty_xdg", root.path(), &envs, None, None);
    assert_worker_ok(out, "пустой XDG_STATE_HOME");
}

#[test]
fn missing_home_does_not_use_shared_or_current_directory() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("TMPDIR", shared.to_str().unwrap())];
    let out = run_worker("worker_state_dir_no_home", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "отсутствие HOME");
}

#[test]
fn parent_dir_xdg_state_dir_is_ignored() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let unsafe_xdg = root.path().join("xdg/../escaped-state");
    let envs = [("XDG_STATE_HOME", unsafe_xdg.to_str().unwrap()), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_state_dir_parent_xdg", root.path(), &envs, None, None);
    assert_worker_ok(out, "XDG_STATE_HOME с переходом ..");
}

#[test]
fn parent_dir_home_is_not_used_for_state_fallback() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let unsafe_home = root.path().join("home/../escaped-home");
    let envs = [("HOME", unsafe_home.to_str().unwrap()), ("TMPDIR", shared.to_str().unwrap())];
    let out = run_worker("worker_state_dir_no_home", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "HOME с переходом ..");
}

#[test]
fn occupied_fallback_state_path_is_refused_without_touching_decoy() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("TMPDIR", shared.to_str().unwrap())];
    let out = run_worker("worker_state_dir_occupied_fallback_symlink", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "занятый резервный путь состояния");
}

#[test]
fn relative_xdg_runtime_dir_is_not_used_for_state_fallback() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("TMPDIR", shared.to_str().unwrap()), ("XDG_RUNTIME_DIR", "relative/runtime")];
    let out = run_worker("worker_state_dir_no_home", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "относительный XDG_RUNTIME_DIR");
}

#[test]
fn home_location_previous_journal_recovers() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let envs = [("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_state_dir_home_recovery", root.path(), &envs, None, None);
    assert_worker_ok(out, "прежний каталог ~/.local/state/bratsk");
}

#[test]
fn occupied_shared_state_dir_is_refused_or_isolated() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("TMPDIR", shared.to_str().unwrap())];
    let out = run_worker("worker_state_dir_occupied_shared", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "занятый общий каталог состояния");
}

#[test]
fn occupied_absolute_xdg_state_dir_is_refused_or_secured() {
    let root = tempfile::tempdir().unwrap();
    let xdg = root.path().join("xdg-state");
    let home = root.path().join("home");
    let envs = [("XDG_STATE_HOME", xdg.to_str().unwrap()), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_state_dir_occupied_xdg", root.path(), &envs, None, None);
    assert_worker_ok(out, "занятый абсолютный XDG_STATE_HOME/bratsk");
}

#[test]
fn unsafe_state_dir_permissions_refused_or_secured_before_recovery() {
    let root = tempfile::tempdir().unwrap();
    let out = run_worker("worker_state_dir_unsafe_permissions", root.path(), &[], None, None);
    assert_worker_ok(out, "небезопасные права каталога состояния");
}

#[test]
fn symlinked_state_dir_is_refused_before_recovery() {
    let root = tempfile::tempdir().unwrap();
    let out = run_worker("worker_state_dir_symlink", root.path(), &[], None, None);
    assert_worker_ok(out, "символическая ссылка каталога состояния");
}

#[test]
fn journal_files_and_lock_are_private_under_different_umasks() {
    for mask in [0o000, 0o022, 0o077] {
        let root = tempfile::tempdir().unwrap();
        let out = run_worker("worker_journal_private_permissions", root.path(), &[], None, Some(mask));
        assert_worker_ok(out, &format!("права журнала и блокировки при umask {mask:03o}"));
    }
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_absolute_xdg() {
    let root = worker_root();
    let expected = root.join("xdg-state/bratsk");
    assert_eq!(bratsk_platform::default_state_dir(), expected);
    fs::create_dir_all(&expected).unwrap();
    fs::set_permissions(&expected, fs::Permissions::from_mode(0o700)).unwrap();
    let prior = prior_proxy();
    write_recovery_journal(&expected, prior.clone(), 4242);
    expect_clean_recovery(&expected, &prior, 4242);
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_relative_xdg() {
    let root = worker_root();
    let home = root.join("home");
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        bratsk_platform::default_state_dir(),
        home.join(".local/state/bratsk"),
        "относительный XDG_STATE_HOME должен отбрасываться"
    );
    assert!(!cwd.join("relative").exists(), "рабочий каталог не должен использоваться");
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_empty_xdg() {
    let root = worker_root();
    assert_eq!(
        bratsk_platform::default_state_dir(),
        root.join("home/.local/state/bratsk"),
        "пустой XDG_STATE_HOME должен отбрасываться"
    );
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_parent_xdg() {
    let root = worker_root();
    let home = root.join("home");
    assert_eq!(
        bratsk_platform::default_state_dir(),
        home.join(".local/state/bratsk"),
        "XDG_STATE_HOME с компонентом .. должен отбрасываться"
    );
    assert!(!root.join("escaped-state").exists());
    assert!(!home.join(".local/state/bratsk").exists(), "путь не должен создаваться при вычислении");
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_occupied_fallback_symlink() {
    let root = worker_root();
    let shared = root.join("shared");
    fs::create_dir_all(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let decoy = root.join("decoy");
    fs::create_dir_all(&decoy).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = decoy.join("foreign.txt");
    fs::write(&sentinel, b"keep").unwrap();
    let sentinel_mode = mode_of(&sentinel);
    let path = bratsk_platform::default_state_dir();
    if !path.starts_with(&root) {
        // Резервный путь вне изолированного каталога не трогаем.
        assert!(path.is_absolute(), "ожидали абсолютный путь, получили {}", path.display());
        return;
    }
    std::os::unix::fs::symlink(&decoy, &path).unwrap();
    let ops = FakeOps::new(installed_proxy());
    let res = SystemChanges::begin(&path, ops.clone());
    assert!(res.is_err(), "занятый резервный путь {} должен приводить к отказу", path.display());
    assert!(ops.writes().is_empty(), "отказ до изменения системной конфигурации");
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
    assert_eq!(mode_of(&sentinel), sentinel_mode);
    assert_eq!(mode_of(&decoy), 0o700, "права цели ссылки не должны меняться");
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_no_home() {
    let root = worker_root();
    let shared = root.join("shared");
    fs::create_dir_all(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let cwd = std::env::current_dir().unwrap();
    let path = bratsk_platform::default_state_dir();
    assert!(path.is_absolute(), "ожидали абсолютный путь, получили {}", path.display());
    assert!(
        !path.starts_with(shared.join("bratsk")),
        "нельзя использовать общий {}/bratsk: {}",
        shared.display(),
        path.display()
    );
    assert!(!path.starts_with(&cwd), "нельзя использовать текущий каталог: {}", path.display());
    assert_ne!(path, PathBuf::from("bratsk"));
    assert!(fs::read_dir(&cwd).unwrap().next().is_none(), "в текущем каталоге появились файлы");
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_home_recovery() {
    let root = worker_root();
    let expected = root.join("home/.local/state/bratsk");
    assert_eq!(bratsk_platform::default_state_dir(), expected);
    fs::create_dir_all(&expected).unwrap();
    fs::set_permissions(&expected, fs::Permissions::from_mode(0o700)).unwrap();
    let prior = prior_proxy();
    write_recovery_journal(&expected, prior.clone(), 77);
    expect_clean_recovery(&expected, &prior, 77);
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_occupied_shared() {
    let root = worker_root();
    let shared = root.join("shared");
    fs::create_dir_all(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let occupied = shared.join("bratsk");
    fs::create_dir_all(&occupied).unwrap();
    fs::set_permissions(&occupied, fs::Permissions::from_mode(0o777)).unwrap();
    let sentinel = occupied.join("foreign.txt");
    fs::write(&sentinel, b"keep").unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(installed_proxy());
    write_recovery_journal(&occupied, prior.clone(), 91);
    let planted = fs::read(occupied.join("journal.json")).unwrap();
    let cwd = std::env::current_dir().unwrap();

    let path = bratsk_platform::default_state_dir();
    assert!(path.is_absolute(), "ожидали абсолютный путь, получили {}", path.display());
    assert!(!path.starts_with(&cwd), "нельзя использовать текущий каталог: {}", path.display());
    assert!(
        !path.starts_with(shared.join("bratsk")),
        "нельзя использовать общий {}/bratsk: {}",
        shared.display(),
        path.display()
    );
    if !path.starts_with(&root) {
        // Реализация могла взять системный домашний каталог из учётной записи;
        // не трогаем реальные файлы вне изолированного временного каталога.
        assert_eq!(mode_of(&occupied), 0o777);
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
        return;
    }

    if path.starts_with(&occupied) {
        let res = SystemChanges::begin(&path, ops.clone());
        assert!(res.is_err(), "занятый чужой путь {} должен приводить к отказу", path.display());
        assert!(ops.writes().is_empty(), "отказ должен быть до изменения системной конфигурации");
        assert_eq!(
            fs::read(occupied.join("journal.json")).unwrap(),
            planted,
            "чужой журнал не должен изменяться"
        );
        assert!(!occupied.join("bratsk.lock").exists(), "нельзя создавать блокировку в чужом каталоге");
    } else {
        assert!(!path.starts_with(&occupied));
        if let Ok((session, recovered)) = SystemChanges::begin(&path, ops.clone()) {
            assert!(recovered.is_none(), "не должен читать чужой журнал");
            assert_eq!(mode_of(&path), 0o700, "новый безопасный каталог должен быть 0700");
            assert_eq!(uid_of(&path), uid_of(&root));
            drop(session);
        }
    }
    assert!(ops.writes().is_empty(), "системная конфигурация не должна изменяться");
    assert_eq!(mode_of(&occupied), 0o777, "нельзя менять права чужого каталога");
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep", "чужой файл не должен меняться");
    assert_eq!(fs::read(occupied.join("journal.json")).unwrap(), planted);
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_occupied_xdg() {
    let root = worker_root();
    let parent = root.join("xdg-state");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    let occupied = parent.join("bratsk");
    fs::create_dir_all(&occupied).unwrap();
    fs::set_permissions(&occupied, fs::Permissions::from_mode(0o777)).unwrap();
    let sentinel = occupied.join("foreign.txt");
    fs::write(&sentinel, b"keep").unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(installed_proxy());
    write_recovery_journal(&occupied, prior.clone(), 92);
    let planted = fs::read(occupied.join("journal.json")).unwrap();

    assert_eq!(bratsk_platform::default_state_dir(), occupied, "абсолютный XDG_STATE_HOME используется");
    match SystemChanges::begin(&occupied, ops.clone()) {
        Ok((session, recovered)) => {
            assert_eq!(mode_of(&occupied), 0o700, "каталог должен быть ограничен до восстановления");
            let recovered = recovered.expect("журнал должен быть восстановлен");
            assert!(recovered.is_clean(), "{:?}", recovered.failed);
            assert_eq!(ops.current(), prior);
            assert!(!occupied.join("journal.json").exists());
            drop(session);
        }
        Err(_) => {
            assert!(ops.writes().is_empty(), "отказ до изменения системной конфигурации");
            assert_eq!(fs::read(occupied.join("journal.json")).unwrap(), planted);
        }
    }
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
    assert_eq!(mode_of(&parent), 0o755, "права родительского XDG-каталога не меняются");
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_unsafe_permissions() {
    let root = worker_root();
    let dir = root.join("state/bratsk");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(installed_proxy());
    write_recovery_journal(&dir, prior.clone(), 7);
    match SystemChanges::begin(&dir, ops.clone()) {
        Ok((session, recovered)) => {
            assert_eq!(mode_of(&dir), 0o700, "каталог должен быть ограничен до восстановления");
            let recovered = recovered.expect("журнал должен быть восстановлен");
            assert!(recovered.is_clean(), "{:?}", recovered.failed);
            assert_eq!(ops.current(), prior);
            assert!(!dir.join("journal.json").exists());
            drop(session);
        }
        Err(_) => {
            assert!(ops.writes().is_empty(), "отказ до изменения системной конфигурации");
            assert!(matches!(mode_of(&dir), 0o777 | 0o700));
            assert!(dir.join("journal.json").exists());
        }
    }
}

#[test]
#[ignore = "worker"]
fn worker_state_dir_symlink() {
    let root = worker_root();
    let real = root.join("real-state");
    fs::create_dir_all(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(installed_proxy());
    write_recovery_journal(&real, prior, 8);
    let original = fs::read(real.join("journal.json")).unwrap();
    let link = root.join("state-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let res = SystemChanges::begin(&link, ops.clone());
    assert!(res.is_err(), "символическая ссылка не должна приниматься как каталог состояния");
    assert!(ops.writes().is_empty(), "отказ до изменения системной конфигурации");
    assert_eq!(fs::read(real.join("journal.json")).unwrap(), original);
    assert_eq!(mode_of(&real), 0o700);
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
}

#[test]
#[ignore = "worker"]
fn worker_journal_private_permissions() {
    let root = worker_root();
    let base = root.join("state-base");
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    let dir = base.join("bratsk");
    let me = uid_of(&root);
    let ops = FakeOps::new(prior_proxy());

    let (mut session, report) = SystemChanges::begin(&dir, ops.clone()).expect("begin");
    assert!(report.is_none());
    assert_eq!(mode_of(&dir), 0o700, "каталог состояния должен быть 0700");
    assert_eq!(uid_of(&dir), me, "каталог состояния должен принадлежать текущему пользователю");
    let lock = dir.join("bratsk.lock");
    assert_eq!(mode_of(&lock), 0o600, "файл блокировки должен быть 0600");
    assert_eq!(uid_of(&lock), me, "файл блокировки должен принадлежать текущему пользователю");

    session.set_system_proxy(&installed_proxy()).unwrap();
    let journal = dir.join("journal.json");
    assert_eq!(mode_of(&journal), 0o600, "журнал должен быть 0600");
    assert_eq!(uid_of(&journal), me, "журнал должен принадлежать текущему пользователю");
    let report = session.rollback();
    assert!(report.is_clean(), "{:?}", report.failed);
    assert!(!journal.exists());
    assert_eq!(mode_of(&base), 0o755, "права родительского XDG-каталога не меняются");
}
