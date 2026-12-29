//! P1.6 (#17): жизненный цикл соединения Secret Service.
//!
//! Запускать только явно: `cargo test -p bratsk-app --test secret_service_lifecycle -- --ignored --test-threads=1`.
//! Тест сам поднимает изолированные D-Bus и GNOME Keyring во временном каталоге
//! и использует только синтетические пароли; пользовательское хранилище не
//! затрагивается. На машинах без `dbus-daemon`, `dbus-monitor`, `gdbus` и
//! `gnome-keyring-daemon` тест следует пропустить с указанной причиной.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bratsk_app::secrets::linux::SecretServiceStore;
use bratsk_app::SecretStore;

const KEYRING_PASSWORD: &str = "bratsk-integration-fixture";
const SECRET_A: &str = "synthetic-p17-secret-a";
const SECRET_B: &str = "synthetic-p17-secret-b";
const SECRET_C: &str = "synthetic-p17-secret-c";
const SECRET_D: &str = "synthetic-p17-secret-d";
const OTHER_SECRET: &str = "synthetic-p17-other-secret";

fn require_tool(name: &str) {
    let status = Command::new("sh")
        .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
        .status()
        .expect("не удалось проверить наличие инструмента");
    if !status.success() {
        panic!("не найден {name}; тест Secret Service недоступен в этой среде");
    }
}

struct IsolatedBus {
    work: PathBuf,
    bus: Child,
    keyring: Child,
}

impl IsolatedBus {
    fn start(work: PathBuf) -> Self {
        let runtime = work.join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        for sub in ["data", "config", "cache"] {
            fs::create_dir_all(work.join(sub)).unwrap();
        }
        std::env::set_var("HOME", &work);
        std::env::set_var("XDG_DATA_HOME", work.join("data"));
        std::env::set_var("XDG_CONFIG_HOME", work.join("config"));
        std::env::set_var("XDG_CACHE_HOME", work.join("cache"));
        std::env::set_var("XDG_RUNTIME_DIR", &runtime);
        let address = format!("unix:path={}", work.join("bus").display());
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &address);

        let bus = Self::start_bus(&work);
        let keyring = Self::start_keyring();
        let bus_guard = Self { work, bus, keyring };
        bus_guard.wait_ready();
        bus_guard
    }

    fn start_bus(work: &Path) -> Child {
        let socket = work.join("bus");
        let _ = fs::remove_file(&socket);
        let address = format!("unix:path={}", socket.display());
        let child = Command::new("dbus-daemon")
            .args(["--session", &format!("--address={address}"), "--nofork"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("не удалось запустить dbus-daemon");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            if Instant::now() >= deadline {
                panic!("сокет изолированного D-Bus не появился: {}", socket.display());
            }
            thread::sleep(Duration::from_millis(20));
        }
        child
    }

    fn start_keyring() -> Child {
        let mut child = Command::new("gnome-keyring-daemon")
            .args(["--foreground", "--unlock", "--components=secrets"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("не удалось запустить gnome-keyring-daemon");
        {
            let mut stdin = child.stdin.take().expect("stdin gnome-keyring-daemon");
            stdin.write_all(KEYRING_PASSWORD.as_bytes()).unwrap();
        }
        child
    }

    fn wait_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let status = Command::new("timeout")
                .args(["2", "gdbus", "wait", "--session", "org.freedesktop.secrets"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("не удалось выполнить gdbus");
            if status.success() {
                break;
            }
            if Instant::now() >= deadline {
                panic!("org.freedesktop.secrets не появился в изолированном сеансе");
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn restart(mut self) -> Self {
        self.stop_children();
        let work = self.work.clone();
        let bus = Self::start_bus(&work);
        let keyring = Self::start_keyring();
        let next = Self { work, bus, keyring };
        next.wait_ready();
        next
    }

    fn stop_children(&mut self) {
        let _ = self.keyring.kill();
        let _ = self.keyring.wait();
        let _ = self.bus.kill();
        let _ = self.bus.wait();
        thread::sleep(Duration::from_millis(100));
    }
}

impl Drop for IsolatedBus {
    fn drop(&mut self) {
        self.stop_children();
    }
}

struct HelloMonitor {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
    reader: Option<thread::JoinHandle<()>>,
}

impl HelloMonitor {
    fn start() -> Self {
        let mut child = Command::new("dbus-monitor")
            .args(["--session", "interface=org.freedesktop.DBus,member=Hello"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("не удалось запустить dbus-monitor");
        let stdout = child.stdout.take().expect("stdout dbus-monitor");
        let lines = Arc::new(Mutex::new(Vec::new()));
        let reader_lines = lines.clone();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if line.contains("member=Hello") {
                    reader_lines.lock().unwrap().push(line);
                }
            }
        });
        thread::sleep(Duration::from_millis(500));
        Self { child, lines, reader: Some(reader) }
    }

    fn count(&self) -> usize {
        self.lines.lock().unwrap().len()
    }

    fn finish(self) -> usize {
        thread::sleep(Duration::from_millis(300));
        self.count()
    }
}

impl Drop for HelloMonitor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[test]
#[ignore = "requires dbus-daemon, dbus-monitor, gdbus and gnome-keyring-daemon"]
fn secret_service_connection_is_reused_reconnects_and_does_not_cache_passwords() {
    for tool in ["dbus-daemon", "dbus-monitor", "gdbus", "gnome-keyring-daemon", "timeout"] {
        require_tool(tool);
    }
    let work = tempfile::tempdir().unwrap();
    let bus = IsolatedBus::start(work.path().to_path_buf());

    let key = "Bratsk/integration-p17";
    let other = "Bratsk/integration-p17-other";
    let store = SecretServiceStore;

    // Подготовка выполняется до включения монитора, чтобы его счётчик видел
    // только соединения самого хранилища в проверяемом сценарии.
    store.delete(key).unwrap();
    store.delete(other).unwrap();

    let monitor = HelloMonitor::start();
    let before = monitor.count();

    // Пять последовательных операций обязаны переиспользовать одно соединение,
    // а не устанавливать новое подключение к D-Bus на каждый вызов.
    store.set(key, SECRET_A).unwrap();
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_A));
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_A));
    store.set(key, SECRET_B).unwrap();
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_B));
    assert_eq!(store.get(other).unwrap(), None);
    store.set(other, OTHER_SECRET).unwrap();

    let after = monitor.finish();
    let connections = after.saturating_sub(before);
    assert_eq!(
        connections, 1,
        "последовательные операции SecretServiceStore должны использовать одно \
         соединение с D-Bus, новых подключений: {connections}"
    );

    // Запись пароля живёт только в хранилище: внешнее изменение обязано быть
    // видно следующему чтению, без бессрочного кэша значений в процессе.
    let second = SecretServiceStore;
    second.set(key, SECRET_C).unwrap();
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_C));
    assert_eq!(store.get(other).unwrap().as_deref(), Some(OTHER_SECRET));
    second.set(other, "synthetic-p17-other-updated").unwrap();
    assert_eq!(store.get(other).unwrap().as_deref(), Some("synthetic-p17-other-updated"));

    // Разрыв D-Bus: соединение, закэшированное хранилищем, становится мёртвым.
    // После подъёма нового сеанса с тем же адресом и хранилищем на диске
    // повторный доступ обязан восстановить соединение и не потерять пароль.
    let bus = bus.restart();
    let monitor = HelloMonitor::start();
    let before = monitor.count();
    assert_eq!(
        store.get(key).unwrap().as_deref(),
        Some(SECRET_C),
        "после разрыва D-Bus пароль должен читаться через восстановленное соединение"
    );
    store.set(key, SECRET_D).unwrap();
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_D));
    assert_eq!(store.get(other).unwrap().as_deref(), Some("synthetic-p17-other-updated"));
    let after = monitor.finish();
    let reconnect_connections = after.saturating_sub(before);
    assert_eq!(
        reconnect_connections, 1,
        "после переподключения операции должны снова использовать одно соединение, \
         новых подключений: {reconnect_connections}"
    );

    store.delete(key).unwrap();
    store.delete(other).unwrap();
    assert_eq!(store.get(key).unwrap(), None);
    assert_eq!(store.get(other).unwrap(), None);
    drop(bus);
}
