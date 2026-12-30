//! Isolated D-Bus + keyring + transparent proxy for synthetic failure injection.
//!
//! The test application talks to the outer test bus; a small Python proxy
//! forwards the Secret Service protocol unchanged to the real GNOME Keyring
//! running on an inner private bus. The proxy is only a test harness: it can
//! count calls and return a controlled D-Bus error before or after forwarding
//! one call, so an "error with unknown write result" can be reproduced without
//! touching real secrets or weakening DH session encryption.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use secret_service::blocking::SecretService;
use secret_service::EncryptionType;
use tempfile::TempDir;

const KEYRING_PASSWORD: &str = "bratsk-recovery-fixture";
const REQUIRED_TOOLS: [&str; 3] = ["dbus-daemon", "gdbus", "timeout"];

pub fn require_tool(name: &str) {
    let status = Command::new("sh")
        .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
        .status()
        .expect("не удалось проверить наличие инструмента");
    assert!(status.success(), "не найден {name}; тест Secret Service recovery недоступен в этой среде");
}

pub fn require_python_gi() {
    let status = Command::new("python3")
        .args([
            "-c",
            "import gi; gi.require_version('Gio', '2.0'); gi.require_version('GLib', '2.0'); \
             from gi.repository import Gio, GLib",
        ])
        .status()
        .expect("не удалось проверить python3-gi");
    assert!(
        status.success(),
        "недоступен python3-gi (Gio/GLib); тест Secret Service recovery недоступен в этой среде"
    );
}

pub fn require_environment() {
    for tool in REQUIRED_TOOLS {
        require_tool(tool);
    }
    require_tool("gnome-keyring-daemon");
    require_tool("python3");
    require_python_gi();
}

pub struct Fault {
    pub interface: &'static str,
    pub method: &'static str,
    pub mode: &'static str,
    pub remaining: u32,
}

impl Fault {
    pub fn new(interface: &'static str, method: &'static str, mode: &'static str) -> Self {
        Self { interface, method, mode, remaining: 1 }
    }
}

pub struct ProxyBus {
    work: TempDir,
    outer_address: String,
    inner_address: String,
    control_dir: PathBuf,
    ready_path: PathBuf,
    outer_bus: Option<Child>,
    inner_bus: Option<Child>,
    keyring: Option<Child>,
    proxy: Option<Child>,
}

fn script_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/tests/secret_service_proxy.py")
}

impl ProxyBus {
    pub fn start() -> Self {
        require_environment();
        let work = tempfile::tempdir().expect("временный каталог");
        let work_path = work.path().to_path_buf();
        let runtime = work_path.join("runtime");
        fs::create_dir_all(&runtime).expect("runtime");
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("runtime 700");
        for sub in ["data", "config", "cache", "control"] {
            fs::create_dir_all(work_path.join(sub)).expect("XDG подкаталог");
        }
        std::env::set_var("HOME", &work_path);
        std::env::set_var("XDG_DATA_HOME", work_path.join("data"));
        std::env::set_var("XDG_CONFIG_HOME", work_path.join("config"));
        std::env::set_var("XDG_CACHE_HOME", work_path.join("cache"));
        std::env::set_var("XDG_RUNTIME_DIR", &runtime);

        let outer_address = format!("unix:path={}", work_path.join("outer-bus").display());
        let inner_address = format!("unix:path={}", work_path.join("inner-bus").display());
        let mut bus = Self {
            work,
            outer_address,
            inner_address,
            control_dir: work_path.join("control"),
            ready_path: work_path.join("ready"),
            outer_bus: None,
            inner_bus: None,
            keyring: None,
            proxy: None,
        };
        bus.outer_bus = Some(Self::start_daemon(&bus.work.path().join("outer-bus")));
        bus.inner_bus = Some(Self::start_daemon(&bus.work.path().join("inner-bus")));
        bus.wait_socket(&bus.work.path().join("outer-bus"), "внешний D-Bus");
        bus.wait_socket(&bus.work.path().join("inner-bus"), "внутренний D-Bus");

        let keyring = Command::new("gnome-keyring-daemon")
            .args(["--foreground", "--unlock", "--components=secrets"])
            .env("DBUS_SESSION_BUS_ADDRESS", &bus.inner_address)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("не удалось запустить gnome-keyring-daemon");
        bus.keyring = Some(keyring);
        bus.feed_keyring_password();
        bus.wait_keyring();
        bus.start_proxy();
        bus.wait_proxy_ready();
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &bus.outer_address);
        bus
    }

    fn start_daemon(socket: &Path) -> Child {
        let address = format!("unix:path={}", socket.display());
        let _ = fs::remove_file(socket);
        Command::new("dbus-daemon")
            .args(["--session", &format!("--address={address}"), "--nofork"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("не удалось запустить dbus-daemon")
    }

    fn wait_socket(&mut self, socket: &Path, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            if Instant::now() >= deadline {
                panic!("сокет {what} не появился: {}", socket.display());
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn feed_keyring_password(&mut self) {
        let child = self.keyring.as_mut().expect("keyring запущен");
        let mut stdin = child.stdin.take().expect("stdin keyring");
        stdin.write_all(KEYRING_PASSWORD.as_bytes()).expect("пароль фикстуры");
    }

    fn wait_keyring(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(child) = self.keyring.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    panic!("gnome-keyring-daemon завершился до готовности: {status}");
                }
            }
            let status = Command::new("timeout")
                .args(["2", "gdbus", "wait", "--session", "org.freedesktop.secrets"])
                .env("DBUS_SESSION_BUS_ADDRESS", &self.inner_address)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("не удалось выполнить gdbus");
            if status.success() {
                return;
            }
            if Instant::now() >= deadline {
                panic!("org.freedesktop.secrets не появился на внутреннем D-Bus");
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn start_proxy(&mut self) {
        let log = fs::File::create(self.work.path().join("proxy.log")).expect("proxy log");
        let log_err = log.try_clone().expect("proxy log clone");
        let child = Command::new("python3")
            .arg(script_path())
            .args(["--outer", &self.outer_address, "--inner", &self.inner_address])
            .arg("--control")
            .arg(&self.control_dir)
            .arg("--ready")
            .arg(&self.ready_path)
            .env("DBUS_SESSION_BUS_ADDRESS", &self.outer_address)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .expect("не удалось запустить secret_service_proxy.py");
        self.proxy = Some(child);
    }

    fn wait_proxy_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.ready_path.exists() {
            if let Some(child) = self.proxy.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    let log = fs::read_to_string(self.work.path().join("proxy.log")).unwrap_or_default();
                    panic!("secret_service_proxy завершился до готовности: {status}: {log}");
                }
            }
            if Instant::now() >= deadline {
                panic!("secret_service_proxy не сообщил о готовности");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn arm_faults(&self, faults: &[Fault]) {
        let blocks: Vec<String> = faults
            .iter()
            .map(|fault| {
                format!(
                    "method={}\ninterface={}\nmode={}\nerror=org.freedesktop.DBus.Error.ServiceUnknown\nremaining={}\n",
                    fault.method, fault.interface, fault.mode, fault.remaining
                )
            })
            .collect();
        let content = blocks.join("--\n");
        let path = self.control_dir.join("fault.control");
        let tmp = self.control_dir.join("fault.control.tmp");
        fs::write(&tmp, content).expect("запись fault.control");
        fs::rename(&tmp, &path).expect("переименование fault.control");
    }

    pub fn clear_faults(&self) {
        let _ = fs::remove_file(self.control_dir.join("fault.control"));
    }

    pub fn stats(&self) -> HashMap<String, u64> {
        let mut stats = HashMap::new();
        let Ok(text) = fs::read_to_string(self.control_dir.join("stats.txt")) else {
            return stats;
        };
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if let Ok(value) = value.parse::<u64>() {
                    stats.insert(key.to_string(), value);
                }
            }
        }
        stats
    }

    pub fn stat(&self, kind: &str, interface: &str, method: &str) -> u64 {
        self.stats().get(&format!("{kind}.{interface}.{method}")).copied().unwrap_or(0)
    }

    pub fn property_stat(&self, interface: &str, property: &str) -> u64 {
        self.stats().get(&format!("prop.{interface}.{property}")).copied().unwrap_or(0)
    }

    /// Reads all matching synthetic values directly on the inner bus, bypassing
    /// the proxy. Values are sorted so assertions do not depend on item order.
    pub fn direct_search_values(&self, key: &str) -> Vec<String> {
        let connection =
            zbus::block_on(zbus::connection::Builder::address(self.inner_address.as_str()).build())
                .expect("прямое подключение к внутреннему D-Bus");
        let service = SecretService::connect_with_existing(EncryptionType::Dh, connection)
            .expect("прямая DH-сессия с keyring");
        let collection = service.get_default_collection().expect("default collection");
        collection.ensure_unlocked().expect("unlocked collection");
        let attributes = HashMap::from([("application", "bratsk"), ("profile", key)]);
        let items = collection.search_items(attributes).expect("поиск записей");
        let mut values: Vec<String> = items
            .iter()
            .map(|item| {
                let bytes = item.get_secret().expect("чтение секрета");
                String::from_utf8(bytes).expect("UTF-8 синтетического секрета")
            })
            .collect();
        values.sort();
        values
    }

    /// Reads the real keyring directly on the inner bus, bypassing the proxy.
    /// Returns (number of matching items, value when there is exactly one).
    pub fn direct_search(&self, key: &str) -> (usize, Option<String>) {
        let values = self.direct_search_values(key);
        let count = values.len();
        let value = if count == 1 { values.into_iter().next() } else { None };
        (count, value)
    }

    /// Creates an extra synthetic item with the same profile attributes,
    /// bypassing the store, to verify that confirmation does not hide or
    /// delete duplicates.
    pub fn direct_create(&self, key: &str, value: &str) {
        let connection =
            zbus::block_on(zbus::connection::Builder::address(self.inner_address.as_str()).build())
                .expect("прямое подключение к внутреннему D-Bus");
        let service = SecretService::connect_with_existing(EncryptionType::Dh, connection)
            .expect("прямая DH-сессия с keyring");
        let collection = service.get_default_collection().expect("default collection");
        collection.ensure_unlocked().expect("unlocked collection");
        let attributes = HashMap::from([("application", "bratsk"), ("profile", key)]);
        collection
            .create_item(key, attributes, value.as_bytes(), false, "text/plain; charset=utf-8")
            .expect("создание дубликата");
    }
}

impl Drop for ProxyBus {
    fn drop(&mut self) {
        for child in [&mut self.proxy, &mut self.keyring, &mut self.outer_bus, &mut self.inner_bus] {
            if let Some(mut child) = child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}
