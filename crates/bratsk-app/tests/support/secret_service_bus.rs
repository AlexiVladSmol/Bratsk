// Изолированный сеанс D-Bus и GNOME Keyring во временном каталоге для
// проверок Secret Service. Пользовательское хранилище и сеанс не затрагиваются,
// используются только синтетические пароли.
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const KEYRING_PASSWORD: &str = "bratsk-integration-fixture";

pub fn require_tool(name: &str) {
    let status = Command::new("sh")
        .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
        .status()
        .expect("не удалось проверить наличие инструмента");
    if !status.success() {
        panic!("не найден {name}; тест Secret Service недоступен в этой среде");
    }
}

pub struct IsolatedBus {
    work: PathBuf,
    bus: Child,
    keyring: Child,
}

impl IsolatedBus {
    pub fn start(work: PathBuf) -> Self {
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

    pub fn restart(mut self) -> Self {
        self.stop_children();
        let work = self.work.clone();
        let bus = Self::start_bus(&work);
        let keyring = Self::start_keyring();
        let next = Self { work, bus, keyring };
        next.wait_ready();
        next
    }

    fn signal_keyring(&self, signal: &str) {
        let pid = self.keyring.id().to_string();
        let status = Command::new("kill")
            .args([signal, &pid])
            .status()
            .expect("не удалось отправить сигнал gnome-keyring-daemon");
        assert!(status.success(), "не удалось отправить сигнал {signal} gnome-keyring-daemon");
    }

    /// Приостанавливает службу Secret Service, имитируя зависание D-Bus-метода.
    pub fn suspend_keyring(&self) {
        self.signal_keyring("-STOP");
        thread::sleep(Duration::from_millis(100));
    }

    /// Возобновляет работу приостановленной службы Secret Service.
    pub fn resume_keyring(&self) {
        self.signal_keyring("-CONT");
        thread::sleep(Duration::from_millis(100));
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

pub struct HelloMonitor {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
    reader: Option<thread::JoinHandle<()>>,
}

impl HelloMonitor {
    pub fn start() -> Self {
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

    pub fn count(&self) -> usize {
        self.lines.lock().unwrap().len()
    }

    pub fn finish(self) -> usize {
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
