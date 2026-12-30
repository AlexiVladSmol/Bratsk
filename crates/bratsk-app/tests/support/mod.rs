//! Общие управляемые задержки и подделка `SystemOps` для регрессионных
//! сценариев движка (B03). Только синтетические данные, без реальной сети и ОС.

#![allow(dead_code)]

use std::io;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bratsk_app::{Engine, Mode, Settings, Status};
use bratsk_core::{ProxyKind, ProxyProfile};
use bratsk_platform::{RouteSpec, SystemOps, SystemProxyState};
use tokio::runtime::{Builder, Runtime};

pub fn runtime(worker_threads: usize) -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .thread_name("bratsk-test-rt")
        .build()
        .unwrap()
}

/// Рантайм, который не исполняет задачи, пока его явно не запустят через
/// `block_on`. Позволяет детерминированно отменить запуск до первого шага
/// задачи (статус уже `Starting`, токен отмены уже опубликован).
pub fn current_thread_runtime() -> Runtime {
    Builder::new_current_thread().enable_all().thread_name("bratsk-test-rt-current").build().unwrap()
}

pub fn socks_profile(name: &str, host: &str, port: u16) -> ProxyProfile {
    ProxyProfile {
        name: name.into(),
        kind: ProxyKind::Socks5,
        host: host.into(),
        port,
        username: None,
        password: None,
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

pub fn settings_with_profile(name: &str, mode: Mode) -> Settings {
    Settings {
        listen: "127.0.0.1:0".parse().unwrap(),
        mode,
        active_profile: Some(name.into()),
        profiles: vec![socks_profile(name, "127.0.0.1", 1080)],
        ..Settings::default()
    }
}

pub fn settings(mode: Mode) -> Settings {
    settings_with_profile("тест", mode)
}

pub fn engine(rt: &Runtime, dir: &Path, ops: Arc<FakeOps>) -> Engine {
    let mut e = Engine::new(rt.handle().clone(), dir.to_path_buf(), ops);
    e.protect = false;
    e
}

pub fn original_proxy() -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some("corp-proxy.test:8080".into()),
        bypass: Some("<local>".into()),
        auto_config_url: None,
        ..Default::default()
    }
}

/// Барьер для управляемой задержки внутри синхронной операции `SystemOps`.
/// `enter` блокирует вызывающий поток до `release` (с предохранителем, чтобы
/// ошибка теста не подвесила рантайм навсегда).
pub struct Gate {
    inner: Mutex<GateState>,
    cv: Condvar,
}

struct GateState {
    reached: bool,
    released: bool,
}

impl Gate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(GateState { reached: false, released: false }),
            cv: Condvar::new(),
        })
    }

    pub fn enter(&self) {
        let mut g = self.inner.lock().unwrap();
        g.reached = true;
        self.cv.notify_all();
        let started = Instant::now();
        while !g.released {
            let left = Duration::from_secs(5).saturating_sub(started.elapsed());
            if left.is_zero() {
                break;
            }
            let (guard, _) = self.cv.wait_timeout(g, left).unwrap();
            g = guard;
        }
    }

    pub fn wait_reached(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.inner.lock().unwrap();
        while !g.reached {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self.cv.wait_timeout(g, deadline - now).unwrap();
            g = guard;
        }
        true
    }

    pub fn is_reached(&self) -> bool {
        self.inner.lock().unwrap().reached
    }

    pub fn release(&self) {
        let mut g = self.inner.lock().unwrap();
        g.released = true;
        self.cv.notify_all();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Read,
    Write(SystemProxyState),
}

type Predicate = Box<dyn Fn(&SystemProxyState) -> bool + Send + Sync>;

struct WriteBlock {
    pred: Predicate,
    gate: Arc<Gate>,
}

struct FailWrite {
    pred: Predicate,
    kind: io::ErrorKind,
    message: String,
}

pub struct FakeOps {
    state: Mutex<SystemProxyState>,
    calls: Mutex<Vec<Call>>,
    read_gate: Mutex<Option<Arc<Gate>>>,
    write_blocks: Mutex<Vec<WriteBlock>>,
    fail_writes: Mutex<Vec<FailWrite>>,
    fail_reads: Mutex<Vec<(io::ErrorKind, String)>>,
    delete_route_gate: Mutex<Option<Arc<Gate>>>,
}

impl FakeOps {
    pub fn new(initial: SystemProxyState) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(initial),
            calls: Mutex::new(Vec::new()),
            read_gate: Mutex::new(None),
            write_blocks: Mutex::new(Vec::new()),
            fail_writes: Mutex::new(Vec::new()),
            fail_reads: Mutex::new(Vec::new()),
            delete_route_gate: Mutex::new(None),
        })
    }

    pub fn current(&self) -> SystemProxyState {
        self.state.lock().unwrap().clone()
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    pub fn writes(&self) -> Vec<SystemProxyState> {
        self.calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::Write(s) => Some(s),
                Call::Read => None,
            })
            .collect()
    }

    /// Задержать следующее чтение системного прокси.
    pub fn block_next_read(&self, gate: Arc<Gate>) {
        *self.read_gate.lock().unwrap() = Some(gate);
    }

    /// Задержать следующую запись, подходящую под условие (один раз).
    pub fn block_next_write(
        &self,
        pred: impl Fn(&SystemProxyState) -> bool + Send + Sync + 'static,
        gate: Arc<Gate>,
    ) {
        self.write_blocks.lock().unwrap().push(WriteBlock { pred: Box::new(pred), gate });
    }

    /// Завершить следующую подходящую запись ошибкой (один раз).
    pub fn fail_next_write(
        &self,
        pred: impl Fn(&SystemProxyState) -> bool + Send + Sync + 'static,
        kind: io::ErrorKind,
        message: &str,
    ) {
        self.fail_writes.lock().unwrap().push(FailWrite {
            pred: Box::new(pred),
            kind,
            message: message.into(),
        });
    }

    pub fn fail_next_read(&self, kind: io::ErrorKind, message: &str) {
        self.fail_reads.lock().unwrap().push((kind, message.into()));
    }

    /// Задержать следующее удаление маршрута (например, при восстановлении
    /// журнала прошлого сеанса).
    pub fn block_next_delete_route(&self, gate: Arc<Gate>) {
        *self.delete_route_gate.lock().unwrap() = Some(gate);
    }
}

impl SystemOps for FakeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        self.calls.lock().unwrap().push(Call::Read);
        let gate = self.read_gate.lock().unwrap().take();
        if let Some(g) = gate {
            g.enter();
        }
        if let Some((kind, message)) = self.fail_reads.lock().unwrap().pop() {
            return Err(io::Error::new(kind, message));
        }
        Ok(self.current())
    }

    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        self.calls.lock().unwrap().push(Call::Write(s.clone()));
        let gate = {
            let mut blocks = self.write_blocks.lock().unwrap();
            blocks.iter().position(|b| (b.pred)(s)).map(|i| blocks.remove(i).gate)
        };
        if let Some(g) = gate {
            g.enter();
        }
        {
            let mut fails = self.fail_writes.lock().unwrap();
            if let Some(i) = fails.iter().position(|f| (f.pred)(s)) {
                let f = fails.remove(i);
                return Err(io::Error::new(f.kind, f.message));
            }
        }
        *self.state.lock().unwrap() = s.clone();
        Ok(())
    }

    fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }

    fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
        let gate = self.delete_route_gate.lock().unwrap().take();
        if let Some(g) = gate {
            g.enter();
        }
        Ok(())
    }

    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
}

pub fn wait_for(e: &Engine, pred: impl Fn(&Status) -> bool, timeout: Duration) -> Status {
    let deadline = Instant::now() + timeout;
    loop {
        let s = e.status();
        if pred(&s) {
            return s;
        }
        if Instant::now() >= deadline {
            panic!("не дождались статуса за {timeout:?}, сейчас {s:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn wait_inactive(e: &Engine, timeout: Duration) -> Status {
    wait_for(e, |s| !s.is_active(), timeout)
}

pub fn journal_exists(dir: &Path) -> bool {
    dir.join("journal.json").exists()
}

/// Синтетический журнал прошлого сеанса с одним маршрутом: восстановление
/// вызывает только `delete_route`, не меняя системный прокси.
pub fn write_recovery_journal(dir: &Path) {
    let json = r#"{
  "version": 1,
  "pid": 1,
  "created_unix": 0,
  "changes": [
    {
      "kind": "route",
      "route": {
        "prefix": "198.51.100.7/32",
        "if_index": 7,
        "next_hop": "198.51.100.1",
        "metric": 0
      }
    }
  ]
}"#;
    std::fs::write(dir.join("journal.json"), json).unwrap();
}
