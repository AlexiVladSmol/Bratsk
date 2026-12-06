//! Движок: запуск и остановка проксирования в фоне.
//!
//! Окно вызывает `start()`/`stop()` и раз в полсекунды читает `status()` и
//! `stats()`. Вся работа идёт в задачах tokio; изменения системы проходят
//! через журнал [`SystemChanges`] и откатываются при остановке, ошибке или
//! панике (а после аварии — при следующем запуске, см. `recover()`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bratsk_core::dialer::{Dialer, DirectDialer};
use bratsk_core::inbound::LocalProxy;
use bratsk_core::relay::{Stats, StatsSnapshot};
use bratsk_core::{ProxyProfile, TargetAddr, Upstream};
use bratsk_platform::journal::JournalError;
use bratsk_platform::{RecoveryReport, SystemChanges, SystemOps, SystemProxyState};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::settings::{Mode, Settings};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Stopped,
    Starting,
    Running {
        profile: String,
        listen: SocketAddr,
        mode: Mode,
        since: Instant,
    },
    Stopping,
    /// Последний запуск завершился ошибкой (текст — для пользователя).
    Failed(String),
}

impl Status {
    pub fn is_active(&self) -> bool {
        matches!(self, Status::Starting | Status::Running { .. } | Status::Stopping)
    }
}

struct Shared {
    status: Mutex<Status>,
    stats: Mutex<Option<Arc<Stats>>>,
    cancel: Mutex<Option<CancellationToken>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

pub struct Engine {
    rt: Handle,
    shared: Arc<Shared>,
    state_dir: PathBuf,
    ops: Arc<dyn SystemOps>,
    /// Привязывать сокеты к физическому интерфейсу (Windows).
    pub protect: bool,
}

impl Engine {
    pub fn new(rt: Handle, state_dir: PathBuf, ops: Arc<dyn SystemOps>) -> Self {
        Self {
            rt,
            shared: Arc::new(Shared {
                status: Mutex::new(Status::Stopped),
                stats: Mutex::new(None),
                cancel: Mutex::new(None),
                task: Mutex::new(None),
            }),
            state_dir,
            ops,
            protect: true,
        }
    }

    pub fn status(&self) -> Status {
        self.shared.status.lock().unwrap().clone()
    }

    pub fn stats(&self) -> Option<StatsSnapshot> {
        self.shared.stats.lock().unwrap().as_ref().map(|s| s.snapshot())
    }

    /// Откат изменений, оставшихся после аварийного завершения (вызывать при старте приложения).
    pub fn recover(&self) -> Result<Option<RecoveryReport>, JournalError> {
        let (changes, report) = SystemChanges::begin(&self.state_dir, self.ops.clone())?;
        drop(changes);
        Ok(report)
    }

    /// Запуск с профилем `settings.active()`.
    pub fn start(&self, settings: &Settings) -> Result<(), String> {
        let profile = settings.active().cloned().ok_or("не выбран профиль подключения")?;
        profile.validate().map_err(|e| e.to_string())?;
        if !settings.mode.available() {
            return Err(format!("режим «{}» появится на следующих этапах", settings.mode.label()));
        }
        {
            let mut st = self.shared.status.lock().unwrap();
            if st.is_active() {
                return Err("уже запущено".into());
            }
            *st = Status::Starting;
        }
        let token = CancellationToken::new();
        *self.shared.cancel.lock().unwrap() = Some(token.clone());
        let job = Job {
            shared: self.shared.clone(),
            profile,
            listen: settings.listen,
            bypass: settings.bypass.clone(),
            mode: settings.mode,
            state_dir: self.state_dir.clone(),
            ops: self.ops.clone(),
            protect: self.protect,
        };
        let handle = self.rt.spawn(job.run(token));
        *self.shared.task.lock().unwrap() = Some(handle);
        Ok(())
    }

    pub fn stop(&self) {
        if let Some(t) = self.shared.cancel.lock().unwrap().take() {
            let mut st = self.shared.status.lock().unwrap();
            if st.is_active() {
                *st = Status::Stopping;
            }
            t.cancel();
        }
    }

    /// Остановка с ожиданием отката (закрытие окна). Нельзя вызывать из задачи tokio.
    pub fn shutdown(&self, timeout: Duration) {
        self.stop();
        if let Some(task) = self.shared.task.lock().unwrap().take() {
            let _ = self.rt.block_on(async { tokio::time::timeout(timeout, task).await });
        }
    }

    /// Проверка профиля: туннель до `target`. Результат придёт в канал.
    pub fn check(
        &self,
        profile: ProxyProfile,
        target: String,
    ) -> oneshot::Receiver<Result<Duration, String>> {
        let (tx, rx) = oneshot::channel();
        let protect = self.protect;
        self.rt.spawn(async move {
            let res = async {
                let target = TargetAddr::parse(&target, Some(443)).map_err(|e| e.to_string())?;
                let dialer = make_dialer(protect, &[&profile]).await;
                let up = Upstream::new(profile.clone(), dialer).map_err(|e| e.to_string())?;
                up.probe(&target).await.map_err(|e| e.to_string())
            }
            .await;
            match &res {
                Ok(d) => info!("проверка «{}»: OK, {} мс", profile.name, d.as_millis()),
                Err(e) => warn!("проверка «{}»: {e}", profile.name),
            }
            let _ = tx.send(res);
        });
        rx
    }
}

/// Dialer для соединений к прокси: на Windows — защищённый (физический интерфейс),
/// имена прокси разрешаются заранее.
pub async fn make_dialer(protect: bool, profiles: &[&ProxyProfile]) -> Arc<dyn Dialer> {
    if protect {
        if let Some(d) = bratsk_platform::protected_dialer() {
            for p in profiles {
                match d.pin_host(&p.host, p.port).await {
                    Ok(ips) => info!("прокси «{}»: {} → {:?}", p.name, p.host, ips),
                    Err(e) => warn!("прокси «{}»: не удалось разрешить {}: {e}", p.name, p.host),
                }
            }
            return d;
        }
    }
    Arc::new(DirectDialer::default())
}

struct Job {
    shared: Arc<Shared>,
    profile: ProxyProfile,
    listen: SocketAddr,
    bypass: String,
    mode: Mode,
    state_dir: PathBuf,
    ops: Arc<dyn SystemOps>,
    protect: bool,
}

impl Job {
    async fn run(self, token: CancellationToken) {
        let shared = self.shared.clone();
        let result = self.run_inner(token).await;
        *shared.cancel.lock().unwrap() = None;
        *shared.status.lock().unwrap() = match result {
            Ok(()) => Status::Stopped,
            Err(e) => {
                error!("{e}");
                Status::Failed(e)
            }
        };
    }

    async fn run_inner(self, token: CancellationToken) -> Result<(), String> {
        let name = self.profile.name.clone();
        let dialer = make_dialer(self.protect, &[&self.profile]).await;
        let upstream = Upstream::new(self.profile, dialer).map_err(|e| e.to_string())?;
        let listener = TcpListener::bind(self.listen).await.map_err(|e| {
            format!(
                "не удалось занять {}: {e} (порт занят другой программой или вторым Bratsk?)",
                self.listen
            )
        })?;
        let listen = listener.local_addr().map_err(|e| e.to_string())?;

        let mut changes = None;
        if self.mode == Mode::SystemProxy {
            let (mut ch, rec) =
                SystemChanges::begin(&self.state_dir, self.ops.clone()).map_err(|e| match e {
                    JournalError::AlreadyRunning(_) => "Bratsk уже запущен в другом окне".to_string(),
                    e => e.to_string(),
                })?;
            if let Some(r) = rec {
                warn!("откатаны изменения прошлого сеанса: {:?}; ошибки: {:?}", r.undone, r.failed);
            }
            let mut server = listen;
            if server.ip().is_unspecified() {
                server.set_ip([127, 0, 0, 1].into());
            }
            ch.set_system_proxy(&SystemProxyState {
                enabled: true,
                server: Some(server.to_string()),
                bypass: Some(self.bypass.clone()),
                auto_config_url: None,
                ..Default::default()
            })
            .map_err(|e| format!("не удалось включить системный прокси: {e}"))?;
            changes = Some(ch);
        }

        let proxy = LocalProxy::new(Arc::new(upstream));
        *self.shared.stats.lock().unwrap() = Some(proxy.stats());
        *self.shared.status.lock().unwrap() =
            Status::Running { profile: name.clone(), listen, mode: self.mode, since: Instant::now() };
        info!("запущено: профиль «{name}», режим «{}», {listen}", self.mode.label());

        let served = proxy.serve(listener, token).await;

        if let Some(ch) = changes {
            let r = ch.rollback();
            if r.is_clean() {
                info!("системные настройки восстановлены");
            } else {
                warn!("не всё удалось откатить (повтор при следующем запуске): {:?}", r.failed);
            }
        }
        info!("остановлено");
        served.map_err(|e| e.to_string())
    }
}
