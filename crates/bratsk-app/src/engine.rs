//! Движок: запуск и остановка проксирования в фоне.
//!
//! Окно вызывает `start()`/`stop()` и раз в полсекунды читает `status()` и
//! `stats()`. Вся работа идёт в задачах tokio; блокирующие операции ОС и
//! чтение файла CA вынесены в пул blocking-задач, чтобы не занимать рабочие
//! потоки Tokio. Изменения системы проходят через журнал [`SystemChanges`] и
//! откатываются этой же задачей запуска при остановке, ошибке или отмене
//! (а после аварии — при следующем запуске, см. `recover()`).
//!
//! Состояние, отмена и статистика одного запуска принадлежат записи
//! [`ActiveRun`] с уникальным номером: старый запуск не может изменить
//! состояние или статистику нового. `shutdown(timeout)` задаёт единый бюджет
//! ожидания завершения задачи вместе с откатом; по истечении срока задача
//! продолжает работу, статус остаётся `Stopping`, и ожидание можно повторить.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bratsk_core::dialer::{Dialer, DirectDialer};
use bratsk_core::inbound::{check_listen_policy, system_proxy_addr, LocalProxy};
use bratsk_core::relay::{Stats, StatsSnapshot};
use bratsk_core::{ProxyProfile, TargetAddr, Upstream};
use bratsk_platform::journal::JournalError;
use bratsk_platform::{RecoveryReport, SystemChanges, SystemOps, SystemProxyState};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::{oneshot, watch};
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

/// Исход ожидания [`Engine::shutdown`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// Задача запуска завершилась, откат (если требовался) выполнен.
    Completed,
    /// За отведённый срок задача не завершилась. Она продолжает работу в
    /// фоне, статус остаётся `Stopping`, а повторный `shutdown` снова ждёт
    /// завершения той же задачи.
    TimedOut,
}

/// Состояние текущего (или последнего) запуска.
struct ActiveRun {
    id: u64,
    cancel: CancellationToken,
    /// `true` выставляется, когда задача запуска полностью завершилась
    /// (включая откат системных изменений).
    done: watch::Sender<bool>,
}

struct State {
    status: Status,
    stats: Option<Arc<Stats>>,
    next_id: u64,
    active: Option<ActiveRun>,
}

struct Shared {
    state: Mutex<State>,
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
                state: Mutex::new(State { status: Status::Stopped, stats: None, next_id: 0, active: None }),
            }),
            state_dir,
            ops,
            protect: true,
        }
    }

    pub fn status(&self) -> Status {
        self.shared.state.lock().unwrap().status.clone()
    }

    pub fn stats(&self) -> Option<StatsSnapshot> {
        self.shared.state.lock().unwrap().stats.as_ref().map(|s| s.snapshot())
    }

    /// Откат изменений, оставшихся после аварийного завершения (вызывать при старте приложения).
    pub fn recover(&self) -> Result<Option<RecoveryReport>, JournalError> {
        let (changes, report) = SystemChanges::begin(&self.state_dir, self.ops.clone())?;
        drop(changes);
        Ok(report)
    }

    /// Запуск с профилем `settings.active()`.
    ///
    /// По умолчанию разрешены только loopback-адреса: внешний адрес или
    /// wildcard отклоняются до открытия слушателя и изменения системных
    /// настроек. Для явно разрешённого внешнего доступа используйте
    /// [`Engine::start_with_external_access`].
    pub fn start(&self, settings: &Settings) -> Result<(), String> {
        self.start_with_policy(settings, false)
    }

    /// Запуск с явным разовым разрешением на внешний адрес или wildcard.
    ///
    /// Согласие не сохраняется: каждый запуск с таким адресом требует нового
    /// явного разрешения. Во всём остальном поведение совпадает с [`Engine::start`].
    pub fn start_with_external_access(&self, settings: &Settings) -> Result<(), String> {
        self.start_with_policy(settings, true)
    }

    fn start_with_policy(&self, settings: &Settings, allow_external: bool) -> Result<(), String> {
        let profile = settings.active().cloned().ok_or("не выбран профиль подключения")?;
        profile.validate().map_err(|e| e.to_string())?;
        if !settings.mode.available() {
            return Err(format!("режим «{}» появится на следующих этапах", settings.mode.label()));
        }
        let token = CancellationToken::new();
        let (done_tx, _) = watch::channel(false);
        let mut st = self.shared.state.lock().unwrap();
        if st.status.is_active() || st.active.is_some() {
            return Err("уже запущено".into());
        }
        // Общая политика адресов до открытия слушателя и изменений ОС.
        check_listen_policy(settings.listen, allow_external).map_err(|e| e.to_string())?;
        let id = st.next_id;
        st.next_id = st.next_id.wrapping_add(1);
        st.status = Status::Starting;
        st.stats = None;
        st.active = Some(ActiveRun { id, cancel: token.clone(), done: done_tx.clone() });
        let job = Job {
            shared: self.shared.clone(),
            id,
            profile,
            listen: settings.listen,
            allow_external,
            bypass: settings.bypass.clone(),
            mode: settings.mode,
            state_dir: self.state_dir.clone(),
            ops: self.ops.clone(),
            protect: self.protect,
        };
        self.rt.spawn(job.run(token, done_tx));
        Ok(())
    }

    pub fn stop(&self) {
        let mut st = self.shared.state.lock().unwrap();
        let Some(cancel) = st.active.as_ref().map(|r| r.cancel.clone()) else { return };
        if st.status.is_active() {
            st.status = Status::Stopping;
        }
        cancel.cancel();
    }

    /// Остановка с ожиданием отката (закрытие окна). Нельзя вызывать из задачи tokio.
    ///
    /// Ожидание ограничено общим бюджетом `timeout`: в него входит и текущая
    /// блокирующая операция, и откат. При истечении срока задача не теряется —
    /// статус остаётся `Stopping`, а повторный вызов продолжает ожидание.
    pub fn shutdown(&self, timeout: Duration) -> ShutdownOutcome {
        self.stop();
        let mut done = {
            let st = self.shared.state.lock().unwrap();
            match st.active.as_ref() {
                Some(run) => run.done.subscribe(),
                None => return ShutdownOutcome::Completed,
            }
        };
        let waited = self.rt.block_on(async move {
            tokio::time::timeout(timeout, async move {
                loop {
                    if *done.borrow_and_update() {
                        return;
                    }
                    if done.changed().await.is_err() {
                        return;
                    }
                }
            })
            .await
        });
        match waited {
            Ok(()) => ShutdownOutcome::Completed,
            Err(_) => {
                warn!(
                    "остановка не завершилась за {:?}; восстановление продолжается, статус остаётся Stopping",
                    timeout
                );
                ShutdownOutcome::TimedOut
            }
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
                let check_profile = profile.clone();
                let up = tokio::task::spawn_blocking(move || Upstream::new(check_profile, dialer))
                    .await
                    .map_err(|e| format!("не удалось подготовить подключение: {e}"))?
                    .map_err(|e| e.to_string())?;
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
        // Создание защищённого dialer может обращаться к таблице маршрутов ОС.
        let protected =
            tokio::task::spawn_blocking(bratsk_platform::protected_dialer).await.unwrap_or_else(|e| {
                warn!("не удалось подготовить защищённый dialer: {e}");
                None
            });
        if let Some(d) = protected {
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
    id: u64,
    profile: ProxyProfile,
    listen: SocketAddr,
    allow_external: bool,
    bypass: String,
    mode: Mode,
    state_dir: PathBuf,
    ops: Arc<dyn SystemOps>,
    protect: bool,
}

/// Страховка на случай паники задачи: освобождает запись запуска и будит
/// ожидающих `shutdown`, чтобы незавершённая работа не потеряла управление.
struct FinishGuard {
    shared: Arc<Shared>,
    id: u64,
    done: watch::Sender<bool>,
    armed: bool,
}

impl Drop for FinishGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut st = self.shared.state.lock().unwrap();
            if st.active.as_ref().map(|r| r.id) == Some(self.id) {
                st.active = None;
                if st.status.is_active() {
                    st.status = Status::Failed("задача запуска завершилась неожиданно".into());
                }
            }
        }
        self.done.send_replace(true);
    }
}

impl Job {
    async fn run(self, token: CancellationToken, done: watch::Sender<bool>) {
        let shared = self.shared.clone();
        let id = self.id;
        let mut guard = FinishGuard { shared: shared.clone(), id, done, armed: true };
        let result = self.run_inner(token).await;
        {
            let mut st = shared.state.lock().unwrap();
            if st.active.as_ref().map(|r| r.id) == Some(id) {
                st.active = None;
                st.status = match result {
                    Ok(()) => Status::Stopped,
                    Err(e) => {
                        error!("{e}");
                        Status::Failed(e)
                    }
                };
            } else {
                match result {
                    Ok(()) => info!("завершён устаревший запуск"),
                    Err(e) => warn!("устаревший запуск завершился с ошибкой: {e}"),
                }
            }
        }
        guard.armed = false;
        drop(guard);
    }

    async fn run_inner(self, token: CancellationToken) -> Result<(), String> {
        let mut changes = None;
        let mut published = false;
        let result = self.run_steps(&token, &mut changes, &mut published).await;
        let cleanup = match changes {
            Some(ch) => match rollback_changes(ch).await {
                Ok(report) => rollback_warning(&report),
                Err(e) => Some(e),
            },
            None => None,
        };
        let outcome = match (result, cleanup) {
            (Ok(()), None) => Ok(()),
            (Ok(()), Some(e)) => Err(e),
            (Err(e), None) => Err(e),
            (Err(e), Some(c)) => Err(format!("{e}; {c}")),
        };
        if published {
            info!("остановлено");
        }
        outcome
    }

    async fn run_steps(
        &self,
        token: &CancellationToken,
        changes: &mut Option<SystemChanges>,
        published: &mut bool,
    ) -> Result<(), String> {
        let name = self.profile.name.clone();
        if token.is_cancelled() {
            return Ok(());
        }
        check_listen_policy(self.listen, self.allow_external).map_err(|e| e.to_string())?;
        let dialer = make_dialer(self.protect, &[&self.profile]).await;
        if token.is_cancelled() {
            return Ok(());
        }

        // Чтение файла CA и сборка TLS-конфигурации — не на рабочем потоке Tokio.
        let profile = self.profile.clone();
        let upstream = match tokio::task::spawn_blocking(move || Upstream::new(profile, dialer)).await {
            Ok(res) => res.map_err(|e| e.to_string())?,
            Err(e) => return Err(format!("не удалось подготовить подключение: {e}")),
        };
        if token.is_cancelled() {
            return Ok(());
        }

        let listener = TcpListener::bind(self.listen).await.map_err(|e| {
            format!(
                "не удалось занять {}: {e} (порт занят другой программой или вторым Bratsk?)",
                self.listen
            )
        })?;
        let listen = listener.local_addr().map_err(|e| e.to_string())?;
        if token.is_cancelled() {
            return Ok(());
        }

        if self.mode == Mode::SystemProxy {
            let dir = self.state_dir.clone();
            let ops = self.ops.clone();
            let (mut ch, rec) =
                match tokio::task::spawn_blocking(move || SystemChanges::begin(&dir, ops)).await {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        return Err(match e {
                            JournalError::AlreadyRunning(_) => "Bratsk уже запущен в другом окне".to_string(),
                            e => e.to_string(),
                        })
                    }
                    Err(e) => return Err(format!("не удалось открыть журнал изменений: {e}")),
                };
            if let Some(r) = rec {
                warn!("откатаны изменения прошлого сеанса: {:?}; ошибки: {:?}", r.undone, r.failed);
            }
            if token.is_cancelled() {
                *changes = Some(ch);
                return Ok(());
            }
            let server = system_proxy_addr(listen);
            let state = SystemProxyState {
                enabled: true,
                server: Some(server.to_string()),
                bypass: Some(self.bypass.clone()),
                auto_config_url: None,
                ..Default::default()
            };
            let (ch, res) = match tokio::task::spawn_blocking(move || {
                let res = ch.set_system_proxy(&state);
                (ch, res)
            })
            .await
            {
                Ok(v) => v,
                Err(e) => return Err(format!("не удалось включить системный прокси: {e}")),
            };
            *changes = Some(ch);
            res.map_err(|e| format!("не удалось включить системный прокси: {e}"))?;
            if token.is_cancelled() {
                // Поздняя установка прокси не остаётся: run_inner выполнит откат
                // до публикации Running и завершения запуска.
                return Ok(());
            }
        }

        let proxy = LocalProxy::new(Arc::new(upstream));
        let running = {
            let mut st = self.shared.state.lock().unwrap();
            let current = st.active.as_ref().map(|r| r.id) == Some(self.id)
                && st.status == Status::Starting
                && !token.is_cancelled();
            if current {
                st.stats = Some(proxy.stats());
                st.status =
                    Status::Running { profile: name.clone(), listen, mode: self.mode, since: Instant::now() };
            }
            current
        };
        if !running {
            return Ok(());
        }
        *published = true;
        info!("запущено: профиль «{name}», режим «{}», {listen}", self.mode.label());

        let served = proxy.serve(listener, token.clone()).await;
        served.map_err(|e| e.to_string())
    }
}

async fn rollback_changes(changes: SystemChanges) -> Result<RecoveryReport, String> {
    match tokio::task::spawn_blocking(move || changes.rollback()).await {
        Ok(report) => {
            if report.is_clean() {
                info!("системные настройки восстановлены");
            } else {
                warn!("не всё удалось откатить (повтор при следующем запуске): {:?}", report.failed);
            }
            Ok(report)
        }
        Err(e) => {
            warn!("откат системных настроек прерван: {e}");
            Err(format!("откат системных настроек прерван: {e}"))
        }
    }
}

fn rollback_warning(report: &RecoveryReport) -> Option<String> {
    if report.is_clean() {
        None
    } else {
        Some(format!("не всё удалось откатить (повтор при следующем запуске): {}", report.failed.join("; ")))
    }
}
