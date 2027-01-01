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

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bratsk_core::dialer::{Dialer, DirectDialer};
use bratsk_core::inbound::{check_listen_policy, system_proxy_addr, LocalProxy};
use bratsk_core::relay::{SpeedMeter, Stats, StatsSnapshot, TransferRate};
use bratsk_core::{redact_secrets_in_text, ProxyProfile, TargetAddr, Upstream};
use bratsk_platform::journal::{JournalError, Redactor};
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

/// Бюджет ожидания повтора восстановления системного прокси в интерфейсе.
pub const RECOVERY_RETRY_TIMEOUT: Duration = Duration::from_secs(5);

/// Событие фоновой попытки восстановления системного прокси для интерфейса.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryEvent {
    /// Восстановление успешно завершено, журнал изменений закрыт.
    Recovered { undone: Vec<String> },
    /// Восстановление не удалось; журнал сохранён для повторной попытки.
    Failed(String),
    /// Операция восстановления сейчас недоступна.
    Unavailable(String),
    /// За отведённый бюджет восстановление не завершилось; задача продолжается.
    TimedOut(String),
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
    /// Замер скорости для строки состояния; отдельно от счётчиков `Stats`,
    /// чтобы посторонние вызовы `Stats::speed()` его не сбивали.
    speed: SpeedMeter,
    next_id: u64,
    active: Option<ActiveRun>,
}

/// Состояние восстановления системного прокси и фоновых повторов отката.
#[derive(Default)]
struct RecoveryState {
    /// Последняя неразрешённая ошибка восстановления (текст для пользователя).
    failure: Option<String>,
    /// Текст последней ошибки восстановления, сохраняемый и после успешного
    /// устранения, чтобы интерфейс при `Recovered` снимал только своё
    /// уведомление, а не постороннюю постоянную ошибку.
    last_failure: Option<String>,
    retry_running: bool,
    retry_started: Option<Instant>,
    retry_timeout_reported: bool,
    /// События для интерфейса; очередь ограничена, чтобы не расти без предела.
    events: VecDeque<RecoveryEvent>,
}

impl RecoveryState {
    fn set_failure(&mut self, message: String) {
        self.failure = Some(message.clone());
        self.last_failure = Some(message);
    }

    fn push_event(&mut self, event: RecoveryEvent) {
        const MAX_EVENTS: usize = 8;
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
}

/// Общий список редактирования: секреты всех профилей и несохранённых
/// учётных данных формы. Значения заменяются от длинных к коротким, чтобы
/// короткий логин не разрезал пару или Basic-токен.
#[derive(Default)]
struct RedactionState {
    profile_secrets: Vec<String>,
    extra_secrets: Vec<String>,
    combined: Vec<String>,
}

impl RedactionState {
    fn rebuild(&mut self) {
        self.combined.clear();
        self.combined.extend(self.profile_secrets.iter().cloned());
        self.combined.extend(self.extra_secrets.iter().cloned());
        self.combined.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    }

    fn set_profiles(&mut self, profiles: &[ProxyProfile]) {
        self.profile_secrets.clear();
        for profile in profiles {
            self.profile_secrets.extend(profile.redaction_secrets());
        }
        self.rebuild();
    }

    fn set_extra(&mut self, extra: &[String]) {
        self.extra_secrets = extra.to_vec();
        self.rebuild();
    }

    fn set_profiles_and_extra(&mut self, profiles: &[ProxyProfile], extra: &[String]) {
        self.profile_secrets.clear();
        for profile in profiles {
            self.profile_secrets.extend(profile.redaction_secrets());
        }
        self.extra_secrets = extra.to_vec();
        self.rebuild();
    }

    fn redact(&self, text: &str) -> String {
        redact_secrets_in_text(text, &self.combined)
    }
}

struct Shared {
    state: Mutex<State>,
    recovery: Mutex<RecoveryState>,
    /// Секреты всех профилей и формы, скрываемые в сообщениях об ошибках
    /// восстановления, статусе и журнале.
    redaction: Mutex<RedactionState>,
}

impl Shared {
    fn lock_recovery(&self) -> std::sync::MutexGuard<'_, RecoveryState> {
        self.recovery.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn redact(&self, text: &str) -> String {
        let redaction = self.redaction.lock().unwrap_or_else(|e| e.into_inner());
        redaction.redact(text)
    }

    fn publish_recovery_failure(&self, message: String) {
        let message = self.redact(&message);
        let mut recovery = self.lock_recovery();
        recovery.set_failure(message.clone());
        recovery.push_event(RecoveryEvent::Failed(message));
    }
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
                state: Mutex::new(State {
                    status: Status::Stopped,
                    stats: None,
                    speed: SpeedMeter::default(),
                    next_id: 0,
                    active: None,
                }),
                recovery: Mutex::new(RecoveryState::default()),
                redaction: Mutex::new(RedactionState::default()),
            }),
            state_dir,
            ops,
            protect: true,
        }
    }

    /// Обновляет секреты всех сохранённых профилей для маскирования в
    /// сообщениях об ошибках восстановления, статусе и журнале. Дополнительные
    /// секреты формы сохраняются. Уже сохранённые ошибки и события очищаются
    /// от секретов новых профилей без изменения состояния.
    pub fn set_redaction_profiles(&self, profiles: &[ProxyProfile]) {
        {
            let mut redaction = self.shared.redaction.lock().unwrap_or_else(|e| e.into_inner());
            redaction.set_profiles(profiles);
        }
        self.update_redacted_state();
    }

    /// Задаёт дополнительные секреты вне сохранённых профилей (например,
    /// логин, пароль и Basic-токен несохранённой формы).
    pub fn set_redaction_extra_secrets(&self, secrets: &[String]) {
        {
            let mut redaction = self.shared.redaction.lock().unwrap_or_else(|e| e.into_inner());
            redaction.set_extra(secrets);
        }
        self.update_redacted_state();
    }

    /// Одновременно обновляет секреты профилей и дополнительные секреты формы.
    pub fn set_redaction_profiles_and_extra_secrets(
        &self,
        profiles: &[ProxyProfile],
        extra_secrets: &[String],
    ) {
        {
            let mut redaction = self.shared.redaction.lock().unwrap_or_else(|e| e.into_inner());
            redaction.set_profiles_and_extra(profiles, extra_secrets);
        }
        self.update_redacted_state();
    }

    fn update_redacted_state(&self) {
        {
            let mut recovery = self.shared.lock_recovery();
            if let Some(failure) = recovery.failure.as_mut() {
                *failure = self.shared.redact(failure);
            }
            if let Some(last_failure) = recovery.last_failure.as_mut() {
                *last_failure = self.shared.redact(last_failure);
            }
            for event in recovery.events.iter_mut() {
                match event {
                    RecoveryEvent::Failed(message)
                    | RecoveryEvent::Unavailable(message)
                    | RecoveryEvent::TimedOut(message) => {
                        *message = self.shared.redact(message);
                    }
                    RecoveryEvent::Recovered { undone } => {
                        for item in undone {
                            *item = self.shared.redact(item);
                        }
                    }
                }
            }
        }
        {
            let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Status::Failed(message) = &mut state.status {
                *message = self.shared.redact(message);
            }
        }
    }

    /// Маскирует известные секреты профилей в тексте сообщения.
    pub fn redact_text(&self, text: &str) -> String {
        self.shared.redact(text)
    }

    fn redactor(&self) -> Redactor {
        redactor_for(self.shared.clone())
    }

    pub fn status(&self) -> Status {
        self.shared.state.lock().unwrap().status.clone()
    }

    /// Номер последнего запрошенного запуска. Увеличивается при каждом новом
    /// `start()`, позволяя GUI отличить новый сеанс выхода от повторных
    /// событий завершения того же сеанса.
    pub fn run_generation(&self) -> u64 {
        self.shared.state.lock().unwrap().next_id
    }

    pub fn stats(&self) -> Option<StatsSnapshot> {
        self.shared.state.lock().unwrap().stats.as_ref().map(|s| s.snapshot())
    }

    /// Текущая скорость передачи для строки состояния GUI.
    ///
    /// Возвращает `None` вне состояния `Running`. Окно измерения хранится в
    /// движке отдельно от счётчиков [`Stats`], поэтому сторонние вызовы
    /// `Stats::speed()` его не сбрасывают. Предполагается один потребитель
    /// (строка состояния); второму независимому потребителю следует взять
    /// [`Engine::stats`] и вести собственный [`SpeedMeter`].
    pub fn speed(&self) -> Option<TransferRate> {
        let mut st = self.shared.state.lock().unwrap();
        if !matches!(st.status, Status::Running { .. }) {
            return None;
        }
        let snapshot = st.stats.as_ref()?.snapshot();
        Some(st.speed.sample(Instant::now(), snapshot.bytes_up, snapshot.bytes_down))
    }

    /// Откат изменений, оставшихся после аварийного завершения (вызывать при старте приложения).
    pub fn recover(&self) -> Result<Option<RecoveryReport>, JournalError> {
        let result = recover_system_proxy(&self.state_dir, self.ops.clone(), self.redactor());
        self.record_sync_recovery(&result);
        result
    }

    fn record_sync_recovery(&self, result: &Result<Option<RecoveryReport>, JournalError>) {
        let mut recovered_clean = false;
        {
            let mut recovery = self.shared.lock_recovery();
            match result {
                Ok(Some(report)) if report.is_clean() => {
                    let had_failure = recovery.failure.take().is_some();
                    if had_failure {
                        let undone = report.undone.iter().map(|item| self.shared.redact(item)).collect();
                        recovery.push_event(RecoveryEvent::Recovered { undone });
                    }
                    recovered_clean = true;
                }
                Ok(Some(report)) => {
                    let message = self.shared.redact(&recovery_report_error(report));
                    recovery.set_failure(message.clone());
                    recovery.push_event(RecoveryEvent::Failed(message));
                }
                Ok(None) => {
                    recovery.failure = None;
                }
                Err(e) => {
                    let message = self.shared.redact(&recovery_journal_error(e));
                    recovery.set_failure(message.clone());
                    recovery.push_event(RecoveryEvent::Unavailable(message));
                }
            }
        }
        if recovered_clean {
            let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.active.is_none() && matches!(state.status, Status::Failed(_)) {
                state.status = Status::Stopped;
            }
        }
    }

    /// Текст последней неразрешённой ошибки восстановления системного прокси.
    pub fn recovery_failure(&self) -> Option<String> {
        self.shared.lock_recovery().failure.clone()
    }

    /// Текст последней ошибки восстановления, включая уже успешно
    /// устранённые: по нему интерфейс отличает своё уведомление от других
    /// постоянных ошибок при обработке события `Recovered`.
    pub fn last_recovery_failure(&self) -> Option<String> {
        self.shared.lock_recovery().last_failure.clone()
    }

    /// Выполняется ли сейчас фоновая попытка восстановления системного прокси.
    pub fn recovery_retry_running(&self) -> bool {
        self.shared.lock_recovery().retry_running
    }

    /// Забирает события восстановления для интерфейса, проверяя истечение
    /// бюджета текущей попытки. Очередь событий ограничена внутри движка.
    pub fn take_recovery_events(&self) -> Vec<RecoveryEvent> {
        let mut events = Vec::new();
        {
            let mut recovery = self.shared.lock_recovery();
            if recovery.retry_running && !recovery.retry_timeout_reported {
                let timed_out =
                    recovery.retry_started.is_some_and(|started| started.elapsed() >= RECOVERY_RETRY_TIMEOUT);
                if timed_out {
                    recovery.retry_timeout_reported = true;
                    let message = format!(
                        "Повтор восстановления системного прокси не завершился за {:?} (таймаут); \
                         операция продолжается, журнал сохранён для повтора",
                        RECOVERY_RETRY_TIMEOUT
                    );
                    recovery.set_failure(message.clone());
                    recovery.push_event(RecoveryEvent::TimedOut(message));
                }
            }
            events.extend(recovery.events.drain(..));
        }
        events
    }

    /// Запускает однократную фоновую попытку восстановления системного прокси.
    ///
    /// Повторный вызов во время уже идущей попытки не создаёт вторую задачу.
    /// Если движок активен, операция недоступна и возвращается причина.
    pub fn start_recovery_retry(&self) -> Result<(), String> {
        {
            // Единый порядок замков со `start_with_policy`: state → recovery.
            let state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut recovery = self.shared.lock_recovery();
            if state.status.is_active() || state.active.is_some() {
                return Err("Повтор отката недоступен: Bratsk ещё запущен или останавливается".into());
            }
            if recovery.retry_running {
                return Ok(());
            }
            if recovery.failure.is_none() {
                let message: String =
                    "Восстановление системного прокси недоступно: журнал изменений не найден".into();
                recovery.push_event(RecoveryEvent::Unavailable(message));
                return Ok(());
            }
            recovery.retry_running = true;
            recovery.retry_started = Some(Instant::now());
            recovery.retry_timeout_reported = false;
        }
        let shared = self.shared.clone();
        let state_dir = self.state_dir.clone();
        let ops = self.ops.clone();
        let redactor = self.redactor();
        let spawned = std::thread::Builder::new().name("bratsk-recover".into()).spawn(move || {
            let result = recover_system_proxy(&state_dir, ops, redactor);
            apply_recovery_retry_result(&shared, result);
        });
        if let Err(e) = spawned {
            let message = self.shared.redact(&format!("Не удалось запустить повтор отката: {e}"));
            let mut recovery = self.shared.lock_recovery();
            recovery.retry_running = false;
            recovery.retry_started = None;
            recovery.retry_timeout_reported = false;
            recovery.set_failure(message.clone());
            recovery.push_event(RecoveryEvent::Unavailable(message.clone()));
            return Err(message);
        }
        Ok(())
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
        self.set_redaction_profiles(&settings.profiles);
        let profile = settings.active().cloned().ok_or("не выбран профиль подключения")?;
        profile.validate().map_err(|e| e.to_string())?;
        if !settings.mode.available() {
            return Err(format!("режим «{}» появится на следующих этапах", settings.mode.label()));
        }
        let token = CancellationToken::new();
        let (done_tx, _) = watch::channel(false);
        let id = {
            // Единый порядок замков с `start_recovery_retry`: state → recovery.
            let mut st = self.shared.state.lock().unwrap();
            let recovery = self.shared.lock_recovery();
            if recovery.retry_running {
                return Err(
                    "идёт восстановление системного прокси — повторите запуск после завершения".into()
                );
            }
            if st.status.is_active() || st.active.is_some() {
                return Err("уже запущено".into());
            }
            // Общая политика адресов до открытия слушателя и изменений ОС.
            check_listen_policy(settings.listen, allow_external).map_err(|e| e.to_string())?;
            let id = st.next_id;
            st.next_id = st.next_id.wrapping_add(1);
            st.status = Status::Starting;
            st.stats = None;
            st.speed = SpeedMeter::default();
            st.active = Some(ActiveRun { id, cancel: token.clone(), done: done_tx.clone() });
            id
        };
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
        let redactor = self.redactor();
        self.rt.spawn(async move {
            let res = async {
                let target = TargetAddr::parse(target.trim(), Some(443))
                    .map_err(|e| redact_check_error(&profile, &redactor, e))?;
                let dialer = make_dialer(protect, &[&profile]).await;
                let check_profile = profile.clone();
                let up = tokio::task::spawn_blocking(move || Upstream::new(check_profile, dialer))
                    .await
                    .map_err(|e| {
                        let detail = redactor(&profile.redact_secrets(&e.to_string()));
                        format!("не удалось подготовить подключение: {detail}")
                    })?
                    .map_err(|e| redact_check_error(&profile, &redactor, e))?;
                up.probe(&target).await.map_err(|e| redact_check_error(&profile, &redactor, e))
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

/// Редактирует секреты только в полезной нагрузке ошибки, сохраняя метку категории.
fn redact_check_error(profile: &ProxyProfile, redactor: &Redactor, err: bratsk_core::Error) -> String {
    err.redact(|text| redactor(&profile.redact_secrets(text))).to_string()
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

fn recover_system_proxy(
    state_dir: &Path,
    ops: Arc<dyn SystemOps>,
    redactor: Redactor,
) -> Result<Option<RecoveryReport>, JournalError> {
    let (changes, report) = SystemChanges::begin_with_redactor(state_dir, ops, redactor)?;
    changes.keep_journal_for_recovery();
    Ok(report)
}

fn redactor_for(shared: Arc<Shared>) -> Redactor {
    Arc::new(move |text: &str| shared.redact(text))
}

fn recovery_report_error(report: &RecoveryReport) -> String {
    let joined = report.failed.join("; ");
    let unavailable = report
        .failed
        .iter()
        .any(|failure| failure.contains("не поддерживается") || failure.to_lowercase().contains("недоступ"));
    if unavailable {
        format!("Восстановление системного прокси недоступно: {joined}")
    } else {
        format!("не всё удалось откатить (повтор при следующем запуске): {joined}")
    }
}

fn recovery_journal_error(error: &JournalError) -> String {
    format!("Восстановление системного прокси недоступно: {error}")
}

fn apply_recovery_retry_result(shared: &Shared, result: Result<Option<RecoveryReport>, JournalError>) {
    let (failure, event, restored) = match result {
        Ok(Some(report)) if report.is_clean() => {
            let undone: Vec<String> = report.undone.iter().map(|item| shared.redact(item)).collect();
            info!("системные настройки восстановлены повтором отката: {}", undone.join("; "));
            (None, RecoveryEvent::Recovered { undone }, true)
        }
        Ok(Some(report)) => {
            let message = shared.redact(&recovery_report_error(&report));
            warn!("{message}");
            (Some(message.clone()), RecoveryEvent::Failed(message), false)
        }
        Ok(None) => {
            let message: String =
                "Восстановление системного прокси недоступно: журнал изменений не найден".into();
            warn!("{message}");
            (Some(message.clone()), RecoveryEvent::Unavailable(message), false)
        }
        Err(error) => {
            let message = shared.redact(&recovery_journal_error(&error));
            warn!("{message}");
            (Some(message.clone()), RecoveryEvent::Unavailable(message), false)
        }
    };
    {
        // Единый порядок замков с запуском и повтором: state → recovery.
        let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut recovery = shared.lock_recovery();
        recovery.retry_running = false;
        recovery.retry_started = None;
        recovery.retry_timeout_reported = false;
        match failure {
            Some(message) => recovery.set_failure(message),
            None => recovery.failure = None,
        }
        recovery.push_event(event);
        if restored
            && !state.status.is_active()
            && state.active.is_none()
            && matches!(state.status, Status::Failed(_))
        {
            state.status = Status::Stopped;
        }
    }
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
        let mut cleanup_failure = None;
        let cleanup = match changes {
            Some(ch) => match rollback_changes(ch, redactor_for(self.shared.clone())).await {
                Ok(report) => {
                    if report.is_clean() {
                        let mut recovery = self.shared.lock_recovery();
                        if recovery.failure.take().is_some() {
                            let undone = report.undone.iter().map(|item| self.shared.redact(item)).collect();
                            recovery.push_event(RecoveryEvent::Recovered { undone });
                        }
                    } else {
                        cleanup_failure = Some(format!(
                            "не всё удалось откатить (повтор при следующем запуске): {}",
                            report.failed.join("; ")
                        ));
                    }
                    rollback_warning(&report)
                }
                Err(e) => {
                    cleanup_failure = Some(e.clone());
                    Some(e)
                }
            },
            None => None,
        };
        if let Some(message) = cleanup_failure {
            self.shared.publish_recovery_failure(message);
        }
        let outcome = match (result, cleanup) {
            (Ok(()), None) => Ok(()),
            (Ok(()), Some(e)) => Err(e),
            (Err(e), None) => Err(e),
            (Err(e), Some(c)) => Err(format!("{e}; {c}")),
        };
        let outcome = outcome.map_err(|e| self.shared.redact(&e));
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
            let redactor = redactor_for(self.shared.clone());
            let (mut ch, rec) = match tokio::task::spawn_blocking(move || {
                SystemChanges::begin_with_redactor(&dir, ops, redactor)
            })
            .await
            {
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
                if r.is_clean() {
                    let undone: Vec<String> = r.undone.iter().map(|item| self.shared.redact(item)).collect();
                    let failed: Vec<String> = r.failed.iter().map(|item| self.shared.redact(item)).collect();
                    warn!("откатаны изменения прошлого сеанса: {:?}; ошибки: {:?}", undone, failed);
                    let mut recovery = self.shared.lock_recovery();
                    if recovery.failure.take().is_some() {
                        recovery.push_event(RecoveryEvent::Recovered { undone });
                    }
                } else {
                    let message = self.shared.redact(&recovery_report_error(&r));
                    warn!("{message}");
                    self.shared.publish_recovery_failure(message);
                }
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

async fn rollback_changes(changes: SystemChanges, redact: Redactor) -> Result<RecoveryReport, String> {
    match tokio::task::spawn_blocking(move || changes.rollback()).await {
        Ok(mut report) => {
            for failed in &mut report.failed {
                *failed = redact(failed);
            }
            if report.is_clean() {
                info!("системные настройки восстановлены");
            } else {
                warn!("не всё удалось откатить (повтор при следующем запуске): {:?}", report.failed);
            }
            Ok(report)
        }
        Err(e) => {
            let e = redact(&e.to_string());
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::time::Duration;

    use bratsk_core::relay::MIN_SAMPLE_INTERVAL;
    use bratsk_core::ProxyKind;
    use bratsk_platform::{RouteSpec, SystemProxyState};

    struct FakePublishOps {
        original: SystemProxyState,
        state: Mutex<SystemProxyState>,
        writes: Mutex<Vec<SystemProxyState>>,
        write_entered: Mutex<Option<Sender<()>>>,
        write_release: Mutex<Option<Receiver<()>>>,
        write_done: Mutex<Option<Sender<()>>>,
    }

    impl FakePublishOps {
        fn new(
            original: SystemProxyState,
            entered: Sender<()>,
            release: Receiver<()>,
            done: Sender<()>,
        ) -> Self {
            Self {
                state: Mutex::new(original.clone()),
                original,
                writes: Mutex::new(Vec::new()),
                write_entered: Mutex::new(Some(entered)),
                write_release: Mutex::new(Some(release)),
                write_done: Mutex::new(Some(done)),
            }
        }

        fn writes(&self) -> Vec<SystemProxyState> {
            self.writes.lock().unwrap().clone()
        }
    }

    impl SystemOps for FakePublishOps {
        fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
            Ok(self.state.lock().unwrap().clone())
        }

        fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
            self.writes.lock().unwrap().push(s.clone());
            let is_new = s != &self.original;
            if is_new {
                if let Some(tx) = self.write_entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.write_release.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
            *self.state.lock().unwrap() = s.clone();
            if is_new {
                if let Some(tx) = self.write_done.lock().unwrap().take() {
                    let _ = tx.send(());
                }
            }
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

    fn test_settings() -> Settings {
        Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: Mode::SystemProxy,
            active_profile: Some("тест".into()),
            profiles: vec![ProxyProfile {
                name: "тест".into(),
                kind: ProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port: 1080,
                username: None,
                password: None,
                tls: false,
                tls_server_name: None,
                tls_ca_file: None,
                tls_split: true,
            }],
            ..Settings::default()
        }
    }

    /// Отмена приходит после успешной записи системного прокси, но до
    /// публикации Running: состояние удерживается тестом, поэтому Running не
    /// может быть опубликован между записью и отменой.
    #[test]
    fn cancel_after_os_write_before_running_publication_rolls_back() {
        let original = SystemProxyState {
            enabled: true,
            server: Some("corp-proxy.test:8080".into()),
            bypass: Some("<local>".into()),
            auto_config_url: None,
            ..Default::default()
        };
        let (entered_tx, entered_rx) = channel();
        let (release_tx, release_rx) = channel();
        let (done_tx, done_rx) = channel();
        let ops = Arc::new(FakePublishOps::new(original.clone(), entered_tx, release_rx, done_tx));
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut e = Engine::new(rt.handle().clone(), dir.path().to_path_buf(), ops.clone());
        e.protect = false;

        e.start(&test_settings()).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).expect("запись прокси должна начаться");
        assert_eq!(e.status(), Status::Starting);

        let mut st = e.shared.state.lock().unwrap();
        release_tx.send(()).unwrap();
        done_rx.recv_timeout(Duration::from_secs(5)).expect("запись прокси должна завершиться");
        {
            let run = st.active.as_ref().expect("активный запуск сохраняется");
            assert_eq!(run.id, 0);
            run.cancel.cancel();
            st.status = Status::Stopping;
        }
        drop(st);

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let s = e.status();
            if !s.is_active() {
                break;
            }
            assert!(Instant::now() < deadline, "отменённый запуск не завершился: {s:?}");
            std::thread::sleep(Duration::from_millis(5));
        }

        assert_eq!(e.status(), Status::Stopped);
        let writes = ops.writes();
        assert!(writes.len() >= 2, "ожидалась запись нового прокси и откат: {writes:?}");
        assert_ne!(writes[0], original);
        assert_eq!(
            writes.last().unwrap(),
            &original,
            "после отмены до Running обязан пройти откат: {writes:?}"
        );
        assert_eq!(ops.state.lock().unwrap().clone(), original);
        assert!(e.stats().is_none(), "статистика не должна публиковаться без Running");
        assert!(!dir.path().join("journal.json").exists());
    }

    struct RecordingOps {
        state: Mutex<SystemProxyState>,
        writes: Mutex<Vec<SystemProxyState>>,
        fail_writes: Mutex<Vec<SystemProxyState>>,
    }

    impl RecordingOps {
        fn new(initial: SystemProxyState) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(initial),
                writes: Mutex::new(Vec::new()),
                fail_writes: Mutex::new(Vec::new()),
            })
        }

        fn current(&self) -> SystemProxyState {
            self.state.lock().unwrap().clone()
        }

        fn writes(&self) -> Vec<SystemProxyState> {
            self.writes.lock().unwrap().clone()
        }

        fn fail_next_write(&self, expected: SystemProxyState) {
            self.fail_writes.lock().unwrap().push(expected);
        }
    }

    impl SystemOps for RecordingOps {
        fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
            Ok(self.current())
        }

        fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
            self.writes.lock().unwrap().push(s.clone());
            let failed = {
                let mut fails = self.fail_writes.lock().unwrap();
                match fails.iter().position(|expected| expected == s) {
                    Some(pos) => {
                        fails.remove(pos);
                        true
                    }
                    None => false,
                }
            };
            if failed {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "синтетический отказ восстановления",
                ));
            }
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

    fn full_prior_proxy() -> SystemProxyState {
        SystemProxyState {
            enabled: true,
            server: Some("corp-proxy.test:8080".into()),
            bypass: Some("<local>;*.corp.invalid".into()),
            auto_config_url: Some("http://wpad.invalid/proxy.pac".into()),
            ..Default::default()
        }
    }

    fn installed_proxy() -> SystemProxyState {
        SystemProxyState {
            enabled: true,
            server: Some("127.0.0.1:18080".into()),
            bypass: Some("<local>".into()),
            ..Default::default()
        }
    }

    fn wait_status(e: &Engine, pred: impl Fn(&Status) -> bool, timeout: Duration) -> Status {
        let deadline = Instant::now() + timeout;
        loop {
            let s = e.status();
            if pred(&s) {
                return s;
            }
            assert!(Instant::now() < deadline, "не дождались статуса за {timeout:?}, сейчас {s:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// `recover()` при ошибке отката оставляет журнал и делает ровно одну
    /// попытку за вызов; следующий вызов/запуск восстанавливает прежний прокси.
    #[test]
    fn recover_retries_failed_rollback_once_per_call_and_keeps_journal() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let prior = full_prior_proxy();
        let ops = RecordingOps::new(prior.clone());
        {
            let (mut changes, rec) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
            assert!(rec.is_none());
            changes.set_system_proxy(&installed_proxy()).unwrap();
            changes.keep_journal_for_recovery();
        }
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(dir.path().join("journal.json").exists());

        let mut e = Engine::new(rt.handle().clone(), dir.path().to_path_buf(), ops.clone());
        e.protect = false;
        ops.fail_next_write(prior.clone());

        let first = e.recover().unwrap().expect("журнал прошлого сеанса должен быть найден");
        assert!(!first.is_clean());
        assert!(first.undone.is_empty());
        assert_eq!(first.failed.len(), 1);
        assert_eq!(ops.current(), installed, "неудачная попытка не меняет систему");
        assert!(dir.path().join("journal.json").exists(), "журнал сохраняется для повтора");
        assert_eq!(ops.writes().len(), 2, "установка и ровно одна неудачная попытка восстановления");

        let second = e.recover().unwrap().expect("журнал должен сохраниться после ошибки");
        assert!(second.is_clean(), "{:?}", second.failed);
        assert_eq!(second.undone.len(), 1);
        assert_eq!(ops.current(), prior);
        assert!(!dir.path().join("journal.json").exists());
        assert_eq!(ops.writes().len(), 3, "после ошибки требуется одна успешная попытка");

        let after = ops.writes();
        assert!(e.recover().unwrap().is_none());
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes(), after, "повторный recover идемпотентен");
    }

    /// Ошибка отката при штатном shutdown видна как Status::Failed, а не
    /// Stopped; повторный shutdown не повторяет откат, recover восстанавливает.
    #[test]
    fn shutdown_failed_restore_is_failed_and_recover_restores_once() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let prior = full_prior_proxy();
        let ops = RecordingOps::new(prior.clone());
        let mut e = Engine::new(rt.handle().clone(), dir.path().to_path_buf(), ops.clone());
        e.protect = false;

        e.start(&test_settings()).unwrap();
        wait_status(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(dir.path().join("journal.json").exists());

        ops.fail_next_write(prior.clone());
        assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
        let failed_status = e.status();
        match &failed_status {
            Status::Failed(message) => assert!(!message.is_empty()),
            other => panic!("ошибка отката должна быть отлична от Stopped/Stopping: {other:?}"),
        }
        assert_eq!(ops.current(), installed);
        assert!(dir.path().join("journal.json").exists());
        let after_failure = ops.writes();
        assert_eq!(after_failure.len(), 2);

        assert_eq!(e.shutdown(Duration::from_secs(1)), ShutdownOutcome::Completed);
        assert_eq!(e.status(), failed_status);
        assert_eq!(ops.writes(), after_failure);

        let report = e.recover().unwrap().expect("журнал должен остаться для восстановления");
        assert!(report.is_clean(), "{:?}", report.failed);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(ops.current(), prior);
        assert!(!dir.path().join("journal.json").exists());
        assert_eq!(ops.writes().last(), Some(&prior));

        let after_recover = ops.writes();
        assert!(e.recover().unwrap().is_none());
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes(), after_recover);
    }

    /// Окно замера скорости движка принадлежит ему самому: посторонний вызов
    /// `Stats::speed()` не сдвигает опорную точку и не скрывает новый трафик.
    #[test]
    fn engine_speed_window_is_independent_from_stats_speed_calls() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ops = RecordingOps::new(SystemProxyState::default());
        let mut e = Engine::new(rt.handle().clone(), dir.path().to_path_buf(), ops);
        e.protect = false;
        e.start(&test_settings()).unwrap();
        wait_status(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let stats = { e.shared.state.lock().unwrap().stats.clone().expect("статистика Running") };

        assert_eq!(e.speed(), Some(TransferRate::default()), "первый замер задаёт опорную точку");
        std::thread::sleep(MIN_SAMPLE_INTERVAL + Duration::from_millis(150));

        // Посторонний вызов Stats::speed() задаёт собственную опорную точку
        // встроенного замера Stats; окно движка от этого не зависит.
        assert_eq!(stats.speed(), TransferRate::default());
        stats.bytes_up.fetch_add(1000, Ordering::Relaxed);
        stats.bytes_down.fetch_add(500, Ordering::Relaxed);

        let rate = e.speed().expect("в состоянии Running скорость доступна");
        assert!(rate.up > 0, "окно движка сброшено вызовом Stats::speed(): {rate:?}");
        assert!(rate.down > 0, "окно движка сброшено вызовом Stats::speed(): {rate:?}");

        assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
        assert_eq!(e.status(), Status::Stopped);
        assert_eq!(e.speed(), None);
    }

    /// Все варианты `Status` и `RecoveryEvent` очищаются от секретов
    /// активного, второго и несохранённого профилей, включая Basic-токены,
    /// при обновлении списка редактирования. Проверяются также Debug-вывод
    /// статуса и событий и уже сохранённые ошибка/события в очереди.
    #[test]
    fn all_statuses_and_events_redact_active_second_and_unsaved_profile_secrets() {
        const ACTIVE_USER: &str = "synthetic-78-active-user";
        const ACTIVE_PASS: &str = "synthetic-78-active-password";
        const ACTIVE_BASIC: &str = "c3ludGhldGljLTc4LWFjdGl2ZS11c2VyOnN5bnRoZXRpYy03OC1hY3RpdmUtcGFzc3dvcmQ=";
        const SECOND_USER: &str = "synthetic-78-second-user";
        const SECOND_PASS: &str = "synthetic-78-second-password";
        const SECOND_BASIC: &str = "c3ludGhldGljLTc4LXNlY29uZC11c2VyOnN5bnRoZXRpYy03OC1zZWNvbmQtcGFzc3dvcmQ=";
        const FORM_USER: &str = "synthetic-78-form-user-new";
        const FORM_PASS: &str = "synthetic-78-form-password-new";
        const FORM_BASIC: &str =
            "c3ludGhldGljLTc4LWZvcm0tdXNlci1uZXc6c3ludGhldGljLTc4LWZvcm0tcGFzc3dvcmQtbmV3";

        let profile = |name: &str, user: &str, pass: &str| ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: Some(user.into()),
            password: Some(pass.into()),
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        };
        let profiles = vec![
            profile("профиль-78-активный", ACTIVE_USER, ACTIVE_PASS),
            profile("профиль-78-второй", SECOND_USER, SECOND_PASS),
        ];
        let extra = bratsk_core::credential_redaction_secrets(Some(FORM_USER), Some(FORM_PASS));

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ops = RecordingOps::new(SystemProxyState::default());
        let e = Engine::new(rt.handle().clone(), dir.path().to_path_buf(), ops);

        let marker = "engine-78-all-statuses-events";
        let payload = format!(
            "{marker}|active={ACTIVE_USER}/{ACTIVE_PASS}/{ACTIVE_USER}:{ACTIVE_PASS}/\
             Basic {ACTIVE_BASIC}/{ACTIVE_BASIC}|second={SECOND_USER}/{SECOND_PASS}/\
             {SECOND_USER}:{SECOND_PASS}/Basic {SECOND_BASIC}/{SECOND_BASIC}|form={FORM_USER}/\
             {FORM_PASS}/{FORM_USER}:{FORM_PASS}/Basic {FORM_BASIC}/{FORM_BASIC}"
        );
        let raw_secrets = [
            ACTIVE_USER,
            ACTIVE_PASS,
            ACTIVE_BASIC,
            SECOND_USER,
            SECOND_PASS,
            SECOND_BASIC,
            FORM_USER,
            FORM_PASS,
            FORM_BASIC,
        ];
        let assert_redacted = |text: &str, place: &str| {
            assert!(text.contains(marker), "в {place} потерян маркер: {text}");
            assert!(text.contains("***"), "в {place} нет маскировки: {text}");
            for secret in raw_secrets {
                assert!(!text.contains(secret), "в {place} раскрыт секрет {secret:?}: {text}");
            }
        };

        // Очередь событий заполняется до обновления списка секретов: каждое
        // событие и сохранённая ошибка должны очиститься без изменения типа.
        {
            let mut recovery = e.shared.lock_recovery();
            recovery.failure = Some(payload.clone());
            recovery.last_failure = Some(payload.clone());
            recovery.push_event(RecoveryEvent::Failed(payload.clone()));
            recovery.push_event(RecoveryEvent::Unavailable(payload.clone()));
            recovery.push_event(RecoveryEvent::TimedOut(payload.clone()));
            recovery.push_event(RecoveryEvent::Recovered {
                undone: vec![payload.clone(), "системный прокси".into()],
            });
        }

        let statuses = [
            ("Stopped", Status::Stopped),
            ("Starting", Status::Starting),
            (
                "Running",
                Status::Running {
                    profile: "профиль-78-активный".into(),
                    listen: "127.0.0.1:18080".parse().unwrap(),
                    mode: Mode::LocalOnly,
                    since: Instant::now(),
                },
            ),
            ("Stopping", Status::Stopping),
            ("Failed", Status::Failed(payload.clone())),
        ];
        for (label, status) in statuses {
            e.shared.state.lock().unwrap().status = status;
            e.set_redaction_profiles_and_extra_secrets(&profiles, &extra);
            let status = e.status();
            let debug = format!("{status:?}");
            for secret in raw_secrets {
                assert!(!debug.contains(secret), "{label}: секрет {secret:?} в Debug: {debug}");
            }
            if let Status::Failed(message) = status {
                assert_redacted(&message, "Status::Failed");
            } else {
                assert!(!debug.contains(marker), "{label}: неожиданный маркер: {debug}");
            }
        }

        let failure = e.recovery_failure().expect("сохранённая ошибка должна остаться");
        assert_redacted(&failure, "recovery_failure");
        let last_failure = e.last_recovery_failure().expect("последняя ошибка должна сохраниться");
        assert_redacted(&last_failure, "last_recovery_failure");
        let events = e.take_recovery_events();
        assert_eq!(events.len(), 4, "ожидались все варианты событий: {events:?}");
        for event in &events {
            let debug = format!("{event:?}");
            assert_redacted(&debug, "RecoveryEvent");
        }
        match &events[..] {
            [RecoveryEvent::Failed(failed), RecoveryEvent::Unavailable(unavailable), RecoveryEvent::TimedOut(timed_out), RecoveryEvent::Recovered { undone }] =>
            {
                assert_redacted(failed, "RecoveryEvent::Failed");
                assert_redacted(unavailable, "RecoveryEvent::Unavailable");
                assert_redacted(timed_out, "RecoveryEvent::TimedOut");
                assert_eq!(undone.len(), 2, "ожидались два пункта отката: {undone:?}");
                assert_redacted(&undone[0], "RecoveryEvent::Recovered.undone");
                assert_eq!(undone[1], "системный прокси", "безопасный пункт не должен меняться");
            }
            other => panic!("неожиданный набор событий: {other:?}"),
        }
        assert_redacted(&e.redact_text(&payload), "Engine::redact_text");
    }

    /// После успешного восстановления неразрешённая ошибка очищается, но её
    /// последний текст остаётся для сопоставления события `Recovered` в GUI.
    #[test]
    fn last_recovery_failure_retained_after_successful_recovery() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let prior = full_prior_proxy();
        let ops = RecordingOps::new(prior.clone());
        {
            let (mut changes, rec) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
            assert!(rec.is_none());
            changes.set_system_proxy(&installed_proxy()).unwrap();
            changes.keep_journal_for_recovery();
        }
        let mut e = Engine::new(rt.handle().clone(), dir.path().to_path_buf(), ops.clone());
        e.protect = false;
        ops.fail_next_write(prior.clone());

        let failed = e.recover().unwrap().expect("журнал прошлого сеанса должен быть найден");
        assert!(!failed.is_clean());
        let failure = e.recovery_failure().expect("неразрешённая ошибка сохраняется");
        assert_eq!(e.last_recovery_failure().as_deref(), Some(failure.as_str()));
        let events = e.take_recovery_events();
        assert!(matches!(&events[..], [RecoveryEvent::Failed(message)] if message == &failure), "{events:?}");

        let clean = e.recover().unwrap().expect("журнал остаётся для успешного повтора");
        assert!(clean.is_clean(), "{:?}", clean.failed);
        assert_eq!(e.recovery_failure(), None, "после успеха неразрешённой ошибки нет");
        assert_eq!(
            e.last_recovery_failure().as_deref(),
            Some(failure.as_str()),
            "последний текст ошибки нужен GUI для отличия своего уведомления от чужого"
        );
        let events = e.take_recovery_events();
        assert!(matches!(&events[..], [RecoveryEvent::Recovered { .. }]), "{events:?}");
    }
}
