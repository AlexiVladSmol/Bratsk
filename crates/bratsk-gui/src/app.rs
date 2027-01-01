//! Главное окно.
//!
//! ┌ верх: статус, Старт/Стоп, активный профиль, режим, статистика ┐
//! │ слева: профили │ центр: редактор профиля, «Приложения», доп.   │
//! └ низ: окно лога (фильтр, поиск, очистка, сохранение в файл)    ┘

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bratsk_app::engine::{RecoveryEvent, ShutdownOutcome};
use bratsk_app::settings::{SaveEvents, SettingsSaver};
use bratsk_app::{Engine, LogBuffer, LogLine, Mode, SecretStore, Settings, Status};
use bratsk_core::inbound::check_listen_policy;
use bratsk_core::{credential_redaction_secrets, redact_secrets_in_text, ProxyKind, ProxyProfile};
use bratsk_platform::journal::JournalError;
use bratsk_platform::{RecoveryReport, SystemOps};
use eframe::egui::{self, RichText};
use tokio::sync::oneshot;
use tracing::{error, info, warn, Level};

use crate::form::{apply_ca_selection, CaSelection, ProfileForm};
use crate::local_proxy::{self, Shell};
use crate::palette;
use crate::util;

/// Общий бюджет управляемого выхода: отмена сеанса, закрытие задач и откат.
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);

/// Предельное ожидание последнего сохранения настроек при подтверждении
/// редактирования или закрытии окна. Сама запись и обращение к хранилищу
/// выполняются в фоновом потоке.
const SAVE_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Предельное ожидание экспорта журнала при закрытии окна: медленный диск
/// не должен удерживать выход дольше этого небольшого бюджета.
const LOG_EXPORT_FLUSH_TIMEOUT: Duration = Duration::from_millis(200);

const LISTEN_INVALID_HINT: &str =
    "Некорректный адрес в поле «Локальный прокси»: ожидается IP:порт, например 127.0.0.1:18080";

const WPAD_WARNING: &str =
    "Предупреждение WPAD: в режиме «Системный прокси» Bratsk не меняет флаг «Автоматически \
     определять параметры». Если он включён и в сети есть WPAD, Windows может выбрать прокси WPAD \
     вместо Bratsk. При необходимости отключите автоматическое определение прокси в параметрах системы.";

fn savers() -> &'static Mutex<HashMap<PathBuf, Arc<SettingsSaver>>> {
    static SAVERS: OnceLock<Mutex<HashMap<PathBuf, Arc<SettingsSaver>>>> = OnceLock::new();
    SAVERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn saver_map_lock() -> std::sync::MutexGuard<'static, HashMap<PathBuf, Arc<SettingsSaver>>> {
    savers().lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn log_exporters() -> &'static Mutex<HashMap<PathBuf, Arc<LogExporter>>> {
    static EXPORTERS: OnceLock<Mutex<HashMap<PathBuf, Arc<LogExporter>>>> = OnceLock::new();
    EXPORTERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn log_exporter_map_lock() -> std::sync::MutexGuard<'static, HashMap<PathBuf, Arc<LogExporter>>> {
    log_exporters().lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Результат завершившейся фоновой записи журнала. Хранится не более одного
/// последнего результата, поэтому очередь событий ограничена.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LogExportEvent {
    Success { path: PathBuf },
    Failure { message: String },
}

struct LogExportJob {
    lines: Vec<LogLine>,
    path: PathBuf,
}

#[derive(Default)]
struct LogExportState {
    pending: Option<LogExportJob>,
    running: bool,
    closed: bool,
    last_event: Option<LogExportEvent>,
}

struct LogExportShared {
    state: Mutex<LogExportState>,
    cv: Condvar,
}

impl LogExportShared {
    fn lock(&self) -> std::sync::MutexGuard<'_, LogExportState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Фоновое сохранение экспортируемого журнала: UI-поток только копирует
/// снимок строк и ставит последнее задание, а создание каталога, форматирование
/// и запись файла выполняются в отдельном потоке. В очереди не более одного
/// ожидающего задания; активная запись и ожидающее задание не дают очереди
/// расти при повторных нажатиях.
pub(crate) struct LogExporter {
    shared: Arc<LogExportShared>,
}

impl LogExporter {
    pub(crate) fn new() -> Self {
        let shared =
            Arc::new(LogExportShared { state: Mutex::new(LogExportState::default()), cv: Condvar::new() });
        let worker_shared = Arc::clone(&shared);
        let spawn = std::thread::Builder::new().name("bratsk-log-export".into()).spawn(move || loop {
            let job = {
                let mut state = worker_shared.lock();
                loop {
                    if let Some(job) = state.pending.take() {
                        state.running = true;
                        break job;
                    }
                    state.running = false;
                    if state.closed {
                        return;
                    }
                    state = worker_shared.cv.wait(state).unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            };
            let LogExportJob { lines, path } = job;
            let result = write_log_export(&path, &lines);
            drop(lines);
            let mut state = worker_shared.lock();
            state.running = false;
            state.last_event = Some(match result {
                Ok(()) => LogExportEvent::Success { path },
                Err(e) => LogExportEvent::Failure { message: e.to_string() },
            });
            worker_shared.cv.notify_all();
        });
        if let Err(e) = spawn {
            warn!("не удалось запустить фоновое сохранение журнала: {e}");
            let mut state = shared.lock();
            state.closed = true;
        }
        Self { shared }
    }

    pub(crate) fn enqueue(&self, lines: Vec<LogLine>, path: PathBuf) -> bool {
        let mut state = self.shared.lock();
        if state.closed {
            return false;
        }
        state.pending = Some(LogExportJob { lines, path });
        self.shared.cv.notify_all();
        true
    }

    pub(crate) fn is_busy(&self) -> bool {
        let state = self.shared.lock();
        state.running || state.pending.is_some()
    }

    pub(crate) fn take_event(&self) -> Option<LogExportEvent> {
        self.shared.lock().last_event.take()
    }

    pub(crate) fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.shared.lock();
        loop {
            if !state.running && state.pending.is_none() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
    }
}

impl Drop for LogExporter {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.closed = true;
        state.pending = None;
        self.shared.cv.notify_all();
    }
}

fn write_log_export(path: &Path, lines: &[LogLine]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    use std::fmt::Write as _;
    let mut text = String::new();
    for line in lines {
        let _ = writeln!(text, "{line}");
    }
    std::fs::write(path, text)
}

#[derive(Clone)]
struct ListenEdit {
    synced: SocketAddr,
    text: String,
}

/// Создаёт движок и до показа окна откатывает изменения аварийного сеанса.
/// Каталог состояния и `SystemOps` передаются параметрами, чтобы запуск можно
/// было проверить с подменными каталогом и операциями, не запуская окно.
#[cfg(test)]
pub(crate) fn engine_with_recovery(
    rt: tokio::runtime::Handle,
    state_dir: PathBuf,
    ops: Arc<dyn SystemOps>,
) -> (Arc<Engine>, Result<Option<RecoveryReport>, JournalError>) {
    engine_with_recovery_and_profiles(rt, state_dir, ops, &[])
}

pub(crate) fn engine_with_recovery_and_profiles(
    rt: tokio::runtime::Handle,
    state_dir: PathBuf,
    ops: Arc<dyn SystemOps>,
    profiles: &[ProxyProfile],
) -> (Arc<Engine>, Result<Option<RecoveryReport>, JournalError>) {
    let engine = Arc::new(Engine::new(rt, state_dir, ops));
    engine.set_redaction_profiles(profiles);
    let recovered = engine.recover();
    (engine, recovered)
}

/// Событие завершения сеанса Windows для синтетической точки входа без
/// регистрации настоящего оконного обработчика.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionEndEvent {
    /// `WM_QUERYENDSESSION`: быстро разрешить завершение, ничего не останавливая.
    #[cfg(test)]
    Query,
    /// `WM_ENDSESSION` с `wParam = FALSE`: завершение отменено, ничего не меняем.
    #[cfg(test)]
    Cancelled,
    /// `WM_ENDSESSION` с `wParam = TRUE`: подтверждение, единый ограниченный выход.
    Confirmed,
}

/// Единый путь остановки GUI: закрытие окна, сигналы Linux и завершение
/// сеанса Windows отменяют текущую задачу и ждут отката в пределах одного
/// общего бюджета. Повторные события одного сеанса не запускают второй откат
/// и не продлевают бюджет; после нового запуска движка бюджет свежий.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ReportState {
    #[default]
    None,
    TimedOut,
    Completed,
}

/// Состояние одного выхода: срок, поколение движка и уже выданный отчёт
/// связаны и всегда меняются под одним замком.
#[derive(Default)]
struct ExitState {
    deadline: Option<Instant>,
    session_generation: Option<u64>,
    report: ReportState,
}

/// Единый замок состояния выхода.
struct ExitBudget {
    state: Mutex<ExitState>,
}

impl ExitBudget {
    fn new() -> Self {
        Self { state: Mutex::new(ExitState::default()) }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ExitState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(crate) struct ShutdownController {
    engine: Arc<Engine>,
    deadline: ExitBudget,
    close_requested: AtomicBool,
    context: Mutex<Option<egui::Context>>,
}

impl ShutdownController {
    pub(crate) fn new(engine: Arc<Engine>) -> Self {
        Self {
            engine,
            deadline: ExitBudget::new(),
            close_requested: AtomicBool::new(false),
            context: Mutex::new(None),
        }
    }

    pub(crate) fn attach(&self, ctx: &egui::Context) {
        *self.context.lock().unwrap_or_else(|e| e.into_inner()) = Some(ctx.clone());
    }

    /// Просит окно закрыться из фонового обработчика сигналов.
    #[cfg(any(unix, test))]
    pub(crate) fn request_close(&self) {
        self.close_requested.store(true, Ordering::SeqCst);
        let ctx = self.context.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(ctx) = ctx {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            ctx.request_repaint();
        }
    }

    pub(crate) fn close_requested(&self) -> bool {
        self.close_requested.load(Ordering::SeqCst)
    }

    /// Начинает новый бюджет, если движок перешёл к следующему запуску.
    /// Повторные события одного выхода видят ту же генерацию и бюджет не
    /// продлевают; новый сеанс после отмены или завершения получает свежий.
    /// Возвращает остаток бюджета и поколение, к которому он относится.
    fn begin_exit_budget(&self) -> (Duration, u64) {
        let generation = self.engine.run_generation();
        let mut state = self.deadline.lock_state();
        match state.session_generation {
            Some(previous) if previous != generation => {
                state.deadline = None;
                state.report = ReportState::None;
                state.session_generation = Some(generation);
            }
            None => {
                // Первый вызов не сбрасывает deadline, если он уже был задан
                // (например, внешним ограничением или тестом).
                state.session_generation = Some(generation);
            }
            _ => {}
        }
        let start = *state.deadline.get_or_insert_with(Instant::now);
        (SHUTDOWN_BUDGET.saturating_sub(start.elapsed()), generation)
    }

    pub(crate) fn remaining_budget(&self) -> Duration {
        self.begin_exit_budget().0
    }

    pub(crate) fn stop_and_wait(&self) -> ShutdownOutcome {
        let (budget, generation) = self.begin_exit_budget();
        let outcome = self.engine.shutdown(budget);
        let should_report = {
            let mut state = self.deadline.lock_state();
            if state.session_generation != Some(generation) {
                false
            } else {
                match outcome {
                    ShutdownOutcome::TimedOut => {
                        if state.report == ReportState::None {
                            state.report = ReportState::TimedOut;
                            true
                        } else {
                            false
                        }
                    }
                    ShutdownOutcome::Completed => {
                        if state.report != ReportState::Completed {
                            // В том числе переход TimedOut -> Completed: итоговая
                            // ошибка отката не должна теряться после таймаута.
                            state.report = ReportState::Completed;
                            true
                        } else {
                            false
                        }
                    }
                }
            }
        };
        if should_report {
            match outcome {
                ShutdownOutcome::TimedOut => warn!(
                    "остановка не завершилась за {:?}; незавершённые изменения (если были) остаются в журнале для восстановления при следующем запуске",
                    SHUTDOWN_BUDGET
                ),
                ShutdownOutcome::Completed => match self.engine.status() {
                    Status::Stopped => info!("Bratsk остановлен"),
                    Status::Failed(e) => {
                        let message = self.engine.redact_text(&e);
                        error!("Bratsk остановлен с ошибкой: {message}");
                    }
                    other => warn!("остановка Bratsk завершилась в состоянии {other:?}"),
                },
            }
        }
        outcome
    }

    /// Синтетическая точка входа для `WM_QUERYENDSESSION`: завершение всегда
    /// разрешается сразу, движок и журнал не трогаются.
    #[cfg(test)]
    pub(crate) fn query_end_session(&self) -> bool {
        true
    }

    /// Синтетическая точка входа для `WM_ENDSESSION`: при отмене (`false`)
    /// ничего не происходит; при подтверждении (`true`) выполняется единый
    /// путь `stop_and_wait` с общим бюджетом.
    #[cfg(any(windows, test))]
    pub(crate) fn end_session(&self, confirmed: bool) -> Option<ShutdownOutcome> {
        if confirmed {
            Some(self.stop_and_wait())
        } else {
            None
        }
    }

    /// Синтетическая точка входа для сообщений завершения сеанса Windows.
    /// Возвращает ответ оконной процедуры: TRUE (1) только на запрос.
    #[cfg(any(windows, test))]
    pub(crate) fn handle_session_event(&self, event: SessionEndEvent) -> isize {
        match event {
            #[cfg(test)]
            SessionEndEvent::Query => {
                if self.query_end_session() {
                    1
                } else {
                    0
                }
            }
            #[cfg(test)]
            SessionEndEvent::Cancelled => {
                let _ = self.end_session(false);
                0
            }
            SessionEndEvent::Confirmed => {
                let _ = self.end_session(true);
                0
            }
        }
    }
}

enum Check {
    Running(oneshot::Receiver<Result<Duration, String>>),
    Done(Result<Duration, String>),
}

/// Короткая категория сбоя для списка профилей (полный текст — в редакторе).
fn error_kind(err: &str) -> &str {
    err.split_once(':').map_or(err, |(kind, _)| kind)
}

/// Запрос разового согласия на запуск с конкретным внешним адресом.
/// Согласие не сохраняется и не переносится на другой профиль или адрес.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ExternalStartRequest {
    listen: SocketAddr,
    profile: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    Errors,
    Warnings,
    Info,
    Debug,
}

impl LogFilter {
    fn label(self) -> &'static str {
        match self {
            LogFilter::Errors => "Только ошибки",
            LogFilter::Warnings => "Предупреждения",
            LogFilter::Info => "Обычный",
            LogFilter::Debug => "Подробный",
        }
    }
    fn shows(self, l: Level) -> bool {
        let max = match self {
            LogFilter::Errors => Level::ERROR,
            LogFilter::Warnings => Level::WARN,
            LogFilter::Info => Level::INFO,
            LogFilter::Debug => Level::TRACE,
        };
        l <= max
    }
}

/// Признаки текущего списка строк журнала, по которым окно понимает, что кэш
/// отфильтрованных индексов устарел. Штатные изменения списка — добавление в
/// конец, удаление старых строк при переполнении и очистка — меняют хотя бы
/// одно из этих значений; само содержимое строк при этом не просматривается.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LogLinesStamp {
    log_seq: u64,
    len: usize,
    first_seq: Option<u64>,
    last_seq: Option<u64>,
}

impl LogLinesStamp {
    fn new(lines: &[LogLine], log_seq: u64) -> Self {
        Self {
            log_seq,
            len: lines.len(),
            first_seq: lines.first().map(|line| line.seq),
            last_seq: lines.last().map(|line| line.seq),
        }
    }
}

/// Кэш отфильтрованных индексов строк журнала для текущих фильтра, поиска и
/// состояния списка. Хранится в данных egui, чтобы не пересчитывать строки и
/// не понижать регистр сообщений на каждом кадре.
#[derive(Clone)]
struct LogViewCache {
    stamp: LogLinesStamp,
    filter: LogFilter,
    search: String,
    rows: Arc<Vec<usize>>,
}

impl LogViewCache {
    fn matches(&self, stamp: LogLinesStamp, filter: LogFilter, search: &str) -> bool {
        self.stamp == stamp && self.filter == filter && self.search == search
    }
}

pub struct BratskApp {
    engine: Arc<Engine>,
    shutdown: Arc<ShutdownController>,
    close_sent: bool,
    settings: Settings,
    settings_path: PathBuf,
    secrets: Arc<dyn SecretStore>,
    /// Имена удалённых/переименованных профилей — их пароли стираются при сохранении.
    removed: Vec<String>,

    selected: Option<usize>,
    form: Option<ProfileForm>,
    form_error: Option<String>,
    checks: HashMap<String, Check>,

    log: LogBuffer,
    log_lines: Vec<LogLine>,
    log_seq: u64,
    log_filter: LogFilter,
    log_search: String,

    notice: Option<(String, bool, Instant)>,
    /// Ожидающее разовое согласие на запуск с внешним адресом.
    pending_external_start: Option<ExternalStartRequest>,
}

impl BratskApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        engine: Arc<Engine>,
        shutdown: Arc<ShutdownController>,
        settings: Settings,
        settings_path: PathBuf,
        secrets: Arc<dyn SecretStore>,
        log: LogBuffer,
    ) -> Self {
        shutdown.attach(&cc.egui_ctx);
        cc.egui_ctx.set_pixels_per_point(cc.egui_ctx.pixels_per_point().max(1.0));
        cc.egui_ctx.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(8.0, 6.0);
            style.spacing.button_padding = egui::vec2(10.0, 4.0);
        });

        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n))
            .or(if settings.profiles.is_empty() { None } else { Some(0) });
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        let mut app = Self {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path,
            secrets,
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log,
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        };
        app.sync_redaction_to_engine();
        app.process_recovery_events();
        app
    }

    /// Секреты несохранённой формы: логин, пароль, пара и Basic-токен.
    fn form_redaction_secrets(&self) -> Vec<String> {
        let Some(form) = &self.form else { return Vec::new() };
        let username = (!form.username.is_empty()).then_some(form.username.as_str());
        let password = (!form.password.is_empty()).then_some(form.password.as_str());
        let mut secrets = credential_redaction_secrets(username, password);
        // Прежнее поведение: пара с пустым логином тоже скрывалась формой.
        if form.username.is_empty() && !form.password.is_empty() {
            secrets.push(format!("{}:{}", form.username, form.password));
        }
        let trimmed = form.username.trim();
        if !trimmed.is_empty() && trimmed != form.username {
            secrets.extend(credential_redaction_secrets(Some(trimmed), password));
        }
        secrets
    }

    /// Общий список редактирования: секреты всех сохранённых профилей и
    /// несохранённой формы, включая пары и Basic-токены.
    fn redaction_secrets(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        for profile in &self.settings.profiles {
            secrets.extend(profile.redaction_secrets());
        }
        secrets.extend(self.form_redaction_secrets());
        secrets
    }

    /// Скрывает в тексте уведомления известные секреты текущих профилей и формы.
    fn redact_notice_text(&self, text: &str) -> String {
        redact_secrets_in_text(text, &self.redaction_secrets())
    }

    /// Передаёт движку общий список секретов профилей и несохранённой формы,
    /// чтобы статусы, ошибки восстановления и журнал не раскрывали их.
    fn sync_redaction_to_engine(&self) {
        let extra = self.form_redaction_secrets();
        self.engine.set_redaction_profiles_and_extra_secrets(&self.settings.profiles, &extra);
    }

    fn notify(&mut self, text: impl Into<String>, is_error: bool) {
        self.sync_redaction_to_engine();
        // Информационное сообщение не затирает постоянную ошибку: она
        // закрывается только вручную или снимается своим событием восстановления.
        if !is_error && self.notice.as_ref().is_some_and(|(_, is_error, _)| *is_error) {
            return;
        }
        let text = text.into();
        let text = self.redact_notice_text(&text);
        self.notice = Some((text, is_error, Instant::now()));
    }

    /// Переносит в уведомления события восстановления системного прокси.
    fn process_recovery_events(&mut self) {
        self.sync_redaction_to_engine();
        for event in self.engine.take_recovery_events() {
            match event {
                RecoveryEvent::Recovered { undone } => {
                    if undone.is_empty() {
                        info!("системный прокси восстановлен");
                    } else {
                        let undone: Vec<String> =
                            undone.iter().map(|item| self.redact_notice_text(item)).collect();
                        info!("системный прокси восстановлен: {}", undone.join("; "));
                    }
                    // Успешное восстановление снимает только уведомление о
                    // своей ошибке, сохраняя постороннюю постоянную ошибку
                    // (например, сбой сохранения настроек).
                    let recovery_notice = match (&self.notice, self.engine.last_recovery_failure()) {
                        (Some((text, true, _)), Some(last)) => self.redact_notice_text(text) == last,
                        _ => false,
                    };
                    if recovery_notice {
                        self.notice = None;
                    }
                }
                RecoveryEvent::Failed(message) | RecoveryEvent::Unavailable(message) => {
                    let message = self.redact_notice_text(&message);
                    error!("{message}");
                    self.notify(message, true);
                }
                RecoveryEvent::TimedOut(message) => {
                    let message = self.redact_notice_text(&message);
                    error!("{message}");
                    self.notify(message, true);
                }
            }
        }
    }

    fn request_recovery_retry(&mut self) {
        if self.shutdown.close_requested() {
            self.notify("Приложение завершает работу — повтор отката отменён", true);
            return;
        }
        self.sync_redaction_to_engine();
        if let Err(message) = self.engine.start_recovery_retry() {
            let message = self.redact_notice_text(&message);
            error!("{message}");
            self.notify(message, true);
        }
        // Синхронный отказ (например, журнал отсутствует) виден сразу в этом же кадре.
        self.process_recovery_events();
    }

    fn existing_saver(&self) -> Option<Arc<SettingsSaver>> {
        saver_map_lock().get(&self.settings_path).cloned()
    }

    fn saver(&self) -> Arc<SettingsSaver> {
        let mut map = saver_map_lock();
        map.entry(self.settings_path.clone())
            .or_insert_with(|| Arc::new(SettingsSaver::new(self.settings_path.clone(), self.secrets.clone())))
            .clone()
    }

    /// Ставит подтверждённое состояние настроек в ограниченную фоновую
    /// очередь сохранения. Возвращает `true`, если задание принято; ошибка
    /// записи появится позже через уведомление после [`Self::poll`].
    fn save_settings(&mut self) -> bool {
        self.sync_redaction_to_engine();
        let saver = self.saver();
        match saver.enqueue(&self.settings, &self.removed) {
            Some(_) => true,
            None => {
                error!("не удалось сохранить настройки: фоновое сохранение остановлено");
                self.notify("Не удалось сохранить настройки: фоновое сохранение остановлено", true);
                false
            }
        }
    }

    fn apply_save_events(&mut self, events: SaveEvents) -> bool {
        let SaveEvents { success, failure } = events;
        let stale_failure = matches!(
            (&success, &failure),
            (Some(success), Some(failure)) if success.seq > failure.seq
        );
        let mut had_failure = false;
        if let Some(failure) = failure {
            if !stale_failure {
                had_failure = true;
                let message = self.redact_notice_text(&failure.message);
                error!("не удалось сохранить настройки: {message}");
                self.notify(format!("Не удалось сохранить настройки: {message}"), true);
            }
        }
        if let Some(success) = success {
            self.removed.retain(|name| !success.removed.contains(name));
        }
        had_failure
    }

    fn poll_save_results(&mut self) {
        let Some(saver) = self.existing_saver() else { return };
        let events = saver.take_events();
        self.apply_save_events(events);
    }

    /// Дожидается последнего подтверждённого снимка настроек в пределах
    /// [`SAVE_FLUSH_TIMEOUT`], не выполняя синхронную запись в UI-потоке.
    pub(crate) fn flush_settings(&mut self) -> bool {
        let (result, events) = {
            let saver = self.saver();
            let result = saver.flush(&self.settings, &self.removed, SAVE_FLUSH_TIMEOUT);
            let events = saver.take_events();
            (result, events)
        };
        let had_failure = self.apply_save_events(events);
        match result {
            Ok(()) => true,
            Err(e) => {
                if !had_failure {
                    let message = self.redact_notice_text(&e.to_string());
                    error!("не удалось сохранить настройки: {message}");
                    self.notify(format!("Не удалось сохранить настройки: {message}"), true);
                }
                false
            }
        }
    }

    fn existing_log_exporter(&self) -> Option<Arc<LogExporter>> {
        log_exporter_map_lock().get(&self.settings_path).cloned()
    }

    fn log_exporter(&self) -> Arc<LogExporter> {
        let mut map = log_exporter_map_lock();
        map.entry(self.settings_path.clone()).or_insert_with(|| Arc::new(LogExporter::new())).clone()
    }

    pub(crate) fn log_export_busy(&self) -> bool {
        self.existing_log_exporter().is_some_and(|exporter| exporter.is_busy())
    }

    /// Путь нового файла журнала; вычисляется в UI-потоке, чтобы проверить
    /// только окружение и время, а создание каталога и запись шли в фоне.
    pub(crate) fn log_export_path(&self) -> PathBuf {
        let dir = bratsk_app::config_dir().join("logs");
        dir.join(format!("bratsk-{}.log", chrono::Local::now().format("%Y%m%d-%H%M%S")))
    }

    /// Запускает фоновое сохранение текущего снимка журнала в файл по
    /// умолчанию. Возвращает `true`, если задание принято.
    pub(crate) fn start_log_export(&mut self) -> bool {
        let path = self.log_export_path();
        self.start_log_export_to(path)
    }

    /// То же, но в указанный файл. Вызывается из UI для пути по умолчанию;
    /// отдельный путь позволяет проверить ошибки и медленную запись.
    pub(crate) fn start_log_export_to(&mut self, path: PathBuf) -> bool {
        if self.shutdown.close_requested() {
            self.notify("Приложение завершает работу — сохранение журнала отменено", true);
            return false;
        }
        self.sync_redaction_to_engine();
        let secrets = self.redaction_secrets();
        let lines = self
            .log_lines
            .iter()
            .map(|line| {
                let mut line = line.clone();
                line.message = redact_secrets_in_text(&line.message, &secrets);
                line
            })
            .collect();
        let exporter = self.log_exporter();
        if exporter.enqueue(lines, path) {
            true
        } else {
            let message = "фоновое сохранение журнала остановлено";
            error!("не удалось сохранить журнал: {message}");
            self.notify(format!("Не удалось сохранить журнал: {message}"), true);
            false
        }
    }

    /// Забирает готовый результат фонового экспорта и показывает его
    /// уведомлением и записью журнала. Вызывается из [`Self::poll`] и при
    /// отрисовке панели журнала.
    fn poll_log_export(&mut self) {
        let Some(exporter) = self.existing_log_exporter() else { return };
        let Some(event) = exporter.take_event() else { return };
        match event {
            LogExportEvent::Success { path } => {
                info!("журнал сохранён: {}", path.display());
                self.notify(format!("Журнал сохранён: {}", path.display()), false);
            }
            LogExportEvent::Failure { message } => {
                error!("не удалось сохранить журнал: {message}");
                self.notify(format!("Не удалось сохранить журнал: {message}"), true);
            }
        }
    }

    /// Ждёт завершения активного экспорта журнала в пределах
    /// [`LOG_EXPORT_FLUSH_TIMEOUT`], не блокируя UI при медленном диске.
    pub(crate) fn flush_log_export(&mut self) -> bool {
        let _ = self.wait_log_export_idle(LOG_EXPORT_FLUSH_TIMEOUT);
        self.poll_log_export();
        let still_busy = self.log_export_busy();
        if still_busy {
            let message = "превышено время ожидания сохранения журнала";
            error!("не удалось сохранить журнал: {message}");
            self.notify(format!("Не удалось сохранить журнал: {message}"), true);
        }
        !still_busy
    }

    /// Ожидает простоя фонового экспорта журнала не дольше `timeout`.
    pub(crate) fn wait_log_export_idle(&self, timeout: Duration) -> bool {
        self.existing_log_exporter().is_none_or(|exporter| exporter.wait_idle(timeout))
    }

    fn form_dirty(&self) -> bool {
        match (&self.form, self.selected) {
            (Some(f), Some(i)) => *f != ProfileForm::from_profile(&self.settings.profiles[i]),
            (Some(_), None) => true,
            _ => false,
        }
    }

    fn request_start(&mut self) {
        self.sync_redaction_to_engine();
        if self.shutdown.close_requested() {
            self.pending_external_start = None;
            self.notify("Приложение завершает работу — запуск отменён", true);
            return;
        }
        let Some(profile) = self.settings.active().map(|p| p.name.clone()) else {
            self.pending_external_start = None;
            self.notify("не выбран профиль подключения", true);
            return;
        };
        let listen = self.settings.listen;
        if check_listen_policy(listen, false).is_err() {
            // Разовое согласие: адрес и профиль фиксируются в запросе и
            // сверяются перед запуском; в настройках ничего не сохраняется.
            self.pending_external_start = Some(ExternalStartRequest { listen, profile });
            return;
        }
        self.pending_external_start = None;
        if self.shutdown.close_requested() {
            self.notify("Приложение завершает работу — запуск отменён", true);
            return;
        }
        if let Err(e) = self.engine.start(&self.settings) {
            self.notify(e, true);
        }
    }

    fn external_consent_modal(&mut self, ctx: &egui::Context) {
        let Some(req) = self.pending_external_start.clone() else { return };
        self.sync_redaction_to_engine();
        if self.shutdown.close_requested() {
            self.pending_external_start = None;
            self.notify("Приложение завершает работу — запуск отменён", true);
            return;
        }
        if self.settings.listen != req.listen
            || self.settings.active_profile.as_deref() != Some(req.profile.as_str())
        {
            self.pending_external_start = None;
            self.notify(
                "Адрес или профиль изменились — подтвердите разрешение на внешний доступ заново",
                true,
            );
            return;
        }

        let mut decision = None;
        let response = egui::Modal::new(egui::Id::unique("external_access_confirm")).show(ctx, |ui| {
            let palette = palette::current(ui);
            ui.set_max_width(460.0);
            ui.heading("Внешний доступ к локальному прокси");
            ui.add_space(4.0);
            if req.listen.ip().is_unspecified() {
                ui.label(format!(
                    "Адрес {} принимает подключения на всех сетевых интерфейсах этого компьютера.",
                    req.listen
                ));
            } else {
                ui.label(format!("Адрес {} доступен другим устройствам в сети.", req.listen));
            }
            ui.label(format!("Профиль: «{}».", req.profile));
            ui.colored_label(
                palette.error,
                "Другие устройства смогут подключиться к прокси Bratsk и использовать его \
                 с вашими учётными данными прокси-сервера.",
            );
            ui.label(
                "Разрешение действует только на этот запуск и не сохраняется. \
                 При смене профиля или адреса его нужно подтвердить заново.",
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Отмена").clicked() {
                    decision = Some(false);
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("Разрешить запуск").color(palette.on_fill))
                            .fill(palette.error_fill),
                    )
                    .clicked()
                {
                    decision = Some(true);
                }
            });
        });
        if decision.is_none() && response.should_close() {
            decision = Some(false);
        }
        match decision {
            Some(true) => {
                self.pending_external_start = None;
                if self.shutdown.close_requested() {
                    self.notify("Приложение завершает работу — запуск отменён", true);
                } else if self.settings.listen != req.listen
                    || self.settings.active_profile.as_deref() != Some(req.profile.as_str())
                {
                    self.notify(
                        "Адрес или профиль изменились — подтвердите разрешение на внешний доступ заново",
                        true,
                    );
                } else if let Err(e) = self.engine.start_with_external_access(&self.settings) {
                    self.notify(e, true);
                }
            }
            Some(false) => {
                self.pending_external_start = None;
                self.notify(
                    format!(
                        "Запуск отменён: адрес {} доступен другим устройствам, \
                         для него требуется явное разрешение",
                        req.listen
                    ),
                    false,
                );
            }
            None => {}
        }
    }

    fn poll(&mut self) {
        self.sync_redaction_to_engine();
        self.poll_save_results();
        self.process_recovery_events();
        self.poll_log_export();
        let new = self.log.since(self.log_seq);
        if let Some(last) = new.last() {
            self.log_seq = last.seq;
        }
        for mut line in new {
            line.message = self.redact_notice_text(&line.message);
            self.log_lines.push(line);
        }
        let excess = self.log_lines.len().saturating_sub(5000);
        self.log_lines.drain(..excess);

        for check in self.checks.values_mut() {
            if let Check::Running(rx) = check {
                match rx.try_recv() {
                    Ok(r) => *check = Check::Done(r),
                    Err(oneshot::error::TryRecvError::Closed) => {
                        *check = Check::Done(Err("проверка прервана".into()))
                    }
                    Err(oneshot::error::TryRecvError::Empty) => {}
                }
            }
        }
        if let Some((_, is_error, t)) = &self.notice {
            // Ошибки остаются до ручного закрытия; обычные сообщения исчезают через 8 секунд.
            if !*is_error && t.elapsed() > Duration::from_secs(8) {
                self.notice = None;
            }
        }
    }

    // ---------- верхняя панель ----------

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        self.sync_redaction_to_engine();
        self.process_recovery_events();
        let palette = palette::current(ui);
        let status = self.engine.status();
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.heading(RichText::new("Bratsk").strong());
            ui.separator();
            let (color, text) = match &status {
                Status::Stopped => (palette.muted, "Остановлено".to_string()),
                Status::Starting => (palette.warning, "Запуск…".to_string()),
                Status::Stopping => (palette.warning, "Остановка, восстановление настроек…".to_string()),
                Status::Running { profile, listen, mode, .. } => {
                    (palette.success, format!("Работает · «{profile}» · {} · {listen}", mode.label()))
                }
                Status::Failed(e) => (palette.error, format!("Ошибка: {}", self.redact_notice_text(e))),
            };
            let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 6.0, color);
            ui.add(egui::Label::new(RichText::new(text).color(color)).truncate());

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let active = status.is_active();
                let stop = ui.add_enabled(
                    active && status != Status::Stopping,
                    egui::Button::new(RichText::new("Стоп").size(15.0)),
                );
                if stop.clicked() {
                    self.engine.stop();
                }
                let mode_error = self.settings.mode.platform_unavailable_reason();
                let secret_error = self
                    .settings
                    .active_profile
                    .as_ref()
                    .and_then(|name| self.settings.secret_load_errors.get(name));
                let recovery_running = self.engine.recovery_retry_running();
                let can_start = !active
                    && !recovery_running
                    && !self.shutdown.close_requested()
                    && self.settings.active().is_some()
                    && mode_error.is_none()
                    && secret_error.is_none();
                let start = ui
                    .add_enabled(
                        can_start,
                        egui::Button::new(RichText::new("Старт").size(15.0).color(palette.on_fill))
                            .fill(if can_start { palette.success_fill } else { palette.neutral_fill }),
                    )
                    .on_disabled_hover_text(mode_error.or(secret_error.map(String::as_str)).unwrap_or_else(
                        || {
                            if recovery_running {
                                "Идёт восстановление системного прокси — дождитесь завершения"
                            } else if self.shutdown.close_requested() {
                                "Приложение завершает работу"
                            } else {
                                "Выберите профиль подключения"
                            }
                        },
                    ));
                if start.clicked() {
                    if self.shutdown.close_requested() {
                        self.pending_external_start = None;
                        self.notify("Приложение завершает работу — запуск отменён", true);
                    } else {
                        if self.form_dirty() {
                            self.notify(
                                "В профиле есть несохранённые изменения — запуск с сохранённой версией",
                                false,
                            );
                        }
                        self.request_start();
                    }
                }
            });
        });

        ui.horizontal(|ui| {
            let running = self.engine.status().is_active();
            ui.label("Профиль:");
            let current = self.settings.active_profile.clone().unwrap_or_else(|| "— не выбран —".into());
            ui.add_enabled_ui(!running, |ui| {
                egui::ComboBox::from_id_salt("active_profile").selected_text(current).width(200.0).show_ui(
                    ui,
                    |ui| {
                        let names: Vec<String> =
                            self.settings.profiles.iter().map(|p| p.name.clone()).collect();
                        for n in names {
                            let sel = self.settings.active_profile.as_deref() == Some(&n);
                            if ui.selectable_label(sel, &n).clicked() && !sel {
                                self.settings.active_profile = Some(n);
                                self.pending_external_start = None;
                                self.save_settings();
                            }
                        }
                    },
                );
                ui.label("Режим:");
                egui::ComboBox::from_id_salt("mode")
                    .selected_text(self.settings.mode.label())
                    .width(200.0)
                    .show_ui(ui, |ui| {
                        for m in [Mode::SystemProxy, Mode::LocalOnly, Mode::FullTunnel] {
                            let r = ui.add_enabled(
                                m.platform_unavailable_reason().is_none(),
                                egui::Button::selectable(self.settings.mode == m, m.label()),
                            );
                            let r = r.on_disabled_hover_text(m.platform_unavailable_reason().unwrap_or(""));
                            if r.clicked() && self.settings.mode != m {
                                self.settings.mode = m;
                                self.save_settings();
                            }
                        }
                    });
            })
            .response
            .on_disabled_hover_text("Остановите, чтобы сменить профиль или режим");

            if let (Some(s), Some(rate), Status::Running { since, .. }) =
                (self.engine.stats(), self.engine.speed(), &status)
            {
                ui.separator();
                ui.label(format!(
                    "соединений: {} (всего {}, ошибок {}) · отправлено {} (↑ {}) · получено {} (↓ {}) · {}",
                    s.active,
                    s.total,
                    s.failed,
                    util::bytes(s.bytes_up),
                    util::rate(rate.up),
                    util::bytes(s.bytes_down),
                    util::rate(rate.down),
                    util::uptime(since.elapsed())
                ));
            }
        });

        if self.settings.mode == Mode::SystemProxy {
            ui.colored_label(palette.warning, WPAD_WARNING);
        }
        if !self.settings.secret_load_errors.is_empty() {
            ui.colored_label(palette.warning, "Не удалось загрузить пароли. Разблокируйте хранилище и перезапустите Bratsk. Сохранение настроек приостановлено.");
        }
        if let Some(reason) = self.settings.mode.platform_unavailable_reason() {
            ui.colored_label(palette.warning, reason);
        }
        if let Some((text, is_error, _)) = self.notice.clone() {
            let color = if is_error { palette.error } else { palette.warning };
            let display = self.redact_notice_text(&text);
            let mut copy = false;
            let mut dismiss = false;
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(color, &display);
                if ui.button("Скопировать").on_hover_text("Скопировать текст сообщения").clicked()
                {
                    copy = true;
                }
                if ui.button("Закрыть").on_hover_text("Скрыть сообщение").clicked() {
                    dismiss = true;
                }
            });
            if copy {
                ui.ctx().copy_text(display);
            }
            if dismiss {
                self.notice = None;
            }
        }
        let retry_running = self.engine.recovery_retry_running();
        let has_recovery_failure = self.engine.recovery_failure().is_some();
        if !status.is_active()
            && (has_recovery_failure || retry_running || matches!(&status, Status::Failed(_)))
        {
            let mut retry_clicked = false;
            ui.horizontal_wrapped(|ui| {
                if has_recovery_failure || retry_running {
                    ui.colored_label(palette.error, "Системный прокси не восстановлен.");
                }
                let retry = ui.add_enabled(!retry_running, egui::Button::new("Повторить откат"));
                let retry = retry
                    .on_hover_text("Повторить восстановление системного прокси из журнала изменений")
                    .on_disabled_hover_text("Повтор отката уже выполняется");
                if retry_running {
                    ui.spinner();
                }
                if retry.clicked() {
                    retry_clicked = true;
                }
            });
            if retry_clicked {
                self.request_recovery_retry();
            }
        }
        ui.add_space(4.0);
    }

    // ---------- список профилей ----------

    fn profiles_panel(&mut self, ui: &mut egui::Ui) {
        let palette = palette::current(ui);
        ui.add_space(6.0);
        ui.heading("Профили");
        ui.add_space(4.0);
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, true])
            .max_height((ui.available_height() - 160.0).max(80.0))
            .show(ui, |ui| {
                for (i, p) in self.settings.profiles.iter().enumerate() {
                    let active = self.settings.active_profile.as_deref() == Some(&p.name);
                    let (mark, mark_color) = match self.checks.get(&p.name) {
                        Some(Check::Running(_)) => (" — проверка…".to_string(), palette.muted),
                        Some(Check::Done(Ok(d))) => (format!(" — {} мс", d.as_millis()), palette.success),
                        Some(Check::Done(Err(e))) => {
                            let message = self.redact_notice_text(e);
                            (format!(" — ошибка: {}", error_kind(&message)), palette.error)
                        }
                        None => (String::new(), palette.muted),
                    };
                    let fmt = |color| egui::TextFormat { color, ..Default::default() };
                    let mut text = egui::text::LayoutJob::default();
                    text.append(&p.name, 0.0, fmt(ui.visuals().strong_text_color()));
                    if active {
                        text.append(" (активный)", 0.0, fmt(palette.success));
                    }
                    text.append(&mark, 0.0, fmt(mark_color));
                    text.append(
                        &format!("\n{} · {}:{}", p.kind_label(), p.host, p.port),
                        0.0,
                        fmt(ui.visuals().weak_text_color()),
                    );
                    let selected = self.selected == Some(i);
                    let mut button = egui::Button::selectable(selected, text);
                    if selected {
                        button = button.fill(palette.selected_bg);
                    }
                    let r = ui.add_sized([ui.available_width(), 38.0], button);
                    if r.clicked() {
                        clicked = Some(i);
                    }
                }
                if self.settings.profiles.is_empty() {
                    ui.weak("Профилей пока нет.\nНажмите «Добавить».");
                }
            });
        if let Some(i) = clicked {
            if self.form_dirty() {
                self.notify("Несохранённые изменения профиля отменены", false);
            }
            self.selected = Some(i);
            self.form = Some(ProfileForm::from_profile(&self.settings.profiles[i]));
            self.form_error = None;
        }

        ui.add_space(6.0);
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            if ui.button("Добавить").clicked() {
                self.selected = None;
                self.form = Some(ProfileForm::new_profile(&self.settings.profiles));
                self.form_error = None;
            }
            let can_duplicate = self.selected.is_some_and(|i| i < self.settings.profiles.len());
            if ui
                .add_enabled(can_duplicate, egui::Button::new("Дублировать"))
                .on_hover_text(
                    "Создать копию выбранного профиля с уникальным именем. Пароль копируется \
                     скрытым и сохраняется только после подтверждения.",
                )
                .on_disabled_hover_text("Выберите профиль для дублирования")
                .clicked()
            {
                self.duplicate_selected_profile();
            }
            let running_name = match self.engine.status() {
                Status::Running { profile, .. } => Some(profile),
                _ => None,
            };
            let can_delete = self.selected.is_some_and(|i| {
                running_name.as_deref() != Some(self.settings.profiles[i].name.as_str())
                    || !self.engine.status().is_active()
            });
            if ui
                .add_enabled(can_delete, egui::Button::new("Удалить"))
                .on_disabled_hover_text("Нельзя удалить работающий профиль")
                .clicked()
            {
                if let Some(i) = self.selected.take() {
                    let p = self.settings.profiles.remove(i);
                    if self.settings.active_profile.as_deref() == Some(&p.name) {
                        self.settings.active_profile = self.settings.profiles.first().map(|p| p.name.clone());
                    }
                    self.pending_external_start = None;
                    self.checks.remove(&p.name);
                    self.removed.push(p.name.clone());
                    self.form = None;
                    if self.save_settings() {
                        info!("профиль «{}» удалён", p.name);
                    }
                }
            }
            if ui
                .add_enabled(!self.settings.profiles.is_empty(), egui::Button::new("Проверить все"))
                .on_hover_text(format!("Открыть тестовый туннель до {}", self.settings.check_target))
                .clicked()
            {
                for p in self.settings.profiles.clone() {
                    let rx = self.engine.check(p.clone(), self.settings.check_target.clone());
                    self.checks.insert(p.name, Check::Running(rx));
                }
            }
            if ui
                .add_enabled(!self.settings.profiles.is_empty(), egui::Button::new("Экспорт…"))
                .on_hover_text("Сохранить все профили в TOML без паролей (формат совместим с bratsk.toml)")
                .on_disabled_hover_text("Нет профилей для экспорта")
                .clicked()
            {
                self.pick_export_profiles();
            }
            if ui
                .button("Импорт…")
                .on_hover_text(
                    "Добавить профили из bratsk.toml, settings.toml или экспорта Bratsk. \
                     Пароли из файла не импортируются, совпадающие имена получают суффикс.",
                )
                .clicked()
            {
                self.pick_import_profiles();
            }
        });
    }

    // ---------- импорт и экспорт профилей ----------

    fn pick_export_profiles(&mut self) {
        if self.settings.profiles.is_empty() {
            self.notify("Нет профилей для экспорта", true);
            return;
        }
        let mut dialog = rfd::FileDialog::new()
            .set_title("Экспорт профилей")
            .add_filter("TOML", &["toml"])
            .add_filter("Все файлы", &["*"])
            .set_file_name("bratsk-profiles.toml");
        let dir = bratsk_app::config_dir();
        if dir.is_dir() {
            dialog = dialog.set_directory(dir);
        }
        let Some(path) = dialog.save_file() else { return };
        let path = if path.extension().is_none() { path.with_extension("toml") } else { path };
        match self.export_profiles_to(&path) {
            Ok(count) => self.notify(format!("Экспортировано профилей: {count} → {}", path.display()), false),
            Err(e) => self.notify(e, true),
        }
    }

    fn pick_import_profiles(&mut self) {
        let mut dialog = rfd::FileDialog::new()
            .set_title("Импорт профилей")
            .add_filter("TOML", &["toml"])
            .add_filter("Все файлы", &["*"]);
        let dir = bratsk_app::config_dir();
        if dir.is_dir() {
            dialog = dialog.set_directory(dir);
        }
        let Some(path) = dialog.pick_file() else { return };
        match self.import_profiles_from(&path) {
            Ok(report) => {
                let mut message = format!("Импортировано профилей: {}", report.added.len());
                if !report.renamed.is_empty() {
                    let renamed: Vec<String> =
                        report.renamed.iter().map(|(from, to)| format!("«{from}» → «{to}»")).collect();
                    message.push_str(&format!("; переименованы: {}", renamed.join(", ")));
                }
                if report.ignored_passwords > 0 {
                    message.push_str(&format!(
                        "; поля password из файла проигнорированы: {}",
                        report.ignored_passwords
                    ));
                }
                self.notify(message, false);
            }
            Err(e) => self.notify(e, true),
        }
    }

    /// Экспортирует все профили в выбранный файл без паролей.
    pub(crate) fn export_profiles_to(&mut self, path: &Path) -> Result<usize, String> {
        if self.settings.profiles.is_empty() {
            return Err("Нет профилей для экспорта".into());
        }
        self.settings
            .export_profiles_to_file(path)
            .map_err(|e| format!("Не удалось сохранить профили в {}: {e}", path.display()))?;
        let count = self.settings.profiles.len();
        info!("экспортировано профилей: {count} → {}", path.display());
        Ok(count)
    }

    /// Импортирует профили из файла без паролей и сохраняет настройки.
    /// При ошибке файла или проверки настройки не изменяются.
    pub(crate) fn import_profiles_from(&mut self, path: &Path) -> Result<bratsk_core::ImportReport, String> {
        let report = self
            .settings
            .import_profiles_from_file(path)
            .map_err(|e| format!("Не удалось импортировать профили: {e}"))?;
        self.removed.retain(|name| !report.added.iter().any(|p| &p.name == name));
        for profile in &report.added {
            self.checks.remove(&profile.name);
        }
        self.pending_external_start = None;
        if self.selected.is_none() && self.form.is_none() {
            if let Some(first) = report.added.first() {
                if let Some(i) = self.settings.profiles.iter().position(|p| p.name == first.name) {
                    self.selected = Some(i);
                    self.form = Some(ProfileForm::from_profile(&self.settings.profiles[i]));
                }
            }
        }
        if !report.added.is_empty() {
            if self.save_settings() {
                info!("импортировано профилей: {}", report.added.len());
            } else {
                let message = format!(
                    "Не удалось сохранить настройки: импортировано профилей: {}, но изменения остались \
                     только в памяти (фоновое сохранение остановлено)",
                    report.added.len()
                );
                self.notify(message.clone(), true);
                return Err(message);
            }
        }
        Ok(report)
    }

    // ---------- редактор профиля ----------

    fn uri_import_row(&mut self, ui: &mut egui::Ui) {
        let Some(form) = self.form.as_ref() else { return };
        let id = egui::Id::unique(("bratsk-profile-uri-import", form.original_name.clone()));
        let mut uri = ui.ctx().data(|data| data.get_temp::<String>(id)).unwrap_or_default();
        let mut apply = false;
        ui.horizontal_wrapped(|ui| {
            ui.label("Импорт из URI");
            let resp = ui.add(
                egui::TextEdit::singleline(&mut uri)
                    .hint_text("http://, https:// или socks5://")
                    .password(true)
                    .desired_width(340.0),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                apply = true;
            }
            if ui
                .button("Заполнить")
                .on_hover_text(
                    "Разобрать URI прокси и заполнить поля формы. Настройки не сохраняются до нажатия «Сохранить».",
                )
                .clicked()
            {
                apply = true;
            }
        });
        if apply {
            let result = match self.form.as_mut() {
                Some(form) => form.apply_proxy_uri(&uri),
                None => return,
            };
            match result {
                Ok(()) => {
                    uri.clear();
                    self.form_error = None;
                    self.notify("URI прокси разобран — проверьте поля и нажмите «Сохранить»", false);
                }
                Err(e) => self.form_error = Some(e),
            }
        }
        let Some(form) = self.form.as_ref() else { return };
        let id = egui::Id::unique(("bratsk-profile-uri-import", form.original_name.clone()));
        ui.ctx().data_mut(|data| data.insert_temp(id, uri));
        ui.weak("URI заполняет поля без сохранения; пароль в форме и в поле импорта остаётся скрытым.");
    }

    fn editor(&mut self, ui: &mut egui::Ui) {
        let Some(form) = self.form.as_ref() else {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                ui.weak("Выберите профиль слева или добавьте новый.");
            });
            return;
        };
        let palette = palette::current(ui);
        ui.heading(if form.original_name.is_some() {
            "Профиль подключения"
        } else {
            "Новый профиль"
        });
        ui.add_space(4.0);
        self.uri_import_row(ui);
        ui.add_space(4.0);
        let Some(form) = self.form.as_mut() else { return };
        let mut pick_ca_file = false;

        egui::Grid::new("profile_form").num_columns(2).spacing([12.0, 8.0]).striped(false).show(ui, |ui| {
            ui.label("Название");
            ui.add(egui::TextEdit::singleline(&mut form.name).desired_width(280.0));
            ui.end_row();

            ui.label("Тип подключения");
            ui.horizontal(|ui| {
                let mut kind = form.kind;
                ui.radio_value(&mut kind, ProxyKind::Http, "HTTP (Squid, 3proxy)");
                ui.radio_value(&mut kind, ProxyKind::Socks5, "SOCKS5 (Dante, ssh -D)");
                if kind != form.kind {
                    form.set_kind(kind);
                }
            });
            ui.end_row();

            ui.label("IP-адрес / имя");
            ui.add(egui::TextEdit::singleline(&mut form.host).hint_text("10.0.0.5").desired_width(280.0));
            ui.end_row();

            ui.label("Порт");
            let port_response = ui.add(egui::TextEdit::singleline(&mut form.port).desired_width(80.0));
            if port_response.changed() {
                form.mark_port_edited();
            }
            ui.end_row();

            ui.label("Логин");
            ui.add(
                egui::TextEdit::singleline(&mut form.username)
                    .hint_text("не обязательно")
                    .desired_width(280.0),
            );
            ui.end_row();

            ui.label("Пароль");
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut form.password)
                        .password(!form.show_password)
                        .desired_width(248.0),
                );
                ui.checkbox(&mut form.show_password, "показать");
            });
            ui.end_row();

            ui.label("Шифрование");
            ui.checkbox(&mut form.tls, "TLS до прокси-сервера (рекомендуется)");
            ui.end_row();

            ui.label("Разделение TLS");
            let forced_by_tls = form.tls;
            let mut split_checked = forced_by_tls || form.tls_split;
            ui.add_enabled(
                !forced_by_tls,
                egui::Checkbox::new(&mut split_checked, "Делить первый ClientHello на две записи"),
            )
            .on_hover_text(
                "Помогает при фильтрации TLS на пути к серверу. По умолчанию включено; \
                 для старых профилей прежнее поведение сохраняется.",
            )
            .on_disabled_hover_text(
                "При TLS до прокси-сервера разделение вложенного ClientHello пока сохраняется \
                 всегда, независимо от tls_split, до отдельного решения.",
            );
            if !forced_by_tls {
                form.tls_split = split_checked;
            }
            ui.end_row();

            if form.tls {
                ui.label("Имя в сертификате");
                ui.add(
                    egui::TextEdit::singleline(&mut form.tls_server_name)
                        .hint_text("если отличается от адреса")
                        .desired_width(280.0),
                );
                ui.end_row();

                ui.label("Корневой сертификат");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut form.tls_ca_file)
                            .hint_text("путь к .pem вашего УЦ, если нужен")
                            .desired_width(220.0),
                    );
                    if ui
                        .button("Выбрать файл…")
                        .on_hover_text("Выбрать файл корневого сертификата (PEM)")
                        .clicked()
                    {
                        pick_ca_file = true;
                    }
                });
                ui.end_row();
            }
        });

        if form.tls {
            ui.colored_label(
                palette.warning,
                "При TLS до прокси-сервера разделение вложенного ClientHello пока сохраняется \
                 всегда (tls_split не действует) — до отдельного решения.",
            );
        }
        if !form.username.trim().is_empty() && !form.tls {
            ui.colored_label(
                palette.warning,
                "Внимание: без TLS логин и пароль передаются прокси-серверу в открытом виде.",
            );
        }
        if form.kind == ProxyKind::Http {
            ui.weak("Squid по умолчанию пропускает CONNECT только на порт 443 — см. docs/proxy-servers.md.");
        }
        if pick_ca_file {
            self.pick_ca_file();
        }
        if let Some(e) = &self.form_error {
            let text = self.redact_notice_text(e);
            ui.colored_label(palette.error, text);
        }

        ui.add_space(6.0);
        let mut save = false;
        let mut cancel = false;
        let mut check = false;
        ui.horizontal(|ui| {
            save = ui.button("Сохранить").clicked();
            cancel = ui.button("Отменить").clicked();
            check = ui.button("Проверить").on_hover_text("Сохранить и открыть тестовый туннель").clicked();
            let name = self.form.as_ref().and_then(|f| f.original_name.clone());
            if let Some(c) = name.and_then(|n| self.checks.get(&n)) {
                match c {
                    Check::Running(_) => {
                        ui.spinner();
                        ui.label("проверка…");
                    }
                    Check::Done(Ok(d)) => {
                        ui.colored_label(palette.success, format!("прокси работает, {} мс", d.as_millis()));
                    }
                    Check::Done(Err(e)) => {
                        let message = self.redact_notice_text(e);
                        ui.colored_label(palette.error, format!("ошибка: {message}"));
                    }
                }
            }
        });

        if cancel {
            self.form = self.selected.map(|i| ProfileForm::from_profile(&self.settings.profiles[i]));
            self.form_error = None;
        }
        if save || check {
            self.commit_form();
            if check && self.form_error.is_none() {
                if let Some(i) = self.selected {
                    let p = self.settings.profiles[i].clone();
                    let rx = self.engine.check(p.clone(), self.settings.check_target.clone());
                    self.checks.insert(p.name, Check::Running(rx));
                }
            }
        }
    }

    /// Применяет результат выбора CA-файла: отмена не меняет форму и сообщение,
    /// ошибка проверки показывается в форме без раскрытия содержимого файла.
    pub(crate) fn apply_ca_file_choice(&mut self, choice: Option<PathBuf>) {
        let Some(form) = self.form.as_mut() else { return };
        match apply_ca_selection(form, choice) {
            CaSelection::Cancelled => {}
            CaSelection::Accepted => self.form_error = None,
            CaSelection::Rejected(message) => self.form_error = Some(message),
        }
    }

    fn pick_ca_file(&mut self) {
        let current = self.form.as_ref().map(|f| f.tls_ca_file.trim().to_string()).unwrap_or_default();
        let mut dialog = rfd::FileDialog::new()
            .set_title("Корневой сертификат CA")
            .add_filter("Сертификат CA (PEM)", &["pem", "crt", "cer"])
            .add_filter("Все файлы", &["*"]);
        if !current.is_empty() {
            let path = PathBuf::from(&current);
            if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty() && dir.is_dir()) {
                dialog = dialog.set_directory(dir);
            }
            if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                dialog = dialog.set_file_name(name);
            }
        }
        let choice = dialog.pick_file();
        self.apply_ca_file_choice(choice);
    }

    /// Открывает несохранённую копию выбранного профиля в редакторе.
    /// Настройки, файл настроек и хранилище секретов не меняются до нажатия
    /// «Сохранить»; «Отменить» отменяет создание без побочных эффектов.
    pub(crate) fn duplicate_selected_profile(&mut self) -> bool {
        let Some(index) = self.selected else { return false };
        let Some(source) = self.settings.profiles.get(index) else { return false };
        let form = ProfileForm::duplicate(source, &self.settings.profiles);
        if self.form_dirty() {
            self.notify("Несохранённые изменения профиля отменены", false);
        }
        self.selected = None;
        self.form = Some(form);
        self.form_error = None;
        true
    }

    fn commit_form(&mut self) {
        let Some(form) = self.form.as_ref() else { return };
        let profile = match form.to_profile(&self.settings.profiles) {
            Ok(p) => p,
            Err(e) => {
                self.form_error = Some(e);
                return;
            }
        };
        self.form_error = None;
        let name = profile.name.clone();
        match form.original_name.clone() {
            Some(old) => {
                let i = self.settings.profiles.iter().position(|p| p.name == old).expect("профиль из формы");
                if old != name {
                    self.removed.push(old.clone());
                    self.checks.remove(&old);
                    if self.settings.active_profile.as_deref() == Some(&old) {
                        self.settings.active_profile = Some(name.clone());
                    }
                }
                self.settings.profiles[i] = profile;
                self.selected = Some(i);
            }
            None => {
                self.settings.profiles.push(profile);
                self.selected = Some(self.settings.profiles.len() - 1);
                if self.settings.active_profile.is_none() {
                    self.settings.active_profile = Some(name.clone());
                }
            }
        }
        self.pending_external_start = None;
        self.form = self.selected.map(|i| ProfileForm::from_profile(&self.settings.profiles[i]));
        if self.save_settings() {
            let safe_name = self.redact_notice_text(&name);
            info!("профиль «{safe_name}» сохранён");
            if let Status::Running { profile, .. } = self.engine.status() {
                if profile == name {
                    self.notify("Изменения профиля вступят в силу после перезапуска (Стоп → Старт)", false);
                }
            }
        }
    }

    // ---------- локальный прокси ----------

    fn local_proxy_section(&mut self, ui: &mut egui::Ui) {
        let (listen, running) = match self.engine.status() {
            Status::Running { listen, .. } => (listen, true),
            _ => (self.settings.listen, false),
        };
        let client = local_proxy::client_addr(listen);
        let address = client.to_string();

        ui.horizontal(|ui| {
            ui.heading("Локальный прокси");
            ui.weak(if running {
                "фактический адрес"
            } else {
                "адрес из настроек"
            });
        });
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Прослушивание:");
            ui.add(egui::Label::new(RichText::new(listen.to_string()).monospace()));
            if listen != client {
                ui.separator();
                ui.label("Адрес для приложений:");
                ui.add(egui::Label::new(RichText::new(&address).monospace()));
            }
            if ui.button("Копировать адрес").clicked() {
                ui.ctx().copy_text(address.clone());
                self.notify(format!("Адрес локального прокси скопирован: {address}"), false);
            }
        });
        if listen.ip().is_unspecified() {
            ui.weak(format!(
                "Прослушивание на всех интерфейсах заменено для приложений на этом компьютере \
                 на loopback с тем же портом: {client}."
            ));
        }
        if client.port() == 0 {
            ui.weak(
                "Порт 0 выбирается операционной системой при запуске — запустите прокси, \
                 чтобы увидеть фактический порт.",
            );
        }
        ui.weak(
            "Локальный прокси принимает подключения без пароля: учётные данные прокси-сервера \
             в примерах не нужны.",
        );

        ui.add_space(4.0);
        for shell in Shell::ALL {
            let text = local_proxy::env_lines(listen, shell);
            ui.horizontal(|ui| {
                ui.strong(format!("Переменные окружения · {}", shell.label()));
                if ui.button(format!("Копировать {}", shell.label())).clicked() {
                    ui.ctx().copy_text(text.clone());
                    self.notify(format!("Пример для {} скопирован", shell.label()), false);
                }
            });
            for line in text.lines() {
                ui.add(egui::Label::new(RichText::new(line).monospace()));
            }
            ui.add_space(2.0);
        }

        let commands = local_proxy::terminal_commands(listen);
        ui.horizontal(|ui| {
            ui.strong("Команды терминала");
            if ui.button("Копировать команды терминала").clicked() {
                ui.ctx().copy_text(commands.clone());
                self.notify("Команды терминала скопированы", false);
            }
        });
        for line in commands.lines() {
            ui.add(egui::Label::new(RichText::new(line).monospace()));
        }
    }

    // ---------- приложения и дополнительные настройки ----------

    fn apps_section(&mut self, ui: &mut egui::Ui) {
        let palette = palette::current(ui);
        let font = egui::TextStyle::Button.resolve(ui.style());
        let mut title = egui::text::LayoutJob::default();
        title.append(
            "Приложения",
            0.0,
            egui::TextFormat {
                font_id: font.clone(),
                color: ui.visuals().strong_text_color(),
                ..Default::default()
            },
        );
        title.append("  ", 0.0, egui::TextFormat { font_id: font.clone(), ..Default::default() });
        title.append(
            "в разработке",
            0.0,
            egui::TextFormat {
                font_id: font,
                color: palette.warning,
                background: palette.warning_bg,
                expand_bg: 2.0,
                ..Default::default()
            },
        );
        egui::CollapsingHeader::new(title).id_salt("apps").default_open(false).show(ui, |ui| {
            ui.colored_label(
                palette.warning,
                "Раздел в разработке: список приложений и правила для них ещё не работают.",
            );
            ui.weak(
                "Позже здесь можно будет выбрать программы и указать для каждой «Через прокси», \
                     «Напрямую» или «Заблокировать» (этап 6). Сейчас раздел ничего не настраивает.",
            );
            if self.settings.mode == Mode::SystemProxy {
                ui.add_space(4.0);
                ui.weak(
                    "В режиме «Системный прокси» через Bratsk идут программы, которые учитывают \
                         системные настройки прокси Windows, GNOME или KDE Plasma. \
                         Весь TCP-трафик перехватывается в режиме «Полный перехват» (этап 4).",
                );
            }
        });
    }

    fn advanced_section(&mut self, ui: &mut egui::Ui) {
        let running = self.engine.status().is_active();
        let listen_id = egui::Id::unique(("bratsk-listen-edit", self.settings_path.clone()));
        egui::CollapsingHeader::new(RichText::new("Дополнительно").strong()).id_salt("advanced").show(
            ui,
            |ui| {
                let palette = palette::current(ui);
                let mut commit = false;
                let mut listen_error = false;
                let mut listen_error_notice = None;
                let response = ui.add_enabled_ui(!running, |ui| {
                    egui::Grid::new("adv").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                        ui.label("Локальный прокси");
                        let mut edit = ui
                            .ctx()
                            .data(|data| data.get_temp::<ListenEdit>(listen_id))
                            .unwrap_or_else(|| ListenEdit {
                                synced: self.settings.listen,
                                text: self.settings.listen.to_string(),
                            });
                        if edit.synced != self.settings.listen {
                            edit.synced = self.settings.listen;
                            edit.text = self.settings.listen.to_string();
                        }
                        let listen_resp =
                            ui.add(egui::TextEdit::singleline(&mut edit.text).desired_width(180.0));
                        let invalid_listen = edit.text.trim().parse::<SocketAddr>().is_err();
                        if listen_resp.changed() {
                            if let Ok(a) = edit.text.trim().parse::<SocketAddr>() {
                                if self.settings.listen != a {
                                    self.pending_external_start = None;
                                }
                                self.settings.listen = a;
                                edit.synced = a;
                            }
                        }
                        listen_error = invalid_listen;
                        if listen_resp.lost_focus() {
                            if invalid_listen {
                                listen_error_notice = Some(format!(
                                    "{LISTEN_INVALID_HINT}. Оставлен {}.",
                                    self.settings.listen
                                ));
                            }
                            edit.synced = self.settings.listen;
                            edit.text = self.settings.listen.to_string();
                            commit = true;
                        }
                        ui.ctx().data_mut(|data| data.insert_temp(listen_id, edit));
                        ui.end_row();

                        ui.label("Без прокси для");
                        let bypass_resp = ui
                            .add(egui::TextEdit::singleline(&mut self.settings.bypass).desired_width(360.0))
                            .on_hover_text(if cfg!(target_os = "linux") {
                                "Адреса через «;»: localhost;127.0.0.0/8;::1;*.corp.ru"
                            } else {
                                "Адреса через «;», формат Windows: <local>;10.*;*.corp.ru"
                            });
                        if bypass_resp.lost_focus() {
                            commit = true;
                        }
                        ui.end_row();

                        ui.label("Адрес для проверки");
                        let target_resp = ui.add(
                            egui::TextEdit::singleline(&mut self.settings.check_target).desired_width(180.0),
                        );
                        if target_resp.lost_focus() {
                            commit = true;
                        }
                        ui.end_row();
                    });
                    if listen_error {
                        ui.colored_label(palette.error, LISTEN_INVALID_HINT);
                    }
                    if ui
                        .button("Сохранить настройки")
                        .on_hover_text("Подтвердить изменения дополнительных настроек")
                        .clicked()
                    {
                        if let Some(mut edit) = ui.ctx().data(|data| data.get_temp::<ListenEdit>(listen_id)) {
                            edit.synced = self.settings.listen;
                            edit.text = self.settings.listen.to_string();
                            ui.ctx().data_mut(|data| data.insert_temp(listen_id, edit));
                        }
                        commit = true;
                    }
                });
                response.response.on_disabled_hover_text("Остановите, чтобы изменить");
                if let Some(message) = listen_error_notice {
                    self.notify(message, true);
                }
                if commit {
                    self.save_settings();
                }
                ui.weak(format!("Файл настроек: {}", self.settings_path.display()));
                #[cfg(target_os = "linux")]
                ui.weak("Пароли: Secret Service (хранилище паролей вашего рабочего стола).");
                if !self.secrets.persistent() {
                    ui.colored_label(
                        palette.warning,
                        "Пароли на этой ОС пока не сохраняются между запусками.",
                    );
                }
            },
        );
    }

    // ---------- окно лога ----------

    fn log_panel(&mut self, ui: &mut egui::Ui) {
        self.sync_redaction_to_engine();
        self.poll_log_export();
        let palette = palette::current(ui);
        let secrets = self.redaction_secrets();
        let exporting = self.log_export_busy();
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.strong("Журнал");
            egui::ComboBox::from_id_salt("log_filter").selected_text(self.log_filter.label()).show_ui(
                ui,
                |ui| {
                    for f in [LogFilter::Errors, LogFilter::Warnings, LogFilter::Info, LogFilter::Debug] {
                        ui.selectable_value(&mut self.log_filter, f, f.label());
                    }
                },
            );
            ui.add(egui::TextEdit::singleline(&mut self.log_search).hint_text("поиск").desired_width(180.0));
            if ui.button("Очистить").clicked() {
                self.log.clear();
                self.log_lines.clear();
            }
            if ui
                .add_enabled(!exporting, egui::Button::new("Сохранить в файл"))
                .on_disabled_hover_text("Сохранение журнала уже выполняется")
                .clicked()
            {
                self.start_log_export();
            }
            if exporting {
                ui.spinner();
                ui.weak("Сохранение журнала…");
                ui.ctx().request_repaint_after(Duration::from_millis(100));
            }
        });
        ui.separator();

        let cache_id = egui::Id::unique("bratsk.log_panel.view_cache");
        let stamp = LogLinesStamp::new(&self.log_lines, self.log_seq);
        let cached = ui.ctx().data(|data| data.get_temp::<Arc<LogViewCache>>(cache_id));
        let rows = match cached.filter(|cache| cache.matches(stamp, self.log_filter, &self.log_search)) {
            Some(cache) => Arc::clone(&cache.rows),
            None => {
                let search = self.log_search.to_lowercase();
                let filter = self.log_filter;
                let rows = Arc::new(
                    self.log_lines
                        .iter()
                        .enumerate()
                        .filter(|(_, l)| filter.shows(l.level))
                        .filter(|(_, l)| search.is_empty() || l.message.to_lowercase().contains(&search))
                        .map(|(index, _)| index)
                        .collect::<Vec<_>>(),
                );
                let cache = Arc::new(LogViewCache {
                    stamp,
                    filter,
                    search: self.log_search.clone(),
                    rows: Arc::clone(&rows),
                });
                ui.ctx().data_mut(|data| data.insert_temp(cache_id, cache));
                rows
            }
        };
        let log_lines = &self.log_lines;
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
        egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show_rows(
            ui,
            row_h,
            rows.len(),
            |ui, range| {
                for &index in &rows[range] {
                    let l = &log_lines[index];
                    let color = match l.level {
                        Level::ERROR => palette.error,
                        Level::WARN => palette.warning,
                        Level::INFO => ui.visuals().text_color(),
                        _ => palette.muted,
                    };
                    let message = redact_secrets_in_text(&l.message, &secrets);
                    let shown = format!("{} {:<7} {}", l.time, l.level_label(), message);
                    ui.label(RichText::new(shown).monospace().color(color));
                }
            },
        );
    }
}

impl eframe::App for BratskApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.shutdown.close_requested() && !self.close_sent {
            self.close_sent = true;
            self.pending_external_start = None;
            self.engine.stop();
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.poll();
        // Статус и статистика обновляются из сетевого потока — перерисовываем периодически.
        let ctx = ui.ctx().clone();
        ctx.request_repaint_after(Duration::from_millis(500));

        egui::Panel::top("top").show(ui, |ui| self.top_bar(ui));
        egui::Panel::bottom("log")
            .resizable(true)
            .default_size(230.0)
            .min_size(90.0)
            .show(ui, |ui| self.log_panel(ui));
        egui::Panel::left("profiles")
            .resizable(true)
            .default_size(240.0)
            .min_size(180.0)
            .show(ui, |ui| self.profiles_panel(ui));
        egui::CentralPanel::default_margins().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.add_space(6.0);
                self.editor(ui);
                ui.add_space(10.0);
                ui.separator();
                self.local_proxy_section(ui);
                ui.add_space(10.0);
                ui.separator();
                self.apps_section(ui);
                self.advanced_section(ui);
            });
        });
        self.sync_redaction_to_engine();
        self.external_consent_modal(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Закрытие окна: единый путь остановки с ограниченным ожиданием отката.
        self.sync_redaction_to_engine();
        let _ = self.shutdown.stop_and_wait();
        // Последнее корректное состояние настроек не теряется при выходе.
        let _ = self.flush_settings();
        // Медленный диск не должен задерживать выход дольше ограниченного бюджета.
        let _ = self.flush_log_export();
    }
}

impl Drop for BratskApp {
    fn drop(&mut self) {
        let saver = saver_map_lock().remove(&self.settings_path);
        drop(saver);
        let exporter = log_exporter_map_lock().remove(&self.settings_path);
        drop(exporter);
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use bratsk_app::{Engine, Mode, Settings, Status};
    use bratsk_core::{ProxyKind, ProxyProfile};
    use bratsk_platform::{RouteSpec, SystemOps, SystemProxyState};
    use tokio::runtime::{Builder, Runtime};

    pub(crate) fn runtime() -> Runtime {
        Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("bratsk-gui-test")
            .build()
            .unwrap()
    }

    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new(label: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path =
                std::env::temp_dir().join(format!("bratsk-gui-test-{label}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) struct Gate {
        inner: Mutex<GateState>,
        cv: Condvar,
    }

    struct GateState {
        reached: bool,
        released: bool,
    }

    impl Gate {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: Mutex::new(GateState { reached: false, released: false }),
                cv: Condvar::new(),
            })
        }

        pub(crate) fn enter(&self) {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.reached = true;
            self.cv.notify_all();
            let started = Instant::now();
            while !g.released {
                let left = Duration::from_secs(15).saturating_sub(started.elapsed());
                if left.is_zero() {
                    break;
                }
                let (guard, _) = self.cv.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner());
                g = guard;
            }
        }

        pub(crate) fn wait_reached(&self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            while !g.reached {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                let (guard, _) = self.cv.wait_timeout(g, deadline - now).unwrap_or_else(|e| e.into_inner());
                g = guard;
            }
            true
        }

        pub(crate) fn release(&self) {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.released = true;
            self.cv.notify_all();
        }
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

    pub(crate) struct FakeOps {
        state: Mutex<SystemProxyState>,
        writes: Mutex<Vec<SystemProxyState>>,
        read_gate: Mutex<Option<Arc<Gate>>>,
        write_blocks: Mutex<Vec<WriteBlock>>,
        fail_writes: Mutex<Vec<FailWrite>>,
        delete_route_gate: Mutex<Option<Arc<Gate>>>,
    }

    impl FakeOps {
        pub(crate) fn new(initial: SystemProxyState) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(initial),
                writes: Mutex::new(Vec::new()),
                read_gate: Mutex::new(None),
                write_blocks: Mutex::new(Vec::new()),
                fail_writes: Mutex::new(Vec::new()),
                delete_route_gate: Mutex::new(None),
            })
        }

        pub(crate) fn current(&self) -> SystemProxyState {
            self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        pub(crate) fn writes(&self) -> Vec<SystemProxyState> {
            self.writes.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        pub(crate) fn block_next_read(&self, gate: Arc<Gate>) {
            *self.read_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some(gate);
        }

        pub(crate) fn block_next_write(
            &self,
            pred: impl Fn(&SystemProxyState) -> bool + Send + Sync + 'static,
            gate: Arc<Gate>,
        ) {
            self.write_blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(WriteBlock { pred: Box::new(pred), gate });
        }

        pub(crate) fn fail_next_write(
            &self,
            pred: impl Fn(&SystemProxyState) -> bool + Send + Sync + 'static,
            kind: io::ErrorKind,
            message: &str,
        ) {
            self.fail_writes.lock().unwrap_or_else(|e| e.into_inner()).push(FailWrite {
                pred: Box::new(pred),
                kind,
                message: message.to_string(),
            });
        }

        pub(crate) fn block_next_delete_route(&self, gate: Arc<Gate>) {
            *self.delete_route_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some(gate);
        }
    }

    impl SystemOps for FakeOps {
        fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
            let gate = self.read_gate.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(g) = gate {
                g.enter();
            }
            Ok(self.current())
        }

        fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
            self.writes.lock().unwrap_or_else(|e| e.into_inner()).push(s.clone());
            let gate = {
                let mut blocks = self.write_blocks.lock().unwrap_or_else(|e| e.into_inner());
                blocks.iter().position(|b| (b.pred)(s)).map(|i| blocks.remove(i).gate)
            };
            if let Some(g) = gate {
                g.enter();
            }
            let failed = {
                let mut fails = self.fail_writes.lock().unwrap_or_else(|e| e.into_inner());
                fails.iter().position(|f| (f.pred)(s)).map(|i| fails.remove(i))
            };
            if let Some(f) = failed {
                return Err(io::Error::new(f.kind, f.message));
            }
            *self.state.lock().unwrap_or_else(|e| e.into_inner()) = s.clone();
            Ok(())
        }

        fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
            Ok(())
        }

        fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
            let gate = self.delete_route_gate.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(g) = gate {
                g.enter();
            }
            Ok(())
        }

        fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn prior_proxy() -> SystemProxyState {
        SystemProxyState {
            enabled: true,
            server: Some("corp-proxy.test:8080".into()),
            bypass: Some("<local>;*.corp.invalid".into()),
            auto_config_url: Some("http://wpad.invalid/proxy.pac".into()),
            ..Default::default()
        }
    }

    pub(crate) fn test_settings() -> Settings {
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

    pub(crate) fn make_engine(rt: &Runtime, dir: &Path, ops: Arc<FakeOps>) -> Arc<Engine> {
        let mut engine = Engine::new(rt.handle().clone(), dir.to_path_buf(), ops);
        engine.protect = false;
        Arc::new(engine)
    }

    pub(crate) fn wait_for(engine: &Engine, pred: impl Fn(&Status) -> bool, timeout: Duration) -> Status {
        let deadline = Instant::now() + timeout;
        loop {
            let status = engine.status();
            if pred(&status) {
                return status;
            }
            if Instant::now() >= deadline {
                panic!("не дождались статуса за {timeout:?}, сейчас {status:?}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn wait_inactive(engine: &Engine, timeout: Duration) -> Status {
        wait_for(engine, |s| !s.is_active(), timeout)
    }

    pub(crate) fn journal_exists(dir: &Path) -> bool {
        dir.join("journal.json").exists()
    }

    pub(crate) fn write_recovery_journal(dir: &Path) {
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
}

#[cfg(test)]
mod shutdown_tests {
    use super::test_support::*;
    use super::*;
    use std::collections::HashMap;
    use std::io;
    use std::sync::Barrier;
    use std::thread;
    use tracing_subscriber::prelude::*;

    /// Собирает события `tracing`, испущенные в текущем потоке во время `f`.
    fn capture_logs<R>(f: impl FnOnce() -> R) -> (R, Vec<LogLine>) {
        let buffer = LogBuffer::new(256);
        let subscriber = tracing_subscriber::registry().with(buffer.layer());
        let result = tracing::subscriber::with_default(subscriber, f);
        (result, buffer.since(0))
    }

    fn find_text_center(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Pos2>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect().center());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    /// Нажимает кнопку `label` в верхней панели через синтетические события egui
    /// без создания окна и без реального ввода.
    pub(crate) fn click_top_bar_button(app: &mut BratskApp, ctx: &egui::Context, label: &str) {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 720.0));
        let run = |app: &mut BratskApp, events: Vec<egui::Event>| -> Option<egui::Pos2> {
            let input = egui::RawInput { screen_rect: Some(screen), events, ..Default::default() };
            let output = ctx.run_ui(input, |ui| app.top_bar(ui));
            let center = find_text_center(&output.shapes, label);
            output.drop_without_applying_deltas();
            center
        };
        let center = run(app, Vec::new()).expect("кнопка верхней панели не найдена");
        let pointer = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = run(app, vec![egui::Event::PointerMoved(center)]);
        let _ = run(app, vec![pointer(true)]);
        let _ = run(app, vec![pointer(false)]);
    }

    pub(crate) fn top_bar_settings() -> Settings {
        let mut settings = test_settings();
        settings.mode = Mode::LocalOnly;
        settings
    }

    fn make_app(engine: Arc<Engine>, shutdown: Arc<ShutdownController>, dir: &std::path::Path) -> BratskApp {
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings: Settings::default(),
            settings_path: dir.join("settings.toml"),
            secrets: Arc::new(bratsk_app::secrets::MemoryStore::default()),
            removed: Vec::new(),
            selected: None,
            form: None,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(32),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    /// Синтетический клик по активной кнопке «Старт» действительно запускает
    /// движок: это подтверждает, что тестовый ввод egui работает и следующий
    /// тест не проходит из-за промаха мимо кнопки.
    #[test]
    fn start_button_click_starts_engine_when_not_closing() {
        let rt = runtime();
        let dir = TempDir::new("start-button-normal");
        let ops = FakeOps::new(prior_proxy());
        let engine = make_engine(&rt, dir.path(), ops);
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let mut app = make_app(engine.clone(), shutdown.clone(), dir.path());
        app.settings = top_bar_settings();

        let ctx = egui::Context::default();
        click_top_bar_button(&mut app, &ctx, "Старт");
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));

        let _ = shutdown.stop_and_wait();
        assert_eq!(engine.status(), Status::Stopped);
    }

    /// P2 ревью B04: после запроса закрытия (в том числе из обработчика
    /// сигнала) кнопка «Старт» не должна запускать движок и увеличивать
    /// поколение, даже если окно ещё не успело закрыться. На исходной версии
    /// клик запускает движок и тест падает.
    #[test]
    fn start_button_rejected_after_close_request() {
        let rt = runtime();
        let dir = TempDir::new("start-button-closing");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior);
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let mut app = make_app(engine.clone(), shutdown.clone(), dir.path());
        app.settings = top_bar_settings();

        shutdown.request_close();
        assert!(shutdown.close_requested());

        let ctx = egui::Context::default();
        click_top_bar_button(&mut app, &ctx, "Старт");
        let status_after_click = engine.status();
        let writes_after_click = ops.writes();
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(
            status_after_click,
            Status::Stopped,
            "после запроса закрытия запуск из GUI должен быть запрещён"
        );
        assert!(writes_after_click.is_empty(), "запрещённый запуск не должен менять системный прокси");
        assert!(ops.writes().is_empty());
    }

    /// Закрытие окна из Running проходит через on_exit и единый контроллер:
    /// прежний включённый прокси восстанавливается ровно один раз, журнал удалён.
    #[test]
    fn closing_window_via_on_exit_restores_prior_proxy_once() {
        let rt = runtime();
        let dir = TempDir::new("on-exit-running");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(installed.enabled);
        assert_eq!(installed.auto_config_url, None);
        assert!(journal_exists(dir.path()));

        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let mut app = make_app(engine.clone(), shutdown.clone(), dir.path());

        let check_engine = engine.clone();
        let check_ops = ops.clone();
        let check_dir = dir.path().to_path_buf();
        let check_gate = restore_gate.clone();
        let check_installed = installed.clone();
        let releaser = thread::spawn(move || {
            assert!(check_gate.wait_reached(Duration::from_secs(5)), "откат должен дойти до записи прокси");
            assert_eq!(check_engine.status(), Status::Stopping);
            assert_eq!(check_ops.current(), check_installed, "до записи прокси ещё изменён");
            assert!(journal_exists(&check_dir), "журнал удаляется только после успешного отката");
            check_gate.release();
        });

        eframe::App::on_exit(&mut app, None);
        releaser.join().unwrap();

        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert_eq!(writes.len(), 2, "ожидались одна установка и один откат: {writes:?}");
        assert_eq!(writes[0], installed);
        assert_eq!(writes[1], prior);

        // Повторный on_exit после завершения не пишет прокси снова.
        eframe::App::on_exit(&mut app, None);
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes(), writes);
        assert!(!journal_exists(dir.path()));
    }

    /// Повторные запросы выхода во время отката ждут ту же задачу: ровно один
    /// откат, новый запуск запрещён до завершения, после завершения — Completed.
    #[test]
    fn repeated_exit_requests_share_one_rollback_and_reject_start() {
        let rt = runtime();
        let dir = TempDir::new("repeated-exit");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();

        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));

        let first = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.stop_and_wait())
        };
        let second = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.stop_and_wait())
        };

        assert!(restore_gate.wait_reached(Duration::from_secs(5)), "выход должен дойти до отката");
        assert_eq!(engine.status(), Status::Stopping);
        assert_eq!(ops.current(), installed);
        assert!(journal_exists(dir.path()));
        assert!(
            engine.start(&test_settings()).is_err(),
            "во время уже идущего отката новый запуск должен отклоняться"
        );

        // Ещё один запрос выхода не запускает второй откат.
        let third = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.stop_and_wait())
        };
        restore_gate.release();

        assert_eq!(first.join().unwrap(), ShutdownOutcome::Completed);
        assert_eq!(second.join().unwrap(), ShutdownOutcome::Completed);
        assert_eq!(third.join().unwrap(), ShutdownOutcome::Completed);
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert_eq!(writes.len(), 2, "не должно быть повторного отката: {writes:?}");
        assert_eq!(writes[0], installed);
        assert_eq!(writes[1], prior);

        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.writes(), writes, "запрос выхода после завершения не пишет прокси");
        assert_eq!(engine.status(), Status::Stopped);
    }

    /// Отмена из Starting до записи системного прокси не меняет прокси и не
    /// публикует Running; журнал восстановленного прошлого сеанса закрыт.
    #[test]
    fn closing_from_starting_before_proxy_write_keeps_prior_proxy() {
        let rt = runtime();
        let dir = TempDir::new("start-cancel-before");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        write_recovery_journal(dir.path());
        let recovery_gate = Gate::new();
        ops.block_next_delete_route(recovery_gate.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());

        engine.start(&test_settings()).unwrap();
        assert!(
            recovery_gate.wait_reached(Duration::from_secs(5)),
            "запуск должен дойти до восстановления журнала прошлого сеанса"
        );
        assert_eq!(engine.status(), Status::Starting);
        assert!(ops.writes().is_empty(), "до изменения ОС прокси ещё не записывался");

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let closer = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.stop_and_wait())
        };
        wait_for(&engine, |s| *s == Status::Stopping, Duration::from_secs(5));
        recovery_gate.release();

        assert_eq!(closer.join().unwrap(), ShutdownOutcome::Completed);
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(ops.writes().is_empty(), "отмена до записи не должна менять прокси: {:?}", ops.writes());
        assert!(!journal_exists(dir.path()), "журнал прошлого сеанса должен быть закрыт");
    }

    /// Отмена из Starting во время чтения текущего прокси не публикует
    /// Running и обязательно откатывает позднюю запись системного прокси.
    #[test]
    fn closing_from_starting_during_proxy_read_rolls_back_without_running() {
        let rt = runtime();
        let dir = TempDir::new("start-cancel-read");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let read_gate = Gate::new();
        ops.block_next_read(read_gate.clone());
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));

        engine.start(&test_settings()).unwrap();
        assert!(read_gate.wait_reached(Duration::from_secs(5)), "запуск должен дойти до чтения прокси");
        assert_eq!(engine.status(), Status::Starting);
        assert!(ops.writes().is_empty(), "до чтения прокси ещё не записывался");

        let closer = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.stop_and_wait())
        };
        wait_for(&engine, |s| *s == Status::Stopping, Duration::from_secs(5));
        read_gate.release();

        assert!(restore_gate.wait_reached(Duration::from_secs(5)), "поздняя запись обязана откатиться");
        let observed = engine.status();
        assert!(!matches!(observed, Status::Running { .. }), "после отмены Running недопустим: {observed:?}");
        restore_gate.release();

        assert_eq!(closer.join().unwrap(), ShutdownOutcome::Completed);
        let final_status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(final_status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert!(writes.len() >= 2, "ожидались запись прокси и откат: {writes:?}");
        assert_ne!(writes[0], prior);
        assert_eq!(writes.last(), Some(&prior));
    }

    /// Отмена из Starting после/во время записи системного прокси обязательно
    /// сопровождается откатом и не публикует Running.
    #[test]
    fn closing_from_starting_during_proxy_write_rolls_back_without_running() {
        let rt = runtime();
        let dir = TempDir::new("start-cancel-write");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let write_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s != &prior, write_gate.clone());
        }
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let engine = make_engine(&rt, dir.path(), ops.clone());

        engine.start(&test_settings()).unwrap();
        assert!(write_gate.wait_reached(Duration::from_secs(5)), "запуск должен дойти до записи прокси");
        assert_eq!(engine.status(), Status::Starting);

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let closer = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.stop_and_wait())
        };
        wait_for(&engine, |s| *s == Status::Stopping, Duration::from_secs(5));
        write_gate.release();

        assert!(
            restore_gate.wait_reached(Duration::from_secs(5)),
            "отмена во время записи обязана откатить прокси"
        );
        let observed = engine.status();
        assert!(!matches!(observed, Status::Running { .. }), "после отмены Running недопустим: {observed:?}");
        restore_gate.release();

        assert_eq!(closer.join().unwrap(), ShutdownOutcome::Completed);
        let final_status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(final_status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert!(writes.len() >= 2, "ожидались запись прокси и откат: {writes:?}");
        assert_ne!(writes[0], prior);
        assert_eq!(writes.last(), Some(&prior));
    }

    /// Истечение бюджета выхода даёт TimedOut (не успех), статус остаётся
    /// Stopping, журнал сохраняется и восстанавливается следующим запуском.
    #[test]
    fn timed_out_exit_is_not_success_and_next_start_recovers() {
        let rt = runtime();
        let dir = TempDir::new("timeout-exit");
        let restart_dir = TempDir::new("timeout-restart");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let engine = make_engine(&rt, dir.path(), ops.clone());

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));
        std::fs::copy(dir.path().join("journal.json"), restart_dir.path().join("journal.json")).unwrap();

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let first_started = Instant::now();
        let outcome = shutdown.stop_and_wait();
        assert_eq!(outcome, ShutdownOutcome::TimedOut, "истечение бюджета нельзя выдавать за успех");
        assert!(
            first_started.elapsed() >= Duration::from_secs(4),
            "первое ожидание должно использовать бюджет выхода: {:?}",
            first_started.elapsed()
        );
        assert_eq!(engine.status(), Status::Stopping, "незавершённый выход остаётся видимым");
        assert_eq!(ops.current(), installed, "откат ещё не применён");
        assert!(journal_exists(dir.path()), "журнал сохраняется до завершения отката");
        assert!(
            engine.start(&test_settings()).is_err(),
            "во время незавершённого выхода новый запуск запрещён"
        );
        assert_eq!(
            shutdown.stop_and_wait(),
            ShutdownOutcome::TimedOut,
            "повторное ожидание упирается в тот же бюджет"
        );

        restore_gate.release();
        let final_status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(final_status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let (completed, final_logs) = capture_logs(|| shutdown.stop_and_wait());
        assert_eq!(completed, ShutdownOutcome::Completed);
        assert_eq!(engine.status(), Status::Stopped);
        assert!(
            final_logs.iter().any(|l| l.level == Level::INFO && l.message.contains("остановлен")),
            "переход TimedOut → Stopped должен попасть в журнал: {final_logs:?}"
        );

        let restart_ops = FakeOps::new(installed);
        let restarted = make_engine(&rt, restart_dir.path(), restart_ops.clone());
        let report = restarted.recover().unwrap().expect("сохранённый журнал должен восстановиться");
        assert!(report.is_clean(), "{:?}", report.failed);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(restart_ops.current(), prior);
        assert_eq!(restart_ops.writes(), vec![prior.clone()]);
        assert!(!journal_exists(restart_dir.path()));
        assert!(restarted.recover().unwrap().is_none());
        assert_eq!(restart_ops.current(), prior);
        assert_eq!(restart_ops.writes(), vec![prior]);
    }

    /// Ошибка восстановления не выглядит успешной остановкой: статус Failed
    /// отличим от Stopped/Stopping, журнал остаётся и восстанавливается при
    /// следующем запуске ровно один раз.
    #[test]
    fn failed_restore_is_distinct_and_restart_recovers_once() {
        let rt = runtime();
        let dir = TempDir::new("failed-restore");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        ops.fail_next_write(
            {
                let prior = prior.clone();
                move |s| s == &prior
            },
            io::ErrorKind::PermissionDenied,
            "синтетический отказ восстановления",
        );

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let outcome = shutdown.stop_and_wait();
        let failed_status = engine.status();
        assert_eq!(outcome, ShutdownOutcome::Completed, "задача остановки завершилась");
        match &failed_status {
            Status::Failed(message) => assert!(!message.is_empty(), "ошибка отката должна быть описана"),
            other => panic!("ошибка отката должна быть отлична от Stopped/Stopping: {other:?}"),
        }
        assert_eq!(ops.current(), installed, "неудачная запись не восстановила прокси");
        assert!(journal_exists(dir.path()), "журнал должен остаться для повтора");
        let after_failure = ops.writes();
        assert_eq!(after_failure.len(), 2, "установка и одна неудачная попытка отката: {after_failure:?}");

        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(engine.status(), failed_status, "повторный выход не затирает видимую ошибку");
        assert_eq!(ops.writes(), after_failure, "повторный выход не повторяет откат");

        let restarted = make_engine(&rt, dir.path(), ops.clone());
        let report = restarted.recover().unwrap().expect("журнал должен быть найден");
        assert!(report.is_clean(), "{:?}", report.failed);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes().last(), Some(&prior));
        assert!(!journal_exists(dir.path()));
        let after_recover = ops.writes();
        assert!(restarted.recover().unwrap().is_none());
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes(), after_recover, "повторное восстановление не пишет прокси снова");
    }

    /// WM_QUERYENDSESSION и отмена WM_ENDSESSION не останавливают сеанс:
    /// движок остаётся Running, наш прокси и журнал не меняются, а новый
    /// сеанс выхода после отмены получает полный свежий бюджет.
    #[test]
    fn session_end_query_and_cancelled_keep_running_session_intact() {
        let rt = runtime();
        let dir = TempDir::new("session-query-cancel");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));

        // WM_QUERYENDSESSION: завершение разрешается сразу, движок и журнал не трогаются.
        assert!(shutdown.query_end_session());
        assert_eq!(shutdown.handle_session_event(SessionEndEvent::Query), 1);
        assert_eq!(shutdown.handle_session_event(SessionEndEvent::Query), 1);
        assert!(matches!(engine.status(), Status::Running { .. }));
        assert_eq!(ops.current(), installed);
        assert!(journal_exists(dir.path()));
        assert_eq!(ops.writes(), vec![installed.clone()]);
        assert!(!shutdown.close_requested());

        // WM_ENDSESSION с wParam = FALSE: завершение отменено, сеанс продолжает работу.
        assert_eq!(shutdown.end_session(false), None);
        assert_eq!(shutdown.handle_session_event(SessionEndEvent::Cancelled), 0);
        assert!(matches!(engine.status(), Status::Running { .. }));
        assert_eq!(ops.current(), installed);
        assert!(journal_exists(dir.path()));
        assert_eq!(ops.writes(), vec![installed.clone()]);
        assert!(!shutdown.close_requested());
        assert!(
            shutdown.remaining_budget() > Duration::from_secs(4),
            "отмена завершения не должна расходовать бюджет следующего выхода"
        );

        // После отмены подтверждённый выход всё ещё выполняется в пределах свежего бюджета.
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let releaser = {
            let gate = restore_gate.clone();
            thread::spawn(move || {
                let reached = gate.wait_reached(Duration::from_secs(5));
                thread::sleep(Duration::from_millis(50));
                gate.release();
                reached
            })
        };
        assert_eq!(shutdown.end_session(true), Some(ShutdownOutcome::Completed));
        assert!(releaser.join().unwrap(), "откат должен начаться");
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        assert_eq!(ops.writes(), vec![installed, prior]);
    }

    /// WM_ENDSESSION с wParam = TRUE запускает единый путь выхода: повторные
    /// подтверждения делят одну задачу и ровно один откат, новый запуск во
    /// время отката отклоняется, после завершения записи прокси не повторяются.
    #[test]
    fn session_end_confirmed_restores_prior_proxy_once_for_all_confirmations() {
        let rt = runtime();
        let dir = TempDir::new("session-confirmed");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));

        let first = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.handle_session_event(SessionEndEvent::Confirmed))
        };
        let second = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.handle_session_event(SessionEndEvent::Confirmed))
        };

        assert!(
            restore_gate.wait_reached(Duration::from_secs(5)),
            "подтверждение завершения должно дойти до отката"
        );
        assert_eq!(engine.status(), Status::Stopping);
        assert_eq!(ops.current(), installed, "до записи прокси ещё изменён");
        assert!(journal_exists(dir.path()), "журнал удаляется только после успешного отката");
        assert!(
            engine.start(&test_settings()).is_err(),
            "во время уже идущего отката новый запуск должен отклоняться"
        );

        let third = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.handle_session_event(SessionEndEvent::Confirmed))
        };
        restore_gate.release();

        assert_eq!(first.join().unwrap(), 0);
        assert_eq!(second.join().unwrap(), 0);
        assert_eq!(third.join().unwrap(), 0);
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert_eq!(
            writes,
            vec![installed.clone(), prior.clone()],
            "ровно один откат на все подтверждения завершения"
        );

        // Повторное подтверждение после завершения выхода не пишет прокси снова.
        assert_eq!(shutdown.handle_session_event(SessionEndEvent::Confirmed), 0);
        assert_eq!(shutdown.end_session(true), Some(ShutdownOutcome::Completed));
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.writes(), writes);
    }

    /// Ошибка отката при подтверждении завершения сеанса не выглядит как
    /// Stopped: статус Failed, журнал остаётся, повторное подтверждение не
    /// повторяет откат, а следующий запуск восстанавливает прокси один раз.
    #[test]
    fn session_end_confirmed_failure_reports_status_failed_and_recovers_once() {
        let rt = runtime();
        let dir = TempDir::new("session-confirmed-failed");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        ops.fail_next_write(
            {
                let prior = prior.clone();
                move |s| s == &prior
            },
            io::ErrorKind::PermissionDenied,
            "синтетический отказ восстановления",
        );

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        assert_eq!(shutdown.handle_session_event(SessionEndEvent::Confirmed), 0);
        let failed_status = engine.status();
        match &failed_status {
            Status::Failed(message) => assert!(!message.is_empty(), "ошибка отката должна быть описана"),
            other => panic!("ошибка отката должна быть Status::Failed, а не {other:?}"),
        }
        assert_eq!(ops.current(), installed, "неудачная запись не восстановила прокси");
        assert!(journal_exists(dir.path()), "журнал остаётся для восстановления при следующем запуске");
        let after_failure = ops.writes();
        assert_eq!(
            after_failure.len(),
            2,
            "ожидались установка и одна неудачная попытка отката: {after_failure:?}"
        );
        assert_eq!(after_failure[0], installed);
        assert_eq!(after_failure[1], prior);

        assert_eq!(shutdown.handle_session_event(SessionEndEvent::Confirmed), 0);
        assert_eq!(shutdown.end_session(true), Some(ShutdownOutcome::Completed));
        assert_eq!(engine.status(), failed_status, "повторное подтверждение не затирает видимую ошибку");
        assert_eq!(ops.writes(), after_failure, "повторное подтверждение не повторяет откат");

        let restarted = make_engine(&rt, dir.path(), ops.clone());
        let report = restarted.recover().unwrap().expect("журнал должен быть найден при следующем запуске");
        assert!(report.is_clean(), "{:?}", report.failed);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes().last(), Some(&prior));
        assert!(!journal_exists(dir.path()));
        let after_recover = ops.writes();
        assert!(restarted.recover().unwrap().is_none());
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes(), after_recover, "повторное восстановление не пишет прокси снова");
    }

    /// Подтверждение завершения сеанса ограничено общим дедлайном: TimedOut
    /// не успех, статус остаётся Stopping, журнал сохранён, повторное
    /// подтверждение возвращается сразу и не запускает второй откат.
    #[test]
    fn session_end_confirmed_timeout_shares_deadline_for_repeated_confirmations() {
        let rt = runtime();
        let dir = TempDir::new("session-confirmed-timeout");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let started = Instant::now();
        assert_eq!(
            shutdown.end_session(true),
            Some(ShutdownOutcome::TimedOut),
            "истечение бюджета при подтверждении нельзя выдавать за успех"
        );
        assert!(
            started.elapsed() >= Duration::from_secs(4),
            "подтверждение должно ожидать в пределах бюджета: {:?}",
            started.elapsed()
        );
        assert!(restore_gate.wait_reached(Duration::from_secs(5)), "откат должен быть запущен");
        assert_eq!(engine.status(), Status::Stopping, "незавершённый выход остаётся видимым");
        assert_eq!(ops.current(), installed, "откат ещё не применён");
        assert!(journal_exists(dir.path()), "журнал сохраняется до завершения отката");
        assert_eq!(
            ops.writes(),
            vec![installed.clone(), prior.clone()],
            "попытка отката должна быть ровно одна"
        );

        let repeated_started = Instant::now();
        assert_eq!(shutdown.handle_session_event(SessionEndEvent::Confirmed), 0);
        assert_eq!(shutdown.end_session(true), Some(ShutdownOutcome::TimedOut));
        let repeated_elapsed = repeated_started.elapsed();
        assert!(
            repeated_elapsed < Duration::from_secs(1),
            "повторное подтверждение не должно продлевать дедлайн: {repeated_elapsed:?}"
        );
        assert_eq!(
            ops.writes(),
            vec![installed.clone(), prior.clone()],
            "повторное подтверждение не запускает второй откат"
        );
        assert!(
            engine.start(&test_settings()).is_err(),
            "во время незавершённого выхода новый запуск запрещён"
        );

        restore_gate.release();
        let final_status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(final_status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        assert_eq!(shutdown.end_session(true), Some(ShutdownOutcome::Completed));
        assert_eq!(ops.writes(), vec![installed, prior]);
    }

    /// Запуск GUI вызывает recover() до показа окна: журнал прошлого
    /// аварийного сеанса восстанавливается на подменных SystemOps в том же
    /// каталоге состояния.
    #[test]
    fn startup_recovery_before_window_restores_prior_proxy_once() {
        let rt = runtime();
        let dir = TempDir::new("startup-recovery");
        let prior = prior_proxy();
        let ops = FakeOps::new(bratsk_platform::SystemProxyState {
            enabled: true,
            server: Some("127.0.0.1:18080".into()),
            bypass: Some("<local>".into()),
            auto_config_url: None,
            ..Default::default()
        });

        // Имитация принудительной остановки прошлого процесса: журнал
        // остался на диске, а в ОС установлен наш прокси.
        let journal = r#"{
  "version": 1,
  "pid": 4242,
  "created_unix": 0,
  "changes": [
    {
      "kind": "system_proxy",
      "previous": {
        "enabled": true,
        "server": "corp-proxy.test:8080",
        "bypass": "<local>;*.corp.invalid",
        "auto_config_url": "http://wpad.invalid/proxy.pac"
      }
    }
  ]
}"#;
        std::fs::write(dir.path().join("journal.json"), journal).unwrap();
        assert!(journal_exists(dir.path()));

        let (engine, recovered) =
            engine_with_recovery(rt.handle().clone(), dir.path().to_path_buf(), ops.clone());
        let report = recovered
            .expect("чтение журнала при запуске не должно падать")
            .expect("журнал прошлого сеанса должен быть найден до окна");
        assert!(report.is_clean(), "{:?}", report.failed);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(report.previous_pid, Some(4242));
        assert_eq!(engine.status(), Status::Stopped, "движок готов к показу окна после восстановления");
        assert_eq!(ops.current(), prior, "прежний прокси восстановлен полностью до окна");
        assert_eq!(ops.writes(), vec![prior.clone()], "откат выполнен ровно один раз");
        assert!(!journal_exists(dir.path()), "журнал закрыт после успешного восстановления");
    }

    /// Регрессия B04: ранее завершённый управляемый выход не должен расходовать
    /// бюджет следующего сеанса. После завершения, паузы дольше 5 с и нового
    /// запуска закрытие обязано получить свежий бюджет и вернуть `Completed`,
    /// а не немедленный `TimedOut` из-за старого дедлайна.
    #[test]
    fn new_session_after_previous_exit_gets_fresh_budget() {
        let rt = runtime();
        let dir = TempDir::new("fresh-budget");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));

        // Ранее управляемый выход уже вызывался (например, отменённое
        // завершение сеанса Windows): он завершился, но оставил дедлайн.
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        thread::sleep(SHUTDOWN_BUDGET + Duration::from_millis(200));

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let releaser_gate = restore_gate.clone();
        let releaser = thread::spawn(move || {
            let reached = releaser_gate.wait_reached(Duration::from_secs(5));
            thread::sleep(Duration::from_millis(50));
            releaser_gate.release();
            reached
        });

        let outcome = shutdown.stop_and_wait();
        let reached = releaser.join().unwrap();
        let final_status = wait_inactive(&engine, Duration::from_secs(5));
        assert!(reached, "откат должен начаться");
        assert_eq!(outcome, ShutdownOutcome::Completed, "новый сеанс должен получить свежий бюджет выхода");
        assert_eq!(final_status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert_eq!(writes.len(), 2, "ожидались установка и один откат: {writes:?}");
        assert_eq!(writes[0], installed);
        assert_eq!(writes[1], prior);
    }

    /// Повторные запросы одного выхода используют общий дедлайн: после
    /// истечения бюджета следующий вызов обязан вернуться сразу, а не
    /// открывать себе новые 5 секунд ожидания.
    #[test]
    fn repeated_exit_requests_do_not_extend_deadline() {
        let rt = runtime();
        let dir = TempDir::new("shared-deadline");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();

        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));

        let first_started = Instant::now();
        let first = shutdown.stop_and_wait();
        let first_elapsed = first_started.elapsed();
        assert_eq!(first, ShutdownOutcome::TimedOut, "ожидание упирается в общий бюджет");
        assert!(
            first_elapsed >= Duration::from_secs(4),
            "первое ожидание должно использовать бюджет выхода: {first_elapsed:?}"
        );
        assert!(restore_gate.wait_reached(Duration::from_secs(1)), "откат должен быть запущен");

        let repeated_started = Instant::now();
        let repeated = shutdown.stop_and_wait();
        let repeated_elapsed = repeated_started.elapsed();
        assert_eq!(repeated, ShutdownOutcome::TimedOut, "незавершённый выход всё ещё не завершён");
        assert!(
            repeated_elapsed < Duration::from_secs(1),
            "повторный запрос не должен продлевать срок выхода: {repeated_elapsed:?}"
        );

        restore_gate.release();
        let final_status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(final_status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        let writes = ops.writes();
        assert_eq!(writes.len(), 2, "ровно один откат на все запросы выхода: {writes:?}");
        assert_eq!(writes[0], installed);
        assert_eq!(writes[1], prior);
    }

    #[test]
    fn close_request_is_idempotent_and_visible() {
        let rt = runtime();
        let dir = TempDir::new("close-request");
        let ops = FakeOps::new(prior_proxy());
        let engine = make_engine(&rt, dir.path(), ops);
        let shutdown = ShutdownController::new(engine);
        assert!(!shutdown.close_requested());
        shutdown.request_close();
        shutdown.request_close();
        assert!(shutdown.close_requested());
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
    }

    /// Пункт 3 ревью: после первого `TimedOut` повторный вызов с итоговым
    /// `Completed` и `Status::Failed` обязан записать ошибку отката в журнал.
    /// Повторный выход после этого не дублирует ошибку и не повторяет откат.
    #[test]
    fn timed_out_then_final_failed_is_logged_without_suppressing_error() {
        let rt = runtime();
        let dir = TempDir::new("timeout-then-failed");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        ops.fail_next_write(
            {
                let prior = prior.clone();
                move |s| s == &prior
            },
            io::ErrorKind::PermissionDenied,
            "синтетический отказ восстановления",
        );
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let first_started = Instant::now();
        assert_eq!(
            shutdown.stop_and_wait(),
            ShutdownOutcome::TimedOut,
            "первый выход должен упереться в общий бюджет"
        );
        assert!(
            first_started.elapsed() >= Duration::from_secs(4),
            "первое ожидание должно использовать бюджет выхода: {:?}",
            first_started.elapsed()
        );
        assert!(restore_gate.wait_reached(Duration::from_secs(1)), "откат должен быть запущен");
        assert_eq!(engine.status(), Status::Stopping);
        assert_eq!(ops.current(), installed, "до завершения отката прокси ещё наш");
        assert!(journal_exists(dir.path()), "журнал сохраняется до завершения отката");

        // Отпускаем восстановление: попытка завершается ошибкой отката.
        restore_gate.release();
        let final_status = wait_inactive(&engine, Duration::from_secs(5));
        let expected_error = match &final_status {
            Status::Failed(message) => message.clone(),
            other => panic!("ожидался Status::Failed после ошибки отката: {other:?}"),
        };
        assert_eq!(ops.current(), installed, "неудачная запись не восстановила прокси");
        assert!(journal_exists(dir.path()), "журнал остаётся для восстановления при запуске");

        let (second, logs) = capture_logs(|| shutdown.stop_and_wait());
        assert_eq!(second, ShutdownOutcome::Completed, "задача остановки завершилась");
        assert_eq!(engine.status(), final_status, "итоговый Failed сохраняется");
        assert!(
            logs.iter().any(|l| l.level == Level::ERROR && l.message.contains(&expected_error)),
            "итоговая ошибка отката после TimedOut должна попасть в журнал: {logs:?}"
        );

        let (third, repeated_logs) = capture_logs(|| shutdown.stop_and_wait());
        assert_eq!(third, ShutdownOutcome::Completed);
        assert!(
            repeated_logs.iter().all(|l| l.level != Level::ERROR),
            "повторный выход не должен дублировать ошибку отката: {repeated_logs:?}"
        );
        assert_eq!(
            ops.writes(),
            vec![installed, prior],
            "после TimedOut и ошибки откат не должен повторяться"
        );
    }

    /// Конкурентные запросы выхода делят один общий дедлайн: все получают
    /// `TimedOut` примерно по истечении одного бюджета, а не последовательных
    /// ожиданий; откат запускается ровно один раз.
    #[test]
    fn concurrent_stop_requests_share_one_timed_out_budget_and_rollback() {
        let rt = runtime();
        let dir = TempDir::new("concurrent-timeout");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));

        let requests = 3;
        let barrier = Arc::new(Barrier::new(requests));
        let mut handles = Vec::new();
        for _ in 0..requests {
            let shutdown = shutdown.clone();
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                let started = Instant::now();
                let outcome = shutdown.stop_and_wait();
                (outcome, started.elapsed())
            }));
        }

        assert!(restore_gate.wait_reached(Duration::from_secs(5)), "откат должен начаться");
        assert_eq!(engine.status(), Status::Stopping);
        assert_eq!(ops.current(), installed);
        assert!(journal_exists(dir.path()));
        assert!(engine.start(&test_settings()).is_err(), "во время выхода новый запуск запрещён");

        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for (outcome, elapsed) in &results {
            assert_eq!(*outcome, ShutdownOutcome::TimedOut, "общий бюджет истёк для всех запросов");
            assert!(
                *elapsed >= Duration::from_secs(4),
                "ожидание должно идти в пределах бюджета: {elapsed:?}"
            );
            assert!(
                *elapsed < Duration::from_secs(8),
                "запросы не должны ждать последовательно: {elapsed:?}"
            );
        }
        let repeated_started = Instant::now();
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::TimedOut);
        assert!(
            repeated_started.elapsed() < Duration::from_secs(1),
            "повторный запрос не должен продлевать дедлайн: {:?}",
            repeated_started.elapsed()
        );
        assert_eq!(engine.status(), Status::Stopping);
        assert!(journal_exists(dir.path()));
        assert_eq!(
            ops.writes(),
            vec![installed.clone(), prior.clone()],
            "откат должен быть запущен ровно один раз"
        );

        restore_gate.release();
        let final_status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(final_status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.writes(), vec![installed, prior]);
    }

    /// Новый сеанс после истёкшего дедлайна получает свежий общий бюджет,
    /// даже если его остановку одновременно запрашивают несколько потоков:
    /// старый дедлайн не вызывает мгновенный `TimedOut`, откат один на сеанс.
    #[test]
    fn concurrent_stop_after_new_session_gets_fresh_shared_budget() {
        let rt = runtime();
        let dir = TempDir::new("fresh-budget-concurrent");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        let gate1 = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, gate1.clone());
        }
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::TimedOut);
        assert!(gate1.wait_reached(Duration::from_secs(1)));
        gate1.release();
        assert_eq!(wait_inactive(&engine, Duration::from_secs(5)), Status::Stopped);
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));

        // Новый сеанс сразу после истёкшего дедлайна.
        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed2 = ops.current();
        assert_ne!(installed2, prior);
        assert!(journal_exists(dir.path()));
        let gate2 = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, gate2.clone());
        }

        let requests = 3;
        let barrier = Arc::new(Barrier::new(requests));
        let mut handles = Vec::new();
        for _ in 0..requests {
            let shutdown = shutdown.clone();
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                let started = Instant::now();
                let outcome = shutdown.stop_and_wait();
                (outcome, started.elapsed())
            }));
        }
        assert!(gate2.wait_reached(Duration::from_secs(5)), "откат нового сеанса должен начаться");
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for (outcome, elapsed) in &results {
            assert_eq!(*outcome, ShutdownOutcome::TimedOut);
            assert!(
                *elapsed >= Duration::from_secs(4),
                "новый сеанс обязан получить свежий бюджет, а не старый дедлайн: {elapsed:?}"
            );
            assert!(
                *elapsed < Duration::from_secs(8),
                "запросы не должны ждать последовательно: {elapsed:?}"
            );
        }
        gate2.release();
        assert_eq!(wait_inactive(&engine, Duration::from_secs(5)), Status::Stopped);
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(
            ops.writes(),
            vec![installed, prior.clone(), installed2, prior],
            "должен быть ровно один откат на сеанс при конкурентных запросах"
        );
        assert!(!journal_exists(dir.path()));
    }
}

#[cfg(test)]
mod external_access_tests {
    //! B05 (#13): сценарии окна без запуска приложения.
    //!
    //! Проверяем только состояние окна и `Engine` с имитацией `SystemOps`:
    //! реальная привязка к wildcard или внешнему адресу не выполняется.

    use super::*;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use bratsk_app::secrets::MemoryStore;
    use bratsk_core::ProxyProfile;
    use bratsk_platform::{RouteSpec, SystemOps, SystemProxyState};

    #[derive(Default)]
    struct FakeOps {
        state: Mutex<SystemProxyState>,
        writes: AtomicUsize,
    }

    impl SystemOps for FakeOps {
        fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
            Ok(self.state.lock().unwrap().clone())
        }
        fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
            self.writes.fetch_add(1, Ordering::SeqCst);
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

    impl FakeOps {
        fn is_untouched(&self) -> bool {
            self.writes.load(Ordering::SeqCst) == 0
                && *self.state.lock().unwrap() == SystemProxyState::default()
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "bratsk-gui-test-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn profile(name: &str) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        }
    }

    fn settings(listen: SocketAddr, mode: Mode, names: &[&str]) -> Settings {
        let active = names.first().map(|n| (*n).to_string());
        Settings {
            listen,
            mode,
            active_profile: active,
            profiles: names.iter().map(|n| profile(n)).collect(),
            ..Settings::default()
        }
    }

    fn build_app(
        rt: &tokio::runtime::Runtime,
        dir: &Path,
        ops: Arc<FakeOps>,
        settings: Settings,
    ) -> BratskApp {
        let mut engine = Engine::new(rt.handle().clone(), dir.join("state"), ops);
        engine.protect = false;
        let engine = Arc::new(engine);
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n))
            .or(if settings.profiles.is_empty() { None } else { Some(0) });
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        let secrets: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.join("settings.toml"),
            secrets,
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(128),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn wait_status(app: &BratskApp, pred: impl Fn(&Status) -> bool, timeout: Duration) -> Status {
        let started = Instant::now();
        loop {
            let s = app.engine.status();
            if pred(&s) {
                return s;
            }
            assert!(started.elapsed() < timeout, "не дождались статуса, сейчас {s:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn ipv6_loopback_available() -> bool {
        match std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            Ok(l) => {
                drop(l);
                true
            }
            Err(_) => false,
        }
    }

    fn find_text_center(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Pos2>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect().center());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn render_modal(
        ctx: &egui::Context,
        app: &mut BratskApp,
        events: Vec<egui::Event>,
    ) -> Vec<egui::epaint::ClippedShape> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1024.0, 768.0))),
            events,
            ..Default::default()
        };
        let mut out = ctx.run_pass(input, |ctx| app.external_consent_modal(ctx));
        out.textures_delta.clear();
        out.shapes
    }

    #[test]
    fn loopback_ipv4_and_ipv6_start_without_consent() {
        let rt = tokio::runtime::Runtime::new().unwrap();

        // Обычный IPv4 loopback в режиме системного прокси: адрес сервера — 127.0.0.1:port.
        let dir = TestDir::new("v4");
        let ops = Arc::new(FakeOps::default());
        let listen: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        let mut app = build_app(&rt, dir.path(), ops.clone(), settings(listen, Mode::SystemProxy, &["тест"]));
        app.request_start();
        assert!(app.pending_external_start.is_none(), "для 127.0.0.1 согласие не требуется");
        let st = wait_status(&app, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let running = match st {
            Status::Running { listen, .. } => listen,
            other => panic!("ожидали Running, получили {other:?}"),
        };
        assert_eq!(running.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let now = ops.state.lock().unwrap().clone();
        assert!(now.enabled, "системный прокси должен включаться");
        assert_eq!(now.server.as_deref(), Some(running.to_string().as_str()));
        assert_eq!(app.shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(app.engine.status(), Status::Stopped);
        assert_eq!(*ops.state.lock().unwrap(), SystemProxyState::default(), "системный прокси восстановлен");

        // IPv6 loopback (в т.ч. IPv6-only окружение) — без согласия.
        if !ipv6_loopback_available() {
            eprintln!("ПРОПУСК GUI IPv6 loopback: ОС не дала открыть [::1]");
            return;
        }
        let dir6 = TestDir::new("v6");
        let ops6 = Arc::new(FakeOps::default());
        let listen6: SocketAddr = (Ipv6Addr::LOCALHOST, 0).into();
        let mut app6 =
            build_app(&rt, dir6.path(), ops6.clone(), settings(listen6, Mode::SystemProxy, &["тест"]));
        app6.request_start();
        assert!(app6.pending_external_start.is_none(), "для [::1] согласие не требуется");
        let st = wait_status(&app6, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let running = match st {
            Status::Running { listen, .. } => listen,
            other => panic!("ожидали Running для [::1], получили {other:?}"),
        };
        assert_eq!(running.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        let now = ops6.state.lock().unwrap().clone();
        assert!(now.enabled);
        assert_eq!(
            now.server.as_deref(),
            Some(running.to_string().as_str()),
            "для [::1] системный прокси должен указывать на [::1]:port"
        );
        assert_eq!(app6.shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(app6.engine.status(), Status::Stopped);
        assert_eq!(*ops6.state.lock().unwrap(), SystemProxyState::default());
    }

    #[test]
    fn external_and_wildcard_require_one_time_consent_without_side_effects() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cases: Vec<(&str, SocketAddr)> = vec![
            ("IPv4 wildcard 0.0.0.0", (Ipv4Addr::UNSPECIFIED, 0).into()),
            ("IPv6 wildcard ::", (Ipv6Addr::UNSPECIFIED, 0).into()),
            ("внешний IPv4 192.0.2.1", SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0)),
            ("внешний IPv6 2001:db8::1", SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), 0)),
        ];

        for (label, listen) in cases {
            let dir = TestDir::new("consent");
            let ops = Arc::new(FakeOps::default());
            let initial = settings(listen, Mode::SystemProxy, &["тест"]);
            let mut app = build_app(&rt, dir.path(), ops.clone(), initial.clone());

            app.request_start();
            assert_eq!(
                app.pending_external_start,
                Some(ExternalStartRequest { listen, profile: "тест".into() }),
                "{label}: должно быть запрошено разовое согласие"
            );
            assert_eq!(app.engine.status(), Status::Stopped, "{label}: без согласия запуск запрещён");
            assert!(ops.is_untouched(), "{label}: системные настройки не должны меняться");
            assert_eq!(app.settings.listen, initial.listen, "{label}: адрес не должен меняться");
            assert!(
                !app.settings_path.exists(),
                "{label}: согласие и настройки не должны сохраняться на диск"
            );
        }
    }

    #[test]
    fn pending_consent_is_reset_on_listen_or_profile_change_and_renders_headless() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = TestDir::new("reset");
        let ops = Arc::new(FakeOps::default());
        let listen: SocketAddr = (Ipv4Addr::UNSPECIFIED, 0).into();
        let mut app =
            build_app(&rt, dir.path(), ops.clone(), settings(listen, Mode::SystemProxy, &["тест", "второй"]));

        app.request_start();
        assert!(app.pending_external_start.is_some());
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1024.0, 768.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ctx| app.external_consent_modal(ctx));
        out.textures_delta.clear();
        assert!(app.pending_external_start.is_some(), "без решения согласие остаётся ожидающим");
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());

        // Смена адреса сбрасывает согласие и не запускает прокси.
        app.settings.listen = "127.0.0.1:0".parse().unwrap();
        app.external_consent_modal(&ctx);
        assert!(app.pending_external_start.is_none(), "смена адреса должна сбросить согласие");
        assert_eq!(app.engine.status(), Status::Stopped);
        let (msg, is_error, _) = app.notice.clone().expect("должно быть уведомление о сбросе");
        assert!(is_error && msg.contains("заново"), "неожиданное уведомление: {msg}");

        // Новый запрос и смена профиля снова сбрасывают согласие.
        app.settings.listen = listen;
        app.request_start();
        assert!(app.pending_external_start.is_some());
        app.settings.active_profile = Some("второй".into());
        app.external_consent_modal(&ctx);
        assert!(app.pending_external_start.is_none(), "смена профиля должна сбросить согласие");
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());

        // Сохранение профиля формой тоже сбрасывает ожидающее согласие.
        app.request_start();
        assert!(app.pending_external_start.is_some());
        app.selected = Some(1);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[1]));
        app.form.as_mut().unwrap().host = "127.0.0.2".into();
        app.commit_form();
        assert!(app.pending_external_start.is_none(), "сохранение формы профиля должно сбрасывать согласие");
        assert_eq!(app.engine.status(), Status::Stopped);
    }

    #[test]
    fn explicit_consent_does_not_persist_and_default_start_still_refuses() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = TestDir::new("oneshot");
        let ops = Arc::new(FakeOps::default());
        // 192.0.2.1 — внешний адрес из TEST-NET-1; привязка к нему не выполняется
        // (ОС вернёт ошибку), поэтому wildcard/внешний слушатель не открывается.
        let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0);
        let s = settings(listen, Mode::SystemProxy, &["тест"]);
        let mut app = build_app(&rt, dir.path(), ops.clone(), s.clone());

        app.request_start();
        assert_eq!(app.pending_external_start, Some(ExternalStartRequest { listen, profile: "тест".into() }));
        assert!(ops.is_untouched());

        // Путь подтверждения модального окна — явный вызов с разовым разрешением.
        app.engine
            .start_with_external_access(&app.settings)
            .expect("явный запуск должен проходить правило адреса");
        let st = wait_status(&app, |st| !st.is_active(), Duration::from_secs(5));
        match st {
            Status::Failed(msg) => {
                assert!(!msg.is_empty());
                assert!(
                    !msg.contains("доступен другим устройствам"),
                    "явное разрешение должно обходить правило адреса, получено: {msg}"
                );
            }
            Status::Stopped => {}
            other => panic!("неожиданный статус после явного запуска на внешнем адресе: {other:?}"),
        }
        assert!(ops.is_untouched(), "внешний адрес не должен менять системные настройки");

        // Следующий обычный запрос снова требует согласия: оно не сохранилось.
        app.request_start();
        assert_eq!(
            app.pending_external_start,
            Some(ExternalStartRequest { listen, profile: "тест".into() }),
            "согласие должно быть однократным"
        );
        assert!(!app.engine.status().is_active());

        // И обычный start движка тоже по-прежнему отказывает.
        let err = app.engine.start(&s).expect_err("обычный start обязан отказать");
        assert!(
            err.contains("доступен другим устройствам") && !err.contains("не удалось занять"),
            "ожидали отказ правила доступа до привязки, получено: {err}"
        );
        assert!(ops.is_untouched());
        assert!(!app.settings_path.exists(), "разовое согласие не пишется в настройки");
    }

    #[test]
    fn start_without_active_profile_is_reported_without_consent() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = TestDir::new("noprofile");
        let ops = Arc::new(FakeOps::default());
        let listen: SocketAddr = (Ipv4Addr::UNSPECIFIED, 0).into();
        let mut s = settings(listen, Mode::SystemProxy, &["тест"]);
        s.active_profile = None;
        let mut app = build_app(&rt, dir.path(), ops.clone(), s);
        app.request_start();
        assert!(app.pending_external_start.is_none());
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());
        let (msg, is_error, _) = app.notice.clone().expect("должно быть уведомление");
        assert!(is_error && msg.contains("профиль"));
    }

    /// Регрессия #12+#13: после запроса закрытия `request_start` обязан
    /// отклонить запуск для любого адреса, не создавать и не переносить
    /// ожидающее согласие, не менять движок, настройки и системный прокси.
    #[test]
    fn request_start_after_close_request_rejects_addresses_without_consent_or_side_effects() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cases: Vec<(&str, SocketAddr)> = vec![
            ("IPv4 loopback 127.0.0.1", (Ipv4Addr::LOCALHOST, 0).into()),
            ("IPv6 loopback [::1]", (Ipv6Addr::LOCALHOST, 0).into()),
            ("IPv4 wildcard 0.0.0.0", (Ipv4Addr::UNSPECIFIED, 0).into()),
            ("IPv6 wildcard ::", (Ipv6Addr::UNSPECIFIED, 0).into()),
            ("внешний IPv4 192.0.2.1", SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0)),
            ("внешний IPv6 2001:db8::1", SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), 0)),
        ];

        for (label, listen) in cases {
            let dir = TestDir::new("close-start");
            let ops = Arc::new(FakeOps::default());
            let initial = settings(listen, Mode::SystemProxy, &["тест", "второй"]);
            let mut app = build_app(&rt, dir.path(), ops.clone(), initial.clone());
            // Ранее выданное ожидающее согласие для другого адреса/профиля
            // не должно перенестись на запуск после запроса закрытия.
            app.pending_external_start = Some(ExternalStartRequest {
                listen: (Ipv4Addr::UNSPECIFIED, 0).into(),
                profile: "тест".into(),
            });
            app.shutdown.request_close();
            assert!(app.shutdown.close_requested(), "{label}: запрос закрытия должен быть видим");

            app.request_start();

            assert!(
                app.pending_external_start.is_none(),
                "{label}: после запроса закрытия согласие не запрашивается и прежнее сбрасывается"
            );
            assert_eq!(app.engine.status(), Status::Stopped, "{label}: движок не должен запускаться");
            assert_eq!(app.engine.run_generation(), 0, "{label}: поколение запусков не должно меняться");
            assert!(ops.is_untouched(), "{label}: системный прокси не должен меняться");
            assert_eq!(app.settings.listen, initial.listen, "{label}: адрес настроек не должен меняться");
            assert!(
                !app.settings_path.exists(),
                "{label}: отклонённый запуск не должен сохранять настройки или согласие"
            );
            let (msg, is_error, _) =
                app.notice.clone().expect("отклонение запуска при закрытии должно быть сообщено");
            assert!(is_error && msg.contains("завершает работу"), "{label}: неожиданное уведомление: {msg}");
        }
    }

    /// Регрессия #12+#13: если согласие на внешний доступ уже ожидалось,
    /// запрос закрытия до подтверждения сбрасывает его; синтетический клик по
    /// «Разрешить запуск» после закрытия ничего не запускает и не оставляет
    /// побочных эффектов.
    #[test]
    fn confirming_external_consent_after_close_request_does_not_start() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = TestDir::new("close-consent");
        let ops = Arc::new(FakeOps::default());
        let listen: SocketAddr = (Ipv4Addr::UNSPECIFIED, 0).into();
        let mut app = build_app(&rt, dir.path(), ops.clone(), settings(listen, Mode::SystemProxy, &["тест"]));

        app.request_start();
        assert_eq!(app.pending_external_start, Some(ExternalStartRequest { listen, profile: "тест".into() }));

        // Модальное окно открывается до запроса закрытия, поэтому кнопка
        // подтверждения реально отрисована и её координаты известны.
        let ctx = egui::Context::default();
        // Первый проход создаёт область модального окна, второй рисует
        // элементы с готовой геометрией и текстовыми примитивами.
        let _ = render_modal(&ctx, &mut app, Vec::new());
        let shapes = render_modal(&ctx, &mut app, Vec::new());
        let center = find_text_center(&shapes, "Разрешить запуск")
            .expect("в модальном окне должна быть кнопка подтверждения");
        assert!(app.pending_external_start.is_some(), "до решения согласие остаётся ожидающим");
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());

        app.shutdown.request_close();
        assert!(app.shutdown.close_requested());

        let pointer = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render_modal(&ctx, &mut app, vec![egui::Event::PointerMoved(center)]);
        let _ = render_modal(&ctx, &mut app, vec![pointer(true)]);
        let _ = render_modal(&ctx, &mut app, vec![pointer(false)]);

        assert!(app.pending_external_start.is_none(), "закрытие должно сбросить ожидающее согласие");
        assert_eq!(app.engine.status(), Status::Stopped, "подтверждение после закрытия не запускает движок");
        assert_eq!(app.engine.run_generation(), 0, "подтверждение после закрытия не должно запускать сеанс");
        assert!(ops.is_untouched(), "подтверждение после закрытия не меняет системный прокси");
        assert_eq!(app.settings.listen, listen, "адрес настроек не должен меняться");
        assert!(!app.settings_path.exists(), "согласие не должно сохраняться на диск");
        let (msg, is_error, _) =
            app.notice.clone().expect("отмена подтверждения при закрытии должна быть сообщена");
        assert!(
            is_error && msg.contains("завершает работу"),
            "неожиданное уведомление после закрытия: {msg}"
        );
    }

    /// Регрессия #13: согласие для внешнего адреса и профиля не переносится
    /// на другой профиль или адрес. Смена профиля сбрасывает старое ожидание,
    /// новый запрос привязывается к новому профилю, а смена адреса на loopback
    /// не использует прежнее внешнее согласие.
    #[test]
    fn pending_consent_is_not_transferred_between_addresses_and_profiles() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = TestDir::new("no-transfer");
        let ops = Arc::new(FakeOps::default());
        let external = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0);
        let mut app = build_app(
            &rt,
            dir.path(),
            ops.clone(),
            settings(external, Mode::SystemProxy, &["тест", "второй"]),
        );

        app.request_start();
        assert_eq!(
            app.pending_external_start,
            Some(ExternalStartRequest { listen: external, profile: "тест".into() })
        );
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());

        // Смена профиля при том же внешнем адресе сбрасывает старое согласие.
        let ctx = egui::Context::default();
        app.settings.active_profile = Some("второй".into());
        app.external_consent_modal(&ctx);
        assert!(
            app.pending_external_start.is_none(),
            "старое согласие не должно переноситься на новый профиль"
        );
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());
        let (msg, is_error, _) = app.notice.clone().expect("сброс согласия должен быть сообщён");
        assert!(is_error && msg.contains("заново"), "неожиданное уведомление о смене профиля: {msg}");

        // Новый запрос фиксирует уже новый профиль, а не прежний.
        app.request_start();
        assert_eq!(
            app.pending_external_start,
            Some(ExternalStartRequest { listen: external, profile: "второй".into() }),
            "новый запрос согласия должен относиться к текущему профилю"
        );
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());

        // Смена адреса на loopback не использует внешнее согласие: запуск идёт
        // как обычный loopback без согласия и с текущим профилем.
        app.settings.listen = "127.0.0.1:0".parse().unwrap();
        app.request_start();
        assert!(
            app.pending_external_start.is_none(),
            "для loopback согласие не требуется и старое не переносится"
        );
        let st = wait_status(&app, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        match st {
            Status::Running { profile, listen, .. } => {
                assert_eq!(profile, "второй", "должен использоваться текущий профиль");
                assert_eq!(listen.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
            }
            other => panic!("ожидали Running на loopback, получили {other:?}"),
        }
        assert_eq!(app.shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(
            *ops.state.lock().unwrap() == SystemProxyState::default(),
            "после остановки системный прокси должен быть восстановлен"
        );
        assert!(
            !app.settings_path.exists(),
            "смена адреса/профиля в памяти не должна писать настройки без сохранения"
        );
    }
}

#[cfg(test)]
mod check_report_tests {
    //! #70: список профилей показывает последнюю задержку и категорию сбоя,
    //! а не только «OK»/«ошибка»; окно не создаётся.

    use super::test_support::*;
    use super::*;
    use bratsk_core::{ProxyKind, ProxyProfile};

    fn profile(name: &str) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        }
    }

    fn app_with_profile(rt: &tokio::runtime::Runtime, dir: &TempDir, name: &str) -> BratskApp {
        let engine = make_engine(rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let mut settings = test_settings();
        settings.profiles = vec![profile(name)];
        settings.active_profile = Some(name.into());
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(bratsk_app::secrets::MemoryStore::default()),
            removed: Vec::new(),
            selected: Some(0),
            form: None,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(32),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn render_profiles(app: &mut BratskApp) -> String {
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| app.profiles_panel(ui));
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        output.drop_without_applying_deltas();
        texts.join("\n")
    }

    #[test]
    fn profile_list_shows_latency_instead_of_only_ok() {
        let rt = runtime();
        let dir = TempDir::new("check-latency");
        let mut app = app_with_profile(&rt, &dir, "профиль-70");
        app.checks.insert("профиль-70".into(), Check::Done(Ok(Duration::from_millis(42))));

        let text = render_profiles(&mut app);
        assert!(text.contains("42 мс"), "в списке профилей нет последней задержки: {text}");
        assert!(!text.contains("— OK"), "в списке остался только «OK» без задержки: {text}");
    }

    #[test]
    fn profile_list_shows_error_category_for_each_class() {
        let rt = runtime();
        let dir = TempDir::new("check-error-kind");
        let mut app = app_with_profile(&rt, &dir, "профиль-70");
        for (error, expected) in [
            ("DNS: имя не разрешилось", "ошибка: DNS"),
            ("TCP: соединение отклонено", "ошибка: TCP"),
            ("TLS/CA: сертификат не доверен", "ошибка: TLS/CA"),
            ("авторизация: неверный пароль", "ошибка: авторизация"),
            ("отказ CONNECT: 403 Forbidden", "ошибка: отказ CONNECT"),
        ] {
            app.checks.insert("профиль-70".into(), Check::Done(Err(error.into())));
            let text = render_profiles(&mut app);
            assert!(
                text.contains(expected),
                "в списке нет категории «{expected}» для ошибки «{error}»: {text}"
            );
        }
    }
}

#[cfg(test)]
mod p1_6_tests {
    //! P1.6 (#17): ввод дополнительных полей, фоновое сохранение, ошибки и
    //! ограниченный flush при выходе. Только синтетические пароли и подменное
    //! хранилище; реальные настройки и Secret Service не затрагиваются.

    use super::test_support::{make_engine, runtime, FakeOps, Gate, TempDir};
    use super::*;
    use bratsk_core::ProxyProfile;
    use bratsk_platform::SystemProxyState;
    use std::io;
    use tracing_subscriber::prelude::*;

    const OFFICE_OLD: &str = "synthetic-p17-office-old";
    const OFFICE_NEW: &str = "synthetic-p17-office-new";
    const OFFICE_LATEST: &str = "synthetic-p17-office-latest";
    const HOME_SECRET: &str = "synthetic-p17-home-secret";
    const PANEL_SECRET: &str = "synthetic-p17-panel-secret";

    fn profile(name: &str, password: Option<&str>) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Http,
            host: "10.0.0.5".into(),
            port: 3128,
            username: Some("ivan".into()),
            password: password.map(Into::into),
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        }
    }

    #[derive(Default)]
    struct SpyState {
        map: HashMap<String, String>,
        fail_set: bool,
        set_gate: Option<Arc<Gate>>,
        gets: Vec<String>,
        sets: Vec<(String, String)>,
        deletes: Vec<String>,
    }

    #[derive(Default)]
    struct SpyStore {
        state: Mutex<SpyState>,
    }

    impl SpyStore {
        fn lock(&self) -> std::sync::MutexGuard<'_, SpyState> {
            self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        fn value(&self, key: &str) -> Option<String> {
            self.lock().map.get(key).cloned()
        }

        fn clear_log(&self) {
            let mut state = self.lock();
            state.gets.clear();
            state.sets.clear();
            state.deletes.clear();
        }

        fn log(&self) -> (Vec<String>, Vec<(String, String)>, Vec<String>) {
            let state = self.lock();
            (state.gets.clone(), state.sets.clone(), state.deletes.clone())
        }

        fn set_fail(&self, fail: bool) {
            self.lock().fail_set = fail;
        }

        fn block_set(&self, gate: Arc<Gate>) {
            self.lock().set_gate = Some(gate);
        }
    }

    impl SecretStore for SpyStore {
        fn get(&self, key: &str) -> io::Result<Option<String>> {
            let mut state = self.lock();
            state.gets.push(key.to_string());
            Ok(state.map.get(key).cloned())
        }

        fn set(&self, key: &str, secret: &str) -> io::Result<()> {
            let gate = {
                let mut state = self.lock();
                state.sets.push((key.to_string(), secret.to_string()));
                if state.fail_set {
                    return Err(io::Error::other(format!(
                        "синтетический отказ хранилища для секрета {secret}"
                    )));
                }
                state.set_gate.take()
            };
            if let Some(gate) = gate {
                gate.enter();
            }
            self.lock().map.insert(key.to_string(), secret.to_string());
            Ok(())
        }

        fn delete(&self, key: &str) -> io::Result<()> {
            let mut state = self.lock();
            state.deletes.push(key.to_string());
            state.map.remove(key);
            Ok(())
        }

        fn persistent(&self) -> bool {
            true
        }
    }

    fn seed_settings(dir: &std::path::Path, spy: &Arc<SpyStore>) -> Settings {
        let path = dir.join("settings.toml");
        let settings = Settings {
            listen: "127.0.0.1:18080".parse().unwrap(),
            bypass: "seed-bypass".into(),
            check_target: "seed-target:443".into(),
            mode: Mode::LocalOnly,
            profiles: vec![
                profile("office", Some(OFFICE_OLD)),
                profile("home", Some(HOME_SECRET)),
                profile("panel", Some(PANEL_SECRET)),
            ],
            active_profile: Some("office".into()),
            ..Settings::default()
        };
        settings.save(&path, spy.as_ref(), &[]).unwrap();
        spy.clear_log();
        let loaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert!(loaded.file_load_error.is_none(), "{:?}", loaded.file_load_error);
        assert!(loaded.secret_load_errors.is_empty(), "{:?}", loaded.secret_load_errors);
        spy.clear_log();
        loaded
    }

    fn build_app(
        rt: &tokio::runtime::Runtime,
        dir: &std::path::Path,
        settings: Settings,
        secrets: Arc<dyn SecretStore>,
    ) -> BratskApp {
        let ops = FakeOps::new(SystemProxyState::default());
        let engine = make_engine(rt, dir, ops);
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n))
            .or(if settings.profiles.is_empty() { None } else { Some(0) });
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.join("settings.toml"),
            secrets,
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(128),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn find_text_rect(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Rect> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Rect>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn render_advanced(
        app: &mut BratskApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> Vec<egui::epaint::ClippedShape> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 1000.0))),
            events,
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| app.advanced_section(ui));
        out.textures_delta.clear();
        out.shapes
    }

    fn click_at(app: &mut BratskApp, ctx: &egui::Context, pos: egui::Pos2) {
        let _ = render_advanced(app, ctx, vec![egui::Event::PointerMoved(pos)]);
        let pointer = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render_advanced(app, ctx, vec![pointer(true)]);
        let _ = render_advanced(app, ctx, vec![pointer(false)]);
    }

    fn press_key(app: &mut BratskApp, ctx: &egui::Context, key: egui::Key) {
        for pressed in [true, false] {
            let _ = render_advanced(
                app,
                ctx,
                vec![egui::Event::Key {
                    key,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
        }
    }

    fn open_advanced(app: &mut BratskApp, ctx: &egui::Context) {
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let shapes = render_advanced(app, ctx, Vec::new());
        let header = find_text_rect(&shapes, "Дополнительно")
            .expect("заголовок «Дополнительно» должен быть нарисован")
            .center();
        click_at(app, ctx, header);
        for _ in 0..5 {
            let shapes = render_advanced(app, ctx, Vec::new());
            if find_text_rect(&shapes, "seed-bypass").is_some() {
                return;
            }
        }
        panic!("после раскрытия «Дополнительно» поля ввода не появились");
    }

    fn field_positions(ctx: &egui::Context, app: &mut BratskApp) -> (egui::Pos2, egui::Pos2, egui::Pos2) {
        let shapes = render_advanced(app, ctx, Vec::new());
        let bypass =
            find_text_rect(&shapes, "seed-bypass").expect("поле bypass должно быть видно").right_center();
        let target = find_text_rect(&shapes, "seed-target:443")
            .expect("поле check_target должно быть видно")
            .right_center();
        let listen =
            find_text_rect(&shapes, "127.0.0.1:18080").expect("поле listen должно быть видно").right_center();
        (bypass, target, listen)
    }

    fn assert_no_store_ops(spy: &Arc<SpyStore>, context: &str) {
        let (gets, sets, deletes) = spy.log();
        assert!(gets.is_empty(), "{context}: лишние чтения секретов: {gets:?}");
        assert!(sets.is_empty(), "{context}: лишние записи секретов: {sets:?}");
        assert!(deletes.is_empty(), "{context}: лишние удаления секретов: {deletes:?}");
    }

    fn assert_no_secret_in_text(text: &str, place: &str) {
        for secret in [OFFICE_OLD, OFFICE_NEW, OFFICE_LATEST, HOME_SECRET, PANEL_SECRET] {
            assert!(!text.contains(secret), "секрет в {place}: {text}");
        }
    }

    fn wait_saver_idle(app: &BratskApp, context: &str) {
        let saver = app.existing_saver().expect("фоновое сохранение должно быть создано");
        assert!(saver.wait_idle(Duration::from_secs(5)), "{context}: очередь сохранения не опустела");
    }

    #[test]
    fn advanced_input_does_not_save_per_keystroke_and_flushes_on_confirm_and_exit() {
        let rt = runtime();
        let dir = TempDir::new("p17-input");
        let spy = Arc::new(SpyStore::default());
        let loaded = seed_settings(dir.path(), &spy);
        let path = dir.path().join("settings.toml");
        let initial_file = std::fs::read(&path).unwrap();
        let mut app = build_app(&rt, dir.path(), loaded, spy.clone());

        let ctx = egui::Context::default();
        open_advanced(&mut app, &ctx);
        let (bypass_pos, target_pos, listen_pos) = field_positions(&ctx, &mut app);

        // Ввод в bypass: каждый символ меняет память формы, но не файл и не хранилище.
        click_at(&mut app, &ctx, bypass_pos);
        press_key(&mut app, &ctx, egui::Key::End);
        let mut expected_bypass = "seed-bypass".to_string();
        for ch in "X;Y".chars() {
            let _ = render_advanced(&mut app, &ctx, vec![egui::Event::Text(ch.to_string())]);
            expected_bypass.push(ch);
            assert_eq!(app.settings.bypass, expected_bypass);
            assert_eq!(
                std::fs::read(&path).unwrap(),
                initial_file,
                "ввод в bypass не должен писать файл на каждый символ"
            );
            assert_no_store_ops(&spy, "ввод bypass");
        }

        // Enter подтверждает поле: сохраняется последнее значение, секреты не трогаются.
        press_key(&mut app, &ctx, egui::Key::Enter);
        wait_saver_idle(&app, "подтверждение bypass");
        app.poll();
        let after_bypass = std::fs::read(&path).unwrap();
        assert_ne!(after_bypass, initial_file);
        assert!(String::from_utf8_lossy(&after_bypass).contains(&expected_bypass));
        assert_no_store_ops(&spy, "подтверждение bypass");

        // Ввод в check_target не пишет файл до потери фокуса.
        click_at(&mut app, &ctx, target_pos);
        press_key(&mut app, &ctx, egui::Key::End);
        let mut expected_target = "seed-target:443".to_string();
        for ch in "A:B".chars() {
            let _ = render_advanced(&mut app, &ctx, vec![egui::Event::Text(ch.to_string())]);
            expected_target.push(ch);
            assert_eq!(app.settings.check_target, expected_target);
            assert_eq!(std::fs::read(&path).unwrap(), after_bypass, "ввод в check_target не пишет файл");
            assert_no_store_ops(&spy, "ввод check_target");
        }

        // Переход на listen подтверждает check_target: одна запись на подтверждение.
        click_at(&mut app, &ctx, listen_pos);
        wait_saver_idle(&app, "подтверждение check_target");
        app.poll();
        let after_target = std::fs::read(&path).unwrap();
        assert_ne!(after_target, after_bypass);
        let target_text = String::from_utf8_lossy(&after_target).to_string();
        assert!(target_text.contains(&expected_target));
        assert_no_store_ops(&spy, "подтверждение check_target");

        // Некорректное промежуточное значение listen не затирает последнее
        // корректное значение и не пишет файл.
        press_key(&mut app, &ctx, egui::Key::End);
        let valid_prefixes = ["127.0.0.1:1808", "127.0.0.1:180", "127.0.0.1:18", "127.0.0.1:1"];
        for expected in valid_prefixes {
            press_key(&mut app, &ctx, egui::Key::Backspace);
            assert_eq!(app.settings.listen, expected.parse::<SocketAddr>().unwrap());
            assert_eq!(std::fs::read(&path).unwrap(), after_target, "ввод listen не пишет файл");
            assert_no_store_ops(&spy, "ввод listen");
        }
        press_key(&mut app, &ctx, egui::Key::Backspace);
        assert_eq!(
            app.settings.listen,
            "127.0.0.1:1".parse::<SocketAddr>().unwrap(),
            "некорректный промежуточный адрес не должен затирать последнее корректное значение"
        );
        for ch in "8090".chars() {
            let _ = render_advanced(&mut app, &ctx, vec![egui::Event::Text(ch.to_string())]);
            assert_eq!(std::fs::read(&path).unwrap(), after_target, "ввод listen не пишет файл");
            assert_no_store_ops(&spy, "ввод listen");
        }
        let expected_listen = "127.0.0.1:8090".parse::<SocketAddr>().unwrap();
        assert_eq!(app.settings.listen, expected_listen);

        // Явное подтверждение кнопкой сохраняет последнее корректное значение listen.
        let shapes = render_advanced(&mut app, &ctx, Vec::new());
        let save_button = find_text_rect(&shapes, "Сохранить настройки")
            .expect("кнопка подтверждения дополнительных настроек должна быть видна")
            .center();
        click_at(&mut app, &ctx, save_button);
        wait_saver_idle(&app, "подтверждение listen");
        app.poll();
        let after_save = std::fs::read(&path).unwrap();
        assert_ne!(after_save, after_target);
        let saved_text = String::from_utf8_lossy(&after_save).to_string();
        assert!(saved_text.contains("127.0.0.1:8090"));
        assert_no_secret_in_text(&saved_text, "файл настроек после подтверждения");
        assert_no_store_ops(&spy, "подтверждение listen");

        // Неподтверждённый ввод при выходе сохраняется ограниченным flush.
        click_at(&mut app, &ctx, bypass_pos);
        press_key(&mut app, &ctx, egui::Key::End);
        for ch in ";exit".chars() {
            let _ = render_advanced(&mut app, &ctx, vec![egui::Event::Text(ch.to_string())]);
            assert_eq!(std::fs::read(&path).unwrap(), after_save, "ввод перед выходом не пишет файл");
        }
        let expected_exit_bypass = format!("{expected_bypass};exit");
        assert_eq!(app.settings.bypass, expected_exit_bypass);
        let started = Instant::now();
        eframe::App::on_exit(&mut app, None);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "flush при выходе без блокировки должен завершиться быстро: {:?}",
            started.elapsed()
        );
        wait_saver_idle(&app, "выход");
        app.poll();
        assert!(app.notice.as_ref().is_none_or(|(_, is_error, _)| !is_error), "{:?}", app.notice);
        assert_no_store_ops(&spy, "выход");
        let final_text = std::fs::read_to_string(&path).unwrap();
        assert!(final_text.contains(&expected_exit_bypass));
        assert!(final_text.contains(&expected_target));
        assert!(final_text.contains("127.0.0.1:8090"));
        assert_no_secret_in_text(&final_text, "файл настроек после выхода");

        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.bypass, expected_exit_bypass);
        assert_eq!(reloaded.check_target, expected_target);
        assert_eq!(reloaded.listen, expected_listen);
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_OLD));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(PANEL_SECRET));
    }

    #[test]
    fn blocked_store_does_not_block_ui_and_coalesces_to_latest_without_touching_other_secrets() {
        let rt = runtime();
        let dir = TempDir::new("p17-blocked");
        let spy = Arc::new(SpyStore::default());
        let loaded = seed_settings(dir.path(), &spy);
        let path = dir.path().join("settings.toml");
        let initial_file = std::fs::read(&path).unwrap();
        let mut app = build_app(&rt, dir.path(), loaded, spy.clone());

        let gate = Gate::new();
        spy.block_set(gate.clone());
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        app.form.as_mut().unwrap().password = OFFICE_NEW.into();
        let started = Instant::now();
        app.commit_form();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "подтверждение формы не должно ждать хранилище: {:?}",
            started.elapsed()
        );
        assert!(gate.wait_reached(Duration::from_secs(5)), "фоновая запись должна начаться");
        assert_eq!(std::fs::read(&path).unwrap(), initial_file, "до завершения записи файл не меняется");

        // Пока фоновая запись заблокирована, интерфейс рисуется и принимает ввод.
        let ctx = egui::Context::default();
        open_advanced(&mut app, &ctx);
        let (bypass_pos, _, _) = field_positions(&ctx, &mut app);
        click_at(&mut app, &ctx, bypass_pos);
        press_key(&mut app, &ctx, egui::Key::End);
        let frame_started = Instant::now();
        let _ = render_advanced(&mut app, &ctx, vec![egui::Event::Text("Z".into())]);
        assert!(
            frame_started.elapsed() < Duration::from_millis(500),
            "кадр с вводом не должен ждать заблокированное хранилище: {:?}",
            frame_started.elapsed()
        );
        assert_eq!(app.settings.bypass, "seed-bypassZ");
        assert_eq!(std::fs::read(&path).unwrap(), initial_file, "ввод не пишет файл до подтверждения");

        // Много подтверждений подряд заменяют один ожидающий снимок; побеждает последний.
        let loop_started = Instant::now();
        let mut latest = String::new();
        for i in 0..20 {
            latest = format!("synthetic-p17-latest-{i:02}");
            app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
            app.form.as_mut().unwrap().password = latest.clone();
            let enqueue_started = Instant::now();
            app.commit_form();
            assert!(
                enqueue_started.elapsed() < Duration::from_millis(200),
                "подтверждение {i} не должно ждать хранилище: {:?}",
                enqueue_started.elapsed()
            );
        }
        assert!(
            loop_started.elapsed() < Duration::from_secs(2),
            "серия подтверждений при заблокированном хранилище не должна растягиваться: {:?}",
            loop_started.elapsed()
        );
        assert!(app.existing_saver().is_some(), "фоновое сохранение должно быть создано");

        gate.release();
        wait_saver_idle(&app, "разблокированное сохранение");
        app.poll();

        let (gets, sets, deletes) = spy.log();
        assert_eq!(
            gets,
            vec!["Bratsk/office".to_string(), "Bratsk/office".to_string()],
            "должен читаться только изменённый профиль: {gets:?}"
        );
        assert_eq!(
            sets,
            vec![
                ("Bratsk/office".to_string(), OFFICE_NEW.to_string()),
                ("Bratsk/office".to_string(), latest.clone()),
            ],
            "подтверждения должны свернуться в первую и последнюю запись: {sets:?}"
        );
        assert!(deletes.is_empty(), "удалений быть не должно: {deletes:?}");
        assert_eq!(spy.value("Bratsk/office").as_deref(), Some(latest.as_str()));
        assert_eq!(spy.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
        assert_eq!(spy.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("seed-bypassZ"), "последний снимок должен включать ввод: {text}");
        assert_no_secret_in_text(&text, "файл настроек после фоновой записи");
        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.bypass, "seed-bypassZ");
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(latest.as_str()));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(PANEL_SECRET));
    }

    #[test]
    fn save_error_is_visible_secret_hidden_and_retry_writes_latest() {
        let rt = runtime();
        let dir = TempDir::new("p17-error");
        let spy = Arc::new(SpyStore::default());
        let loaded = seed_settings(dir.path(), &spy);
        let path = dir.path().join("settings.toml");
        let initial_file = std::fs::read(&path).unwrap();
        let mut app = build_app(&rt, dir.path(), loaded, spy.clone());

        spy.set_fail(true);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        app.form.as_mut().unwrap().password = OFFICE_NEW.into();
        app.commit_form();
        wait_saver_idle(&app, "ошибочная запись");

        let buffer = LogBuffer::new(64);
        let subscriber = tracing_subscriber::registry().with(buffer.layer());
        tracing::subscriber::with_default(subscriber, || app.poll());
        let logs = buffer.since(0);

        let (message, is_error, _) = app.notice.clone().expect("ошибка сохранения должна быть видна");
        assert!(is_error, "ошибка должна помечаться как ошибка: {message}");
        assert!(message.contains("Не удалось сохранить настройки"), "{message}");
        assert_no_secret_in_text(&message, "уведомление об ошибке");
        assert!(message.contains("[скрыто]"), "значение секрета должно быть скрыто: {message}");
        for line in &logs {
            assert_no_secret_in_text(&line.message, "журнал ошибки");
        }
        assert!(logs.iter().any(|line| line.level == Level::ERROR), "ошибка должна попасть в журнал");

        assert_eq!(std::fs::read(&path).unwrap(), initial_file, "ошибочная запись не меняет файл");
        assert_eq!(spy.value("Bratsk/office").as_deref(), Some(OFFICE_OLD));
        assert_eq!(spy.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
        assert_eq!(spy.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));
        assert!(
            !app.form.as_ref().expect("форма профиля заполнена").show_password,
            "после ошибки пароль в форме должен оставаться скрытым"
        );
        let (gets, sets, deletes) = spy.log();
        assert_eq!(sets, vec![("Bratsk/office".to_string(), OFFICE_NEW.to_string())]);
        assert!(gets.iter().all(|key| key == "Bratsk/office"), "{gets:?}");
        assert!(deletes.is_empty(), "{deletes:?}");

        // После устранения отказа повторное подтверждение сохраняет последнее значение.
        spy.set_fail(false);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        app.form.as_mut().unwrap().password = OFFICE_LATEST.into();
        app.commit_form();
        wait_saver_idle(&app, "повторная запись");
        app.poll();
        assert_eq!(spy.value("Bratsk/office").as_deref(), Some(OFFICE_LATEST));
        assert_eq!(spy.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
        assert_eq!(spy.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_no_secret_in_text(&text, "файл настроек после повтора");
        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_LATEST));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(PANEL_SECRET));
    }

    #[test]
    fn exit_flush_is_bounded_when_store_blocks_and_saves_pending_latest_after_release() {
        let rt = runtime();
        let dir = TempDir::new("p17-exit-timeout");
        let spy = Arc::new(SpyStore::default());
        let loaded = seed_settings(dir.path(), &spy);
        let path = dir.path().join("settings.toml");
        let mut app = build_app(&rt, dir.path(), loaded, spy.clone());

        let gate = Gate::new();
        spy.block_set(gate.clone());
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        app.form.as_mut().unwrap().password = OFFICE_NEW.into();
        app.commit_form();
        assert!(gate.wait_reached(Duration::from_secs(5)), "фоновая запись должна начаться");

        // Неподтверждённое изменение в памяти должно попасть в flush при выходе.
        app.settings.bypass = "exit-latest-bypass".into();
        let started = Instant::now();
        eframe::App::on_exit(&mut app, None);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(4),
            "выход должен подождать доступное хранилище в пределах бюджета flush: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(8),
            "выход не должен зависать дольше ограниченного flush: {elapsed:?}"
        );
        let (message, is_error, _) = app.notice.clone().expect("ошибка таймаута flush должна быть видна");
        assert!(is_error, "{message}");
        assert!(message.contains("Не удалось сохранить настройки"), "{message}");
        assert_no_secret_in_text(&message, "уведомление о таймауте выхода");

        // Разблокировка хранилища после таймаута не теряет последний снимок.
        gate.release();
        wait_saver_idle(&app, "после освобождения хранилища");
        app.poll();
        assert_eq!(spy.value("Bratsk/office").as_deref(), Some(OFFICE_NEW));
        assert_eq!(spy.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
        assert_eq!(spy.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));
        let (gets, sets, deletes) = spy.log();
        assert_eq!(
            sets,
            vec![("Bratsk/office".to_string(), OFFICE_NEW.to_string())],
            "ожидаемый снимок выхода не должен повторно писать неизменённый пароль: {sets:?}"
        );
        assert_eq!(gets, vec!["Bratsk/office".to_string()], "{gets:?}");
        assert!(deletes.is_empty(), "{deletes:?}");

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("exit-latest-bypass"), "последнее состояние должно сохраниться: {text}");
        assert_no_secret_in_text(&text, "файл настроек после выхода");
        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.bypass, "exit-latest-bypass");
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_NEW));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(PANEL_SECRET));
    }

    #[test]
    fn poll_does_not_show_stale_failure_after_newer_success() {
        let rt = runtime();
        let dir = TempDir::new("p17-stale-poll");
        let spy = Arc::new(SpyStore::default());
        let loaded = seed_settings(dir.path(), &spy);
        let path = dir.path().join("settings.toml");
        let mut app = build_app(&rt, dir.path(), loaded, spy.clone());

        // seq = 1 завершается ошибкой и остаётся непрочитанным.
        spy.set_fail(true);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        app.form.as_mut().unwrap().password = OFFICE_NEW.into();
        app.commit_form();
        wait_saver_idle(&app, "первая ошибочная запись");

        // seq = 2 успевает сохраниться до следующего poll().
        spy.set_fail(false);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        app.form.as_mut().unwrap().password = OFFICE_LATEST.into();
        app.commit_form();
        wait_saver_idle(&app, "вторая успешная запись");
        assert_eq!(spy.value("Bratsk/office").as_deref(), Some(OFFICE_LATEST));

        let buffer = LogBuffer::new(64);
        let subscriber = tracing_subscriber::registry().with(buffer.layer());
        tracing::subscriber::with_default(subscriber, || app.poll());
        let logs = buffer.since(0);

        assert!(
            app.notice.as_ref().is_none_or(|(_, is_error, _)| !is_error),
            "успешное сохранение новее ошибки не должно показывать ложную ошибку: {:?}",
            app.notice
        );
        assert!(
            logs.iter().all(|line| line.level != Level::ERROR),
            "в журнале не должно быть устаревшей ошибки сохранения: {logs:?}"
        );
        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_LATEST));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(PANEL_SECRET));
    }

    #[test]
    fn flush_does_not_report_stale_failure_after_newer_success() {
        let rt = runtime();
        let dir = TempDir::new("p17-stale-flush");
        let spy = Arc::new(SpyStore::default());
        let loaded = seed_settings(dir.path(), &spy);
        let path = dir.path().join("settings.toml");
        let mut app = build_app(&rt, dir.path(), loaded, spy.clone());

        // seq = 1 завершается ошибкой и не забирается через poll().
        spy.set_fail(true);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        app.form.as_mut().unwrap().password = OFFICE_NEW.into();
        app.commit_form();
        wait_saver_idle(&app, "ошибочная запись перед flush");

        // Более новый снимок сохраняется успешно в flush(): возврат true не
        // должен сопровождаться уведомлением об устаревшей ошибке.
        spy.set_fail(false);
        app.settings.bypass = "flush-after-stale-error".into();
        let started = Instant::now();
        let saved = app.flush_settings();
        assert!(saved, "flush должен вернуть true после успешной записи более нового снимка");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "flush не должен ждать лишнего: {:?}",
            started.elapsed()
        );
        assert!(
            app.notice.as_ref().is_none_or(|(_, is_error, _)| !is_error),
            "flush не должен показывать уведомление об устаревшей ошибке: {:?}",
            app.notice
        );

        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.bypass, "flush-after-stale-error");
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_NEW));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(PANEL_SECRET));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_no_secret_in_text(&text, "файл настроек после flush");
    }

    #[test]
    fn invalid_listen_input_is_reported_on_focus_loss_without_changing_address() {
        let rt = runtime();
        let dir = TempDir::new("p17-invalid-listen");
        let spy = Arc::new(SpyStore::default());
        let loaded = seed_settings(dir.path(), &spy);
        let path = dir.path().join("settings.toml");
        let expected: SocketAddr = "127.0.0.1:18080".parse().unwrap();
        let mut app = build_app(&rt, dir.path(), loaded, spy.clone());

        let ctx = egui::Context::default();
        open_advanced(&mut app, &ctx);
        let (bypass_pos, _, listen_pos) = field_positions(&ctx, &mut app);

        click_at(&mut app, &ctx, listen_pos);
        press_key(&mut app, &ctx, egui::Key::End);
        let _ = render_advanced(&mut app, &ctx, vec![egui::Event::Text("x".into())]);
        assert_eq!(
            app.settings.listen, expected,
            "некорректный ввод не должен применять недопустимый SocketAddr"
        );

        // Уход фокуса с некорректным значением не должен быть молчаливым.
        click_at(&mut app, &ctx, bypass_pos);
        if let Some(saver) = app.existing_saver() {
            assert!(saver.wait_idle(Duration::from_secs(5)), "очередь сохранения не опустела");
        }
        app.poll();

        let (message, is_error, _) =
            app.notice.clone().expect("некорректный адрес локального прокси должен дать уведомление");
        assert!(is_error, "уведомление о некорректном адресе должно быть ошибкой: {message}");
        assert!(!message.is_empty(), "уведомление об ошибке не должно быть пустым");
        assert_eq!(
            app.settings.listen, expected,
            "некорректный ввод не должен менять последний корректный адрес"
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("18080x"), "некорректный адрес не должен попадать в файл: {text}");
        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.listen, expected);
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_OLD));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(PANEL_SECRET));
    }
}

#[cfg(test)]
mod tls_split_ui_tests {
    //! #56: интерфейс и сохранение `tls_split` при `tls = true` и `tls = false`.
    //! Окно не создаётся: egui рисуется в память, accesskit проверяет
    //! доступность и состояние переключателя.

    use super::test_support::{make_engine, prior_proxy, runtime, FakeOps, TempDir};
    use super::*;
    use bratsk_app::secrets::MemoryStore;
    use bratsk_core::ProxyProfile;

    const CHECKBOX_LABEL: &str = "Делить первый ClientHello на две записи";

    fn profile(tls: bool, tls_split: bool) -> ProxyProfile {
        ProxyProfile {
            name: "protected".into(),
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: 3128,
            username: None,
            password: None,
            tls,
            tls_server_name: tls.then(|| "localhost".into()),
            tls_ca_file: None,
            tls_split,
        }
    }

    fn single_profile_settings(tls: bool, tls_split: bool) -> Settings {
        Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: Mode::LocalOnly,
            active_profile: Some("protected".into()),
            profiles: vec![profile(tls, tls_split)],
            ..Settings::default()
        }
    }

    fn app_with_settings(rt: &tokio::runtime::Runtime, dir: &TempDir, settings: Settings) -> BratskApp {
        let engine = make_engine(rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = (!settings.profiles.is_empty()).then_some(0);
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(MemoryStore::default()),
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(64),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn render_editor(
        app: &mut BratskApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> (Vec<egui::epaint::ClippedShape>, Option<egui::accesskit::TreeUpdate>) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 800.0))),
            events,
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| app.editor(ui));
        let update = output.platform_output.accesskit_update.clone();
        let shapes = output.shapes.clone();
        output.drop_without_applying_deltas();
        (shapes, update)
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_text(shapes: &[egui::epaint::ClippedShape]) -> String {
        let mut texts = Vec::new();
        for clipped in shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        texts.join("\n")
    }

    fn find_text_center(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Pos2>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect().center());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn checkbox_node(update: Option<&egui::accesskit::TreeUpdate>) -> &egui::accesskit::Node {
        let update = update.expect("ожидалось обновление дерева accesskit");
        update
            .nodes
            .iter()
            .map(|(_, node)| node)
            .find(|node| {
                node.role() == egui::accesskit::Role::CheckBox && node.label() == Some(CHECKBOX_LABEL)
            })
            .unwrap_or_else(|| {
                panic!(
                    "чекбокс «{CHECKBOX_LABEL}» не найден: {:?}",
                    update
                        .nodes
                        .iter()
                        .filter(|(_, node)| node.role() == egui::accesskit::Role::CheckBox)
                        .map(|(_, node)| node.label())
                        .collect::<Vec<_>>()
                )
            })
    }

    fn click_text(app: &mut BratskApp, ctx: &egui::Context, label: &str) {
        let (shapes, _) = render_editor(app, ctx, Vec::new());
        let center = find_text_center(&shapes, label)
            .unwrap_or_else(|| panic!("текст «{label}» не найден в редакторе"));
        let _ = render_editor(app, ctx, vec![egui::Event::PointerMoved(center)]);
        let pointer = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render_editor(app, ctx, vec![pointer(true)]);
        let _ = render_editor(app, ctx, vec![pointer(false)]);
    }

    #[test]
    fn protected_profile_ui_shows_forced_checked_disabled_split_and_preserves_false() {
        let rt = runtime();
        let dir = TempDir::new("tls-split-ui-protected");
        let mut app = app_with_settings(&rt, &dir, single_profile_settings(true, false));
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        // Первый кадр создаёт дерево, второй стабильно отдаёт узлы виджетов.
        let _ = render_editor(&mut app, &ctx, Vec::new());
        let (shapes, update) = render_editor(&mut app, &ctx, Vec::new());
        let node = checkbox_node(update.as_ref());
        assert!(node.is_disabled(), "при tls=true переключатель tls_split должен быть заблокирован");
        assert_eq!(
            node.toggled(),
            Some(egui::accesskit::Toggled::True),
            "при tls=true переключатель должен выглядеть включённым даже при сохранённом false"
        );
        assert!(
            !app.form.as_ref().unwrap().tls_split,
            "отображение «включено» не должно перезаписывать сохранённое tls_split=false"
        );
        let text = rendered_text(&shapes);
        assert!(
            text.contains("tls_split не действует") && text.contains("сохраняется"),
            "в интерфейсе нет предупреждения о принудительном разделении при tls=true: {text}"
        );

        // Клик по заблокированному переключателю ничего не меняет.
        click_text(&mut app, &ctx, CHECKBOX_LABEL);
        assert!(
            !app.form.as_ref().unwrap().tls_split,
            "клик по заблокированному переключателю не должен менять tls_split=false"
        );
        let (_, update) = render_editor(&mut app, &ctx, Vec::new());
        let node = checkbox_node(update.as_ref());
        assert!(node.is_disabled());
        assert_eq!(node.toggled(), Some(egui::accesskit::Toggled::True));

        // Без TLS переключатель снова активен и показывает сохранённое false.
        app.form.as_mut().unwrap().tls = false;
        let (shapes, update) = render_editor(&mut app, &ctx, Vec::new());
        let node = checkbox_node(update.as_ref());
        assert!(!node.is_disabled(), "без TLS переключатель должен быть доступен");
        assert_eq!(
            node.toggled(),
            Some(egui::accesskit::Toggled::False),
            "после снятия TLS должен показаться сохранённый tls_split=false"
        );
        assert!(!app.form.as_ref().unwrap().tls_split);
        let text = rendered_text(&shapes);
        assert!(
            !text.contains("tls_split не действует"),
            "предупреждение о tls=true не должно оставаться без TLS: {text}"
        );

        // Активный переключатель по клику включает разделение.
        click_text(&mut app, &ctx, CHECKBOX_LABEL);
        assert!(
            app.form.as_ref().unwrap().tls_split,
            "клик по активному переключателю должен включить tls_split"
        );
        let (_, update) = render_editor(&mut app, &ctx, Vec::new());
        let node = checkbox_node(update.as_ref());
        assert!(!node.is_disabled());
        assert_eq!(node.toggled(), Some(egui::accesskit::Toggled::True));
    }

    #[test]
    fn ui_commit_and_save_preserve_explicit_tls_split_values() {
        let cases = [(true, false, true), (true, true, true), (false, false, false), (false, true, true)];
        for (tls, split, expected_effective) in cases {
            let rt = runtime();
            let dir = TempDir::new("tls-split-ui-save");
            let mut app = app_with_settings(&rt, &dir, single_profile_settings(tls, split));
            let ctx = egui::Context::default();
            let _ = render_editor(&mut app, &ctx, Vec::new());

            app.commit_form();
            assert!(app.form_error.is_none(), "ошибка формы: {:?}", app.form_error);
            assert!(app.flush_settings(), "настройки не сохранились (tls={tls}, tls_split={split})");
            let path = dir.path().join("settings.toml");
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.contains(&format!("tls = {tls}")), "tls={tls} потерян: {text}");
            assert!(text.contains(&format!("tls_split = {split}")), "tls_split={split} потерян: {text}");
            let store = MemoryStore::default();
            let reloaded = Settings::load(&path, &store).unwrap();
            assert_eq!(reloaded.file_load_error, None);
            let profile = &reloaded.profiles[0];
            assert_eq!(profile.tls, tls);
            assert_eq!(profile.tls_split, split);
            assert_eq!(profile.effective_tls_split(), expected_effective);
        }
    }
}

#[cfg(test)]
mod ca_file_ui_tests {
    //! #77: выбор CA-файла, безопасные сообщения об ошибках и предупреждение
    //! о WPAD в режиме системного прокси. Окно и системный диалог не создаются:
    //! egui рисуется в память, результат выбора передаётся напрямую.

    use super::test_support::{make_engine, prior_proxy, runtime, FakeOps, TempDir};
    use super::*;
    use bratsk_app::secrets::MemoryStore;
    use bratsk_core::ProxyProfile;
    use std::fs;

    const SECRET_CA_CONTENT: &str = "SYNTHETIC-CA-77-SECRET-CONTENT";

    fn profile(tls: bool) -> ProxyProfile {
        ProxyProfile {
            name: "ca-profile".into(),
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: 3128,
            username: None,
            password: None,
            tls,
            tls_server_name: tls.then(|| "localhost".into()),
            tls_ca_file: None,
            tls_split: true,
        }
    }

    fn settings_with(mode: Mode, tls: bool) -> Settings {
        Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode,
            active_profile: Some("ca-profile".into()),
            profiles: vec![profile(tls)],
            ..Settings::default()
        }
    }

    fn app_with_settings(rt: &tokio::runtime::Runtime, dir: &TempDir, settings: Settings) -> BratskApp {
        let engine = make_engine(rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = (!settings.profiles.is_empty()).then_some(0);
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(MemoryStore::default()),
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(64),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn write_ca(dir: &TempDir, name: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(
            &path,
            format!("-----BEGIN CERTIFICATE-----\n{SECRET_CA_CONTENT}\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
        path
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_text(shapes: &[egui::epaint::ClippedShape]) -> String {
        let mut texts = Vec::new();
        for clipped in shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        texts.join("\n")
    }

    fn render_top_bar(app: &mut BratskApp) -> String {
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 800.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| app.top_bar(ui));
        let text = rendered_text(&output.shapes);
        output.drop_without_applying_deltas();
        text
    }

    fn render_editor(app: &mut BratskApp) -> String {
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 800.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| app.editor(ui));
        let text = rendered_text(&output.shapes);
        output.drop_without_applying_deltas();
        text
    }

    #[test]
    fn cancel_keeps_form_and_existing_error() {
        let rt = runtime();
        let dir = TempDir::new("ca-cancel");
        let mut app = app_with_settings(&rt, &dir, settings_with(Mode::LocalOnly, true));
        app.form.as_mut().unwrap().tls_ca_file = "keep-me.pem".into();
        app.form_error = Some("прежняя ошибка формы".into());

        app.apply_ca_file_choice(None);
        assert_eq!(app.form.as_ref().unwrap().tls_ca_file, "keep-me.pem");
        assert_eq!(app.form_error.as_deref(), Some("прежняя ошибка формы"));

        let missing = dir.path().join("missing-ca.pem");
        app.apply_ca_file_choice(Some(missing.clone()));
        let rejected = app.form_error.clone().expect("отсутствующий файл должен дать ошибку");
        assert!(rejected.contains("не найден"), "{rejected}");
        assert_eq!(app.form.as_ref().unwrap().tls_ca_file, missing.display().to_string());

        app.apply_ca_file_choice(None);
        assert_eq!(
            app.form.as_ref().unwrap().tls_ca_file,
            missing.display().to_string(),
            "отмена не должна менять путь после отклонённого выбора"
        );
        assert_eq!(
            app.form_error.as_deref(),
            Some(rejected.as_str()),
            "отмена не должна скрывать прежнее сообщение"
        );
    }

    #[test]
    fn accepted_file_updates_form_and_clears_previous_error() {
        let rt = runtime();
        let dir = TempDir::new("ca-accept");
        let mut app = app_with_settings(&rt, &dir, settings_with(Mode::LocalOnly, true));
        app.form_error = Some("старая ошибка".into());
        let good = write_ca(&dir, "good-ca.pem");

        app.apply_ca_file_choice(Some(good.clone()));
        assert_eq!(app.form.as_ref().unwrap().tls_ca_file, good.display().to_string());
        assert!(app.form_error.is_none(), "успешный выбор должен снять прежнюю ошибку");
    }

    #[test]
    fn rejected_choice_sets_safe_error_and_editor_shows_it() {
        let rt = runtime();
        let dir = TempDir::new("ca-reject-ui");
        let mut app = app_with_settings(&rt, &dir, settings_with(Mode::LocalOnly, true));
        let missing = dir.path().join("missing-ca.pem");

        app.apply_ca_file_choice(Some(missing.clone()));
        let message = app.form_error.clone().expect("отсутствующий файл должен дать ошибку");
        assert!(message.contains("не найден"), "{message}");
        assert!(message.contains(&missing.display().to_string()), "{message}");
        assert!(!message.contains(SECRET_CA_CONTENT), "содержимое раскрыто: {message}");
        assert_eq!(app.form.as_ref().unwrap().tls_ca_file, missing.display().to_string());

        let text = render_editor(&mut app);
        assert!(text.contains(&message), "ошибка выбора CA не показана в редакторе: {text}");

        // Отмена после ошибки оставляет сообщение на экране.
        app.apply_ca_file_choice(None);
        let text = render_editor(&mut app);
        assert!(text.contains(&message), "отмена скрыла прежнее сообщение: {text}");
    }

    #[test]
    fn unreadable_choice_does_not_leak_file_content_into_message_or_ui() {
        let rt = runtime();
        let dir = TempDir::new("ca-unreadable-ui");
        let mut app = app_with_settings(&rt, &dir, settings_with(Mode::LocalOnly, true));
        let path = write_ca(&dir, "secret-ca.pem");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o000);
            fs::set_permissions(&path, perms).unwrap();
            if fs::File::open(&path).is_ok() {
                // root или ACL разрешают чтение вопреки mode 000 — сценарий
                // PermissionDenied недоступен без смены пользователя.
                let mut perms = fs::metadata(&path).unwrap().permissions();
                perms.set_mode(0o600);
                fs::set_permissions(&path, perms).unwrap();
                eprintln!("пропуск сценария нечитаемого файла: чтение разрешено текущему пользователю");
                return;
            }
        }
        #[cfg(windows)]
        let _lock = {
            use std::fs::OpenOptions;
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&path)
                .expect("открыть файл без совместного доступа для имитации блокировки")
        };

        app.apply_ca_file_choice(Some(path.clone()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&path, perms).unwrap();
        }

        let message = app.form_error.clone().expect("нечитаемый файл должен дать ошибку");
        assert!(message.contains("файл сертификата CA"), "нет понятной причины: {message}");
        assert!(
            message.contains("недоступен для чтения"),
            "отказ доступа или блокировка файла должны давать понятную ошибку чтения: {message}"
        );
        assert!(!message.contains(SECRET_CA_CONTENT), "содержимое файла раскрыто в сообщении: {message}");
        assert_eq!(app.form.as_ref().unwrap().tls_ca_file, path.display().to_string());

        let text = render_editor(&mut app);
        assert!(text.contains(&message), "ошибка не показана в редакторе: {text}");
        assert!(!text.contains(SECRET_CA_CONTENT), "содержимое файла попало в интерфейс: {text}");
    }

    #[test]
    fn editor_shows_ca_picker_button_only_when_tls_enabled() {
        let rt = runtime();
        let dir = TempDir::new("ca-picker-ui");
        let mut app = app_with_settings(&rt, &dir, settings_with(Mode::LocalOnly, false));

        let text = render_editor(&mut app);
        assert!(!text.contains("Выбрать файл…"), "кнопка выбора CA показана без TLS: {text}");
        assert!(!text.contains("Корневой сертификат"), "поле CA показано без TLS: {text}");

        app.form.as_mut().unwrap().tls = true;
        let text = render_editor(&mut app);
        assert!(text.contains("Корневой сертификат"), "поле CA не показано при TLS: {text}");
        assert!(text.contains("Выбрать файл…"), "кнопка выбора CA не показана при TLS: {text}");
        assert!(text.contains("TLS до прокси-сервера"), "редактор не отрисовал TLS-часть формы: {text}");
    }

    #[test]
    fn top_bar_shows_wpad_warning_only_in_system_proxy_mode() {
        let rt = runtime();
        let dir = TempDir::new("wpad-warning");
        let mut app = app_with_settings(&rt, &dir, settings_with(Mode::SystemProxy, false));

        let text = render_top_bar(&mut app);
        assert!(text.contains("Предупреждение WPAD"), "нет предупреждения WPAD: {text}");
        assert!(
            text.contains("Автоматически определять параметры"),
            "предупреждение не объясняет про автоматическое определение: {text}"
        );
        assert!(
            text.contains("отключите автоматическое определение прокси"),
            "предупреждение не подсказывает действие: {text}"
        );

        app.settings.mode = Mode::LocalOnly;
        let text = render_top_bar(&mut app);
        assert!(!text.contains("Предупреждение WPAD"), "WPAD показан вне системного прокси: {text}");

        app.settings.mode = Mode::FullTunnel;
        let text = render_top_bar(&mut app);
        assert!(!text.contains("Предупреждение WPAD"), "WPAD показан в полном перехвате: {text}");

        app.settings.mode = Mode::SystemProxy;
        let text = render_top_bar(&mut app);
        assert!(text.contains("Предупреждение WPAD"), "WPAD пропал при возврате режима: {text}");
    }

    #[test]
    fn commit_form_rejects_missing_ca_and_saves_valid_one() {
        let rt = runtime();
        let dir = TempDir::new("ca-commit");
        let mut settings = settings_with(Mode::LocalOnly, true);
        settings.profiles.clear();
        settings.active_profile = None;
        let mut app = app_with_settings(&rt, &dir, settings);
        let mut form = ProfileForm::new_profile(&[]);
        form.name = "ca-new".into();
        form.host = "127.0.0.1".into();
        form.tls = true;
        let missing = dir.path().join("missing-ca.pem");
        form.tls_ca_file = missing.display().to_string();
        app.form = Some(form);

        app.commit_form();
        let error = app.form_error.clone().expect("сохранение с отсутствующим CA должно дать ошибку");
        assert!(error.contains("не найден"), "{error}");
        assert!(app.settings.profiles.is_empty(), "ошибочный профиль не должен добавляться");
        assert!(
            !dir.path().join("settings.toml").exists(),
            "ошибка проверки CA не должна запускать сохранение настроек"
        );

        let good = write_ca(&dir, "good-ca.pem");
        app.form.as_mut().unwrap().tls_ca_file = good.display().to_string();
        app.commit_form();
        assert!(app.form_error.is_none(), "ошибка формы: {:?}", app.form_error);
        assert_eq!(app.settings.profiles.len(), 1);
        assert_eq!(app.settings.profiles[0].tls_ca_file.as_deref(), Some(good.as_path()));
        assert!(app.flush_settings(), "настройки с корректным CA не сохранились");

        let reloaded = Settings::load(&dir.path().join("settings.toml"), &MemoryStore::default()).unwrap();
        assert_eq!(reloaded.file_load_error, None);
        assert_eq!(reloaded.profiles.len(), 1);
        assert_eq!(reloaded.profiles[0].tls_ca_file.as_deref(), Some(good.as_path()));
    }
}

#[cfg(test)]
mod local_proxy_tests {
    //! #68: адрес и примеры для локального прокси с учётом фактического
    //! прослушивания: wildcard, IPv4, IPv6, нестандартный порт, оболочки и
    //! отсутствие учётных данных. Только синтетический профиль и подменные Ops.

    use super::test_support::{make_engine, runtime, wait_for, FakeOps, TempDir};
    use super::*;
    use crate::local_proxy::{self, Shell};
    use bratsk_core::ProxyProfile;
    use bratsk_platform::SystemProxyState;
    use std::net::{IpAddr, Ipv4Addr};

    const USERNAME: &str = "synthetic-68-user";
    const PASSWORD: &str = "synthetic-68-p@ss:word";

    fn settings_with(listen: &str) -> Settings {
        Settings {
            listen: listen.parse().unwrap(),
            mode: Mode::LocalOnly,
            active_profile: Some("профиль-68".into()),
            profiles: vec![ProxyProfile {
                name: "профиль-68".into(),
                kind: ProxyKind::Http,
                host: "127.0.0.1".into(),
                port: 3128,
                username: Some(USERNAME.into()),
                password: Some(PASSWORD.into()),
                tls: false,
                tls_server_name: None,
                tls_ca_file: None,
                tls_split: true,
            }],
            ..Settings::default()
        }
    }

    fn build_app(rt: &tokio::runtime::Runtime, dir: &TempDir, settings: Settings) -> BratskApp {
        let engine = make_engine(rt, dir.path(), FakeOps::new(SystemProxyState::default()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n));
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(bratsk_app::secrets::MemoryStore::default()),
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(128),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn render(app: &mut BratskApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 3000.0))),
            events,
            ..Default::default()
        };
        let mut frame = eframe::Frame::_new_kittest();
        let mut out = ctx.run_ui(input, |ui| eframe::App::ui(app, ui, &mut frame));
        out.textures_delta.clear();
        out
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_text(out: &egui::FullOutput) -> String {
        let mut texts = Vec::new();
        for clipped in &out.shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        texts.join("\n")
    }

    fn find_text_rect(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Rect> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Rect>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn copy_labels(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        fn walk(shape: &egui::Shape, out: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(text) => {
                    let label = &text.galley.job.text;
                    let is_copy = label.starts_with("Копировать") || label.starts_with("Скопировать");
                    if is_copy && !out.iter().any(|v| v == label) {
                        out.push(label.clone());
                    }
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, out);
                    }
                }
                _ => {}
            }
        }
        let mut labels = Vec::new();
        for clipped in shapes {
            walk(&clipped.shape, &mut labels);
        }
        labels
    }

    fn click_at(app: &mut BratskApp, ctx: &egui::Context, pos: egui::Pos2) -> Vec<egui::OutputCommand> {
        let pointer = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let mut commands = Vec::new();
        for event in [egui::Event::PointerMoved(pos), pointer(true), pointer(false)] {
            let out = render(app, ctx, vec![event]);
            commands.extend(out.platform_output.commands);
        }
        commands
    }

    /// Рисует главное окно и нажимает все найденные кнопки копирования.
    /// Возвращает текст последнего кадра и пары «подпись кнопки → скопированный текст».
    fn show_and_copy_all(app: &mut BratskApp, ctx: &egui::Context) -> (String, Vec<(String, String)>) {
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let first = render(app, ctx, Vec::new());
        let text = rendered_text(&first);
        let mut labels = copy_labels(&first.shapes);
        assert!(!labels.is_empty(), "в окне нет кнопок копирования: {text}");

        let mut copied = Vec::new();
        while !labels.is_empty() {
            let label = labels.remove(0);
            let out = render(app, ctx, Vec::new());
            let rect = find_text_rect(&out.shapes, &label)
                .unwrap_or_else(|| panic!("кнопка «{label}» пропала из окна"));
            let texts: Vec<String> = click_at(app, ctx, rect.center())
                .into_iter()
                .filter_map(|cmd| match cmd {
                    egui::OutputCommand::CopyText(text) => Some(text),
                    _ => None,
                })
                .collect();
            assert_eq!(
                texts.len(),
                1,
                "кнопка «{label}» должна один раз положить текст в буфер обмена: {texts:?}"
            );
            copied.push((label, texts.into_iter().next().unwrap()));
        }
        (text, copied)
    }

    fn assert_no_credentials(text: &str, place: &str) {
        assert!(!text.contains(USERNAME), "в {place} попал логин: {text}");
        assert!(!text.contains(PASSWORD), "в {place} попал пароль: {text}");
        assert!(!text.contains('@'), "в {place} найдены учётные данные/email: {text}");
    }

    #[test]
    fn wildcard_ipv4_ipv6_and_ports_map_to_loopback_and_format_urls() {
        let cases = [
            ("0.0.0.0:1", "127.0.0.1:1"),
            ("0.0.0.0:18080", "127.0.0.1:18080"),
            ("0.0.0.0:65535", "127.0.0.1:65535"),
            ("[::]:1", "[::1]:1"),
            ("[::]:18080", "[::1]:18080"),
            ("[::]:65535", "[::1]:65535"),
            ("127.0.0.1:1", "127.0.0.1:1"),
            ("127.0.0.1:18080", "127.0.0.1:18080"),
            ("127.0.0.1:3129", "127.0.0.1:3129"),
            ("[::1]:1", "[::1]:1"),
            ("[::1]:18080", "[::1]:18080"),
            ("[::1]:3129", "[::1]:3129"),
            ("127.0.0.2:8080", "127.0.0.2:8080"),
            ("192.0.2.1:8080", "192.0.2.1:8080"),
        ];
        for (listen, expected) in cases {
            let listen: SocketAddr = listen.parse().unwrap();
            let client = local_proxy::client_addr(listen);
            assert_eq!(client.to_string(), expected, "адрес для приложений ({listen})");

            let http = local_proxy::http_url(listen);
            assert_eq!(http, format!("http://{expected}"), "HTTP URL для {listen}");
            let socks = local_proxy::socks_url(listen);
            assert!(
                socks == format!("socks5h://{expected}") || socks == format!("socks5://{expected}"),
                "SOCKS URL для {listen}: {socks}"
            );
            if expected.starts_with('[') {
                assert!(http.starts_with("http://["), "IPv6 URL должен быть в скобках: {http}");
                assert!(http.contains("]:"), "IPv6 URL без порта после скобок: {http}");
                assert!(!http.contains("http://::"), "IPv6 URL без скобок: {http}");
                assert!(!http.contains("[["), "двойные скобки IPv6: {http}");
                assert!(!socks.contains("//::"), "SOCKS IPv6 URL без скобок: {socks}");
            }
        }
    }

    #[test]
    fn env_examples_cover_all_variables_and_shells_with_effective_address() {
        let listens = ["0.0.0.0:18081", "[::]:18081", "127.0.0.1:3129", "[::1]:3129"];
        let mut categories = std::collections::BTreeSet::new();
        for listen in listens {
            let listen: SocketAddr = listen.parse().unwrap();
            let expected = local_proxy::client_addr(listen).to_string();
            let http = format!("http://{expected}");
            for shell in Shell::ALL {
                let label = shell.label().to_lowercase();
                let category = if label.contains("powershell") || label.contains("pwsh") {
                    "powershell"
                } else if label.contains("cmd") {
                    "cmd"
                } else if label.contains("fish") {
                    "fish"
                } else {
                    "posix"
                };
                categories.insert(category);

                let text = local_proxy::env_lines(listen, shell);
                let lines: Vec<&str> = text.lines().collect();
                assert_eq!(lines.len(), 3, "{shell:?} {listen}: {text}");
                for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
                    let line = lines
                        .iter()
                        .find(|line| line.contains(var))
                        .unwrap_or_else(|| panic!("{shell:?} {listen}: нет {var} в {text}"));
                    assert!(
                        line.contains(&expected),
                        "{shell:?} {listen}: {var} без адреса {expected}: {line}"
                    );
                }
                let line_with = |var: &str| lines.iter().find(|line| line.contains(var)).copied().unwrap();
                assert!(line_with("HTTP_PROXY").contains(&http), "{shell:?} {listen}: {text}");
                assert!(line_with("HTTPS_PROXY").contains(&http), "{shell:?} {listen}: {text}");
                let all = line_with("ALL_PROXY");
                assert!(
                    all.contains(&format!("socks5h://{expected}"))
                        || all.contains(&format!("socks5://{expected}"))
                        || all.contains(&http),
                    "{shell:?} {listen}: ALL_PROXY без URL: {all}"
                );
                match category {
                    "posix" => {
                        for line in &lines {
                            assert!(line.starts_with("export "), "{shell:?}: {line}");
                        }
                    }
                    "powershell" => {
                        for line in &lines {
                            assert!(line.contains("$env:"), "{shell:?}: {line}");
                        }
                    }
                    "cmd" => {
                        for line in &lines {
                            assert!(line.starts_with("set ") && !line.contains("$env:"), "{shell:?}: {line}");
                        }
                    }
                    "fish" => {
                        for line in &lines {
                            assert!(line.starts_with("set -gx "), "{shell:?}: {line}");
                        }
                    }
                    other => panic!("неизвестная оболочка {other}: {shell:?}"),
                }
                assert!(!text.contains("0.0.0.0"), "{shell:?} {listen}: wildcard в примерах: {text}");
                assert!(!text.contains("[::]:"), "{shell:?} {listen}: IPv6 wildcard в примерах: {text}");
                assert!(!text.contains('@'), "{shell:?} {listen}: лишние учётные данные: {text}");
                if expected.starts_with('[') {
                    assert!(!text.contains("http://::"), "{shell:?} {listen}: IPv6 без скобок: {text}");
                    assert!(!text.contains("[["), "{shell:?} {listen}: двойные скобки: {text}");
                }
            }
        }
        for expected in ["posix", "powershell", "cmd", "fish"] {
            assert!(categories.contains(expected), "нет оболочки {expected}: {categories:?}");
        }
    }

    #[test]
    fn terminal_commands_use_effective_address_and_no_credentials() {
        for listen in ["0.0.0.0:18081", "[::]:18081", "127.0.0.1:18081", "[::1]:3129"] {
            let listen: SocketAddr = listen.parse().unwrap();
            let expected = local_proxy::client_addr(listen).to_string();
            let text = local_proxy::terminal_commands(listen);
            assert!(text.contains("curl"), "{listen}: нет curl в {text}");
            assert!(text.contains("git"), "{listen}: нет git в {text}");
            assert!(
                text.contains(&format!("http://{expected}")),
                "{listen}: нет HTTP-адреса {expected} в {text}"
            );
            assert!(
                text.contains(&format!("socks5h://{expected}"))
                    || text.contains(&format!("socks5://{expected}")),
                "{listen}: нет SOCKS-адреса {expected} в {text}"
            );
            assert!(
                text.lines().filter(|line| line.contains("curl")).count() >= 2,
                "{listen}: ожидались примеры curl для HTTP и SOCKS5: {text}"
            );
            assert!(!text.contains("0.0.0.0"), "{listen}: wildcard в командах: {text}");
            assert!(!text.contains("[::]:"), "{listen}: IPv6 wildcard в командах: {text}");
            assert!(!text.contains('@'), "{listen}: учётные данные в командах: {text}");
            if expected.starts_with('[') {
                assert!(!text.contains("http://::"), "{listen}: IPv6 без скобок: {text}");
                assert!(!text.contains("[["), "{listen}: двойные скобки: {text}");
            }
        }
    }

    /// Проверяет, что каждое вхождение `url` окружено двойными кавычками,
    /// и возвращает число вхождений.
    fn assert_double_quoted_urls(text: &str, url: &str, context: &str) -> usize {
        let mut rest = text;
        let mut count = 0;
        while let Some(pos) = rest.find(url) {
            let before = rest[..pos].chars().next_back();
            let after = rest[pos + url.len()..].chars().next();
            assert_eq!(before, Some('"'), "{context}: URL {url} должен открываться двойной кавычкой: {text}");
            assert_eq!(after, Some('"'), "{context}: URL {url} должен закрываться двойной кавычкой: {text}");
            count += 1;
            rest = &rest[pos + url.len()..];
        }
        count
    }

    /// Разбивает команду на аргументы, снимая парные двойные кавычки так,
    /// как это делают sh/bash/zsh/fish/PowerShell и `curl`/`git` в cmd.exe.
    fn split_command_arguments(line: &str) -> Vec<String> {
        let mut args = Vec::new();
        let mut current = String::new();
        let mut in_quotes = false;
        let mut token_started = false;
        for ch in line.chars() {
            match ch {
                '"' => {
                    in_quotes = !in_quotes;
                    token_started = true;
                }
                ' ' | '\t' if !in_quotes => {
                    if token_started {
                        args.push(std::mem::take(&mut current));
                        token_started = false;
                    }
                }
                _ => {
                    current.push(ch);
                    token_started = true;
                }
            }
        }
        assert!(!in_quotes, "незакрытая двойная кавычка в команде: {line}");
        if token_started {
            args.push(current);
        }
        args
    }

    fn assert_command_arguments(line: &str, expected: &[&str], context: &str) {
        let args = split_command_arguments(line);
        let actual: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_eq!(actual, expected, "{context}: {line}");
    }

    #[test]
    fn terminal_commands_quote_urls_for_all_displayed_shells_and_globbing() {
        let cases = ["0.0.0.0:18081", "[::]:18081", "127.0.0.1:3129", "[::1]:3129", "[2001:db8::1]:8080"];
        for listen in cases {
            let listen: SocketAddr = listen.parse().unwrap();
            let http = local_proxy::http_url(listen);
            let socks = local_proxy::socks_url(listen);
            let text = local_proxy::terminal_commands(listen);
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 3, "{listen}: ожидались три команды: {text}");

            let context = format!("команды терминала {listen}");
            let http_count = assert_double_quoted_urls(&text, &http, &context);
            assert_eq!(http_count, 3, "{listen}: HTTP-URL должен быть в обеих командах curl и в git: {text}");
            let socks_count = assert_double_quoted_urls(&text, &socks, &context);
            assert_eq!(socks_count, 1, "{listen}: SOCKS-URL должен быть в команде curl: {text}");

            let http_proxy = format!("http.proxy={http}");
            let https_proxy = format!("https.proxy={http}");
            assert_command_arguments(
                lines[0],
                &["curl", "--proxy", http.as_str(), "https://example.com"],
                &context,
            );
            assert_command_arguments(
                lines[1],
                &["curl", "--proxy", socks.as_str(), "https://example.com"],
                &context,
            );
            assert_command_arguments(
                lines[2],
                &[
                    "git",
                    "-c",
                    http_proxy.as_str(),
                    "-c",
                    https_proxy.as_str(),
                    "clone",
                    "https://example.com/repo.git",
                ],
                &context,
            );

            let mut in_quotes = false;
            for ch in text.chars() {
                match ch {
                    '"' => in_quotes = !in_quotes,
                    '[' | ']' => assert!(
                        in_quotes,
                        "{listen}: квадратная скобка IPv6 вне двойных кавычек (globbing): {text}"
                    ),
                    _ => {}
                }
            }
            assert!(!in_quotes, "{listen}: незакрытая двойная кавычка: {text}");
            assert_no_credentials(&text, &context);
        }
    }

    #[test]
    fn window_shows_and_copies_wildcard_as_loopback_without_credentials() {
        let rt = runtime();
        let dir = TempDir::new("local-proxy-ui-wildcard");
        let mut app = build_app(&rt, &dir, settings_with("0.0.0.0:18081"));
        let ctx = egui::Context::default();
        let (text, copied) = show_and_copy_all(&mut app, &ctx);

        assert!(text.contains("Локальный прокси"), "нет раздела локального прокси: {text}");
        assert!(text.contains("127.0.0.1:18081"), "в окне нет loopback-адреса: {text}");
        for needle in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "curl", "git"] {
            assert!(text.contains(needle), "в окне нет «{needle}»: {text}");
        }
        let lower = text.to_lowercase();
        for shell in ["bash", "powershell", "cmd", "fish"] {
            assert!(lower.contains(shell), "в окне нет поддержки оболочки {shell}: {text}");
        }

        let ordered = copied.iter().map(|(_, value)| value.as_str()).collect::<Vec<_>>().join("\n");
        assert!(copied.iter().any(|(_, value)| value == "127.0.0.1:18081"), "{copied:?}");
        let http_line = ordered
            .lines()
            .find(|line| line.contains("HTTP_PROXY") && line.starts_with("export "))
            .unwrap_or_else(|| panic!("нет POSIX-примера HTTP_PROXY: {copied:?}"));
        assert!(http_line.contains("http://127.0.0.1:18081"), "{http_line}");
        assert!(
            ordered.lines().any(|line| {
                line.contains("HTTPS_PROXY")
                    && line.contains("http://127.0.0.1:18081")
                    && line.starts_with("set ")
                    && !line.contains("$env:")
            }),
            "нет cmd-примера HTTPS_PROXY: {copied:?}"
        );
        assert!(
            ordered.lines().any(|line| {
                line.contains("ALL_PROXY")
                    && line.contains("127.0.0.1:18081")
                    && line.contains("$env:")
                    && line.starts_with("$env:")
            }),
            "нет PowerShell-примера ALL_PROXY: {copied:?}"
        );
        assert!(
            ordered.lines().any(|line| {
                line.contains("HTTP_PROXY")
                    && line.contains("127.0.0.1:18081")
                    && line.starts_with("set -gx ")
            }),
            "нет fish-примера HTTP_PROXY: {copied:?}"
        );
        let commands = copied
            .iter()
            .find(|(_, value)| value.contains("curl") && value.contains("git"))
            .map(|(_, value)| value.as_str())
            .unwrap_or_else(|| panic!("нет кнопки команд терминала: {copied:?}"));
        assert!(commands.contains("http://127.0.0.1:18081"), "{commands}");
        assert!(commands.contains("socks5h://127.0.0.1:18081"), "{commands}");

        for (label, value) in &copied {
            assert_no_credentials(value, &format!("кнопка «{label}»"));
            assert!(!value.contains("0.0.0.0"), "кнопка «{label}» скопировала wildcard: {value}");
            assert!(!value.contains("[::]:"), "кнопка «{label}» скопировала IPv6 wildcard: {value}");
        }
    }

    #[test]
    fn window_formats_ipv4_ipv6_and_nonstandard_port_in_address_and_copies() {
        let rt = runtime();
        let cases = [
            ("[::]:18082", "[::1]:18082"),
            ("[::1]:3129", "[::1]:3129"),
            ("127.0.0.1:3129", "127.0.0.1:3129"),
        ];
        for (listen, expected) in cases {
            let dir = TempDir::new("local-proxy-ui-case");
            let mut app = build_app(&rt, &dir, settings_with(listen));
            let ctx = egui::Context::default();
            let (text, copied) = show_and_copy_all(&mut app, &ctx);

            assert!(text.contains(expected), "{listen}: в окне нет {expected}: {text}");
            assert!(
                copied.iter().any(|(_, value)| value == expected),
                "{listen}: кнопка адреса должна копировать {expected}: {copied:?}"
            );
            let joined = copied.iter().map(|(_, value)| value.as_str()).collect::<Vec<_>>().join("\n");
            let http = format!("http://{expected}");
            assert!(joined.contains(&http), "{listen}: нет {http} в копиях: {joined}");
            assert!(!joined.contains("0.0.0.0"), "{listen}: wildcard в копиях: {joined}");
            assert!(!joined.contains("[::]:"), "{listen}: IPv6 wildcard в копиях: {joined}");
            if expected.starts_with('[') {
                assert!(!joined.contains("http://::"), "{listen}: IPv6 без скобок: {joined}");
                assert!(!joined.contains("[["), "{listen}: двойные скобки: {joined}");
            }
            for (label, value) in &copied {
                assert_no_credentials(value, &format!("{listen}, кнопка «{label}»"));
            }
        }
    }

    #[test]
    fn displayed_examples_do_not_contain_profile_credentials() {
        let rt = runtime();
        let dir = TempDir::new("local-proxy-ui-creds");
        let mut app = build_app(&rt, &dir, settings_with("0.0.0.0:18081"));
        let ctx = egui::Context::default();
        let first = render(&mut app, &ctx, Vec::new());
        let text = rendered_text(&first);
        let hints: Vec<&str> = text
            .lines()
            .filter(|line| {
                line.contains("HTTP_PROXY")
                    || line.contains("HTTPS_PROXY")
                    || line.contains("ALL_PROXY")
                    || line.contains("curl")
                    || line.contains("git")
                    || line.contains("127.0.0.1:18081")
            })
            .collect();
        assert!(hints.iter().any(|line| line.contains("HTTP_PROXY")), "{text}");
        assert!(hints.iter().any(|line| line.contains("curl")), "{text}");
        for line in hints {
            assert_no_credentials(line, "показанный пример");
        }
    }

    #[test]
    fn window_uses_actual_running_listen_port_instead_of_configured_zero() {
        let rt = runtime();
        let dir = TempDir::new("local-proxy-ui-running");
        let mut app = build_app(&rt, &dir, settings_with("127.0.0.1:0"));
        app.request_start();
        let status = wait_for(&app.engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let actual = match status {
            Status::Running { listen, .. } => listen,
            other => panic!("ожидали Running, получили {other:?}"),
        };
        assert_ne!(actual.port(), 0, "движок должен сообщить фактический порт: {actual}");
        assert_eq!(actual.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        let expected = actual.to_string();
        let ctx = egui::Context::default();
        let (text, copied) = show_and_copy_all(&mut app, &ctx);
        assert!(text.contains(&expected), "окно должно показывать фактический адрес {expected}: {text}");
        assert!(
            copied.iter().any(|(_, value)| value == &expected),
            "кнопка адреса должна копировать фактический адрес {expected}: {copied:?}"
        );
        let joined = copied.iter().map(|(_, value)| value.as_str()).collect::<Vec<_>>().join("\n");
        assert!(joined.contains(&format!("http://{expected}")), "{joined}");
        assert!(!joined.contains("127.0.0.1:0"), "настроечный порт 0 не должен попадать в примеры: {joined}");
        assert_eq!(app.settings.listen, "127.0.0.1:0".parse().unwrap());
        assert_eq!(app.shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        wait_for(&app.engine, |s| !s.is_active(), Duration::from_secs(5));
    }
}

#[cfg(test)]
mod palette_ui_tests {
    //! #79: читаемость состояний и переключение светлой/тёмной темы без
    //! создания окна; раздел «Приложения» явно помечен как незавершённый и не
    //! показывает таблицу-заглушку, похожую на работающую функцию.

    use super::test_support::{make_engine, prior_proxy, runtime, test_settings, FakeOps, TempDir};
    use super::*;
    use crate::palette::{Palette, DARK, LIGHT};
    use bratsk_app::secrets::MemoryStore;
    use egui::{Color32, Theme, ThemePreference};

    const URI_SECRET: &str = "synthetic-99-uri-secret";

    fn app_fixture(mode: Mode) -> (tokio::runtime::Runtime, TempDir, BratskApp) {
        let rt = runtime();
        let dir = TempDir::new("palette-ui");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let mut settings = test_settings();
        settings.mode = mode;
        let selected = Some(0);
        let form = Some(ProfileForm::from_profile(&settings.profiles[0]));
        let app = BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(MemoryStore::default()),
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(32),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        };
        (rt, dir, app)
    }

    fn run_frame(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        mut draw: impl FnMut(&mut egui::Ui),
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 800.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| draw(ui));
        output.textures_delta.clear();
        output
    }

    fn render_apps(app: &mut BratskApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
        run_frame(ctx, events, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    app.apps_section(ui);
                });
            });
        })
    }

    fn render_profiles(
        app: &mut BratskApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        run_frame(ctx, events, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                app.profiles_panel(ui);
            });
        })
    }

    fn render_editor(app: &mut BratskApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 1200.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.editor(ui));
        });
        output.textures_delta.clear();
        output
    }

    fn click_editor_at(app: &mut BratskApp, ctx: &egui::Context, center: egui::Pos2) {
        let pointer = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render_editor(app, ctx, vec![egui::Event::PointerMoved(center)]);
        let _ = render_editor(app, ctx, vec![pointer(true)]);
        let _ = render_editor(app, ctx, vec![pointer(false)]);
    }

    fn click_editor_text(app: &mut BratskApp, ctx: &egui::Context, label: &str) {
        let output = render_editor(app, ctx, Vec::new());
        let center = find_text(&rendered_texts(&output), label).rect.center();
        click_editor_at(app, ctx, center);
    }

    fn type_uri_in_editor(app: &mut BratskApp, ctx: &egui::Context, uri: &str) {
        let output = render_editor(app, ctx, Vec::new());
        let center = find_text(&rendered_texts(&output), "http://, https:// или socks5://").rect.center();
        click_editor_at(app, ctx, center);
        let _ = render_editor(app, ctx, vec![egui::Event::Text(uri.to_string())]);
        let _ = render_editor(app, ctx, Vec::new());
    }

    fn assert_readable_on_background(
        output: &egui::FullOutput,
        text: &RenderedText,
        color: Color32,
        theme: &str,
        label: &str,
    ) {
        let background = background_at(output, text.rect.center())
            .unwrap_or_else(|| panic!("{theme}: не найден фон под «{label}»"));
        let ratio = contrast_ratio(color, background);
        assert!(
            ratio >= 4.5,
            "{theme}: «{label}» имеет контраст {ratio:.2} (< 4,5), цвет {color:?}, фон {background:?}"
        );
    }

    #[derive(Clone, Debug)]
    struct RenderedText {
        text: String,
        rect: egui::Rect,
        sections: Vec<(String, egui::TextFormat)>,
        fallback_color: Color32,
        override_text_color: Option<Color32>,
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<RenderedText>) {
        match shape {
            egui::Shape::Text(text) => {
                let job = &text.galley.job;
                let sections = job
                    .sections
                    .iter()
                    .map(|section| {
                        let range = section.byte_range.start.0..section.byte_range.end.0;
                        (job.text[range].to_string(), section.format.clone())
                    })
                    .collect();
                out.push(RenderedText {
                    text: job.text.clone(),
                    rect: text.visual_bounding_rect(),
                    sections,
                    fallback_color: text.fallback_color,
                    override_text_color: text.override_text_color,
                });
            }
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_texts(output: &egui::FullOutput) -> Vec<RenderedText> {
        let mut out = Vec::new();
        for clipped in &output.shapes {
            collect_text(&clipped.shape, &mut out);
        }
        out
    }

    fn normalize(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn find_text<'a>(texts: &'a [RenderedText], needle: &str) -> &'a RenderedText {
        let needle = normalize(needle);
        texts.iter().find(|text| normalize(&text.text).contains(&needle)).unwrap_or_else(|| {
            panic!(
                "не найден текст «{needle}»; отрисовано: {:#?}",
                texts.iter().map(|t| &t.text).collect::<Vec<_>>()
            )
        })
    }

    fn section_color(text: &RenderedText, needle: &str) -> Color32 {
        let needle = normalize(needle);
        let (_, format) = text
            .sections
            .iter()
            .find(|(section, _)| normalize(section).contains(&needle))
            .unwrap_or_else(|| panic!("в «{}» нет секции «{needle}»: {:?}", text.text, text.sections));
        if let Some(color) = text.override_text_color {
            color
        } else if format.color == Color32::PLACEHOLDER {
            text.fallback_color
        } else {
            format.color
        }
    }

    fn all_text(texts: &[RenderedText]) -> String {
        texts.iter().map(|text| text.text.as_str()).collect::<Vec<_>>().join("\n")
    }

    fn collect_rects(shape: &egui::Shape, out: &mut Vec<(egui::Rect, Color32)>) {
        match shape {
            egui::Shape::Rect(rect) => out.push((rect.rect, rect.fill)),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_rects(shape, out);
                }
            }
            _ => {}
        }
    }

    fn background_at(output: &egui::FullOutput, point: egui::Pos2) -> Option<Color32> {
        let mut rects = Vec::new();
        for clipped in &output.shapes {
            collect_rects(&clipped.shape, &mut rects);
        }
        rects
            .into_iter()
            .filter(|(rect, fill)| rect.contains(point) && fill.a() == 255)
            .min_by(|(a, _), (b, _)| a.area().partial_cmp(&b.area()).unwrap())
            .map(|(_, fill)| fill)
    }

    fn contrast_ratio(a: Color32, b: Color32) -> f64 {
        fn channel(value: u8) -> f64 {
            let value = f64::from(value) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        }
        let luminance = |color: Color32| {
            0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
        };
        let (la, lb) = (luminance(a), luminance(b));
        let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    fn click_text(
        render: &mut impl FnMut(&egui::Context, Vec<egui::Event>) -> egui::FullOutput,
        ctx: &egui::Context,
        needle: &str,
    ) {
        let output = render(ctx, Vec::new());
        let center = find_text(&rendered_texts(&output), needle).rect.center();
        let pointer = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render(ctx, vec![egui::Event::PointerMoved(center)]);
        let _ = render(ctx, vec![pointer(true)]);
        let _ = render(ctx, vec![pointer(false)]);
    }

    fn themes() -> [(&'static str, ThemePreference, Palette); 2] {
        [("light", ThemePreference::Light, LIGHT), ("dark", ThemePreference::Dark, DARK)]
    }

    #[test]
    fn apps_section_is_marked_unfinished_and_badge_follows_theme() {
        let (_rt, _dir, mut app) = app_fixture(Mode::SystemProxy);
        for (theme, preference, palette) in themes() {
            let ctx = egui::Context::default();
            ctx.set_theme(preference);
            ctx.all_styles_mut(|style| style.animation_time = 0.0);

            let collapsed = render_apps(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&collapsed);
            let header = find_text(&texts, "Приложения");
            assert!(
                header.text.contains("в разработке"),
                "{theme}: у свёрнутого раздела «Приложения» нет видимой пометки «в разработке»: {}",
                header.text
            );
            assert_eq!(
                section_color(header, "в разработке"),
                palette.warning,
                "{theme}: цвет пометки «в разработке» должен браться из палитры"
            );
            let (_, badge_format) =
                header.sections.iter().find(|(section, _)| section.trim() == "в разработке").unwrap();
            assert_eq!(
                badge_format.background, palette.warning_bg,
                "{theme}: подложка пометки «в разработке» должна браться из палитры"
            );
            assert_ne!(badge_format.background, Color32::TRANSPARENT);
            assert!(
                !normalize(&all_text(&texts)).contains(&normalize("Сейчас раздел ничего не настраивает")),
                "{theme}: тело раздела не должно быть раскрыто по умолчанию"
            );

            let mut render = |ctx: &egui::Context, events| render_apps(&mut app, ctx, events);
            click_text(&mut render, &ctx, "Приложения");
            let opened = render(&ctx, Vec::new());
            let open_texts = rendered_texts(&opened);
            let warning = find_text(&open_texts, "Раздел в разработке");
            assert!(
                warning.text.contains("ещё не работают"),
                "{theme}: предупреждение должно прямо говорить, что раздел ещё не работает: {}",
                warning.text
            );
            assert_eq!(
                section_color(warning, "Раздел в разработке"),
                palette.warning,
                "{theme}: предупреждение о незавершённом разделе должно использовать цвет предупреждения"
            );
            let joined = normalize(&all_text(&open_texts));
            assert!(joined.contains(&normalize("Сейчас раздел ничего не настраивает")), "{theme}: {joined}");
            assert!(joined.contains(&normalize("В режиме «Системный прокси»")), "{theme}: {joined}");
            for fake in ["Соединений", "Трафик", "Действие", "через прокси (по умолчанию)"]
            {
                assert!(
                    !joined.contains(&normalize(fake)),
                    "{theme}: заглушка не должна выглядеть работающей таблицей (найдено «{fake}»): {joined}"
                );
            }
        }
    }

    #[test]
    fn top_bar_and_notice_colors_follow_theme_on_runtime_switch() {
        let (_rt, _dir, mut app) = app_fixture(Mode::LocalOnly);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        let mut seen = Vec::new();
        for (theme, preference, palette) in themes() {
            ctx.set_theme(preference);
            let output = run_frame(&ctx, Vec::new(), |ui| {
                egui::Panel::top("top").show(ui, |ui| app.top_bar(ui));
            });
            let texts = rendered_texts(&output);
            let stopped = find_text(&texts, "Остановлено");
            assert_eq!(
                section_color(stopped, "Остановлено"),
                palette.muted,
                "{theme}: статус «Остановлено» должен использовать muted из палитры"
            );
            let start = find_text(&texts, "Старт");
            assert_eq!(
                section_color(start, "Старт"),
                palette.on_fill,
                "{theme}: текст кнопки «Старт» должен быть читаемым on_fill"
            );
            seen.push(section_color(stopped, "Остановлено"));

            app.notice = Some(("синтетическая ошибка".into(), true, Instant::now()));
            let error_output = run_frame(&ctx, Vec::new(), |ui| {
                egui::Panel::top("top").show(ui, |ui| app.top_bar(ui));
            });
            let error_texts = rendered_texts(&error_output);
            let error_text = find_text(&error_texts, "синтетическая ошибка");
            assert_eq!(section_color(error_text, "синтетическая ошибка"), palette.error);

            app.notice = Some(("синтетическое предупреждение".into(), false, Instant::now()));
            let warning_output = run_frame(&ctx, Vec::new(), |ui| {
                egui::Panel::top("top").show(ui, |ui| app.top_bar(ui));
            });
            let warning_texts = rendered_texts(&warning_output);
            let warning_text = find_text(&warning_texts, "синтетическое предупреждение");
            assert_eq!(section_color(warning_text, "синтетическое предупреждение"), palette.warning);
        }
        assert_ne!(seen[0], seen[1], "цвет статуса должен меняться при переключении темы");
    }

    #[test]
    fn profile_state_markers_remain_readable_on_selected_row() {
        let (_rt, _dir, mut app) = app_fixture(Mode::LocalOnly);
        let mut problems = Vec::new();

        for (theme, preference, palette) in themes() {
            let ctx = egui::Context::default();
            ctx.set_theme(preference);
            ctx.all_styles_mut(|style| style.animation_time = 0.0);

            let (tx, rx) = tokio::sync::oneshot::channel();
            let scenarios: [(&str, &str, Check, Color32); 3] = [
                ("активный профиль", "активный", Check::Done(Ok(Duration::from_millis(42))), palette.success),
                ("успешная проверка", "42 мс", Check::Done(Ok(Duration::from_millis(42))), palette.success),
                (
                    "ошибка проверки",
                    "ошибка: dns",
                    Check::Done(Err("dns: синтетический сбой".into())),
                    palette.error,
                ),
            ];
            for (name, needle, check, expected_color) in scenarios {
                app.checks.insert("тест".into(), check);
                let _ = render_profiles(&mut app, &ctx, Vec::new());
                let output = render_profiles(&mut app, &ctx, Vec::new());
                let texts = rendered_texts(&output);
                let marker = find_text(&texts, needle);
                let color = section_color(marker, needle);
                assert_eq!(color, expected_color, "{theme}: цвет метки «{name}»");
                let Some(background) = background_at(&output, marker.rect.center()) else {
                    problems.push(format!("{theme}: не найдена подложка для «{name}»"));
                    continue;
                };
                let ratio = contrast_ratio(color, background);
                if ratio < 4.5 {
                    problems.push(format!(
                        "{theme}: «{name}» — контраст {ratio:.2} (< 4,5), цвет {color:?}, фон {background:?}"
                    ));
                }
            }

            app.checks.insert("тест".into(), Check::Running(rx));
            let _ = render_profiles(&mut app, &ctx, Vec::new());
            let output = render_profiles(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&output);
            let running = find_text(&texts, "проверка…");
            let color = section_color(running, "проверка…");
            assert_eq!(color, palette.muted, "{theme}: цвет метки «проверка…»");
            if let Some(background) = background_at(&output, running.rect.center()) {
                let ratio = contrast_ratio(color, background);
                if ratio < 4.5 {
                    problems.push(format!(
                        "{theme}: «ожидание проверки» — контраст {ratio:.2} (< 4,5), \
                         цвет {color:?}, фон {background:?}"
                    ));
                }
            }
            drop(tx);
        }

        assert!(problems.is_empty(), "нечитаемые состояния профиля:\n{}", problems.join("\n"));
    }

    #[test]
    fn constructor_keeps_spacing_for_both_themes() {
        let rt = runtime();
        let dir = TempDir::new("palette-spacing");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let _app = BratskApp::new(
            &cc,
            engine,
            shutdown,
            test_settings(),
            dir.path().join("settings.toml"),
            Arc::new(MemoryStore::default()),
            LogBuffer::new(32),
        );
        for theme in [Theme::Light, Theme::Dark] {
            let style = cc.egui_ctx.style_of(theme);
            assert_eq!(
                style.spacing.item_spacing,
                egui::vec2(8.0, 6.0),
                "настройка интервалов должна сохраняться для {theme:?}"
            );
            assert_eq!(
                style.spacing.button_padding,
                egui::vec2(10.0, 4.0),
                "отступы кнопок должны сохраняться для {theme:?}"
            );
        }
    }

    #[test]
    fn main_integration_wpad_ca_and_uri_errors_follow_palette_in_both_themes() {
        let (_rt, dir, mut app) = app_fixture(Mode::SystemProxy);
        for (theme, preference, palette) in themes() {
            let ctx = egui::Context::default();
            ctx.set_theme(preference);
            ctx.all_styles_mut(|style| style.animation_time = 0.0);

            // #97: предупреждение WPAD в системном режиме берёт цвет из палитры.
            app.settings.mode = Mode::SystemProxy;
            let output = run_frame(&ctx, Vec::new(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| app.top_bar(ui));
            });
            let texts = rendered_texts(&output);
            let wpad = find_text(&texts, "Предупреждение WPAD");
            assert_eq!(
                section_color(wpad, "Предупреждение WPAD"),
                palette.warning,
                "{theme}: предупреждение WPAD должно использовать warning из палитры"
            );
            assert_readable_on_background(&output, wpad, palette.warning, theme, "предупреждение WPAD");

            // #77 и #67: предупреждение TLS, ошибка CA и ошибка импорта URI.
            app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
            app.form.as_mut().unwrap().tls = true;
            app.form_error = None;

            let output = render_editor(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&output);
            let tls_warning =
                find_text(&texts, "При TLS до прокси-сервера разделение вложенного ClientHello");
            assert_eq!(
                section_color(tls_warning, "При TLS до прокси-сервера"),
                palette.warning,
                "{theme}: предупреждение TLS должно использовать warning из палитры"
            );
            assert_readable_on_background(&output, tls_warning, palette.warning, theme, "предупреждение TLS");

            let missing = dir.path().join(format!("missing-ca-{theme}.pem"));
            app.apply_ca_file_choice(Some(missing.clone()));
            let ca_error = app.form_error.clone().expect("отсутствующий CA должен дать ошибку");
            assert!(ca_error.contains("не найден"), "{theme}: {ca_error}");
            let output = render_editor(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&output);
            let ca_text = find_text(&texts, &ca_error);
            assert_eq!(
                section_color(ca_text, &ca_error),
                palette.error,
                "{theme}: ошибка выбора CA должна использовать error из палитры"
            );
            assert_readable_on_background(&output, ca_text, palette.error, theme, "ошибка CA");

            app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
            app.form_error = None;
            let before = app.form.clone();
            type_uri_in_editor(&mut app, &ctx, &format!("http://alice:{URI_SECRET}@proxy.example:0"));
            click_editor_text(&mut app, &ctx, "Заполнить");
            assert_eq!(app.form, before, "{theme}: ошибочный URI не должен менять форму");
            let uri_error = app.form_error.clone().expect("ошибочный URI должен дать ошибку");
            assert!(!uri_error.contains(URI_SECRET), "{theme}: ошибка раскрыла пароль: {uri_error}");
            let output = render_editor(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&output);
            let error_text = find_text(&texts, &uri_error);
            assert_eq!(
                section_color(error_text, &uri_error),
                palette.error,
                "{theme}: ошибка импорта URI должна использовать error из палитры"
            );
            assert_readable_on_background(&output, error_text, palette.error, theme, "ошибка URI");
            let joined = all_text(&texts);
            assert!(!joined.contains(URI_SECRET), "{theme}: пароль URI показан в редакторе: {joined}");
        }
    }

    #[test]
    fn valid_uri_import_clears_stale_ca_error_and_uses_theme_palette() {
        let (_rt, dir, mut app) = app_fixture(Mode::LocalOnly);
        let stale_ca = dir.path().join("stale-missing-ca.pem");
        for (theme, preference, palette) in themes() {
            let ctx = egui::Context::default();
            ctx.set_theme(preference);
            ctx.all_styles_mut(|style| style.animation_time = 0.0);

            app.settings.mode = Mode::LocalOnly;
            app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
            {
                let form = app.form.as_mut().unwrap();
                form.tls = true;
                form.tls_server_name = "old.invalid".into();
                form.tls_ca_file = stale_ca.display().to_string();
            }
            app.form_error = None;
            app.apply_ca_file_choice(Some(stale_ca.clone()));
            assert!(
                app.form_error.as_deref().is_some_and(|e| e.contains("не найден")),
                "{theme}: прежняя ошибка CA должна быть установлена"
            );
            let _ = render_editor(&mut app, &ctx, Vec::new());

            type_uri_in_editor(&mut app, &ctx, &format!("https://alice:{URI_SECRET}@new.example"));
            click_editor_text(&mut app, &ctx, "Заполнить");
            let form = app.form.as_ref().expect("форма должна остаться открытой");
            assert_eq!(form.host, "new.example", "{theme}");
            assert_eq!(form.port, "443", "{theme}");
            assert!(form.tls, "{theme}");
            assert_eq!(form.tls_server_name, "", "{theme}: старое имя должно быть очищено");
            assert_eq!(form.tls_ca_file, "", "{theme}: старый путь CA должен быть очищен");
            assert_eq!(form.password, URI_SECRET, "{theme}");
            assert!(!form.show_password, "{theme}: импортированный пароль должен быть скрыт");
            assert!(app.form_error.is_none(), "{theme}: успешный импорт снимает ошибку CA");

            let output = render_editor(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&output);
            let joined = all_text(&texts);
            assert!(joined.contains("Корневой сертификат"), "{theme}: нет поля CA: {joined}");
            assert!(joined.contains("Выбрать файл…"), "{theme}: нет кнопки выбора CA: {joined}");
            assert!(!joined.contains(URI_SECRET), "{theme}: пароль показан в редакторе: {joined}");
            assert!(!joined.contains("не найден"), "{theme}: старая ошибка CA осталась: {joined}");
            let warning = find_text(&texts, "При TLS до прокси-сервера разделение вложенного ClientHello");
            assert_eq!(
                section_color(warning, "При TLS до прокси-сервера"),
                palette.warning,
                "{theme}: предупреждение TLS после импорта URI"
            );
            assert_readable_on_background(
                &output,
                warning,
                palette.warning,
                theme,
                "предупреждение TLS после импорта",
            );
        }
    }
}

#[cfg(test)]
mod uri_import_tests {
    //! #67: импорт URI прокси в форму без сохранения до подтверждения,
    //! скрытие пароля в интерфейсе, ошибках и журнале. Только синтетические
    //! данные и подменные движок/хранилище.

    use super::test_support::{make_engine, runtime, FakeOps, TempDir};
    use super::*;
    use bratsk_app::secrets::{profile_key, MemoryStore};
    use bratsk_core::ProxyProfile;
    use bratsk_platform::SystemProxyState;
    use tracing_subscriber::prelude::*;

    const SECRET: &str = "synthetic-67-uri-secret-p@ss:word";
    const OLD_SECRET: &str = "synthetic-67-old-secret";
    const HINT: &str = "http://, https:// или socks5://";

    fn initial_settings() -> Settings {
        Settings {
            listen: "127.0.0.1:18080".parse().unwrap(),
            mode: Mode::LocalOnly,
            active_profile: Some("исходный".into()),
            profiles: vec![ProxyProfile {
                name: "исходный".into(),
                kind: ProxyKind::Socks5,
                host: "old.invalid".into(),
                port: 9999,
                username: Some("old-user".into()),
                password: Some(OLD_SECRET.into()),
                tls: false,
                tls_server_name: None,
                tls_ca_file: None,
                tls_split: true,
            }],
            ..Settings::default()
        }
    }

    fn build_app(
        rt: &tokio::runtime::Runtime,
        dir: &TempDir,
        settings: Settings,
        store: Arc<MemoryStore>,
    ) -> BratskApp {
        let engine = make_engine(rt, dir.path(), FakeOps::new(SystemProxyState::default()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n));
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        let secrets: Arc<dyn SecretStore> = store;
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets,
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(128),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn render_editor(
        app: &mut BratskApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> (Vec<egui::epaint::ClippedShape>, Option<egui::accesskit::TreeUpdate>) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 1200.0))),
            events,
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| app.editor(ui));
        let update = output.platform_output.accesskit_update.clone();
        let shapes = output.shapes.clone();
        output.drop_without_applying_deltas();
        (shapes, update)
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_text(shapes: &[egui::epaint::ClippedShape]) -> String {
        let mut texts = Vec::new();
        for clipped in shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        texts.join("\n")
    }

    fn find_text_center(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Pos2>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect().center());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn find_hint_center(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Pos2>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text.contains(needle) => {
                    *found = Some(text.visual_bounding_rect().center());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn click_at(app: &mut BratskApp, ctx: &egui::Context, pos: egui::Pos2) {
        let pointer = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render_editor(app, ctx, vec![egui::Event::PointerMoved(pos)]);
        let _ = render_editor(app, ctx, vec![pointer(true)]);
        let _ = render_editor(app, ctx, vec![pointer(false)]);
    }

    fn click_text(app: &mut BratskApp, ctx: &egui::Context, label: &str) {
        let (shapes, _) = render_editor(app, ctx, Vec::new());
        let center = find_text_center(&shapes, label)
            .unwrap_or_else(|| panic!("текст «{label}» не найден в редакторе: {}", rendered_text(&shapes)));
        click_at(app, ctx, center);
    }

    fn type_uri(app: &mut BratskApp, ctx: &egui::Context, uri: &str) {
        let (shapes, _) = render_editor(app, ctx, Vec::new());
        let hint = find_hint_center(&shapes, HINT)
            .unwrap_or_else(|| panic!("поле импорта URI не найдено: {}", rendered_text(&shapes)));
        click_at(app, ctx, hint);
        let _ = render_editor(app, ctx, vec![egui::Event::Text(uri.to_string())]);
        let _ = render_editor(app, ctx, Vec::new());
    }

    fn capture_logs<R>(f: impl FnOnce() -> R) -> (R, Vec<LogLine>) {
        let buffer = LogBuffer::new(256);
        let subscriber = tracing_subscriber::registry().with(buffer.layer());
        let result = tracing::subscriber::with_default(subscriber, f);
        (result, buffer.since(0))
    }

    fn write_ca(dir: &TempDir, name: &str) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            "-----BEGIN CERTIFICATE-----\nSYNTHETIC-67-CA-CONTENT\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        path
    }

    #[test]
    fn uri_import_clears_stale_tls_settings_and_works_with_ca_picker() {
        let rt = runtime();
        let dir = TempDir::new("uri-import-ca");
        let mut settings = initial_settings();
        let stale_ca = dir.path().join("stale-missing-ca.pem");
        settings.profiles[0].tls = true;
        settings.profiles[0].tls_server_name = Some("old.invalid".into());
        settings.profiles[0].tls_ca_file = Some(stale_ca.clone());
        let store = Arc::new(MemoryStore::default());
        let path = dir.path().join("settings.toml");
        let mut app = build_app(&rt, &dir, settings, store.clone());
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let _ = render_editor(&mut app, &ctx, Vec::new());

        // Ошибка проверки CA из #77 до импорта нового URI не должна мешать импорту.
        app.apply_ca_file_choice(Some(stale_ca.clone()));
        assert!(app.form_error.as_deref().is_some_and(|e| e.contains("не найден")));
        let before = rendered_text(&render_editor(&mut app, &ctx, Vec::new()).0);
        assert!(before.contains("не найден"), "прежняя ошибка CA не показана: {before}");

        type_uri(&mut app, &ctx, &format!("https://alice:{SECRET}@new.example"));
        click_text(&mut app, &ctx, "Заполнить");
        let form = app.form.as_ref().expect("форма должна остаться открытой");
        assert_eq!(form.kind, ProxyKind::Http);
        assert_eq!(form.host, "new.example");
        assert_eq!(form.port, "443");
        assert_eq!(form.username, "alice");
        assert_eq!(form.password, SECRET);
        assert!(form.tls);
        assert_eq!(form.tls_server_name, "", "старое имя в сертификате должно быть очищено");
        assert_eq!(form.tls_ca_file, "", "старый путь CA не должен переноситься на новый сервер");
        assert!(
            app.form_error.is_none(),
            "успешный импорт должен снять прежнюю ошибку CA: {:?}",
            app.form_error
        );
        let text = rendered_text(&render_editor(&mut app, &ctx, Vec::new()).0);
        assert!(text.contains("Корневой сертификат"), "после импорта https нет поля CA: {text}");
        assert!(text.contains("Выбрать файл…"), "после импорта https нет кнопки выбора CA: {text}");
        assert!(!text.contains(SECRET), "пароль URI показан в редакторе: {text}");

        // Отсутствующий CA после импорта по-прежнему отклоняется безопасно.
        let missing = dir.path().join("missing-new-ca.pem");
        app.apply_ca_file_choice(Some(missing.clone()));
        let err = app.form_error.clone().expect("отсутствующий CA должен дать ошибку");
        assert!(err.contains("не найден"), "{err}");
        assert!(!err.contains(SECRET), "ошибка CA раскрыла пароль URI: {err}");
        click_text(&mut app, &ctx, "Сохранить");
        assert!(app.form_error.is_some(), "сохранение с отсутствующим CA должно быть отклонено");
        assert_eq!(
            app.settings.profiles[0].host, "old.invalid",
            "профиль не должен сохраниться с ошибкой CA"
        );
        assert!(!path.exists(), "при ошибке CA settings.toml не должен создаваться");

        // После выбора читаемого CA тот же импорт сохраняется.
        let good_ca = write_ca(&dir, "good-ca.pem");
        app.apply_ca_file_choice(Some(good_ca.clone()));
        assert!(app.form_error.is_none(), "выбор читаемого CA должен снять ошибку: {:?}", app.form_error);
        assert_eq!(app.form.as_ref().unwrap().tls_ca_file, good_ca.display().to_string());
        click_text(&mut app, &ctx, "Сохранить");
        assert!(app.form_error.is_none(), "ошибка сохранения: {:?}", app.form_error);
        assert!(app.flush_settings(), "сохранение настроек не завершилось");
        let saved = &app.settings.profiles[0];
        assert_eq!(saved.host, "new.example");
        assert_eq!(saved.port, 443);
        assert_eq!(saved.username.as_deref(), Some("alice"));
        assert_eq!(saved.password.as_deref(), Some(SECRET));
        assert!(saved.tls);
        assert_eq!(saved.tls_server_name, None);
        assert_eq!(saved.tls_ca_file.as_deref(), Some(good_ca.as_path()));
        let reloaded = Settings::load(&path, store.as_ref()).unwrap();
        assert_eq!(reloaded.profiles[0].tls_ca_file.as_deref(), Some(good_ca.as_path()));
        let file = std::fs::read_to_string(&path).unwrap();
        assert!(!file.contains(SECRET), "пароль не должен попасть в settings.toml: {file}");
    }

    #[test]
    fn uri_import_fills_form_without_saving_until_save_is_confirmed() {
        let rt = runtime();
        let dir = TempDir::new("uri-import-no-save");
        let settings = initial_settings();
        let store = Arc::new(MemoryStore::default());
        let path = dir.path().join("settings.toml");
        let mut app = build_app(&rt, &dir, settings.clone(), store.clone());
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let _ = render_editor(&mut app, &ctx, Vec::new());

        let uri = format!("socks5://alice:{SECRET}@[2001:db8::1]");
        let (_, logs) = capture_logs(|| {
            type_uri(&mut app, &ctx, &uri);
            let before_apply = rendered_text(&render_editor(&mut app, &ctx, Vec::new()).0);
            assert!(
                !before_apply.contains(SECRET),
                "поле импорта не должно показывать пароль: {before_apply}"
            );
            assert_eq!(
                app.form.as_ref().unwrap().host,
                "old.invalid",
                "набор URI без нажатия «Заполнить» не должен менять форму"
            );
            click_text(&mut app, &ctx, "Заполнить");
            let after_apply = rendered_text(&render_editor(&mut app, &ctx, Vec::new()).0);
            assert!(!after_apply.contains(SECRET), "форма не должна показывать пароль: {after_apply}");
            assert!(after_apply.contains("без сохранения"), "нет пояснения о несохранении: {after_apply}");
        });
        for line in &logs {
            assert!(!line.message.contains(SECRET), "пароль попал в журнал: {line}");
        }

        let form = app.form.as_ref().expect("форма должна остаться открытой");
        assert_eq!(form.kind, ProxyKind::Socks5);
        assert_eq!(form.host, "2001:db8::1");
        assert_eq!(form.port, "1080", "должен применяться порт по умолчанию для socks5");
        assert_eq!(form.username, "alice");
        assert_eq!(form.password, SECRET);
        assert!(!form.show_password, "импортированный пароль должен быть скрыт");
        assert_eq!(form.name, "исходный", "импорт URI не должен менять название профиля");
        assert!(app.form_error.is_none(), "неожиданная ошибка формы: {:?}", app.form_error);
        assert!(app.form_dirty(), "импорт должен оставлять несохранённые изменения формы");
        assert_eq!(app.settings, settings, "импорт не должен менять подтверждённые настройки");
        assert!(!path.exists(), "импорт не должен создавать settings.toml");
        assert!(app.existing_saver().is_none(), "импорт не должен запускать фоновое сохранение");
        let notice = app.notice.as_ref().expect("после импорта ожидается уведомление");
        assert!(!notice.0.contains(SECRET), "уведомление раскрыло пароль: {}", notice.0);
        assert!(notice.0.contains("Сохранить"), "уведомление должно напоминать о сохранении: {}", notice.0);

        click_text(&mut app, &ctx, "Сохранить");
        assert!(app.form_error.is_none(), "ошибка подтверждения формы: {:?}", app.form_error);
        assert!(app.flush_settings(), "подтверждённое сохранение не завершилось");
        let saved = &app.settings.profiles[0];
        assert_eq!(saved.name, "исходный");
        assert_eq!(saved.kind, ProxyKind::Socks5);
        assert_eq!(saved.host, "2001:db8::1");
        assert_eq!(saved.port, 1080);
        assert_eq!(saved.username.as_deref(), Some("alice"));
        assert_eq!(saved.password.as_deref(), Some(SECRET));
        assert!(!saved.tls);
        let file =
            std::fs::read_to_string(&path).expect("settings.toml должен быть записан после подтверждения");
        assert!(!file.contains(SECRET), "пароль не должен попадать в settings.toml: {file}");
        assert!(file.contains("2001:db8::1"), "host не сохранён в settings.toml: {file}");
        assert_eq!(
            store.get(&profile_key("исходный")).unwrap().as_deref(),
            Some(SECRET),
            "пароль должен сохраняться в хранилище секретов после подтверждения"
        );
    }

    #[test]
    fn uri_import_into_new_profile_fills_https_fields_without_overwriting_existing() {
        let rt = runtime();
        let dir = TempDir::new("uri-import-new-profile");
        let settings = initial_settings();
        let store = Arc::new(MemoryStore::default());
        let path = dir.path().join("settings.toml");
        let mut app = build_app(&rt, &dir, settings.clone(), store);
        app.selected = None;
        app.form = Some(ProfileForm::new_profile(&app.settings.profiles));
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let _ = render_editor(&mut app, &ctx, Vec::new());

        type_uri(&mut app, &ctx, &format!("https://newuser:{SECRET}@proxy.example"));
        click_text(&mut app, &ctx, "Заполнить");
        let form = app.form.as_ref().expect("новая форма должна остаться открытой");
        assert_eq!(form.original_name, None);
        assert_eq!(form.name, "Профиль 2", "импорт не должен менять имя нового профиля");
        assert_eq!(form.kind, ProxyKind::Http);
        assert_eq!(form.host, "proxy.example");
        assert_eq!(form.port, "443", "для https:// должен применяться порт 443");
        assert_eq!(form.username, "newuser");
        assert_eq!(form.password, SECRET);
        assert!(form.tls, "https:// должен включать TLS до прокси");
        assert!(!form.show_password);
        assert_eq!(app.settings, settings, "до подтверждения настройки не меняются");
        assert_eq!(app.settings.profiles.len(), 1);
        assert!(!path.exists(), "до подтверждения файл настроек не создаётся");
        assert!(app.existing_saver().is_none(), "до подтверждения сохранение не запускается");
        let text = rendered_text(&render_editor(&mut app, &ctx, Vec::new()).0);
        assert!(!text.contains(SECRET), "пароль не должен показываться в форме: {text}");

        click_text(&mut app, &ctx, "Сохранить");
        assert!(app.form_error.is_none(), "ошибка подтверждения формы: {:?}", app.form_error);
        assert!(app.flush_settings(), "подтверждённое сохранение не завершилось");
        assert_eq!(app.settings.profiles.len(), 2, "подтверждение должно добавить новый профиль");
        assert_eq!(app.settings.profiles[0].host, "old.invalid", "исходный профиль не должен меняться");
        assert_eq!(app.settings.profiles[0].password.as_deref(), Some(OLD_SECRET));
        let added = &app.settings.profiles[1];
        assert_eq!(added.kind, ProxyKind::Http);
        assert_eq!(added.host, "proxy.example");
        assert_eq!(added.port, 443);
        assert_eq!(added.username.as_deref(), Some("newuser"));
        assert_eq!(added.password.as_deref(), Some(SECRET));
        assert!(added.tls);
    }

    #[test]
    fn invalid_uri_import_keeps_form_settings_and_shows_secret_free_error() {
        let rt = runtime();
        let dir = TempDir::new("uri-import-error");
        let settings = initial_settings();
        let store = Arc::new(MemoryStore::default());
        let path = dir.path().join("settings.toml");
        let mut app = build_app(&rt, &dir, settings.clone(), store);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let _ = render_editor(&mut app, &ctx, Vec::new());
        let before = app.form.clone().expect("исходная форма");

        let bad = format!("http://alice:{SECRET}@proxy.example:0");
        let (_, logs) = capture_logs(|| {
            type_uri(&mut app, &ctx, &bad);
            click_text(&mut app, &ctx, "Заполнить");
            let text = rendered_text(&render_editor(&mut app, &ctx, Vec::new()).0);
            let err = app.form_error.as_ref().expect("ошибочный URI должен показывать ошибку");
            assert!(text.contains(err.as_str()), "ошибка не показана в редакторе: {text}");
            assert!(!text.contains(SECRET), "интерфейс раскрыл пароль: {text}");
        });
        for line in &logs {
            assert!(!line.message.contains(SECRET), "пароль попал в журнал: {line}");
        }

        assert_eq!(app.form.as_ref(), Some(&before), "ошибочный импорт не должен менять форму");
        let err = app.form_error.as_ref().unwrap();
        assert!(!err.contains(SECRET), "ошибка раскрыла пароль: {err}");
        assert!(!err.contains("http://"), "ошибка раскрыла URI: {err}");
        assert_eq!(app.settings, settings, "ошибочный импорт не должен менять настройки");
        assert!(!path.exists(), "ошибочный импорт не должен писать settings.toml");
        assert!(app.existing_saver().is_none(), "ошибочный импорт не должен запускать сохранение");
        assert!(!app.form_dirty(), "при ошибке форма должна оставаться прежней");
    }
}

#[cfg(test)]
mod profile_transfer_tests {
    //! #69: экспорт/импорт профилей из GUI без переноса паролей, конфликтов
    //! имён и потери существующих настроек. Только синтетические данные и
    //! подменные движок/хранилище.

    use super::test_support::{make_engine, runtime, FakeOps, TempDir};
    use super::*;
    use bratsk_app::secrets::{profile_key, MemoryStore};
    use bratsk_core::{Config, ProxyProfile};
    use bratsk_platform::SystemProxyState;

    const EXISTING_SECRET: &str = "synthetic-69-gui-existing";
    const IMPORT_OFFICE_SECRET: &str = "synthetic-69-gui-office";
    const IMPORT_HOME_SECRET: &str = "synthetic-69-gui-home";

    fn profile(name: &str, host: &str, port: u16, password: Option<&str>) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Http,
            host: host.into(),
            port,
            username: Some("ivan".into()),
            password: password.map(str::to_owned),
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        }
    }

    fn build_app(
        rt: &tokio::runtime::Runtime,
        dir: &TempDir,
        settings: Settings,
        store: Arc<MemoryStore>,
    ) -> BratskApp {
        let engine = make_engine(rt, dir.path(), FakeOps::new(SystemProxyState::default()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n));
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        let secrets: Arc<dyn SecretStore> = store;
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets,
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(128),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    #[test]
    fn export_and_import_via_gui_never_transfer_passwords_or_overwrite() {
        let rt = runtime();
        let dir = TempDir::new("profile-transfer");
        let settings_path = dir.path().join("settings.toml");
        let store = Arc::new(MemoryStore::default());
        let initial = Settings {
            listen: "127.0.0.1:19090".parse().unwrap(),
            active_profile: Some("office".into()),
            profiles: vec![profile("office", "10.0.0.5", 3128, Some(EXISTING_SECRET))],
            ..Settings::default()
        };
        initial.save(&settings_path, store.as_ref(), &[]).unwrap();
        let loaded = Settings::load(&settings_path, store.as_ref()).unwrap();
        let mut app = build_app(&rt, &dir, loaded, store.clone());

        let export_path = dir.path().join("profiles.toml");
        let count = app.export_profiles_to(&export_path).unwrap();
        assert_eq!(count, 1);
        let exported = std::fs::read_to_string(&export_path).unwrap();
        assert!(!exported.contains(EXISTING_SECRET), "пароль попал в экспорт GUI:\n{exported}");
        assert!(!exported.contains("password"));
        let cfg = Config::load(&export_path).expect("экспорт GUI должен читаться как bratsk.toml");
        assert_eq!(cfg.listen.profile, "office");
        assert_eq!(cfg.profiles.len(), 1);
        assert!(cfg.profiles[0].password.is_none());

        // Ошибка импорта не меняет настройки и файл и не запускает сохранение.
        let bad_path = dir.path().join("bad.toml");
        std::fs::write(
            &bad_path,
            format!(
                "[[profiles]]\nname = \"bad\"\nkind = \"http\"\nhost = \"127.0.0.1\"\nport = 0\n\
                 password = {IMPORT_OFFICE_SECRET:?}\n"
            ),
        )
        .unwrap();
        let before_settings = app.settings.clone();
        let before_file = std::fs::read(&settings_path).unwrap();
        let err = app.import_profiles_from(&bad_path).unwrap_err();
        assert!(!err.contains(IMPORT_OFFICE_SECRET), "ошибка раскрыла пароль: {err}");
        assert_eq!(app.settings, before_settings);
        assert_eq!(std::fs::read(&settings_path).unwrap(), before_file);
        assert!(app.existing_saver().is_none(), "ошибка не должна запускать сохранение");

        // Конфликт имён переименовывается, пароль из файла не попадает в настройки/хранилище.
        let import_path = dir.path().join("import.toml");
        std::fs::write(
            &import_path,
            format!(
                "[[profiles]]\nname = \"office\"\nkind = \"http\"\nhost = \"imported.invalid\"\n\
                 port = 3129\npassword = {IMPORT_OFFICE_SECRET:?}\n\n\
                 [[profiles]]\nname = \"home\"\nkind = \"socks5\"\nhost = \"198.51.100.10\"\n\
                 port = 1080\npassword = {IMPORT_HOME_SECRET:?}\n"
            ),
        )
        .unwrap();
        app.selected = None;
        app.form = None;
        let report = app.import_profiles_from(&import_path).unwrap();
        assert_eq!(report.ignored_passwords, 2);
        assert_eq!(report.renamed, vec![("office".to_string(), "office (2)".to_string())]);
        let names: Vec<&str> = app.settings.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["office", "office (2)", "home"]);
        assert_eq!(app.settings.profiles[0].password.as_deref(), Some(EXISTING_SECRET));
        assert!(app.settings.profiles[1].password.is_none());
        assert!(app.settings.profiles[2].password.is_none());
        assert_eq!(app.settings.active_profile.as_deref(), Some("office"));
        let selected = app.selected.expect("первый добавленный профиль должен быть выбран");
        assert_eq!(app.settings.profiles[selected].name, "office (2)");
        let form = app.form.as_ref().expect("форма добавленного профиля должна быть открыта");
        assert_eq!(form.name, "office (2)");
        assert_eq!(form.host, "imported.invalid");
        assert_eq!(form.password, "", "пароль импортированного профиля должен быть пустым");
        assert!(app.flush_settings(), "сохранение после импорта не завершилось");

        let text = std::fs::read_to_string(&settings_path).unwrap();
        for secret in [EXISTING_SECRET, IMPORT_OFFICE_SECRET, IMPORT_HOME_SECRET] {
            assert!(!text.contains(secret), "пароль попал в settings.toml: {text}");
        }
        let reloaded = Settings::load(&settings_path, store.as_ref()).unwrap();
        assert_eq!(reloaded.profiles.len(), 3);
        assert_eq!(reloaded.active_profile.as_deref(), Some("office"));
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(EXISTING_SECRET));
        assert!(reloaded.profiles[1].password.is_none());
        assert!(reloaded.profiles[2].password.is_none());
        assert_eq!(store.get(&profile_key("office (2)")).unwrap(), None);
        assert_eq!(store.get(&profile_key("home")).unwrap(), None);
        assert_eq!(store.get(&profile_key("office")).unwrap().as_deref(), Some(EXISTING_SECRET));

        let mut empty_app = build_app(&rt, &dir, Settings::default(), store.clone());
        let empty_path = dir.path().join("empty-export.toml");
        let err = empty_app.export_profiles_to(&empty_path).unwrap_err();
        assert!(err.contains("Нет профилей"), "{err}");
        assert!(!empty_path.exists());
    }

    #[test]
    fn import_surfaces_background_save_failure_instead_of_success() {
        let rt = runtime();
        let dir = TempDir::new("profile-save-fail");
        let settings_path = dir.path().join("settings.toml");
        let store = Arc::new(MemoryStore::default());
        let mut settings = Settings {
            listen: "127.0.0.1:19090".parse().unwrap(),
            active_profile: Some("keep".into()),
            profiles: vec![profile("keep", "10.0.0.5", 3128, Some(EXISTING_SECRET))],
            ..Settings::default()
        };
        settings.secret_load_errors.insert("keep".into(), "synthetic-69-locked-store".into());
        let mut app = build_app(&rt, &dir, settings, store.clone());

        let import_path = dir.path().join("import.toml");
        std::fs::write(
            &import_path,
            "[[profiles]]\nname = \"home\"\nkind = \"http\"\nhost = \"198.51.100.10\"\nport = 3128\n",
        )
        .unwrap();
        let report = app.import_profiles_from(&import_path).unwrap();
        assert_eq!(report.added.len(), 1);
        assert_eq!(app.settings.profiles.len(), 2);
        // pick_import_profiles показывает успех сразу после возврата Ok; более
        // поздний отказ фонового сохранения обязан заменить это уведомление.
        app.notify(format!("Импортировано профилей: {}", report.added.len()), false);

        let saver = app.existing_saver().expect("импорт должен запустить фоновое сохранение");
        assert!(saver.wait_idle(Duration::from_secs(5)), "очередь сохранения не опустела");
        app.poll();
        let (message, is_error, _) = app.notice.clone().expect("ошибка сохранения должна быть видна");
        assert!(is_error, "ошибка сохранения не должна заменяться успехом: {message}");
        assert!(message.contains("Не удалось сохранить настройки"), "{message}");
        assert!(!message.contains(EXISTING_SECRET), "уведомление раскрыло секрет: {message}");
        assert!(!settings_path.exists(), "ошибочное сохранение не должно создавать settings.toml");
        assert_eq!(app.settings.profiles[1].name, "home", "профиль остаётся только в памяти");
    }
}

#[cfg(test)]
mod speed_status_ui_tests {
    //! #80: скорость передачи в строке состояния рядом с суммарными счётчиками.
    //! Проверяются расчёт по интервалу, нулевой трафик, остановка и смена
    //! профиля. Трафик идёт только по loopback через подменный HTTP-прокси.

    use super::test_support::{make_engine, runtime, wait_for, FakeOps, TempDir};
    use super::*;
    use bratsk_core::relay::MIN_SAMPLE_INTERVAL;
    use bratsk_core::ProxyProfile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn wait_speed_window() {
        std::thread::sleep(MIN_SAMPLE_INTERVAL + Duration::from_millis(150));
    }

    fn settings_with_proxy(upstream: std::net::SocketAddr) -> Settings {
        let profile = |name: &str| ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Http,
            host: upstream.ip().to_string(),
            port: upstream.port(),
            username: None,
            password: None,
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        };
        Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: Mode::LocalOnly,
            active_profile: Some("первый".into()),
            profiles: vec![profile("первый"), profile("второй")],
            ..Settings::default()
        }
    }

    fn build_app(rt: &tokio::runtime::Runtime, dir: &TempDir, settings: Settings) -> BratskApp {
        let engine = make_engine(rt, dir.path(), FakeOps::new(bratsk_platform::SystemProxyState::default()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n));
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(bratsk_app::secrets::MemoryStore::default()),
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(128),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn render_top_bar(app: &mut BratskApp) -> String {
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 800.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| app.top_bar(ui));
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        output.drop_without_applying_deltas();
        texts.join("\n")
    }

    fn rate_segment<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
        let start = text.find(prefix)? + prefix.len();
        let rest = &text[start..];
        let end = rest.find(')')?;
        Some(&rest[..end])
    }

    async fn http_echo_proxy() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    loop {
                        if s.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        head.push(b[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    if !head.starts_with(b"CONNECT ") {
                        return;
                    }
                    if s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_err() {
                        return;
                    }
                    let (mut r, mut w) = tokio::io::split(s);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    async fn echo_through_proxy(local: std::net::SocketAddr, payload: &[u8]) {
        let mut c = TcpStream::connect(local).await.unwrap();
        c.write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n").await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&head));
        c.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        c.shutdown().await.unwrap();
        let mut eof = Vec::new();
        let _ = c.read_to_end(&mut eof).await;
    }

    #[test]
    fn top_bar_shows_speed_next_to_totals_zero_and_resets_on_profile_change() {
        let rt = runtime();
        let upstream = rt.block_on(http_echo_proxy());
        let dir = TempDir::new("speed-status");
        let settings = settings_with_proxy(upstream);
        let mut app = build_app(&rt, &dir, settings);

        let stopped = render_top_bar(&mut app);
        assert!(!stopped.contains("отправлено"), "вне Running счётчики не показываются: {stopped}");

        app.request_start();
        wait_for(&app.engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let listen = match app.engine.status() {
            Status::Running { listen, .. } => listen,
            other => panic!("ожидали Running, получили {other:?}"),
        };

        let idle = render_top_bar(&mut app);
        assert!(idle.contains("Работает · «первый»"), "нет активного профиля: {idle}");
        assert!(idle.contains("отправлено 0 Б (↑ 0 Б/с)"), "нулевая скорость отправки: {idle}");
        assert!(idle.contains("получено 0 Б (↓ 0 Б/с)"), "нулевая скорость приёма: {idle}");

        const PAYLOAD: usize = 64 * 1024;
        rt.block_on(echo_through_proxy(listen, &vec![b'z'; PAYLOAD]));
        wait_speed_window();
        let busy = render_top_bar(&mut app);
        assert!(busy.contains("отправлено 64,0 КБ (↑ "), "итог и скорость отправки рядом: {busy}");
        assert!(busy.contains("получено 64,0 КБ (↓ "), "итог и скорость приёма рядом: {busy}");
        let up_rate = rate_segment(&busy, "отправлено 64,0 КБ (↑ ")
            .unwrap_or_else(|| panic!("нет скорости отправки: {busy}"));
        let down_rate = rate_segment(&busy, "получено 64,0 КБ (↓ ")
            .unwrap_or_else(|| panic!("нет скорости приёма: {busy}"));
        assert_ne!(up_rate, "0 Б/с", "скорость отправки должна быть ненулевой: {busy}");
        assert_ne!(down_rate, "0 Б/с", "скорость приёма должна быть ненулевой: {busy}");
        assert!(up_rate.ends_with("/с"), "нет единиц скорости отправки: {busy}");
        assert!(down_rate.ends_with("/с"), "нет единиц скорости приёма: {busy}");

        // Следующий кадр UI приходит почти сразу (как при движении мыши):
        // внутри минимального окна показывается прежняя скорость, а не 0 Б/с.
        let rapid = render_top_bar(&mut app);
        assert_eq!(
            rate_segment(&rapid, "отправлено 64,0 КБ (↑ "),
            Some(up_rate),
            "частый кадр не должен обнулять скорость отправки: {rapid}"
        );
        assert_eq!(
            rate_segment(&rapid, "получено 64,0 КБ (↓ "),
            Some(down_rate),
            "частый кадр не должен обнулять скорость приёма: {rapid}"
        );

        wait_speed_window();
        let idle_after = render_top_bar(&mut app);
        assert!(
            idle_after.contains("отправлено 64,0 КБ (↑ 0 Б/с)"),
            "при паузе скорость отправки должна обнулиться: {idle_after}"
        );
        assert!(
            idle_after.contains("получено 64,0 КБ (↓ 0 Б/с)"),
            "при паузе скорость приёма должна обнулиться: {idle_after}"
        );

        assert_eq!(app.shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(app.engine.status(), Status::Stopped);
        let stopped_after = render_top_bar(&mut app);
        assert!(
            !stopped_after.contains("64,0 КБ"),
            "после остановки старые счётчики не показываются: {stopped_after}"
        );

        app.settings.active_profile = Some("второй".into());
        app.selected = Some(1);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[1]));
        app.request_start();
        wait_for(&app.engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let second = render_top_bar(&mut app);
        assert!(second.contains("Работает · «второй»"), "новый профиль не показан: {second}");
        assert!(
            second.contains("отправлено 0 Б (↑ 0 Б/с)"),
            "новый профиль начинает с нулевого счётчика и скорости: {second}"
        );
        assert!(
            second.contains("получено 0 Б (↓ 0 Б/с)"),
            "новый профиль начинает с нулевого счётчика и скорости: {second}"
        );
        assert!(!second.contains("64,0 КБ"), "данные прошлого профиля не должны переноситься: {second}");

        assert_eq!(app.shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(app.engine.status(), Status::Stopped);
    }
}

#[cfg(test)]
mod log_cache_tests {
    //! #59: кэш отфильтрованных индексов журнала должен пересобираться при
    //! добавлении и удалении строк, смене фильтра и поиска, а на большом
    //! журнале — давать те же строки, что и полный независимый расчёт.

    use super::test_support::{make_engine, prior_proxy, runtime, FakeOps, TempDir};
    use super::*;
    use bratsk_app::secrets::MemoryStore;

    fn app_fixture(capacity: usize) -> (tokio::runtime::Runtime, TempDir, BratskApp) {
        let rt = runtime();
        let dir = TempDir::new("log-cache");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let app = BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings: Settings::default(),
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(MemoryStore::default()),
            removed: Vec::new(),
            selected: None,
            form: None,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(capacity),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        };
        (rt, dir, app)
    }

    fn cache_id() -> egui::Id {
        egui::Id::unique("bratsk.log_panel.view_cache")
    }

    fn cached_cache(ctx: &egui::Context) -> Option<Arc<LogViewCache>> {
        ctx.data(|data| data.get_temp::<Arc<LogViewCache>>(cache_id()))
    }

    fn cached_rows(ctx: &egui::Context) -> Vec<usize> {
        cached_cache(ctx).expect("кэш журнала должен быть записан").rows.as_ref().clone()
    }

    fn render_log(app: &mut BratskApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 700.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.log_panel(ui));
        });
        output.textures_delta.clear();
        output
    }

    fn collect_shape_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_shape_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_text(output: &egui::FullOutput) -> String {
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            collect_shape_text(&clipped.shape, &mut texts);
        }
        texts.join("\n")
    }

    fn find_text_center(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Pos2>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect().center());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn click_text(app: &mut BratskApp, ctx: &egui::Context, label: &str) {
        let output = render_log(app, ctx, Vec::new());
        let center = find_text_center(&output.shapes, label)
            .unwrap_or_else(|| panic!("кнопка «{label}» не найдена: {}", rendered_text(&output)));
        let pointer = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render_log(app, ctx, vec![egui::Event::PointerMoved(center)]);
        let _ = render_log(app, ctx, vec![pointer(true)]);
        let _ = render_log(app, ctx, vec![pointer(false)]);
    }

    fn matches_filter(filter: LogFilter, level: Level) -> bool {
        match filter {
            LogFilter::Errors => level == Level::ERROR,
            LogFilter::Warnings => matches!(level, Level::ERROR | Level::WARN),
            LogFilter::Info => matches!(level, Level::ERROR | Level::WARN | Level::INFO),
            LogFilter::Debug => {
                matches!(level, Level::ERROR | Level::WARN | Level::INFO | Level::DEBUG | Level::TRACE)
            }
        }
    }

    fn expected_rows(lines: &[LogLine], filter: LogFilter, search: &str) -> Vec<usize> {
        let needle = search.to_lowercase();
        lines
            .iter()
            .enumerate()
            .filter(|(_, line)| matches_filter(filter, line.level))
            .filter(|(_, line)| needle.is_empty() || line.message.to_lowercase().contains(&needle))
            .map(|(index, _)| index)
            .collect()
    }

    #[test]
    fn cache_updates_on_add_clear_filter_and_search() {
        let (_rt, _dir, mut app) = app_fixture(64);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        for (level, message) in [
            (Level::ERROR, "Сбой сети Alpha"),
            (Level::WARN, "Предупреждение beta"),
            (Level::INFO, "Обычное сообщение Gamma"),
            (Level::DEBUG, "Отладка delta"),
            (Level::TRACE, "Трасса epsilon"),
        ] {
            app.log.push(level, message.to_owned());
        }
        app.poll();
        assert_eq!(app.log_lines.len(), 5);
        assert_eq!(app.log_seq, 5);

        let output = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0, 1, 2], "фильтр «Обычный» должен скрыть DEBUG/TRACE");
        let first_cache = cached_cache(&ctx).expect("кэш должен быть записан после первого кадра");
        assert_eq!(first_cache.stamp, LogLinesStamp::new(&app.log_lines, app.log_seq));
        assert!(first_cache.filter == LogFilter::Info);
        assert_eq!(first_cache.search, "");
        let text = rendered_text(&output);
        for expected in ["Сбой сети Alpha", "Предупреждение beta", "Обычное сообщение Gamma"]
        {
            assert!(text.contains(expected), "в кадре нет строки «{expected}»: {text}");
        }
        for hidden in ["Отладка delta", "Трасса epsilon"] {
            assert!(!text.contains(hidden), "строка «{hidden}» не должна показываться: {text}");
        }

        // Кадр без изменений должен использовать тот же кэш, а не пересобирать его.
        let same_output = render_log(&mut app, &ctx, Vec::new());
        let same_cache = cached_cache(&ctx).unwrap();
        assert!(
            Arc::ptr_eq(&first_cache.rows, &same_cache.rows),
            "неизменный кадр должен переиспользовать готовые индексы, а не пересчитывать их"
        );
        assert_eq!(cached_rows(&ctx), vec![0, 1, 2]);
        assert!(rendered_text(&same_output).contains("Обычное сообщение Gamma"));

        // Смена фильтра.
        app.log_filter = LogFilter::Warnings;
        let warnings_output = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0, 1]);
        let warnings_cache = cached_cache(&ctx).unwrap();
        assert!(
            !Arc::ptr_eq(&first_cache.rows, &warnings_cache.rows),
            "смена фильтра должна пересчитать индексы"
        );
        let warnings_text = rendered_text(&warnings_output);
        assert!(warnings_text.contains("Сбой сети Alpha"));
        assert!(warnings_text.contains("Предупреждение beta"));
        assert!(!warnings_text.contains("Обычное сообщение Gamma"));

        app.log_filter = LogFilter::Errors;
        let _ = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0]);

        app.log_filter = LogFilter::Debug;
        let debug_output = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0, 1, 2, 3, 4]);
        assert!(rendered_text(&debug_output).contains("Трасса epsilon"));

        // Смена поиска: регистр не важен, в том числе для кириллицы.
        app.log_filter = LogFilter::Info;
        app.log_search = "СБОЙ СЕТИ".into();
        let search_output = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0]);
        let search_cache = cached_cache(&ctx).unwrap();
        assert_eq!(search_cache.search, "СБОЙ СЕТИ");
        let search_text = rendered_text(&search_output);
        assert!(search_text.contains("Сбой сети Alpha"));
        assert!(!search_text.contains("Предупреждение beta"));
        assert!(!search_text.contains("Обычное сообщение Gamma"));

        app.log_search = "gamma".into();
        let _ = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![2]);

        app.log_search = "нет-такой-строки".into();
        let empty_output = render_log(&mut app, &ctx, Vec::new());
        assert!(cached_rows(&ctx).is_empty());
        let empty_text = rendered_text(&empty_output);
        for hidden in ["Сбой сети Alpha", "Предупреждение beta", "Обычное сообщение Gamma"]
        {
            assert!(
                !empty_text.contains(hidden),
                "при несовпавшем поиске видна строка «{hidden}»: {empty_text}"
            );
        }
        app.log_search.clear();
        let restored_output = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0, 1, 2]);
        assert!(rendered_text(&restored_output).contains("Обычное сообщение Gamma"));

        // Добавление подходящей строки.
        app.log.push(Level::INFO, "Новая строка Omega".into());
        app.poll();
        let added_output = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0, 1, 2, 5]);
        assert!(rendered_text(&added_output).contains("Новая строка Omega"));

        // Добавление строки, скрытой фильтром, не должно менять выдачу.
        app.log.push(Level::DEBUG, "Скрытая строка eta".into());
        app.poll();
        let hidden_output = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0, 1, 2, 5], "DEBUG не должен попадать под фильтр «Обычный»");
        assert!(!rendered_text(&hidden_output).contains("Скрытая строка eta"));

        // Удаление строк кнопкой «Очистить»: log_seq не меняется, но кэш
        // обязан сброситься, иначе останутся индексы за пределами списка.
        click_text(&mut app, &ctx, "Очистить");
        assert!(app.log_lines.is_empty(), "кнопка «Очистить» должна удалить строки журнала");
        assert!(cached_rows(&ctx).is_empty(), "после очистки в кэше не должно остаться старых индексов");
        assert_eq!(app.log_seq, 7, "очистка не сбрасывает сквозной номер");
        let cleared_output = render_log(&mut app, &ctx, Vec::new());
        assert!(!rendered_text(&cleared_output).contains("Новая строка Omega"));

        // После очистки новые строки имеют следующие номера и снова попадают в кэш.
        app.log.push(Level::WARN, "После очистки Zeta".into());
        app.poll();
        assert_eq!(app.log_lines.len(), 1);
        assert_eq!(app.log_lines[0].seq, 8, "нумерация LogBuffer продолжается после очистки");
        let after_clear_output = render_log(&mut app, &ctx, Vec::new());
        assert_eq!(cached_rows(&ctx), vec![0]);
        assert!(rendered_text(&after_clear_output).contains("После очистки Zeta"));
    }

    #[test]
    fn large_journal_cache_matches_reference_and_tracks_rolling_deletion() {
        let (_rt, _dir, mut app) = app_fixture(5000);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        for i in 1..=5000u64 {
            let level = match i % 5 {
                0 => Level::ERROR,
                1 => Level::WARN,
                2 => Level::INFO,
                3 => Level::DEBUG,
                _ => Level::TRACE,
            };
            let message = if i % 17 == 0 {
                format!("Сбой Канал-{i}")
            } else if i % 29 == 0 {
                format!("Событие channel-{i}")
            } else {
                format!("Строка журнала {i}")
            };
            app.log.push(level, message);
        }
        app.poll();
        assert_eq!(app.log_lines.len(), 5000);
        assert_eq!(app.log_seq, 5000);
        app.log_filter = LogFilter::Info;
        app.log_search = "канал".into();

        let output = render_log(&mut app, &ctx, Vec::new());
        let expected = expected_rows(&app.log_lines, app.log_filter, &app.log_search);
        assert!(
            expected.len() > 100,
            "ожидалось много совпадений на 5000 строках, получено {}",
            expected.len()
        );
        assert_eq!(cached_rows(&ctx), expected, "кэш должен совпадать с независимым расчётом");
        let first_cache = cached_cache(&ctx).unwrap();
        let text = rendered_text(&output);
        assert!(
            expected.iter().any(|&index| text.contains(&app.log_lines[index].to_string())),
            "ни одна совпавшая строка не отрисована: {text}"
        );
        for forbidden in ["Строка журнала", "channel", "Новая запись"] {
            assert!(
                !text.contains(forbidden),
                "в кадр попала строка вне фильтра/поиска ({forbidden}): {text}"
            );
        }

        // Повторный кадр на большом журнале не пересобирает кэш.
        let second_output = render_log(&mut app, &ctx, Vec::new());
        let second_cache = cached_cache(&ctx).unwrap();
        assert!(
            Arc::ptr_eq(&first_cache.rows, &second_cache.rows),
            "неизменный большой журнал не должен пересчитывать индексы"
        );
        assert_eq!(cached_rows(&ctx), expected);
        let second_text = rendered_text(&second_output);
        assert!(second_text.lines().any(|line| line.contains("Сбой Канал-")), "{second_text}");

        // Переполнение на 25 строк удаляет старые строки из начала окна.
        for i in 5001..=5025u64 {
            let level = if i == 5010 {
                Level::WARN
            } else if i == 5020 {
                Level::ERROR
            } else {
                Level::INFO
            };
            let message = if i == 5010 {
                format!("СБОЙ КАНАЛ-{i}")
            } else if i == 5020 {
                format!("Сбой Канал-{i}")
            } else {
                format!("Новая запись {i}")
            };
            app.log.push(level, message);
        }
        app.poll();
        assert_eq!(app.log_lines.len(), 5000, "окно журнала ограничено 5000 строками");
        assert_eq!(app.log_lines.first().unwrap().seq, 26);
        assert_eq!(app.log_lines.last().unwrap().seq, 5025);
        assert_eq!(app.log_seq, 5025);

        let rolled_output = render_log(&mut app, &ctx, Vec::new());
        let expected_after = expected_rows(&app.log_lines, app.log_filter, &app.log_search);
        let rows_after = cached_rows(&ctx);
        assert_eq!(rows_after, expected_after, "после удаления старых строк индексы должны пересчитаться");
        assert_ne!(rows_after, expected, "старые индексы не должны остаться после сдвига журнала");
        for &index in &rows_after {
            assert!(index < app.log_lines.len());
            assert!(app.log_lines[index].message.to_lowercase().contains("канал"));
            assert!(matches!(app.log_lines[index].level, Level::ERROR | Level::WARN | Level::INFO));
        }
        let rolled_text = rendered_text(&rolled_output);
        assert!(
            expected_after.iter().any(|&index| rolled_text.contains(&app.log_lines[index].to_string())),
            "после сдвига ни одна совпавшая строка не отрисована: {rolled_text}"
        );
        for forbidden in ["Строка журнала", "channel", "Новая запись"] {
            assert!(
                !rolled_text.contains(forbidden),
                "после сдвига в кадр попала строка вне фильтра/поиска ({forbidden}): {rolled_text}"
            );
        }

        // Другой регистр того же поиска даёт те же строки.
        app.log_search = "КАНАЛ".into();
        let _ = render_log(&mut app, &ctx, Vec::new());
        let expected_upper = expected_rows(&app.log_lines, app.log_filter, &app.log_search);
        assert_eq!(expected_upper, expected_after);
        assert_eq!(cached_rows(&ctx), expected_upper);

        // Подробный фильтр добавляет совпадения уровня DEBUG/TRACE.
        app.log_filter = LogFilter::Debug;
        let _ = render_log(&mut app, &ctx, Vec::new());
        let expected_debug = expected_rows(&app.log_lines, app.log_filter, &app.log_search);
        assert!(expected_debug.len() > expected_upper.len());
        assert_eq!(cached_rows(&ctx), expected_debug);
    }
}

#[cfg(test)]
mod error_notice_recovery_tests {
    //! #78: ошибки не исчезают сами, закрываются вручную и копируются без
    //! секретов; повтор восстановления системного прокси доступен из
    //! интерфейса, учитывает таймаут и недоступность операции. Только
    //! синтетические данные и подменные `SystemOps`.

    use super::test_support::{
        journal_exists, make_engine, prior_proxy, runtime, wait_for, FakeOps, Gate, TempDir,
    };
    use super::*;
    use bratsk_app::engine::RECOVERY_RETRY_TIMEOUT;
    use bratsk_app::secrets::MemoryStore;
    use bratsk_core::ProxyProfile;

    const SAVED_USER: &str = "synthetic-78-saved-user";
    const SAVED_PASS: &str = "synthetic-78-saved-password";
    const SAVED_BASIC: &str = "c3ludGhldGljLTc4LXNhdmVkLXVzZXI6c3ludGhldGljLTc4LXNhdmVkLXBhc3N3b3Jk";
    const FORM_USER: &str = "synthetic-78-form-user";
    const FORM_PASS: &str = "synthetic-78-form-password";

    const ACTIVE_USER: &str = "synthetic-78-active-user";
    const ACTIVE_PASS: &str = "synthetic-78-active-password";
    const ACTIVE_BASIC: &str = "c3ludGhldGljLTc4LWFjdGl2ZS11c2VyOnN5bnRoZXRpYy03OC1hY3RpdmUtcGFzc3dvcmQ=";
    const SECOND_USER: &str = "synthetic-78-second-user";
    const SECOND_PASS: &str = "synthetic-78-second-password";
    const SECOND_BASIC: &str = "c3ludGhldGljLTc4LXNlY29uZC11c2VyOnN5bnRoZXRpYy03OC1zZWNvbmQtcGFzc3dvcmQ=";
    const NEW_FORM_USER: &str = "synthetic-78-form-user-new";
    const NEW_FORM_PASS: &str = "synthetic-78-form-password-new";
    const NEW_FORM_BASIC: &str =
        "c3ludGhldGljLTc4LWZvcm0tdXNlci1uZXc6c3ludGhldGljLTc4LWZvcm0tcGFzc3dvcmQtbmV3";

    fn settings_with_credentials(mode: Mode) -> Settings {
        Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode,
            active_profile: Some("профиль-78".into()),
            profiles: vec![ProxyProfile {
                name: "профиль-78".into(),
                kind: ProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port: 1080,
                username: Some(SAVED_USER.into()),
                password: Some(SAVED_PASS.into()),
                tls: false,
                tls_server_name: None,
                tls_ca_file: None,
                tls_split: true,
            }],
            ..Settings::default()
        }
    }

    fn build_app(engine: Arc<Engine>, dir: &TempDir, settings: Settings) -> BratskApp {
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|name| settings.profiles.iter().position(|profile| &profile.name == name));
        let form = selected.map(|index| ProfileForm::from_profile(&settings.profiles[index]));
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(MemoryStore::default()),
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(128),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn render_top_bar(
        app: &mut BratskApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 900.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.top_bar(ui));
        output.textures_delta.clear();
        output
    }

    fn collect_shape_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_shape_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_texts(output: &egui::FullOutput) -> Vec<String> {
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            collect_shape_text(&clipped.shape, &mut texts);
        }
        texts
    }

    fn rendered_text(output: &egui::FullOutput) -> String {
        rendered_texts(output).join("\n")
    }

    fn find_text_center(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Pos2>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect().center());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn click_top_bar(app: &mut BratskApp, ctx: &egui::Context, label: &str) -> Vec<egui::OutputCommand> {
        let output = render_top_bar(app, ctx, Vec::new());
        let center = find_text_center(&output.shapes, label).unwrap_or_else(|| {
            panic!("кнопка «{label}» не найдена; отрисовано:\n{}", rendered_text(&output))
        });
        let pointer = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let mut commands = Vec::new();
        for event in [egui::Event::PointerMoved(center), pointer(true), pointer(false)] {
            let out = render_top_bar(app, ctx, vec![event]);
            commands.extend(out.platform_output.commands);
        }
        commands
    }

    fn copied_text(commands: Vec<egui::OutputCommand>) -> String {
        let texts: Vec<String> = commands
            .into_iter()
            .filter_map(|command| match command {
                egui::OutputCommand::CopyText(text) => Some(text),
                _ => None,
            })
            .collect();
        assert_eq!(texts.len(), 1, "ожидался ровно один текст в буфере обмена: {texts:?}");
        texts.into_iter().next().unwrap()
    }

    fn wait_until(mut predicate: impl FnMut() -> bool, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if predicate() {
                return;
            }
            assert!(Instant::now() < deadline, "не дождались: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn assert_no_secrets(text: &str, place: &str) {
        for (name, secret) in [
            ("логин профиля", SAVED_USER),
            ("пароль профиля", SAVED_PASS),
            ("Basic-токен профиля", SAVED_BASIC),
            ("логин формы", FORM_USER),
            ("пароль формы", FORM_PASS),
        ] {
            assert!(!text.contains(secret), "в {place} попал {name}: {text}");
        }
    }

    fn profile_with_credentials(name: &str, user: &str, pass: &str) -> ProxyProfile {
        ProxyProfile {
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
        }
    }

    fn settings_with_active_and_second(mode: Mode) -> Settings {
        Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode,
            active_profile: Some("профиль-78-активный".into()),
            profiles: vec![
                profile_with_credentials("профиль-78-активный", ACTIVE_USER, ACTIVE_PASS),
                profile_with_credentials("профиль-78-второй", SECOND_USER, SECOND_PASS),
            ],
            ..Settings::default()
        }
    }

    fn unsaved_form(settings: &Settings) -> ProfileForm {
        let mut form = ProfileForm::new_profile(&settings.profiles);
        form.name = "профиль-78-несохранённый".into();
        form.kind = ProxyKind::Socks5;
        form.host = "127.0.0.1".into();
        form.port = "1090".into();
        form.username = NEW_FORM_USER.into();
        form.password = NEW_FORM_PASS.into();
        form
    }

    fn build_app_with_unsaved_form(engine: Arc<Engine>, dir: &TempDir, settings: Settings) -> BratskApp {
        let mut app = build_app(engine, dir, settings);
        app.form = Some(unsaved_form(&app.settings));
        app
    }

    fn assert_no_all_profile_secrets(text: &str, place: &str) {
        let pairs = [
            ("логин активного профиля", ACTIVE_USER),
            ("пароль активного профиля", ACTIVE_PASS),
            ("Basic-токен активного профиля", ACTIVE_BASIC),
            ("логин второго профиля", SECOND_USER),
            ("пароль второго профиля", SECOND_PASS),
            ("Basic-токен второго профиля", SECOND_BASIC),
            ("логин несохранённого профиля", NEW_FORM_USER),
            ("пароль несохранённого профиля", NEW_FORM_PASS),
            ("Basic-токен несохранённого профиля", NEW_FORM_BASIC),
        ];
        for (name, secret) in pairs {
            assert!(!text.contains(secret), "в {place} попал {name}: {text}");
        }
        for (name, pair) in [
            ("пара активного профиля", format!("{ACTIVE_USER}:{ACTIVE_PASS}")),
            ("пара второго профиля", format!("{SECOND_USER}:{SECOND_PASS}")),
            ("пара несохранённого профиля", format!("{NEW_FORM_USER}:{NEW_FORM_PASS}")),
        ] {
            assert!(!text.contains(&pair), "в {place} попала {name}: {text}");
        }
    }

    fn all_profile_secrets_payload(marker: &str) -> String {
        format!(
            "{marker}: active={ACTIVE_USER}/{ACTIVE_PASS}/{ACTIVE_USER}:{ACTIVE_PASS}/\
             Basic {ACTIVE_BASIC}/{ACTIVE_BASIC}; second={SECOND_USER}/{SECOND_PASS}/\
             {SECOND_USER}:{SECOND_PASS}/Basic {SECOND_BASIC}/{SECOND_BASIC}; \
             form={NEW_FORM_USER}/{NEW_FORM_PASS}/{NEW_FORM_USER}:{NEW_FORM_PASS}/\
             Basic {NEW_FORM_BASIC}/{NEW_FORM_BASIC}; end"
        )
    }

    fn assert_redacted_all_profiles(text: &str, marker: &str, place: &str) {
        assert!(text.contains(marker), "в {place} потерян маркер «{marker}»: {text}");
        assert!(text.contains("***"), "в {place} нет маскировки секретов: {text}");
        assert_no_all_profile_secrets(text, place);
    }

    #[test]
    fn error_notice_survives_copies_redacted_and_closes_manually() {
        let rt = runtime();
        let dir = TempDir::new("error-notice");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let mut app = build_app(engine, &dir, settings_with_credentials(Mode::LocalOnly));
        {
            let form = app.form.as_mut().expect("форма выбранного профиля");
            form.username = FORM_USER.into();
            form.password = FORM_PASS.into();
        }
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        let raw = format!(
            "Сбой: логин={SAVED_USER}; пароль={SAVED_PASS}; пара={SAVED_USER}:{SAVED_PASS}; \
             заголовок=Basic {SAVED_BASIC}; форма={FORM_USER}/{FORM_PASS}; \
             пара_формы={FORM_USER}:{FORM_PASS}; конец"
        );
        app.notify(raw, true);
        let (stored, is_error, _) = app.notice.clone().expect("ошибка должна быть показана");
        assert!(is_error);
        assert_no_secrets(&stored, "сохранённое уведомление");
        for expected in [
            "Сбой:",
            "логин=***",
            "пароль=***",
            "пара=***",
            "заголовок=***",
            "форма=***/***",
            "пара_формы=***",
            "конец",
        ] {
            assert!(stored.contains(expected), "в уведомлении потерян фрагмент «{expected}»: {stored}");
        }

        if let Some((_, _, timestamp)) = app.notice.as_mut() {
            *timestamp = Instant::now() - Duration::from_secs(30);
        }
        app.poll();
        assert_eq!(
            app.notice.as_ref().map(|(text, is_error, _)| (text.clone(), *is_error)),
            Some((stored.clone(), true)),
            "ошибка не должна исчезать по таймеру"
        );

        let output = render_top_bar(&mut app, &ctx, Vec::new());
        let text = rendered_text(&output);
        assert!(text.contains(&stored), "редактированное уведомление не отрисовано: {text}");
        assert!(text.contains("Скопировать"), "нет кнопки копирования: {text}");
        assert!(text.contains("Закрыть"), "нет кнопки закрытия: {text}");
        assert_no_secrets(&text, "верхняя панель с ошибкой");

        let copied = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_eq!(copied, stored, "копируется ровно показанный редактированный текст");
        assert_no_secrets(&copied, "скопированный текст ошибки");
        for expected in ["логин=***", "заголовок=***", "форма=***/***", "конец"] {
            assert!(copied.contains(expected), "в копии нет «{expected}»: {copied}");
        }
        assert!(app.notice.is_some(), "копирование не должно закрывать сообщение");

        let _ = click_top_bar(&mut app, &ctx, "Закрыть");
        assert!(app.notice.is_none(), "кнопка «Закрыть» должна скрыть ошибку");
        let after_close = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(!after_close.contains(&stored), "закрытая ошибка осталась на экране: {after_close}");
        assert!(!after_close.contains("Скопировать"), "{after_close}");
        assert!(!after_close.contains("Закрыть"), "{after_close}");

        // Даже если неочищенный текст попал в notice в обход notify(), показ и
        // копирование обязаны скрыть известные секреты.
        let raw_direct = format!("Сырой сбой: {SAVED_USER}:{SAVED_PASS} и {FORM_USER}:{FORM_PASS}");
        app.notice = Some((raw_direct, true, Instant::now()));
        let direct_text = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert_no_secrets(&direct_text, "верхняя панель с сырым уведомлением");
        assert!(direct_text.contains("***"), "сырой текст должен редактироваться: {direct_text}");
        let direct_copy = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_no_secrets(&direct_copy, "копия сырого уведомления");
        assert!(direct_copy.contains("***"), "{direct_copy}");
        let _ = click_top_bar(&mut app, &ctx, "Закрыть");
        assert!(app.notice.is_none());

        app.notify("обычное сообщение", false);
        assert!(app.notice.is_some());
        if let Some((_, _, timestamp)) = app.notice.as_mut() {
            *timestamp = Instant::now() - Duration::from_secs(30);
        }
        app.poll();
        assert!(app.notice.is_none(), "обычное сообщение по-прежнему исчезает по таймеру");
    }

    #[test]
    fn informational_notice_does_not_overwrite_persistent_error() {
        let rt = runtime();
        let dir = TempDir::new("info-keeps-error");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let mut app = build_app(engine, &dir, settings_with_credentials(Mode::LocalOnly));

        app.notify("Постоянная ошибка: сбой сохранения настроек", true);
        let (error_text, is_error, error_time) = app.notice.clone().expect("ошибка показана");
        assert!(is_error);

        for info in [
            "Журнал сохранён: synthetic.log",
            "Адрес локального прокси скопирован",
            "Несохранённые изменения профиля отменены",
        ] {
            app.notify(info, false);
            assert_eq!(
                app.notice.as_ref().map(|(text, is_error, _)| (text.clone(), *is_error)),
                Some((error_text.clone(), true)),
                "информационное уведомление «{info}» затёрло постоянную ошибку"
            );
            assert_eq!(
                app.notice.as_ref().map(|(_, _, timestamp)| *timestamp),
                Some(error_time),
                "информационное уведомление не должно обновлять время постоянной ошибки"
            );
        }
        app.poll();
        assert_eq!(
            app.notice.as_ref().map(|(text, is_error, _)| (text.clone(), *is_error)),
            Some((error_text, true)),
            "постоянная ошибка не должна исчезать после poll"
        );

        // Информационные сообщения по-прежнему заменяют друг друга и истекают.
        app.notice = None;
        app.notify("Информация 1", false);
        app.notify("Информация 2", false);
        assert_eq!(
            app.notice.as_ref().map(|(text, is_error, _)| (text.clone(), *is_error)),
            Some(("Информация 2".into(), false))
        );
        if let Some((_, _, timestamp)) = app.notice.as_mut() {
            *timestamp = Instant::now() - Duration::from_secs(30);
        }
        app.poll();
        assert!(app.notice.is_none(), "информационное сообщение всё ещё исчезает по таймеру");

        // Новая ошибка заменяет прежнюю постоянную ошибку.
        app.notify("Постоянная ошибка 1", true);
        app.notify("Постоянная ошибка 2", true);
        assert_eq!(
            app.notice.as_ref().map(|(text, is_error, _)| (text.clone(), *is_error)),
            Some(("Постоянная ошибка 2".into(), true))
        );
    }

    #[test]
    fn recovered_event_clears_only_its_own_recovery_error() {
        let rt = runtime();
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let prior = prior_proxy();

        // Своё уведомление успешный повтор снимает.
        let own_dir = TempDir::new("recovered-own-error");
        let own_ops = FakeOps::new(prior.clone());
        let own_engine = make_engine(&rt, own_dir.path(), own_ops.clone());
        let own_settings = settings_with_credentials(Mode::SystemProxy);
        own_engine.start(&own_settings).unwrap();
        wait_for(&own_engine, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
        {
            let prior = prior.clone();
            own_ops.fail_next_write(
                move |state| state == &prior,
                std::io::ErrorKind::PermissionDenied,
                "синтетический отказ своего восстановления",
            );
        }
        assert_eq!(own_engine.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
        let mut own_app = build_app(own_engine.clone(), &own_dir, own_settings);
        own_app.poll();
        let own_notice = own_app.notice.clone().expect("ошибка восстановления показана");
        assert!(own_notice.1, "{own_notice:?}");
        let _ = click_top_bar(&mut own_app, &ctx, "Повторить откат");
        wait_until(|| !own_engine.recovery_retry_running(), "успешный повтор не завершился");
        own_app.poll();
        assert_eq!(own_engine.recovery_failure(), None);
        assert_eq!(own_engine.status(), Status::Stopped);
        assert!(
            own_app.notice.is_none(),
            "успешное восстановление снимает своё уведомление: {:?}",
            own_app.notice
        );

        // Чужая постоянная ошибка: событие Recovered не должно её снимать.
        let foreign_dir = TempDir::new("recovered-foreign-error");
        let foreign_ops = FakeOps::new(prior.clone());
        let foreign_engine = make_engine(&rt, foreign_dir.path(), foreign_ops.clone());
        let foreign_settings = settings_with_credentials(Mode::SystemProxy);
        foreign_engine.start(&foreign_settings).unwrap();
        wait_for(&foreign_engine, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
        {
            let prior = prior.clone();
            foreign_ops.fail_next_write(
                move |state| state == &prior,
                std::io::ErrorKind::PermissionDenied,
                "синтетический отказ восстановления перед чужой ошибкой",
            );
        }
        assert_eq!(foreign_engine.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
        let mut foreign_app = build_app(foreign_engine.clone(), &foreign_dir, foreign_settings);
        foreign_app.poll();
        assert!(foreign_app.notice.as_ref().is_some_and(|(_, is_error, _)| *is_error));
        foreign_app.notify("Не удалось сохранить настройки: посторонний постоянный сбой", true);
        let foreign_notice = foreign_app.notice.clone().expect("чужая ошибка показана");
        assert!(foreign_notice.1, "{foreign_notice:?}");

        foreign_app.request_recovery_retry();
        wait_until(|| !foreign_engine.recovery_retry_running(), "повтор после чужой ошибки не завершился");
        foreign_app.poll();
        assert_eq!(foreign_engine.recovery_failure(), None, "восстановление завершено");
        assert_eq!(foreign_engine.status(), Status::Stopped);
        assert!(!journal_exists(foreign_dir.path()), "журнал восстановления закрыт");
        assert_eq!(
            foreign_app.notice.as_ref().map(|(text, is_error, _)| (text.clone(), *is_error)),
            Some((foreign_notice.0.clone(), true)),
            "Recovered не должен снимать чужую постоянную ошибку"
        );
        let rendered = rendered_text(&render_top_bar(&mut foreign_app, &ctx, Vec::new()));
        assert!(rendered.contains("посторонний постоянный сбой"), "{rendered}");
        assert!(rendered.contains("Остановлено"), "{rendered}");

        // Ручное закрытие чужой ошибки по-прежнему работает.
        let _ = click_top_bar(&mut foreign_app, &ctx, "Закрыть");
        assert!(foreign_app.notice.is_none());
    }

    #[test]
    fn failed_rollback_notice_copy_redacts_secrets_and_retry_clears_ui() {
        let rt = runtime();
        let dir = TempDir::new("error-retry-success");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let settings = settings_with_credentials(Mode::SystemProxy);
        engine.start(&settings).unwrap();
        wait_for(&engine, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        let fail_message = format!("синтетический отказ {SAVED_USER}:{SAVED_PASS} Basic {SAVED_BASIC}");
        {
            let prior = prior.clone();
            ops.fail_next_write(
                move |state| state == &prior,
                std::io::ErrorKind::PermissionDenied,
                &fail_message,
            );
        }
        assert_eq!(engine.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
        assert!(
            matches!(engine.status(), Status::Failed(_)),
            "ошибка отката должна быть видна: {:?}",
            engine.status()
        );
        assert!(engine.recovery_failure().is_some());
        assert!(journal_exists(dir.path()), "журнал должен остаться для повтора");
        assert_eq!(ops.current(), installed, "неудачный откат не меняет систему");

        let mut app = build_app(engine.clone(), &dir, settings);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        app.poll();
        let (notice, is_error, _) =
            app.notice.clone().expect("событие ошибки отката должно стать уведомлением");
        assert!(is_error);
        assert!(notice.contains("не всё удалось откатить"), "{notice}");
        assert_no_secrets(&notice, "уведомление об ошибке отката");

        let output = render_top_bar(&mut app, &ctx, Vec::new());
        let text = rendered_text(&output);
        assert!(text.contains("Системный прокси не восстановлен."), "{text}");
        assert!(text.contains("Повторить откат"), "{text}");
        assert!(
            rendered_texts(&output).iter().any(|rendered| rendered == &notice),
            "редактированный текст уведомления должен быть отрисован: {text}"
        );
        let copied = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_eq!(copied, notice, "копируется показанное редактированное уведомление");
        assert_no_secrets(&copied, "копия уведомления об ошибке отката");

        let _ = click_top_bar(&mut app, &ctx, "Повторить откат");
        wait_until(|| !engine.recovery_retry_running(), "повтор отката не завершился");
        app.poll();
        assert_eq!(engine.status(), Status::Stopped, "успешный повтор снимает Status::Failed");
        assert_eq!(engine.recovery_failure(), None);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()), "успешный повтор закрывает журнал");
        assert!(app.notice.is_none(), "успешный повтор снимает уведомление об ошибке: {:?}", app.notice);
        let text_after = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(!text_after.contains("Повторить откат"), "{text_after}");
        assert!(!text_after.contains("Системный прокси не восстановлен."), "{text_after}");
        assert!(text_after.contains("Остановлено"), "{text_after}");
    }

    #[test]
    fn recovery_retry_timeout_is_reported_once_and_later_success_clears_it() {
        let rt = runtime();
        let dir = TempDir::new("error-retry-timeout");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let settings = settings_with_credentials(Mode::SystemProxy);
        engine.start(&settings).unwrap();
        wait_for(&engine, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        {
            let prior = prior.clone();
            ops.fail_next_write(
                move |state| state == &prior,
                std::io::ErrorKind::PermissionDenied,
                "синтетический отказ восстановления",
            );
        }
        assert_eq!(engine.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
        assert!(matches!(engine.status(), Status::Failed(_)));
        assert!(journal_exists(dir.path()));

        let mut app = build_app(engine.clone(), &dir, settings);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        app.poll();
        assert!(app.notice.as_ref().is_some_and(|(_, is_error, _)| *is_error));

        let gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |state| state == &prior, gate.clone());
        }
        let started = Instant::now();
        app.request_recovery_retry();
        assert!(gate.wait_reached(Duration::from_secs(5)), "повтор должен дойти до записи прокси");
        assert!(engine.recovery_retry_running(), "признак выполнения должен быть установлен");
        let before_timeout = app.notice.clone().expect("прежняя ошибка остаётся до таймаута").0;
        app.poll();
        assert_eq!(
            app.notice.as_ref().map(|(text, _, _)| text.clone()),
            Some(before_timeout),
            "до истечения бюджета сообщение не меняется"
        );

        let deadline = started + RECOVERY_RETRY_TIMEOUT + Duration::from_secs(2);
        let mut timed_out = false;
        while Instant::now() < deadline {
            app.poll();
            if let Some((text, is_error, _)) = &app.notice {
                if *is_error && text.contains("таймаут") {
                    timed_out = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(timed_out, "уведомление о таймауте не появилось: {:?}", app.notice);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= RECOVERY_RETRY_TIMEOUT - Duration::from_millis(250),
            "таймаут наступил слишком рано: {elapsed:?}"
        );
        assert!(
            elapsed < RECOVERY_RETRY_TIMEOUT + Duration::from_secs(2),
            "таймаут наступил слишком поздно: {elapsed:?}"
        );
        let timeout_text = app.notice.as_ref().expect("уведомление о таймауте").0.clone();
        assert!(
            timeout_text.contains("не завершился") && timeout_text.contains("журнал сохранён"),
            "неожиданный текст таймаута: {timeout_text}"
        );
        assert!(engine.recovery_retry_running(), "после таймаута операция продолжается");
        assert!(
            engine
                .recovery_failure()
                .is_some_and(|text| text.contains("таймаут") || text.contains("не завершился")),
            "таймаут должен сохраняться в ошибке восстановления: {:?}",
            engine.recovery_failure()
        );
        assert!(journal_exists(dir.path()));
        assert_eq!(ops.current(), installed);
        assert!(engine.take_recovery_events().is_empty(), "таймаут должен сообщаться один раз");

        gate.release();
        wait_until(|| !engine.recovery_retry_running(), "повтор после таймаута не завершился");
        app.poll();
        assert_eq!(engine.recovery_failure(), None);
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        assert!(app.notice.is_none(), "успешный повтор после таймаута снимает уведомление: {:?}", app.notice);
        let text = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(!text.contains("Повторить откат"), "{text}");
        assert!(text.contains("Остановлено"), "{text}");
    }

    #[test]
    fn startup_recovery_failure_is_shown_and_retry_button_restores() {
        let rt = runtime();
        let dir = TempDir::new("error-startup-recovery");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let installed = bratsk_platform::SystemProxyState {
            enabled: true,
            server: Some("127.0.0.1:18080".into()),
            bypass: Some("<local>".into()),
            ..Default::default()
        };
        {
            let (mut changes, report) = bratsk_platform::SystemChanges::begin(dir.path(), ops.clone())
                .expect("начало журнала прошлого сеанса");
            assert!(report.is_none());
            changes.set_system_proxy(&installed).expect("установка прокси в журнал");
            changes.keep_journal_for_recovery();
        }
        {
            let prior = prior.clone();
            let message = format!("стартовый отказ {SAVED_USER}:{SAVED_PASS} Basic {SAVED_BASIC}");
            ops.fail_next_write(move |state| state == &prior, std::io::ErrorKind::PermissionDenied, &message);
        }
        let settings = settings_with_credentials(Mode::LocalOnly);
        let (engine, recovered) = engine_with_recovery_and_profiles(
            rt.handle().clone(),
            dir.path().to_path_buf(),
            ops.clone(),
            &settings.profiles,
        );
        let report = recovered.expect("recover не падает").expect("журнал должен быть найден");
        assert!(!report.is_clean());
        assert!(engine.recovery_failure().is_some());
        assert!(journal_exists(dir.path()));
        assert_eq!(ops.current(), installed);

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = BratskApp::new(
            &cc,
            engine.clone(),
            shutdown,
            settings,
            dir.path().join("settings.toml"),
            Arc::new(MemoryStore::default()),
            LogBuffer::new(128),
        );
        let (notice, is_error, _) =
            app.notice.clone().expect("ошибка стартового восстановления должна быть видна сразу");
        assert!(is_error);
        assert!(notice.contains("не всё удалось откатить"), "{notice}");
        assert_no_secrets(&notice, "стартовое уведомление об ошибке восстановления");
        let ctx = cc.egui_ctx;
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let text = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(text.contains("Системный прокси не восстановлен."), "{text}");
        assert!(text.contains("Повторить откат"), "{text}");

        let _ = click_top_bar(&mut app, &ctx, "Повторить откат");
        wait_until(|| !engine.recovery_retry_running(), "стартовый повтор отката не завершился");
        app.poll();
        assert_eq!(engine.recovery_failure(), None);
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        assert!(app.notice.is_none(), "успешный повтор снимает стартовое уведомление: {:?}", app.notice);
        let text_after = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(!text_after.contains("Повторить откат"), "{text_after}");
        assert!(text_after.contains("Остановлено"), "{text_after}");
    }

    #[test]
    fn unavailable_retry_offers_reason_without_side_effects() {
        let rt = runtime();
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        // Без ошибки и журнала повтор сообщает о недоступности и не показывается кнопкой.
        let fresh_dir = TempDir::new("error-retry-fresh");
        let fresh_ops = FakeOps::new(prior_proxy());
        let fresh = make_engine(&rt, fresh_dir.path(), fresh_ops.clone());
        let mut app = build_app(fresh.clone(), &fresh_dir, settings_with_credentials(Mode::LocalOnly));
        app.request_recovery_retry();
        let (message, is_error, _) = app.notice.clone().expect("недоступность должна быть сообщена");
        assert!(is_error);
        assert!(message.contains("недоступно"), "{message}");
        assert!(message.contains("журнал изменений не найден"), "{message}");
        assert_eq!(fresh.recovery_failure(), None);
        assert!(!fresh.recovery_retry_running());
        assert!(fresh_ops.writes().is_empty());
        assert!(!journal_exists(fresh_dir.path()));
        let text = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(!text.contains("Повторить откат"), "без сбоя кнопка повтора не нужна: {text}");

        // Во время работы движка повтор недоступен и кнопка не показывается.
        let active_dir = TempDir::new("error-retry-active");
        let active_ops = FakeOps::new(prior_proxy());
        let active = make_engine(&rt, active_dir.path(), active_ops.clone());
        let active_settings = settings_with_credentials(Mode::LocalOnly);
        active.start(&active_settings).unwrap();
        wait_for(&active, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
        let mut active_app = build_app(active.clone(), &active_dir, active_settings);
        let active_text = rendered_text(&render_top_bar(&mut active_app, &ctx, Vec::new()));
        assert!(
            !active_text.contains("Повторить откат"),
            "во время работы повтор не предлагается: {active_text}"
        );
        active_app.request_recovery_retry();
        let (message, is_error, _) =
            active_app.notice.clone().expect("недоступность во время работы должна быть сообщена");
        assert!(is_error);
        assert!(message.contains("недоступен") && message.contains("запущен"), "{message}");
        assert!(!active.recovery_retry_running());
        assert!(active.status().is_active());
        assert!(active_ops.writes().is_empty());
        assert_eq!(active.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
        assert_eq!(active.status(), Status::Stopped);

        // Status::Failed без известной ошибки восстановления всё равно предлагает
        // повтор; при отсутствии журнала он сообщает о недоступности.
        let failed_dir = TempDir::new("error-retry-failed-status");
        let prior = prior_proxy();
        let failed_ops = FakeOps::new(prior.clone());
        let failed_engine = make_engine(&rt, failed_dir.path(), failed_ops.clone());
        let failed_settings = settings_with_credentials(Mode::SystemProxy);
        {
            let prior = prior.clone();
            failed_ops.fail_next_write(
                move |state| state != &prior,
                std::io::ErrorKind::PermissionDenied,
                "синтетический отказ включения прокси",
            );
        }
        failed_engine.start(&failed_settings).unwrap();
        wait_for(&failed_engine, |status| matches!(status, Status::Failed(_)), Duration::from_secs(5));
        assert!(failed_engine.recovery_failure().is_none());
        assert!(!journal_exists(failed_dir.path()));
        let mut failed_app = build_app(failed_engine.clone(), &failed_dir, failed_settings);
        failed_app.poll();
        let failed_text = rendered_text(&render_top_bar(&mut failed_app, &ctx, Vec::new()));
        assert!(
            failed_text.contains("Повторить откат"),
            "при Status::Failed повтор должен предлагаться: {failed_text}"
        );
        let _ = click_top_bar(&mut failed_app, &ctx, "Повторить откат");
        let (message, is_error, _) =
            failed_app.notice.clone().expect("недоступность повтора должна быть сообщена");
        assert!(is_error);
        assert!(message.contains("недоступно"), "{message}");
        assert!(message.contains("журнал изменений не найден"), "{message}");
        assert!(failed_engine.recovery_failure().is_none());
        assert!(!failed_engine.recovery_retry_running());
        assert!(matches!(failed_engine.status(), Status::Failed(_)));
        assert_eq!(failed_ops.current(), prior, "неудачная попытка включения не меняет прокси");
    }

    static LOG_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_logs() -> std::sync::MutexGuard<'static, ()> {
        LOG_TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn global_test_logs() -> &'static LogBuffer {
        use tracing_subscriber::prelude::*;
        static LOGS: OnceLock<LogBuffer> = OnceLock::new();
        LOGS.get_or_init(|| {
            let buffer = LogBuffer::new(100_000);
            let subscriber = tracing_subscriber::registry()
                .with(tracing_subscriber::filter::LevelFilter::TRACE)
                .with(buffer.layer());
            let _ = tracing::subscriber::set_global_default(subscriber);
            buffer
        })
    }

    fn render_log_panel(
        app: &mut BratskApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 900.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.log_panel(ui));
        output.textures_delta.clear();
        output
    }

    fn marked_logs(logs: &LogBuffer, marker: &str) -> Vec<LogLine> {
        logs.since(0).into_iter().filter(|line| line.message.contains(marker)).collect()
    }

    fn marked_text(lines: &[LogLine]) -> String {
        lines.iter().map(|line| line.message.clone()).collect::<Vec<_>>().join("\n")
    }

    fn wait_for_marked_logs(logs: &LogBuffer, marker: &str) -> Vec<LogLine> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let lines = marked_logs(logs, marker);
            if !lines.is_empty() {
                return lines;
            }
            let all: String =
                logs.since(0).into_iter().map(|line| line.message).collect::<Vec<_>>().join("\n");
            assert!(Instant::now() < deadline, "в журнале не появилось «{marker}»: {all}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn app_log_lines(app: &BratskApp) -> String {
        app.log_lines.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
    }

    /// Наполняет журнал окна только строками текущего сценария (по маркеру),
    /// чтобы параллельные тесты общего процесса не влияли на проверку.
    fn sync_window_log(app: &mut BratskApp, lines: &[LogLine]) -> String {
        let buffer = LogBuffer::new(lines.len().max(16));
        for line in lines {
            buffer.push(line.level, line.message.clone());
        }
        app.log = buffer;
        app.log_seq = 0;
        app.log_lines.clear();
        app.poll();
        app_log_lines(app)
    }

    /// Ошибка отката при остановке: синтетические секреты профиля не должны
    /// попасть в Status::Failed, recovery_failure, уведомление, буфер обмена,
    /// журнал tracing, строки журнала окна и отрисовку панели журнала.
    #[test]
    fn rollback_failure_redacts_status_notice_copy_and_log() {
        let _guard = lock_logs();
        let logs = global_test_logs();
        let rt = runtime();
        let dir = TempDir::new("error-redaction-rollback");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let settings = settings_with_credentials(Mode::SystemProxy);
        engine.start(&settings).unwrap();
        wait_for(&engine, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);

        logs.clear();
        let marker = "78-rollback-log-marker";
        let fail_message = format!("{marker}: {SAVED_USER}:{SAVED_PASS} Basic {SAVED_BASIC}");
        {
            let prior = prior.clone();
            ops.fail_next_write(
                move |state| state == &prior,
                std::io::ErrorKind::PermissionDenied,
                &fail_message,
            );
        }
        assert_eq!(engine.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
        assert_eq!(ops.current(), installed, "неудачный откат не меняет систему");

        let status_text = match engine.status() {
            Status::Failed(message) => message,
            other => panic!("ожидался Status::Failed после ошибки отката: {other:?}"),
        };
        assert!(status_text.contains(marker), "статус потерял текст ошибки: {status_text}");
        assert!(status_text.contains("***"), "статус должен маскировать секреты: {status_text}");
        assert_no_secrets(&status_text, "Status::Failed после ошибки отката");
        let failure = engine.recovery_failure().expect("ошибка восстановления должна сохраниться");
        assert!(failure.contains(marker), "{failure}");
        assert_no_secrets(&failure, "engine.recovery_failure после ошибки отката");
        let mut app = build_app(engine.clone(), &dir, settings);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        app.poll();
        let (notice, is_error, _) =
            app.notice.clone().expect("событие ошибки отката должно стать уведомлением");
        assert!(is_error);
        assert!(notice.contains(marker), "уведомление потеряло текст ошибки: {notice}");
        assert!(notice.contains("***"), "уведомление должно маскировать секреты: {notice}");
        assert_no_secrets(&notice, "уведомление об ошибке отката");

        let log_lines = wait_for_marked_logs(logs, marker);
        let logs_text = marked_text(&log_lines);
        assert_no_secrets(&logs_text, "журнал tracing после ошибки отката");
        let window_logs = sync_window_log(&mut app, &log_lines);
        assert!(window_logs.contains(marker), "окно журнала не получило ошибку: {window_logs}");
        assert_no_secrets(&window_logs, "строки журнала окна после ошибки отката");

        let rendered = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(rendered.contains("Ошибка:"), "{rendered}");
        assert!(rendered.contains(marker), "{rendered}");
        assert_no_secrets(&rendered, "верхняя панель со статусом и уведомлением");

        let copied = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_eq!(copied, notice, "копируется показанное редактированное уведомление");
        assert!(copied.contains("***"), "{copied}");
        assert_no_secrets(&copied, "копия уведомления об ошибке отката");

        let panel = rendered_text(&render_log_panel(&mut app, &ctx, Vec::new()));
        assert!(panel.contains(marker), "панель журнала не показывает ошибку: {panel}");
        assert_no_secrets(&panel, "панель журнала после ошибки отката");
        assert!(journal_exists(dir.path()), "журнал изменений остаётся для повтора");
    }

    /// Ошибка стартового восстановления и неудачный повтор не раскрывают
    /// секреты ни в журнале tracing/окна, ни в уведомлении, статусе и копии.
    #[test]
    fn startup_and_retry_recovery_failures_redact_notice_copy_and_log() {
        let _guard = lock_logs();
        let logs = global_test_logs();
        let rt = runtime();
        let dir = TempDir::new("error-redaction-startup");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let settings = settings_with_credentials(Mode::LocalOnly);
        let installed = bratsk_platform::SystemProxyState {
            enabled: true,
            server: Some("127.0.0.1:18080".into()),
            bypass: Some("<local>".into()),
            ..Default::default()
        };
        {
            let (mut changes, report) = bratsk_platform::SystemChanges::begin(dir.path(), ops.clone())
                .expect("начало журнала прошлого сеанса");
            assert!(report.is_none());
            changes.set_system_proxy(&installed).expect("установка прокси в журнал");
            changes.keep_journal_for_recovery();
        }
        logs.clear();
        let startup_marker = "78-startup-log-marker";
        let startup_message = format!("{startup_marker}: {SAVED_USER}:{SAVED_PASS} Basic {SAVED_BASIC}");
        {
            let prior = prior.clone();
            ops.fail_next_write(
                move |state| state == &prior,
                std::io::ErrorKind::PermissionDenied,
                &startup_message,
            );
        }
        let (engine, recovered) = engine_with_recovery_and_profiles(
            rt.handle().clone(),
            dir.path().to_path_buf(),
            ops.clone(),
            &settings.profiles,
        );
        let report = recovered.expect("recover не падает").expect("журнал должен быть найден");
        assert!(!report.is_clean());
        let failure = engine.recovery_failure().expect("ошибка стартового восстановления");
        assert!(failure.contains(startup_marker), "{failure}");
        assert!(failure.contains("***"), "{failure}");
        assert_no_secrets(&failure, "engine.recovery_failure после стартового восстановления");

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = BratskApp::new(
            &cc,
            engine.clone(),
            shutdown,
            settings.clone(),
            dir.path().join("settings.toml"),
            Arc::new(MemoryStore::default()),
            LogBuffer::new(128),
        );
        let ctx = cc.egui_ctx;
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let (notice, is_error, _) =
            app.notice.clone().expect("ошибка стартового восстановления должна быть видна сразу");
        assert!(is_error);
        assert!(notice.contains(startup_marker), "{notice}");
        assert_no_secrets(&notice, "стартовое уведомление об ошибке восстановления");
        app.poll();
        let startup_lines = wait_for_marked_logs(logs, startup_marker);
        assert_no_secrets(&marked_text(&startup_lines), "журнал стартового восстановления");
        let startup_window_logs = sync_window_log(&mut app, &startup_lines);
        assert!(startup_window_logs.contains(startup_marker), "{startup_window_logs}");
        assert_no_secrets(&startup_window_logs, "строки журнала окна после старта");
        let rendered = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(rendered.contains(startup_marker), "{rendered}");
        assert_no_secrets(&rendered, "верхняя панель после стартового восстановления");
        let copied = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_eq!(copied, notice);
        assert_no_secrets(&copied, "копия стартового уведомления об ошибке");
        let panel = rendered_text(&render_log_panel(&mut app, &ctx, Vec::new()));
        assert_no_secrets(&panel, "панель журнала после стартового восстановления");

        // Неудачный повтор: фоновая ошибка тоже не должна утечь в журнал,
        // уведомление и копию.
        logs.clear();
        let retry_marker = "78-retry-log-marker";
        let retry_message = format!("{retry_marker}: {SAVED_USER}:{SAVED_PASS} Basic {SAVED_BASIC}");
        {
            let prior = prior.clone();
            ops.fail_next_write(
                move |state| state == &prior,
                std::io::ErrorKind::PermissionDenied,
                &retry_message,
            );
        }
        let _ = click_top_bar(&mut app, &ctx, "Повторить откат");
        wait_until(|| !engine.recovery_retry_running(), "повтор отката не завершился");
        let failure = engine.recovery_failure().expect("ошибка повтора сохраняется");
        assert!(failure.contains(retry_marker), "{failure}");
        assert_no_secrets(&failure, "engine.recovery_failure после неудачного повтора");
        app.poll();
        let (notice, is_error, _) = app.notice.clone().expect("ошибка повтора должна быть видна");
        assert!(is_error);
        assert!(notice.contains(retry_marker), "{notice}");
        assert_no_secrets(&notice, "уведомление о неудачном повторе");
        let retry_lines = wait_for_marked_logs(logs, retry_marker);
        assert_no_secrets(&marked_text(&retry_lines), "журнал tracing после неудачного повтора");
        let retry_window_logs = sync_window_log(&mut app, &retry_lines);
        assert!(retry_window_logs.contains(retry_marker), "{retry_window_logs}");
        assert_no_secrets(&retry_window_logs, "строки журнала окна после неудачного повтора");
        let rendered = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(rendered.contains(retry_marker), "{rendered}");
        assert_no_secrets(&rendered, "верхняя панель после неудачного повтора");
        let copied = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_eq!(copied, notice);
        assert_no_secrets(&copied, "копия уведомления о неудачном повторе");
        let panel = rendered_text(&render_log_panel(&mut app, &ctx, Vec::new()));
        assert_no_secrets(&panel, "панель журнала после неудачного повтора");
        assert!(journal_exists(dir.path()), "журнал изменений остаётся для следующего повтора");
    }

    /// Ошибка разбора повреждённого журнала может содержать фрагмент секрета
    /// (например, unknown variant); в журнал, статус, уведомление и копию он
    /// попадать не должен.
    #[test]
    fn corrupted_journal_error_redacts_secret_in_notice_copy_and_log() {
        let _guard = lock_logs();
        let logs = global_test_logs();
        let rt = runtime();
        let dir = TempDir::new("error-redaction-corrupt");
        let ops = FakeOps::new(prior_proxy());
        let settings = settings_with_credentials(Mode::LocalOnly);
        let marker = "78-corrupt-log-marker";
        let kind = format!("{marker}-{SAVED_PASS}");
        let json = format!(r#"{{"version":1,"pid":1,"created_unix":0,"changes":[{{"kind":"{kind}"}}]}}"#);
        std::fs::write(dir.path().join("journal.json"), json).unwrap();
        logs.clear();
        let (engine, recovered) = engine_with_recovery_and_profiles(
            rt.handle().clone(),
            dir.path().to_path_buf(),
            ops,
            &settings.profiles,
        );
        let report = recovered.expect("повреждённый журнал не должен ломать recover").expect("отчёт есть");
        assert!(!report.is_clean());
        let failure = engine.recovery_failure().expect("ошибка повреждённого журнала сохраняется");
        assert!(failure.contains("повреждён"), "{failure}");
        assert!(failure.contains(marker), "{failure}");
        assert!(failure.contains("***"), "{failure}");
        assert_no_secrets(&failure, "engine.recovery_failure при повреждённом журнале");
        assert_eq!(engine.status(), Status::Stopped);

        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = BratskApp::new(
            &cc,
            engine.clone(),
            shutdown,
            settings,
            dir.path().join("settings.toml"),
            Arc::new(MemoryStore::default()),
            LogBuffer::new(128),
        );
        let ctx = cc.egui_ctx;
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let (notice, is_error, _) = app.notice.clone().expect("ошибка повреждённого журнала видна");
        assert!(is_error);
        assert!(notice.contains("повреждён"), "{notice}");
        assert!(notice.contains(marker), "{notice}");
        assert_no_secrets(&notice, "уведомление о повреждённом журнале");
        app.poll();
        let corrupt_lines = wait_for_marked_logs(logs, marker);
        assert_no_secrets(&marked_text(&corrupt_lines), "журнал при повреждённом журнале изменений");
        let window_logs = sync_window_log(&mut app, &corrupt_lines);
        assert!(window_logs.contains("повреждён"), "{window_logs}");
        assert!(window_logs.contains(marker), "{window_logs}");
        assert_no_secrets(&window_logs, "строки журнала окна при повреждённом журнале");
        let rendered = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert_no_secrets(&rendered, "верхняя панель при повреждённом журнале");
        let copied = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_eq!(copied, notice);
        assert_no_secrets(&copied, "копия уведомления о повреждённом журнале");
        let panel = rendered_text(&render_log_panel(&mut app, &ctx, Vec::new()));
        assert_no_secrets(&panel, "панель журнала при повреждённом журнале");
    }

    /// Все прочие состояния движка (Stopped, Starting, Running, Stopping)
    /// не раскрывают секреты активного, второго и несохранённого профилей в
    /// Debug-выводе статуса, верхней панели и журнале tracing.
    #[test]
    fn all_engine_statuses_hide_active_second_and_unsaved_form_secrets() {
        let _guard = lock_logs();
        let logs = global_test_logs();
        let rt = runtime();
        let dir = TempDir::new("all-statuses-secrets");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let settings = settings_with_active_and_second(Mode::SystemProxy);
        let mut app = build_app_with_unsaved_form(engine.clone(), &dir, settings);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        app.poll();
        logs.clear();

        // Stopped
        let status = engine.status();
        assert_eq!(status, Status::Stopped);
        assert_no_all_profile_secrets(&format!("{status:?}"), "Status::Stopped");
        let text = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(text.contains("Остановлено"), "нет статуса Stopped: {text}");
        assert_no_all_profile_secrets(&text, "верхняя панель Stopped");

        // Starting: запуск задерживается на чтении системного прокси.
        let read_gate = Gate::new();
        ops.block_next_read(read_gate.clone());
        app.request_start();
        assert!(read_gate.wait_reached(Duration::from_secs(5)), "запуск не дошёл до чтения прокси");
        let status = engine.status();
        assert_eq!(status, Status::Starting, "пока чтение прокси заблокировано, статус Starting");
        assert_no_all_profile_secrets(&format!("{status:?}"), "Status::Starting");
        app.poll();
        let text = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(text.contains("Запуск"), "нет статуса Starting: {text}");
        assert_no_all_profile_secrets(&text, "верхняя панель Starting");
        read_gate.release();

        // Running
        wait_for(&engine, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
        app.poll();
        let status = engine.status();
        match &status {
            Status::Running { profile, .. } => {
                assert_eq!(profile, "профиль-78-активный", "запущен должен быть активный профиль");
            }
            other => panic!("ожидался Status::Running: {other:?}"),
        }
        assert_no_all_profile_secrets(&format!("{status:?}"), "Status::Running");
        let text = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(text.contains("Работает"), "нет статуса Running: {text}");
        assert!(text.contains("профиль-78-активный"), "в статусе нет имени активного профиля: {text}");
        assert_no_all_profile_secrets(&text, "верхняя панель Running");

        // Stopping: откат задерживается на записи прежнего системного прокси.
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |state| state == &prior, restore_gate.clone());
        }
        engine.stop();
        assert!(restore_gate.wait_reached(Duration::from_secs(5)), "остановка не дошла до отката");
        let status = engine.status();
        assert_eq!(status, Status::Stopping, "пока откат заблокирован, статус Stopping");
        assert_no_all_profile_secrets(&format!("{status:?}"), "Status::Stopping");
        app.poll();
        let text = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(text.contains("Остановка"), "нет статуса Stopping: {text}");
        assert_no_all_profile_secrets(&text, "верхняя панель Stopping");
        restore_gate.release();
        wait_for(&engine, |status| matches!(status, Status::Stopped), Duration::from_secs(5));

        let logs_text = logs.since(0).into_iter().map(|line| line.message).collect::<Vec<_>>().join("\n");
        assert_no_all_profile_secrets(&logs_text, "журнал tracing смен статусов");
    }

    /// Ошибка отката при остановке: Status::Failed, recovery_failure,
    /// уведомление, копия, верхняя панель, журнал окна и tracing не раскрывают
    /// секреты активного, второго и несохранённого профилей, включая Basic.
    #[test]
    fn failed_rollback_hides_active_second_and_unsaved_form_secrets_in_status_notice_and_tracing() {
        let _guard = lock_logs();
        let logs = global_test_logs();
        let rt = runtime();
        let dir = TempDir::new("all-profiles-failure");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let settings = settings_with_active_and_second(Mode::SystemProxy);
        let mut app = build_app_with_unsaved_form(engine.clone(), &dir, settings);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        app.poll();
        app.request_start();
        wait_for(&engine, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        logs.clear();
        let marker = "78-all-profiles-gui-marker";
        let message = all_profile_secrets_payload(marker);
        {
            let prior = prior.clone();
            ops.fail_next_write(move |state| state == &prior, std::io::ErrorKind::PermissionDenied, &message);
        }
        assert_eq!(app.shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.current(), installed, "неудачный откат не меняет систему");

        let status = engine.status();
        let status_text = match &status {
            Status::Failed(message) => message.clone(),
            other => panic!("ожидался Status::Failed после ошибки отката: {other:?}"),
        };
        assert_redacted_all_profiles(&status_text, marker, "Status::Failed после ошибки отката");
        assert_no_all_profile_secrets(&format!("{status:?}"), "Debug Status::Failed");
        let failure = engine.recovery_failure().expect("ошибка восстановления должна сохраниться");
        assert_redacted_all_profiles(&failure, marker, "recovery_failure после ошибки отката");

        app.poll();
        let (notice, is_error, _) =
            app.notice.clone().expect("событие ошибки отката должно стать уведомлением");
        assert!(is_error);
        assert_redacted_all_profiles(&notice, marker, "уведомление об ошибке отката");
        assert_no_all_profile_secrets(&format!("{notice:?}"), "Debug уведомления");

        let log_lines = wait_for_marked_logs(logs, marker);
        let logs_text = marked_text(&log_lines);
        assert_redacted_all_profiles(&logs_text, marker, "журнал tracing после ошибки отката");
        let window_logs = sync_window_log(&mut app, &log_lines);
        assert_redacted_all_profiles(&window_logs, marker, "строки журнала окна после ошибки отката");

        let rendered = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(rendered.contains("Ошибка:"), "нет текста ошибки в статусе: {rendered}");
        assert!(rendered.contains("Системный прокси не восстановлен."), "{rendered}");
        assert!(rendered.contains("Повторить откат"), "{rendered}");
        assert_redacted_all_profiles(&rendered, marker, "верхняя панель со статусом и уведомлением");

        let copied = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_eq!(copied, notice, "копируется показанное редактированное уведомление");
        assert_redacted_all_profiles(&copied, marker, "копия уведомления об ошибке отката");

        let panel = rendered_text(&render_log_panel(&mut app, &ctx, Vec::new()));
        assert!(panel.contains(marker), "панель журнала не показывает ошибку: {panel}");
        assert_no_all_profile_secrets(&panel, "панель журнала после ошибки отката");
        assert!(journal_exists(dir.path()), "журнал изменений остаётся для повтора");
    }

    const DUP_USER: &str = "synthetic-78-dup-user";
    const DUP_PASS: &str = "synthetic-78-dup-password";

    fn basic_header(user: &str, pass: &str) -> String {
        bratsk_core::credential_redaction_secrets(Some(user), Some(pass))
            .into_iter()
            .find(|secret| secret.starts_with("Basic "))
            .expect("в секретах должен быть Basic-заголовок")
    }

    /// Интеграция #76 и #78: несохранённая копия профиля и затем сохранённый
    /// третий профиль не раскрывают свои логин, пароль, пару и Basic-токен в
    /// уведомлении, копии, журнале окна, Engine и экспортируемом файле журнала.
    #[test]
    fn duplicate_profile_and_unsaved_form_secrets_masked_in_notice_copy_log_and_export() {
        let rt = runtime();
        let dir = TempDir::new("dup-secrets-integration");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let settings = settings_with_active_and_second(Mode::LocalOnly);
        let mut app = build_app(engine.clone(), &dir, settings);
        assert!(app.duplicate_selected_profile(), "копия профиля должна открыться");
        let copy_basic = basic_header(DUP_USER, DUP_PASS);
        let copy_token = copy_basic.strip_prefix("Basic ").unwrap().to_string();
        let copy_pair = format!("{DUP_USER}:{DUP_PASS}");
        {
            let form = app.form.as_mut().expect("форма копии");
            assert_eq!(form.name, "профиль-78-активный (2)");
            assert_eq!(form.password, ACTIVE_PASS, "пароль исходника копируется");
            assert!(!form.show_password, "пароль копии должен быть скрыт");
            form.username = DUP_USER.into();
            form.password = DUP_PASS.into();
            let debug = format!("{form:?}");
            assert!(!debug.contains(DUP_PASS), "Debug формы раскрыл пароль копии: {debug}");
        }

        let assert_masked = |text: &str, place: &str| {
            for (name, secret) in [
                ("логин активного профиля", ACTIVE_USER),
                ("пароль активного профиля", ACTIVE_PASS),
                ("Basic-токен активного профиля", ACTIVE_BASIC),
                ("логин второго профиля", SECOND_USER),
                ("пароль второго профиля", SECOND_PASS),
                ("Basic-токен второго профиля", SECOND_BASIC),
                ("логин копии", DUP_USER),
                ("пароль копии", DUP_PASS),
                ("пара копии", copy_pair.as_str()),
                ("Basic-заголовок копии", copy_basic.as_str()),
                ("Basic-токен копии", copy_token.as_str()),
            ] {
                assert!(!text.contains(secret), "в {place} попал {name}: {text}");
            }
            for (name, pair) in [
                ("пара активного профиля", format!("{ACTIVE_USER}:{ACTIVE_PASS}")),
                ("пара второго профиля", format!("{SECOND_USER}:{SECOND_PASS}")),
            ] {
                assert!(!text.contains(&pair), "в {place} попала {name}: {text}");
            }
        };

        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let marker = "78-dup-unsaved-marker";
        let payload = format!(
            "{marker}: active={ACTIVE_USER}/{ACTIVE_PASS}/{ACTIVE_USER}:{ACTIVE_PASS}/\
             Basic {ACTIVE_BASIC}/{ACTIVE_BASIC}; second={SECOND_USER}/{SECOND_PASS}/\
             {SECOND_USER}:{SECOND_PASS}/Basic {SECOND_BASIC}/{SECOND_BASIC}; \
             copy={DUP_USER}/{DUP_PASS}/{copy_pair}/{copy_basic}/{copy_token}; end"
        );
        app.notify(payload.clone(), true);
        let (notice, is_error, _) = app.notice.clone().expect("уведомление должно быть показано");
        assert!(is_error);
        assert!(notice.contains(marker), "{notice}");
        assert!(notice.contains("***"), "{notice}");
        assert_masked(&notice, "уведомление с секретами копии");

        let top = rendered_text(&render_top_bar(&mut app, &ctx, Vec::new()));
        assert!(top.contains(marker), "{top}");
        assert_masked(&top, "верхняя панель с секретами копии");
        let copied = copied_text(click_top_bar(&mut app, &ctx, "Скопировать"));
        assert_eq!(copied, notice);
        assert_masked(&copied, "копия уведомления с секретами копии");
        let _ = click_top_bar(&mut app, &ctx, "Закрыть");
        assert!(app.notice.is_none(), "ошибка должна закрываться вручную");

        app.log.push(Level::ERROR, payload.clone());
        app.poll();
        let window_logs = app_log_lines(&app);
        assert!(window_logs.contains(marker), "{window_logs}");
        assert_masked(&window_logs, "журнал окна с секретами копии");
        let panel = rendered_text(&render_log_panel(&mut app, &ctx, Vec::new()));
        assert!(panel.contains(marker), "{panel}");
        assert_masked(&panel, "панель журнала с секретами копии");
        assert_masked(&engine.redact_text(&payload), "Engine::redact_text");

        let export_path = dir.path().join("logs").join("dup-unsaved.log");
        assert!(app.start_log_export_to(export_path.clone()), "экспорт должен быть принят");
        assert!(app.wait_log_export_idle(Duration::from_secs(5)), "экспорт не завершился");
        app.poll();
        let exported = std::fs::read_to_string(&export_path).expect("файл экспорта должен существовать");
        assert!(exported.contains(marker), "экспорт потерял строку с ошибкой: {exported}");
        assert!(exported.contains("***"), "экспорт должен маскировать секреты: {exported}");
        assert_masked(&exported, "файл экспорта с секретами копии");

        // После подтверждения копия становится третьим сохранённым профилем;
        // маскировка должна работать и без открытой формы.
        app.commit_form();
        assert!(app.form_error.is_none(), "ошибка сохранения копии: {:?}", app.form_error);
        assert!(app.flush_settings(), "сохранение копии не завершилось");
        assert_eq!(app.settings.profiles.len(), 3);
        assert_eq!(app.settings.profiles[2].name, "профиль-78-активный (2)");
        assert_eq!(app.settings.profiles[2].username.as_deref(), Some(DUP_USER));
        assert_eq!(app.settings.profiles[2].password.as_deref(), Some(DUP_PASS));
        app.selected = None;
        app.form = None;

        let saved_marker = "78-dup-saved-marker";
        let saved_payload = format!(
            "{saved_marker}: active={ACTIVE_USER}/{ACTIVE_PASS}/{ACTIVE_USER}:{ACTIVE_PASS}/\
             Basic {ACTIVE_BASIC}/{ACTIVE_BASIC}; second={SECOND_USER}/{SECOND_PASS}/\
             {SECOND_USER}:{SECOND_PASS}/Basic {SECOND_BASIC}/{SECOND_BASIC}; \
             copy={DUP_USER}/{DUP_PASS}/{copy_pair}/{copy_basic}/{copy_token}; end"
        );
        app.notify(saved_payload.clone(), true);
        let (notice, is_error, _) = app.notice.clone().expect("уведомление сохранённой копии");
        assert!(is_error);
        assert!(notice.contains(saved_marker), "{notice}");
        assert_masked(&notice, "уведомление после сохранения копии");
        assert_masked(&engine.redact_text(&saved_payload), "Engine после сохранения копии");
        app.log.push(Level::ERROR, saved_payload);
        app.poll();
        let saved_export = dir.path().join("logs").join("dup-saved.log");
        assert!(app.start_log_export_to(saved_export.clone()), "экспорт сохранённой копии");
        assert!(app.wait_log_export_idle(Duration::from_secs(5)), "экспорт сохранённой копии не завершился");
        app.poll();
        let exported_saved = std::fs::read_to_string(&saved_export).expect("файл экспорта сохранённой копии");
        assert!(exported_saved.contains(saved_marker), "{exported_saved}");
        assert_masked(&exported_saved, "файл экспорта сохранённой копии");
    }
}

#[cfg(test)]
mod profile_duplicate_ui_tests {
    //! #76: дублирование выбранного профиля без побочных эффектов до
    //! подтверждения и подстановка порта по умолчанию при смене типа, пока
    //! порт не изменён пользователем. Окно не создаётся: egui рисуется в
    //! память, секреты синтетические, хранилище подменное.

    use super::test_support::{make_engine, runtime, FakeOps, TempDir};
    use super::*;
    use bratsk_app::secrets::{profile_key, MemoryStore};
    use bratsk_core::ProxyProfile;
    use bratsk_platform::SystemProxyState;
    use std::io;
    use std::sync::Mutex;

    const SOURCE_SECRET: &str = "synthetic-76-source-secret";
    const OTHER_SECRET: &str = "synthetic-76-other-secret";

    #[derive(Default)]
    struct RecordingStore {
        inner: MemoryStore,
        ops: Mutex<Vec<String>>,
    }

    impl RecordingStore {
        fn clear_ops(&self) {
            self.ops.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }

        fn ops(&self) -> Vec<String> {
            self.ops.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        fn stored(&self, key: &str) -> Option<String> {
            SecretStore::get(&self.inner, key).unwrap()
        }

        fn record(&self, op: &str, key: &str) {
            self.ops.lock().unwrap_or_else(|e| e.into_inner()).push(format!("{op}:{key}"));
        }
    }

    impl SecretStore for RecordingStore {
        fn get(&self, key: &str) -> io::Result<Option<String>> {
            self.record("get", key);
            self.inner.get(key)
        }

        fn set(&self, key: &str, secret: &str) -> io::Result<()> {
            self.record("set", key);
            self.inner.set(key, secret)
        }

        fn delete(&self, key: &str) -> io::Result<()> {
            self.record("delete", key);
            self.inner.delete(key)
        }

        fn persistent(&self) -> bool {
            self.inner.persistent()
        }
    }

    fn profile(name: &str, kind: ProxyKind, host: &str, port: u16, password: Option<&str>) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind,
            host: host.into(),
            port,
            username: Some("ivan".into()),
            password: password.map(str::to_owned),
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        }
    }

    fn seed_app(
        rt: &tokio::runtime::Runtime,
        dir: &TempDir,
        profiles: Vec<ProxyProfile>,
        active: Option<&str>,
        store: &Arc<RecordingStore>,
    ) -> BratskApp {
        let path = dir.path().join("settings.toml");
        let settings = Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: Mode::LocalOnly,
            active_profile: active.map(str::to_owned),
            profiles,
            ..Settings::default()
        };
        settings.save(&path, store.as_ref(), &[]).unwrap();
        store.clear_ops();
        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        store.clear_ops();
        let secrets: Arc<dyn SecretStore> = store.clone();
        build_app(rt, dir, loaded, secrets)
    }

    fn build_app(
        rt: &tokio::runtime::Runtime,
        dir: &TempDir,
        settings: Settings,
        secrets: Arc<dyn SecretStore>,
    ) -> BratskApp {
        let engine = make_engine(rt, dir.path(), FakeOps::new(SystemProxyState::default()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n));
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings,
            settings_path: dir.path().join("settings.toml"),
            secrets,
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(64),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn render_profiles(
        app: &mut BratskApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 800.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.profiles_panel(ui));
        });
        output.textures_delta.clear();
        output
    }

    fn render_editor(app: &mut BratskApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 1200.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.editor(ui));
        output.textures_delta.clear();
        output
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_text(output: &egui::FullOutput) -> String {
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        texts.join("\n")
    }

    fn find_text_center(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::Shape, needle: &str, found: &mut Option<egui::Pos2>) {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == needle => {
                    *found = Some(text.visual_bounding_rect().center());
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, needle, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = None;
        for clipped in shapes {
            walk(&clipped.shape, needle, &mut found);
        }
        found
    }

    fn click_at(
        render: &mut impl FnMut(&mut BratskApp, &egui::Context, Vec<egui::Event>) -> egui::FullOutput,
        app: &mut BratskApp,
        ctx: &egui::Context,
        pos: egui::Pos2,
    ) {
        let pointer = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render(app, ctx, vec![egui::Event::PointerMoved(pos)]);
        let _ = render(app, ctx, vec![pointer(true)]);
        let _ = render(app, ctx, vec![pointer(false)]);
    }

    fn click_profiles_text(app: &mut BratskApp, ctx: &egui::Context, label: &str) {
        let output = render_profiles(app, ctx, Vec::new());
        let pos = find_text_center(&output.shapes, label).unwrap_or_else(|| {
            panic!("текст «{label}» не найден в панели профилей: {}", rendered_text(&output))
        });
        click_at(&mut render_profiles, app, ctx, pos);
    }

    fn click_editor_at(app: &mut BratskApp, ctx: &egui::Context, pos: egui::Pos2) {
        click_at(&mut render_editor, app, ctx, pos);
    }

    fn click_editor_text(app: &mut BratskApp, ctx: &egui::Context, label: &str) {
        let output = render_editor(app, ctx, Vec::new());
        let pos = find_text_center(&output.shapes, label)
            .unwrap_or_else(|| panic!("текст «{label}» не найден в редакторе: {}", rendered_text(&output)));
        click_editor_at(app, ctx, pos);
    }

    fn press_key(app: &mut BratskApp, ctx: &egui::Context, key: egui::Key) {
        for pressed in [true, false] {
            let _ = render_editor(
                app,
                ctx,
                vec![egui::Event::Key {
                    key,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
        }
    }

    #[test]
    fn duplicate_button_opens_hidden_password_copy_and_cancel_has_no_side_effects() {
        let rt = runtime();
        let dir = TempDir::new("dup-cancel");
        let store = Arc::new(RecordingStore::default());
        let original = profile("office", ProxyKind::Http, "10.0.0.5", 8080, Some(SOURCE_SECRET));
        let other = profile("home", ProxyKind::Socks5, "10.0.0.6", 1080, Some(OTHER_SECRET));
        let mut app = seed_app(&rt, &dir, vec![original, other], Some("office"), &store);
        let path = dir.path().join("settings.toml");
        let file_before = std::fs::read(&path).unwrap();
        let settings_before = app.settings.clone();
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        app.form_error = Some("старая ошибка формы".into());

        click_profiles_text(&mut app, &ctx, "Дублировать");

        let form_debug = {
            let form = app.form.as_ref().expect("дублирование должно открыть форму");
            assert_eq!(form.original_name, None, "копия должна быть новым профилем");
            assert_eq!(form.name, "office (2)");
            assert_eq!(form.kind, ProxyKind::Http);
            assert_eq!(form.host, "10.0.0.5");
            assert_eq!(form.port, "8080");
            assert!(form.port_manual, "нестандартный порт копии должен остаться ручным");
            assert_eq!(form.username, "ivan");
            assert_eq!(form.password, SOURCE_SECRET);
            assert!(!form.show_password, "пароль копии должен быть скрыт");
            format!("{form:?}")
        };
        assert!(!form_debug.contains(SOURCE_SECRET), "Debug формы раскрыл пароль: {form_debug}");
        assert_eq!(app.selected, None);
        assert!(app.form_error.is_none());
        assert!(app.form_dirty(), "несохранённая копия должна считаться изменением формы");
        assert_eq!(app.settings, settings_before);
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert!(app.existing_saver().is_none(), "дублирование не должно запускать сохранение");
        assert!(store.ops().is_empty(), "дублирование не должно обращаться к хранилищу: {:?}", store.ops());
        assert_eq!(store.stored(&profile_key("office (2)")), None);
        assert_eq!(store.stored(&profile_key("office")), Some(SOURCE_SECRET.to_string()));
        assert_eq!(store.stored(&profile_key("home")), Some(OTHER_SECRET.to_string()));
        assert!(app.removed.is_empty());

        let editor_text = rendered_text(&render_editor(&mut app, &ctx, Vec::new()));
        assert!(
            editor_text.contains("Новый профиль"),
            "копия должна открываться как новый профиль: {editor_text}"
        );
        assert!(editor_text.contains("office (2)"), "имя копии не показано: {editor_text}");
        assert!(editor_text.contains("8080"), "порт копии не показан: {editor_text}");
        assert!(!editor_text.contains(SOURCE_SECRET), "пароль показан в редакторе: {editor_text}");

        click_editor_text(&mut app, &ctx, "Отменить");
        assert!(app.form.is_none(), "отмена создания должна закрыть форму");
        assert!(!app.form_dirty());
        assert_eq!(app.settings, settings_before);
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert!(app.existing_saver().is_none(), "отмена не должна запускать сохранение");
        assert!(store.ops().is_empty(), "отмена не должна обращаться к хранилищу: {:?}", store.ops());
        assert_eq!(store.stored(&profile_key("office (2)")), None);
        assert_eq!(store.stored(&profile_key("office")), Some(SOURCE_SECRET.to_string()));
        assert_eq!(store.stored(&profile_key("home")), Some(OTHER_SECRET.to_string()));
    }

    #[test]
    fn duplicate_confirm_saves_copy_and_secret_under_unique_name() {
        let rt = runtime();
        let dir = TempDir::new("dup-save");
        let store = Arc::new(RecordingStore::default());
        let original = profile("office", ProxyKind::Http, "10.0.0.5", 3128, Some(SOURCE_SECRET));
        let other = profile("home", ProxyKind::Socks5, "10.0.0.6", 1080, Some(OTHER_SECRET));
        let mut app = seed_app(&rt, &dir, vec![original.clone(), other.clone()], Some("office"), &store);
        let path = dir.path().join("settings.toml");
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        click_profiles_text(&mut app, &ctx, "Дублировать");
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.name, "office (2)");
            assert_eq!(form.original_name, None);
            assert!(!form.port_manual, "стандартный порт исходника не считается ручным");
            assert_eq!(form.password, SOURCE_SECRET);
            assert!(!form.show_password);
        }
        click_editor_text(&mut app, &ctx, "Сохранить");

        assert!(app.form_error.is_none(), "ошибка сохранения копии: {:?}", app.form_error);
        assert_eq!(app.settings.profiles.len(), 3);
        assert_eq!(app.settings.profiles[0], original, "исходный профиль не должен меняться");
        assert_eq!(app.settings.profiles[1], other, "другой профиль не должен меняться");
        let saved = app.settings.profiles[2].clone();
        assert_eq!(saved.name, "office (2)");
        assert_eq!(saved.kind, original.kind);
        assert_eq!(saved.host, original.host);
        assert_eq!(saved.port, original.port);
        assert_eq!(saved.username, original.username);
        assert_eq!(saved.password.as_deref(), Some(SOURCE_SECRET));
        assert_eq!(saved.tls, original.tls);
        assert_eq!(saved.tls_split, original.tls_split);
        assert_eq!(app.settings.active_profile.as_deref(), Some("office"));
        assert_eq!(app.selected, Some(2));
        {
            let form = app.form.as_ref().expect("после сохранения форма должна показывать копию");
            assert_eq!(form.original_name.as_deref(), Some("office (2)"));
            assert_eq!(form.name, "office (2)");
            assert!(!form.show_password);
        }
        assert!(app.removed.is_empty(), "дублирование не должно помечать исходник удалённым");

        assert!(app.flush_settings(), "сохранение копии не завершилось");
        let source_key = profile_key("office");
        let copy_key = profile_key("office (2)");
        assert_eq!(store.stored(&source_key), Some(SOURCE_SECRET.to_string()));
        assert_eq!(store.stored(&profile_key("home")), Some(OTHER_SECRET.to_string()));
        assert_eq!(store.stored(&copy_key), Some(SOURCE_SECRET.to_string()));
        let ops = store.ops();
        assert!(ops.iter().any(|op| op == &format!("set:{copy_key}")), "секрет копии не записан: {ops:?}");
        assert!(
            !ops.iter().any(|op| op == &format!("set:{source_key}")),
            "секрет исходника не должен перезаписываться: {ops:?}"
        );
        assert!(
            !ops.iter().any(|op| op == &format!("delete:{source_key}")),
            "секрет исходника не должен удаляться: {ops:?}"
        );

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("name = \"office (2)\""), "копия не записана: {text}");
        assert!(text.contains("host = \"10.0.0.5\""), "{text}");
        assert!(!text.contains(SOURCE_SECRET), "пароль попал в settings.toml: {text}");
        assert!(!text.contains(OTHER_SECRET), "пароль попал в settings.toml: {text}");
        let reloaded = Settings::load(&path, store.as_ref()).unwrap();
        assert_eq!(reloaded.profiles.len(), 3);
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(SOURCE_SECRET));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OTHER_SECRET));
        assert_eq!(reloaded.profiles[2].name, "office (2)");
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(SOURCE_SECRET));
        let file_after_save = std::fs::read(&path).unwrap();
        store.clear_ops();

        // Дублирование уже скопированного профиля снова даёт уникальное имя
        // по той же схеме, что импорт конфликтующих имён.
        click_profiles_text(&mut app, &ctx, "Дублировать");
        {
            let form = app.form.as_ref().expect("второе дублирование должно открыть форму");
            assert_eq!(form.name, "office (2) (2)");
            assert_eq!(form.password, SOURCE_SECRET);
            assert!(!form.show_password);
        }
        assert_eq!(app.selected, None);
        assert_eq!(app.settings.profiles.len(), 3);
        assert_eq!(std::fs::read(&path).unwrap(), file_after_save);
        assert!(store.ops().is_empty(), "открытие копии не должно трогать хранилище: {:?}", store.ops());
        click_editor_text(&mut app, &ctx, "Отменить");
        assert!(app.form.is_none());
        assert_eq!(app.settings.profiles.len(), 3);
        assert_eq!(std::fs::read(&path).unwrap(), file_after_save);
        assert!(store.ops().is_empty());
        assert_eq!(store.stored(&profile_key("office (2) (2)")), None);

        // Повторное дублирование исходного профиля занимает следующий
        // свободный суффикс; отмена снова не оставляет следов.
        app.selected = Some(0);
        click_profiles_text(&mut app, &ctx, "Дублировать");
        assert_eq!(app.form.as_ref().expect("копия исходника должна открыться").name, "office (3)");
        click_editor_text(&mut app, &ctx, "Отменить");
        assert!(app.form.is_none());
        assert_eq!(app.settings.profiles.len(), 3);
        assert_eq!(std::fs::read(&path).unwrap(), file_after_save);
        assert!(store.ops().is_empty());
        assert_eq!(store.stored(&profile_key("office (3)")), None);
    }

    #[test]
    fn duplicate_requires_valid_selection_and_rejects_name_conflict_on_save() {
        let rt = runtime();
        let dir = TempDir::new("dup-boundaries");
        let store = Arc::new(RecordingStore::default());
        let original = profile("office", ProxyKind::Http, "10.0.0.5", 3128, Some(SOURCE_SECRET));
        let mut app = seed_app(&rt, &dir, vec![original], Some("office"), &store);
        let path = dir.path().join("settings.toml");
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let settings_before = app.settings.clone();
        let file_before = std::fs::read(&path).unwrap();

        // Без выбранного профиля дублирование недоступно.
        app.selected = None;
        app.form = None;
        assert!(!app.duplicate_selected_profile(), "без выбора дублирование должно быть отклонено");
        assert!(app.form.is_none());
        click_profiles_text(&mut app, &ctx, "Дублировать");
        assert!(app.form.is_none(), "клик по недоступной кнопке не должен открывать форму");
        assert_eq!(app.settings, settings_before);

        // Устаревший индекс выбранного профиля не должен паниковать или менять черновик.
        let mut draft = ProfileForm::new_profile(&app.settings.profiles);
        draft.host = "draft.invalid".into();
        app.selected = Some(5);
        app.form = Some(draft.clone());
        assert!(!app.duplicate_selected_profile());
        assert_eq!(app.form.as_ref(), Some(&draft), "некорректный выбор не должен менять черновик");
        assert_eq!(app.selected, Some(5));
        app.selected = None;
        app.form = None;

        // Конфликт имени при сохранении копии отклоняется без записи файла и секрета.
        app.selected = Some(0);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        assert!(app.duplicate_selected_profile());
        app.form.as_mut().unwrap().name = "office".into();
        click_editor_text(&mut app, &ctx, "Сохранить");
        let err = app.form_error.clone().expect("конфликт имени должен показываться");
        assert!(err.contains("уже существует"), "нет понятной ошибки конфликта: {err}");
        assert_eq!(app.settings, settings_before);
        assert_eq!(app.settings.profiles.len(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert!(app.existing_saver().is_none(), "отказ сохранения не должен запускать запись");
        assert!(store.ops().is_empty(), "отказ не должен обращаться к хранилищу: {:?}", store.ops());
        let text = rendered_text(&render_editor(&mut app, &ctx, Vec::new()));
        assert!(text.contains(&err), "ошибка не показана в редакторе: {text}");
        assert!(!text.contains(SOURCE_SECRET), "пароль раскрыт в редакторе: {text}");
    }

    #[test]
    fn editor_type_switch_substitutes_default_port_until_manual_edit() {
        let rt = runtime();
        let dir = TempDir::new("port-radio");
        let store = Arc::new(RecordingStore::default());
        let original = profile("office", ProxyKind::Http, "10.0.0.5", 3128, None);
        let mut app = seed_app(&rt, &dir, vec![original], Some("office"), &store);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let _ = render_editor(&mut app, &ctx, Vec::new());

        click_editor_text(&mut app, &ctx, "SOCKS5 (Dante, ssh -D)");
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.kind, ProxyKind::Socks5);
            assert_eq!(form.port, "1080");
            assert!(!form.port_manual);
        }

        click_editor_text(&mut app, &ctx, "HTTP (Squid, 3proxy)");
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.kind, ProxyKind::Http);
            assert_eq!(form.port, "3128");
            assert!(!form.port_manual);
        }

        // Ручной ввод в поле порта сохраняется при последующей смене типа.
        let output = render_editor(&mut app, &ctx, Vec::new());
        let port_pos = find_text_center(&output.shapes, "3128")
            .unwrap_or_else(|| panic!("поле порта не найдено: {}", rendered_text(&output)));
        click_editor_at(&mut app, &ctx, port_pos);
        press_key(&mut app, &ctx, egui::Key::End);
        let _ = render_editor(&mut app, &ctx, vec![egui::Event::Text("8".into())]);
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.port, "31288");
            assert!(form.port_manual);
        }

        click_editor_text(&mut app, &ctx, "SOCKS5 (Dante, ssh -D)");
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.kind, ProxyKind::Socks5);
            assert_eq!(form.port, "31288", "ручной порт нельзя подменять при смене типа");
            assert!(form.port_manual);
        }

        click_editor_text(&mut app, &ctx, "Сохранить");
        assert!(app.form_error.is_none(), "ошибка сохранения: {:?}", app.form_error);
        assert!(app.flush_settings());
        assert_eq!(app.settings.profiles[0].kind, ProxyKind::Socks5);
        assert_eq!(app.settings.profiles[0].port, 31288);
    }

    #[test]
    fn editor_default_port_switch_is_saved_with_new_kind_and_keeps_secret() {
        let rt = runtime();
        let dir = TempDir::new("port-save");
        let store = Arc::new(RecordingStore::default());
        let original = profile("office", ProxyKind::Http, "10.0.0.5", 3128, Some(SOURCE_SECRET));
        let mut app = seed_app(&rt, &dir, vec![original], Some("office"), &store);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        click_editor_text(&mut app, &ctx, "SOCKS5 (Dante, ssh -D)");
        assert_eq!(app.form.as_ref().unwrap().port, "1080");
        click_editor_text(&mut app, &ctx, "Сохранить");
        assert!(app.form_error.is_none(), "ошибка формы: {:?}", app.form_error);
        assert!(app.flush_settings(), "настройки не сохранились");

        assert_eq!(app.settings.profiles[0].kind, ProxyKind::Socks5);
        assert_eq!(app.settings.profiles[0].port, 1080);
        assert_eq!(app.settings.profiles[0].name, "office");
        assert_eq!(app.settings.profiles[0].password.as_deref(), Some(SOURCE_SECRET));
        let reloaded = Settings::load(&dir.path().join("settings.toml"), store.as_ref()).unwrap();
        assert_eq!(reloaded.profiles[0].kind, ProxyKind::Socks5);
        assert_eq!(reloaded.profiles[0].port, 1080);
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(SOURCE_SECRET));
        let text = rendered_text(&render_editor(&mut app, &ctx, Vec::new()));
        assert!(!text.contains(SOURCE_SECRET), "пароль в редакторе: {text}");
    }

    #[test]
    fn editor_port_roundtrip_to_default_clears_dirty_state_but_keeps_manual_flag() {
        let rt = runtime();
        let dir = TempDir::new("port-dirty-roundtrip");
        let store = Arc::new(RecordingStore::default());
        let original = profile("office", ProxyKind::Http, "10.0.0.5", 3128, Some(SOURCE_SECRET));
        let mut app = seed_app(&rt, &dir, vec![original], Some("office"), &store);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        assert!(!app.form_dirty(), "исходная форма должна быть чистой");

        let output = render_editor(&mut app, &ctx, Vec::new());
        let port_pos = find_text_center(&output.shapes, "3128")
            .unwrap_or_else(|| panic!("поле порта не найдено: {}", rendered_text(&output)));
        click_editor_at(&mut app, &ctx, port_pos);
        press_key(&mut app, &ctx, egui::Key::End);
        let _ = render_editor(&mut app, &ctx, vec![egui::Event::Text("8".into())]);
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.port, "31288");
            assert!(form.port_manual);
        }
        assert!(app.form_dirty(), "изменённый порт должен считаться изменением формы");

        press_key(&mut app, &ctx, egui::Key::Backspace);
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.port, "3128");
            assert!(form.port_manual, "возврат значения не сбрасывает признак ручного ввода");
        }
        assert!(!app.form_dirty(), "возврат порта к значению по умолчанию не должен оставлять форму грязной");

        // Ручной ввод по-прежнему защищает порт от подмены при смене типа.
        click_editor_text(&mut app, &ctx, "SOCKS5 (Dante, ssh -D)");
        {
            let form = app.form.as_ref().unwrap();
            assert_eq!(form.kind, ProxyKind::Socks5);
            assert_eq!(form.port, "3128", "порт, изменённый вручную, нельзя подменять");
            assert!(form.port_manual);
        }
        assert!(app.form_dirty(), "смена типа должна делать форму грязной");

        click_editor_text(&mut app, &ctx, "Отменить");
        assert!(!app.form_dirty(), "отмена должна возвращать чистое состояние");
        let form = app.form.as_ref().unwrap();
        assert_eq!(form.kind, ProxyKind::Http);
        assert_eq!(form.port, "3128");
        assert!(!form.port_manual);
    }

    #[test]
    fn duplicate_warns_only_when_discarding_dirty_form() {
        let rt = runtime();
        let dir = TempDir::new("dup-dirty-notice");
        let store = Arc::new(RecordingStore::default());
        let original = profile("office", ProxyKind::Http, "10.0.0.5", 3128, Some(SOURCE_SECRET));
        let mut app = seed_app(&rt, &dir, vec![original], Some("office"), &store);
        let path = dir.path().join("settings.toml");
        let file_before = std::fs::read(&path).unwrap();
        let settings_before = app.settings.clone();
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        app.notice = None;

        // Ручной ввод с возвратом порта к 3128 не делает форму грязной —
        // дублирование не должно предупреждать о потере изменений.
        {
            let form = app.form.as_mut().unwrap();
            form.port = "8080".into();
            form.mark_port_edited();
            form.port = "3128".into();
            assert!(form.port_manual);
        }
        assert!(!app.form_dirty());
        click_profiles_text(&mut app, &ctx, "Дублировать");
        assert!(app.notice.is_none(), "чистая форма не должна давать предупреждение: {:?}", app.notice);
        assert_eq!(app.form.as_ref().unwrap().name, "office (2)");
        assert_eq!(app.settings, settings_before);
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert!(store.ops().is_empty());

        // Грязный черновик: предупреждение не ошибка, копия открывается из
        // сохранённого исходника, черновик отбрасывается без записи.
        app.selected = Some(0);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[0]));
        app.form.as_mut().unwrap().host = "draft.invalid".into();
        app.form_error = Some("старая ошибка формы".into());
        app.notice = None;
        assert!(app.form_dirty());
        click_profiles_text(&mut app, &ctx, "Дублировать");
        let (message, is_error, _) =
            app.notice.clone().expect("отмена грязного черновика должна быть сообщена");
        assert_eq!(message, "Несохранённые изменения профиля отменены");
        assert!(!is_error, "предупреждение не должно выглядеть ошибкой");
        assert!(app.form_error.is_none());
        let form = app.form.as_ref().expect("дубликат должен открыться");
        assert_eq!(form.name, "office (2)");
        assert_eq!(form.host, "10.0.0.5", "черновик должен быть заменён копией исходника");
        assert_eq!(form.password, SOURCE_SECRET);
        assert!(!form.show_password, "пароль копии должен быть скрыт");
        assert_eq!(app.selected, None);
        assert_eq!(app.settings, settings_before);
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert!(store.ops().is_empty(), "предупреждение не должно трогать хранилище: {:?}", store.ops());
    }

    #[test]
    fn duplicate_password_edits_are_saved_under_final_name_without_touching_source() {
        const COPY_SECRET: &str = "synthetic-76-copy-secret";
        let rt = runtime();
        let dir = TempDir::new("dup-secret-edits");
        let store = Arc::new(RecordingStore::default());
        let original = profile("office", ProxyKind::Http, "10.0.0.5", 3128, Some(SOURCE_SECRET));
        let mut app = seed_app(&rt, &dir, vec![original.clone()], Some("office"), &store);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        click_profiles_text(&mut app, &ctx, "Дублировать");
        {
            let form = app.form.as_mut().expect("копия должна открыться");
            form.name = "office-copy".into();
            form.password = COPY_SECRET.into();
        }
        click_editor_text(&mut app, &ctx, "Сохранить");
        assert!(app.form_error.is_none(), "ошибка сохранения копии: {:?}", app.form_error);
        assert!(app.flush_settings(), "сохранение копии не завершилось");

        assert_eq!(app.settings.profiles.len(), 2);
        assert_eq!(app.settings.profiles[0], original, "исходный профиль не должен меняться");
        assert_eq!(app.settings.profiles[1].name, "office-copy");
        assert_eq!(app.settings.profiles[1].password.as_deref(), Some(COPY_SECRET));
        assert_eq!(store.stored(&profile_key("office")), Some(SOURCE_SECRET.to_string()));
        assert_eq!(store.stored(&profile_key("office-copy")), Some(COPY_SECRET.to_string()));
        assert_eq!(store.stored(&profile_key("office (2)")), None);
        let ops = store.ops();
        assert!(ops.iter().any(|op| op == &format!("set:{}", profile_key("office-copy"))), "{ops:?}");
        assert!(
            !ops.iter().any(|op| op == &format!("set:{}", profile_key("office"))),
            "секрет исходника не должен перезаписываться: {ops:?}"
        );
        let text = std::fs::read_to_string(dir.path().join("settings.toml")).unwrap();
        assert!(!text.contains(SOURCE_SECRET), "исходный пароль попал в файл: {text}");
        assert!(!text.contains(COPY_SECRET), "пароль копии попал в файл: {text}");
        store.clear_ops();

        // Очистка пароля в следующей копии не удаляет секреты исходника и
        // предыдущей копии и не записывает пустой секрет.
        click_profiles_text(&mut app, &ctx, "Дублировать");
        {
            let form = app.form.as_mut().expect("вторая копия должна открыться");
            assert_eq!(form.name, "office-copy (2)");
            assert_eq!(form.password, COPY_SECRET);
            form.password.clear();
        }
        click_editor_text(&mut app, &ctx, "Сохранить");
        assert!(app.form_error.is_none(), "ошибка сохранения второй копии: {:?}", app.form_error);
        assert!(app.flush_settings(), "сохранение второй копии не завершилось");
        assert_eq!(app.settings.profiles.len(), 3);
        assert_eq!(app.settings.profiles[2].name, "office-copy (2)");
        assert_eq!(app.settings.profiles[2].password, None);
        assert_eq!(store.stored(&profile_key("office")), Some(SOURCE_SECRET.to_string()));
        assert_eq!(store.stored(&profile_key("office-copy")), Some(COPY_SECRET.to_string()));
        assert_eq!(store.stored(&profile_key("office-copy (2)")), None);
        let ops = store.ops();
        assert!(
            !ops.iter().any(|op| op == &format!("delete:{}", profile_key("office"))),
            "секрет исходника не должен удаляться: {ops:?}"
        );
        assert!(
            !ops.iter().any(|op| op == &format!("delete:{}", profile_key("office-copy"))),
            "секрет копии не должен удаляться: {ops:?}"
        );
        assert!(
            !ops.iter().any(|op| op == &format!("set:{}", profile_key("office-copy (2)"))),
            "пустой пароль не должен записываться в хранилище: {ops:?}"
        );
        let reloaded = Settings::load(&dir.path().join("settings.toml"), store.as_ref()).unwrap();
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(SOURCE_SECRET));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(COPY_SECRET));
        assert_eq!(reloaded.profiles[2].password, None);
    }
}

#[cfg(test)]
mod log_export_tests {
    //! #64: экспорт журнала выполняется вне UI-потока, результат и ошибки
    //! видны в интерфейсе и журнале, медленный диск не блокирует кадры, а
    //! завершение приложения ограничено по времени.

    use super::test_support::{make_engine, prior_proxy, runtime, FakeOps, TempDir};
    use super::*;
    use bratsk_app::secrets::MemoryStore;
    use tracing_subscriber::prelude::*;

    fn app_fixture(capacity: usize) -> (tokio::runtime::Runtime, TempDir, BratskApp) {
        let rt = runtime();
        let dir = TempDir::new("log-export");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(ShutdownController::new(engine.clone()));
        let app = BratskApp {
            engine,
            shutdown,
            close_sent: false,
            settings: Settings::default(),
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(MemoryStore::default()),
            removed: Vec::new(),
            selected: None,
            form: None,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(capacity),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        };
        (rt, dir, app)
    }

    fn capture_logs<R>(f: impl FnOnce() -> R) -> (R, Vec<LogLine>) {
        let buffer = LogBuffer::new(256);
        let subscriber = tracing_subscriber::registry().with(buffer.layer());
        let result = tracing::subscriber::with_default(subscriber, f);
        (result, buffer.since(0))
    }

    fn expected_export(lines: &[LogLine]) -> String {
        let mut text = String::new();
        for line in lines {
            text.push_str(&line.to_string());
            text.push('\n');
        }
        text
    }

    fn wait_export_idle(app: &BratskApp, context: &str) {
        assert!(
            app.wait_log_export_idle(Duration::from_secs(5)),
            "{context}: фоновая запись журнала не завершилась"
        );
    }

    #[cfg(unix)]
    fn wait_export_running(app: &BratskApp, context: &str) {
        let exporter = app.existing_log_exporter().expect("фоновый экспортёр должен существовать");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if exporter.shared.lock().running {
                return;
            }
            assert!(Instant::now() < deadline, "{context}: фоновая запись журнала не началась");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(unix)]
    fn render_log_panel(
        app: &mut BratskApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 700.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.log_panel(ui));
        });
        output.textures_delta.clear();
        output
    }

    #[cfg(unix)]
    fn collect_shape_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.job.text.clone()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_shape_text(shape, out);
                }
            }
            _ => {}
        }
    }

    #[cfg(unix)]
    fn rendered_text(output: &egui::FullOutput) -> String {
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            collect_shape_text(&clipped.shape, &mut texts);
        }
        texts.join("\n")
    }

    #[test]
    fn export_writes_full_snapshot_in_background_and_reports_success_once() {
        let (_rt, dir, mut app) = app_fixture(64);
        for (level, message) in [
            (Level::ERROR, "Сбой сети Alpha"),
            (Level::WARN, "Предупреждение beta"),
            (Level::INFO, "Обычное сообщение Gamma"),
            (Level::DEBUG, "Отладка delta"),
            (Level::TRACE, "Трасса epsilon"),
        ] {
            app.log.push(level, message.to_owned());
        }
        app.poll();
        assert_eq!(app.log_lines.len(), 5);
        let expected = expected_export(&app.log_lines);
        // Фильтр и поиск относятся к отображению и не должны обрезать экспорт.
        app.log_filter = LogFilter::Errors;
        app.log_search = "нет-совпадений".into();

        let path = dir.path().join("logs").join("nested").join("bratsk-test.log");
        let started = Instant::now();
        assert!(app.start_log_export_to(path.clone()), "задание экспорта должно быть принято");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "постановка экспорта в очередь не должна ждать запись на диск: {:?}",
            started.elapsed()
        );
        wait_export_idle(&app, "успешный экспорт");
        let (_, logs) = capture_logs(|| app.poll());
        let text = std::fs::read_to_string(&path).expect("файл экспорта должен быть создан");
        assert_eq!(text, expected, "экспорт должен содержать все строки окна журнала без фильтра");
        assert!(text.ends_with('\n'), "каждая строка экспорта завершается переводом строки");
        let (message, is_error, _) = app.notice.clone().expect("успех экспорта должен быть показан");
        assert!(!is_error, "успешный экспорт не должен показываться как ошибка: {message}");
        assert!(message.contains("Журнал сохранён"), "{message}");
        assert!(message.contains(&path.display().to_string()), "{message}");
        assert!(
            logs.iter().any(|line| line.level == Level::INFO && line.message.contains("журнал сохранён")),
            "успешный экспорт должен попасть в журнал: {logs:?}"
        );
        assert!(logs.iter().all(|line| line.level != Level::ERROR), "{logs:?}");
        assert!(!app.log_export_busy(), "после успешного экспорта очередь должна быть свободна");
        assert!(app.flush_log_export(), "завершённый экспорт не должен давать таймаут");

        // Результат показывается один раз, а не повторяется каждым poll().
        app.notice = None;
        app.poll();
        assert!(app.notice.is_none(), "повторный poll не должен заново показывать результат");

        // Пустой журнал — допустимая граница: создаётся пустой файл.
        app.log.clear();
        app.log_lines.clear();
        let empty_path = dir.path().join("empty.log");
        assert!(app.start_log_export_to(empty_path.clone()));
        wait_export_idle(&app, "пустой журнал");
        app.poll();
        assert_eq!(std::fs::read_to_string(&empty_path).unwrap(), "");
        let (message, is_error, _) = app.notice.clone().expect("успех пустого экспорта должен быть виден");
        assert!(!is_error, "{message}");
        assert!(message.contains("Журнал сохранён"), "{message}");
    }

    #[test]
    fn write_errors_are_reported_and_do_not_block_retry() {
        let (_rt, dir, mut app) = app_fixture(64);
        app.log.push(Level::INFO, "строка для экспорта".into());
        app.poll();
        let expected = expected_export(&app.log_lines);

        // Ошибка создания каталога: родительский путь является обычным файлом.
        let regular_file = dir.path().join("not-a-directory");
        std::fs::write(&regular_file, "содержимое").unwrap();
        let bad_parent_path = regular_file.join("export.log");
        assert!(app.start_log_export_to(bad_parent_path));
        wait_export_idle(&app, "ошибка создания каталога");
        let (_, logs) = capture_logs(|| app.poll());
        let (message, is_error, _) = app.notice.clone().expect("ошибка записи должна быть видна");
        assert!(is_error, "ошибка записи должна помечаться как ошибка: {message}");
        assert!(message.starts_with("Не удалось сохранить журнал:"), "{message}");
        assert!(logs.iter().any(|line| line.level == Level::ERROR), "{logs:?}");
        assert!(
            logs.iter().all(|line| !line.message.contains("журнал сохранён")),
            "при ошибке не должно быть сообщения об успехе: {logs:?}"
        );
        assert_eq!(std::fs::read_to_string(&regular_file).unwrap(), "содержимое");

        // Ошибка записи после успешного создания/проверки каталога: цель — каталог.
        let target_dir = dir.path().join("target-is-directory");
        std::fs::create_dir_all(&target_dir).unwrap();
        app.notice = None;
        assert!(app.start_log_export_to(target_dir.clone()));
        wait_export_idle(&app, "ошибка записи в каталог");
        let (_, logs) = capture_logs(|| app.poll());
        let (message, is_error, _) = app.notice.clone().expect("ошибка записи должна быть видна");
        assert!(is_error, "ошибка записи должна помечаться как ошибка: {message}");
        assert!(message.starts_with("Не удалось сохранить журнал:"), "{message}");
        assert!(logs.iter().any(|line| line.level == Level::ERROR), "{logs:?}");
        assert!(target_dir.is_dir(), "каталог не должен пострадать от ошибочной записи");

        // После устранения причины следующий экспорт сохраняется и показывает успех.
        app.notice = None;
        let good = dir.path().join("logs").join("retry.log");
        assert!(app.start_log_export_to(good.clone()));
        wait_export_idle(&app, "повторный экспорт");
        let (_, logs) = capture_logs(|| app.poll());
        assert_eq!(std::fs::read_to_string(&good).unwrap(), expected);
        let (message, is_error, _) = app.notice.clone().expect("успех повтора должен быть виден");
        assert!(!is_error, "{message}");
        assert!(message.contains("Журнал сохранён"), "{message}");
        assert!(
            logs.iter().any(|line| line.level == Level::INFO && line.message.contains("журнал сохранён")),
            "{logs:?}"
        );
        assert!(logs.iter().all(|line| line.level != Level::ERROR), "{logs:?}");
    }

    #[test]
    fn export_after_close_request_is_rejected_without_creating_worker_or_file() {
        let (_rt, dir, mut app) = app_fixture(16);
        app.log.push(Level::INFO, "не должен записаться".into());
        app.poll();
        app.shutdown.request_close();
        let path = dir.path().join("logs").join("closed.log");
        assert!(
            !app.start_log_export_to(path.clone()),
            "после запроса закрытия экспорт должен быть отклонён"
        );
        let (message, is_error, _) = app.notice.clone().expect("отказ должен быть показан");
        assert!(is_error, "{message}");
        assert!(message.contains("завершает работу"), "{message}");
        assert!(message.contains("отменено"), "{message}");
        assert!(app.existing_log_exporter().is_none(), "фоновый поток не должен создаваться");
        assert!(!app.log_export_busy());
        assert!(!path.exists());
    }

    #[cfg(unix)]
    fn create_fifo(path: &Path) {
        let status =
            std::process::Command::new("mkfifo").arg(path).status().expect("не удалось запустить mkfifo");
        assert!(status.success(), "mkfifo завершился с ошибкой: {status}");
    }

    #[cfg(unix)]
    struct DelayedFifoReader {
        release: std::sync::mpsc::Sender<()>,
        handle: std::thread::JoinHandle<String>,
    }

    #[cfg(unix)]
    impl DelayedFifoReader {
        fn new(path: PathBuf, fallback: Duration) -> Self {
            let (release, wait) = std::sync::mpsc::channel();
            let handle = std::thread::spawn(move || {
                let _ = wait.recv_timeout(fallback);
                let mut file = std::fs::File::open(&path).expect("не удалось открыть FIFO для чтения");
                let mut content = String::new();
                use std::io::Read as _;
                file.read_to_string(&mut content).expect("не удалось прочитать FIFO");
                content
            });
            Self { release, handle }
        }

        fn release(self) -> String {
            let _ = self.release.send(());
            self.handle.join().expect("поток чтения FIFO завершился с паникой")
        }
    }

    #[test]
    fn export_of_full_five_thousand_line_window_is_complete() {
        let (_rt, dir, mut app) = app_fixture(5000);
        for i in 1..=5000u64 {
            let level = match i % 4 {
                0 => Level::ERROR,
                1 => Level::WARN,
                2 => Level::INFO,
                _ => Level::DEBUG,
            };
            app.log.push(level, format!("строка журнала {i}"));
        }
        app.poll();
        assert_eq!(app.log_lines.len(), 5000, "окно журнала должно вмещать 5000 строк");
        let expected = expected_export(&app.log_lines);
        assert!(expected.lines().count() == 5000, "экспорт должен содержать все 5000 строк");

        let path = dir.path().join("logs").join("full-window.log");
        assert!(app.start_log_export_to(path.clone()));
        wait_export_idle(&app, "экспорт полного окна");
        app.poll();
        let text = std::fs::read_to_string(&path).expect("файл полного экспорта должен быть создан");
        assert_eq!(text, expected, "все 5000 строк должны записаться без потерь и изменений");
        let (message, is_error, _) = app.notice.clone().expect("успех полного экспорта должен быть виден");
        assert!(!is_error, "{message}");
        assert!(message.contains("Журнал сохранён"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn slow_disk_does_not_block_ui_and_shows_export_progress() {
        let (_rt, dir, mut app) = app_fixture(64);
        app.log.push(Level::INFO, "строка медленного экспорта".into());
        app.poll();
        let expected = expected_export(&app.log_lines);
        let fifo = dir.path().join("slow-export.fifo");
        create_fifo(&fifo);
        let reader = DelayedFifoReader::new(fifo.clone(), Duration::from_secs(5));

        let started = Instant::now();
        assert!(app.start_log_export_to(fifo.clone()), "задание должно быть принято");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "постановка экспорта не должна ждать открытия медленного файла: {:?}",
            started.elapsed()
        );
        assert!(app.log_export_busy(), "пока файл заблокирован, экспорт должен считаться активным");
        assert!(app.notice.is_none(), "до завершения результат показывать рано: {:?}", app.notice);

        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let frame_started = Instant::now();
        let output = render_log_panel(&mut app, &ctx, Vec::new());
        assert!(
            frame_started.elapsed() < Duration::from_millis(500),
            "кадр интерфейса во время медленной записи не должен блокироваться: {:?}",
            frame_started.elapsed()
        );
        let text = rendered_text(&output);
        assert!(text.contains("Сохранение журнала…"), "прогресс экспорта не показан: {text}");
        assert!(text.contains("строка медленного экспорта"), "журнал должен остаться доступен: {text}");
        assert!(app.notice.is_none(), "во время записи не должно быть ложного результата: {:?}", app.notice);

        // Очистка и новые строки во время медленной записи не меняют снимок экспорта.
        app.log.clear();
        app.log_lines.clear();
        app.log.push(Level::INFO, "новая строка после старта экспорта".into());
        app.poll();
        assert_eq!(app.log_lines.len(), 1);

        let content = reader.release();
        assert_eq!(content, expected, "FIFO должен получить полный снимок журнала на момент запуска");
        wait_export_idle(&app, "после освобождения медленного файла");
        let (_, logs) = capture_logs(|| app.poll());
        let (message, is_error, _) = app.notice.clone().expect("успешный экспорт должен быть показан");
        assert!(!is_error, "{message}");
        assert!(message.contains("Журнал сохранён"), "{message}");
        assert!(
            logs.iter().any(|line| line.level == Level::INFO && line.message.contains("журнал сохранён")),
            "{logs:?}"
        );
        assert!(logs.iter().all(|line| line.level != Level::ERROR), "{logs:?}");
    }

    #[cfg(unix)]
    #[test]
    fn repeated_export_requests_keep_only_latest_pending() {
        let (_rt, dir, mut app) = app_fixture(32);
        app.log.push(Level::INFO, "очередь экспорта".into());
        app.poll();
        let first_expected = expected_export(&app.log_lines);
        let fifo = dir.path().join("queue-export.fifo");
        create_fifo(&fifo);
        let reader = DelayedFifoReader::new(fifo.clone(), Duration::from_secs(5));

        assert!(app.start_log_export_to(fifo.clone()));
        wait_export_running(&app, "первое задание экспорта");
        let mut queued = Vec::new();
        for i in 0..5 {
            let path = dir.path().join(format!("queued-{i}.log"));
            assert!(app.start_log_export_to(path.clone()), "задание {i} должно быть принято");
            queued.push(path);
        }

        let content = reader.release();
        assert_eq!(content, first_expected, "активное задание должно завершиться своим снимком");
        wait_export_idle(&app, "очередь экспорта");
        let last = queued.last().unwrap();
        assert!(last.exists(), "последнее ожидающее задание должно выполниться: {}", last.display());
        for (i, path) in queued.iter().enumerate().take(queued.len() - 1) {
            assert!(!path.exists(), "промежуточное задание {i} не должно выполняться: {}", path.display());
        }
        app.poll();
        let (message, is_error, _) = app.notice.clone().expect("результат последнего экспорта виден");
        assert!(!is_error, "{message}");
        assert!(message.contains(&last.display().to_string()), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn exit_during_blocked_export_is_bounded_and_reports_timeout() {
        let (_rt, dir, mut app) = app_fixture(64);
        app.log.push(Level::INFO, "экспорт при завершении".into());
        app.poll();
        let expected = expected_export(&app.log_lines);
        let fifo = dir.path().join("exit-export.fifo");
        create_fifo(&fifo);
        let reader = DelayedFifoReader::new(fifo.clone(), Duration::from_secs(6));
        assert!(app.start_log_export_to(fifo.clone()));
        wait_export_running(&app, "экспорт перед завершением");
        assert!(app.log_export_busy());

        let started = Instant::now();
        let (_, logs) = capture_logs(|| eframe::App::on_exit(&mut app, None));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= LOG_EXPORT_FLUSH_TIMEOUT.saturating_sub(Duration::from_millis(50)),
            "выход должен дать экспорту доступный бюджет: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "выход не должен зависать на медленном экспорте: {elapsed:?}"
        );
        let (message, is_error, _) = app.notice.clone().expect("таймаут экспорта должен быть показан");
        assert!(is_error, "{message}");
        assert!(message.contains("Не удалось сохранить журнал"), "{message}");
        assert!(message.contains("превышено время ожидания"), "{message}");
        assert!(
            logs.iter().any(|line| line.level == Level::ERROR
                && line.message.contains("превышено время ожидания сохранения журнала")),
            "таймаут экспорта должен попасть в журнал: {logs:?}"
        );
        assert!(app.log_export_busy(), "незавершённая запись должна оставаться активной после таймаута");

        // Даже после удаления окна уже начатая запись завершается, когда диск освободился.
        drop(app);
        let content = reader.release();
        assert_eq!(content, expected, "начатый экспорт должен полностью записаться после освобождения");
    }

    /// Интеграция #64 и #78: снимок журнала очищается от секретов всех
    /// сохранённых профилей и несохранённой формы прямо при постановке в
    /// очередь, даже если строки попали в буфер окна без предварительной
    /// очистки. В файле остаётся маркер ошибки и маскировка, а не учётные данные.
    #[test]
    fn export_redacts_all_profiles_and_form_secrets_in_snapshot() {
        let (_rt, dir, mut app) = app_fixture(64);
        const ACTIVE_USER: &str = "synthetic-107-export-active-user";
        const ACTIVE_PASS: &str = "synthetic-107-export-active-pass";
        const SECOND_USER: &str = "synthetic-107-export-second-user";
        const SECOND_PASS: &str = "synthetic-107-export-second-pass";
        const FORM_USER: &str = "synthetic-107-export-form-user";
        const FORM_PASS: &str = "synthetic-107-export-form-pass";

        let profile = |name: &str, user: &str, pass: &str| ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: 3128,
            username: Some(user.into()),
            password: Some(pass.into()),
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        };
        app.settings = Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: Mode::LocalOnly,
            active_profile: Some("export-active".into()),
            profiles: vec![
                profile("export-active", ACTIVE_USER, ACTIVE_PASS),
                profile("export-second", SECOND_USER, SECOND_PASS),
            ],
            ..Settings::default()
        };
        let mut form = ProfileForm::new_profile(&app.settings.profiles);
        form.name = "export-form".into();
        form.kind = ProxyKind::Socks5;
        form.username = FORM_USER.into();
        form.password = FORM_PASS.into();
        app.form = Some(form);
        app.selected = None;

        let basic_header = |user: &str, pass: &str| {
            bratsk_core::credential_redaction_secrets(Some(user), Some(pass))
                .into_iter()
                .find(|secret| secret.starts_with("Basic "))
                .expect("в секретах должен быть Basic-заголовок")
        };
        let active_basic = basic_header(ACTIVE_USER, ACTIVE_PASS);
        let active_token = active_basic.strip_prefix("Basic ").unwrap();
        let second_basic = basic_header(SECOND_USER, SECOND_PASS);
        let second_token = second_basic.strip_prefix("Basic ").unwrap();
        let form_basic = basic_header(FORM_USER, FORM_PASS);
        let form_token = form_basic.strip_prefix("Basic ").unwrap();
        let marker = "107-export-secrets-marker";
        let payload = format!(
            "{marker}: active={ACTIVE_USER}/{ACTIVE_PASS}/{ACTIVE_USER}:{ACTIVE_PASS}/\
             Basic {active_token}/{active_token}; second={SECOND_USER}/{SECOND_PASS}/\
             {SECOND_USER}:{SECOND_PASS}/Basic {second_token}/{second_token}; \
             form={FORM_USER}/{FORM_PASS}/{FORM_USER}:{FORM_PASS}/\
             Basic {form_token}/{form_token}; end"
        );

        // Строка попадает в буфер окна напрямую, без redaction в poll():
        // проверяется именно очистка снимка в start_log_export_to().
        app.log_lines.push(LogLine {
            seq: 1,
            time: "00:00:00".into(),
            level: Level::ERROR,
            message: payload,
        });
        app.log_seq = 1;
        let path = dir.path().join("logs").join("redacted-all-profiles.log");
        assert!(app.start_log_export_to(path.clone()), "экспорт должен быть принят");
        wait_export_idle(&app, "экспорт с маскировкой секретов");
        app.poll();
        let text = std::fs::read_to_string(&path).expect("файл экспорта должен быть создан");
        assert!(text.contains(marker), "экспорт потерял маркер: {text}");
        assert!(text.contains("***"), "в экспорте нет маскировки секретов: {text}");
        assert!(text.contains("ОШИБКА"), "формат строки экспорта изменился: {text}");
        for (name, secret) in [
            ("логин активного профиля", ACTIVE_USER),
            ("пароль активного профиля", ACTIVE_PASS),
            ("Basic-токен активного профиля", active_token),
            ("логин второго профиля", SECOND_USER),
            ("пароль второго профиля", SECOND_PASS),
            ("Basic-токен второго профиля", second_token),
            ("логин формы", FORM_USER),
            ("пароль формы", FORM_PASS),
            ("Basic-токен формы", form_token),
        ] {
            assert!(!text.contains(secret), "в экспорт попал {name}: {text}");
        }
        for (name, pair) in [
            ("пара активного профиля", format!("{ACTIVE_USER}:{ACTIVE_PASS}")),
            ("пара второго профиля", format!("{SECOND_USER}:{SECOND_PASS}")),
            ("пара формы", format!("{FORM_USER}:{FORM_PASS}")),
        ] {
            assert!(!text.contains(&pair), "в экспорт попала {name}: {text}");
        }
        assert!(!text.contains(&active_basic), "в экспорт попал Basic-заголовок активного профиля: {text}");
        assert!(!text.contains(&second_basic), "в экспорт попал Basic-заголовок второго профиля: {text}");
        assert!(!text.contains(&form_basic), "в экспорт попал Basic-заголовок формы: {text}");
    }
}
