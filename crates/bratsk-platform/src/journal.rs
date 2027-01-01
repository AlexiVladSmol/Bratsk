//! Журнал изменений системы.
//!
//! Правило: **сначала запись на диск, потом изменение**. Если Bratsk
//! аварийно завершится (паника, kill, выключение питания), при следующем
//! запуске журнал будет найден и все изменения откатятся в обратном порядке.
//! Откат идемпотентен: «маршрута уже нет» — не ошибка.
//!
//! Исключение — добавление маршрута: владение подтверждает ответ ОС, поэтому
//! в существующий формат журнала (`route`) маршрут пишется только после
//! успешного создания. Если сохранение журнала после этого срывается,
//! собственный маршрут сразу удаляется; неподтверждённое намерение в журнал
//! не попадает, чтобы ни новый, ни старый клиент не удалил чужой маршрут.
//! Предупреждения о ранее записанных промежуточных `route_unconfirmed`
//! сохраняются отдельным полем, пока в журнале остаются другие неудалённые
//! записи; маршрут из такого предупреждения не удаляется.
//!
//! Файл блокировки гарантирует, что работает один экземпляр и чужой журнал
//! (живого процесса) никто не откатит.

use std::fs::{self, File};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::private_fs;
use crate::routing::IpPrefix;

const JOURNAL_FILE: &str = "journal.json";
const LOCK_FILE: &str = "bratsk.lock";
const VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdeProxyState {
    pub config_file: PathBuf,
    pub values: std::collections::BTreeMap<String, Option<String>>,
}

/// Настройки системного прокси (Windows: реестр «Internet Settings» HKCU).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyState {
    /// Снимок пользовательских полей KDE и исходный путь конфигурации.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kde: Option<KdeProxyState>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Список исключений (`ProxyOverride`), например `<local>;10.*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass: Option<String>,
    /// PAC-скрипт (`AutoConfigURL`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_config_url: Option<String>,
    /// Снимок только изменяемых dconf-ключей GNOME; None в значении означает reset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gnome: Option<std::collections::BTreeMap<String, Option<String>>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSpec {
    pub prefix: IpPrefix,
    pub if_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<IpAddr>,
    pub metric: u32,
}

impl std::fmt::Display for RouteSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} → if {}", self.prefix, self.if_index)?;
        if let Some(gw) = self.next_hop {
            write!(f, " через {gw}")?;
        }
        write!(f, " (метрика {})", self.metric)
    }
}

/// Одно изменение системы и всё, что нужно для его отмены.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    /// Мы поменяли системный прокси; `previous` — что было до нас.
    SystemProxy { previous: SystemProxyState },
    /// Мы добавили маршрут (существовавшие до нас маршруты не записываются).
    Route { route: RouteSpec },
    /// Мы создали виртуальный адаптер (этап 4).
    TunAdapter { name: String },
}

impl std::fmt::Display for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Change::SystemProxy { .. } => write!(f, "системный прокси"),
            Change::Route { route } => write!(f, "маршрут {route}"),
            Change::TunAdapter { name } => write!(f, "адаптер «{name}»"),
        }
    }
}

/// Операции с системой. Реализации: Windows, а в тестах — подделка в памяти.
pub trait SystemOps: Send + Sync {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState>;
    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()>;
    /// `ErrorKind::AlreadyExists`, если такой маршрут уже есть.
    fn add_route(&self, r: &RouteSpec) -> io::Result<()>;
    /// `ErrorKind::NotFound`, если маршрута нет.
    fn delete_route(&self, r: &RouteSpec) -> io::Result<()>;
    /// `ErrorKind::NotFound`, если адаптера нет.
    fn remove_tun_adapter(&self, name: &str) -> io::Result<()>;
}

/// Заглушка для ОС, где системные изменения пока не реализованы.
pub struct UnsupportedOps;

impl SystemOps for UnsupportedOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        Err(unsupported())
    }
    fn write_system_proxy(&self, _: &SystemProxyState) -> io::Result<()> {
        Err(unsupported())
    }
    fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
        Err(unsupported())
    }
    fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
        Err(unsupported())
    }
    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Err(unsupported())
    }
}

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "на этой ОС пока не поддерживается (сначала Windows)")
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("Bratsk уже запущен (занят {0})")]
    AlreadyRunning(PathBuf),
    #[error("журнал изменений {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

#[derive(Serialize)]
struct JournalFile {
    version: u32,
    pid: u32,
    created_unix: u64,
    changes: Vec<Change>,
    /// Предупреждения из промежуточного формата `route_unconfirmed`.
    /// Сериализуются отдельным полем только пока в журнале остаются другие
    /// неудалённые записи; старые клиенты поле игнорируют и маршрут не удаляют.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unconfirmed_routes: Vec<RouteSpec>,
}

/// Запись, прочитанная из журнала. Промежуточный вариант `route_unconfirmed`
/// не записывается в `changes`, но должен безопасно обрабатываться при
/// восстановлении.
enum JournalChange {
    Confirmed(Change),
    LegacyUnconfirmed { route: RouteSpec },
}

impl<'de> Deserialize<'de> for JournalChange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        enum Raw {
            SystemProxy { previous: SystemProxyState },
            Route { route: RouteSpec },
            RouteUnconfirmed { route: RouteSpec },
            TunAdapter { name: String },
        }
        Ok(match Raw::deserialize(deserializer)? {
            Raw::SystemProxy { previous } => Self::Confirmed(Change::SystemProxy { previous }),
            Raw::Route { route } => Self::Confirmed(Change::Route { route }),
            Raw::RouteUnconfirmed { route } => Self::LegacyUnconfirmed { route },
            Raw::TunAdapter { name } => Self::Confirmed(Change::TunAdapter { name }),
        })
    }
}

#[derive(Deserialize)]
struct JournalFileRead {
    #[serde(rename = "version")]
    _version: u32,
    pid: u32,
    #[serde(rename = "created_unix")]
    _created_unix: u64,
    changes: Vec<JournalChange>,
    #[serde(default)]
    unconfirmed_routes: Vec<RouteSpec>,
}

/// Итог отката.
#[derive(Debug, Default)]
pub struct RecoveryReport {
    pub undone: Vec<String>,
    pub failed: Vec<String>,
    /// PID процесса, оставившего журнал (при восстановлении после сбоя).
    pub previous_pid: Option<u32>,
}

impl RecoveryReport {
    pub fn is_clean(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Маскирует секреты (логин, пароль и заголовок авторизации) в тексте ошибок
/// перед выводом в журнал, не меняя сам отчёт об откате.
pub type Redactor = Arc<dyn Fn(&str) -> String + Send + Sync>;

fn redact_text(redactor: &Option<Redactor>, text: &str) -> String {
    match redactor {
        Some(redact) => redact(text),
        None => text.to_string(),
    }
}

/// Сеанс изменений системы. Пока объект жив — держит блокировку экземпляра.
/// При `rollback()` или уничтожении (в т.ч. при панике) всё откатывается.
pub struct SystemChanges {
    dir: PathBuf,
    _lock: File,
    changes: Vec<Change>,
    /// Неподтверждённые маршруты из промежуточного журнала, предупреждение о
    /// которых сохраняется, пока остаются другие неудалённые записи.
    unconfirmed_routes: Vec<RouteSpec>,
    created_unix: u64,
    ops: Arc<dyn SystemOps>,
    redactor: Option<Redactor>,
    finished: bool,
}

impl SystemChanges {
    /// Захватывает блокировку и, если найден журнал прошлого сеанса
    /// (аварийное завершение), откатывает его.
    pub fn begin(
        dir: &Path,
        ops: Arc<dyn SystemOps>,
    ) -> Result<(Self, Option<RecoveryReport>), JournalError> {
        Self::begin_inner(dir, ops, None)
    }

    /// То же, что [`Self::begin`], но тексты ошибок в журнале маскируются
    /// переданным редактором секретов. Отчёт об откате сохраняет исходный
    /// текст ошибок для вызывающего кода.
    pub fn begin_with_redactor(
        dir: &Path,
        ops: Arc<dyn SystemOps>,
        redactor: Redactor,
    ) -> Result<(Self, Option<RecoveryReport>), JournalError> {
        Self::begin_inner(dir, ops, Some(redactor))
    }

    fn begin_inner(
        dir: &Path,
        ops: Arc<dyn SystemOps>,
        redactor: Option<Redactor>,
    ) -> Result<(Self, Option<RecoveryReport>), JournalError> {
        let io_err = |source| JournalError::Io { path: dir.to_path_buf(), source };
        private_fs::ensure_dir(dir).map_err(io_err)?;
        let lock_path = dir.join(LOCK_FILE);
        let lock = private_fs::open_lock_file(&lock_path)
            .map_err(|source| JournalError::Io { path: lock_path.clone(), source })?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(JournalError::AlreadyRunning(lock_path)),
            Err(fs::TryLockError::Error(source)) => return Err(JournalError::Io { path: lock_path, source }),
        }

        let mut me = Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            changes: Vec::new(),
            unconfirmed_routes: Vec::new(),
            created_unix: now_unix(),
            ops,
            redactor,
            finished: false,
        };
        let report = me.recover_previous()?;
        Ok((me, report))
    }

    fn journal_path(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE)
    }

    fn recover_previous(&mut self) -> Result<Option<RecoveryReport>, JournalError> {
        let redactor = self.redactor.clone();
        let path = self.journal_path();
        let data = match private_fs::read_file(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(JournalError::Io { path, source }),
        };
        let old: JournalFileRead = match serde_json::from_slice(&data) {
            Ok(j) => j,
            Err(e) => {
                // Повреждённый журнал не должен блокировать запуск навсегда.
                let bad = path.with_extension("json.bad");
                let detail = redact_text(&redactor, &e.to_string());
                warn!("журнал {} повреждён ({detail}), сохранён как {}", path.display(), bad.display());
                if fs::rename(&path, &bad).is_ok() {
                    let _ = private_fs::tighten_file(&bad);
                }
                return Ok(Some(RecoveryReport {
                    failed: vec![format!("журнал повреждён: {e}")],
                    ..Default::default()
                }));
            }
        };
        let JournalFileRead { _version, pid, _created_unix, changes, unconfirmed_routes } = old;
        let total = changes.len() + unconfirmed_routes.len();
        warn!("найден журнал незавершённого сеанса (PID {pid}, изменений: {total}) — откатываю");
        let mut entries = changes;
        entries
            .extend(unconfirmed_routes.into_iter().map(|route| JournalChange::LegacyUnconfirmed { route }));
        let mut report = self.undo_changes(entries);
        report.previous_pid = Some(pid);
        Ok(Some(report))
    }

    /// Включает системный прокси. Прежние настройки запоминаются для отката.
    pub fn set_system_proxy(&mut self, new: &SystemProxyState) -> io::Result<()> {
        let previous = self.ops.read_system_proxy()?;
        self.push(Change::SystemProxy { previous })?;
        if let Err(e) = self.ops.write_system_proxy(new) {
            // Частично записанные значения возвращаем сразу.
            self.undo_last();
            return Err(e);
        }
        let server = redact_text(&self.redactor, new.server.as_deref().unwrap_or("-"));
        info!("системный прокси: {server}");
        Ok(())
    }

    /// Добавляет маршрут. `Ok(false)` — такой маршрут уже был (не наш, откатывать не будем).
    ///
    /// Сначала ОС должна подтвердить создание маршрута, и только затем он
    /// попадает в существующий формат журнала `route`. Неудачная попытка
    /// (включая `AlreadyExists`) не оставляет записи, поэтому восстановление
    /// не удалит чужой маршрут, в том числе при понижении версии клиента.
    /// Если после создания не удалось сохранить журнал, собственный маршрут
    /// сразу удаляется; неоднозначный случай возвращается как ошибка.
    pub fn add_route(&mut self, r: RouteSpec) -> io::Result<bool> {
        let redactor = self.redactor.clone();
        match self.ops.add_route(&r) {
            Ok(()) => {
                self.changes.push(Change::Route { route: r.clone() });
                if let Err(save_err) = self.save() {
                    let save_detail = redact_text(&redactor, &save_err.to_string());
                    warn!("не удалось сохранить добавленный маршрут {r} в журнале: {save_detail}");
                    // ОС подтвердила создание, но журнал не записан. Пытаемся
                    // сразу убрать собственный маршрут, чтобы не оставлять его
                    // без подтверждённой записи.
                    self.changes.pop();
                    match self.ops.delete_route(&r) {
                        Ok(()) => {}
                        Err(del_err) if del_err.kind() == io::ErrorKind::NotFound => {}
                        Err(del_err) => {
                            // Владение подтверждено ответом ОС: оставляем запись
                            // в памяти, чтобы штатный откат мог повторить удаление.
                            self.changes.push(Change::Route { route: r.clone() });
                            let del_detail = redact_text(&redactor, &del_err.to_string());
                            warn!(
                                "не удалось удалить собственный маршрут {r} после сбоя журнала: {del_detail}"
                            );
                            return Err(io::Error::new(
                                save_err.kind(),
                                format!(
                                    "маршрут {r} добавлен, но не сохранён в журнале ({save_err}), \
                                     а откат добавления не удался ({del_err}); состояние неоднозначно"
                                ),
                            ));
                        }
                    }
                    return Err(io::Error::new(
                        save_err.kind(),
                        format!("не удалось сохранить маршрут {r} в журнале: {save_err}"),
                    ));
                }
                info!("добавлен маршрут {r}");
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                info!("маршрут {r} уже существует — оставляем как есть");
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Регистрирует адаптер ДО его создания (создаёт его вызывающий код).
    pub fn register_tun_adapter(&mut self, name: &str) -> io::Result<()> {
        self.push(Change::TunAdapter { name: name.to_string() })
    }

    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// Штатный откат («Стоп»).
    pub fn rollback(mut self) -> RecoveryReport {
        self.finished = true;
        self.undo_all()
    }

    /// Закрывает сеанс без повторной попытки отката.
    ///
    /// Используется после [`Self::begin`], который уже восстановил прошлый
    /// журнал: неудачные пункты должны остаться на диске до следующего
    /// запуска, а не откатываться повторно при уничтожении объекта.
    pub fn keep_journal_for_recovery(mut self) {
        self.finished = true;
    }

    fn push(&mut self, c: Change) -> io::Result<()> {
        self.changes.push(c);
        if let Err(e) = self.save() {
            self.changes.pop();
            return Err(e);
        }
        Ok(())
    }

    fn undo_last(&mut self) {
        let redactor = self.redactor.clone();
        if let Some(c) = self.changes.pop() {
            if let Err(e) = undo(self.ops.as_ref(), &c) {
                let detail = redact_text(&redactor, &e.to_string());
                warn!("не удалось отменить «{c}»: {detail}");
                self.changes.push(c);
            }
        }
        if self.changes.is_empty() {
            self.unconfirmed_routes.clear();
        }
        let _ = self.save();
    }

    /// Откатывает всё в обратном порядке. Неудачные пункты остаются в журнале
    /// и будут повторены при следующем запуске.
    fn undo_all(&mut self) -> RecoveryReport {
        let mut entries: Vec<JournalChange> =
            std::mem::take(&mut self.changes).into_iter().map(JournalChange::Confirmed).collect();
        entries.extend(
            std::mem::take(&mut self.unconfirmed_routes)
                .into_iter()
                .map(|route| JournalChange::LegacyUnconfirmed { route }),
        );
        self.undo_changes(entries)
    }

    fn undo_changes(&mut self, mut entries: Vec<JournalChange>) -> RecoveryReport {
        let redactor = self.redactor.clone();
        let mut report = RecoveryReport::default();
        let mut remaining = Vec::new();
        let mut unconfirmed_routes = Vec::new();
        while let Some(entry) = entries.pop() {
            match entry {
                JournalChange::Confirmed(c) => match undo(self.ops.as_ref(), &c) {
                    Ok(()) => {
                        info!("откат: {c}");
                        report.undone.push(c.to_string());
                    }
                    Err(e) => {
                        let detail = redact_text(&redactor, &e.to_string());
                        warn!("откат «{c}» не удался: {detail}");
                        report.failed.push(format!("{c}: {e}"));
                        remaining.push(c);
                    }
                },
                JournalChange::LegacyUnconfirmed { route } => {
                    // Неподтверждённое намерение из промежуточного журнала:
                    // удалять маршрут нельзя (он может быть чужим). Если
                    // другие записи не откатились и журнал остаётся, сохраняем
                    // предупреждение, чтобы оно повторилось при следующем запуске.
                    warn!(
                        "неподтверждённое добавление маршрута {route} пропущено: \
                         удаление небезопасно, состояние неоднозначно"
                    );
                    report.failed.push(format!(
                        "маршрут {route}: создание Bratsk не подтверждено — не удаляю \
                         (состояние неоднозначно)"
                    ));
                    unconfirmed_routes.push(route);
                }
            }
        }
        remaining.reverse();
        unconfirmed_routes.reverse();
        self.changes = remaining;
        self.unconfirmed_routes = if self.changes.is_empty() { Vec::new() } else { unconfirmed_routes };
        if let Err(e) = self.save() {
            report.failed.push(format!("запись журнала: {e}"));
        }
        report
    }

    /// Атомарная запись: временный файл → fsync → rename. Пустой журнал удаляется.
    fn save(&self) -> io::Result<()> {
        let path = self.journal_path();
        if self.changes.is_empty() {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        let jf = JournalFile {
            version: VERSION,
            pid: std::process::id(),
            created_unix: self.created_unix,
            changes: self.changes.clone(),
            unconfirmed_routes: self.unconfirmed_routes.clone(),
        };
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = private_fs::create_file(&tmp)?;
            f.write_all(&serde_json::to_vec_pretty(&jf).map_err(io::Error::other)?)?;
            f.sync_all()?;
        }
        private_fs::validate_file(&path)?;
        fs::rename(&tmp, &path)
    }
}

impl Drop for SystemChanges {
    fn drop(&mut self) {
        if !self.finished && !self.changes.is_empty() {
            let redactor = self.redactor.clone();
            warn!("сеанс завершается без штатной остановки — откатываю изменения");
            let r = self.undo_all();
            if !r.is_clean() {
                let failed: Vec<String> =
                    r.failed.iter().map(|message| redact_text(&redactor, message)).collect();
                warn!("часть изменений не откатилась, повтор при следующем запуске: {:?}", failed);
            }
        }
    }
}

fn undo(ops: &dyn SystemOps, c: &Change) -> io::Result<()> {
    let ignore_missing = |r: io::Result<()>| match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    match c {
        Change::SystemProxy { previous } => ops.write_system_proxy(previous),
        Change::Route { route } => ignore_missing(ops.delete_route(route)),
        Change::TunAdapter { name } => ignore_missing(ops.remove_tun_adapter(name)),
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
impl SystemChanges {
    /// Имитация аварии: процесс «умер», журнал остался на диске, блокировка снята ОС.
    fn simulate_crash(mut self) {
        self.finished = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeState {
        proxy: SystemProxyState,
        routes: BTreeSet<String>,
        adapters: BTreeSet<String>,
        fail_delete: bool,
        fail_proxy_write_before: bool,
        fail_proxy_write_after: bool,
        proxy_writes: Vec<SystemProxyState>,
    }

    #[derive(Default)]
    struct FakeOps(Mutex<FakeState>);

    impl SystemOps for FakeOps {
        fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
            Ok(self.0.lock().unwrap().proxy.clone())
        }
        fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
            let mut st = self.0.lock().unwrap();
            st.proxy_writes.push(s.clone());
            if st.fail_proxy_write_before {
                st.fail_proxy_write_before = false;
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "нет прав"));
            }
            if st.fail_proxy_write_after {
                st.fail_proxy_write_after = false;
                st.proxy = s.clone();
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "нет прав"));
            }
            st.proxy = s.clone();
            Ok(())
        }
        fn add_route(&self, r: &RouteSpec) -> io::Result<()> {
            if self.0.lock().unwrap().routes.insert(r.to_string()) {
                Ok(())
            } else {
                Err(io::Error::new(io::ErrorKind::AlreadyExists, "exists"))
            }
        }
        fn delete_route(&self, r: &RouteSpec) -> io::Result<()> {
            let mut s = self.0.lock().unwrap();
            if s.fail_delete {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "нет прав"));
            }
            if s.routes.remove(&r.to_string()) {
                Ok(())
            } else {
                Err(io::Error::new(io::ErrorKind::NotFound, "нет"))
            }
        }
        fn remove_tun_adapter(&self, name: &str) -> io::Result<()> {
            if self.0.lock().unwrap().adapters.remove(name) {
                Ok(())
            } else {
                Err(io::Error::new(io::ErrorKind::NotFound, "нет"))
            }
        }
    }

    fn original_proxy() -> SystemProxyState {
        SystemProxyState {
            enabled: true,
            server: Some("corp-proxy:8080".into()),
            bypass: Some("<local>".into()),
            auto_config_url: None,
            ..Default::default()
        }
    }

    fn ours() -> SystemProxyState {
        SystemProxyState { enabled: true, server: Some("127.0.0.1:18080".into()), ..Default::default() }
    }

    fn route(p: &str) -> RouteSpec {
        RouteSpec {
            prefix: p.parse().unwrap(),
            if_index: 7,
            next_hop: Some("192.168.1.1".parse().unwrap()),
            metric: 0,
        }
    }

    fn setup() -> (tempfile::TempDir, Arc<FakeOps>) {
        let ops = Arc::new(FakeOps::default());
        ops.0.lock().unwrap().proxy = original_proxy();
        (tempfile::tempdir().unwrap(), ops)
    }

    #[test]
    fn normal_stop_restores_everything() {
        let (dir, ops) = setup();
        let (mut s, rec) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(rec.is_none());
        s.set_system_proxy(&ours()).unwrap();
        assert!(s.add_route(route("10.0.0.5/32")).unwrap());
        assert!(dir.path().join(JOURNAL_FILE).exists(), "журнал пишется до изменений");
        assert_eq!(ops.0.lock().unwrap().proxy, ours());

        let r = s.rollback();
        assert!(r.is_clean());
        assert_eq!(r.undone.len(), 2);
        let st = ops.0.lock().unwrap();
        assert_eq!(st.proxy, original_proxy());
        assert!(st.routes.is_empty());
        assert!(!dir.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn crash_is_recovered_on_next_start() {
        let (dir, ops) = setup();
        let (mut s, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        s.set_system_proxy(&ours()).unwrap();
        s.add_route(route("10.0.0.5/32")).unwrap();
        s.register_tun_adapter("Bratsk").unwrap();
        ops.0.lock().unwrap().adapters.insert("Bratsk".into());
        s.simulate_crash();
        assert_eq!(ops.0.lock().unwrap().proxy, ours(), "после аварии система осталась изменённой");

        let (s2, rec) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        let rec = rec.expect("должен быть найден журнал");
        assert!(rec.is_clean(), "{:?}", rec.failed);
        assert_eq!(rec.undone.len(), 3);
        assert_eq!(rec.previous_pid, Some(std::process::id()));
        let st = ops.0.lock().unwrap();
        assert_eq!(st.proxy, original_proxy());
        assert!(st.routes.is_empty() && st.adapters.is_empty());
        drop(st);
        assert!(s2.changes().is_empty());
    }

    #[test]
    fn second_instance_is_rejected() {
        let (dir, ops) = setup();
        let (_s, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        match SystemChanges::begin(dir.path(), ops) {
            Err(JournalError::AlreadyRunning(_)) => {}
            other => panic!("ожидали AlreadyRunning, получили {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn preexisting_route_is_not_removed() {
        let (dir, ops) = setup();
        ops.add_route(&route("10.0.0.5/32")).unwrap(); // маршрут пользователя
        let (mut s, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(!s.add_route(route("10.0.0.5/32")).unwrap());
        assert!(s.changes().is_empty());
        s.rollback();
        assert!(ops.0.lock().unwrap().routes.contains(&route("10.0.0.5/32").to_string()));
    }

    #[test]
    fn route_removed_by_someone_else_is_fine() {
        let (dir, ops) = setup();
        let (mut s, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        s.add_route(route("10.0.0.5/32")).unwrap();
        ops.0.lock().unwrap().routes.clear();
        assert!(s.rollback().is_clean());
    }

    #[test]
    fn failed_undo_is_retried_next_time() {
        let (dir, ops) = setup();
        let (mut s, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        s.set_system_proxy(&ours()).unwrap();
        s.add_route(route("10.0.0.5/32")).unwrap();
        ops.0.lock().unwrap().fail_delete = true;
        let r = s.rollback();
        assert_eq!(r.failed.len(), 1);
        assert_eq!(ops.0.lock().unwrap().proxy, original_proxy(), "остальное откатилось");
        assert!(dir.path().join(JOURNAL_FILE).exists(), "неудачный пункт остался в журнале");

        ops.0.lock().unwrap().fail_delete = false;
        let (_s, rec) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        let rec = rec.unwrap();
        assert!(rec.is_clean());
        assert_eq!(rec.undone.len(), 1);
        assert!(ops.0.lock().unwrap().routes.is_empty());
    }

    #[test]
    fn corrupted_journal_does_not_block_start() {
        let (dir, ops) = setup();
        fs::write(dir.path().join(JOURNAL_FILE), b"{not json").unwrap();
        let (_s, rec) = SystemChanges::begin(dir.path(), ops).unwrap();
        assert!(!rec.unwrap().is_clean());
        assert!(dir.path().join("journal.json.bad").exists());
    }

    #[test]
    fn panic_rolls_back_via_drop() {
        let (dir, ops) = setup();
        let ops2 = ops.clone();
        let path = dir.path().to_path_buf();
        let res = std::panic::catch_unwind(move || {
            let (mut s, _) = SystemChanges::begin(&path, ops2).unwrap();
            s.set_system_proxy(&ours()).unwrap();
            panic!("ошибка в коде");
        });
        assert!(res.is_err());
        assert_eq!(ops.0.lock().unwrap().proxy, original_proxy());
        assert!(!dir.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn journal_format_is_readable() {
        let (dir, ops) = setup();
        let (mut s, _) = SystemChanges::begin(dir.path(), ops).unwrap();
        s.set_system_proxy(&ours()).unwrap();
        s.add_route(route("10.0.0.5/32")).unwrap();
        let text = fs::read_to_string(dir.path().join(JOURNAL_FILE)).unwrap();
        assert!(text.contains("\"kind\": \"system_proxy\""), "{text}");
        assert!(text.contains("\"prefix\": \"10.0.0.5/32\""), "{text}");
        assert!(text.contains("corp-proxy:8080"), "{text}");
        s.rollback();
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

    #[test]
    fn rollback_restores_full_snapshot_with_bypass_and_pac() {
        let (dir, ops) = setup();
        let prior = full_prior_proxy();
        ops.0.lock().unwrap().proxy = prior.clone();
        let (mut s, rec) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(rec.is_none());
        s.set_system_proxy(&ours()).unwrap();
        assert_ne!(ops.0.lock().unwrap().proxy, prior);
        assert!(dir.path().join(JOURNAL_FILE).exists());

        let report = s.rollback();
        assert!(report.is_clean(), "{:?}", report.failed);
        let st = ops.0.lock().unwrap();
        assert_eq!(st.proxy, prior, "восстановлен полный прежний снимок");
        assert_eq!(st.proxy.bypass.as_deref(), Some("<local>;*.corp.invalid"));
        assert_eq!(st.proxy.auto_config_url.as_deref(), Some("http://wpad.invalid/proxy.pac"));
        drop(st);
        assert!(!dir.path().join(JOURNAL_FILE).exists(), "журнал закрыт после отката");
    }

    #[test]
    fn proxy_write_failure_undoes_partial_write_and_removes_journal() {
        let (dir, ops) = setup();
        let prior = original_proxy();
        let (mut s, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        ops.0.lock().unwrap().fail_proxy_write_after = true;

        let err = s.set_system_proxy(&ours()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let st = ops.0.lock().unwrap();
        assert_eq!(st.proxy, prior, "частично записанные значения возвращаются сразу");
        assert_eq!(st.proxy_writes, vec![ours(), prior.clone()]);
        assert!(s.changes().is_empty(), "неудачное изменение не остаётся в журнале");
        drop(st);
        assert!(!dir.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn keep_journal_for_recovery_does_not_retry_failed_undo_on_drop() {
        let (dir, ops) = setup();
        let prior = original_proxy();
        let (mut s, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        s.set_system_proxy(&ours()).unwrap();
        s.simulate_crash();
        assert!(dir.path().join(JOURNAL_FILE).exists());
        assert_eq!(ops.0.lock().unwrap().proxy, ours());

        ops.0.lock().unwrap().fail_proxy_write_before = true;
        let (session, rec) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        let rec = rec.expect("журнал прошлого сеанса должен быть найден");
        assert!(!rec.is_clean());
        assert!(rec.undone.is_empty());
        assert_eq!(rec.failed.len(), 1);
        assert_eq!(ops.0.lock().unwrap().proxy, ours());
        assert!(dir.path().join(JOURNAL_FILE).exists());
        let writes_after_failure = ops.0.lock().unwrap().proxy_writes.len();
        assert_eq!(writes_after_failure, 2, "установка и одна неудачная попытка отката");

        session.keep_journal_for_recovery();
        assert_eq!(
            ops.0.lock().unwrap().proxy_writes.len(),
            writes_after_failure,
            "keep_journal_for_recovery не повторяет откат при уничтожении объекта"
        );
        assert!(dir.path().join(JOURNAL_FILE).exists());

        let (_next, rec) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        let rec = rec.expect("журнал сохраняется до успешного восстановления");
        assert!(rec.is_clean(), "{:?}", rec.failed);
        assert_eq!(rec.undone.len(), 1);
        assert_eq!(ops.0.lock().unwrap().proxy, prior);
        assert_eq!(ops.0.lock().unwrap().proxy_writes.last(), Some(&prior));
        assert!(!dir.path().join(JOURNAL_FILE).exists());
    }
}
