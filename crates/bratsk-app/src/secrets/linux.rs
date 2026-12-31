//! Постоянное хранилище Secret Service (GNOME Keyring, совместимый KWallet).
//! Используется только default-коллекция; session-коллекция и память не заменяют её.
//!
//! Соединение с D-Bus и сессия Secret Service переиспользуются в пределах
//! ограниченного времени жизни. После разрыва D-Bus или смены владельца службы
//! чтение безопасно повторяется один раз на новом соединении, а запись и
//! удаление не повторяются вслепую: результат сверяется контрольным чтением.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use secret_service::blocking::SecretService;
use secret_service::{EncryptionType, Error};

use super::SecretStore;

/// Предельное время жизни переиспользуемого соединения с D-Bus.
const CONNECTION_MAX_AGE: Duration = Duration::from_secs(60);

const SECRET_SERVICE_NAME: &str = "org.freedesktop.secrets";

struct Operation {
    #[cfg(feature = "kwallet-diagnostics")]
    diagnostics: Option<diagnostics::Event>,
}

impl Operation {
    fn begin(kind: &'static str) -> Self {
        #[cfg(feature = "kwallet-diagnostics")]
        {
            Self { diagnostics: diagnostics::Event::start(kind) }
        }
        #[cfg(not(feature = "kwallet-diagnostics"))]
        {
            let _ = kind;
            Self {}
        }
    }

    fn service_failure(&mut self, stage: &'static str, error: Error) -> OpError {
        #[cfg(feature = "kwallet-diagnostics")]
        if let Some(event) = self.diagnostics.as_mut() {
            event.emit(stage, diagnostics::classify(&error));
        }
        #[cfg(not(feature = "kwallet-diagnostics"))]
        let _ = stage;
        OpError::Service(error)
    }

    fn local_failure(&mut self, stage: &'static str, category: &'static str, error: io::Error) -> OpError {
        #[cfg(feature = "kwallet-diagnostics")]
        if let Some(event) = self.diagnostics.as_mut() {
            event.emit(stage, diagnostics::Failure { category, dbus_code: "unknown" });
        }
        #[cfg(not(feature = "kwallet-diagnostics"))]
        let _ = (stage, category);
        OpError::Other(error)
    }

    fn connect_failure(&mut self, stage: &'static str, error: Error) -> io::Error {
        #[cfg(feature = "kwallet-diagnostics")]
        if let Some(event) = self.diagnostics.as_mut() {
            event.emit(stage, diagnostics::classify(&error));
        }
        #[cfg(not(feature = "kwallet-diagnostics"))]
        let _ = stage;
        service_error(error)
    }

    fn success(&mut self) {
        #[cfg(feature = "kwallet-diagnostics")]
        if let Some(event) = self.diagnostics.as_mut() {
            event.emit("complete", diagnostics::Failure { category: "ok", dbus_code: "unknown" });
        }
    }
}

struct CachedService {
    connection: zbus::Connection,
    service: SecretService<'static>,
    created: Instant,
    owner: Option<String>,
}

type Confirmation<'a, T> =
    dyn FnMut(&SecretService<'static>, &mut Operation) -> Result<Option<T>, OpError> + 'a;

pub struct SecretServiceStore {
    cache: Mutex<Option<CachedService>>,
    max_age: Duration,
    connections: AtomicU64,
}

/// Значение по умолчанию для существующего выражения `SecretServiceStore`
/// (единичное значение с отдельным ограниченным кэшем соединения).
#[allow(non_upper_case_globals, clippy::declare_interior_mutable_const)]
pub const SecretServiceStore: SecretServiceStore = SecretServiceStore {
    cache: Mutex::new(None),
    max_age: CONNECTION_MAX_AGE,
    connections: AtomicU64::new(0),
};

impl Default for SecretServiceStore {
    fn default() -> Self {
        Self { cache: Mutex::new(None), max_age: CONNECTION_MAX_AGE, connections: AtomicU64::new(0) }
    }
}

impl SecretServiceStore {
    /// Экземпляр с заданным предельным временем жизни соединения (проверки
    /// переиспользования и истечения срока без ожидания минутного таймаута).
    #[doc(hidden)]
    pub fn with_connection_ttl(ttl: Duration) -> Self {
        Self { cache: Mutex::new(None), max_age: ttl, connections: AtomicU64::new(0) }
    }

    /// Сколько новых соединений с Secret Service было открыто этим экземпляром.
    #[doc(hidden)]
    pub fn connections_opened(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    /// Сбрасывает кэшированное соединение, как при разрыве D-Bus; следующий
    /// вызов откроет новое соединение и новую сессию.
    #[doc(hidden)]
    pub fn invalidate_connection(&self) {
        *self.lock_cache() = None;
    }

    /// Закрывает нижележащее соединение, оставляя его в кэше закрытым:
    /// следующий вызов должен обнаружить разрыв, переподключиться и повторить
    /// доступ к тем же данным без потери сохранённых записей.
    #[doc(hidden)]
    pub fn close_connection(&self) -> io::Result<()> {
        let connection = self.lock_cache().as_ref().map(|cached| cached.connection.clone());
        if let Some(connection) = connection {
            zbus::block_on(connection.close()).map_err(|error| service_error(error.into()))?;
        }
        Ok(())
    }

    fn lock_cache(&self) -> MutexGuard<'_, Option<CachedService>> {
        self.cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn connect_cached(&self, operation: &mut Operation) -> io::Result<CachedService> {
        let builder = zbus::connection::Builder::session().method_timeout(Duration::from_secs(5));
        let connection = zbus::block_on(builder.build())
            .map_err(|error| operation.connect_failure("connect_bus", error.into()))?;
        let service = SecretService::connect_with_existing(EncryptionType::Dh, connection.clone())
            .map_err(|error| operation.connect_failure("connect_service", error))?;
        let owner = service_owner(&connection).ok();
        self.connections.fetch_add(1, Ordering::Relaxed);
        Ok(CachedService { connection, service, created: Instant::now(), owner })
    }

    /// Выполняет операцию на переиспользуемом соединении. При разрыве уже
    /// открытого соединения:
    /// - без `confirm` (чтение) операция повторяется один раз на новом соединении;
    /// - с `confirm` (запись/удаление) повторной записи нет: на новом соединении
    ///   выполняется только контрольное чтение и, если ожидаемое состояние
    ///   подтверждено, возвращается успех; иначе сохраняется первичная ошибка.
    fn with_service<T>(
        &self,
        operation: &mut Operation,
        mut action: impl FnMut(&SecretService<'static>, &mut Operation) -> Result<T, OpError>,
        confirm: Option<&mut Confirmation<'_, T>>,
    ) -> io::Result<T> {
        let mut cache = self.lock_cache();
        let renew = match cache.as_ref() {
            None => true,
            Some(cached) => cached.created.elapsed() >= self.max_age || cached.connection.is_closed(),
        };
        if renew {
            *cache = None;
        }
        let mut fresh = false;
        if cache.is_none() {
            *cache = Some(self.connect_cached(operation)?);
            fresh = true;
        }
        let first = action(&cache.as_ref().expect("соединение открыто").service, operation);
        match first {
            Ok(value) => Ok(value),
            Err(error) => {
                let reconnect =
                    !fresh && cache.as_ref().is_some_and(|cached| is_reconnectable(&error, cached));
                if reconnect {
                    *cache = None;
                    let replacement = match self.connect_cached(operation) {
                        Ok(replacement) => replacement,
                        Err(_) => return Err(op_error(error)),
                    };
                    if let Some(confirm) = confirm {
                        match confirm(&replacement.service, operation) {
                            Ok(Some(value)) => {
                                *cache = Some(replacement);
                                Ok(value)
                            }
                            Ok(None) => {
                                if replacement.connection.is_closed() {
                                    *cache = None;
                                } else {
                                    *cache = Some(replacement);
                                }
                                Err(op_error(error))
                            }
                            Err(confirm_error) => {
                                if is_reconnectable(&confirm_error, &replacement) {
                                    *cache = None;
                                } else {
                                    *cache = Some(replacement);
                                }
                                Err(op_error(error))
                            }
                        }
                    } else {
                        match action(&replacement.service, operation) {
                            Ok(value) => {
                                *cache = Some(replacement);
                                Ok(value)
                            }
                            Err(error) => {
                                if is_reconnectable(&error, &replacement) {
                                    *cache = None;
                                } else {
                                    *cache = Some(replacement);
                                }
                                Err(op_error(error))
                            }
                        }
                    }
                } else {
                    if cache.as_ref().is_some_and(|cached| cached.connection.is_closed()) {
                        *cache = None;
                    }
                    Err(op_error(error))
                }
            }
        }
    }
}

enum OpError {
    Service(Error),
    Other(io::Error),
}

impl From<Error> for OpError {
    fn from(error: Error) -> Self {
        Self::Service(error)
    }
}

fn service_owner(connection: &zbus::Connection) -> Result<String, zbus::Error> {
    zbus::block_on(async {
        let reply = connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetNameOwner",
                &(SECRET_SERVICE_NAME,),
            )
            .await?;
        reply.body().deserialize::<String>()
    })
}

fn owner_changed(cached: &CachedService) -> bool {
    let Some(previous) = cached.owner.as_deref() else {
        return false;
    };
    match service_owner(&cached.connection) {
        Ok(current) => current != previous,
        Err(zbus::Error::FDO(error)) => matches!(
            error.as_ref(),
            zbus::fdo::Error::NameHasNoOwner(_) | zbus::fdo::Error::ServiceUnknown(_)
        ),
        Err(_) => false,
    }
}

fn zbus_error_is_timeout(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::InputOutput(error) => error.kind() == io::ErrorKind::TimedOut,
        zbus::Error::FDO(error) => fdo_error_is_timeout(error),
        _ => false,
    }
}

fn fdo_error_is_timeout(error: &zbus::fdo::Error) -> bool {
    matches!(
        error,
        zbus::fdo::Error::Timeout(_) | zbus::fdo::Error::TimedOut(_) | zbus::fdo::Error::NoReply(_)
    )
}

fn zbus_error_is_disconnect(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::InputOutput(error) => error.kind() != io::ErrorKind::TimedOut,
        zbus::Error::FDO(error) => fdo_error_is_disconnect(error),
        _ => false,
    }
}

fn fdo_error_is_disconnect(error: &zbus::fdo::Error) -> bool {
    matches!(
        error,
        zbus::fdo::Error::Disconnected(_)
            | zbus::fdo::Error::ServiceUnknown(_)
            | zbus::fdo::Error::NameHasNoOwner(_)
            | zbus::fdo::Error::NoServer(_)
            | zbus::fdo::Error::IOError(_)
    )
}

/// Таймаут метода D-Bus не считается разрывом соединения: немедленный
/// переподключённый повтор удвоил бы ожидание сверх бюджета сохранения.
/// Повторяем только разрыв соединения, смену владельца службы и потерю
/// криптосессии/сеанса запроса.
fn is_reconnectable(error: &OpError, cached: &CachedService) -> bool {
    let OpError::Service(error) = error else {
        return false;
    };
    if cached.connection.is_closed() {
        return true;
    }
    match error {
        Error::Crypto(_) | Error::PromptDisconnected | Error::Unavailable => true,
        Error::Zbus(error) => {
            if zbus_error_is_timeout(error) {
                false
            } else {
                zbus_error_is_disconnect(error) || owner_changed(cached)
            }
        }
        Error::ZbusFdo(error) => {
            if fdo_error_is_timeout(error) {
                false
            } else {
                fdo_error_is_disconnect(error) || owner_changed(cached)
            }
        }
        _ => false,
    }
}

fn op_error(error: OpError) -> io::Error {
    match error {
        OpError::Service(error) => service_error(error),
        OpError::Other(error) => error,
    }
}

fn service_error(error: Error) -> io::Error {
    // Не включаем ответы стороннего D-Bus сервиса в журнал: они могут содержать секреты.
    match error {
        Error::Locked | Error::Prompt => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Хранилище паролей заблокировано. Разблокируйте его в менеджере паролей рабочего стола и повторите действие.",
        ),
        Error::NoResult => io::Error::new(
            io::ErrorKind::NotFound,
            "Нет хранилища паролей по умолчанию. Создайте и разблокируйте его в менеджере паролей рабочего стола.",
        ),
        _ => io::Error::other(
            "Не удалось обратиться к Secret Service. Проверьте пользовательский сеанс D-Bus и службу хранения паролей.",
        ),
    }
}

fn attributes(key: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", "bratsk"), ("profile", key)])
}

fn read_secret(
    service: &SecretService<'static>,
    key: &str,
    operation: &mut Operation,
) -> Result<Option<String>, OpError> {
    let collection =
        service.get_default_collection().map_err(|error| operation.service_failure("get_default", error))?;
    // Не вызываем диалог разблокировки, который мог бы надолго блокировать GUI.
    collection.ensure_unlocked().map_err(|error| operation.service_failure("ensure_unlocked", error))?;
    let items = collection
        .search_items(attributes(key))
        .map_err(|error| operation.service_failure("search", error))?;
    if items.len() > 1 {
        return Err(operation.local_failure(
            "search",
            "duplicate",
            io::Error::other(
                "Найдено несколько паролей профиля в Secret Service. Удалите дубликаты в менеджере паролей.",
            ),
        ));
    }
    match items.first() {
        None => Ok(None),
        Some(item) => {
            item.ensure_unlocked().map_err(|error| operation.service_failure("ensure_unlocked", error))?;
            let secret = item.get_secret().map_err(|error| operation.service_failure("read", error))?;
            match String::from_utf8(secret) {
                Ok(text) => Ok(Some(text)),
                Err(_) => Err(operation.local_failure(
                    "read",
                    "invalid_utf8",
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Пароль в хранилище имеет неверную кодировку UTF-8.",
                    ),
                )),
            }
        }
    }
}

fn create_secret(
    service: &SecretService<'static>,
    key: &str,
    secret: &str,
    operation: &mut Operation,
) -> Result<(), OpError> {
    let collection =
        service.get_default_collection().map_err(|error| operation.service_failure("get_default", error))?;
    collection.ensure_unlocked().map_err(|error| operation.service_failure("ensure_unlocked", error))?;
    collection
        .create_item(key, attributes(key), secret.as_bytes(), true, "text/plain; charset=utf-8")
        .map_err(|error| operation.service_failure("create_item", error))?;
    Ok(())
}

fn delete_secret(
    service: &SecretService<'static>,
    key: &str,
    operation: &mut Operation,
) -> Result<(), OpError> {
    let collection =
        service.get_default_collection().map_err(|error| operation.service_failure("get_default", error))?;
    collection.ensure_unlocked().map_err(|error| operation.service_failure("ensure_unlocked", error))?;
    let items = collection
        .search_items(attributes(key))
        .map_err(|error| operation.service_failure("search", error))?;
    for item in items {
        item.delete().map_err(|error| operation.service_failure("delete", error))?;
    }
    Ok(())
}

/// Контрольное чтение после неоднозначной ошибки записи: успех подтверждается
/// только ровно одной записью с ожидаемым значением. Запись не повторяется,
/// дубликаты и иное значение не исправляются.
fn confirm_secret(
    service: &SecretService<'static>,
    key: &str,
    expected: &str,
    operation: &mut Operation,
) -> Result<Option<()>, OpError> {
    let collection =
        service.get_default_collection().map_err(|error| operation.service_failure("get_default", error))?;
    collection.ensure_unlocked().map_err(|error| operation.service_failure("ensure_unlocked", error))?;
    let items = collection
        .search_items(attributes(key))
        .map_err(|error| operation.service_failure("search", error))?;
    if items.len() != 1 {
        return Ok(None);
    }
    let item = items.first().expect("ровно одна запись");
    item.ensure_unlocked().map_err(|error| operation.service_failure("ensure_unlocked", error))?;
    let secret = item.get_secret().map_err(|error| operation.service_failure("read", error))?;
    Ok((secret == expected.as_bytes()).then_some(()))
}

/// Контрольное чтение после неоднозначной ошибки удаления: успех
/// подтверждается только отсутствием совпадений по атрибутам.
fn confirm_deleted(
    service: &SecretService<'static>,
    key: &str,
    operation: &mut Operation,
) -> Result<Option<()>, OpError> {
    let collection =
        service.get_default_collection().map_err(|error| operation.service_failure("get_default", error))?;
    collection.ensure_unlocked().map_err(|error| operation.service_failure("ensure_unlocked", error))?;
    Ok(collection
        .search_items(attributes(key))
        .map_err(|error| operation.service_failure("search", error))?
        .is_empty()
        .then_some(()))
}

impl SecretStore for SecretServiceStore {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        let mut operation = Operation::begin("get");
        let result = self.with_service(
            &mut operation,
            |service, operation| read_secret(service, key, operation),
            None,
        );
        match result {
            Ok(value) => {
                operation.success();
                Ok(value)
            }
            Err(error) => Err(error),
        }
    }

    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        let mut operation = Operation::begin("set");
        let mut confirm = |service: &SecretService<'static>, operation: &mut Operation| {
            confirm_secret(service, key, secret, operation)
        };
        let result = self.with_service(
            &mut operation,
            |service, operation| create_secret(service, key, secret, operation),
            Some(&mut confirm),
        );
        match result {
            Ok(()) => {
                operation.success();
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn delete(&self, key: &str) -> io::Result<()> {
        let mut operation = Operation::begin("delete");
        let mut confirm = |service: &SecretService<'static>, operation: &mut Operation| {
            confirm_deleted(service, key, operation)
        };
        let result = self.with_service(
            &mut operation,
            |service, operation| delete_secret(service, key, operation),
            Some(&mut confirm),
        );
        match result {
            Ok(()) => {
                operation.success();
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn persistent(&self) -> bool {
        true
    }
}

#[cfg(feature = "kwallet-diagnostics")]
mod diagnostics {
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    use secret_service::Error;
    use zbus::DBusError;

    static NEXT_OPERATION: AtomicU64 = AtomicU64::new(1);

    pub(super) struct Failure {
        pub(super) category: &'static str,
        pub(super) dbus_code: &'static str,
    }

    pub(super) struct Event {
        series: u64,
        operation: u64,
        phase: &'static str,
        kind: &'static str,
        started: Instant,
        emitted: bool,
    }

    impl Event {
        pub(super) fn start(kind: &'static str) -> Option<Self> {
            if !enabled() {
                return None;
            }
            Some(Self {
                series: series(),
                operation: NEXT_OPERATION.fetch_add(1, Ordering::Relaxed),
                phase: phase(),
                kind,
                started: Instant::now(),
                emitted: false,
            })
        }

        pub(super) fn emit(&mut self, stage: &'static str, failure: Failure) {
            // После первичной ошибки контрольное чтение записи/удаления и его
            // итог должны попадать в отчёт отдельными этапами, а не теряться
            // из-за первого события. Число событий на операцию ограничено
            // переподключением и одной контрольной проверкой.
            self.emitted = true;
            self.write(stage, failure);
        }

        fn write(&self, stage: &'static str, failure: Failure) {
            let duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            // Ошибка записи диагностики не должна влиять на основную операцию.
            let _ = writeln!(
                io::stderr().lock(),
                "event=secret_store series={} operation={} phase={} kind={} stage={} category={} dbus_code={} duration_ms={}",
                self.series,
                self.operation,
                self.phase,
                self.kind,
                stage,
                failure.category,
                failure.dbus_code,
                duration_ms
            );
        }
    }

    impl Drop for Event {
        fn drop(&mut self) {
            if !self.emitted {
                self.write("unfinished", Failure { category: "other", dbus_code: "unknown" });
            }
        }
    }

    fn enabled() -> bool {
        std::env::var_os("BRATSK_KWALLET_DIAGNOSTICS")
            .and_then(|value| value.to_str().map(|value| value == "1"))
            .unwrap_or(false)
    }

    fn phase() -> &'static str {
        for name in
            ["BRATSK_KWALLET_DIAGNOSTICS_PHASE", "BRATSK_SECRET_TEST_PHASE", "BRATSK_KWALLET_TEST_PHASE"]
        {
            if let Ok(value) = std::env::var(name) {
                match value.as_str() {
                    "write" => return "write",
                    "replace" => return "replace",
                    "write-stress" => return "write-stress",
                    "verify-stress" => return "verify-stress",
                    _ => {}
                }
            }
        }
        "unknown"
    }

    fn series() -> u64 {
        for name in
            ["BRATSK_KWALLET_DIAGNOSTICS_SERIES", "BRATSK_SECRET_TEST_SERIES", "BRATSK_KWALLET_SERIES"]
        {
            if let Ok(value) = std::env::var(name) {
                if let Ok(parsed) = value.trim().parse::<u64>() {
                    return parsed;
                }
            }
        }
        1
    }

    pub(super) fn classify(error: &Error) -> Failure {
        match error {
            Error::Locked => Failure { category: "locked", dbus_code: "unknown" },
            Error::Prompt => Failure { category: "prompt", dbus_code: "unknown" },
            Error::PromptDisconnected => Failure { category: "prompt_disconnected", dbus_code: "unknown" },
            Error::NoResult => Failure { category: "not_found", dbus_code: "unknown" },
            Error::Unavailable => Failure { category: "unavailable", dbus_code: "unknown" },
            Error::Crypto(_) => Failure { category: "crypto", dbus_code: "unknown" },
            Error::Zbus(error) => classify_zbus(error),
            Error::ZbusFdo(error) => classify_fdo(error),
            _ => Failure { category: "other", dbus_code: "unknown" },
        }
    }

    fn classify_zbus(error: &zbus::Error) -> Failure {
        match error {
            zbus::Error::InputOutput(_) => Failure { category: "io", dbus_code: "unknown" },
            zbus::Error::Connection(..) => Failure { category: "connection", dbus_code: "unknown" },
            zbus::Error::Handshake(_) => Failure { category: "handshake", dbus_code: "unknown" },
            zbus::Error::MethodError(name, _, _) => {
                Failure { category: "dbus", dbus_code: dbus_code(name.as_str()) }
            }
            zbus::Error::FDO(error) => classify_fdo(error),
            zbus::Error::DBus(error) => {
                Failure { category: "dbus", dbus_code: dbus_code(error.name().as_str()) }
            }
            _ => Failure { category: "protocol", dbus_code: "unknown" },
        }
    }

    fn classify_fdo(error: &zbus::fdo::Error) -> Failure {
        match error {
            zbus::fdo::Error::ZBus(error) => classify_zbus(error),
            other => Failure { category: "dbus", dbus_code: dbus_code(DBusError::name(other).as_str()) },
        }
    }

    fn dbus_code(name: &str) -> &'static str {
        let name = name.strip_prefix("org.freedesktop.DBus.Error.").unwrap_or(name);
        match name {
            "Failed" => "failed",
            "NoMemory" => "no_memory",
            "ServiceUnknown" => "service_unknown",
            "NameHasNoOwner" => "name_has_no_owner",
            "NoReply" => "no_reply",
            "IOError" => "io_error",
            "BadAddress" => "bad_address",
            "NotSupported" => "not_supported",
            "LimitsExceeded" => "limits_exceeded",
            "AccessDenied" => "access_denied",
            "AuthFailed" => "auth_failed",
            "NoServer" => "no_server",
            "Timeout" => "timeout",
            "NoNetwork" => "no_network",
            "AddressInUse" => "address_in_use",
            "Disconnected" => "disconnected",
            "InvalidArgs" => "invalid_args",
            "FileNotFound" => "file_not_found",
            "FileExists" => "file_exists",
            "UnknownMethod" => "unknown_method",
            "UnknownObject" => "unknown_object",
            "UnknownInterface" => "unknown_interface",
            "UnknownProperty" => "unknown_property",
            "PropertyReadOnly" => "property_read_only",
            "TimedOut" => "timed_out",
            "MatchRuleNotFound" => "match_rule_not_found",
            "MatchRuleInvalid" => "match_rule_invalid",
            "Spawn.ExecFailed" => "spawn_exec_failed",
            "Spawn.ForkFailed" => "spawn_fork_failed",
            "Spawn.ChildExited" => "spawn_child_exited",
            "Spawn.ChildSignaled" => "spawn_child_signaled",
            "Spawn.Failed" => "spawn_failed",
            "Spawn.FailedToSetup" => "spawn_failed_to_setup",
            "Spawn.ConfigInvalid" => "spawn_config_invalid",
            "Spawn.ServiceNotValid" => "spawn_service_not_valid",
            "Spawn.ServiceNotFound" => "spawn_service_not_found",
            "Spawn.PermissionsInvalid" => "spawn_permissions_invalid",
            "Spawn.FileInvalid" => "spawn_file_invalid",
            "Spawn.NoMemory" => "spawn_no_memory",
            "UnixProcessIdUnknown" => "unix_process_id_unknown",
            "InvalidSignature" => "invalid_signature",
            "InvalidFileContent" => "invalid_file_content",
            "SELinuxSecurityContextUnknown" => "selinux_security_context_unknown",
            "AdtAuditDataUnknown" => "adt_audit_data_unknown",
            "ObjectPathInUse" => "object_path_in_use",
            "InconsistentMessage" => "inconsistent_message",
            "InteractiveAuthorizationRequired" => "interactive_authorization_required",
            "NotContainer" => "not_container",
            _ => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretStore;
    use std::thread;

    #[allow(dead_code)]
    mod secret_service_bus {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/secret_service_bus.rs"));
    }

    use secret_service_bus::{require_tool, HelloMonitor, IsolatedBus};

    const REQUIRED_TOOLS: [&str; 5] =
        ["dbus-daemon", "dbus-monitor", "gdbus", "gnome-keyring-daemon", "timeout"];

    #[test]
    fn ttl_and_invalidation_are_configured_without_touching_bus() {
        let store = SecretServiceStore::with_connection_ttl(Duration::from_millis(1));
        assert_eq!(store.connections_opened(), 0);
        store.invalidate_connection();
        assert!(store.close_connection().is_ok(), "закрытие без соединения — безопасный no-op");
        assert_eq!(store.connections_opened(), 0);
        assert!(<SecretServiceStore as Default>::default().persistent());
    }

    #[test]
    #[ignore = "requires dbus-daemon, dbus-monitor, gdbus and gnome-keyring-daemon"]
    fn connection_lifecycle_honors_ttl_reconnects_and_preserves_data() {
        for tool in REQUIRED_TOOLS {
            require_tool(tool);
        }
        let work = tempfile::tempdir().unwrap();
        let bus = IsolatedBus::start(work.path().to_path_buf());

        let key = "Bratsk/private-p17-lifecycle";
        let other = "Bratsk/private-p17-other";
        let secret_a = "synthetic-private-p17-a";
        let secret_b = "synthetic-private-p17-b";
        let secret_c = "synthetic-private-p17-c";
        let other_secret = "synthetic-private-p17-other";

        // Подготовка отдельным экземпляром не должна смешиваться со счётчиком
        // проверяемого соединения.
        let prep = <SecretServiceStore as Default>::default();
        prep.delete(key).unwrap();
        prep.delete(other).unwrap();
        drop(prep);

        // Длинный TTL: проверяем переиспользование, явный разрыв и сброс кэша.
        let store = SecretServiceStore::with_connection_ttl(Duration::from_secs(30));
        assert_eq!(store.connections_opened(), 0, "до первой операции соединения нет");

        let monitor = HelloMonitor::start();
        let before = monitor.count();
        store.set(key, secret_a).unwrap();
        assert_eq!(store.get(key).unwrap().as_deref(), Some(secret_a));
        store.set(key, secret_b).unwrap();
        assert_eq!(store.get(key).unwrap().as_deref(), Some(secret_b));
        assert_eq!(store.connections_opened(), 1, "операции в пределах TTL делят одно соединение");
        let after = monitor.finish();
        assert_eq!(after.saturating_sub(before), 1, "новое D-Bus-соединение должно быть одно");

        // Явный разрыв: закэшированное соединение закрыто, следующая операция
        // обязана переподключиться и вернуть те же данные без потерь.
        store.close_connection().unwrap();
        let monitor = HelloMonitor::start();
        let before = monitor.count();
        assert_eq!(
            store.get(key).unwrap().as_deref(),
            Some(secret_b),
            "после разрыва соединения пароль должен читаться"
        );
        store.set(other, other_secret).unwrap();
        store.set(key, secret_c).unwrap();
        assert_eq!(store.get(key).unwrap().as_deref(), Some(secret_c));
        assert_eq!(store.get(other).unwrap().as_deref(), Some(other_secret));
        assert_eq!(store.connections_opened(), 2, "после разрыва открыто ровно одно новое соединение");
        let after = monitor.finish();
        assert_eq!(after.saturating_sub(before), 1, "после переподключения соединение снова одно");

        // Ручная инвалидация кэша: следующая операция открывает соединение
        // заново, данные и второй ключ не затрагиваются.
        store.invalidate_connection();
        assert_eq!(store.get(key).unwrap().as_deref(), Some(secret_c));
        assert_eq!(store.get(other).unwrap().as_deref(), Some(other_secret));
        assert_eq!(store.connections_opened(), 3, "после инвалидации соединение открыто заново");
        assert_eq!(store.get(key).unwrap().as_deref(), Some(secret_c));
        assert_eq!(store.connections_opened(), 3, "повторное чтение переиспользует соединение");

        // Удаление затрагивает только указанный ключ и не плодит соединения.
        store.delete(key).unwrap();
        assert_eq!(store.get(key).unwrap(), None);
        assert_eq!(store.get(other).unwrap().as_deref(), Some(other_secret));
        store.delete(other).unwrap();
        assert_eq!(store.connections_opened(), 3);

        // Короткий TTL: простой не открывает соединений, а истёкший срок
        // приводит к одному новому соединению при следующей операции.
        let ttl_store = SecretServiceStore::with_connection_ttl(Duration::from_millis(500));
        let ttl_key = "Bratsk/private-p17-ttl";
        ttl_store.delete(ttl_key).unwrap();
        assert_eq!(ttl_store.connections_opened(), 1, "первая операция открыла соединение");
        ttl_store.set(ttl_key, secret_a).unwrap();
        assert_eq!(ttl_store.get(ttl_key).unwrap().as_deref(), Some(secret_a));
        assert_eq!(ttl_store.connections_opened(), 1, "операции до истечения TTL используют одно соединение");

        thread::sleep(Duration::from_millis(700));
        assert_eq!(ttl_store.connections_opened(), 1, "простой сам по себе не открывает соединений");
        assert_eq!(
            ttl_store.get(ttl_key).unwrap().as_deref(),
            Some(secret_a),
            "после истечения TTL данные должны читаться через новое соединение"
        );
        assert_eq!(ttl_store.connections_opened(), 2, "истёкшее соединение заменено ровно одним новым");
        assert_eq!(ttl_store.get(ttl_key).unwrap().as_deref(), Some(secret_a));
        assert_eq!(ttl_store.connections_opened(), 2, "новое соединение переиспользуется повторно");

        ttl_store.delete(ttl_key).unwrap();
        drop(bus);
    }

    #[cfg(feature = "kwallet-diagnostics")]
    fn classified(error: &Error) -> (&'static str, &'static str) {
        let failure = super::diagnostics::classify(error);
        (failure.category, failure.dbus_code)
    }

    #[cfg(feature = "kwallet-diagnostics")]
    #[test]
    fn diagnostics_classification_uses_only_fixed_vocabulary() {
        use std::sync::Arc;

        assert_eq!(classified(&Error::Locked), ("locked", "unknown"));
        assert_eq!(classified(&Error::Prompt), ("prompt", "unknown"));
        assert_eq!(classified(&Error::PromptDisconnected), ("prompt_disconnected", "unknown"));
        assert_eq!(classified(&Error::NoResult), ("not_found", "unknown"));
        assert_eq!(classified(&Error::Unavailable), ("unavailable", "unknown"));
        assert_eq!(classified(&Error::Crypto("SYNTHETIC_CRYPTO_MARKER")), ("crypto", "unknown"));
        assert_eq!(
            classified(&Error::Zbus(zbus::Error::InputOutput(Arc::new(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "SYNTHETIC_IO_MARKER",
            ))))),
            ("io", "unknown")
        );
        assert_eq!(
            classified(&Error::Zbus(zbus::Error::Handshake("SYNTHETIC_HANDSHAKE_MARKER".into()))),
            ("handshake", "unknown")
        );
        assert_eq!(
            classified(&Error::Zbus(zbus::Error::Failure("SYNTHETIC_FAILURE_MARKER".into()))),
            ("protocol", "unknown")
        );
        assert_eq!(
            classified(&Error::Zbus(zbus::Error::FDO(Box::new(zbus::fdo::Error::ServiceUnknown(
                "SYNTHETIC_FDO_MARKER".into(),
            ))))),
            ("dbus", "service_unknown")
        );
        assert_eq!(
            classified(&Error::ZbusFdo(zbus::fdo::Error::AccessDenied("SYNTHETIC_ACCESS_MARKER".into()))),
            ("dbus", "access_denied")
        );
        assert_eq!(
            classified(&Error::ZbusFdo(zbus::fdo::Error::Timeout("SYNTHETIC_TIMEOUT_MARKER".into()))),
            ("dbus", "timeout")
        );
    }
}
