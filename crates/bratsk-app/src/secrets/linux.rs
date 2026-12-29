//! Постоянное хранилище Secret Service (GNOME Keyring, совместимый KWallet).
//! Используется только default-коллекция; session-коллекция и память не заменяют её.

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use secret_service::blocking::SecretService;
use secret_service::{EncryptionType, Error};

use super::SecretStore;

pub struct SecretServiceStore;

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

    fn failure(&mut self, stage: &'static str, error: Error) -> io::Error {
        #[cfg(feature = "kwallet-diagnostics")]
        if let Some(event) = self.diagnostics.as_mut() {
            event.emit(stage, diagnostics::classify(&error));
        }
        #[cfg(not(feature = "kwallet-diagnostics"))]
        let _ = stage;
        service_error(error)
    }

    fn local_failure(&mut self, stage: &'static str, category: &'static str, error: io::Error) -> io::Error {
        #[cfg(feature = "kwallet-diagnostics")]
        if let Some(event) = self.diagnostics.as_mut() {
            event.emit(stage, diagnostics::Failure { category, dbus_code: "unknown" });
        }
        #[cfg(not(feature = "kwallet-diagnostics"))]
        let _ = (stage, category);
        error
    }

    fn success(&mut self) {
        #[cfg(feature = "kwallet-diagnostics")]
        if let Some(event) = self.diagnostics.as_mut() {
            event.emit("complete", diagnostics::Failure { category: "ok", dbus_code: "unknown" });
        }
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

fn connect(operation: &mut Operation) -> io::Result<SecretService<'static>> {
    let builder = zbus::connection::Builder::session().method_timeout(Duration::from_secs(5));
    let connection =
        zbus::block_on(builder.build()).map_err(|error| operation.failure("connect_bus", error.into()))?;
    SecretService::connect_with_existing(EncryptionType::Dh, connection)
        .map_err(|error| operation.failure("connect_service", error))
}

fn attributes(key: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", "bratsk"), ("profile", key)])
}

impl SecretStore for SecretServiceStore {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        let mut operation = Operation::begin("get");
        let service = connect(&mut operation)?;
        let collection =
            service.get_default_collection().map_err(|error| operation.failure("get_default", error))?;
        // Не вызываем диалог разблокировки, который мог бы надолго блокировать GUI.
        collection.ensure_unlocked().map_err(|error| operation.failure("ensure_unlocked", error))?;
        let items =
            collection.search_items(attributes(key)).map_err(|error| operation.failure("search", error))?;
        if items.len() > 1 {
            return Err(operation.local_failure(
                "search",
                "duplicate",
                io::Error::other(
                    "Найдено несколько паролей профиля в Secret Service. Удалите дубликаты в менеджере паролей.",
                ),
            ));
        }
        let secret = match items.first() {
            Some(item) => {
                item.ensure_unlocked().map_err(|error| operation.failure("ensure_unlocked", error))?;
                let bytes = item.get_secret().map_err(|error| operation.failure("read", error))?;
                let secret = String::from_utf8(bytes).map_err(|_| {
                    operation.local_failure(
                        "read",
                        "invalid_utf8",
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Пароль в хранилище имеет неверную кодировку UTF-8.",
                        ),
                    )
                })?;
                Some(secret)
            }
            None => None,
        };
        operation.success();
        Ok(secret)
    }

    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        let mut operation = Operation::begin("set");
        let service = connect(&mut operation)?;
        let collection =
            service.get_default_collection().map_err(|error| operation.failure("get_default", error))?;
        collection.ensure_unlocked().map_err(|error| operation.failure("ensure_unlocked", error))?;
        collection
            .create_item(key, attributes(key), secret.as_bytes(), true, "text/plain; charset=utf-8")
            .map_err(|error| operation.failure("create_item", error))?;
        operation.success();
        Ok(())
    }

    fn delete(&self, key: &str) -> io::Result<()> {
        let mut operation = Operation::begin("delete");
        let service = connect(&mut operation)?;
        let collection =
            service.get_default_collection().map_err(|error| operation.failure("get_default", error))?;
        collection.ensure_unlocked().map_err(|error| operation.failure("ensure_unlocked", error))?;
        let items =
            collection.search_items(attributes(key)).map_err(|error| operation.failure("search", error))?;
        for item in items {
            item.delete().map_err(|error| operation.failure("delete", error))?;
        }
        operation.success();
        Ok(())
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
            if self.emitted {
                return;
            }
            self.emitted = true;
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
            self.emit("unfinished", Failure { category: "other", dbus_code: "unknown" });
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
