//! Постоянное хранилище Secret Service (GNOME Keyring, совместимый KWallet).
//! Используется только default-коллекция; session-коллекция и память не заменяют её.
//!
//! Соединение с D-Bus и сессия Secret Service переиспользуются в пределах
//! ограниченного времени жизни, а после разрыва D-Bus или смены владельца
//! службы переподключаются с однократным повтором идемпотентной операции.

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

struct CachedService {
    connection: zbus::Connection,
    service: SecretService<'static>,
    created: Instant,
}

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

    fn connect_cached(&self) -> io::Result<CachedService> {
        let builder = zbus::connection::Builder::session().method_timeout(Duration::from_secs(5));
        let connection = zbus::block_on(builder.build()).map_err(|error| service_error(error.into()))?;
        let service = SecretService::connect_with_existing(EncryptionType::Dh, connection.clone())
            .map_err(service_error)?;
        self.connections.fetch_add(1, Ordering::Relaxed);
        Ok(CachedService { connection, service, created: Instant::now() })
    }

    fn with_service<T>(
        &self,
        mut operation: impl FnMut(&SecretService<'static>) -> Result<T, OpError>,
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
            *cache = Some(self.connect_cached()?);
            fresh = true;
        }
        let first = operation(&cache.as_ref().expect("соединение открыто").service);
        match first {
            Ok(value) => Ok(value),
            Err(error) => {
                let reconnect =
                    !fresh && cache.as_ref().is_some_and(|cached| is_reconnectable(&error, cached));
                if reconnect {
                    *cache = None;
                    let replacement = self.connect_cached()?;
                    match operation(&replacement.service) {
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

fn is_reconnectable(error: &OpError, cached: &CachedService) -> bool {
    if cached.connection.is_closed() {
        return true;
    }
    match error {
        OpError::Service(error) => matches!(
            error,
            Error::Zbus(_)
                | Error::ZbusFdo(_)
                | Error::Crypto(_)
                | Error::PromptDisconnected
                | Error::Unavailable
        ),
        OpError::Other(_) => false,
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

impl SecretStore for SecretServiceStore {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        self.with_service(|service| {
            let collection = service.get_default_collection()?;
            // Не вызываем диалог разблокировки, который мог бы надолго блокировать GUI.
            collection.ensure_unlocked()?;
            let items = collection.search_items(attributes(key))?;
            if items.len() > 1 {
                return Err(OpError::Other(io::Error::other(
                    "Найдено несколько паролей профиля в Secret Service. Удалите дубликаты в менеджере паролей.",
                )));
            }
            match items.first() {
                None => Ok(None),
                Some(item) => {
                    item.ensure_unlocked()?;
                    let secret = item.get_secret()?;
                    match String::from_utf8(secret) {
                        Ok(text) => Ok(Some(text)),
                        Err(_) => Err(OpError::Other(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Пароль в хранилище имеет неверную кодировку UTF-8.",
                        ))),
                    }
                }
            }
        })
    }

    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        self.with_service(|service| {
            let collection = service.get_default_collection()?;
            collection.ensure_unlocked()?;
            collection.create_item(
                key,
                attributes(key),
                secret.as_bytes(),
                true,
                "text/plain; charset=utf-8",
            )?;
            Ok(())
        })
    }

    fn delete(&self, key: &str) -> io::Result<()> {
        self.with_service(|service| {
            let collection = service.get_default_collection()?;
            collection.ensure_unlocked()?;
            for item in collection.search_items(attributes(key))? {
                item.delete()?;
            }
            Ok(())
        })
    }

    fn persistent(&self) -> bool {
        true
    }
}
