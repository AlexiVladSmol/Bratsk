//! Постоянное хранилище Secret Service (GNOME Keyring, совместимый KWallet).
//! Используется только default-коллекция; session-коллекция и память не заменяют её.

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use secret_service::blocking::SecretService;
use secret_service::{EncryptionType, Error};

use super::SecretStore;

pub struct SecretServiceStore;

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

fn connect() -> io::Result<SecretService<'static>> {
    let connection = zbus::blocking::connection::Builder::session()
        .and_then(|builder| builder.method_timeout(Duration::from_secs(5)).build())
        .map_err(|error| service_error(error.into()))?;
    SecretService::connect_with_existing(EncryptionType::Dh, connection).map_err(service_error)
}

fn attributes(key: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", "bratsk"), ("profile", key)])
}

impl SecretStore for SecretServiceStore {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        let service = connect()?;
        let collection = service.get_default_collection().map_err(service_error)?;
        // Не вызываем диалог разблокировки, который мог бы надолго блокировать GUI.
        collection.ensure_unlocked().map_err(service_error)?;
        let items = collection.search_items(attributes(key)).map_err(service_error)?;
        if items.len() > 1 {
            return Err(io::Error::other(
                "Найдено несколько паролей профиля в Secret Service. Удалите дубликаты в менеджере паролей.",
            ));
        }
        items
            .first()
            .map(|item| {
                item.ensure_unlocked().map_err(service_error)?;
                String::from_utf8(item.get_secret().map_err(service_error)?).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Пароль в хранилище имеет неверную кодировку UTF-8.",
                    )
                })
            })
            .transpose()
    }

    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        let service = connect()?;
        let collection = service.get_default_collection().map_err(service_error)?;
        collection.ensure_unlocked().map_err(service_error)?;
        collection
            .create_item(key, attributes(key), secret.as_bytes(), true, "text/plain; charset=utf-8")
            .map_err(service_error)?;
        Ok(())
    }

    fn delete(&self, key: &str) -> io::Result<()> {
        let service = connect()?;
        let collection = service.get_default_collection().map_err(service_error)?;
        collection.ensure_unlocked().map_err(service_error)?;
        for item in collection.search_items(attributes(key)).map_err(service_error)? {
            item.delete().map_err(service_error)?;
        }
        Ok(())
    }

    fn persistent(&self) -> bool {
        true
    }
}
