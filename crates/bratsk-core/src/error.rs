use std::io;

/// Ошибки ядра. Тексты на русском — они попадают в окно лога.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] io::Error),

    #[error("прокси-сервер {addr} недоступен: {source}")]
    ProxyUnreachable { addr: String, source: io::Error },

    #[error("прокси отклонил аутентификацию: {0}")]
    ProxyAuth(String),

    #[error("прокси запретил соединение: {0}")]
    ProxyDenied(String),

    #[error("ошибка протокола прокси: {0}")]
    Protocol(String),

    #[error("ошибка TLS: {0}")]
    Tls(String),

    #[error("ошибка конфигурации: {0}")]
    Config(String),

    #[error("истекло время ожидания: {0}")]
    Timeout(&'static str),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
