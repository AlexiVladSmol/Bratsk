use std::io;

/// Категория сбоя проверки профиля.
///
/// Используется для явного разделения результатов «Проверить» на DNS, TCP,
/// TLS/CA, авторизацию и отказ CONNECT; таймауты дополнительно отмечаются
/// [`Error::is_timeout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CheckErrorKind {
    Dns,
    Tcp,
    TlsCa,
    Auth,
    ConnectDenied,
    Timeout,
    Protocol,
    Config,
    Other,
}

impl CheckErrorKind {
    /// Короткая подпись категории для интерфейса и журнала.
    pub fn label(self) -> &'static str {
        match self {
            Self::Dns => "DNS",
            Self::Tcp => "TCP",
            Self::TlsCa => "TLS/CA",
            Self::Auth => "авторизация",
            Self::ConnectDenied => "отказ CONNECT",
            Self::Timeout => "таймаут",
            Self::Protocol => "протокол",
            Self::Config => "конфигурация",
            Self::Other => "ошибка",
        }
    }
}

/// Ошибки ядра. Тексты на русском — они попадают в окно лога.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("DNS: не удалось разрешить имя прокси «{host}»: {source}")]
    Dns { host: String, source: io::Error },

    #[error("TCP: прокси-сервер {addr} недоступен: {source}")]
    ProxyUnreachable { addr: String, source: io::Error },

    #[error("авторизация: прокси отклонил аутентификацию: {0}")]
    ProxyAuth(String),

    #[error("отказ CONNECT: прокси запретил соединение: {0}")]
    ProxyDenied(String),

    #[error("протокол: ошибка протокола прокси: {0}")]
    Protocol(String),

    #[error("TLS/CA: ошибка TLS: {0}")]
    Tls(String),

    #[error("конфигурация: {0}")]
    Config(String),

    #[error("таймаут: истекло время ожидания: {0}")]
    Timeout(&'static str),

    #[error("TCP: ошибка ввода-вывода: {0}")]
    Io(#[from] io::Error),
}

impl Error {
    /// Категория сбоя для результата проверки профиля.
    pub fn check_kind(&self) -> CheckErrorKind {
        match self {
            Error::Dns { .. } => CheckErrorKind::Dns,
            Error::ProxyUnreachable { .. } => CheckErrorKind::Tcp,
            Error::ProxyAuth(_) => CheckErrorKind::Auth,
            Error::ProxyDenied(_) => CheckErrorKind::ConnectDenied,
            Error::Protocol(_) => CheckErrorKind::Protocol,
            Error::Tls(_) => CheckErrorKind::TlsCa,
            Error::Config(_) => CheckErrorKind::Config,
            Error::Timeout(_) => CheckErrorKind::Timeout,
            Error::Io(_) => CheckErrorKind::Tcp,
        }
    }

    /// Короткая подпись категории сбоя.
    pub fn check_label(&self) -> &'static str {
        self.check_kind().label()
    }

    /// Отличает таймаут TCP-подключения или рукопожатия от других сбоев.
    pub fn is_timeout(&self) -> bool {
        match self {
            Error::Timeout(_) => true,
            Error::ProxyUnreachable { source, .. } => source.kind() == io::ErrorKind::TimedOut,
            Error::Dns { source, .. } => source.kind() == io::ErrorKind::TimedOut,
            Error::Io(source) => source.kind() == io::ErrorKind::TimedOut,
            _ => false,
        }
    }

    /// Применяет очистку текста ко всем сообщениям, не меняя категорию сбоя.
    ///
    /// Нужна перед показом ошибки проверки, чтобы учётные данные профиля не
    /// попали в интерфейс и журнал даже при нестандартном ответе прокси.
    pub fn redact(self, f: impl Fn(&str) -> String) -> Self {
        match self {
            Error::Dns { host, source } => {
                Error::Dns { host: f(&host), source: io::Error::new(source.kind(), f(&source.to_string())) }
            }
            Error::ProxyUnreachable { addr, source } => Error::ProxyUnreachable {
                addr: f(&addr),
                source: io::Error::new(source.kind(), f(&source.to_string())),
            },
            Error::ProxyAuth(s) => Error::ProxyAuth(f(&s)),
            Error::ProxyDenied(s) => Error::ProxyDenied(f(&s)),
            Error::Protocol(s) => Error::Protocol(f(&s)),
            Error::Tls(s) => Error::Tls(f(&s)),
            Error::Config(s) => Error::Config(f(&s)),
            Error::Timeout(s) => Error::Timeout(s),
            Error::Io(e) => Error::Io(io::Error::new(e.kind(), f(&e.to_string()))),
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
