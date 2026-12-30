//! Ядро Bratsk.
//!
//! Этап 1: профили прокси, upstream-коннекторы (HTTP CONNECT, SOCKS5, оба
//! опционально поверх TLS) и локальный прокси-сервер (HTTP + SOCKS5 на
//! 127.0.0.1), который заворачивает соединения в выбранный профиль.

pub mod config;
pub mod dialer;
pub mod error;
pub mod inbound;
pub mod relay;
pub mod stream;
pub mod target;
pub mod upstream;

mod httputil;
mod tls_split;

pub use config::{default_bypass, default_listen, Config, ProxyKind, ProxyProfile};
pub use error::{CheckErrorKind, Error, Result};
pub use target::TargetAddr;
pub use upstream::Upstream;
