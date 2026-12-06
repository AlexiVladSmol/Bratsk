use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::{Error, Result};

pub(super) fn connector(extra_ca: Option<&Path>) -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = extra_ca {
        let certs = CertificateDer::pem_file_iter(path)
            .map_err(|e| Error::Config(format!("сертификат {}: {e}", path.display())))?;
        let mut added = 0;
        for c in certs {
            let c = c.map_err(|e| Error::Config(format!("сертификат {}: {e}", path.display())))?;
            roots.add(c).map_err(|e| Error::Config(format!("сертификат {}: {e}", path.display())))?;
            added += 1;
        }
        if added == 0 {
            return Err(Error::Config(format!("в {} нет сертификатов", path.display())));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub(super) async fn handshake(
    conn: &TlsConnector,
    server_name: &str,
    tcp: TcpStream,
) -> Result<TlsStream<TcpStream>> {
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|_| Error::Tls(format!("некорректное имя сервера {server_name:?}")))?;
    conn.connect(name, tcp).await.map_err(|e| Error::Tls(format!("{server_name}: {e}")))
}
