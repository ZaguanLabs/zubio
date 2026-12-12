//! Test-only packet observations; never print ticket/session contents.
#![allow(dead_code)]
use rustls::{
    client::{
        ClientSessionMemoryCache, ClientSessionStore, Tls12ClientSessionValue,
        Tls13ClientSessionValue,
    },
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    fmt,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Keep client-side ticket expiry from hiding a server-side expiry result.
#[derive(Debug, Default)]
pub struct ClientClock(pub AtomicUsize);
impl rustls::time_provider::TimeProvider for ClientClock {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        let now = rustls::pki_types::UnixTime::now().as_secs();
        Some(rustls::pki_types::UnixTime::since_unix_epoch(
            Duration::from_secs(now.saturating_sub(self.0.load(Ordering::SeqCst) as u64)),
        ))
    }
}
pub struct Observed {
    cache: ClientSessionMemoryCache,
    pub offered: AtomicUsize,
    pub tickets: AtomicUsize,
}
impl Observed {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            cache: ClientSessionMemoryCache::new(32),
            offered: AtomicUsize::new(0),
            tickets: AtomicUsize::new(0),
        })
    }
    pub fn offers(&self) -> usize {
        self.offered.load(Ordering::SeqCst)
    }
}
impl fmt::Debug for Observed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObservedSessions([redacted])")
    }
}
impl ClientSessionStore for Observed {
    fn set_kx_hint(&self, n: ServerName<'static>, g: rustls::NamedGroup) {
        self.cache.set_kx_hint(n, g)
    }
    fn kx_hint(&self, n: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        self.cache.kx_hint(n)
    }
    fn set_tls12_session(&self, n: ServerName<'static>, v: Tls12ClientSessionValue) {
        self.cache.set_tls12_session(n, v)
    }
    fn tls12_session(&self, n: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        let value = self.cache.tls12_session(n);
        if value.is_some() {
            self.offered.fetch_add(1, Ordering::SeqCst);
        }
        value
    }
    fn remove_tls12_session(&self, n: &ServerName<'static>) {
        self.cache.remove_tls12_session(n)
    }
    fn insert_tls13_ticket(&self, n: ServerName<'static>, v: Tls13ClientSessionValue) {
        self.tickets.fetch_add(1, Ordering::SeqCst);
        self.cache.insert_tls13_ticket(n, v)
    }
    fn take_tls13_ticket(&self, n: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        let value = self.cache.take_tls13_ticket(n);
        if value.is_some() {
            self.offered.fetch_add(1, Ordering::SeqCst);
        }
        value
    }
}

pub fn client(
    cert: &[u8],
    version: &'static rustls::SupportedProtocolVersion,
    store: Arc<Observed>,
) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(cert)?)?;
    let mut client =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_protocol_versions(&[version])?
            .with_root_certificates(roots)
            .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    client.resumption = rustls::client::Resumption::store(store);
    Ok(Arc::new(client))
}

pub async fn request(
    address: SocketAddr,
    client: Arc<rustls::ClientConfig>,
    name: &'static str,
    authority: &str,
) -> Result<(rustls::HandshakeKind, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(4), async {
        let mut tls = tokio_rustls::TlsConnector::from(client)
            .connect(
                ServerName::try_from(name)?,
                tokio::net::TcpStream::connect(address).await?,
            )
            .await?;
        let kind = tls
            .get_ref()
            .1
            .handshake_kind()
            .ok_or("handshake kind missing")?;
        tls.write_all(
            format!("GET /data.txt HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        let mut body = String::new();
        tls.take(16384).read_to_string(&mut body).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((kind, body))
    })
    .await?
}
