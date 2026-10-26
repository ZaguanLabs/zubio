use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, Request, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};

use super::{
    Issue,
    manifest::{Case, Manifest},
};

pub(super) struct Target {
    address: SocketAddr,
    pub tls: bool,
}

impl Target {
    pub fn parse(value: &str) -> Result<Self, Issue> {
        let invalid = || Issue {
            code: "E_VERIFY_TARGET",
            case: None,
        };
        let uri = value.parse::<Uri>().map_err(|_| invalid())?;
        let tls = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => return Err(invalid()),
        };
        let authority = super::manifest::authority(uri.authority().ok_or_else(invalid)?.as_str())
            .map_err(|_| invalid())?;
        if value.contains('@')
            || value.contains('#')
            || uri.path_and_query().is_some_and(|p| p.as_str() != "/")
        {
            return Err(invalid());
        }
        let ip = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map_err(|_| invalid())?;
        Ok(Self {
            address: SocketAddr::new(ip, uri.port_u16().unwrap_or(if tls { 443 } else { 80 })),
            tls,
        })
    }
}

pub(super) fn tls_config(
    pem: Option<&[u8]>,
    needed: bool,
) -> Result<Option<Arc<ClientConfig>>, Issue> {
    let invalid = || Issue {
        code: "E_VERIFY_TRUST",
        case: None,
    };
    let Some(pem) = pem else {
        return if needed { Err(invalid()) } else { Ok(None) };
    };
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if certs.is_empty() {
        return Err(invalid());
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|_| invalid())?;
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Some(Arc::new(config)))
}

pub(super) struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub trailers: HeaderMap,
    pub body_bytes: u64,
    pub body_sha256: String,
}

pub(super) async fn fetch(
    target: &Target,
    case: &Case,
    manifest: &Manifest,
    tls: Option<&Arc<ClientConfig>>,
) -> Result<Response, &'static str> {
    let work = async {
        let socket = TcpStream::connect(target.address)
            .await
            .map_err(|_| "E_VERIFY_CONNECT")?;
        if target.tls {
            let connector = tokio_rustls::TlsConnector::from(tls.ok_or("E_VERIFY_TRUST")?.clone());
            let socket = connector
                .connect(case.server_name.clone(), socket)
                .await
                .map_err(|_| "E_VERIFY_TLS")?;
            request(socket, case, manifest.body_bytes).await
        } else {
            request(socket, case, manifest.body_bytes).await
        }
    };
    tokio::time::timeout(Duration::from_millis(manifest.request_timeout_ms), work)
        .await
        .map_err(|_| "E_VERIFY_REQUEST_TIMEOUT")?
}

// Aborting a timed-out comparison must also close the dispatcher's physical IO.
struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn request<T>(socket: T, case: &Case, body_limit: u64) -> Result<Response, &'static str>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .http09_responses(false)
        .max_headers(96)
        .max_header_size(65_536)
        .max_buf_size(65_536)
        .allow_spaces_after_header_name_in_responses(false)
        .allow_obsolete_multiline_headers_in_responses(false)
        .ignore_invalid_headers_in_responses(false)
        .handshake(TokioIo::new(socket))
        .await
        .map_err(|_| "E_VERIFY_PROTOCOL")?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let mut request = Request::builder()
        .method(case.method.clone())
        .uri(case.uri.clone())
        .body(Empty::<Bytes>::new())
        .map_err(|_| "E_VERIFY_REQUEST")?;
    *request.headers_mut() = case.headers.clone();
    request
        .headers_mut()
        .insert(header::HOST, case.authority.clone());
    request
        .headers_mut()
        .insert(header::CONNECTION, http::HeaderValue::from_static("close"));
    request
        .headers_mut()
        .entry(header::ACCEPT_ENCODING)
        .or_insert(http::HeaderValue::from_static("identity"));
    let invalid_information = tokio_util::sync::CancellationToken::new();
    let callback_invalid = invalid_information.clone();
    let informational_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    hyper::ext::on_informational(&mut request, move |response| {
        if informational_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 8
            || response.headers().contains_key(header::CONTENT_LENGTH)
            || response.headers().contains_key(header::TRANSFER_ENCODING)
        {
            callback_invalid.cancel();
        }
    });
    let response = tokio::select! {
        biased;
        _ = invalid_information.cancelled() => return Err("E_VERIFY_PROTOCOL"),
        response = sender.send_request(request) => response.map_err(|_| "E_VERIFY_PROTOCOL")?,
    };
    if invalid_information.is_cancelled() {
        return Err("E_VERIFY_PROTOCOL");
    }
    if response.status().is_informational() {
        return Err("E_VERIFY_PROTOCOL");
    }
    let (parts, mut body) = response.into_parts();
    let length =
        crate::framing::response(&parts.headers, parts.version).map_err(|_| "E_VERIFY_PROTOCOL")?;
    if parts.status == http::StatusCode::NO_CONTENT
        && (length.is_some() || parts.headers.contains_key(header::TRANSFER_ENCODING))
        || parts.status == http::StatusCode::RESET_CONTENT && length.is_some_and(|n| n != 0)
    {
        return Err("E_VERIFY_PROTOCOL");
    }
    let mut bytes = 0u64;
    let mut hash = Sha256::new();
    let mut trailers = HeaderMap::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| "E_VERIFY_BODY_IO")?;
        match frame.into_data() {
            Ok(data) => {
                bytes = bytes
                    .checked_add(data.len() as u64)
                    .ok_or("E_VERIFY_BODY_LIMIT")?;
                if bytes > body_limit {
                    return Err("E_VERIFY_BODY_LIMIT");
                }
                if parts.status == http::StatusCode::RESET_CONTENT && bytes != 0 {
                    return Err("E_VERIFY_PROTOCOL");
                }
                hash.update(data);
            }
            Err(frame) => {
                let values = frame.into_trailers().map_err(|_| "E_VERIFY_PROTOCOL")?;
                trailers = values;
            }
        }
    }
    Ok(Response {
        status: parts.status.as_u16(),
        headers: parts.headers,
        trailers,
        body_bytes: bytes,
        body_sha256: hash.finalize().iter().map(|b| format!("{b:02x}")).collect(),
    })
}
