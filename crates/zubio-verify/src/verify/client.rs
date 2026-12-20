use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use http::{HeaderMap, Request, Uri, header};
use http_body_util::{BodyExt, Full};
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
    http2: bool,
}

impl Target {
    pub fn parse(value: &str, http2: bool) -> Result<Self, Issue> {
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
            http2,
        })
    }
}

pub(super) fn tls_config(
    pem: Option<&[u8]>,
    needed: bool,
    http2: bool,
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
    let mut config = ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![if http2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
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
            let config = tls.ok_or("E_VERIFY_TRUST")?;
            let connector = tokio_rustls::TlsConnector::from(config.clone());
            let socket = connector
                .connect(case.server_name.clone(), socket)
                .await
                .map_err(|_| "E_VERIFY_TLS")?;
            if target.http2 {
                if socket.get_ref().1.alpn_protocol() != Some(b"h2") {
                    return Err("E_VERIFY_ALPN");
                }
                return request_http2(socket, case, manifest.body_bytes).await;
            }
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
        .body(Full::new(case.request_body.clone()))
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
    check_head(&parts)?;
    let mut bytes = 0u64;
    let mut hash = Sha256::new();
    let mut trailers = HeaderMap::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| "E_VERIFY_BODY_IO")?;
        match frame.into_data() {
            Ok(data) => {
                bytes = count_body(bytes, data.len(), body_limit, parts.status, &case.method)?;
                hash.update(data);
            }
            Err(frame) => {
                trailers = frame.into_trailers().map_err(|_| "E_VERIFY_PROTOCOL")?;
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

fn check_head(parts: &http::response::Parts) -> Result<Option<u64>, &'static str> {
    let length =
        crate::framing::response(&parts.headers, parts.version).map_err(|_| "E_VERIFY_PROTOCOL")?;
    if parts.status == http::StatusCode::NO_CONTENT
        && (length.is_some() || parts.headers.contains_key(header::TRANSFER_ENCODING))
        || parts.status == http::StatusCode::RESET_CONTENT && length.is_some_and(|n| n != 0)
    {
        return Err("E_VERIFY_PROTOCOL");
    }
    Ok(length)
}

fn count_body(
    bytes: u64,
    count: usize,
    limit: u64,
    status: http::StatusCode,
    method: &http::Method,
) -> Result<u64, &'static str> {
    let bytes = bytes
        .checked_add(count as u64)
        .filter(|n| *n <= limit)
        .ok_or("E_VERIFY_BODY_LIMIT")?;
    if bytes != 0 && (method == http::Method::HEAD || matches!(status.as_u16(), 204 | 205 | 304)) {
        return Err("E_VERIFY_PROTOCOL");
    }
    Ok(bytes)
}

async fn request_http2<T>(socket: T, case: &Case, body_limit: u64) -> Result<Response, &'static str>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use std::{future::poll_fn, pin::Pin, task::Poll};
    let (mut client, connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(65536)
        .max_send_buffer_size(65536)
        .max_concurrent_reset_streams(32)
        .max_local_error_reset_streams(Some(32))
        .handshake::<_, bytes::Bytes>(socket)
        .await
        .map_err(|_| "E_VERIFY_PROTOCOL")?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let uri = Uri::builder()
        .scheme("https")
        .authority(case.authority.to_str().map_err(|_| "E_VERIFY_REQUEST")?)
        .path_and_query(case.uri.path_and_query().ok_or("E_VERIFY_REQUEST")?.clone())
        .build()
        .map_err(|_| "E_VERIFY_REQUEST")?;
    let mut request = Request::builder()
        .method(case.method.clone())
        .uri(uri)
        .version(http::Version::HTTP_2)
        .body(())
        .map_err(|_| "E_VERIFY_REQUEST")?;
    *request.headers_mut() = case.headers.clone();
    request
        .headers_mut()
        .entry(header::ACCEPT_ENCODING)
        .or_insert(http::HeaderValue::from_static("identity"));
    let empty = case.request_body.is_empty();
    if !empty {
        request.headers_mut().insert(
            header::CONTENT_LENGTH,
            http::HeaderValue::from(case.request_body.len()),
        );
    }
    let (mut response, mut stream) = client
        .send_request(request, empty)
        .map_err(|_| "E_VERIFY_PROTOCOL")?;
    if !empty {
        // The entire manifest body is bounded to 64 KiB before any connection.
        stream
            .send_data(case.request_body.clone(), true)
            .map_err(|_| "E_VERIFY_REQUEST")?;
    }
    let mut count = 0;
    let response = poll_fn(|cx| {
        while let Poll::Ready(Some(head)) = response.poll_informational(cx) {
            let head = head.map_err(|_| "E_VERIFY_PROTOCOL")?;
            count += 1;
            if count > 8
                || head.headers().len() > 96
                || head.headers().contains_key(header::CONTENT_LENGTH)
                || head.headers().contains_key(header::TRANSFER_ENCODING)
            {
                return Poll::Ready(Err("E_VERIFY_PROTOCOL"));
            }
        }
        Pin::new(&mut response)
            .poll(cx)
            .map_err(|_| "E_VERIFY_PROTOCOL")
    })
    .await?;
    let (parts, mut body) = response.into_parts();
    if parts.headers.len() > 96 || parts.status.is_informational() {
        return Err("E_VERIFY_PROTOCOL");
    }
    let length = check_head(&parts)?;
    let mut bytes = 0;
    let mut hash = Sha256::new();
    while let Some(data) = body.data().await {
        let data = data.map_err(|_| "E_VERIFY_BODY_IO")?;
        bytes = count_body(bytes, data.len(), body_limit, parts.status, &case.method)?;
        hash.update(&data);
        body.flow_control()
            .release_capacity(data.len())
            .map_err(|_| "E_VERIFY_PROTOCOL")?;
    }
    if case.method != http::Method::HEAD
        && parts.status != http::StatusCode::NOT_MODIFIED
        && length.is_some_and(|expected| bytes != expected)
    {
        return Err("E_VERIFY_PROTOCOL");
    }
    let trailers = body
        .trailers()
        .await
        .map_err(|_| "E_VERIFY_BODY_IO")?
        .unwrap_or_default();
    if trailers.len() > 96
        || trailers.contains_key(header::CONTENT_LENGTH)
        || trailers.contains_key(header::TRANSFER_ENCODING)
    {
        return Err("E_VERIFY_PROTOCOL");
    }
    Ok(Response {
        status: parts.status.as_u16(),
        headers: parts.headers,
        trailers,
        body_bytes: bytes,
        body_sha256: hash.finalize().iter().map(|b| format!("{b:02x}")).collect(),
    })
}
