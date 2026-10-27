//! Bounded listener/runtime integration. Protocol syntax belongs to dependencies.

mod acceptance;
mod fpm;
mod h1;
mod h2;
mod proxy;
mod response_headers;

use std::{
    collections::BTreeMap,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, Version, header};
use serde::Serialize;
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{self, Handler, Limits, Listener, ValidatedConfig},
    routing::{self, Target},
    static_files::{Representation, StaticFiles, StaticRequest},
    streaming::Payload,
};

struct Generation {
    id: u64,
    config: ValidatedConfig,
    files: BTreeMap<(usize, usize), StaticFiles>,
    pools: BTreeMap<(usize, usize), Arc<proxy::Pool>>,
    fpm: BTreeMap<(usize, usize), fpm::Mapping>,
    spool_root: Option<Arc<crate::source::ReadRoot>>,
    hosts: BTreeMap<String, usize>,
    tls: Arc<rustls::ServerConfig>,
    retired: CancellationToken,
    tls_expiry_unix: Option<i64>,
    response_headers: response_headers::Policies,
}

fn failure(message: &'static str) -> io::Error {
    io::Error::other(message)
}

impl Generation {
    fn prepare(path: &Path, id: u64) -> io::Result<Self> {
        let config = config::load(path)
            .map_err(|_| failure("configuration rejected; use check for located diagnostics"))?;
        config.preflight().map_err(|_| {
            failure("resource/TLS preflight rejected; use check for located diagnostics")
        })?;
        let mut files = BTreeMap::new();
        let mut pools = BTreeMap::new();
        let mut fpm = BTreeMap::new();
        let mut spool_root = None;
        let mut hosts = BTreeMap::new();
        let mut resolver = rustls::server::ResolvesServerCertUsingSni::new();
        let mut tls_expiry_unix: Option<i64> = None;
        for (site_index, site) in config.sites().enumerate() {
            for name in &site.names {
                hosts.insert(name.clone(), site_index);
            }
            if let Some(tls) = &site.tls {
                let key = config::load_tls_key(tls, &site.names)
                    .map_err(|_| failure("TLS material rejected"))?;
                use x509_parser::prelude::{FromDer, X509Certificate};
                for certificate in &key.cert {
                    let (_, certificate) = X509Certificate::from_der(certificate.as_ref())
                        .map_err(|_| failure("TLS validity rejected"))?;
                    let expiry = certificate.validity().not_after.timestamp();
                    tls_expiry_unix =
                        Some(tls_expiry_unix.map_or(expiry, |current| current.min(expiry)));
                }
                for name in &site.names {
                    resolver
                        .add(name, key.clone())
                        .map_err(|_| failure("TLS name rejected"))?;
                }
            }
            for (route_index, route) in site.routes.iter().enumerate() {
                match &route.get_ref().handler {
                    Handler::Static {
                        root,
                        index,
                        mime_types,
                        cache_control,
                        utf8_text,
                        representation,
                    } => {
                        let root = root.canonicalize()?;
                        let runtime = config.runtime().directory.canonicalize()?;
                        if runtime.starts_with(&root) {
                            return Err(failure("runtime directory is inside a document root"));
                        }
                        for other in config.sites() {
                            if let Some(tls) = &other.tls {
                                for path in [&tls.certificate, &tls.key] {
                                    if path.canonicalize()?.starts_with(&root) {
                                        return Err(failure(
                                            "TLS material is inside a document root",
                                        ));
                                    }
                                }
                            }
                        }
                        files.insert(
                            (site_index, route_index),
                            StaticFiles::new(
                                &root,
                                index,
                                mime_types,
                                cache_control,
                                *utf8_text,
                                representation,
                            )?,
                        );
                    }
                    Handler::Proxy { upstream, .. } | Handler::ApacheFallback { upstream, .. } => {
                        let upstream = config
                            .upstreams()
                            .find(|candidate| candidate.name == *upstream)
                            .ok_or_else(|| failure("HTTP upstream reference missing"))?;
                        pools.insert((site_index, route_index), proxy::Pool::new(upstream));
                    }
                    Handler::Fastcgi {
                        upstream,
                        script,
                        script_name,
                        document_root,
                        request_buffering,
                        path_info,
                        authorization,
                    } => {
                        let upstream = config
                            .upstreams()
                            .find(|candidate| candidate.name == *upstream)
                            .ok_or_else(|| failure("FastCGI upstream reference missing"))?;
                        pools.insert((site_index, route_index), proxy::Pool::new(upstream));
                        fpm.insert(
                            (site_index, route_index),
                            fpm::Mapping::prepare(
                                script,
                                script_name,
                                document_root.as_deref(),
                                *path_info,
                                *authorization,
                                *request_buffering,
                            )?,
                        );
                        if spool_root.is_none() {
                            let root = crate::source::ReadRoot::new(&config.runtime().directory)?;
                            use std::os::unix::fs::{MetadataExt, PermissionsExt};
                            let metadata = root.open(Path::new(""))?.metadata()?;
                            if metadata.uid() != rustix::process::geteuid().as_raw()
                                || metadata.permissions().mode() & 0o777 != 0o700
                            {
                                return Err(failure("pinned spool directory permissions rejected"));
                            }
                            drop(root.anonymous()?);
                            spool_root = Some(Arc::new(root));
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| failure("TLS provider configuration rejected"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let response_headers = response_headers::Policies::prepare(&config)?;
        Ok(Self {
            id,
            config,
            files,
            pools,
            fpm,
            spool_root,
            hosts,
            tls: Arc::new(tls),
            retired: CancellationToken::new(),
            tls_expiry_unix,
            response_headers,
        })
    }
}

#[derive(Default)]
struct Peer {
    connections: u32,
    requests: u32,
}

struct State {
    generation: RwLock<Arc<Generation>>,
    connections: Arc<Semaphore>,
    requests: Arc<Semaphore>,
    upstream_connections: Arc<Semaphore>,
    spool_bytes: Arc<Semaphore>,
    spool_uploads: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
    blocking: Arc<Semaphore>,
    peers: Mutex<BTreeMap<IpAddr, Peer>>,
    limits: Limits,
    stop: CancellationToken,
    stats: Counters,
    dropped_logs: tracing_appender::non_blocking::ErrorCounter,
}

#[derive(Default)]
struct Counters {
    accept_errors: AtomicU64,
    accept_resource_errors: AtomicU64,
    control_accept_errors: AtomicU64,
    listeners_under_pressure: Arc<AtomicU64>,
    request_ids: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    requests: AtomicU64,
    completed: AtomicU64,
    partial: AtomicU64,
}

#[derive(Serialize)]
struct Status {
    ready: bool,
    accept_errors: u64,
    accept_resource_errors: u64,
    control_accept_errors: u64,
    listeners_under_pressure: u64,
    generation: u64,
    connections: usize,
    active_requests: usize,
    upstream_connections: usize,
    buffer_reserved_bytes: u64,
    spool_reserved_bytes: u64,
    spool_uploads_active: usize,
    blocking_tasks_active: usize,
    handshakes_active: usize,
    accepted: u64,
    rejected: u64,
    requests: u64,
    completed: u64,
    partial: u64,
    dropped_logs: usize,
    tls_expiry_unix: Option<i64>,
    tls_expiring_within_30_days: bool,
    pools_total: usize,
    pools: Vec<PoolStatus>,
}

#[derive(Serialize)]
struct PoolStatus {
    site: usize,
    route: usize,
    #[serde(flatten)]
    stats: proxy::Snapshot,
}

impl State {
    fn reject_request(&self, status: StatusCode, protocol: &'static str) {
        self.stats.rejected.fetch_add(1, Ordering::Relaxed);
        let id = self
            .stats
            .request_ids
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if self.generation().config.logging().access {
            tracing::info!(target: "zubio", event = "request_rejected", request_id = id, status = status.as_u16(), protocol);
        }
    }
    fn generation(&self) -> Arc<Generation> {
        self.generation
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    fn peer(&self, ip: IpAddr, connection: bool) -> Result<(), StatusCode> {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let peer = peers.entry(ip).or_default();
        let (count, limit) = if connection {
            (&mut peer.connections, self.limits.per_peer_connections)
        } else {
            (&mut peer.requests, self.limits.per_peer_requests)
        };
        if *count >= limit {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        *count += 1;
        Ok(())
    }
    fn release_peer(&self, ip: IpAddr, connection: bool) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(peer) = peers.get_mut(&ip) {
            let count = if connection {
                &mut peer.connections
            } else {
                &mut peer.requests
            };
            *count = count.saturating_sub(1);
            if peer.connections == 0 && peer.requests == 0 {
                peers.remove(&ip);
            }
        }
    }
    fn status(&self) -> Status {
        let load = |v: &AtomicU64| v.load(Ordering::Relaxed);
        let generation = self.generation();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        Status {
            ready: !self.stop.is_cancelled()
                && load(&self.stats.listeners_under_pressure) == 0
                && generation
                    .tls_expiry_unix
                    .is_none_or(|expiry| i64::try_from(now).is_ok_and(|now| expiry > now)),
            generation: generation.id,
            accept_errors: load(&self.stats.accept_errors),
            accept_resource_errors: load(&self.stats.accept_resource_errors),
            control_accept_errors: load(&self.stats.control_accept_errors),
            listeners_under_pressure: load(&self.stats.listeners_under_pressure),
            connections: self.limits.connections as usize - self.connections.available_permits(),
            active_requests: self.limits.active_requests as usize
                - self.requests.available_permits(),
            upstream_connections: self.limits.upstream_connections as usize
                - self.upstream_connections.available_permits(),
            buffer_reserved_bytes: self
                .limits
                .buffered_bytes
                .saturating_sub(self.buffers.available_permits() as u64),
            spool_reserved_bytes: self
                .limits
                .spool_bytes
                .saturating_sub(self.spool_bytes.available_permits() as u64),
            spool_uploads_active: self.limits.spool_uploads as usize
                - self.spool_uploads.available_permits(),
            blocking_tasks_active: generation.config.runtime().blocking_tasks as usize
                - self.blocking.available_permits(),
            handshakes_active: self.limits.handshakes as usize
                - self.handshakes.available_permits(),
            accepted: load(&self.stats.accepted),
            rejected: load(&self.stats.rejected),
            requests: load(&self.stats.requests),
            completed: load(&self.stats.completed),
            partial: load(&self.stats.partial),
            dropped_logs: self.dropped_logs.dropped_lines(),
            tls_expiry_unix: generation.tls_expiry_unix,
            tls_expiring_within_30_days: generation.tls_expiry_unix.is_some_and(|expiry| {
                i64::try_from(now.saturating_add(30 * 86400))
                    .is_ok_and(|threshold| expiry <= threshold)
            }),
            pools_total: generation.pools.len(),
            pools: generation
                .pools
                .iter()
                .take(128)
                .map(|(&(site, route), pool)| PoolStatus {
                    site,
                    route,
                    stats: pool.snapshot(),
                })
                .collect(),
        }
    }
    fn buffer(self: &Arc<Self>, count: u32) -> Result<OwnedSemaphorePermit, StatusCode> {
        self.buffers
            .clone()
            .try_acquire_many_owned(count)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

struct ConnectionLease {
    state: Arc<State>,
    peer: IpAddr,
    _permit: OwnedSemaphorePermit,
    _buffer: OwnedSemaphorePermit,
}
impl Drop for ConnectionLease {
    fn drop(&mut self) {
        self.state.release_peer(self.peer, true);
    }
}

struct RequestLease {
    state: Arc<State>,
    peer: IpAddr,
    _permit: OwnedSemaphorePermit,
    _buffer: OwnedSemaphorePermit,
    id: u64,
    generation: u64,
    access_log: bool,
    site: usize,
    status: u16,
    bytes: Arc<AtomicU64>,
    complete: bool,
    committed: Arc<AtomicBool>,
    started: std::time::Instant,
}
impl Drop for RequestLease {
    fn drop(&mut self) {
        self.state.release_peer(self.peer, false);
        let counter = if self.complete {
            &self.state.stats.completed
        } else {
            &self.state.stats.partial
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if self.access_log {
            tracing::info!(target: "zubio", event = "request", request_id = self.id, generation = self.generation,
                site = self.site, status = self.status, body_bytes_submitted = self.bytes.load(Ordering::Relaxed), complete = self.complete,
                elapsed_us = self.started.elapsed().as_micros() as u64);
        }
    }
}

#[derive(Clone, Copy)]
struct SocketIdentity {
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
}

struct RequestContext {
    endpoints: SocketIdentity,
    body_limit: u64,
    response_headers_applied: bool,
    generation: Arc<Generation>,
    site: usize,
    route: usize,
    target: Target,
    method: Method,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
    validated_authority: Option<String>,
    secure: bool,
    lease: RequestLease,
}

impl RequestContext {
    fn is_proxy(&self) -> bool {
        self.is_streaming() && !self.generation.fpm.contains_key(&(self.site, self.route))
    }
    fn is_streaming(&self) -> bool {
        self.generation.pools.contains_key(&(self.site, self.route))
    }
    fn begin(
        state: &Arc<State>,
        identity: (SocketIdentity, Option<&str>),
        method: Method,
        uri: Uri,
        version: Version,
        headers: HeaderMap,
        response_policy: &mut Option<response_headers::Selection>,
    ) -> Result<Self, StatusCode> {
        let (endpoints, sni) = identity;
        let peer = endpoints.peer.ip();
        let limits = &state.limits;
        if state.stop.is_cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if headers.len() > limits.header_count as usize {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let header_bytes = headers
            .iter()
            .try_fold(0usize, |size, (name, value)| {
                size.checked_add(name.as_str().len() + value.as_bytes().len() + 4)
            })
            .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
        if header_bytes > limits.header_bytes as usize {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        if uri.to_string().len() > limits.request_target_bytes as usize {
            return Err(StatusCode::URI_TOO_LONG);
        }
        if !matches!(
            version,
            Version::HTTP_10 | Version::HTTP_11 | Version::HTTP_2
        ) {
            return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
        }
        let host = routing::hostname(&headers, &uri, version)?;
        let generation = state.generation();
        let site_index = *generation.hosts.get(&host).ok_or(StatusCode::NOT_FOUND)?;
        if let Some(sni) = sni
            && generation.hosts.get(sni) != Some(&site_index)
        {
            return Err(StatusCode::MISDIRECTED_REQUEST);
        }
        *response_policy = Some(response_headers::Selection {
            generation: generation.clone(),
            site: site_index,
            route: None,
        });
        let site = generation
            .config
            .sites()
            .nth(site_index)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let body_limit = site.limits.body_bytes.unwrap_or(limits.body_bytes);
        if !site.access.permits(peer) {
            return Err(StatusCode::FORBIDDEN);
        }
        if method == Method::CONNECT {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if uri.path() == "*" {
            return Err(if method == Method::OPTIONS {
                StatusCode::METHOD_NOT_ALLOWED
            } else {
                StatusCode::BAD_REQUEST
            });
        }
        let mut target = routing::target(uri.path())?;
        if site.merge_slashes {
            target.merge_slashes();
        }
        let selected = routing::select(site, &target.route_path);
        if let Some(policy) = response_policy {
            policy.route = selected.map(|(index, _)| index);
        }
        let delegated = selected
            .is_some_and(|(_, route)| matches!(route.handler, Handler::ApacheFallback { .. }));
        if !delegated && routing::protected(&target.file_path, &site.well_known) {
            return Err(StatusCode::FORBIDDEN);
        }
        let (route_index, route) = selected.ok_or(StatusCode::NOT_FOUND)?;
        if !route.access.permits(peer) {
            return Err(StatusCode::FORBIDDEN);
        }
        match &route.handler {
            Handler::Deny => return Err(StatusCode::FORBIDDEN),
            Handler::Proxy {
                websocket: false, ..
            }
            | Handler::ApacheFallback {
                websocket: false, ..
            } if proxy::websocket::requested(&headers) => return Err(StatusCode::BAD_REQUEST),
            Handler::Static { .. } if !matches!(method, Method::GET | Method::HEAD) => {
                return Err(StatusCode::METHOD_NOT_ALLOWED);
            }
            _ => {}
        }
        let preserve_authority = delegated
            || matches!(
                route.handler,
                Handler::Proxy {
                    authority_policy: crate::config::ProxyAuthority::ValidatedRequest,
                    ..
                }
            );
        let validated_authority = if preserve_authority {
            Some(routing::validated_request_authority(
                &headers,
                &uri,
                version,
                &site.public_origin,
            )?)
        } else {
            None
        };
        if headers.get_all(header::CONTENT_LENGTH).iter().count() > 1 {
            return Err(StatusCode::BAD_REQUEST);
        }
        if let Some(length) = headers.get(header::CONTENT_LENGTH) {
            if length.is_empty() || !length.as_bytes().iter().all(u8::is_ascii_digit) {
                return Err(StatusCode::BAD_REQUEST);
            }
            let length = length
                .to_str()
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(StatusCode::BAD_REQUEST)?;
            if length > body_limit {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
        }
        if headers.contains_key(header::EXPECT)
            && (headers.get_all(header::EXPECT).iter().count() != 1
                || !headers
                    .get(header::EXPECT)
                    .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue")))
        {
            return Err(StatusCode::EXPECTATION_FAILED);
        }
        let permit = state
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let buffer = state.buffer(limits.stream_buffer_bytes.saturating_mul(2))?;
        state.peer(peer, false)?;
        state.stats.requests.fetch_add(1, Ordering::Relaxed);
        let id = state
            .stats
            .request_ids
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let lease = RequestLease {
            state: state.clone(),
            peer,
            _permit: permit,
            _buffer: buffer,
            id,
            generation: generation.id,
            access_log: generation.config.logging().access,
            site: site_index,
            status: 500,
            bytes: Arc::new(AtomicU64::new(0)),
            complete: false,
            committed: Arc::new(AtomicBool::new(false)),
            started: std::time::Instant::now(),
        };
        let mut context = Self {
            endpoints,
            body_limit,
            response_headers_applied: false,
            validated_authority,
            generation,
            site: site_index,
            route: route_index,
            target,
            method,
            version,
            uri,
            headers,
            secure: sni.is_some(),
            lease,
        };
        if context
            .generation
            .fpm
            .contains_key(&(context.site, context.route))
            && let Err(status) = fpm::parameters(&context, 0)
        {
            context.lease.status = status.as_u16();
            return Err(status);
        }
        Ok(context)
    }

    fn apply_response_headers(&mut self, response: &mut Representation) -> bool {
        if self.response_headers_applied {
            return false;
        }
        self.response_headers_applied = true;
        response_headers::Selection {
            generation: self.generation.clone(),
            site: self.site,
            route: Some(self.route),
        }
        .apply(response)
    }
    async fn representation(
        &self,
        upload: Option<proxy::Upload>,
    ) -> Result<Representation, StatusCode> {
        let site = self
            .generation
            .config
            .sites()
            .nth(self.site)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let route = site
            .routes
            .get(self.route)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
            .get_ref();
        match &route.handler {
            Handler::Static { .. } => {
                self.generation
                    .files
                    .get(&(self.site, self.route))
                    .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                    .prepare(
                        StaticRequest {
                            method: &self.method,
                            uri: &self.uri,
                            target: &self.target,
                            headers: &self.headers,
                            public_origin: &site.public_origin,
                            well_known: &site.well_known,
                        },
                        self.lease.state.blocking.clone(),
                    )
                    .await
            }
            Handler::Redirect { status, .. } => {
                let mut response = empty(
                    StatusCode::from_u16(*status).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                );
                response.headers.insert(
                    header::LOCATION,
                    crate::redirect::location(
                        route,
                        &self.target,
                        &self.uri,
                        (self.generation.config.limits().request_target_bytes as usize).min(
                            (self.generation.config.limits().header_bytes as usize)
                                .saturating_sub(512),
                        ),
                    )?,
                );
                Ok(response)
            }
            Handler::Proxy { .. } | Handler::ApacheFallback { .. } => {
                proxy::respond(self, upload.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?).await
            }
            Handler::Fastcgi { .. } => {
                fpm::respond(self, upload.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?).await
            }
            _ => Err(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

fn empty(status: StatusCode) -> Representation {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    }
    Representation {
        status,
        headers,
        payload: Payload::Empty,
        close: false,
    }
}

fn seconds(value: u32) -> Duration {
    Duration::from_secs(u64::from(value))
}

/// Run the currently implemented handlers. Unsupported handlers fail activation.
pub fn run(path: &Path) -> io::Result<()> {
    let path = path.canonicalize()?;
    let generation = Arc::new(Generation::prepare(&path, 1)?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(generation.config.runtime().blocking_tasks as usize)
        .build()?;
    let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(512)
        .lossy(true)
        .finish(std::io::stderr());
    let dropped_logs = writer.error_counter();
    let shutdown = seconds(generation.config.limits().shutdown_timeout_seconds);
    use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};
    let layer = tracing_subscriber::fmt::layer()
        .json()
        .with_writer(writer)
        .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
            metadata.target() == "zubio" && *metadata.level() <= tracing::Level::INFO
        }));
    let _ = tracing_subscriber::registry().with(layer).try_init();
    let result = runtime.block_on(tokio::task::LocalSet::new().run_until(serve(
        path,
        generation,
        dropped_logs,
    )));
    runtime.shutdown_timeout(shutdown);
    drop(guard);
    result
}

async fn serve(
    path: PathBuf,
    generation: Arc<Generation>,
    dropped_logs: tracing_appender::non_blocking::ErrorCounter,
) -> io::Result<()> {
    let limits = generation.config.limits().clone();
    let state = Arc::new(State {
        generation: RwLock::new(generation.clone()),
        connections: Arc::new(Semaphore::new(limits.connections as usize)),
        requests: Arc::new(Semaphore::new(limits.active_requests as usize)),
        upstream_connections: Arc::new(Semaphore::new(limits.upstream_connections as usize)),
        spool_bytes: Arc::new(Semaphore::new(
            usize::try_from(limits.spool_bytes)
                .map_err(|_| failure("spool budget exceeds platform"))?,
        )),
        spool_uploads: Arc::new(Semaphore::new(limits.spool_uploads as usize)),
        handshakes: Arc::new(Semaphore::new(limits.handshakes as usize)),
        buffers: Arc::new(Semaphore::new(
            usize::try_from(limits.buffered_bytes)
                .map_err(|_| failure("buffer budget exceeds platform"))?,
        )),
        blocking: Arc::new(Semaphore::new(
            generation.config.runtime().blocking_tasks as usize,
        )),
        peers: Mutex::new(BTreeMap::new()),
        limits: limits.clone(),
        stop: CancellationToken::new(),
        stats: Counters::default(),
        dropped_logs,
    });
    let mut bound = Vec::new();
    for listener in generation.config.listeners() {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(listener.address),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        if listener.address.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&listener.address.into()).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("frontend listener {} bind failed: {error}", listener.name),
            )
        })?;
        socket.listen(
            i32::try_from(limits.connections.min(128))
                .map_err(|_| failure("invalid backlog limit"))?,
        )?;
        bound.push((TcpListener::from_std(socket.into())?, listener.clone()));
    }
    let control = ControlSocket::bind(&generation.config.runtime().directory)?;
    let mut listeners = JoinSet::new();
    for (socket, listener) in bound {
        listeners.spawn_local(accept(socket, listener, state.clone()));
    }
    let mut signals = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    tracing::info!(target: "zubio", event = "ready", generation = generation.id);
    drop(generation);
    let mut retired: Vec<std::sync::Weak<Generation>> = Vec::new();
    // Control has its own backoff but does not contribute to frontend pressure.
    let mut control_backoff = acceptance::Backoff::new(Arc::new(AtomicU64::new(0)));
    loop {
        tokio::select! {
            _ = signals.recv() => break,
            _ = interrupt.recv() => break,
            _ = hangup.recv() => { let _ = reload(&state, &path, &mut retired).await; }
            accepted = async { control_backoff.wait().await; control.listener.accept().await } => {
                if let Err(error) = &accepted {
                    state.stats.control_accept_errors.fetch_add(1, Ordering::Relaxed);
                    let class = acceptance::classify(error);
                    if control_backoff.failed(class) || class == acceptance::Failure::Fatal {
                        tracing::error!(target: "zubio", event = "control_accept_error", class = ?class, os_error = error.raw_os_error());
                    }
                    if class == acceptance::Failure::Fatal {
                        state.stop.cancel();
                        return Err(failure("control listener accept failed"));
                    }
                }
                if let Ok((mut socket, _)) = accepted {
                    let failures = control_backoff.recovered();
                    if failures != 0 { tracing::info!(target: "zubio", event = "control_accept_recovered", failures); }
                    // One bounded local command at a time; the socket is private to the service UID.
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut command = [0; 16];
                    let result = tokio::time::timeout(Duration::from_secs(2), async { let mut n = 0; loop { if n == command.len() { return Err(failure("control command too long")); } socket.read_exact(&mut command[n..n+1]).await?; n += 1; if command[n-1] == b'\n' { return Ok(n); } } }).await;
                    let response = match result {
                        Ok(Ok(n)) if &command[..n] == b"status\n" => serde_json::to_vec(&state.status())?,
                        Ok(Ok(n)) if &command[..n] == b"reload\n" => {
                            let ok = reload(&state, &path, &mut retired).await.is_ok();
                            serde_json::to_vec(&serde_json::json!({ "reloaded": ok, "generation": state.generation().id }))?
                        }
                        _ => b"{\"error\":\"invalid command\"}".to_vec(),
                    };
                    let _ = tokio::time::timeout(Duration::from_secs(2), socket.write_all(&response)).await;
                }
            }
            ended = listeners.join_next(), if !listeners.is_empty() => {
                if ended.is_some() { state.stop.cancel(); return Err(failure("listener task ended unexpectedly")); }
            }
        }
    }
    state.stop.cancel();
    tracing::info!(target: "zubio", event = "draining");
    let drain = async { while listeners.join_next().await.is_some() {} };
    if tokio::time::timeout(seconds(limits.shutdown_timeout_seconds), drain)
        .await
        .is_err()
    {
        listeners.abort_all();
    }
    // LocalSet drop cancels any remaining protocol tasks, after the drain deadline.
    Ok(())
}

async fn reload(
    state: &Arc<State>,
    path: &Path,
    retired: &mut Vec<std::sync::Weak<Generation>>,
) -> io::Result<()> {
    retired.retain(|generation| generation.strong_count() > 0);
    if retired.len() >= 4 {
        return Err(failure("retained generation limit reached"));
    }
    let current = state.generation();
    let id = current
        .id
        .checked_add(1)
        .ok_or_else(|| failure("generation limit reached"))?;
    let path = path.to_owned();
    let permit = state
        .blocking
        .clone()
        .try_acquire_owned()
        .map_err(|_| failure("blocking work budget exhausted"))?;
    let candidate = Arc::new(
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Generation::prepare(&path, id)
        })
        .await
        .map_err(|_| failure("candidate preparation failed"))??,
    );
    if current.config.limits() != candidate.config.limits()
        || current.config.runtime() != candidate.config.runtime()
        || !current.config.listeners().eq(candidate.config.listeners())
    {
        return Err(failure("listener/runtime/limit changes require restart"));
    }
    *state.generation.write().unwrap_or_else(|p| p.into_inner()) = candidate;
    current.retired.cancel();
    retired.push(Arc::downgrade(&current));
    tracing::info!(target: "zubio", event = "reloaded", generation = id);
    Ok(())
}

async fn accept(listener: TcpListener, options: Listener, state: Arc<State>) {
    // The codec configuration owns a date-cache task. Share one per listener,
    // rather than creating another timer task for every accepted connection.
    let h1_config = actix_http::ServiceConfig::new(
        actix_http::KeepAlive::Timeout(seconds(state.limits.idle_timeout_seconds)),
        seconds(state.limits.header_timeout_seconds),
        seconds(state.limits.progress_timeout_seconds),
        options.https,
        Some(options.address),
    );
    let mut tasks = JoinSet::new();
    let mut backoff = acceptance::Backoff::new(state.stats.listeners_under_pressure.clone());
    loop {
        tokio::select! {
            biased;
            _ = state.stop.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = async { backoff.wait().await; listener.accept().await } => {
                let (socket, remote) = match accepted {
                    Ok(accepted) => {
                        let failures = backoff.recovered();
                        if failures != 0 { tracing::info!(target: "zubio", event = "listener_accept_recovered", listener = options.name, failures); }
                        accepted
                    }
                    Err(error) => {
                        state.stats.accept_errors.fetch_add(1, Ordering::Relaxed);
                        let class = acceptance::classify(&error);
                        if class == acceptance::Failure::Resource { state.stats.accept_resource_errors.fetch_add(1, Ordering::Relaxed); }
                        if backoff.failed(class) || class == acceptance::Failure::Fatal {
                            tracing::error!(target: "zubio", event = "listener_accept_error", listener = options.name, class = ?class, os_error = error.raw_os_error());
                        }
                        if class == acceptance::Failure::Fatal { state.stop.cancel(); break; }
                        continue;
                    }
                };
                let peer = match remote.ip() { IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), ip => ip };
                let local = match socket.local_addr() { Ok(local) => local, Err(_) => {state.stats.rejected.fetch_add(1, Ordering::Relaxed); continue;} };
                let endpoints = SocketIdentity {peer: std::net::SocketAddr::new(peer,remote.port()),local};
                let permit = state.connections.clone().try_acquire_owned();
                let buffer = state.buffer(state.limits.header_bytes.saturating_mul(2).saturating_add(state.limits.stream_buffer_bytes.saturating_mul(2)));
                let lease = match (permit, buffer) {
                    (Ok(permit), Ok(buffer)) if state.peer(peer, true).is_ok() => ConnectionLease { state: state.clone(), peer, _permit: permit, _buffer: buffer },
                    _ => { state.stats.rejected.fetch_add(1, Ordering::Relaxed); continue; }
                };
                state.stats.accepted.fetch_add(1, Ordering::Relaxed);
                let state = state.clone();
                let options = options.clone();
                let h1_config = h1_config.clone();
                tasks.spawn_local(async move {
                    let _lease = lease;
                    let _ = socket.set_nodelay(true);
                    if options.https {
                        let Ok(_handshake) = state.handshakes.clone().try_acquire_owned() else { return; };
                        let generation = state.generation();
                        let acceptor = tokio_rustls::TlsAcceptor::from(generation.tls.clone());
                        let Ok(Ok(mut tls)) = tokio::time::timeout(seconds(state.limits.handshake_timeout_seconds), acceptor.accept(socket)).await else { return; };
                        drop(_handshake);
                        tls.get_mut().1.set_buffer_limit(Some(state.limits.stream_buffer_bytes as usize));
                        let Some(sni) = tls.get_ref().1.server_name().map(str::to_owned) else { return; };
                        if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                            supervise(h2::serve(tls, state.clone(), endpoints, sni, generation.clone()), &state, &generation).await;
                        } else { supervise(h1::serve(tls, state.clone(), endpoints, Some(sni), generation.clone(), h1_config), &state, &generation).await; }
                    } else {
                        let generation = state.generation();
                        supervise(h1::serve(socket, state.clone(), endpoints, None, generation.clone(), h1_config), &state, &generation).await;
                    }
                });
            }
        }
    }
    while tasks.join_next().await.is_some() {}
}

async fn supervise<F: std::future::Future<Output = io::Result<()>>>(
    work: F,
    state: &State,
    generation: &Generation,
) {
    tokio::pin!(work);
    tokio::select! {
        _ = &mut work => return,
        _ = state.stop.cancelled() => {},
        _ = generation.retired.cancelled() => {},
    }
    // Active work may finish, but cannot retain a retired generation forever.
    let _ = tokio::time::timeout(seconds(state.limits.shutdown_timeout_seconds), &mut work).await;
}

struct ControlSocket {
    listener: tokio::net::UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}
impl ControlSocket {
    fn bind(directory: &Path) -> io::Result<Self> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let path = directory.join("control.sock");
        // Never unlink an existing path, even if it appears stale.
        let listener = tokio::net::UnixListener::bind(&path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("private control listener bind failed: {error}"),
            )
        })?;
        let meta = std::fs::symlink_metadata(&path)?;
        let socket = Self {
            listener,
            path,
            identity: (meta.dev(), meta.ino()),
        };
        std::fs::set_permissions(&socket.path, std::fs::Permissions::from_mode(0o600))?;
        Ok(socket)
    }
}
impl Drop for ControlSocket {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.identity)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Query the private control socket. This never starts or binds a server.
pub fn control(path: &Path, reload: bool) -> io::Result<serde_json::Value> {
    use std::io::{Read, Write};
    let config = config::load(path)
        .map_err(|_| failure("configuration rejected; use check for diagnostics"))?;
    let mut socket =
        std::os::unix::net::UnixStream::connect(config.runtime().directory.join("control.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.write_all(if reload { b"reload\n" } else { b"status\n" })?;
    let mut bytes = Vec::new();
    socket.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(failure("control response exceeds limit"));
    }
    serde_json::from_slice(&bytes).map_err(|_| failure("invalid control response"))
}
