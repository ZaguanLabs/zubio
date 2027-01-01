//! Strict native configuration parsing, semantic compilation and local preflight.

mod balancer;
mod fastcgi_environment;
mod fastcgi_rewrite;
mod parser;
mod syntax;
mod tls_crypto;
mod tls_sessions;
mod tunnel;
mod url_access;
pub use balancer::{BalancePolicy, Balancer, BalancerMember, HealthCheck, HealthMethod};
pub use fastcgi_environment::FastcgiEnvironment;
pub(crate) use fastcgi_rewrite::CompiledRewrite;
pub use fastcgi_rewrite::FastcgiRewrite;
pub use syntax::{format_token, quote};
pub use tls_crypto::{TlsCipher, TlsCrypto, TlsVersions};
pub use tls_sessions::TlsSessions;
pub use tunnel::{TunnelKind, UpstreamTunnel};
pub use url_access::{UrlAccess, UrlMatch, UrlRequirement};

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    ops::Range,
    path::{Component, Path, PathBuf},
};

use http::Uri;
use serde::{Deserialize, Serialize};

use crate::{diagnostic::Diagnostic, source::read_bounded};

/// A configuration value paired with its exact source byte span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spanned<T> {
    value: T,
    span: Range<usize>,
}

impl<T> Spanned<T> {
    pub(crate) fn new(value: T, span: Range<usize>) -> Self {
        Self { value, span }
    }

    #[inline]
    pub fn get_ref(&self) -> &T {
        &self.value
    }

    #[inline]
    pub(crate) fn get_mut(&mut self) -> &mut T {
        &mut self.value
    }

    #[inline]
    pub fn span(&self) -> Range<usize> {
        self.span.clone()
    }
}

const MAX_CONFIG_BYTES: u64 = 1_048_576;
const MAX_MATERIAL_BYTES: u64 = 1_048_576;

#[derive(Debug)]
struct Document {
    schema_version: Spanned<u32>,
    runtime: Runtime,
    logging: Logging,
    listeners: Vec<Spanned<Listener>>,
    limits: Limits,
    upstreams: Vec<Spanned<Upstream>>,
    balancers: Vec<Spanned<Balancer>>,
    proxy_mime_tables: Vec<Spanned<ProxyMimeTable>>,
    sites: Vec<Spanned<Site>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub name: String,
    pub address: SocketAddr,
    #[serde(default)]
    pub https: bool,
}

/// Immutable response-only fallback metadata shared by proxy routes.
#[derive(Debug)]
pub struct ProxyMimeTable {
    pub name: String,
    pub types: BTreeMap<String, String>,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub tls_sessions: TlsSessions,
    pub tarpit: TarpitLimits,
    pub upload: UploadPolicy,
    pub connections: u32,
    pub active_requests: u32,
    pub upstream_connections: u32,
    pub idle_pool_pressure: bool,
    pub per_peer_connections: u32,
    pub per_peer_requests: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub per_peer_requests_per_second: u32,
    pub per_peer_handshakes: u32,
    pub handshakes: u32,
    pub http2_streams_per_connection: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub http2_min_streams_per_connection: u32,
    pub http2_max_glitches: u32,
    pub http2_max_total_streams: u32,
    pub http2_upload_window_bytes: u32,
    pub http2_upload_budget_bytes: u64,
    pub header_bytes: u32,
    pub header_count: u32,
    pub request_target_bytes: u32,
    pub body_bytes: u64,
    pub stream_buffer_bytes: u32,
    pub buffered_bytes: u64,
    pub spool_file_bytes: u32,
    pub spool_bytes: u64,
    pub spool_uploads: u32,
    pub fpm_buffered_responses: u32,
    pub spool_timeout_seconds: u32,
    pub handshake_timeout_seconds: u32,
    pub header_timeout_seconds: u32,
    pub progress_timeout_seconds: u32,
    pub idle_timeout_seconds: u32,
    pub shutdown_timeout_seconds: u32,
}

impl Limits {
    /// Base charge shared by a frontend socket and a dialed upstream socket.
    /// Idle sockets retain their reservation.
    pub fn socket_reservation(&self) -> u32 {
        self.header_bytes
            .saturating_mul(2)
            .saturating_add(self.request_reservation())
    }

    /// Additional base charge per ordinary active request, including H2 streams.
    pub fn request_reservation(&self) -> u32 {
        self.stream_buffer_bytes.saturating_mul(2)
    }

    /// Connection-wide extra receive credit, charged once across all streams.
    pub fn http2_upload_reservation(&self) -> u32 {
        self.http2_upload_window_bytes
            .saturating_sub(self.stream_buffer_bytes)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tls_sessions: TlsSessions::default(),
            tarpit: TarpitLimits::default(),
            upload: UploadPolicy::default(),
            connections: 1024,
            active_requests: 512,
            upstream_connections: 256,
            idle_pool_pressure: false,
            per_peer_connections: 32,
            per_peer_requests: 32,
            per_peer_requests_per_second: 0,
            per_peer_handshakes: 4,
            handshakes: 128,
            http2_streams_per_connection: 16,
            http2_min_streams_per_connection: 0,
            http2_max_glitches: 32,
            http2_max_total_streams: 0,
            http2_upload_window_bytes: 0,
            http2_upload_budget_bytes: 0,
            header_bytes: 32768,
            header_count: 96,
            request_target_bytes: 8192,
            body_bytes: 16 * 1024 * 1024,
            stream_buffer_bytes: 65536,
            buffered_bytes: 64 * 1024 * 1024,
            spool_file_bytes: 16 * 1024 * 1024,
            spool_bytes: 512 * 1024 * 1024,
            spool_uploads: 32,
            fpm_buffered_responses: 32,
            spool_timeout_seconds: 60,
            handshake_timeout_seconds: 10,
            header_timeout_seconds: 10,
            progress_timeout_seconds: 30,
            idle_timeout_seconds: 30,
            shutdown_timeout_seconds: 30,
        }
    }
}

/// Disabled by default; independent request and buffer admission for synthetic responses.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct TarpitLimits {
    pub concurrency: u32,
    pub per_peer: u32,
    pub buffered_bytes: u32,
    pub max_duration_seconds: u32,
    pub drip_interval_seconds: u32,
    pub reputation_entries: u32,
    pub reputation_ttl_seconds: u32,
}
impl Default for TarpitLimits {
    fn default() -> Self {
        Self {
            concurrency: 0,
            per_peer: 1,
            buffered_bytes: 4 * 1024 * 1024,
            max_duration_seconds: 60,
            drip_interval_seconds: 10,
            reputation_entries: 1024,
            reputation_ttl_seconds: 300,
        }
    }
}
impl TarpitLimits {
    /// Conservative reservation for retained fields, response framing and H2 input.
    /// Process memory still needs workload qualification, as with normal buffers.
    pub fn reservation(limits: &Limits) -> Option<u32> {
        u32::try_from(
            u64::from(limits.header_bytes) * 2
                + u64::from(limits.stream_buffer_bytes) * 2
                + u64::from(limits.request_target_bytes) * 4
                + u64::from(limits.header_count) * 128
                + 16384,
        )
        .ok()
    }
    fn valid(self, limits: &Limits) -> bool {
        self.concurrency <= 64
            && (1..=64).contains(&self.per_peer)
            && (1..=16 * 1024 * 1024).contains(&self.buffered_bytes)
            && (1..=600).contains(&self.max_duration_seconds)
            && (1..=60).contains(&self.drip_interval_seconds)
            && self.reputation_entries <= 8192
            && (1..=3600).contains(&self.reputation_ttl_seconds)
            && (self.concurrency == 0
                || (self.concurrency <= limits.connections / 4
                    && self.per_peer <= self.concurrency
                    && self.drip_interval_seconds < limits.progress_timeout_seconds
                    && Self::reservation(limits).is_some_and(|size| size <= self.buffered_bytes)))
    }
}

/// Upload time is bounded independently of response streaming lifetime.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct UploadPolicy {
    pub max_duration_seconds: u32,
    pub min_rate_bytes_per_second: u32,
    pub rate_window_seconds: u32,
}

impl Default for UploadPolicy {
    fn default() -> Self {
        Self {
            max_duration_seconds: 300,
            min_rate_bytes_per_second: 1024,
            rate_window_seconds: 10,
        }
    }
}

impl UploadPolicy {
    fn valid(self) -> bool {
        (1..=86400).contains(&self.max_duration_seconds)
            && self.min_rate_bytes_per_second != 0
            && (1..=60).contains(&self.rate_window_seconds)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UploadOverrides {
    pub max_duration_seconds: Option<u32>,
    pub min_rate_bytes_per_second: Option<u32>,
    pub rate_window_seconds: Option<u32>,
}

impl UploadOverrides {
    pub(crate) fn resolve(self, parent: UploadPolicy) -> UploadPolicy {
        UploadPolicy {
            max_duration_seconds: self
                .max_duration_seconds
                .unwrap_or(parent.max_duration_seconds),
            min_rate_bytes_per_second: self
                .min_rate_bytes_per_second
                .unwrap_or(parent.min_rate_bytes_per_second),
            rate_window_seconds: self
                .rate_window_seconds
                .unwrap_or(parent.rate_window_seconds),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Runtime {
    pub directory: PathBuf,
    pub spool_directory: Option<PathBuf>,
    pub blocking_tasks: u32,
    pub frontend_workers: u32,
    pub worker_queue_capacity: u32,
}

impl Runtime {
    pub fn spool_directory(&self) -> &Path {
        self.spool_directory.as_deref().unwrap_or(&self.directory)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct FastcgiResponseBuffering {
    pub memory_bytes: u32,
    pub max_bytes: u64,
    pub timeout_seconds: u32,
}

impl Default for FastcgiResponseBuffering {
    fn default() -> Self {
        Self {
            memory_bytes: 65536,
            max_bytes: 16 * 1024 * 1024,
            timeout_seconds: 60,
        }
    }
}

/// Maximum number of distinct access/error log file paths across one configuration.
pub const MAX_UNIQUE_LOG_FILES: usize = 256;

/// Apache-compatible access log line format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessLogFormat {
    /// `%v:%p %h %l %u %t "%m %U[?%q] %H" %>s %b "%{Referer}i" "%{User-Agent}i"`
    /// Compatible with Apache `vhost_combined` and `goaccess --log-format=VCOMBINED`.
    VCombined,
    /// `%h %l %u %t "%m %U[?%q] %H" %>s %b "%{Referer}i" "%{User-Agent}i"`
    /// Compatible with Apache `combined` and `goaccess --log-format=COMBINED`.
    Combined,
    /// `%h %l %u %t "%m %U[?%q] %H" %>s %b`
    /// Compatible with Apache `common` and `goaccess --log-format=COMMON`.
    Common,
}

/// Configured Apache-compatible access log file target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessLogFile {
    pub path: PathBuf,
    pub format: AccessLogFormat,
    /// Strip query strings by default (`false`). When `None` on a site override,
    /// inherits the global `access_log` query policy (defaulting to `false`).
    pub include_query: Option<bool>,
}

/// Optional per-site access log override.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiteAccessLog {
    /// Disable file access logging for this site even when a global `access_log` is set.
    Off,
    File(AccessLogFile),
}

/// Optional per-site error log override.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiteErrorLog {
    /// Disable file error logging for this site even when a global `error_log` is set.
    Off,
    File(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logging {
    pub access: bool,
    pub access_log: Option<AccessLogFile>,
    pub error_log: Option<PathBuf>,
}

impl Default for Logging {
    fn default() -> Self {
        Self {
            access: true,
            access_log: None,
            error_log: None,
        }
    }
}

fn blocking_tasks() -> u32 {
    16
}

fn frontend_workers() -> u32 {
    1
}
fn worker_queue_capacity() -> u32 {
    32
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpstreamProtocol {
    Http,
    Fastcgi,
    #[cfg(feature = "experimental-phpd")]
    Phpd,
}

#[derive(Debug)]
pub struct Upstream {
    pub name: String,
    pub protocol: UpstreamProtocol,
    pub endpoint: Endpoint,
    pub authority: Option<String>,
    pub tls: Option<UpstreamTls>,
    pub tunnel: Option<UpstreamTunnel>,
    pub pool: Pool,
}

/// Explicit CA and identity for authenticated HTTP or FastCGI TCP transport.
#[derive(Debug)]
pub struct UpstreamTls {
    pub ca_certificate: PathBuf,
    pub server_name: String,
}

#[derive(Clone, Debug)]
pub enum Endpoint {
    Tcp {
        address: SocketAddr,
    },
    Unix {
        path: PathBuf,
    },
    /// Public DNS HTTPS upstream; strictly requires verified UpstreamTls and refuses private/loopback IPs at dial time.
    Host {
        host: String,
        port: u16,
    },
}

impl<'de> Deserialize<'de> for Endpoint {
    #[cold]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawEndpoint {
            transport: String,
            address: Option<SocketAddr>,
            path: Option<PathBuf>,
        }
        use serde::de::Error;
        let raw = RawEndpoint::deserialize(deserializer)?;
        match raw.transport.as_str() {
            "tcp" => {
                if raw.path.is_some() {
                    return Err(D::Error::unknown_field("path", &["transport", "address"]));
                }
                let address = raw
                    .address
                    .ok_or_else(|| D::Error::missing_field("address"))?;
                Ok(Self::Tcp { address })
            }
            "unix" => {
                if raw.address.is_some() {
                    return Err(D::Error::unknown_field("address", &["transport", "path"]));
                }
                let path = raw.path.ok_or_else(|| D::Error::missing_field("path"))?;
                Ok(Self::Unix { path })
            }
            other => Err(D::Error::unknown_variant(other, &["tcp", "unix"])),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Pool {
    pub connections: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_connections: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_connections: Option<u32>,
    pub idle_connections: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_decay_seconds: Option<u32>,
    pub waiting_requests: u32,
    pub wait_timeout_seconds: u32,
    pub connect_timeout_seconds: u32,
    pub idle_timeout_seconds: u32,
    pub max_age_seconds: u32,
    pub max_requests: u32,
    pub reuse: bool,
    pub tcp_keepalive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_timeout_seconds: Option<u32>,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            connections: 32,
            min_connections: None,
            full_connections: None,
            idle_connections: 8,
            idle_decay_seconds: None,
            waiting_requests: 32,
            wait_timeout_seconds: 5,
            connect_timeout_seconds: 5,
            idle_timeout_seconds: 15,
            max_age_seconds: 300,
            max_requests: 1000,
            reuse: true,
            tcp_keepalive: false,
            response_timeout_seconds: None,
        }
    }
}

#[derive(Debug)]
pub struct Site {
    pub names: Vec<String>,
    pub public_origin: String,
    /// Omitted means all listeners. Explicit bindings isolate host and TLS ownership.
    pub listeners: Option<Vec<String>>,
    pub limits: SiteLimits,
    pub merge_slashes: bool,
    pub preserve_encoded_slashes: bool,
    /// Default response metadata only; existing charset declarations take precedence.
    pub default_charset: Option<String>,
    pub tls: Option<Tls>,
    pub agent_policy: Option<AgentPolicy>,
    pub basic_auth: Option<BasicAuth>,
    pub local_errors: Vec<LocalError>,
    pub error_documents: Vec<ErrorDocument>,
    pub query_guards: Vec<QueryGuard>,
    pub read_only: Option<ReadOnly>,
    pub client_ip: Option<ClientIp>,
    pub well_known: Vec<String>,
    pub access: Access,
    pub url_access: Vec<UrlAccess>,
    pub response_headers: Vec<ResponseHeader>,
    pub access_log: Option<SiteAccessLog>,
    pub access_log_query: Option<bool>,
    pub error_log: Option<SiteErrorLog>,
    pub routes: Vec<Spanned<Route>>,
}

/// Bounded, trusted configuration data for locally generated error responses.
#[derive(Clone, Debug)]
pub struct LocalError {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

/// Internal single-hop error page mapped from a locally generated 4xx/5xx status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorDocument {
    pub status: u16,
    pub path: String,
}

/// Bounded linear-time query-parameter guard for exact URL paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryGuard {
    pub exact_path: String,
    pub require_all_params: Vec<String>,
    pub status: u16,
}

/// Write admission controlled by a regular marker in a trusted directory.
#[derive(Clone, Debug)]
pub struct ReadOnly {
    pub marker: PathBuf,
    pub exempt_paths: Vec<String>,
}

impl Site {
    /// Configuration validation has already restricted origins to HTTP(S).
    pub fn requires_tls(&self) -> bool {
        self.public_origin
            .get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    }

    /// Whether this site's authority namespace belongs to the named listener.
    pub fn listens_on(&self, listener: &str) -> bool {
        self.listeners
            .as_ref()
            .is_none_or(|names| names.iter().any(|name| name == listener))
    }
}

pub struct BasicAuth {
    pub realm: String,
    pub user_file: PathBuf,
}

impl std::fmt::Debug for BasicAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BasicAuth { realm: [redacted], user_file: [path] }")
    }
}

#[derive(Debug)]
pub struct AgentPolicy {
    pub title: String,
    pub description: String,
    pub markdown_paths: Vec<String>,
    pub documentation_paths: Vec<String>,
    pub requests_per_minute: Option<u32>,
    pub token_budget: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SiteLimits {
    pub body_bytes: Option<u64>,
    pub active_requests: Option<u32>,
    pub http1_keepalive_requests: Option<u32>,
    pub upload: UploadOverrides,
}

pub struct Tls {
    pub certificate: PathBuf,
    pub chain_certificate: Option<PathBuf>,
    pub key: PathBuf,
    /// Selected from the listener-owned SNI before TLS negotiates ALPN.
    pub http_protocols: HttpProtocols,
    pub crypto: TlsCrypto,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum HttpProtocols {
    Http1,
    #[default]
    Http2Http1,
}

impl Tls {
    /// All configured TLS material shares the document-root isolation boundary.
    pub fn material_paths(&self) -> impl Iterator<Item = &Path> {
        [&self.certificate, &self.key]
            .into_iter()
            .chain(self.chain_certificate.iter())
            .map(PathBuf::as_path)
    }
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tls { certificate: [path], key: [redacted] }")
    }
}

#[derive(Debug)]
pub struct Route {
    pub exact: Option<String>,
    pub prefix: Option<String>,
    /// Optional literal names owned explicitly by this site.
    pub hosts: Vec<String>,
    /// Optional HTTP method allowlist selector; empty matches any allowed method.
    pub methods: Vec<String>,
    /// Optional per-route request body cap (0 forbids bodies and Transfer-Encoding).
    pub body_bytes: Option<u64>,
    pub prefix_match: PrefixMatch,
    pub upload: UploadOverrides,
    pub access: Access,
    pub response_headers: Vec<ResponseHeader>,
    /// Optional per-route override for including `?query` in Apache access logs.
    pub access_log_query: Option<bool>,
    pub handler: Handler,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrefixMatch {
    #[default]
    Segment,
    /// Literal byte prefix, for explicitly configured proxy mappings only.
    Literal,
}

#[derive(Debug)]
pub struct ProxyReverse {
    pub from: String,
    pub to: String,
}

pub struct ResponseHeader {
    pub name: String,
    pub operation: HeaderOperation,
    pub value: Option<String>,
    pub statuses: Option<Vec<u16>>,
}

impl std::fmt::Debug for ResponseHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseHeader")
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderOperation {
    Set,
    Add,
    Prepend,
    Remove,
}

pub fn configurable_response_header(name: &str) -> bool {
    http::HeaderName::from_bytes(name.as_bytes()).is_ok()
        && name.len() <= 64
        && !name.to_ascii_lowercase().starts_with("sec-websocket-")
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "transfer-encoding"
                | "upgrade"
                | "te"
                | "trailer"
                | "content-length"
                | "content-type"
                | "content-encoding"
                | "content-range"
                | "etag"
                | "last-modified"
                | "accept-ranges"
                | "location"
                | "date"
                | "server"
                | "allow"
        )
}

fn all_unique<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, item)| !items[i + 1..].contains(item))
}

fn response_headers_valid<'a>(
    rules: impl Iterator<Item = &'a ResponseHeader>,
    limits: &Limits,
) -> bool {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for rule in rules {
        count += 1;
        let value = rule.value.as_deref();
        if !configurable_response_header(&rule.name)
            || (rule.operation == HeaderOperation::Remove) != value.is_none()
            || value.is_some_and(|v| {
                v.len() > 2048
                    || v.trim_matches(' ') != v
                    || v.bytes().any(|b| b.is_ascii_control())
                    || v.parse::<http::HeaderValue>().is_err()
            })
            || rule.statuses.as_ref().is_some_and(|statuses| {
                statuses.is_empty()
                    || statuses.len() > 32
                    || statuses
                        .iter()
                        .any(|s| *s != 101 && !(200..=599).contains(s))
                    || !all_unique(statuses)
            })
        {
            return false;
        }
        bytes = bytes.saturating_add(rule.name.len() + value.map_or(0, str::len) + 4);
    }
    count == 0
        || (count <= 32
            && bytes <= 8192
            && count + 8 <= limits.header_count as usize
            && bytes + 512 <= limits.header_bytes as usize)
}

/// Guards use the socket peer unless an explicit trusted client-IP policy applies.
/// A configured empty allow list denies all.
#[derive(Debug, Default)]
pub struct Access {
    pub allow: Option<Vec<ipnet::IpNet>>,
    pub deny: Vec<ipnet::IpNet>,
}

/// Only explicitly listed socket peers may supply request client identity.
#[derive(Debug)]
pub struct ClientIp {
    pub header: ClientIpHeader,
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

#[derive(Clone, Copy, Debug)]
pub enum ClientIpHeader {
    Cloudflare,
    RealIp,
    ForwardedFor,
}

impl ClientIpHeader {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cf-connecting-ip",
            Self::RealIp => "x-real-ip",
            Self::ForwardedFor => "x-forwarded-for",
        }
    }
}

impl ClientIp {
    fn valid(&self) -> bool {
        !self.trusted_proxies.is_empty()
            && self.trusted_proxies.len() <= 256
            && self.trusted_proxies.iter().all(|net| {
                net.prefix_len() > 0
                    && net.addr() == net.network()
                    && !matches!(net.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
            })
            && all_unique(&self.trusted_proxies)
    }
}

impl Access {
    pub fn permits(&self, peer: IpAddr) -> bool {
        !self.deny.iter().any(|net| net.contains(&peer))
            && self
                .allow
                .as_ref()
                .is_none_or(|allow| allow.iter().any(|net| net.contains(&peer)))
    }
    fn valid(&self) -> bool {
        self.allow.as_ref().is_none_or(|allow| allow.len() <= 256)
            && self.deny.len() <= 256
            && self.allow.iter().flatten().chain(&self.deny).all(|net| {
                net.addr() == net.network()
                    && !matches!(net.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
            })
    }
}

#[derive(Debug)]
pub enum Handler {
    /// Experimental fixed-entrypoint PHP companion. Requires an explicit feature build.
    #[cfg(feature = "experimental-phpd")]
    Phpd {
        upstream: String,
        /// Expected companion UID, never inferred from HTTP. None preserves local same-UID tests.
        peer_uid: Option<u32>,
        authorization: bool,
    },
    Static {
        root: PathBuf,
        /// Private release metadata for precompressed representations.
        asset_manifest: Option<PathBuf>,
        /// Optional single regular filename inside `root` served directly for exact routes.
        file: Option<String>,
        /// Map the matched URL prefix to the opened root directory.
        strip_prefix: bool,
        index: Vec<String>,
        mime_table: Option<String>,
        mime_types: BTreeMap<String, String>,
        cache_control: String,
        utf8_text: bool,
        representation: StaticRepresentation,
    },
    Proxy {
        upstream: String,
        authority_policy: ProxyAuthority,
        /// Emit X-Forwarded-Port from the configured public origin.
        forwarded_port_header: bool,
        /// Reconstruct one application-specific client IP field from trusted identity.
        client_ip_header: Option<String>,
        /// Optional lowercase request header names stripped before upstream forwarding.
        strip_request_headers: Vec<String>,
        /// Append this bounded label using Apache's default-charset matching.
        default_charset: Option<String>,
        /// Named, bounded filename MIME fallback; never selects a handler.
        mime_table: Option<String>,
        /// Omit ETag for matching filename extensions after response-header policy.
        omit_etag_extensions: Vec<String>,
        websocket: bool,
        /// Optional distinct HTTP upstream/group used only after valid WS negotiation.
        websocket_upstream: Option<String>,
        /// Optional override for forwarding Authorization upstream.
        /// Defaults to stripping Authorization when site basic_auth is active.
        authorization: Option<bool>,
        request_target: ProxyTarget,
        /// Replace the matched route prefix with this upstream path prefix.
        path_prefix: Option<String>,
        reverse: Vec<ProxyReverse>,
        /// Opt-in: cancel in-flight upstream work immediately when an HTTP/1.1
        /// client closes its socket before receiving the response.
        abort_on_close: bool,
        /// Handling of client request headers whose names contain underscores.
        underscore_headers: UnderscoreHeaders,
    },
    /// Complete application policy and namespace remain at a private Apache backend.
    ApacheFallback {
        upstream: String,
        websocket: bool,
    },
    Fastcgi {
        upstream: String,
        environment: FastcgiEnvironment,
        authority_policy: ProxyAuthority,
        server_name_policy: FastcgiServerName,
        front_controller: bool,
        /// Redirect non-directory trailing slashes with 301 (e.g. Laravel public/.htaccess).
        strip_trailing_slash: bool,
        /// Bounded zero-regex segment rewrites targeting approved scripts.
        rewrites: Vec<FastcgiRewrite>,
        /// Serve confined existing files before dispatching missing paths to the fixed script.
        static_fallback: Option<StaticFallback>,
        /// Explicit URL names executable through the confined fallback root.
        approved_scripts: Vec<String>,
        script: PathBuf,
        script_name: String,
        document_root: Option<PathBuf>,
        request_buffering: bool,
        response_buffering: Option<FastcgiResponseBuffering>,
        path_info: bool,
        authorization: bool,
        /// Opt-in: cancel in-flight PHP-FPM work immediately when an HTTP/1.1
        /// client closes its socket before receiving the response.
        abort_on_close: bool,
        /// Handling of client request headers whose names contain underscores.
        underscore_headers: UnderscoreHeaders,
    },
    Deny,
    /// Fixed bounded local status response (200, 204, 403, 404, 410, 413, 503).
    Status {
        status: u16,
    },
    /// Explicit, access-restricted native operational pages.
    ServerStatus,
    BalancerManager {
        balancers: Vec<String>,
    },
    Tarpit {
        tag_peer: bool,
    },
    Redirect {
        location: String,
        authority_policy: RedirectAuthority,
        status: u16,
        append_path: bool,
        query: RedirectQuery,
    },
}

#[derive(Clone, Debug)]
pub struct StaticFallback {
    pub index: Vec<String>,
    pub mime_table: Option<String>,
    pub mime_types: BTreeMap<String, String>,
    pub cache_control: String,
    pub utf8_text: bool,
    pub representation: StaticRepresentation,
}

impl Handler {
    pub(crate) fn static_representation(&self) -> Option<&StaticRepresentation> {
        match self {
            Self::Static { representation, .. } => Some(representation),
            Self::Fastcgi {
                static_fallback: Some(files),
                ..
            } => Some(&files.representation),
            _ => None,
        }
    }
    pub fn static_root(&self) -> Option<&Path> {
        match self {
            Self::Static { root, .. } => Some(root),
            Self::Fastcgi {
                static_fallback: Some(_),
                document_root,
                ..
            } => document_root.as_deref(),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
/// Policy for client request header names containing underscores (`_`), which
/// CGI/WSGI/PHP backends fold onto hyphenated names (`HTTP_*`).
pub enum UnderscoreHeaders {
    #[default]
    Allow,
    Strip,
    Reject,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Selects Host/forwarding authority without changing the configured endpoint.
pub enum ProxyAuthority {
    #[default]
    Configured,
    /// Preserve a matched site name and permitted public port; retain native guards.
    ValidatedRequest,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FastcgiServerName {
    #[default]
    Configured,
    /// The normalized DNS name already matched to this listener/site.
    ValidatedName,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RedirectAuthority {
    #[default]
    Configured,
    /// Use the matched request DNS name, retaining only the configured target port.
    ValidatedName,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RedirectQuery {
    #[default]
    Discard,
    PreserveIfAbsent,
}

#[derive(Clone, Debug)]
pub struct StaticRepresentation {
    /// Deny regular files with a CGI extension in any filename suffix.
    pub deny_cgi_sources: bool,
    pub markdown_variants: bool,
    pub format_query: bool,
    pub html_to_markdown: bool,
    pub conversion_input_bytes: u32,
    pub conversion_output_bytes: u32,
    pub markdown_html: Option<MarkdownHtml>,
    pub mime_mode: MimeMode,
    pub default_type: String,
    pub directory_redirect_status: u16,
    pub directory_redirect_authority: RedirectAuthority,
    pub etag: bool,
    pub cache_control: bool,
}

impl Default for StaticRepresentation {
    fn default() -> Self {
        Self {
            deny_cgi_sources: true,
            markdown_variants: false,
            format_query: false,
            html_to_markdown: false,
            conversion_input_bytes: 131072,
            conversion_output_bytes: 2097152,
            markdown_html: None,
            mime_mode: MimeMode::Guess,
            default_type: "application/octet-stream".into(),
            directory_redirect_status: 308,
            directory_redirect_authority: RedirectAuthority::Configured,
            etag: true,
            cache_control: true,
        }
    }
}

impl StaticRepresentation {
    pub(crate) fn conversion_limits(&self) -> MarkdownHtml {
        MarkdownHtml {
            max_input_bytes: self.conversion_input_bytes,
            max_output_bytes: self.conversion_output_bytes,
            ..MarkdownHtml::default()
        }
    }
}

/// Explicit CommonMark rendering of trusted, confined static .md files.
#[derive(Clone, Debug)]
pub struct MarkdownHtml {
    pub header: Option<PathBuf>,
    pub footer: Option<PathBuf>,
    pub max_input_bytes: u32,
    pub max_output_bytes: u32,
    pub raw_html: bool,
}
impl Default for MarkdownHtml {
    fn default() -> Self {
        Self {
            header: None,
            footer: None,
            max_input_bytes: 131072,
            max_output_bytes: 2097152,
            raw_html: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MimeMode {
    #[default]
    Guess,
    LastExtension,
    ApacheExtensions,
}

/// Original preserves the accepted raw path/query after normalized safety guards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyTarget {
    #[default]
    Normalized,
    Original,
    Canonical,
}

fn index_files() -> Vec<String> {
    vec!["index.html".into()]
}
fn cache_control() -> String {
    "no-cache".into()
}
fn redirect_status() -> u16 {
    308
}

/// A semantically validated configuration. Construction is restricted to this module.
pub struct ValidatedConfig {
    document: Document,
    path: PathBuf,
    text: String,
}

impl std::fmt::Debug for ValidatedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedConfig")
            .field("path", &self.path)
            .field("sites", &self.document.sites.len())
            .field("upstreams", &self.document.upstreams.len())
            .finish_non_exhaustive()
    }
}

impl ValidatedConfig {
    pub fn sites(&self) -> impl Iterator<Item = &Site> {
        self.document.sites.iter().map(Spanned::get_ref)
    }
    pub fn upstreams(&self) -> impl Iterator<Item = &Upstream> {
        self.document.upstreams.iter().map(Spanned::get_ref)
    }
    pub fn balancers(&self) -> impl Iterator<Item = &Balancer> {
        self.document.balancers.iter().map(Spanned::get_ref)
    }
    pub fn proxy_mime_tables(&self) -> impl Iterator<Item = &ProxyMimeTable> {
        self.document.proxy_mime_tables.iter().map(Spanned::get_ref)
    }
    pub fn listeners(&self) -> impl Iterator<Item = &Listener> {
        self.document.listeners.iter().map(Spanned::get_ref)
    }
    pub fn limits(&self) -> &Limits {
        &self.document.limits
    }

    /// Request counters belong to the process and keep their slot across
    /// generations. Never give a live slot to a different site on reload.
    pub fn same_site_budgets(&self, candidate: &Self) -> bool {
        type Slot<'a> = (usize, &'a [String], Option<&'a [String]>, u32);
        fn budgets(config: &ValidatedConfig) -> impl Iterator<Item = Slot<'_>> {
            config.sites().enumerate().filter_map(|(i, site)| {
                Some((
                    i,
                    site.names.as_slice(),
                    site.listeners.as_deref(),
                    site.limits.active_requests?,
                ))
            })
        }
        budgets(self).eq(budgets(candidate))
    }
    pub fn runtime(&self) -> &Runtime {
        &self.document.runtime
    }
    pub fn logging(&self) -> &Logging {
        &self.document.logging
    }

    /// Count of distinct configured access/error log file paths across the config.
    pub fn unique_log_files(&self) -> usize {
        let mut paths = BTreeSet::new();
        if let Some(file) = &self.document.logging.access_log {
            paths.insert(file.path.as_path());
        }
        if let Some(path) = &self.document.logging.error_log {
            paths.insert(path.as_path());
        }
        for site in self.sites() {
            if let Some(SiteAccessLog::File(file)) = &site.access_log {
                paths.insert(file.path.as_path());
            }
            if let Some(SiteErrorLog::File(path)) = &site.error_log {
                paths.insert(path.as_path());
            }
        }
        paths.len()
    }

    /// Unique parent directories of configured log files, for read-only diagnostics.
    pub fn log_directories(&self) -> Vec<PathBuf> {
        let mut dirs = BTreeSet::new();
        let mut record = |path: &Path| {
            if let Some(parent) = path.parent() {
                dirs.insert(parent.to_path_buf());
            }
        };
        if let Some(file) = &self.document.logging.access_log {
            record(&file.path);
        }
        if let Some(path) = &self.document.logging.error_log {
            record(path);
        }
        for site in self.sites() {
            if let Some(SiteAccessLog::File(file)) = &site.access_log {
                record(&file.path);
            }
            if let Some(SiteErrorLog::File(path)) = &site.error_log {
                record(path);
            }
        }
        dirs.into_iter().collect()
    }

    /// Release raw configuration source text after startup preflight completes.
    pub(crate) fn release_source(&mut self) {
        self.text = String::new();
    }

    /// Check local resources without binding, dialing upstreams or modifying services.
    /// These are diagnostics, not file confinement for the future request handler.
    #[cold]
    #[inline(never)]
    pub fn preflight(&self) -> Result<(), Vec<Diagnostic>> {
        let mut asset_budget = crate::assets::GENERATION_LIMIT;
        let mut errors = Vec::new();
        use std::os::unix::fs::PermissionsExt;
        // Hoist canonicalized boundary paths once (O(S) instead of O(R * S)).
        let canonical_runtime: Vec<PathBuf> = [
            self.document.runtime.directory.as_path(),
            self.document.runtime.spool_directory(),
        ]
        .into_iter()
        .filter_map(|p| p.canonicalize().ok())
        .collect();
        let canonical_tls: Vec<PathBuf> = self
            .sites()
            .filter_map(|site| site.tls.as_ref())
            .flat_map(|tls| tls.material_paths())
            .filter_map(|p| p.canonicalize().ok())
            .collect();
        let canonical_auth: Vec<PathBuf> = self
            .sites()
            .filter_map(|site| site.basic_auth.as_ref())
            .filter_map(|auth| auth.user_file.canonicalize().ok())
            .collect();
        let canonical_read_only: Vec<PathBuf> = self
            .sites()
            .filter_map(|site| site.read_only.as_ref())
            .filter_map(|policy| crate::source::canonical_log_target(&policy.marker).ok())
            .collect();
        let mut canonical_access_logs: BTreeMap<PathBuf, AccessLogFormat> = BTreeMap::new();
        let mut canonical_error_logs: BTreeSet<PathBuf> = BTreeSet::new();
        let mut checked_logs: BTreeSet<PathBuf> = BTreeSet::new();
        let mut inspect_log = |path: &Path,
                               access_format: Option<AccessLogFormat>,
                               span: Range<usize>,
                               errors: &mut Vec<Diagnostic>| {
            if !checked_logs.contains(path) {
                checked_logs.insert(path.to_path_buf());
                if crate::source::check_log_target(path).is_err() {
                    self.push_issue(
                        errors,
                        "E_LOG_FILE",
                        "log file requires a confined non-world-writable directory and a writable regular non-symlink target",
                        span.clone(),
                    );
                }
            }
            if let Ok(canonical) = crate::source::canonical_log_target(path) {
                if canonical_runtime.iter().any(|r| canonical.starts_with(r)) {
                    self.push_issue(
                        errors,
                        "E_RESOURCE_BOUNDARY",
                        "log files must be outside runtime and spool directories",
                        span.clone(),
                    );
                }
                if canonical_tls.contains(&canonical)
                    || canonical_auth.contains(&canonical)
                    || canonical_read_only.contains(&canonical)
                {
                    self.push_issue(
                        errors,
                        "E_RESOURCE_BOUNDARY",
                        "log files must not collide with TLS material, authentication files or read-only markers",
                        span.clone(),
                    );
                }
                if let Some(format) = access_format {
                    if canonical_error_logs.contains(&canonical) {
                        self.push_issue(
                            errors,
                            "E_LOGGING",
                            "access_log and error_log must not resolve to the same file",
                            span.clone(),
                        );
                    }
                    if let Some(prev) = canonical_access_logs.insert(canonical, format)
                        && prev != format
                    {
                        self.push_issue(
                            errors,
                            "E_LOGGING",
                            "shared access_log file must use one consistent format",
                            span,
                        );
                    }
                } else {
                    if canonical_access_logs.contains_key(&canonical) {
                        self.push_issue(
                            errors,
                            "E_LOGGING",
                            "access_log and error_log must not resolve to the same file",
                            span,
                        );
                    }
                    canonical_error_logs.insert(canonical);
                }
            }
        };
        if let Some(file) = &self.document.logging.access_log {
            inspect_log(&file.path, Some(file.format), 0..0, &mut errors);
        }
        if let Some(path) = &self.document.logging.error_log {
            inspect_log(path, None, 0..0, &mut errors);
        }
        for entry in &self.document.sites {
            let site = entry.get_ref();
            if let Some(SiteAccessLog::File(file)) = &site.access_log {
                inspect_log(&file.path, Some(file.format), entry.span(), &mut errors);
            }
            if let Some(SiteErrorLog::File(path)) = &site.error_log {
                inspect_log(path, None, entry.span(), &mut errors);
            }
        }
        let canonical_logs: Vec<PathBuf> = canonical_access_logs
            .into_keys()
            .chain(canonical_error_logs)
            .collect();
        if !std::fs::symlink_metadata(&self.document.runtime.directory).is_ok_and(|m| {
            m.is_dir()
                && m.permissions().mode() & 0o077 == 0
                && m.permissions().mode() & 0o700 == 0o700
                && {
                    use std::os::unix::fs::MetadataExt;
                    m.uid() == rustix::process::geteuid().as_raw()
                }
                && effective_access(
                    &self.document.runtime.directory,
                    rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
                )
        }) {
            errors.push(self.issue(
                "E_RUNTIME",
                "runtime directory must exist, be a real directory and allow no group/other access",
                0..0,
            ));
        }
        if let Some(path) = &self.document.runtime.spool_directory {
            use std::os::unix::fs::MetadataExt;
            if !std::fs::symlink_metadata(path).is_ok_and(|m| {
                m.is_dir()
                    && m.permissions().mode() & 0o777 == 0o700
                    && m.uid() == rustix::process::geteuid().as_raw()
                    && effective_access(
                        path,
                        rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
                    )
            }) || crate::source::ReadRoot::new(path).is_err()
            {
                errors.push(self.issue("E_SPOOL_DIRECTORY", "spool_directory must be a confined real private directory owned and writable by the effective user", 0..0));
            }
        }
        for upstream in &self.document.upstreams {
            if let Some(tunnel) = &upstream.get_ref().tunnel {
                let ipv4 = matches!(upstream.get_ref().endpoint,Endpoint::Tcp{address} if address.is_ipv4());
                if tunnel.preflight(ipv4).is_err() {
                    errors.push(self.issue("E_UPSTREAM_TUNNEL","WireGuard interface, identity or unconnected socket binding failed validation",upstream.span()));
                }
            }
            if let Some(tls) = &upstream.get_ref().tls
                && load_upstream_tls(tls, &upstream.get_ref().protocol).is_err()
            {
                errors.push(self.issue(
                    "E_UPSTREAM_TLS",
                    "upstream CA or TLS identity failed validation",
                    upstream.span(),
                ));
            }
            if let Endpoint::Unix { path } = &upstream.get_ref().endpoint {
                use std::os::unix::fs::FileTypeExt;
                if !std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
                    errors.push(self.issue("E_SOCKET", "Unix endpoint must exist and identify an accessible socket; no connection was attempted", upstream.span()));
                } else if !effective_access(path, rustix::fs::Access::WRITE_OK) {
                    errors.push(self.issue("E_SOCKET_ACCESS", "Unix endpoint must grant write access to the effective user; run checks as the service identity inside its filesystem view", upstream.span()));
                }
            }
        }
        let mut auth_files = BTreeSet::new();
        let mut auth_bytes = 0usize;
        for entry in &self.document.sites {
            let site = entry.get_ref();
            if let Some(policy) = &site.read_only
                && crate::read_only::Guard::prepare(policy).is_err()
            {
                errors.push(self.issue("E_READ_ONLY_RESOURCE", "read-only marker requires a confined administrator/service-owned parent without group/other write access; an existing marker must be a regular file", entry.span()));
            }
            if let Some(auth) = &site.basic_auth
                && auth_files.insert(&auth.user_file)
            {
                match crate::auth::Database::load(&auth.user_file) {
                    Ok(database) => {
                        auth_bytes = auth_bytes.saturating_add(database.source_bytes());
                        if auth_bytes > crate::auth::MAX_GENERATION_BYTES {
                            errors.push(self.issue("E_AUTH_BUDGET", "authentication files exceed the 1 MiB generation budget", entry.span()));
                        }
                    }
                    Err(_) => errors.push(self.issue("E_AUTH_FILE", "authentication file permissions, paths, users or bounded bcrypt hashes failed validation", entry.span())),
                }
            }
            if let Some(tls) = &site.tls
                && load_tls_key(tls, &site.names).is_err()
            {
                errors.push(self.issue("E_TLS", "TLS certificate/key permissions, format, validity dates, pair or site names failed validation", entry.span()));
            }
            for route in &site.routes {
                if let Some(options) = route
                    .get_ref()
                    .handler
                    .static_representation()
                    .and_then(|rep| rep.markdown_html.as_ref())
                    && !route.get_ref().handler.static_root().is_some_and(|root| {
                        crate::source::ReadRoot::new(root)
                            .and_then(|root| crate::markdown_html::preflight(&root, options))
                            .is_ok()
                    })
                {
                    errors.push(self.issue("E_MARKDOWN_RESOURCE","Markdown HTML templates must be confined regular files within their size limits",route.span()));
                }
                if let Some(root) = route.get_ref().handler.static_root()
                    && let Ok(root) = root.canonicalize()
                {
                    if canonical_runtime.iter().any(|p| p.starts_with(&root)) {
                        errors.push(self.issue(
                            "E_RESOURCE_BOUNDARY",
                            "runtime and spool directories must be outside every static document root",
                            route.span(),
                        ));
                    }
                    if canonical_tls.iter().any(|p| p.starts_with(&root)) {
                        errors.push(self.issue(
                            "E_RESOURCE_BOUNDARY",
                            "TLS certificate/key files must be outside every static document root",
                            route.span(),
                        ));
                    }
                    if canonical_auth.iter().any(|p| p.starts_with(&root)) {
                        errors.push(self.issue(
                            "E_RESOURCE_BOUNDARY",
                            "authentication files must be outside every static document root",
                            route.span(),
                        ));
                    }
                    if canonical_logs.iter().any(|p| p.starts_with(&root)) {
                        errors.push(self.issue(
                            "E_RESOURCE_BOUNDARY",
                            "log files must be outside every static document root",
                            route.span(),
                        ));
                    }
                }
                if let Handler::Fastcgi {
                    document_root: Some(root),
                    ..
                } = &route.get_ref().handler
                    && let Ok(root) = root.canonicalize()
                    && canonical_logs.iter().any(|p| p.starts_with(&root))
                {
                    errors.push(self.issue(
                        "E_RESOURCE_BOUNDARY",
                        "log files must be outside every FastCGI document root",
                        route.span(),
                    ));
                }
                let ok = match &route.get_ref().handler {
                    Handler::Static {
                        root,
                        asset_manifest,
                        ..
                    } => crate::source::ReadRoot::new(root)
                        .and_then(|root| {
                            crate::assets::Catalog::load(
                                &root,
                                asset_manifest.as_deref(),
                                &mut asset_budget,
                            )
                        })
                        .is_ok(),
                    Handler::Fastcgi {
                        script,
                        document_root,
                        ..
                    } => {
                        script
                            .parent()
                            .zip(script.file_name())
                            .is_some_and(|(parent, name)| {
                                crate::source::ReadRoot::new(parent)
                                    .and_then(|root| root.open(Path::new(name)))
                                    .and_then(|file| file.metadata())
                                    .is_ok_and(|metadata| metadata.is_file())
                            })
                            && document_root
                                .as_ref()
                                .is_none_or(|root| crate::source::ReadRoot::new(root).is_ok())
                    }
                    _ => true,
                };
                if !ok {
                    errors.push(self.issue(
                        "E_RESOURCE",
                        "handler root/script and confined file resolution must be supported and accessible to this user",
                        route.span(),
                    ));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    #[cold]
    #[inline(never)]
    fn issue(&self, code: &'static str, message: &str, span: Range<usize>) -> Diagnostic {
        Diagnostic::new(code, message, &self.path, &self.text, span)
    }

    #[cold]
    #[inline(never)]
    fn push_issue(
        &self,
        errors: &mut Vec<Diagnostic>,
        code: &'static str,
        message: &str,
        span: Range<usize>,
    ) {
        if errors.len() < 128 {
            errors.push(self.issue(code, message, span));
        }
    }
}

/// A diagnostic snapshot using effective credentials, never an authorization
/// token for a later filesystem operation. Runtime opens/connects still decide.
pub fn effective_access(path: &Path, access: rustix::fs::Access) -> bool {
    rustix::fs::accessat(rustix::fs::CWD, path, access, rustix::fs::AtFlags::EACCESS).is_ok()
}

/// Load a bounded UTF-8 document, then compile its semantic rules.
#[cold]
pub fn load(path: &Path) -> Result<ValidatedConfig, Vec<Diagnostic>> {
    let bytes = read_bounded(path, MAX_CONFIG_BYTES).map_err(|_| {
        vec![Diagnostic::new(
            "E_CONFIG_READ",
            "cannot read configuration as a regular file within the 1 MiB limit",
            path,
            "",
            0..0,
        )]
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        vec![Diagnostic::new(
            "E_CONFIG_UTF8",
            "configuration must be UTF-8",
            path,
            "",
            0..0,
        )]
    })?;
    parse_owned(path, text)
}

/// Parse without filesystem preflight, useful for tooling and isolated tests.
#[cold]
pub fn parse(path: &Path, text: &str) -> Result<ValidatedConfig, Vec<Diagnostic>> {
    parse_owned(path, text.to_owned())
}

#[cold]
fn parse_owned(path: &Path, text: String) -> Result<ValidatedConfig, Vec<Diagnostic>> {
    if text.len() > MAX_CONFIG_BYTES as usize {
        return Err(vec![Diagnostic::new(
            "E_CONFIG_SIZE",
            "configuration exceeds 1 MiB",
            path,
            "",
            0..0,
        )]);
    }
    let document = parser::parse_document(&text)
        .map_err(|e| vec![Diagnostic::new("E_SYNTAX", e.message, path, &text, e.span)])?;
    let mut config = ValidatedConfig {
        document,
        path: path.into(),
        text,
    };
    config.validate()?;
    Ok(config)
}

impl ValidatedConfig {
    #[cold]
    #[inline(never)]
    fn validate(&mut self) -> Result<(), Vec<Diagnostic>> {
        let mut errors = Vec::new();
        let mut add = |code, message: &str, span| {
            self.push_issue(&mut errors, code, message, span);
        };
        let d = &self.document;
        let mut mime_names = BTreeSet::new();
        let mut used_mime = BTreeSet::new();
        let mut mime_entries = 0usize;
        let mut approved_script_entries = 0usize;
        if d.proxy_mime_tables.len() > 32 {
            add(
                "E_PROXY_MIME",
                "at most 32 shared proxy MIME tables are allowed",
                0..0,
            );
        }
        for entry in &d.proxy_mime_tables {
            let table = entry.get_ref();
            mime_entries = mime_entries.saturating_add(table.types.len());
            if !valid_id(&table.name)
                || !mime_names.insert(table.name.as_str())
                || table.types.len() > 4096
                || mime_entries > 16384
                || table.types.iter().any(|(ext, kind)| {
                    !valid_proxy_mime_extension(ext) || !valid_proxy_mime_type(kind)
                })
            {
                add(
                    "E_PROXY_MIME",
                    "proxy MIME tables need unique valid names, canonical extensions, plain media types, at most 4096 entries each and 16384 overall",
                    entry.span(),
                );
            }
        }
        if !normal_absolute(&d.runtime.directory)
            || d.runtime
                .spool_directory
                .as_ref()
                .is_some_and(|p| !normal_absolute(p))
            || !(1..=128).contains(&d.runtime.blocking_tasks)
        {
            add(
                "E_RUNTIME",
                "runtime needs an absolute private directory and 1..128 blocking tasks",
                0..0,
            );
        }
        if std::os::unix::net::SocketAddr::from_pathname(d.runtime.directory.join("control.sock"))
            .is_err()
        {
            add(
                "E_RUNTIME",
                "runtime directory makes the private control socket path invalid or too long for this platform",
                0..0,
            );
        }
        if !(1..=64).contains(&d.runtime.frontend_workers)
            || !(1..=1024).contains(&d.runtime.worker_queue_capacity)
            || u64::from(d.runtime.frontend_workers) * 2 + u64::from(d.runtime.blocking_tasks) + 4
                > 256
        {
            add(
                "E_WORKERS",
                "require 1..64 frontend workers, 1..1024 queued sockets per worker and a combined thread budget of at most 256",
                0..0,
            );
        }
        if *d.schema_version.get_ref() != 1 {
            add(
                "E_SCHEMA",
                "schema_version must be 1",
                d.schema_version.span(),
            );
        }
        if d.listeners.is_empty()
            || d.listeners.len() > 32
            || d.sites.is_empty()
            || d.sites.len() > 1024
            || d.upstreams.len() > 1024
            || d.balancers.len() > 32
        {
            add(
                "E_COUNT",
                "require 1..32 listeners, 1..1024 sites, at most 1024 upstreams and 32 balancers",
                0..0,
            );
        }
        let mut listener_names = BTreeSet::new();
        let mut listeners = Vec::<SocketAddr>::new();
        for entry in &d.listeners {
            let v = entry.get_ref();
            if !valid_id(&v.name) || !listener_names.insert(v.name.clone()) || v.address.port() == 0
            {
                add(
                    "E_LISTENER",
                    "listener needs a unique identifier and a nonzero port",
                    entry.span(),
                );
            }
            if listeners
                .iter()
                .any(|previous| addresses_overlap(*previous, v.address))
            {
                add(
                    "E_LISTENER_OVERLAP",
                    "listener address overlaps another listener",
                    entry.span(),
                );
            }
            listeners.push(v.address);
        }
        let l = &d.limits;
        if !l.tls_sessions.valid() {
            add(
                "E_TLS_SESSIONS",
                "TLS sessions require 0..4096 global entries, at most 64 MiB charged storage (at least 2048 bytes when enabled) and 1..86400 seconds lifetime; zero entries disables resumption",
                0..0,
            );
        }
        if !l.tarpit.valid(l) {
            add(
                "E_TARPIT",
                "invalid tarpit quotas, duration, interval or reputation bounds; enable at most one quarter of frontend connections",
                0..0,
            );
        }

        if !l.upload.valid() {
            add(
                "E_UPLOAD_LIMIT",
                "upload needs a 1..86400 second absolute lifetime, positive minimum byte rate and a 1..60 second rate window",
                0..0,
            );
        }
        if [
            l.connections,
            l.active_requests,
            l.upstream_connections,
            l.per_peer_connections,
            l.per_peer_requests,
            l.per_peer_handshakes,
            l.handshakes,
            l.http2_streams_per_connection,
            l.header_bytes,
            l.header_count,
            l.request_target_bytes,
            l.stream_buffer_bytes,
            l.handshake_timeout_seconds,
            l.header_timeout_seconds,
            l.progress_timeout_seconds,
            l.idle_timeout_seconds,
            l.shutdown_timeout_seconds,
        ]
        .contains(&0)
            || l.body_bytes == 0
            || l.buffered_bytes == 0
        {
            add(
                "E_LIMIT",
                "resource limits and timeouts must be positive",
                0..0,
            );
        }
        if l.per_peer_connections > l.connections
            || l.per_peer_requests > l.active_requests
            || l.per_peer_handshakes > l.per_peer_connections
            || l.per_peer_handshakes > l.handshakes
            || l.handshakes > l.connections
            || l.http2_streams_per_connection > l.per_peer_requests
            || l.header_bytes > l.stream_buffer_bytes
            || u64::from(l.stream_buffer_bytes) > l.buffered_bytes
            || l.request_target_bytes > l.header_bytes
        {
            add(
                "E_LIMIT_RELATION",
                "peer/target/header/stream limits exceed their containing budgets",
                0..0,
            );
        }
        if l.header_bytes < 1024
            || l.header_bytes > 524288
            || l.header_count > 96
            || l.stream_buffer_bytes < 16384
            || l.stream_buffer_bytes > 1048576
            || l.connections > 100000
            || l.active_requests > 100000
            || l.upstream_connections > 100000
            || l.per_peer_requests_per_second > 1_000_000
            || l.buffered_bytes > 1024 * 1024 * 1024 * 1024
        {
            add(
                "E_LIMIT_RANGE",
                "protocol limits exceed supported ranges (headers 1..512 KiB/96 fields, streams 16 KiB..1 MiB, at most 100000 connections/requests, 1000000 per-peer req/s, 1 TiB buffer budget)",
                0..0,
            );
        }
        if l.http2_max_glitches > 10_000
            || l.http2_max_total_streams > 1_000_000
            || l.http2_min_streams_per_connection > l.http2_streams_per_connection
        {
            add(
                "E_HTTP2_LIMIT",
                "http2_max_glitches must be 0..10000, http2_max_total_streams must be 0..1000000, and http2_min_streams_per_connection must not exceed http2_streams_per_connection",
                0..0,
            );
        }
        if (l.http2_upload_window_bytes != 0 || l.http2_upload_budget_bytes != 0)
            && (!(65536..=1048576).contains(&l.http2_upload_window_bytes)
                || l.http2_upload_window_bytes <= l.stream_buffer_bytes
                || l.http2_upload_budget_bytes < u64::from(l.http2_upload_reservation())
                || l.http2_upload_budget_bytes > l.buffered_bytes)
        {
            add(
                "E_HTTP2_UPLOAD_WINDOW",
                "set both HTTP/2 upload limits to zero or use a 64 KiB..1 MiB window above stream_buffer_bytes with an extra budget covering the increase within buffered_bytes",
                0..0,
            );
        }
        if l.spool_file_bytes == 0
            || l.spool_file_bytes > 2 * 1024 * 1024 * 1024
            || l.spool_bytes < u64::from(l.spool_file_bytes)
            || l.spool_bytes > 1024 * 1024 * 1024 * 1024
            || l.spool_uploads == 0
            || l.spool_uploads > 100000
            || l.spool_timeout_seconds == 0
        {
            add(
                "E_SPOOL",
                "spooling needs 1 byte..2 GiB per upload file, a containing aggregate budget up to 1 TiB, 1..100000 uploads and a positive lifetime",
                0..0,
            );
        }
        if l.fpm_buffered_responses > 100000 {
            add(
                "E_FPM_RESPONSE_BUFFER",
                "at most 100000 buffered FastCGI responses are supported",
                0..0,
            );
        }
        let mut upstreams = BTreeMap::new();
        let mut tunnel_count = 0;
        for entry in &d.upstreams {
            let u = entry.get_ref();
            if !valid_id(&u.name) || upstreams.insert(u.name.as_str(), &u.protocol).is_some() {
                add(
                    "E_UPSTREAM_NAME",
                    "upstream identifier must be valid and unique",
                    entry.span(),
                );
            }
            let endpoint_ok = match &u.endpoint {
                Endpoint::Tcp { address } => private_ip(address.ip()) && address.port() != 0,
                Endpoint::Unix { path } => valid_socket_path(path),
                Endpoint::Host { host, port } => {
                    u.protocol == UpstreamProtocol::Http
                        && u.tls.is_some()
                        && u.tunnel.is_none()
                        && *port != 0
                        && valid_hostname(host)
                        && !host.eq_ignore_ascii_case("localhost")
                        && host.parse::<IpAddr>().is_err()
                }
            };
            if let Some(tls) = &u.tls
                && (!matches!(u.endpoint, Endpoint::Tcp { .. } | Endpoint::Host { .. })
                    || !normal_absolute(&tls.ca_certificate)
                    || !valid_hostname(&tls.server_name)
                    || rustls::pki_types::ServerName::try_from(tls.server_name.clone()).is_err())
            {
                add(
                    "E_UPSTREAM_TLS",
                    "upstream TLS requires TCP or Host, an absolute CA certificate path and an explicit server identity",
                    entry.span(),
                );
            }
            if let Endpoint::Tcp { address } = &u.endpoint
                && !loopback_ip(address.ip())
                && u.tls.is_none()
                && u.tunnel.is_none()
            {
                add(
                    "E_UPSTREAM_TRANSPORT",
                    "non-loopback TCP upstreams require verified TLS or explicit verified WireGuard pinning; local plaintext needs loopback or a protected Unix socket",
                    entry.span(),
                );
            }
            if let Some(tunnel) = &u.tunnel {
                tunnel_count += 1;
                if !cfg!(target_os = "linux")
                    || !crate::tunnel::valid_interface(&tunnel.interface)
                    || !matches!(u.endpoint,Endpoint::Tcp{address} if !loopback_ip(address.ip()))
                    || d.runtime.blocking_tasks < 2
                    || tunnel_count > 16
                {
                    add(
                        "E_UPSTREAM_TUNNEL",
                        "WireGuard requires Linux, a literal interface name, a non-loopback private TCP target, blocking_tasks>=2 and at most 16 tunneled upstreams",
                        entry.span(),
                    );
                }
            }
            if !endpoint_ok {
                add(
                    "E_ENDPOINT",
                    "upstream needs a private TCP address/nonzero port or an absolute Unix socket path of at most 107 bytes without dot components",
                    entry.span(),
                );
            }
            let loops_back = match &u.endpoint {
                Endpoint::Tcp { address } => d.listeners.iter().any(|listener| {
                    let listener = listener.get_ref().address;
                    let target = match address.ip() {
                        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
                        ip => ip,
                    };
                    listener.port() == address.port()
                        && listener.is_ipv4() == target.is_ipv4()
                        && (listener.ip() == target
                            || (listener.ip().is_unspecified() && target.is_loopback()))
                }),
                Endpoint::Unix { path } => path == &d.runtime.directory.join("control.sock"),
                Endpoint::Host { .. } => false,
            };
            if loops_back {
                add(
                    "E_UPSTREAM_LOOP",
                    "upstream targets a configured frontend listener or the private control socket",
                    entry.span(),
                );
            }
            if (u.protocol == UpstreamProtocol::Http
                && !u.authority.as_deref().is_some_and(valid_authority))
                || (u.protocol == UpstreamProtocol::Fastcgi && u.authority.is_some())
            {
                add(
                    "E_AUTHORITY",
                    "HTTP upstream requires a valid authority; FastCGI must not define one",
                    entry.span(),
                );
            }
            let p = &u.pool;
            #[cfg(feature = "experimental-phpd")]
            if u.protocol == UpstreamProtocol::Phpd
                && (!matches!(u.endpoint, Endpoint::Unix { .. })
                    || u.authority.is_some()
                    || u.tls.is_some()
                    || u.tunnel.is_some()
                    || p.reuse
                    || p.idle_connections != 0)
            {
                add(
                    "E_PHPD_TRANSPORT",
                    "experimental PHP companion requires a private Unix socket, no authority/TLS/tunnel and no reuse or idle connections",
                    entry.span(),
                );
            }
            let dynamic_pool_invalid = match (p.min_connections, p.full_connections) {
                (None, None) => false,
                (Some(min), Some(full)) => {
                    min == 0 || min > p.connections || full == 0 || full > l.active_requests
                }
                _ => true,
            };
            let decay_invalid = p.idle_decay_seconds.is_some_and(|secs| {
                !(1..=3600).contains(&secs) || !p.reuse || p.idle_connections == 0
            });
            if p.connections == 0
                || p.connections > l.connections
                || p.connections > l.upstream_connections
                || p.idle_connections > p.connections
                || (!p.reuse && p.idle_connections != 0)
                || dynamic_pool_invalid
                || decay_invalid
                || p.waiting_requests > l.active_requests
                || [
                    p.wait_timeout_seconds,
                    p.connect_timeout_seconds,
                    p.idle_timeout_seconds,
                    p.max_age_seconds,
                    p.max_requests,
                ]
                .contains(&0)
            {
                add(
                    "E_POOL",
                    "pool limits/timeouts must be positive and fit global budgets; disabled reuse requires zero idle connections; min_connections/full_connections must be paired and idle_decay_seconds requires reuse and idle connections",
                    entry.span(),
                );
            }
            if p.tcp_keepalive
                && !matches!(u.endpoint, Endpoint::Tcp { .. } | Endpoint::Host { .. })
            {
                add(
                    "E_POOL_TRANSPORT",
                    "TCP keepalive is supported only on TCP/Host upstreams",
                    entry.span(),
                );
            }
            if p.response_timeout_seconds.is_some_and(|timeout| {
                !(1..=86400).contains(&timeout) || u.protocol != UpstreamProtocol::Http
            }) {
                add(
                    "E_POOL_RESPONSE_TIMEOUT",
                    "response timeout overrides require HTTP upstreams and 1..86400 seconds",
                    entry.span(),
                );
            }
        }
        let physical_upstreams = upstreams.clone();
        let mut member_count = 0usize;
        for entry in &d.balancers {
            let group = entry.get_ref();
            if !valid_id(&group.name)
                || upstreams
                    .insert(group.name.as_str(), &UpstreamProtocol::Http)
                    .is_some()
            {
                add(
                    "E_BALANCER_NAME",
                    "balancer names must be valid and share a unique namespace with upstreams",
                    entry.span(),
                );
            }
            member_count = member_count.saturating_add(group.members.len());
            let mut members = BTreeSet::new();
            if group.members.is_empty()
                || group.members.len() > 32
                || member_count > 256
                || !group.members.iter().any(|member| !member.backup)
                || group.members.iter().any(|member| {
                    !(1..=1000).contains(&member.weight)
                        || !members.insert(member.upstream.as_str())
                        || physical_upstreams
                            .get(member.upstream.as_str())
                            .is_none_or(|protocol| **protocol != UpstreamProtocol::Http)
                })
            {
                add(
                    "E_BALANCER_MEMBER",
                    "balancers require 1..32 unique physical HTTP upstream members (at least one non-backup primary) with weights 1..1000, at most 256 member references overall; recursive groups are forbidden",
                    entry.span(),
                );
            }
            if !(1..=3600).contains(&group.retry_seconds)
                || !(1..=1000).contains(&group.passive_fails)
                || group.slowstart_seconds > 3600
                || group.failure_statuses.len() > 16
                || !all_unique(&group.failure_statuses)
                || group
                    .failure_statuses
                    .iter()
                    .any(|status| !(400..=599).contains(status))
            {
                add(
                    "E_BALANCER_FAILURE",
                    "balancer retry must be 1..3600 seconds, passive_fails 1..1000, slowstart_seconds 0..3600, with at most 16 unique error status codes",
                    entry.span(),
                );
            }
            if group.health.as_ref().is_some_and(|health| {
                !valid_redirect_prefix(&health.path)
                    || !(1..=3600).contains(&health.interval_seconds)
                    || !(1..=30).contains(&health.timeout_seconds)
                    || health.timeout_seconds > health.interval_seconds
                    || health.fast_interval_seconds.is_some_and(|fast| {
                        !(1..=health.interval_seconds).contains(&fast)
                            || health.timeout_seconds > fast
                    })
                    || health
                        .drain_status
                        .is_some_and(|code| !(400..=599).contains(&code))
                    || !(1..=10).contains(&health.passes)
                    || !(1..=10).contains(&health.fails)
                    || l.upstream_connections < 2
                    || l.header_count < 3
            }) {
                add(
                    "E_BALANCER_HEALTH",
                    "health checks need a canonical local path, interval 1..3600s, timeout 1..30s within interval/fast_interval, optional drain_status 400..599, pass/fail thresholds 1..10 and at least two upstream slots",
                    entry.span(),
                );
            }
        }
        let mut host_owners = BTreeSet::new();
        let mut wildcard_names = 0usize;
        let mut agent_bytes = 0usize;
        let mut url_access_count = 0usize;
        let mut local_error_bytes = 0usize;
        let mut access_log_formats: BTreeMap<&Path, AccessLogFormat> = BTreeMap::new();
        let mut error_log_paths: BTreeSet<&Path> = BTreeSet::new();
        let valid_log_path = |p: &Path| {
            normal_absolute(p)
                && p.file_name().is_some()
                && !p.as_os_str().as_encoded_bytes().ends_with(b"/")
        };
        if let Some(file) = &d.logging.access_log {
            if !valid_log_path(&file.path) {
                add(
                    "E_LOGGING",
                    "access_log requires an absolute regular file path without traversal segments",
                    0..0,
                );
            } else {
                access_log_formats.insert(&file.path, file.format);
            }
        }
        if let Some(path) = &d.logging.error_log {
            if !valid_log_path(path) {
                add(
                    "E_LOGGING",
                    "error_log requires an absolute regular file path without traversal segments",
                    0..0,
                );
            } else {
                if access_log_formats.contains_key(path.as_path()) {
                    add(
                        "E_LOGGING",
                        "access_log and error_log must not share the same file path",
                        0..0,
                    );
                }
                error_log_paths.insert(path.as_path());
            }
        }
        for entry in &d.sites {
            let site = entry.get_ref();
            match (&site.access_log, site.access_log_query) {
                (Some(SiteAccessLog::Off), Some(_)) => {
                    add(
                        "E_LOGGING",
                        "access_log_query cannot be set when site access_log is off",
                        entry.span(),
                    );
                }
                (Some(SiteAccessLog::File(file)), Some(_)) if file.include_query.is_some() => {
                    add(
                        "E_LOGGING",
                        "specify query logging with either access_log { include_query ... } or access_log_query, not both",
                        entry.span(),
                    );
                }
                _ => {}
            }
            if let Some(SiteAccessLog::File(file)) = &site.access_log {
                if !valid_log_path(&file.path) {
                    add(
                        "E_LOGGING",
                        "site access_log requires an absolute regular file path without traversal segments",
                        entry.span(),
                    );
                } else {
                    if error_log_paths.contains(file.path.as_path()) {
                        add(
                            "E_LOGGING",
                            "access_log and error_log must not share the same file path",
                            entry.span(),
                        );
                    }
                    if let Some(prev) = access_log_formats.insert(&file.path, file.format)
                        && prev != file.format
                    {
                        add(
                            "E_LOGGING",
                            "shared access_log file must use one consistent format",
                            entry.span(),
                        );
                    }
                }
            }
            if let Some(SiteErrorLog::File(path)) = &site.error_log {
                if !valid_log_path(path) {
                    add(
                        "E_LOGGING",
                        "site error_log requires an absolute regular file path without traversal segments",
                        entry.span(),
                    );
                } else {
                    if access_log_formats.contains_key(path.as_path()) {
                        add(
                            "E_LOGGING",
                            "access_log and error_log must not share the same file path",
                            entry.span(),
                        );
                    }
                    error_log_paths.insert(path.as_path());
                }
            }
        }
        for entry in &d.sites {
            let site = entry.get_ref();
            url_access_count = url_access_count.saturating_add(site.url_access.len());
            let mut prefixes = BTreeSet::new();
            if site.url_access.len() > 32
                || url_access_count > 4096
                || site.url_access.iter().any(|rule| {
                    !rule.valid()
                        || !prefixes.insert((
                            rule.prefix.as_str(),
                            rule.require,
                            rule.match_kind,
                            rule.case_insensitive,
                        ))
                })
            {
                add(
                    "E_URL_ACCESS",
                    "URL access needs at most 32 unique canonical path selectors per site and 4096 per configuration; prefixes must be at most 1024 bytes",
                    entry.span(),
                );
            }
            if site.local_errors.len() > 1
                || site.local_errors.iter().any(|page| {
                    page.status != 503
                        || page.body.is_empty()
                        || page.body.len() > 16384
                        || (page.content_type == "text/html; charset=iso-8859-1"
                            && !page.body.is_ascii())
                        || !matches!(
                            page.content_type.as_str(),
                            "text/plain; charset=utf-8"
                                | "text/html; charset=utf-8"
                                | "text/html; charset=iso-8859-1"
                        )
                })
            {
                add(
                    "E_LOCAL_ERROR",
                    "local_errors accepts one status 503 page with 1..16384 UTF-8 bytes and an explicit supported text content type; upstream responses are never replaced",
                    entry.span(),
                );
            }
            let mut error_doc_statuses = BTreeSet::new();
            if site.error_documents.len() > 8
                || site.error_documents.iter().any(|doc| {
                    !(400..=599).contains(&doc.status)
                        || !error_doc_statuses.insert(doc.status)
                        || site.local_errors.iter().any(|p| p.status == doc.status)
                        || !valid_route_path(&doc.path)
                        || doc.path == "/"
                        || crate::routing::protected(&doc.path, &site.well_known)
                        || crate::routing::script_source(&doc.path)
                })
            {
                add(
                    "E_ERROR_DOCUMENT",
                    "error_documents accepts up to eight unique 4xx/5xx statuses not duplicated by local_errors with canonical non-root non-protected non-script local paths",
                    entry.span(),
                );
            }
            if site.query_guards.len() > 16
                || site.query_guards.iter().any(|guard| {
                    !valid_route_path(&guard.exact_path)
                        || !matches!(guard.status, 403 | 404)
                        || guard.require_all_params.is_empty()
                        || guard.require_all_params.len() > 4
                        || !all_unique(&guard.require_all_params)
                        || guard.require_all_params.iter().any(|p| {
                            p.is_empty()
                                || p.len() > 64
                                || !p
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                        })
                })
            {
                add(
                    "E_QUERY_GUARD",
                    "query_guards accepts up to 16 exact-path guards with status 403/404 and 1..4 unique ASCII parameter names",
                    entry.span(),
                );
            }
            local_error_bytes = local_error_bytes.saturating_add(
                site.local_errors
                    .iter()
                    .map(|page| page.body.len())
                    .sum::<usize>(),
            );
            if local_error_bytes > 1048576 {
                add(
                    "E_LOCAL_ERROR_BUDGET",
                    "local error bodies exceed the 1 MiB generation budget",
                    entry.span(),
                );
            }
            if let Some(policy) = &site.read_only
                && (!normal_absolute(&policy.marker)
                    || policy.marker.as_os_str().len() > 4096
                    || policy.marker.file_name().is_none()
                    || policy.marker.starts_with(&d.runtime.directory)
                    || policy.marker.starts_with(d.runtime.spool_directory())
                    || policy.exempt_paths.len() > 32
                    || policy
                        .exempt_paths
                        .iter()
                        .any(|path| !crate::read_only::valid_path(path))
                    || !all_unique(&policy.exempt_paths))
            {
                add(
                    "E_READ_ONLY",
                    "read_only needs an absolute marker outside runtime storage and at most 32 unique canonical path templates of at most 1024 bytes; only whole-segment {hex36} substitutions are supported",
                    entry.span(),
                );
            }
            if let Some(auth) = &site.basic_auth
                && (!normal_absolute(&auth.user_file)
                    || auth.user_file.starts_with(&d.runtime.directory)
                    || auth.user_file.starts_with(d.runtime.spool_directory())
                    || !crate::auth::valid_realm(&auth.realm))
            {
                add(
                    "E_BASIC_AUTH",
                    "basic_auth requires a bounded printable realm without quotes/backslashes and an absolute user file outside runtime storage",
                    entry.span(),
                );
            }
            if let Some(names) = &site.listeners {
                let mut unique = BTreeSet::new();
                if names.is_empty()
                    || names.len() > 32
                    || names
                        .iter()
                        .any(|name| !listener_names.contains(name) || !unique.insert(name))
                {
                    add(
                        "E_SITE_LISTENERS",
                        "site listeners must name 1..32 distinct configured listeners",
                        entry.span(),
                    );
                }
            }
            let selected_listeners: Vec<_> = d
                .listeners
                .iter()
                .map(Spanned::get_ref)
                .filter(|listener| site.listens_on(&listener.name))
                .collect();
            if site.basic_auth.is_some()
                && (!site.requires_tls()
                    || selected_listeners.iter().any(|listener| !listener.https))
            {
                add(
                    "E_BASIC_AUTH_TLS",
                    "basic_auth requires an HTTPS origin and exclusively HTTPS listener bindings",
                    entry.span(),
                );
            }
            if site.basic_auth.is_some() && d.runtime.blocking_tasks < 2 {
                add(
                    "E_BASIC_AUTH_BUDGET",
                    "basic_auth requires at least two blocking tasks to preserve filesystem capacity",
                    entry.span(),
                );
            }
            let site_upload = site.limits.upload.resolve(l.upload);
            if site
                .limits
                .active_requests
                .is_some_and(|n| n == 0 || n > l.active_requests)
            {
                add(
                    "E_SITE_REQUEST_LIMIT",
                    "site active_requests must fit within global active_requests and be positive",
                    entry.span(),
                );
            }
            if site
                .limits
                .http1_keepalive_requests
                .is_some_and(|n| !(1..=1_000_000).contains(&n))
            {
                add(
                    "E_SITE_KEEPALIVE_LIMIT",
                    "http1_keepalive_requests must be 1..1000000; omission retains existing connection behavior",
                    entry.span(),
                );
            }
            if !site_upload.valid() {
                add("E_UPLOAD_LIMIT", "invalid site upload policy", entry.span());
            }
            if site
                .limits
                .body_bytes
                .is_some_and(|bytes| bytes == 0 || bytes > l.body_bytes)
            {
                add(
                    "E_SITE_BODY_LIMIT",
                    "site body_bytes must be positive and no greater than the global body_bytes ceiling",
                    entry.span(),
                );
            }
            if !response_headers_valid(site.response_headers.iter(), &d.limits) {
                add(
                    "E_RESPONSE_HEADERS",
                    "response headers require supported names/operations, literal bounded values/statuses and room within header budgets",
                    entry.span(),
                );
            }
            if site.basic_auth.is_some()
                && site
                    .response_headers
                    .iter()
                    .chain(
                        site.routes
                            .iter()
                            .flat_map(|route| route.get_ref().response_headers.iter()),
                    )
                    .any(|rule| {
                        rule.name.eq_ignore_ascii_case("www-authenticate")
                            && rule
                                .statuses
                                .as_ref()
                                .is_none_or(|statuses| statuses.contains(&401))
                    })
            {
                add(
                    "E_BASIC_AUTH_HEADERS",
                    "basic_auth requires its 401 challenge to remain unmodified by response policy",
                    entry.span(),
                );
            }
            if !site.access.valid() {
                add(
                    "E_ACCESS",
                    "access lists need at most 256 canonical networks each; mapped IPv6 CIDRs are unsupported",
                    entry.span(),
                );
            }
            if site
                .client_ip
                .as_ref()
                .is_some_and(|policy| !policy.valid())
            {
                add(
                    "E_CLIENT_IP",
                    "client-IP policy needs 1..256 unique canonical nonzero-prefix trusted proxy networks without mapped IPv6",
                    entry.span(),
                );
            }
            if site
                .default_charset
                .as_deref()
                .is_some_and(|label| !valid_charset(label))
            {
                add(
                    "E_SITE_CHARSET",
                    "site default charset needs a bounded ASCII label; it does not transcode payload bytes",
                    entry.span(),
                );
            }
            if site.well_known.len() > 64
                || site
                    .well_known
                    .iter()
                    .any(|p| !p.starts_with("/.well-known/") || !valid_route_path(p))
            {
                add(
                    "E_WELL_KNOWN",
                    "well_known must list at most 64 explicit paths/prefixes under /.well-known/",
                    entry.span(),
                );
            }
            if site.names.is_empty()
                || site.names.len() > 100
                || site.routes.is_empty()
                || site.routes.len() > 1024
            {
                add(
                    "E_SITE_COUNT",
                    "site needs 1..100 names and 1..1024 explicit routes",
                    entry.span(),
                );
            }
            for name in &site.names {
                wildcard_names += usize::from(name.starts_with("*."));
                let mut unique = true;
                for listener in &selected_listeners {
                    unique &=
                        host_owners.insert((listener.name.clone(), name.to_ascii_lowercase()));
                }
                if !valid_site_name(name) || !unique || wildcard_names > 128 {
                    add(
                        "E_HOST",
                        "site names need ASCII DNS literals or *.DNS suffixes, unique ownership per listener and at most 128 wildcard names; wildcard suffixes need two labels and trailing dots are unsupported",
                        entry.span(),
                    );
                }
            }
            if selected_listeners.iter().any(|listener| listener.https) && site.tls.is_none() {
                add(
                    "E_TLS_REQUIRED",
                    "site needs TLS material when selected by an HTTPS listener",
                    entry.span(),
                );
            }
            if site.preserve_encoded_slashes
                && (site.agent_policy.is_some()
                    || site.routes.len() != 1
                    || site.routes.first().is_none_or(|r| {
                        let r = r.get_ref();
                        r.prefix.as_deref() != Some("/")
                            || r.exact.is_some()
                            || !r.hosts.is_empty()
                            || !matches!(
                                &r.handler,
                                Handler::Proxy {
                                    request_target: ProxyTarget::Canonical | ProxyTarget::Original,
                                    path_prefix,
                                    ..
                                } if path_prefix.as_deref().is_none_or(|p| p == "/")
                            )
                    }))
            {
                add(
                    "E_ENCODED_SLASH_POLICY",
                    "encoded slashes require one unchanged root HTTP proxy without mixed handlers or agent endpoints",
                    entry.span(),
                );
            }
            if let Some(tls) = &site.tls
                && !tls.crypto.valid()
            {
                add(
                    "E_TLS_CRYPTO",
                    "TLS crypto needs at most nine unique supported ciphers, compatible with every enabled modern protocol version",
                    entry.span(),
                );
            }
            if let Some(tls) = &site.tls
                && (!normal_absolute(&tls.certificate)
                    || !normal_absolute(&tls.key)
                    || tls
                        .chain_certificate
                        .as_ref()
                        .is_some_and(|chain| !normal_absolute(chain) || *chain == tls.key)
                    || tls.key == tls.certificate)
            {
                add(
                    "E_TLS_PATH",
                    "TLS certificate/key require distinct absolute paths without dot components",
                    entry.span(),
                );
            }
            let origin_ok = site.public_origin.parse::<Uri>().ok().is_some_and(|uri| {
                matches!(uri.scheme_str(), Some("http" | "https"))
                    && uri.authority().is_some_and(|a| valid_authority(a.as_str()))
                    && uri
                        .host()
                        .is_some_and(|h| site.names.iter().any(|n| n.eq_ignore_ascii_case(h)))
                    && matches!(uri.path(), "" | "/")
                    && uri.query().is_none()
                    && (uri.scheme_str() != Some("https") || site.tls.is_some())
            });
            if !origin_ok {
                add(
                    "E_ORIGIN",
                    "public_origin must be an http(s) origin owned by this site; HTTPS requires TLS material",
                    entry.span(),
                );
            }
            if let Some(policy) = &site.agent_policy {
                match crate::agent::render(policy, &site.public_origin) {
                    Ok(bytes)
                        if !site.routes.iter().any(|r| {
                            matches!(r.get_ref().handler, Handler::ApacheFallback { .. })
                        }) =>
                    {
                        agent_bytes = agent_bytes.saturating_add(bytes.len());
                        if agent_bytes > crate::agent::MAX_TOTAL_BYTES {
                            add(
                                "E_AGENT_POLICY",
                                "generated agent policies exceed the 1 MiB generation budget",
                                entry.span(),
                            );
                        }
                    }
                    _ => add(
                        "E_AGENT_POLICY",
                        "agent policy requires bounded single-line metadata and canonical local paths; whole-site Apache fallback is unsupported",
                        entry.span(),
                    ),
                }
            }
            let mut matches = BTreeSet::new();
            for route_entry in &site.routes {
                let route = route_entry.get_ref();
                if route
                    .handler
                    .static_representation()
                    .and_then(|rep| rep.markdown_html.as_ref())
                    .is_some_and(|options| {
                        !crate::markdown_html::valid(
                            options,
                            d.limits.buffered_bytes.saturating_sub(
                                u64::from(d.limits.stream_buffer_bytes) * 8
                                    + u64::from(d.limits.header_bytes) * 2,
                            ),
                        )
                    })
                {
                    add(
                        "E_MARKDOWN_HTML",
                        "Markdown HTML requires bounded input/output/workspace within buffered_bytes and normal relative HTML template paths",
                        route_entry.span(),
                    );
                }
                if let Some(rep) = route.handler.static_representation()
                    && rep.html_to_markdown
                    && !crate::markdown_html::valid(
                        &rep.conversion_limits(),
                        d.limits.buffered_bytes.saturating_sub(
                            u64::from(d.limits.stream_buffer_bytes) * 8
                                + u64::from(d.limits.header_bytes) * 2,
                        ),
                    )
                {
                    add(
                        "E_HTML_TO_MARKDOWN",
                        "HTML conversion requires bounded input and output within buffered_bytes",
                        route_entry.span(),
                    );
                }
                if !route.upload.resolve(site_upload).valid() {
                    add(
                        "E_UPLOAD_LIMIT",
                        "invalid route upload policy",
                        route_entry.span(),
                    );
                }
                if !response_headers_valid(
                    site.response_headers.iter().chain(&route.response_headers),
                    &d.limits,
                ) {
                    add(
                        "E_RESPONSE_HEADERS",
                        "combined site/route response policy exceeds supported names, values, status or header budgets",
                        route_entry.span(),
                    );
                }
                if !route.access.valid() {
                    add(
                        "E_ACCESS",
                        "access lists need at most 256 canonical networks each; mapped IPv6 CIDRs are unsupported",
                        route_entry.span(),
                    );
                }
                let matcher = match (&route.exact, &route.prefix) {
                    (Some(p), None) => Some((true, p)),
                    (None, Some(p)) => Some((false, p)),
                    _ => None,
                };
                let hosts: BTreeSet<_> =
                    route.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
                if route.hosts.len() > 64
                    || hosts.len() != route.hosts.len()
                    || route.hosts.iter().any(|host| {
                        !valid_hostname(host)
                            || !site
                                .names
                                .iter()
                                .any(|owner| owner.eq_ignore_ascii_case(host))
                    })
                {
                    add(
                        "E_ROUTE_HOST",
                        "route hosts need at most 64 unique literal DNS names explicitly owned by this site",
                        route_entry.span(),
                    );
                }
                let methods: BTreeSet<_> = route
                    .methods
                    .iter()
                    .map(|m| m.to_ascii_uppercase())
                    .collect();
                if route.methods.len() > 8
                    || methods.len() != route.methods.len()
                    || methods.iter().any(|m| {
                        !matches!(
                            m.as_str(),
                            "GET"
                                | "HEAD"
                                | "POST"
                                | "PUT"
                                | "PATCH"
                                | "DELETE"
                                | "OPTIONS"
                                | "PROPFIND"
                                | "PROPPATCH"
                                | "MKCOL"
                                | "COPY"
                                | "MOVE"
                                | "LOCK"
                                | "UNLOCK"
                                | "REPORT"
                        )
                    })
                {
                    add(
                        "E_ROUTE_METHOD",
                        "route methods need at most 8 unique standard HTTP methods",
                        route_entry.span(),
                    );
                }
                if route.body_bytes.is_some_and(|b| b > l.body_bytes) {
                    add(
                        "E_BODY_LIMIT",
                        "route body_bytes must not exceed global limits.body_bytes",
                        route_entry.span(),
                    );
                }
                let method_keys: Vec<Option<String>> = if methods.is_empty() {
                    vec![None]
                } else {
                    methods.iter().cloned().map(Some).collect()
                };
                if !matcher.is_some_and(|(exact, path)| {
                    valid_route_path(path)
                        && method_keys.iter().all(|method| {
                            if hosts.is_empty() {
                                matches.insert((exact, path.clone(), None, method.clone()))
                            } else {
                                hosts.iter().all(|host| {
                                    matches.insert((
                                        exact,
                                        path.clone(),
                                        Some(host.clone()),
                                        method.clone(),
                                    ))
                                })
                            }
                        })
                }) {
                    add(
                        "E_ROUTE",
                        "route requires one exact or prefix path unique within each host/method selector; percent/query/fragment and dot segments are forbidden",
                        route_entry.span(),
                    );
                }
                if matches!(
                    route.handler,
                    Handler::ServerStatus | Handler::BalancerManager { .. }
                ) {
                    let restricted = [&site.access, &route.access].iter().any(|access| {
                        access
                            .allow
                            .as_ref()
                            .is_some_and(|nets| nets.iter().all(|net| net.prefix_len() > 0))
                    });
                    if !restricted {
                        add(
                            "E_ADMIN_ACCESS",
                            "native operational pages require an explicit site or route IP allowlist without unrestricted networks",
                            route_entry.span(),
                        );
                    }
                    if let Handler::BalancerManager { balancers } = &route.handler {
                        let routed = |name: &str| {
                            site.routes.iter().any(|r| {
                            matches!(&r.get_ref().handler, Handler::Proxy { upstream, websocket_upstream, .. }
                                if upstream == name || websocket_upstream.as_deref() == Some(name))
                        })
                        };
                        if !site.requires_tls()
                            || balancers.is_empty()
                            || balancers.len() > 8
                            || !all_unique(balancers)
                            || balancers.iter().any(|name| {
                                !d.balancers.iter().any(|g| g.get_ref().name == *name)
                                    || !routed(name)
                                    || d.sites.iter().any(|other| {
                                        let other = other.get_ref();
                                        !std::ptr::eq(site, other) && other.routes.iter().any(|r| {
                                            matches!(&r.get_ref().handler, Handler::Proxy { upstream, websocket_upstream, .. }
                                                if upstream == name || websocket_upstream.as_deref() == Some(name.as_str()))
                                        })
                                    })
                            })
                        {
                            add(
                                "E_ADMIN_BALANCER",
                                "balancer administration requires HTTPS and 1..8 unique balancers exclusively routed by the same site",
                                route_entry.span(),
                            );
                        }
                    }
                }
                if route.prefix_match == PrefixMatch::Literal
                    && (route.prefix.is_none()
                        || !matches!(
                            route.handler,
                            Handler::Proxy { .. }
                                | Handler::ServerStatus
                                | Handler::BalancerManager { .. }
                        ))
                {
                    add(
                        "E_PROXY_PATH",
                        "literal prefix matching requires an explicit proxy or native operational prefix route",
                        route_entry.span(),
                    );
                }
                if let Handler::Proxy {
                    client_ip_header,
                    strip_request_headers,
                    path_prefix,
                    request_target,
                    reverse,
                    default_charset,
                    mime_table,
                    omit_etag_extensions,
                    upstream,
                    websocket,
                    websocket_upstream,
                    ..
                } = &route.handler
                {
                    if strip_request_headers.len() > 16
                        || !all_unique(strip_request_headers)
                        || strip_request_headers.iter().any(|name| {
                            name.is_empty()
                                || name.len() > 64
                                || name != &name.to_ascii_lowercase()
                                || http::HeaderName::from_bytes(name.as_bytes()).is_err()
                                || matches!(
                                    name.as_str(),
                                    "host"
                                        | "content-length"
                                        | "transfer-encoding"
                                        | "connection"
                                        | "upgrade"
                                )
                        })
                    {
                        add(
                            "E_PROXY_STRIP_HEADERS",
                            "strip_request_headers needs at most 16 unique valid lowercase non-framing header names",
                            route_entry.span(),
                        );
                    }
                    if client_ip_header
                        .as_deref()
                        .is_some_and(|name| !valid_proxy_client_ip_header(name))
                    {
                        add(
                            "E_PROXY_CLIENT_IP_HEADER",
                            "client_ip_header must be a lowercase x-...-ip name of 6..64 bytes; forwarded and Zubio reserved namespaces are excluded",
                            route_entry.span(),
                        );
                    }
                    if !omit_etag_extensions.is_empty()
                        && (*request_target != ProxyTarget::Canonical
                            || omit_etag_extensions.len() > 8
                            || omit_etag_extensions.iter().any(|v| {
                                v.is_empty()
                                    || v.len() > 32
                                    || !v.bytes().all(|b| {
                                        b.is_ascii_lowercase()
                                            || b.is_ascii_digit()
                                            || matches!(b, b'_' | b'-')
                                    })
                            })
                            || !all_unique(omit_etag_extensions))
                    {
                        add(
                            "E_PROXY_ETAG",
                            "proxy ETag omission needs at most eight unique lowercase plain extensions of 1..32 bytes, canonical request targets; informational upgrade responses retain their metadata",
                            route_entry.span(),
                        );
                    }
                    if let Some(name) = mime_table {
                        used_mime.insert(name.as_str());
                        if !mime_names.contains(name.as_str())
                            || *request_target != ProxyTarget::Canonical
                        {
                            add(
                                "E_PROXY_MIME",
                                "proxy MIME table reference must name a configured table and use canonical request targets",
                                route_entry.span(),
                            );
                        }
                    }
                    if default_charset
                        .as_deref()
                        .is_some_and(|v| !valid_charset(v))
                    {
                        add(
                            "E_PROXY_CHARSET",
                            "proxy default charset needs a 1..64 byte ASCII alphanumeric label with only dot, underscore or hyphen after its first character",
                            route_entry.span(),
                        );
                    }
                    if websocket_upstream.as_ref().is_some_and(|name| {
                        !websocket
                            || name == upstream
                            || upstreams
                                .get(name.as_str())
                                .is_none_or(|p| **p != UpstreamProtocol::Http)
                    }) {
                        add(
                            "E_WEBSOCKET_UPSTREAM",
                            "a distinct WebSocket upstream requires websocket=true and a different existing HTTP upstream or group",
                            route_entry.span(),
                        );
                    }
                    if path_prefix.as_ref().is_some_and(|path| {
                        *request_target != ProxyTarget::Canonical
                            || !valid_redirect_prefix(path)
                            || !route
                                .prefix
                                .as_ref()
                                .is_some_and(|path| valid_redirect_prefix(path))
                    }) {
                        add(
                            "E_PROXY_PATH",
                            "proxy path replacement requires canonical request targets and explicit ASCII unreserved source/target prefix paths",
                            route_entry.span(),
                        );
                    }
                    if reverse.len() > 32
                        || reverse.iter().any(|mapping| {
                            !valid_redirect_prefix(&mapping.to)
                                || mapping.from.len() > 8192
                                || mapping.from.contains('#')
                                || !mapping.from.parse::<Uri>().ok().is_some_and(|uri| {
                                    matches!(
                                        uri.scheme_str(),
                                        Some("http" | "https" | "ws" | "wss")
                                    ) && uri.authority().is_some_and(|authority| {
                                        valid_authority(authority.as_str())
                                    }) && uri.query().is_none()
                                        && valid_redirect_prefix(uri.path())
                                })
                        })
                    {
                        add(
                            "E_PROXY_REVERSE",
                            "proxy reverse mappings need at most 32 literal HTTP/WS URL prefixes without query/fragment and canonical local target prefixes",
                            route_entry.span(),
                        );
                    }
                }
                match &route.handler {
                    Handler::Static {
                        root,
                        asset_manifest,
                        file,
                        strip_prefix,
                        index,
                        mime_table,
                        mime_types,
                        cache_control,
                        representation,
                        ..
                    } => {
                        if let Some(path) = asset_manifest
                            && (!normal_absolute(path)
                                || path.file_name().is_none()
                                || path.parent().is_none_or(|private| {
                                    d.sites
                                        .iter()
                                        .flat_map(|s| &s.get_ref().routes)
                                        .filter_map(|r| match &r.get_ref().handler {
                                            Handler::Fastcgi { document_root, .. } => {
                                                document_root.as_deref()
                                            }
                                            handler => handler.static_root(),
                                        })
                                        .any(|public| {
                                            private.starts_with(public)
                                                || public.starts_with(private)
                                        })
                                }))
                        {
                            add(
                                "E_ASSET_MANIFEST",
                                "asset_manifest requires a private absolute path outside every document root",
                                route_entry.span(),
                            );
                        }
                        if let Some(name) = mime_table {
                            if !mime_names.contains(name.as_str()) {
                                add(
                                    "E_PROXY_MIME",
                                    "static mime_table must reference a declared mime_table",
                                    route_entry.span(),
                                );
                            } else {
                                used_mime.insert(name.as_str());
                            }
                        }
                        if let Some(filename) = file
                            && (route.exact.is_none()
                                || *strip_prefix
                                || !valid_index(filename)
                                || crate::routing::script_source(filename))
                        {
                            add(
                                "E_STATIC_FILE",
                                "static file requires an exact route, strip_prefix=false and a plain non-script filename inside root",
                                route_entry.span(),
                            );
                        }
                        if *strip_prefix
                            && (route.exact.is_some()
                                || route.prefix.as_deref().is_none_or(|prefix| {
                                    prefix == "/" || !valid_redirect_prefix(prefix)
                                }))
                        {
                            add(
                                "E_STATIC_MOUNT",
                                "static strip_prefix requires a non-root literal ASCII prefix route",
                                route_entry.span(),
                            );
                        }
                        if !normal_absolute(root)
                            || index.len() > 16
                            || index.iter().any(|s| !valid_index(s))
                        {
                            add(
                                "E_STATIC",
                                "static root must be absolute; indexes must be plain nonhidden filenames without separators",
                                route_entry.span(),
                            );
                        }
                        if !valid_static_headers(mime_types, cache_control, representation) {
                            add(
                                "E_STATIC_HEADERS",
                                "static metadata needs at most 4096 lowercase extension mappings, valid MIME/cache values up to 1024 bytes and directory redirect status 301 or 308",
                                route_entry.span(),
                            );
                        }
                        if d.sites
                            .iter()
                            .filter_map(|s| s.get_ref().tls.as_ref())
                            .any(|tls| tls.material_paths().any(|path| path.starts_with(root)))
                            || d.sites
                                .iter()
                                .filter_map(|s| s.get_ref().basic_auth.as_ref())
                                .any(|auth| auth.user_file.starts_with(root))
                            || d.runtime.directory.starts_with(root)
                            || d.runtime.spool_directory().starts_with(root)
                            || access_log_formats.keys().any(|p| p.starts_with(root))
                            || error_log_paths.iter().any(|p| p.starts_with(root))
                        {
                            add(
                                "E_SECRET_ROOT",
                                "static roots must not contain TLS material, authentication files, log files, or the runtime directory",
                                route_entry.span(),
                            );
                        }
                    }
                    #[cfg(feature = "experimental-phpd")]
                    Handler::Phpd {
                        upstream, peer_uid, ..
                    } => {
                        if peer_uid.is_some_and(|uid| uid == 0 || uid == u32::MAX) {
                            add(
                                "E_PHPD_PEER",
                                "PHP companion peer_uid must be an explicit non-root kernel UID",
                                route_entry.span(),
                            );
                        }
                        if upstreams
                            .get(upstream.as_str())
                            .is_none_or(|p| **p != UpstreamProtocol::Phpd)
                        {
                            add(
                                "E_UPSTREAM_REF",
                                "PHP companion handler requires a PHP companion upstream",
                                route_entry.span(),
                            );
                        }
                        if site.limits.body_bytes.unwrap_or(l.body_bytes)
                            > zubio_php_protocol::protocol::MAX_BODY as u64
                            || l.buffered_bytes
                                < u64::from(crate::server::phpd::RESERVATION)
                                    + 2 * u64::from(l.stream_buffer_bytes)
                        {
                            add(
                                "E_PHPD_LIMIT",
                                "experimental PHP companion requires site body_bytes<=1048576 and sufficient shared buffer budget",
                                route_entry.span(),
                            );
                        }
                    }
                    Handler::Proxy { upstream, .. }
                    | Handler::ApacheFallback { upstream, .. }
                    | Handler::Fastcgi { upstream, .. } => {
                        let expected = if matches!(route.handler, Handler::Fastcgi { .. }) {
                            UpstreamProtocol::Fastcgi
                        } else {
                            UpstreamProtocol::Http
                        };
                        if upstreams
                            .get(upstream.as_str())
                            .is_none_or(|p| **p != expected)
                        {
                            add(
                                "E_UPSTREAM_REF",
                                "handler references a missing upstream or incompatible protocol",
                                route_entry.span(),
                            );
                        }
                        if let Handler::Fastcgi { environment, .. } = &route.handler
                            && !environment.valid()
                        {
                            add(
                                "E_FPM_ENVIRONMENT",
                                "FastCGI application variables require at most16 safe literal names, 2048-byte control-free values and4096 total bytes; CGI identity, HTTP, interpreter and loader variables are reserved",
                                route_entry.span(),
                            );
                        }
                        if let Handler::Fastcgi {
                            response_buffering: Some(options),
                            ..
                        } = &route.handler
                        {
                            let overhead = u64::from(l.stream_buffer_bytes) * 8
                                + u64::from(l.header_bytes) * 2
                                + 16384;
                            if l.fpm_buffered_responses == 0
                                || options.memory_bytes == 0
                                || options.memory_bytes > 8 * 1024 * 1024
                                || u64::from(options.memory_bytes) > options.max_bytes
                                || options.max_bytes > l.spool_bytes
                                || !(1..=3600).contains(&options.timeout_seconds)
                                || u64::from(options.memory_bytes) + overhead > l.buffered_bytes
                            {
                                add(
                                    "E_FPM_RESPONSE_BUFFER",
                                    "buffered FastCGI responses require enabled slots, 1 byte..8 MiB memory fitting shared headroom, a containing maximum within the spool budget and 1..3600 seconds",
                                    route_entry.span(),
                                );
                            }
                        }
                        if let Handler::Fastcgi {
                            script,
                            script_name,
                            document_root,
                            ..
                        } = &route.handler
                            && (!normal_absolute(script)
                                || script.extension().is_none_or(|x| x != "php")
                                || !valid_route_path(script_name)
                                || document_root
                                    .as_ref()
                                    .is_some_and(|root| !normal_absolute(root)))
                        {
                            add(
                                "E_SCRIPT",
                                "FastCGI needs an absolute .php script, validated script_name and optional normal absolute document_root",
                                route_entry.span(),
                            );
                        }
                        if let Handler::Fastcgi {
                            front_controller: true,
                            path_info,
                            script_name,
                            ..
                        } = &route.handler
                            && (*path_info || !script_name.ends_with(".php"))
                        {
                            add(
                                "E_SCRIPT_MODE",
                                "a fixed front controller needs a .php script_name and path_info=false; request paths never select scripts",
                                route_entry.span(),
                            );
                        }
                        if let Handler::Fastcgi {
                            approved_scripts,
                            static_fallback,
                            script_name,
                            request_buffering,
                            response_buffering,
                            ..
                        } = &route.handler
                            && !approved_scripts.is_empty()
                        {
                            approved_script_entries =
                                approved_script_entries.saturating_add(approved_scripts.len());
                            let mut unique = BTreeSet::new();
                            if approved_scripts.len() > 4096
                                || approved_script_entries > 16384
                                || !approved_scripts.iter().any(|p| p == script_name)
                                || approved_scripts
                                    .iter()
                                    .any(|p| !valid_approved_script(p) || !unique.insert(p))
                                || static_fallback.is_none()
                                || !request_buffering
                                || response_buffering.is_none()
                                || site.preserve_encoded_slashes
                                || route.prefix.as_deref() != Some("/")
                                || route.exact.is_some()
                            {
                                add(
                                    "E_SCRIPT_ALLOWLIST",
                                    "approved_scripts requires 1..4096 distinct canonical ASCII PHP/PHAR/PHTML URL names including the fixed script, at most 16384 across the config, an explicit static fallback on a whole-root prefix, request/response buffering and no encoded separators",
                                    route_entry.span(),
                                );
                            }
                        }
                        if let Handler::Fastcgi {
                            rewrites,
                            strip_trailing_slash,
                            approved_scripts,
                            static_fallback,
                            ..
                        } = &route.handler
                        {
                            if *strip_trailing_slash && static_fallback.is_none() {
                                add(
                                    "E_FPM_REWRITE",
                                    "strip_trailing_slash requires static_fallback enabled",
                                    route_entry.span(),
                                );
                            }
                            if !rewrites.is_empty()
                                && (rewrites.len() > 64
                                    || static_fallback.is_none()
                                    || approved_scripts.is_empty()
                                    || rewrites.iter().any(|rw| {
                                        !rw.valid() || !approved_scripts.contains(&rw.script)
                                    }))
                            {
                                add(
                                    "E_FPM_REWRITE",
                                    "FastCGI rewrites require 1..64 valid bounded segment templates targeting approved_scripts with static_fallback enabled",
                                    route_entry.span(),
                                );
                            }
                        }
                        if let Handler::Fastcgi {
                            static_fallback: Some(files),
                            approved_scripts,
                            front_controller,
                            request_buffering,
                            document_root,
                            script,
                            script_name,
                            ..
                        } = &route.handler
                        {
                            if !front_controller && approved_scripts.is_empty()
                                || !request_buffering
                                || document_root.as_ref().is_none_or(|root| {
                                    root.join(script_name.trim_start_matches('/')) != *script
                                })
                                || files.index.len() > 16
                                || files.index.iter().any(|name| {
                                    !valid_index(name)
                                        || crate::routing::script_source(name)
                                            && format!("/{name}") != *script_name
                                            && !approved_scripts.iter().any(|p| {
                                                p.rsplit('/').next() == Some(name.as_str())
                                            })
                                })
                                || !valid_static_headers(
                                    &files.mime_types,
                                    &files.cache_control,
                                    &files.representation,
                                )
                            {
                                add(
                                    "E_STATIC_FALLBACK",
                                    "static fallback requires a buffered fixed front controller or explicit script allowlist inside its document_root, at most 16 literal indexes naming only approved scripts, and valid bounded static metadata",
                                    route_entry.span(),
                                );
                            }
                            if let Some(name) = &files.mime_table {
                                if !mime_names.contains(name.as_str()) {
                                    add(
                                        "E_PROXY_MIME",
                                        "static_fallback mime_table must reference a declared mime_table",
                                        route_entry.span(),
                                    );
                                } else {
                                    used_mime.insert(name.as_str());
                                }
                            }
                            if document_root.as_ref().is_some_and(|root| {
                                d.runtime.directory.starts_with(root)
                                    || d.runtime.spool_directory().starts_with(root)
                                    || d.sites.iter().filter_map(|s| s.get_ref().tls.as_ref()).any(
                                        |tls| {
                                            tls.material_paths().any(|path| path.starts_with(root))
                                        },
                                    )
                                    || d.sites
                                        .iter()
                                        .filter_map(|s| s.get_ref().basic_auth.as_ref())
                                        .any(|auth| auth.user_file.starts_with(root))
                                    || access_log_formats.keys().any(|p| p.starts_with(root))
                                    || error_log_paths.iter().any(|p| p.starts_with(root))
                            }) {
                                add(
                                    "E_SECRET_ROOT",
                                    "static fallback roots must not contain runtime, TLS, log or authentication material",
                                    route_entry.span(),
                                );
                            }
                        }
                        if matches!(route.handler, Handler::ApacheFallback { .. }) {
                            let origin = site.public_origin.parse::<Uri>().ok();
                            let authority = origin.as_ref().and_then(Uri::authority);
                            let backend = d
                                .upstreams
                                .iter()
                                .map(Spanned::get_ref)
                                .find(|u| u.name == *upstream);
                            if site.routes.len() != 1
                                || !route.hosts.is_empty()
                                || route.prefix.as_deref() != Some("/")
                                || route.exact.is_some()
                                || authority.is_none_or(|a| {
                                    backend.and_then(|u| u.authority.as_ref()).is_none_or(
                                        |configured| !configured.eq_ignore_ascii_case(a.as_str()),
                                    )
                                })
                                || origin.as_ref().is_none_or(|origin| {
                                    selected_listeners.iter().any(|listener| {
                                        listener.https != (origin.scheme_str() == Some("https"))
                                    })
                                })
                            {
                                add(
                                    "E_APACHE_FALLBACK",
                                    "Apache fallback requires one whole-site root route, a backend authority matching public_origin and listeners matching its public scheme",
                                    route_entry.span(),
                                );
                            }
                        }
                    }
                    Handler::Redirect {
                        location,
                        status,
                        append_path,
                        authority_policy,
                        ..
                    } => {
                        if ![301, 302, 303, 307, 308].contains(status)
                            || !valid_redirect(location)
                            || *append_path
                                && !route.prefix.as_deref().is_some_and(|prefix| {
                                    valid_redirect_prefix(prefix)
                                        && redirect_append_target(location)
                                })
                        {
                            add(
                                "E_REDIRECT",
                                "redirect needs an allowed status and a bounded path/http(s) target without controls/spaces/userinfo; append_path requires a plain prefix and absolute URL with explicit path",
                                route_entry.span(),
                            );
                        }
                        if *authority_policy == RedirectAuthority::ValidatedName
                            && !redirect_name_target(location, &site.names)
                        {
                            add(
                                "E_REDIRECT_AUTHORITY",
                                "validated-name redirects need an absolute HTTP(S) base with an explicit DNS name owned by this site",
                                route_entry.span(),
                            );
                        }
                    }
                    Handler::Tarpit { tag_peer } => {
                        if l.tarpit.concurrency == 0
                            || (*tag_peer && l.tarpit.reputation_entries == 0)
                        {
                            add(
                                "E_TARPIT",
                                "tarpit routes require enabled admission; tagging also requires reputation capacity",
                                route_entry.span(),
                            );
                        }
                    }
                    Handler::Status { status } => {
                        if !matches!(status, 200 | 204 | 403 | 404 | 410 | 413 | 503) {
                            add(
                                "E_STATUS_HANDLER",
                                "status handler accepts only 200, 204, 403, 404, 410, 413 or 503",
                                route_entry.span(),
                            );
                        }
                    }
                    Handler::Deny | Handler::ServerStatus | Handler::BalancerManager { .. } => {}
                }
            }
        }
        if access_log_formats
            .len()
            .saturating_add(error_log_paths.len())
            > MAX_UNIQUE_LOG_FILES
        {
            add(
                "E_LOGGING",
                "at most 256 distinct access_log and error_log files may be configured",
                0..0,
            );
        }
        for path in access_log_formats
            .keys()
            .copied()
            .chain(error_log_paths.iter().copied())
        {
            if path.starts_with(&d.runtime.directory)
                || path.starts_with(d.runtime.spool_directory())
            {
                add(
                    "E_LOGGING",
                    "log files must be outside runtime and spool directories",
                    0..0,
                );
            }
            if d.sites
                .iter()
                .filter_map(|s| s.get_ref().tls.as_ref())
                .any(|tls| tls.material_paths().any(|p| p == path))
                || d.sites
                    .iter()
                    .filter_map(|s| s.get_ref().basic_auth.as_ref())
                    .any(|auth| auth.user_file == path)
                || d.sites
                    .iter()
                    .filter_map(|s| s.get_ref().read_only.as_ref())
                    .any(|ro| ro.marker == path)
            {
                add(
                    "E_LOGGING",
                    "log files must not collide with TLS material, authentication files or read-only markers",
                    0..0,
                );
            }
        }
        for entry in &d.proxy_mime_tables {
            if !used_mime.contains(entry.get_ref().name.as_str()) {
                add(
                    "E_PROXY_MIME",
                    "unused proxy MIME tables are forbidden",
                    entry.span(),
                );
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        for site in &mut self.document.sites {
            for name in &mut site.get_mut().names {
                name.make_ascii_lowercase();
            }
        }
        Ok(())
    }
}

pub fn valid_proxy_mime_extension(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars().all(|c| {
            (c.is_alphanumeric() && !c.is_ascii_uppercase()) || matches!(c, '-' | '_' | '.' | '+')
        })
}

pub fn valid_proxy_mime_type(s: &str) -> bool {
    s.len() <= 256
        && s.is_ascii()
        && !s.contains([';', '*'])
        && !s
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && s.parse::<mime_guess::mime::Mime>().is_ok()
        && s.parse::<http::HeaderValue>().is_ok()
}

pub fn valid_charset(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

pub fn valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Site patterns are explicit configuration; request Host validation stays literal.
pub fn valid_site_name(s: &str) -> bool {
    s.len() <= 253
        && if let Some(suffix) = s.strip_prefix("*.") {
            suffix.contains('.') && valid_hostname(suffix)
        } else {
            valid_hostname(s)
        }
}

pub fn valid_authority(s: &str) -> bool {
    if s.is_empty() || s.bytes().any(|b| b == b'@' || b.is_ascii_control()) {
        return false;
    }
    let (host, port_suffix) = if let Some(rest) = s.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let ipv6 = &rest[..end];
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (&s[..end + 2], &rest[end + 1..])
    } else if let Some((host, port)) = s.split_once(':') {
        if host.is_empty() || (!valid_hostname(host) && host.parse::<std::net::Ipv4Addr>().is_err())
        {
            return false;
        }
        return !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|p| p != 0);
    } else {
        return valid_hostname(s) || s.parse::<std::net::Ipv4Addr>().is_ok();
    };
    !host.is_empty()
        && (port_suffix.is_empty()
            || port_suffix.strip_prefix(':').is_some_and(|p| {
                !p.is_empty()
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u16>().is_ok_and(|p| p != 0)
            }))
}

/// Reviewed default `ring` cryptographic provider (see `docs/DEPENDENCY_REVIEW.md`).
#[allow(deprecated)]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private(),
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or_else(
            || v.is_loopback() || v.is_unique_local(),
            |v| private_ip(v.into()),
        ),
    }
}

fn loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map_or_else(|| ip.is_loopback(), |ip| ip.is_loopback()),
    }
}

#[cold]
pub(crate) fn load_upstream_tls(
    tls: &UpstreamTls,
    protocol: &UpstreamProtocol,
) -> Result<
    (
        std::sync::Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    ),
    (),
> {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    use std::os::unix::fs::PermissionsExt;
    let file = crate::source::open_regular(&tls.ca_certificate).map_err(|_| ())?;
    if file.metadata().map_err(|_| ())?.permissions().mode() & 0o022 != 0 {
        return Err(());
    }
    // Read the checked descriptor rather than reopening the certificate path.
    use std::io::Read;
    let mut pem = Vec::new();
    file.take(MAX_MATERIAL_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(|_| ())?;
    if pem.len() > MAX_MATERIAL_BYTES as usize {
        return Err(());
    }
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(&pem) {
        roots.add(certificate.map_err(|_| ())?).map_err(|_| ())?;
    }
    if roots.is_empty() {
        return Err(());
    }
    let mut config =
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| ())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    if *protocol == UpstreamProtocol::Http {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Ok((
        std::sync::Arc::new(config),
        ServerName::try_from(tls.server_name.clone()).map_err(|_| ())?,
    ))
}

fn addresses_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && (a.ip() == b.ip()
            || (a.is_ipv4() == b.is_ipv4() && (a.ip().is_unspecified() || b.ip().is_unspecified())))
}

/// A finite client-address purpose, never a general request-header expression.
pub fn valid_proxy_client_ip_header(name: &str) -> bool {
    (6..=64).contains(&name.len())
        && name.starts_with("x-")
        && name.ends_with("-ip")
        && !name.starts_with("x-forwarded-")
        && !name.starts_with("x-zubio-")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn normal_absolute(p: &Path) -> bool {
    p.is_absolute()
        && !p.as_os_str().as_encoded_bytes().contains(&0)
        && !p
            .as_os_str()
            .as_encoded_bytes()
            .split(|b| *b == b'/')
            .any(|s| s == b"." || s == b"..")
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn valid_socket_path(p: &Path) -> bool {
    normal_absolute(p) && p.as_os_str().as_encoded_bytes().len() <= 107 && p.file_name().is_some()
}

fn valid_route_path(s: &str) -> bool {
    s.starts_with('/')
        && !s.starts_with("//")
        && s.len() <= 8192
        && !s
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'%' | b'?' | b'#' | b'\\'))
        && !s.split('/').any(|p| matches!(p, "." | ".."))
}

fn valid_static_headers(
    mime_types: &BTreeMap<String, String>,
    cache_control: &str,
    representation: &StaticRepresentation,
) -> bool {
    mime_types.len() <= 4096
        && mime_types.iter().all(|(ext, value)| {
            valid_proxy_mime_extension(ext)
                && value.len() <= 1024
                && value.parse::<mime_guess::mime::Mime>().is_ok()
                && value.parse::<http::HeaderValue>().is_ok()
        })
        && cache_control.len() <= 1024
        && cache_control.parse::<http::HeaderValue>().is_ok()
        && representation.default_type.len() <= 1024
        && representation
            .default_type
            .parse::<mime_guess::mime::Mime>()
            .is_ok()
        && representation
            .default_type
            .parse::<http::HeaderValue>()
            .is_ok()
        && matches!(representation.directory_redirect_status, 301 | 308)
}

fn valid_approved_script(path: &str) -> bool {
    path.len() <= 1024
        && path.starts_with('/')
        && path.split('/').skip(1).all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
        && [".php", ".phar", ".phtml"]
            .iter()
            .any(|suffix| path.ends_with(suffix))
}

fn valid_index(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.len() <= 255
        && !s
            .bytes()
            .any(|c| c.is_ascii_control() || matches!(c, b'/' | b'\\' | b'%' | b'?' | b'#'))
}

pub fn valid_redirect(s: &str) -> bool {
    if s.len() > 8192
        || s.bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'\\' | b' '))
        || s.starts_with("//")
    {
        return false;
    }
    if s.starts_with('/') {
        return s.parse::<Uri>().is_ok();
    }
    s.parse::<Uri>().ok().is_some_and(|u| {
        matches!(u.scheme_str(), Some("http" | "https"))
            && u.authority().is_some_and(|a| valid_authority(a.as_str()))
    })
}

pub fn valid_redirect_prefix(s: &str) -> bool {
    valid_route_path(s)
        && !s.contains("//")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
}

pub fn redirect_append_target(s: &str) -> bool {
    valid_redirect(s)
        && s.split_once("://").is_some_and(|(_, rest)| {
            rest.split(['?', '#'])
                .next()
                .is_some_and(|s| s.contains('/'))
        })
}

fn redirect_name_target(location: &str, names: &[String]) -> bool {
    let Some((scheme, rest)) = location.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https") {
        return false;
    }
    let Some(base) = rest.split(['/', '?', '#']).next() else {
        return false;
    };
    base.parse::<http::uri::Authority>()
        .ok()
        .is_some_and(|authority| {
            valid_authority(base)
                && valid_hostname(authority.host())
                && names
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(authority.host()))
        })
}

#[cold]
pub(crate) fn load_tls_key(tls: &Tls, names: &[String]) -> Result<rustls::sign::CertifiedKey, ()> {
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        sign::CertifiedKey,
    };
    let pem = read_bounded(&tls.certificate, MAX_MATERIAL_BYTES).map_err(|_| ())?;
    let mut certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ())?;
    if certs.is_empty() {
        return Err(());
    }
    if let Some(chain_path) = &tls.chain_certificate {
        let remaining = MAX_MATERIAL_BYTES.checked_sub(pem.len() as u64).ok_or(())?;
        let chain = read_bounded(chain_path, remaining).map_err(|_| ())?;
        let additional = CertificateDer::pem_slice_iter(&chain)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ())?;
        if additional.is_empty() {
            return Err(());
        }
        for certificate in additional {
            if !certs.contains(&certificate) {
                certs.push(certificate);
            }
        }
    }
    use x509_parser::prelude::{FromDer, X509Certificate};
    for certificate in &certs {
        let (rest, certificate) =
            X509Certificate::from_der(certificate.as_ref()).map_err(|_| ())?;
        if !rest.is_empty() || !certificate.validity().is_valid() {
            return Err(());
        }
    }
    let key_pem =
        crate::source::read_secret_bounded(&tls.key, MAX_MATERIAL_BYTES).map_err(|_| ())?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|_| ())?;
    drop(key_pem);
    let provider = ring_provider();
    let key = CertifiedKey::from_der(certs, key, &provider).map_err(|_| ())?;
    key.keys_match().map_err(|_| ())?;
    let mut resolver = rustls::server::ResolvesServerCertUsingSni::new();
    let has_wildcard = names.iter().any(|name| name.starts_with("*."));
    let leaf_dns_names: Vec<String> = if has_wildcard {
        let (_, leaf) = X509Certificate::from_der(key.end_entity_cert().map_err(|_| ())?.as_ref())
            .map_err(|_| ())?;
        let san = leaf.subject_alternative_name().map_err(|_| ())?.ok_or(())?;
        san.value
            .general_names
            .iter()
            .filter_map(|entry| match entry {
                x509_parser::extensions::GeneralName::DNSName(dns) => Some((*dns).to_owned()),
                _ => None,
            })
            .collect()
    } else {
        Vec::new()
    };
    for name in names {
        if let Some(suffix) = name.strip_prefix("*.") {
            // A concrete certificate for a made-up check name is insufficient:
            // the leaf must explicitly carry this wildcard SAN as well.
            if !leaf_dns_names
                .iter()
                .any(|dns| dns.eq_ignore_ascii_case(name))
            {
                return Err(());
            }
            resolver
                .add(&format!("zubio-name-check.{suffix}"), key.clone())
                .map_err(|_| ())?;
        } else {
            resolver.add(name, key.clone()).map_err(|_| ())?;
        }
    }
    Ok(key)
}
