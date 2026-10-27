//! Strict native configuration parsing, semantic compilation and local preflight.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    ops::Range,
    path::{Component, Path, PathBuf},
};

use http::Uri;
use serde::{Deserialize, Serialize};
use toml::Spanned;

use crate::{diagnostic::Diagnostic, source::read_bounded};

const MAX_CONFIG_BYTES: u64 = 1_048_576;
const MAX_MATERIAL_BYTES: u64 = 1_048_576;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema_version: Spanned<u32>,
    runtime: Runtime,
    #[serde(default)]
    logging: Logging,
    listeners: Vec<Spanned<Listener>>,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    upstreams: Vec<Spanned<Upstream>>,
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

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub connections: u32,
    pub active_requests: u32,
    pub upstream_connections: u32,
    pub per_peer_connections: u32,
    pub per_peer_requests: u32,
    pub handshakes: u32,
    pub http2_streams_per_connection: u32,
    pub header_bytes: u32,
    pub header_count: u32,
    pub request_target_bytes: u32,
    pub body_bytes: u64,
    pub stream_buffer_bytes: u32,
    pub buffered_bytes: u64,
    pub spool_file_bytes: u32,
    pub spool_bytes: u64,
    pub spool_uploads: u32,
    pub spool_timeout_seconds: u32,
    pub handshake_timeout_seconds: u32,
    pub header_timeout_seconds: u32,
    pub progress_timeout_seconds: u32,
    pub idle_timeout_seconds: u32,
    pub shutdown_timeout_seconds: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 1024,
            active_requests: 512,
            upstream_connections: 256,
            per_peer_connections: 32,
            per_peer_requests: 32,
            handshakes: 32,
            http2_streams_per_connection: 16,
            header_bytes: 32768,
            header_count: 96,
            request_target_bytes: 8192,
            body_bytes: 16 * 1024 * 1024,
            stream_buffer_bytes: 65536,
            buffered_bytes: 64 * 1024 * 1024,
            spool_file_bytes: 16 * 1024 * 1024,
            spool_bytes: 512 * 1024 * 1024,
            spool_uploads: 32,
            spool_timeout_seconds: 60,
            handshake_timeout_seconds: 10,
            header_timeout_seconds: 10,
            progress_timeout_seconds: 30,
            idle_timeout_seconds: 30,
            shutdown_timeout_seconds: 30,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub directory: PathBuf,
    #[serde(default = "blocking_tasks")]
    pub blocking_tasks: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Logging {
    pub access: bool,
}

impl Default for Logging {
    fn default() -> Self {
        Self { access: true }
    }
}

fn blocking_tasks() -> u32 {
    16
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    Http,
    Fastcgi,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub name: String,
    pub protocol: UpstreamProtocol,
    pub endpoint: Endpoint,
    pub authority: Option<String>,
    #[serde(default)]
    pub pool: Pool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum Endpoint {
    Tcp { address: SocketAddr },
    Unix { path: PathBuf },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Pool {
    pub connections: u32,
    pub idle_connections: u32,
    pub waiting_requests: u32,
    pub wait_timeout_seconds: u32,
    pub connect_timeout_seconds: u32,
    pub idle_timeout_seconds: u32,
    pub max_age_seconds: u32,
    pub max_requests: u32,
    pub reuse: bool,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            connections: 32,
            idle_connections: 8,
            waiting_requests: 32,
            wait_timeout_seconds: 5,
            connect_timeout_seconds: 5,
            idle_timeout_seconds: 15,
            max_age_seconds: 300,
            max_requests: 1000,
            reuse: true,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub names: Vec<String>,
    pub public_origin: String,
    #[serde(default)]
    pub limits: SiteLimits,
    #[serde(default)]
    pub merge_slashes: bool,
    pub tls: Option<Tls>,
    #[serde(default)]
    pub well_known: Vec<String>,
    #[serde(default)]
    pub access: Access,
    #[serde(default)]
    pub response_headers: Vec<ResponseHeader>,
    pub routes: Vec<Spanned<Route>>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SiteLimits {
    pub body_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub certificate: PathBuf,
    pub key: PathBuf,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tls { certificate: [path], key: [redacted] }")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub exact: Option<String>,
    pub prefix: Option<String>,
    #[serde(default)]
    pub access: Access,
    #[serde(default)]
    pub response_headers: Vec<ResponseHeader>,
    pub handler: Handler,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HeaderOperation {
    Set,
    Add,
    Prepend,
    Remove,
}

pub(crate) fn configurable_response_header(name: &str) -> bool {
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
                    || statuses.iter().collect::<BTreeSet<_>>().len() != statuses.len()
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

/// Guards use the observed socket peer. A configured empty allow list denies all.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub allow: Option<Vec<ipnet::IpNet>>,
    #[serde(default)]
    pub deny: Vec<ipnet::IpNet>,
}

impl Access {
    pub(crate) fn permits(&self, peer: IpAddr) -> bool {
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

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Handler {
    Static {
        root: PathBuf,
        #[serde(default = "index_files")]
        index: Vec<String>,
        #[serde(default)]
        mime_types: BTreeMap<String, String>,
        #[serde(default = "cache_control")]
        cache_control: String,
        #[serde(default)]
        utf8_text: bool,
        #[serde(default)]
        representation: StaticRepresentation,
    },
    Proxy {
        upstream: String,
        #[serde(default)]
        authority_policy: ProxyAuthority,
        #[serde(default)]
        websocket: bool,
        #[serde(default)]
        request_target: ProxyTarget,
    },
    /// Complete application policy and namespace remain at a private Apache backend.
    ApacheFallback {
        upstream: String,
        #[serde(default)]
        websocket: bool,
    },
    Fastcgi {
        upstream: String,
        script: PathBuf,
        script_name: String,
        document_root: Option<PathBuf>,
        #[serde(default)]
        request_buffering: bool,
        #[serde(default)]
        path_info: bool,
        #[serde(default)]
        authorization: bool,
    },
    Deny,
    Redirect {
        location: String,
        #[serde(default = "redirect_status")]
        status: u16,
        #[serde(default)]
        append_path: bool,
        #[serde(default)]
        query: RedirectQuery,
    },
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Selects Host/forwarding authority without changing the configured endpoint.
pub enum ProxyAuthority {
    #[default]
    Configured,
    /// Preserve a matched site name and permitted public port; retain native guards.
    ValidatedRequest,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RedirectQuery {
    #[default]
    Discard,
    PreserveIfAbsent,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StaticRepresentation {
    pub mime_mode: MimeMode,
    pub default_type: String,
    pub directory_redirect_status: u16,
    pub etag: bool,
    pub cache_control: bool,
}

impl Default for StaticRepresentation {
    fn default() -> Self {
        Self {
            mime_mode: MimeMode::Guess,
            default_type: "application/octet-stream".into(),
            directory_redirect_status: 308,
            etag: true,
            cache_control: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MimeMode {
    #[default]
    Guess,
    LastExtension,
    ApacheExtensions,
}

/// Original preserves the accepted raw path/query after normalized safety guards.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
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
    pub fn listeners(&self) -> impl Iterator<Item = &Listener> {
        self.document.listeners.iter().map(Spanned::get_ref)
    }
    pub fn limits(&self) -> &Limits {
        &self.document.limits
    }
    pub fn runtime(&self) -> &Runtime {
        &self.document.runtime
    }
    pub fn logging(&self) -> &Logging {
        &self.document.logging
    }

    /// Check local resources without binding, dialing upstreams or modifying services.
    /// These are diagnostics, not file confinement for the future request handler.
    pub fn preflight(&self) -> Result<(), Vec<Diagnostic>> {
        let mut errors = Vec::new();
        use std::os::unix::fs::PermissionsExt;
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
        for upstream in &self.document.upstreams {
            if let Endpoint::Unix { path } = &upstream.get_ref().endpoint {
                use std::os::unix::fs::FileTypeExt;
                if !std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
                    errors.push(self.issue("E_SOCKET", "Unix endpoint must exist and identify an accessible socket; no connection was attempted", upstream.span()));
                } else if !effective_access(path, rustix::fs::Access::WRITE_OK) {
                    errors.push(self.issue("E_SOCKET_ACCESS", "Unix endpoint must grant write access to the effective user; run checks as the service identity inside its filesystem view", upstream.span()));
                }
            }
        }
        for entry in &self.document.sites {
            let site = entry.get_ref();
            if let Some(tls) = &site.tls
                && load_tls_key(tls, &site.names).is_err()
            {
                errors.push(self.issue("E_TLS", "TLS certificate/key permissions, format, validity dates, pair or site names failed validation", entry.span()));
            }
            for route in &site.routes {
                if let Handler::Static { root, .. } = &route.get_ref().handler
                    && let Ok(root) = root.canonicalize()
                {
                    if self
                        .document
                        .runtime
                        .directory
                        .canonicalize()
                        .is_ok_and(|p| p.starts_with(&root))
                    {
                        errors.push(self.issue(
                            "E_RESOURCE_BOUNDARY",
                            "runtime directory must be outside every static document root",
                            route.span(),
                        ));
                    }
                    if self
                        .sites()
                        .filter_map(|site| site.tls.as_ref())
                        .any(|tls| {
                            [&tls.certificate, &tls.key]
                                .iter()
                                .any(|p| p.canonicalize().is_ok_and(|p| p.starts_with(&root)))
                        })
                    {
                        errors.push(self.issue(
                            "E_RESOURCE_BOUNDARY",
                            "TLS certificate/key files must be outside every static document root",
                            route.span(),
                        ));
                    }
                }
                let ok = match &route.get_ref().handler {
                    Handler::Static { root, .. } => std::fs::read_dir(root).is_ok(),
                    Handler::Fastcgi {
                        script,
                        document_root,
                        ..
                    } => {
                        crate::source::open_regular(script).is_ok()
                            && document_root
                                .as_ref()
                                .is_none_or(|root| crate::source::ReadRoot::new(root).is_ok())
                    }
                    _ => true,
                };
                if !ok {
                    errors.push(self.issue(
                        "E_RESOURCE",
                        "handler root/script must exist and be accessible to this user",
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

    fn issue(&self, code: &'static str, message: &str, span: Range<usize>) -> Diagnostic {
        Diagnostic::new(code, message, &self.path, &self.text, span)
    }
}

/// A diagnostic snapshot using effective credentials, never an authorization
/// token for a later filesystem operation. Runtime opens/connects still decide.
pub(crate) fn effective_access(path: &Path, access: rustix::fs::Access) -> bool {
    rustix::fs::accessat(rustix::fs::CWD, path, access, rustix::fs::AtFlags::EACCESS).is_ok()
}

/// Load a bounded UTF-8 document, then compile its semantic rules.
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
    parse(path, &text)
}

/// Parse without filesystem preflight, useful for tooling and isolated tests.
pub fn parse(path: &Path, text: &str) -> Result<ValidatedConfig, Vec<Diagnostic>> {
    if text.len() > MAX_CONFIG_BYTES as usize {
        return Err(vec![Diagnostic::new(
            "E_CONFIG_SIZE",
            "configuration exceeds 1 MiB",
            path,
            "",
            0..0,
        )]);
    }
    let document: Document = toml::from_str(text).map_err(|e: toml::de::Error| {
        vec![Diagnostic::new(
            "E_TOML",
            "invalid TOML, unknown field or ill-typed configuration value",
            path,
            text,
            e.span().unwrap_or(0..0),
        )]
    })?;
    let mut config = ValidatedConfig {
        document,
        path: path.into(),
        text: text.into(),
    };
    config.validate()?;
    Ok(config)
}

impl ValidatedConfig {
    fn validate(&mut self) -> Result<(), Vec<Diagnostic>> {
        let mut errors = Vec::new();
        let mut add = |code, message: &str, span| {
            if errors.len() < 128 {
                errors.push(self.issue(code, message, span));
            }
        };
        let d = &self.document;
        if !normal_absolute(&d.runtime.directory) || !(1..=128).contains(&d.runtime.blocking_tasks)
        {
            add(
                "E_RUNTIME",
                "runtime needs an absolute private directory and 1..128 blocking tasks",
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
        {
            add(
                "E_COUNT",
                "require 1..32 listeners, 1..1024 sites and at most 1024 upstreams",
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
        if [
            l.connections,
            l.active_requests,
            l.upstream_connections,
            l.per_peer_connections,
            l.per_peer_requests,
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
            || l.header_bytes > 65536
            || l.header_count > 96
            || l.stream_buffer_bytes < 16384
            || l.stream_buffer_bytes > 1048576
            || l.connections > 100000
            || l.active_requests > 100000
            || l.upstream_connections > 100000
            || l.buffered_bytes > 1024 * 1024 * 1024 * 1024
        {
            add(
                "E_LIMIT_RANGE",
                "protocol limits exceed supported ranges (headers 1..64 KiB/96 fields, streams 16 KiB..1 MiB, at most 100000 connections/requests, 1 TiB buffer budget)",
                0..0,
            );
        }
        if l.spool_file_bytes == 0
            || l.spool_file_bytes > 1024 * 1024 * 1024
            || l.spool_bytes < u64::from(l.spool_file_bytes)
            || l.spool_bytes > 1024 * 1024 * 1024 * 1024
            || l.spool_uploads == 0
            || l.spool_uploads > 100000
            || l.spool_timeout_seconds == 0
        {
            add(
                "E_SPOOL",
                "spooling needs 1 byte..1 GiB per file, a containing aggregate budget up to 1 TiB, 1..100000 uploads and a positive lifetime",
                0..0,
            );
        }
        let mut upstreams = BTreeMap::new();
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
            };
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
            if p.connections == 0
                || p.connections > l.connections
                || p.connections > l.upstream_connections
                || p.idle_connections > p.connections
                || (!p.reuse && p.idle_connections != 0)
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
                    "pool limits/timeouts must be positive and fit global budgets; disabled reuse requires zero idle connections",
                    entry.span(),
                );
            }
            if u.protocol == UpstreamProtocol::Fastcgi && (p.reuse || p.idle_connections != 0) {
                add(
                    "E_FCGI_POOL",
                    "FastCGI requires reuse = false and idle_connections = 0 in this release",
                    entry.span(),
                );
            }
        }
        let needs_tls = d.listeners.iter().any(|l| l.get_ref().https);
        let mut host_owners = BTreeSet::new();
        for entry in &d.sites {
            let site = entry.get_ref();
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
            if !site.access.valid() {
                add(
                    "E_ACCESS",
                    "access lists need at most 256 canonical networks each; mapped IPv6 CIDRs are unsupported",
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
                if !valid_hostname(name) || !host_owners.insert(name.to_ascii_lowercase()) {
                    add(
                        "E_HOST",
                        "hostname must be an explicit ASCII DNS name with unique ownership; wildcards/trailing dots are unsupported",
                        entry.span(),
                    );
                }
            }
            if needs_tls && site.tls.is_none() {
                add(
                    "E_TLS_REQUIRED",
                    "every site needs TLS material when an HTTPS listener is configured",
                    entry.span(),
                );
            }
            if let Some(tls) = &site.tls
                && (!normal_absolute(&tls.certificate)
                    || !normal_absolute(&tls.key)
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
            let mut matches = BTreeSet::new();
            for route_entry in &site.routes {
                let route = route_entry.get_ref();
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
                if !matcher.is_some_and(|(exact, path)| {
                    valid_route_path(path) && matches.insert((exact, path.clone()))
                }) {
                    add(
                        "E_ROUTE",
                        "route requires one unique exact or segment-boundary prefix path; percent/query/fragment and dot segments are forbidden",
                        route_entry.span(),
                    );
                }
                match &route.handler {
                    Handler::Static {
                        root,
                        index,
                        mime_types,
                        cache_control,
                        representation,
                        ..
                    } => {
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
                        if mime_types.len() > 4096
                            || mime_types.iter().any(|(ext, value)| {
                                ext.is_empty()
                                    || ext.len() > 32
                                    || !ext.bytes().all(|b| {
                                        b.is_ascii_lowercase()
                                            || b.is_ascii_digit()
                                            || matches!(b, b'-' | b'_')
                                    })
                                    || value.len() > 1024
                                    || value.parse::<mime_guess::mime::Mime>().is_err()
                                    || value.parse::<http::HeaderValue>().is_err()
                            })
                            || cache_control.len() > 1024
                            || cache_control.parse::<http::HeaderValue>().is_err()
                            || representation.default_type.len() > 1024
                            || representation
                                .default_type
                                .parse::<mime_guess::mime::Mime>()
                                .is_err()
                            || representation
                                .default_type
                                .parse::<http::HeaderValue>()
                                .is_err()
                            || !matches!(representation.directory_redirect_status, 301 | 308)
                        {
                            add(
                                "E_STATIC_HEADERS",
                                "static metadata needs at most 4096 lowercase extension mappings, valid MIME/cache values up to 1024 bytes and directory redirect status 301 or 308",
                                route_entry.span(),
                            );
                        }
                        if d.sites
                            .iter()
                            .filter_map(|s| s.get_ref().tls.as_ref())
                            .any(|tls| {
                                tls.certificate.starts_with(root) || tls.key.starts_with(root)
                            })
                            || d.runtime.directory.starts_with(root)
                        {
                            add(
                                "E_SECRET_ROOT",
                                "static roots must not contain TLS material or the runtime directory",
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
                        if matches!(route.handler, Handler::ApacheFallback { .. }) {
                            let origin = site.public_origin.parse::<Uri>().ok();
                            let authority = origin.as_ref().and_then(Uri::authority);
                            let backend = d
                                .upstreams
                                .iter()
                                .map(Spanned::get_ref)
                                .find(|u| u.name == *upstream);
                            if site.routes.len() != 1
                                || route.prefix.as_deref() != Some("/")
                                || route.exact.is_some()
                                || authority.is_none_or(|a| {
                                    backend.and_then(|u| u.authority.as_ref()).is_none_or(
                                        |configured| !configured.eq_ignore_ascii_case(a.as_str()),
                                    )
                                })
                                || origin.as_ref().is_none_or(|origin| {
                                    d.listeners.iter().any(|l| {
                                        l.get_ref().https != (origin.scheme_str() == Some("https"))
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
                    }
                    Handler::Deny => {}
                }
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

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

pub(crate) fn valid_hostname(s: &str) -> bool {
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

pub(crate) fn valid_authority(s: &str) -> bool {
    !s.contains('@')
        && !s.bytes().any(|b| b.is_ascii_control())
        && s.parse::<http::uri::Authority>().ok().is_some_and(|a| {
            !a.host().is_empty()
                && (a.host().parse::<IpAddr>().is_ok()
                    || (a.host().starts_with('[')
                        && a.host().ends_with(']')
                        && a.host()
                            .get(1..a.host().len().saturating_sub(1))
                            .is_some_and(|h| h.parse::<std::net::Ipv6Addr>().is_ok()))
                    || valid_hostname(a.host()))
                && s.strip_prefix(a.host()).is_some_and(|suffix| {
                    suffix.is_empty()
                        || suffix.strip_prefix(':').is_some_and(|p| {
                            !p.is_empty()
                                && p.bytes().all(|b| b.is_ascii_digit())
                                && p.parse::<u16>().is_ok_and(|p| p != 0)
                        })
                })
        })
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

fn addresses_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && (a.ip() == b.ip()
            || (a.is_ipv4() == b.is_ipv4() && (a.ip().is_unspecified() || b.ip().is_unspecified())))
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

fn valid_index(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.len() <= 255
        && !s
            .bytes()
            .any(|c| c.is_ascii_control() || matches!(c, b'/' | b'\\' | b'%' | b'?' | b'#'))
}

pub(crate) fn valid_redirect(s: &str) -> bool {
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

pub(crate) fn valid_redirect_prefix(s: &str) -> bool {
    valid_route_path(s)
        && !s.contains("//")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
}

pub(crate) fn redirect_append_target(s: &str) -> bool {
    valid_redirect(s)
        && s.split_once("://").is_some_and(|(_, rest)| {
            rest.split(['?', '#'])
                .next()
                .is_some_and(|s| s.contains('/'))
        })
}

pub(crate) fn load_tls_key(tls: &Tls, names: &[String]) -> Result<rustls::sign::CertifiedKey, ()> {
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        sign::CertifiedKey,
    };
    let pem = read_bounded(&tls.certificate, MAX_MATERIAL_BYTES).map_err(|_| ())?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ())?;
    if certs.is_empty() {
        return Err(());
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
    let provider = rustls::crypto::ring::default_provider();
    let key = CertifiedKey::from_der(certs, key, &provider).map_err(|_| ())?;
    key.keys_match().map_err(|_| ())?;
    let mut resolver = rustls::server::ResolvesServerCertUsingSni::new();
    for name in names {
        resolver.add(name, key.clone()).map_err(|_| ())?;
    }
    Ok(key)
}
