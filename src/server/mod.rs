//! Bounded listener/runtime integration. Protocol syntax belongs to dependencies.

mod acceptance;
mod admin;
mod file_log;
mod fpm;
mod h1;
mod h2;
mod local_errors;
mod metrics;
mod names;
#[cfg(feature = "experimental-phpd")]
pub(crate) mod phpd;
mod pressure;
mod proxy;
mod response_headers;
pub mod selection;
mod tarpit;
mod tcp;
mod tls_frontend;
mod tls_sessions;
mod upload;
mod workers;

use std::{
    collections::BTreeMap,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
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

pub(super) struct SiteMeta {
    pub(super) origin_authority: String,
    pub(super) origin_authority_header: HeaderValue,
    pub(super) origin_port: u16,
    has_auth: bool,
    has_read_only: bool,
}

#[derive(Clone, Copy, Default)]
struct RouteFlags {
    is_streaming: bool,
    is_fpm: bool,
    is_phpd: bool,
    is_admin: bool,
    is_static: bool,
    abort_on_close: bool,
    response_timeout_seconds: Option<u32>,
    websocket_timeout_seconds: Option<u32>,
}

pub(super) struct SortedTable<T>(Vec<((usize, usize), T)>);

impl<T> SortedTable<T> {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn insert(&mut self, key: (usize, usize), value: T) {
        self.0.push((key, value));
    }

    #[inline]
    pub(super) fn get(&self, key: &(usize, usize)) -> Option<&T> {
        if self.0.len() <= 8 {
            self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            self.0
                .binary_search_by_key(key, |&(k, _)| k)
                .ok()
                .map(|i| &self.0[i].1)
        }
    }

    #[inline]
    pub(super) fn contains_key(&self, key: &(usize, usize)) -> bool {
        self.get(key).is_some()
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn iter(&self) -> impl Iterator<Item = (&(usize, usize), &T)> {
        self.0.iter().map(|(k, v)| (k, v))
    }

    fn values(&self) -> impl Iterator<Item = &T> {
        self.0.iter().map(|(_, v)| v)
    }
}

struct Generation {
    id: u64,
    config: ValidatedConfig,
    sites_meta: Vec<SiteMeta>,
    route_indices: Vec<routing::RouteIndex>,
    route_flags: Vec<Vec<RouteFlags>>,
    redirect_locations: Vec<Vec<Option<HeaderValue>>>,
    files: SortedTable<StaticFiles>,
    agent_policies: Vec<Option<bytes::Bytes>>,
    auth: Vec<Option<crate::auth::Prepared>>,
    admin: SortedTable<admin::Page>,
    local_errors: local_errors::Pages,
    read_only: Vec<Option<Arc<crate::read_only::Guard>>>,
    pools: SortedTable<Arc<proxy::Pool>>,
    idle_pools: Vec<Arc<proxy::Pool>>,
    decay_pools: Vec<Arc<proxy::Pool>>,
    reusable_raw_pools: Vec<Arc<proxy::Pool>>,
    balancers: SortedTable<Arc<proxy::balancer::Group>>,
    named_balancers: BTreeMap<String, Arc<proxy::balancer::Group>>,
    websocket_pools: SortedTable<Arc<proxy::Pool>>,
    websocket_balancers: SortedTable<Arc<proxy::balancer::Group>>,
    proxy_paths: SortedTable<proxy::path::Policy>,
    fpm: SortedTable<fpm::Mapping>,
    spool_root: Option<Arc<crate::source::ReadRoot>>,
    hosts: names::Names,
    tls: Vec<Option<Arc<tls_frontend::Frontend>>>,
    tls_sessions: Arc<tls_sessions::Pool>,
    retired: CancellationToken,
    tls_expiry_unix: Option<i64>,
    response_headers: response_headers::Policies,
    file_logs: file_log::LogRouting,
}

fn failure(message: &'static str) -> io::Error {
    io::Error::other(message)
}

pub(super) fn cached_http_date() -> HeaderValue {
    static CACHE: OnceLock<Mutex<(u64, HeaderValue)>> = OnceLock::new();
    let now = SystemTime::now();
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let cache = CACHE.get_or_init(|| {
        let formatted = httpdate::fmt_http_date(now);
        let value = HeaderValue::from_str(&formatted)
            .unwrap_or_else(|_| HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"));
        Mutex::new((secs, value))
    });
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    if guard.0 != secs {
        let formatted = httpdate::fmt_http_date(now);
        if let Ok(value) = HeaderValue::from_str(&formatted) {
            *guard = (secs, value);
        }
    }
    guard.1.clone()
}

fn uri_byte_len(uri: &Uri) -> usize {
    let mut len = 0usize;
    if let Some(scheme) = uri.scheme_str() {
        len = len.saturating_add(scheme.len()).saturating_add(1);
    }
    if let Some(authority) = uri.authority() {
        len = len
            .saturating_add(2)
            .saturating_add(authority.as_str().len());
    }
    if let Some(pq) = uri.path_and_query() {
        len = len.saturating_add(pq.as_str().len());
    }
    len
}

impl Generation {
    fn start_health(&self, state: &Arc<State>) {
        for group in self
            .balancers
            .values()
            .chain(self.websocket_balancers.values())
        {
            group.start(state, &self.retired);
        }
    }
    fn site_for_normalized(&self, host: &str, listener: usize) -> Option<usize> {
        self.hosts.find_normalized(host, listener)
    }
    fn site_for_tls(&self, host: &str, listener: usize) -> Option<usize> {
        self.hosts.find_tls(host, listener)
    }
    fn site_for_normalized_tls(&self, host: &str, listener: usize) -> Option<usize> {
        self.hosts.find_normalized_tls(host, listener)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(not(test), allow(dead_code))]
    fn prepare(
        path: &Path,
        id: u64,
        sessions: Option<Arc<tls_sessions::Pool>>,
    ) -> io::Result<Self> {
        Self::prepare_with_logs(path, id, sessions).map(|(generation, _)| generation)
    }

    #[cold]
    #[inline(never)]
    fn prepare_with_logs(
        path: &Path,
        id: u64,
        sessions: Option<Arc<tls_sessions::Pool>>,
    ) -> io::Result<(Self, Vec<std::fs::File>)> {
        let mut config = config::load(path)
            .map_err(|_| failure("configuration rejected; use check for located diagnostics"))?;
        config.preflight().map_err(|_| {
            failure("resource/TLS preflight rejected; use check for located diagnostics")
        })?;
        config.release_source();
        let prepared_logs = file_log::prepare(&config, id)?;
        let local_errors = local_errors::Pages::prepare(&config)?;
        let site_count = config.sites().count();
        let read_only = config
            .sites()
            .map(|s| {
                s.read_only
                    .as_ref()
                    .map(|policy| crate::read_only::Guard::prepare(policy).map(Arc::new))
                    .transpose()
            })
            .collect::<io::Result<Vec<_>>>()?;
        let tls_sessions = sessions
            .unwrap_or_else(|| tls_sessions::Pool::new(config.limits().tls_sessions.clone()));
        let mut files = SortedTable::new();
        let mut asset_budget = crate::assets::GENERATION_LIMIT;
        let mut agent_policies = Vec::with_capacity(site_count);
        let mut auth = Vec::with_capacity(site_count);
        let mut auth_files: Vec<(PathBuf, Arc<crate::auth::Database>)> = Vec::new();
        let mut auth_bytes = 0usize;
        let mut pools = SortedTable::new();
        let mut reusable_raw_pools = Vec::new();
        let mut balancers = SortedTable::new();
        let mut websocket_pools = SortedTable::new();
        let mut websocket_balancers = SortedTable::new();
        let mut member_pools = BTreeMap::new();
        let mut groups = BTreeMap::new();
        for group in config.balancers() {
            groups.insert(
                group.name.clone(),
                proxy::balancer::Group::prepare(group, &config, &mut member_pools)?,
            );
        }
        let mut proxy_paths = SortedTable::new();
        let proxy_mime = config
            .proxy_mime_tables()
            .map(|table| {
                Ok((
                    table.name.clone(),
                    Arc::new(proxy::mime::Table::prepare(table)?),
                ))
            })
            .collect::<io::Result<BTreeMap<_, _>>>()?;
        let static_mime_tables = config
            .proxy_mime_tables()
            .map(|table| {
                let mut headers = BTreeMap::new();
                for (ext, mime) in &table.types {
                    headers.insert(
                        ext.clone(),
                        http::HeaderValue::from_str(mime).map_err(io::Error::other)?,
                    );
                }
                Ok((table.name.clone(), Arc::new(headers)))
            })
            .collect::<io::Result<BTreeMap<_, _>>>()?;
        let mut fpm = SortedTable::new();
        let mut admin = SortedTable::new();
        let mut spool_root = None;
        let mut hosts = names::Names::default();
        let mut keys: Vec<(usize, Arc<rustls::sign::CertifiedKey>)> = Vec::new();
        let mut site_listeners = Vec::with_capacity(site_count);
        let mut tls_expiry_unix: Option<i64> = None;
        for (site_index, site) in config.sites().enumerate() {
            let site_auth = if let Some(policy) = &site.basic_auth {
                let database = if let Some((_, database)) = auth_files
                    .iter()
                    .find(|(path, _)| path == &policy.user_file)
                {
                    database.clone()
                } else {
                    let database = Arc::new(crate::auth::Database::load(&policy.user_file)?);
                    auth_bytes = auth_bytes.saturating_add(database.source_bytes());
                    if auth_bytes > crate::auth::MAX_GENERATION_BYTES {
                        return Err(failure("authentication generation budget exceeded"));
                    }
                    auth_files.push((policy.user_file.clone(), database.clone()));
                    database
                };
                Some(crate::auth::Prepared::new(database, &policy.realm)?)
            } else {
                None
            };
            auth.push(site_auth);
            let mut listeners = 0u32;
            for (index, listener) in config.listeners().enumerate() {
                if site.listens_on(&listener.name) {
                    listeners |= 1u32
                        .checked_shl(
                            u32::try_from(index).map_err(|_| failure("listener bound rejected"))?,
                        )
                        .ok_or_else(|| failure("listener bound rejected"))?;
                }
            }
            site_listeners.push(listeners);
            let site_agent_policy = if let Some(policy) = &site.agent_policy {
                let bytes = crate::agent::render(policy, &site.public_origin)
                    .map_err(|()| failure("agent policy rejected"))?;
                Some(bytes::Bytes::from(bytes.into_boxed_slice()))
            } else {
                None
            };
            agent_policies.push(site_agent_policy);

            for name in &site.names {
                hosts.insert(name, site_index, listeners);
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
                keys.push((site_index, Arc::new(key)));
            }
            for (route_index, route) in site.routes.iter().enumerate() {
                if let Some(page) = admin::Page::prepare(site, &route.get_ref().handler, &groups)? {
                    admin.insert((site_index, route_index), page);
                }
                if let Handler::Proxy {
                    websocket_upstream: Some(name),
                    ..
                } = &route.get_ref().handler
                {
                    if let Some(group) = groups.get(name) {
                        websocket_balancers.insert((site_index, route_index), group.clone());
                    } else {
                        let upstream = config
                            .upstreams()
                            .find(|u| u.name == *name)
                            .ok_or_else(|| failure("WebSocket upstream reference missing"))?;
                        websocket_pools
                            .insert((site_index, route_index), proxy::Pool::new(upstream)?);
                    }
                }
                if let Some(policy) =
                    proxy::path::Policy::prepare(site, route.get_ref(), &proxy_mime)?
                {
                    proxy_paths.insert((site_index, route_index), policy);
                }
                match &route.get_ref().handler {
                    Handler::Static {
                        root,
                        asset_manifest,
                        file,
                        strip_prefix,
                        index,
                        mime_table,
                        mime_types,
                        cache_control,
                        utf8_text,
                        representation,
                    } => {
                        let canonical_root = root.canonicalize()?;
                        let runtime = config.runtime().directory.canonicalize()?;
                        if runtime.starts_with(&canonical_root) {
                            return Err(failure("runtime directory is inside a document root"));
                        }
                        for other in config.sites() {
                            if let Some(tls) = &other.tls {
                                for path in tls.material_paths() {
                                    if path.canonicalize()?.starts_with(&canonical_root) {
                                        return Err(failure(
                                            "TLS material is inside a document root",
                                        ));
                                    }
                                }
                            }
                        }
                        for log_path in prepared_logs.routing.paths() {
                            if crate::source::canonical_log_target(log_path)?
                                .starts_with(&canonical_root)
                            {
                                return Err(failure("log file is inside a document root"));
                            }
                        }
                        files.insert(
                            (site_index, route_index),
                            StaticFiles::new(
                                root,
                                index,
                                mime_types,
                                cache_control,
                                *utf8_text,
                                representation,
                                if *strip_prefix {
                                    route.get_ref().prefix.as_deref()
                                } else {
                                    None
                                },
                            )?
                            .with_assets(asset_manifest.as_deref(), &mut asset_budget)?
                            .with_fixed_file(file.clone())
                            .with_mime_table(
                                mime_table
                                    .as_deref()
                                    .and_then(|name| static_mime_tables.get(name).cloned()),
                            ),
                        );
                    }
                    Handler::Proxy { upstream, .. } | Handler::ApacheFallback { upstream, .. } => {
                        if let Some(group) = groups.get(upstream) {
                            balancers.insert((site_index, route_index), group.clone());
                            continue;
                        }
                        let upstream = config
                            .upstreams()
                            .find(|candidate| candidate.name == *upstream)
                            .ok_or_else(|| failure("HTTP upstream reference missing"))?;
                        pools.insert((site_index, route_index), proxy::Pool::new(upstream)?);
                    }
                    #[cfg(feature = "experimental-phpd")]
                    Handler::Phpd { upstream, .. } => {
                        let upstream = config
                            .upstreams()
                            .find(|candidate| candidate.name == *upstream)
                            .ok_or_else(|| failure("PHP companion upstream reference missing"))?;
                        pools.insert((site_index, route_index), proxy::Pool::new(upstream)?);
                    }
                    Handler::Fastcgi {
                        upstream,
                        script,
                        script_name,
                        document_root,
                        request_buffering,
                        response_buffering,
                        path_info,
                        authorization,
                        front_controller,
                        strip_trailing_slash,
                        rewrites,
                        static_fallback,
                        approved_scripts,
                        environment,
                        ..
                    } => {
                        if let Some(files_policy) = static_fallback {
                            let root = document_root
                                .as_deref()
                                .ok_or_else(|| failure("static fallback document root missing"))?;
                            let canonical_root = root.canonicalize()?;
                            for log_path in prepared_logs.routing.paths() {
                                if crate::source::canonical_log_target(log_path)?
                                    .starts_with(&canonical_root)
                                {
                                    return Err(failure("log file is inside a document root"));
                                }
                            }
                            files.insert(
                                (site_index, route_index),
                                StaticFiles::new(
                                    root,
                                    &files_policy.index,
                                    &files_policy.mime_types,
                                    &files_policy.cache_control,
                                    files_policy.utf8_text,
                                    &files_policy.representation,
                                    None,
                                )?
                                .with_mime_table(
                                    files_policy
                                        .mime_table
                                        .as_deref()
                                        .and_then(|name| static_mime_tables.get(name).cloned()),
                                ),
                            );
                        }
                        let upstream = config
                            .upstreams()
                            .find(|candidate| candidate.name == *upstream)
                            .ok_or_else(|| failure("FastCGI upstream reference missing"))?;
                        let pool = proxy::Pool::new(upstream)?;
                        if pool.has_idle_reuse() {
                            reusable_raw_pools.push(pool.clone());
                        }
                        pools.insert((site_index, route_index), pool);
                        let mut mapping = fpm::Mapping::prepare(
                            script,
                            script_name,
                            document_root.as_deref(),
                            *path_info,
                            *authorization,
                            (*request_buffering, *response_buffering),
                            *front_controller,
                        )?;
                        mapping.set_environment(environment);
                        mapping.set_rewrites(rewrites, *strip_trailing_slash)?;
                        if !approved_scripts.is_empty() {
                            let files = files
                                .get(&(site_index, route_index))
                                .ok_or_else(|| failure("approved script root missing"))?;
                            mapping.approve_scripts(approved_scripts, files.read_root());
                        }
                        fpm.insert((site_index, route_index), mapping);
                        if spool_root.is_none() {
                            let root =
                                crate::source::ReadRoot::new(config.runtime().spool_directory())?;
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
        // Identical TLS listener cohorts share one resolver/config. Binding a
        // site must not multiply retained key material for every listener.
        let mut tls_cohorts: Vec<(Vec<usize>, Arc<tls_frontend::Frontend>)> = Vec::new();
        let mut tls = Vec::new();
        for (index, listener) in config.listeners().enumerate() {
            if !listener.https {
                tls.push(None);
                continue;
            }
            let mask = 1u32
                .checked_shl(u32::try_from(index).map_err(|_| failure("listener bound rejected"))?)
                .ok_or_else(|| failure("listener bound rejected"))?;
            let cohort: Vec<usize> = keys
                .iter()
                .map(|&(site, _)| site)
                .filter(|site| {
                    site_listeners
                        .get(*site)
                        .is_some_and(|bits| bits & mask != 0)
                })
                .collect();
            if let Some((_, shared)) = tls_cohorts.iter().find(|(c, _)| c == &cohort) {
                tls.push(Some(shared.clone()));
                continue;
            }
            let mut resolver = names::Resolver {
                names: names::Names::default(),
                keys: Vec::with_capacity(cohort.len()),
            };
            for &site_index in &cohort {
                let site = config
                    .sites()
                    .nth(site_index)
                    .ok_or_else(|| failure("TLS site missing"))?;
                let key = keys
                    .binary_search_by_key(&site_index, |&(s, _)| s)
                    .ok()
                    .map(|idx| &keys[idx].1)
                    .ok_or_else(|| failure("TLS key missing"))?;
                for name in &site.names {
                    resolver.names.insert(name, site_index, 1);
                }
                resolver.keys.push((site_index, key.clone()));
            }
            let options = Arc::new(tls_frontend::Frontend::prepare(
                &config,
                &cohort,
                resolver,
                &tls_sessions,
            )?);
            tls_cohorts.push((cohort, options.clone()));
            tls.push(Some(options));
        }
        let response_headers = response_headers::Policies::prepare(&config)?;
        let default_progress = config.limits().progress_timeout_seconds;
        let mut sites_meta = Vec::new();
        let mut route_indices = Vec::new();
        let mut route_flags = Vec::new();
        let mut redirect_locations = Vec::new();
        let redirect_limit = (config.limits().request_target_bytes as usize)
            .min((config.limits().header_bytes as usize).saturating_sub(512));
        for (site_index, site) in config.sites().enumerate() {
            let origin: Uri = site
                .public_origin
                .parse()
                .map_err(|_| failure("public_origin rejected"))?;
            let origin_authority = origin
                .authority()
                .ok_or_else(|| failure("public_origin authority missing"))?
                .as_str()
                .to_owned();
            let origin_authority_header = HeaderValue::from_str(&origin_authority)
                .map_err(|_| failure("public_origin authority header rejected"))?;
            let origin_port =
                origin
                    .port_u16()
                    .unwrap_or(if origin.scheme_str() == Some("https") {
                        443
                    } else {
                        80
                    });
            sites_meta.push(SiteMeta {
                origin_authority,
                origin_authority_header,
                origin_port,
                has_auth: auth.get(site_index).is_some_and(Option::is_some),
                has_read_only: read_only.get(site_index).is_some_and(Option::is_some),
            });
            route_indices.push(routing::RouteIndex::build(site));
            let mut flags = Vec::with_capacity(site.routes.len());
            let mut redirects = Vec::with_capacity(site.routes.len());
            for (route_index, route) in site.routes.iter().enumerate() {
                let key = (site_index, route_index);
                let is_fpm = fpm.contains_key(&key);
                #[cfg(feature = "experimental-phpd")]
                let is_phpd = matches!(route.get_ref().handler, Handler::Phpd { .. });
                #[cfg(not(feature = "experimental-phpd"))]
                let is_phpd = false;
                let is_streaming = pools.contains_key(&key) || balancers.contains_key(&key);
                let response_timeout_seconds = pools
                    .get(&key)
                    .map(|pool| pool.response_timeout(default_progress))
                    .or_else(|| {
                        balancers
                            .get(&key)
                            .map(|group| group.response_timeout(default_progress))
                    });
                let websocket_timeout_seconds = websocket_pools
                    .get(&key)
                    .map(|pool| pool.response_timeout(default_progress))
                    .or_else(|| {
                        websocket_balancers
                            .get(&key)
                            .map(|group| group.response_timeout(default_progress))
                    })
                    .or(response_timeout_seconds);
                let abort_on_close = matches!(
                    route.get_ref().handler,
                    Handler::Proxy {
                        abort_on_close: true,
                        ..
                    } | Handler::Fastcgi {
                        abort_on_close: true,
                        ..
                    }
                );
                flags.push(RouteFlags {
                    is_streaming,
                    is_fpm,
                    is_phpd,
                    is_admin: admin.contains_key(&key),
                    is_static: matches!(route.get_ref().handler, Handler::Static { .. }),
                    abort_on_close,
                    response_timeout_seconds,
                    websocket_timeout_seconds,
                });
                let cached_redirect = match &route.get_ref().handler {
                    Handler::Redirect {
                        location,
                        append_path: false,
                        authority_policy: config::RedirectAuthority::Configured,
                        ..
                    } if location.len() <= redirect_limit => HeaderValue::from_str(location).ok(),
                    _ => None,
                };
                redirects.push(cached_redirect);
            }
            route_flags.push(flags);
            redirect_locations.push(redirects);
        }
        let unique_pools = {
            let mut seen = std::collections::BTreeSet::new();
            let mut out = Vec::new();
            for pool in pools.values().chain(websocket_pools.values()).chain(
                balancers
                    .values()
                    .chain(websocket_balancers.values())
                    .flat_map(|group| group.pools()),
            ) {
                if seen.insert(Arc::as_ptr(pool) as usize) {
                    out.push(pool.clone());
                }
            }
            out
        };
        let idle_pools = if config.limits().idle_pool_pressure {
            unique_pools.clone()
        } else {
            Vec::new()
        };
        let decay_pools: Vec<Arc<proxy::Pool>> = unique_pools
            .into_iter()
            .filter(|pool| pool.has_idle_decay())
            .collect();
        Ok((
            Self {
                id,
                config,
                idle_pools,
                decay_pools,
                reusable_raw_pools,
                sites_meta,
                route_indices,
                route_flags,
                redirect_locations,
                files,
                agent_policies,
                auth,
                admin,
                pools,
                balancers,
                named_balancers: groups,
                websocket_pools,
                websocket_balancers,
                proxy_paths,
                fpm,
                spool_root,
                hosts,
                tls,
                tls_sessions,
                retired: CancellationToken::new(),
                tls_expiry_unix,
                response_headers,
                local_errors,
                read_only,
                file_logs: prepared_logs.routing,
            },
            prepared_logs.files,
        ))
    }
}

/// Quota bucket key: exact IPv4 address (with IPv4-mapped IPv6 normalized)
/// and `/64` prefix for IPv6 so a single `/64` allocation cannot multiply per-peer caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum PeerKey {
    V4(std::net::Ipv4Addr),
    V6Prefix(u64),
}

impl PeerKey {
    pub(super) fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4),
                None => Self::V6Prefix((u128::from(v6) >> 64) as u64),
            },
        }
    }
}

#[repr(align(128))]
#[derive(Default)]
pub(super) struct Peer {
    connections: AtomicU32,
    requests: AtomicU32,
    handshakes: AtomicU32,
    auth_in_flight: AtomicU32,
    fpm_buffers: fpm::PeerBuffers,
    rate: Option<Arc<metrics::FreqCtr>>,
}

struct PeerRateTable {
    entries: BTreeMap<PeerKey, Arc<metrics::FreqCtr>>,
    max_entries: usize,
}

impl PeerRateTable {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries,
        }
    }

    fn get_or_insert(&mut self, key: PeerKey) -> Arc<metrics::FreqCtr> {
        if let Some(existing) = self.entries.get(&key) {
            return Arc::clone(existing);
        }
        if self.entries.len() >= self.max_entries {
            self.sweep();
        }
        if self.entries.len() >= self.max_entries {
            if let Some(evict_key) = self
                .entries
                .iter()
                .find_map(|(k, ctr)| (Arc::strong_count(ctr) == 1).then_some(*k))
            {
                self.entries.remove(&evict_key);
            } else {
                // Hard cap reached with every slot actively connected; keep
                // tracking this peer without growing memory unboundedly.
                return Arc::new(metrics::FreqCtr::new(Duration::from_secs(1)));
            }
        }
        let ctr = Arc::new(metrics::FreqCtr::new(Duration::from_secs(1)));
        self.entries.insert(key, Arc::clone(&ctr));
        ctr
    }

    fn sweep(&mut self) {
        let now = tokio::time::Instant::now();
        self.entries
            .retain(|_, ctr| Arc::strong_count(ctr) > 1 || ctr.rate(now) > 0);
    }
}

pub(super) struct PeerHandshakeGuard {
    peer: Arc<Peer>,
}

impl Drop for PeerHandshakeGuard {
    fn drop(&mut self) {
        self.peer.handshakes.fetch_sub(1, Ordering::SeqCst);
    }
}

struct PeerAuthGuard {
    state: Arc<State>,
    peer: PeerKey,
    slot: Arc<Peer>,
}

impl Drop for PeerAuthGuard {
    fn drop(&mut self) {
        self.slot.auth_in_flight.fetch_sub(1, Ordering::SeqCst);
        self.state.maybe_evict_peer(self.peer, &self.slot);
    }
}

/// Cap any single peer to a bounded share of global FastCGI spool / buffered
/// response slots. At four slots or fewer the global check alone suffices.
#[inline]
fn per_peer_spool_limit(global: u32) -> u32 {
    if global <= 4 {
        global
    } else {
        (global / 8).clamp(2, 8)
    }
}

impl Peer {
    #[inline]
    fn is_idle(&self) -> bool {
        self.connections.load(Ordering::SeqCst) == 0
            && self.requests.load(Ordering::SeqCst) == 0
            && self.handshakes.load(Ordering::SeqCst) == 0
            && self.auth_in_flight.load(Ordering::SeqCst) == 0
            && self.fpm_buffers.is_idle()
    }

    #[inline]
    pub(super) fn try_acquire_handshake(
        self: &Arc<Self>,
        limit: u32,
    ) -> Option<PeerHandshakeGuard> {
        self.handshakes
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                (current < limit).then_some(current + 1)
            })
            .ok()
            .map(|_| PeerHandshakeGuard {
                peer: Arc::clone(self),
            })
    }

    #[inline]
    fn try_acquire_auth(
        state: &Arc<State>,
        peer: PeerKey,
        slot: &Arc<Self>,
    ) -> Option<PeerAuthGuard> {
        slot.auth_in_flight
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                (current == 0).then_some(1)
            })
            .ok()
            .map(|_| PeerAuthGuard {
                state: Arc::clone(state),
                peer,
                slot: Arc::clone(slot),
            })
    }

    #[inline]
    fn try_acquire_request(&self, limit: u32) -> Result<(), StatusCode> {
        self.requests
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                (current < limit).then_some(current + 1)
            })
            .map(|_| ())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    #[inline]
    fn try_acquire_request_rate(&self, limit: u32) -> Result<(), StatusCode> {
        if limit == 0 {
            return Ok(());
        }
        let Some(ctr) = &self.rate else {
            return Ok(());
        };
        let now = tokio::time::Instant::now();
        let limit = u64::from(limit);
        if ctr.rate(now) >= limit {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if ctr.record(1, now) > limit {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(())
    }

    #[inline]
    fn release_request(&self) {
        self.requests.fetch_sub(1, Ordering::SeqCst);
    }
}

#[repr(align(128))]
#[derive(Default)]
struct CachePadded<T>(T);

struct State {
    site_budgets: Option<Box<[pressure::SiteBudget]>>,
    generation: RwLock<Arc<Generation>>,
    generation_id: CachePadded<AtomicU64>,
    connections: Arc<Semaphore>,
    upstream_connections: Arc<Semaphore>,
    spool_bytes: Arc<Semaphore>,
    spool_uploads: Arc<Semaphore>,
    fpm_responses: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
    http2_upload_budget: Option<Arc<Semaphore>>,
    auxiliary_buffers: Arc<Semaphore>,
    blocking: Arc<Semaphore>,
    authentication: Arc<Semaphore>,
    tunnel_checks: Arc<Semaphore>,
    health_checks: Arc<Semaphore>,
    peers: Mutex<BTreeMap<PeerKey, Arc<Peer>>>,
    peer_rates: Option<Mutex<PeerRateTable>>,
    has_pool_maintenance: AtomicBool,
    limits: Limits,
    stop: CancellationToken,
    dropped_logs: tracing_appender::non_blocking::ErrorCounter,
    file_logs: file_log::LogHub,
    workers: Vec<Arc<workers::Stats>>,
    tarpits: Arc<tarpit::Pool>,
    worker_failed: AtomicBool,
    active_requests: CachePadded<AtomicUsize>,
    stats: CachePadded<Counters>,
    errors: metrics::ErrorRing,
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
    handoff_rejected: AtomicU64,
    http2_upload_growth_skipped: AtomicU64,
    http2_glitch_closes: AtomicU64,
    idle_pool_retirements: AtomicU64,
    admission_rejections: AdmissionRejections,
}

/// One relaxed increment on the first failed admission step. The successful
/// path never writes these counters. No per-client or per-site labels.
#[derive(Default, Serialize)]
struct AdmissionRejections {
    site_requests: AtomicU64,
    connections: AtomicU64,
    connection_buffers: AtomicU64,
    per_peer_connections: AtomicU64,
    handshakes: AtomicU64,
    per_peer_handshakes: AtomicU64,
    active_requests: AtomicU64,
    request_buffers: AtomicU64,
    per_peer_requests: AtomicU64,
    per_peer_request_rate: AtomicU64,
    upstream_connections: AtomicU64,
    upstream_buffers: AtomicU64,
    per_peer_spool_uploads: AtomicU64,
    per_peer_fpm_buffered_responses: AtomicU64,
    spool_uploads: AtomicU64,
    fpm_buffered_responses: AtomicU64,
    spool_bytes: AtomicU64,
    fpm_buffers: AtomicU64,
}

#[derive(Serialize)]
struct Status<'a> {
    admission_rejections: &'a AdmissionRejections,
    tls_sessions: tls_sessions::Snapshot,
    ready: bool,
    frontend_workers: usize,
    tarpit: tarpit::Snapshot,
    workers: Vec<workers::Snapshot>,
    worker_failed: bool,
    handoff_rejected: u64,
    accept_errors: u64,
    accept_resource_errors: u64,
    control_accept_errors: u64,
    listeners_under_pressure: u64,
    generation: u64,
    connections: usize,
    active_requests: usize,
    upstream_connections: usize,
    buffer_reserved_bytes: u64,
    http2_upload_reserved_bytes: u64,
    http2_upload_growth_skipped: u64,
    http2_glitch_closes: u64,
    idle_pool_retirements: u64,
    spool_reserved_bytes: u64,
    per_peer_spool_uploads: u32,
    per_peer_fpm_buffered_responses: u32,
    spool_uploads_active: usize,
    fpm_buffered_responses_active: usize,
    blocking_tasks_active: usize,
    authentication_tasks_active: usize,
    tunnel_checks_active: usize,
    health_checks_active: usize,
    handshakes_active: usize,
    accepted: u64,
    rejected: u64,
    requests: u64,
    completed: u64,
    partial: u64,
    dropped_logs: usize,
    dropped_file_logs: u64,
    file_log_errors: u64,
    file_log_sinks: usize,
    tls_expiry_unix: Option<i64>,
    tls_expiring_within_30_days: bool,
    pools_total: usize,
    pools: Vec<PoolStatus>,
    balancers_total: usize,
    balancers: Vec<BalancerStatus>,
    status_truncated: bool,
}

#[derive(Serialize)]
struct BalancerStatus {
    site: usize,
    route: usize,
    websocket_only: bool,
    #[serde(flatten)]
    stats: proxy::balancer::Snapshot,
}

impl Status<'_> {
    #[cold]
    fn encoded(mut self) -> io::Result<Vec<u8>> {
        loop {
            let bytes = serde_json::to_vec(&self).map_err(io::Error::other)?;
            if bytes.len() <= 65_536 {
                return Ok(bytes);
            }
            self.status_truncated = true;
            if self.balancers.pop().is_some()
                || self.pools.pop().is_some()
                || self.workers.pop().is_some()
            {
                continue;
            }
            return Err(failure(
                "control status metadata exceeds fixed response budget",
            ));
        }
    }
}

#[derive(Serialize)]
struct PoolStatus {
    site: usize,
    route: usize,
    websocket_only: bool,
    #[serde(flatten)]
    stats: proxy::Snapshot,
}

impl State {
    fn new(
        generation: Arc<Generation>,
        dropped_logs: tracing_appender::non_blocking::ErrorCounter,
    ) -> io::Result<Arc<Self>> {
        let limits = generation.config.limits().clone();
        let generation_id = generation.id;
        Ok(Arc::new(Self {
            site_budgets: pressure::SiteBudget::build(&generation.config),
            tarpits: tarpit::Pool::new(&limits)?,
            generation: RwLock::new(generation.clone()),
            generation_id: CachePadded(AtomicU64::new(generation_id)),
            connections: Arc::new(Semaphore::new(limits.connections as usize)),
            active_requests: CachePadded(AtomicUsize::new(0)),
            upstream_connections: Arc::new(Semaphore::new(limits.upstream_connections as usize)),
            spool_bytes: Arc::new(Semaphore::new(
                usize::try_from(limits.spool_bytes)
                    .map_err(|_| failure("spool budget exceeds platform"))?,
            )),
            spool_uploads: Arc::new(Semaphore::new(limits.spool_uploads as usize)),
            fpm_responses: Arc::new(Semaphore::new(limits.fpm_buffered_responses as usize)),
            handshakes: Arc::new(Semaphore::new(limits.handshakes as usize)),
            buffers: Arc::new(Semaphore::new(
                usize::try_from(limits.buffered_bytes)
                    .map_err(|_| failure("buffer budget exceeds platform"))?,
            )),
            auxiliary_buffers: Arc::new(Semaphore::new(auxiliary_buffer_budget(&limits))),
            http2_upload_budget: if limits.http2_upload_budget_bytes == 0 {
                None
            } else {
                let bytes = usize::try_from(limits.http2_upload_budget_bytes)
                    .map_err(|_| failure("HTTP/2 upload budget exceeds platform"))?;
                Some(Arc::new(Semaphore::new(bytes)))
            },
            blocking: Arc::new(Semaphore::new(
                generation.config.runtime().blocking_tasks as usize,
            )),
            authentication: Arc::new(Semaphore::new(crate::auth::concurrency(
                generation.config.runtime().blocking_tasks,
            ))),
            tunnel_checks: Arc::new(Semaphore::new(crate::tunnel::concurrency(
                generation.config.runtime().blocking_tasks,
            ))),
            health_checks: Arc::new(Semaphore::new(health_concurrency(&limits))),
            peers: Mutex::new(BTreeMap::new()),
            peer_rates: (limits.per_peer_requests_per_second > 0).then(|| {
                let cap = (limits.connections as usize)
                    .saturating_mul(4)
                    .clamp(4096, 65_536);
                Mutex::new(PeerRateTable::new(cap))
            }),
            has_pool_maintenance: AtomicBool::new(
                !generation.decay_pools.is_empty() || !generation.reusable_raw_pools.is_empty(),
            ),
            limits: limits.clone(),
            stop: CancellationToken::new(),
            stats: CachePadded(Counters::default()),
            errors: metrics::ErrorRing::default(),
            dropped_logs,
            file_logs: file_log::LogHub::new(),
            workers: (0..generation.config.runtime().frontend_workers)
                .map(|_| Arc::new(workers::Stats::default()))
                .collect(),
            worker_failed: AtomicBool::new(false),
        }))
    }
    fn connection(self: &Arc<Self>, peer: IpAddr) -> Result<ConnectionLease, StatusCode> {
        let rejected = &self.stats.0.admission_rejections;
        let permit = self.connections.clone().try_acquire_owned().map_err(|_| {
            rejected.connections.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        })?;
        let buffer = self
            .buffer(self.limits.socket_reservation())
            .inspect_err(|_| {
                rejected.connection_buffers.fetch_add(1, Ordering::Relaxed);
            })?;
        let key = PeerKey::from_ip(peer);
        let peer_slot = self.acquire_peer_connection(key).inspect_err(|_| {
            rejected
                .per_peer_connections
                .fetch_add(1, Ordering::Relaxed);
        })?;
        Ok(ConnectionLease {
            state: self.clone(),
            peer: key,
            peer_slot,
            _permit: permit,
            _buffer: buffer,
        })
    }
    fn reject_request_logged(
        &self,
        status: StatusCode,
        protocol: &'static str,
        bytes: u64,
        pending: Option<&file_log::PendingAccess>,
    ) {
        self.stats.0.rejected.fetch_add(1, Ordering::Relaxed);
        let id = self
            .stats
            .0
            .request_ids
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if self.generation().config.logging().access {
            tracing::info!(target: "zubio", event = "request_rejected", request_id = id, status = status.as_u16(), protocol);
        }
        if let Some(pending) = pending {
            self.file_logs.emit_request(
                pending,
                status.as_u16(),
                bytes,
                true,
                Some(protocol),
                None,
            );
        }
    }
    fn log_global_error(&self, level: file_log::ErrorLevel, message: &str) {
        let generation = self.generation();
        if let Some(sink) = generation.file_logs.global_error() {
            self.file_logs.emit_error(
                generation.file_logs.table_id(),
                sink,
                level,
                None,
                None,
                message,
            );
        }
    }
    fn generation(&self) -> Arc<Generation> {
        self.generation
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    fn acquire_peer_connection(&self, ip: PeerKey) -> Result<Arc<Peer>, StatusCode> {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let entry = peers.entry(ip).or_insert_with(|| {
            let rate = self.peer_rates.as_ref().map(|table| {
                table
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get_or_insert(ip)
            });
            Arc::new(Peer {
                rate,
                ..Peer::default()
            })
        });
        let current = entry.connections.load(Ordering::SeqCst);
        if current >= self.limits.per_peer_connections {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        entry.connections.store(current + 1, Ordering::SeqCst);
        Ok(Arc::clone(entry))
    }
    fn maybe_evict_peer(&self, ip: PeerKey, slot: &Arc<Peer>) {
        // SeqCst cross-loads pair with every per-peer counter decrement so
        // concurrent drops cannot miss the final transition to idle.
        if slot.is_idle() {
            let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(peer) = peers.get(&ip)
                && Arc::ptr_eq(peer, slot)
                && peer.is_idle()
            {
                peers.remove(&ip);
            }
        }
    }
    fn release_peer_connection(&self, ip: PeerKey) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(peer) = peers.get(&ip) {
            let next = peer.connections.load(Ordering::SeqCst).saturating_sub(1);
            peer.connections.store(next, Ordering::SeqCst);
            if peer.is_idle() {
                peers.remove(&ip);
            }
        }
    }
    fn release_peer_request(&self, ip: PeerKey, slot: &Arc<Peer>) {
        slot.release_request();
        self.maybe_evict_peer(ip, slot);
    }
    #[inline]
    fn active_requests(&self) -> usize {
        self.active_requests.0.load(Ordering::Relaxed)
    }

    #[inline]
    fn try_acquire_request(&self) -> Result<(), StatusCode> {
        let limit = self.limits.active_requests as usize;
        self.active_requests
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < limit).then_some(current + 1)
            })
            .map(|_| ())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    #[inline]
    fn release_request(&self) {
        self.active_requests.0.fetch_sub(1, Ordering::Release);
    }

    fn status(&self) -> Status<'_> {
        let load = |v: &AtomicU64| v.load(Ordering::Relaxed);
        let generation = self.generation();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        let (mut total_requests, mut total_completed, mut total_partial) = (
            load(&self.stats.0.requests),
            load(&self.stats.0.completed),
            load(&self.stats.0.partial),
        );
        for worker in &self.workers {
            let (r, c, p) = worker.request_totals();
            total_requests = total_requests.saturating_add(r);
            total_completed = total_completed.saturating_add(c);
            total_partial = total_partial.saturating_add(p);
        }
        Status {
            admission_rejections: &self.stats.0.admission_rejections,
            tls_sessions: generation.tls_sessions.snapshot(),
            frontend_workers: self.workers.len(),
            tarpit: self.tarpits.snapshot(),
            workers: self
                .workers
                .iter()
                .enumerate()
                .map(|(index, stats)| stats.snapshot(index))
                .collect(),
            worker_failed: self.worker_failed.load(Ordering::Acquire),
            handoff_rejected: load(&self.stats.0.handoff_rejected),
            ready: !self.stop.is_cancelled()
                && load(&self.stats.0.listeners_under_pressure) == 0
                && generation
                    .tls_expiry_unix
                    .is_none_or(|expiry| i64::try_from(now).is_ok_and(|now| expiry > now)),
            generation: generation.id,
            accept_errors: load(&self.stats.0.accept_errors),
            accept_resource_errors: load(&self.stats.0.accept_resource_errors),
            control_accept_errors: load(&self.stats.0.control_accept_errors),
            listeners_under_pressure: load(&self.stats.0.listeners_under_pressure),
            connections: self.limits.connections as usize - self.connections.available_permits(),
            active_requests: self.active_requests(),
            upstream_connections: self.limits.upstream_connections as usize
                - self.upstream_connections.available_permits(),
            buffer_reserved_bytes: self
                .limits
                .buffered_bytes
                .saturating_sub(self.buffers.available_permits() as u64),
            http2_upload_reserved_bytes: self.http2_upload_budget.as_ref().map_or(0, |budget| {
                self.limits
                    .http2_upload_budget_bytes
                    .saturating_sub(budget.available_permits() as u64)
            }),
            http2_upload_growth_skipped: load(&self.stats.0.http2_upload_growth_skipped),
            http2_glitch_closes: load(&self.stats.0.http2_glitch_closes),
            idle_pool_retirements: load(&self.stats.0.idle_pool_retirements),
            spool_reserved_bytes: self
                .limits
                .spool_bytes
                .saturating_sub(self.spool_bytes.available_permits() as u64),
            per_peer_spool_uploads: per_peer_spool_limit(self.limits.spool_uploads),
            per_peer_fpm_buffered_responses: per_peer_spool_limit(
                self.limits.fpm_buffered_responses,
            ),
            spool_uploads_active: self.limits.spool_uploads as usize
                - self.spool_uploads.available_permits(),
            fpm_buffered_responses_active: self.limits.fpm_buffered_responses as usize
                - self.fpm_responses.available_permits(),
            blocking_tasks_active: generation.config.runtime().blocking_tasks as usize
                - self.blocking.available_permits(),
            authentication_tasks_active: crate::auth::concurrency(
                generation.config.runtime().blocking_tasks,
            ) - self.authentication.available_permits(),
            tunnel_checks_active: crate::tunnel::concurrency(
                generation.config.runtime().blocking_tasks,
            ) - self.tunnel_checks.available_permits(),
            health_checks_active: health_concurrency(&self.limits)
                - self.health_checks.available_permits(),
            handshakes_active: self.limits.handshakes as usize
                - self.handshakes.available_permits(),
            accepted: load(&self.stats.0.accepted),
            rejected: load(&self.stats.0.rejected),
            requests: total_requests,
            completed: total_completed,
            partial: total_partial,
            dropped_logs: self.dropped_logs.dropped_lines(),
            dropped_file_logs: self.file_logs.dropped_lines(),
            file_log_errors: self.file_logs.write_errors(),
            file_log_sinks: generation.file_logs.sink_count(),
            tls_expiry_unix: generation.tls_expiry_unix,
            tls_expiring_within_30_days: generation.tls_expiry_unix.is_some_and(|expiry| {
                i64::try_from(now.saturating_add(30 * 86400))
                    .is_ok_and(|threshold| expiry <= threshold)
            }),
            pools_total: generation.pools.len() + generation.websocket_pools.len(),
            balancers_total: generation.balancers.len() + generation.websocket_balancers.len(),
            balancers: generation
                .balancers
                .iter()
                .map(|(key, group)| (key, group, false))
                .chain(
                    generation
                        .websocket_balancers
                        .iter()
                        .map(|(key, group)| (key, group, true)),
                )
                .take(32)
                .map(|(&(site, route), group, websocket_only)| BalancerStatus {
                    site,
                    route,
                    websocket_only,
                    stats: group.snapshot(),
                })
                .collect(),
            status_truncated: generation.pools.len() + generation.websocket_pools.len() > 128
                || generation.balancers.len() + generation.websocket_balancers.len() > 32,
            pools: generation
                .pools
                .iter()
                .map(|(key, pool)| (key, pool, false))
                .chain(
                    generation
                        .websocket_pools
                        .iter()
                        .map(|(key, pool)| (key, pool, true)),
                )
                .take(128)
                .map(|(&(site, route), pool, websocket_only)| PoolStatus {
                    site,
                    route,
                    websocket_only,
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

    #[cfg(feature = "experimental-phpd")]
    fn auxiliary_buffer(
        self: &Arc<Self>,
        count: u32,
    ) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), StatusCode> {
        let aux = self
            .auxiliary_buffers
            .clone()
            .try_acquire_many_owned(count)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let primary = self.buffer(count)?;
        Ok((primary, aux))
    }
}

fn auxiliary_buffer_budget(limits: &Limits) -> usize {
    let per_conn = u64::from(limits.socket_reservation());
    let half = limits.buffered_bytes / 2;
    let floor_reserve = per_conn
        .saturating_mul(2)
        .saturating_add(u64::from(limits.request_reservation()));
    let desired_reserve = half.min(per_conn.saturating_mul(u64::from(limits.connections)));
    let budget = if limits.buffered_bytes >= floor_reserve.saturating_add(16 * 1024 * 1024) {
        limits.buffered_bytes.saturating_sub(desired_reserve)
    } else {
        limits
            .buffered_bytes
            .saturating_sub(floor_reserve.min(half))
    };
    usize::try_from(budget).unwrap_or(usize::MAX)
}

struct ConnectionLease {
    state: Arc<State>,
    peer: PeerKey,
    peer_slot: Arc<Peer>,
    _permit: OwnedSemaphorePermit,
    _buffer: OwnedSemaphorePermit,
}
impl Drop for ConnectionLease {
    fn drop(&mut self) {
        self.state.release_peer_connection(self.peer);
    }
}

enum RequestAdmission {
    Normal { buffer_bytes: u32 },
    Tarpit(tarpit::Lease),
}
struct RequestLease {
    state: Arc<State>,
    peer: PeerKey,
    peer_slot: Arc<Peer>,
    admission: RequestAdmission,
    id: u64,
    generation: u64,
    site: usize,
    worker_id: u16,
    status: u16,
    bytes: u64,
    committed: bool,
    complete: bool,
    term: metrics::TerminationState,
    queue_us: Option<u64>,
    connect_us: Option<u64>,
    ttfb_us: Option<u64>,
    started: Option<std::time::Instant>,
    file_access: Option<Box<file_log::PendingAccess>>,
    fpm_rejection: std::cell::Cell<Option<fpm::Rejection>>,
}
impl RequestLease {
    #[inline]
    pub(super) fn add_bytes(&mut self, count: u64) {
        self.bytes = self.bytes.saturating_add(count);
    }
    #[inline]
    pub(super) fn mark_committed(&mut self) {
        self.committed = true;
    }
    #[inline]
    pub(super) fn is_committed(&self) -> bool {
        self.committed
    }
    #[inline]
    pub(super) fn set_term(&mut self, cause: metrics::TermCause, phase: metrics::TermPhase) {
        self.term = metrics::TerminationState::new(cause, phase);
    }
}
impl Drop for RequestLease {
    fn drop(&mut self) {
        if let RequestAdmission::Normal { buffer_bytes } = self.admission {
            if let Some(budget) = self
                .state
                .site_budgets
                .as_deref()
                .and_then(|b| b.get(self.site))
            {
                budget.release();
            }
            self.state.release_peer_request(self.peer, &self.peer_slot);
            self.state.buffers.add_permits(buffer_bytes as usize);
            self.state.release_request();
        }
        if let Some(worker) = self.state.workers.get(usize::from(self.worker_id)) {
            worker.record_outcome(self.complete);
        } else {
            let counter = if self.complete {
                &self.state.stats.0.completed
            } else {
                &self.state.stats.0.partial
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(started) = self.started {
            let term = if self.term.is_default() {
                metrics::TerminationState::infer(self.status, self.complete)
            } else {
                self.term
            };
            let code_bytes = term.as_bytes();
            let code = std::str::from_utf8(&code_bytes).unwrap_or("--");
            tracing::info!(
                target: "zubio",
                event = "request",
                request_id = self.id,
                generation = self.generation,
                site = self.site,
                status = self.status,
                term = code,
                body_bytes_submitted = self.bytes,
                complete = self.complete,
                elapsed_us = started.elapsed().as_micros() as u64,
                queue_us = self.queue_us,
                connect_us = self.connect_us,
                ttfb_us = self.ttfb_us,
            );
        }
        if let Some(pending) = &self.file_access {
            self.state.file_logs.emit_request(
                pending,
                self.status,
                self.bytes,
                self.complete,
                None,
                self.fpm_rejection.get().map(fpm::Rejection::name),
            );
        }
    }
}

#[derive(Clone, Copy)]
struct SocketIdentity {
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    listener: usize,
}

struct RequestContext {
    private_response: std::cell::Cell<bool>,
    prepared: Option<Representation>,
    resolved_script: Option<String>,
    rewritten_query: Option<String>,
    static_selected: bool,
    endpoints: SocketIdentity,
    client_ip: IpAddr,
    forwarded_untrusted_private: bool,
    deferred_denial: Option<StatusCode>,
    body_limit: u64,
    http1_keepalive_requests: Option<u32>,
    upload_policy: config::UploadPolicy,
    response_headers_applied: bool,
    omit_proxy_etag: bool,
    generation: Arc<Generation>,
    site: usize,
    route: Option<usize>,
    agent_policy: bool,
    target: Target,
    host: String,
    method: Method,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
    validated_authority: Option<String>,
    informational: Option<tokio::sync::mpsc::Sender<HeaderMap>>,
    secure: bool,
    lease: RequestLease,
}

impl RequestContext {
    fn route_flags(&self) -> Option<RouteFlags> {
        self.route.and_then(|route| {
            self.generation
                .route_flags
                .get(self.site)
                .and_then(|routes| routes.get(route))
                .copied()
        })
    }

    pub(super) fn abort_on_close(&self) -> bool {
        self.route_flags().is_some_and(|flags| flags.abort_on_close)
    }

    fn response_timeout(&self) -> Duration {
        let default = self.lease.state.limits.progress_timeout_seconds;
        if self.static_selected {
            return seconds(default);
        }
        let timeout = self
            .route_flags()
            .and_then(|flags| flags.response_timeout_seconds)
            .unwrap_or(default);
        seconds(timeout)
    }

    pub(super) fn websocket_timeout(&self) -> Duration {
        let default = self.lease.state.limits.progress_timeout_seconds;
        let timeout = self
            .route_flags()
            .and_then(|flags| flags.websocket_timeout_seconds)
            .unwrap_or(default);
        seconds(timeout)
    }

    fn needs_prepare_handler(&self) -> bool {
        if self.is_tarpit() {
            return false;
        }
        if let Some(meta) = self.generation.sites_meta.get(self.site)
            && (meta.has_auth || meta.has_read_only)
        {
            return true;
        }
        if self.agent_policy {
            return false;
        }
        self.route_flags().is_some_and(|flags| {
            flags.is_admin
                || flags.is_fpm
                || (self.method == Method::OPTIONS && flags.is_streaming)
                || (flags.is_static && !matches!(self.method, Method::GET | Method::HEAD))
        })
    }
    /// Runs before 100 Continue, request-body consumption or upstream acquisition.
    async fn authenticate(&self) -> Option<Representation> {
        let policy = self.generation.auth.get(self.site)?.as_ref()?;
        let state = self.lease.state.clone();
        let peer_key = self.lease.peer;
        let peer_slot = self.lease.peer_slot.clone();
        let status = match policy
            .check(
                &self.headers,
                self.lease.state.blocking.clone(),
                self.lease.state.authentication.clone(),
                move || Peer::try_acquire_auth(&state, peer_key, &peer_slot),
            )
            .await
        {
            Ok(true) => return None,
            Ok(false) => StatusCode::UNAUTHORIZED,
            Err(status) => status,
        };
        self.lease
            .state
            .stats
            .0
            .rejected
            .fetch_add(1, Ordering::Relaxed);
        let mut response = empty(status);
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers
                .insert(header::WWW_AUTHENTICATE, policy.challenge.clone());
        }
        Some(response)
    }

    fn static_request(&self) -> Result<StaticRequest<'_>, StatusCode> {
        let site = self
            .generation
            .config
            .sites()
            .nth(self.site)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(StaticRequest {
            access: crate::static_files::ResourceAccess {
                client_ip: self.client_ip,
                forwarded_untrusted_private: self.forwarded_untrusted_private,
                peer: self.endpoints.peer,
                local: self.endpoints.local,
                private_response: &self.private_response,
            },
            buffers: self.lease.state.buffers.clone(),
            auxiliary_buffers: self.lease.state.auxiliary_buffers.clone(),
            method: &self.method,
            uri: &self.uri,
            target: &self.target,
            headers: &self.headers,
            public_origin: &site.public_origin,
            well_known: &site.well_known,
            site,
            host: &self.host,
            route: self.route_key()?.1,
            redirect_limit: (self.generation.config.limits().request_target_bytes as usize)
                .min((self.generation.config.limits().header_bytes as usize).saturating_sub(512)),
        })
    }

    /// Authenticate and select existing static resources before body/upstream admission.
    async fn prepare_handler(&mut self) -> Option<Representation> {
        if let Some(denial) = self.authenticate().await {
            return Some(denial);
        }
        if let Some(status) = self.deferred_denial {
            return Some(empty(status));
        }
        if let Some(Some(guard)) = self.generation.read_only.get(self.site) {
            let is_ws = proxy::websocket::requested(&self.headers);
            let exempt = if is_ws {
                guard.path_exempt(self.target.file_path())
            } else {
                guard.exempt(&self.method, self.target.file_path())
            };
            if !exempt {
                let check = guard.clone().check(self.lease.state.blocking.clone());
                let result = tokio::select! {
                    _ = self.lease.state.stop.cancelled() => Err(StatusCode::SERVICE_UNAVAILABLE),
                    _ = self.generation.retired.cancelled() => Err(StatusCode::MISDIRECTED_REQUEST),
                    result = tokio::time::timeout(seconds(self.lease.state.limits.progress_timeout_seconds), check) => result.unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE)),
                };
                if let Err(status) = result {
                    return Some(empty(status));
                }
            }
        }
        if self.is_tarpit() || self.agent_policy {
            return None;
        }
        if self.method == Method::OPTIONS && self.is_proxy() {
            return proxy::headers::prepare_options(&mut self.headers).map(empty);
        }
        let key = self.route.map(|route| (self.site, route))?;
        if self
            .generation
            .config
            .sites()
            .nth(self.site)
            .and_then(|site| site.routes.get(key.1))
            .is_some_and(|route| matches!(route.get_ref().handler, Handler::Static { .. }))
            && !matches!(self.method, Method::GET | Method::HEAD)
        {
            return Some(empty(StatusCode::METHOD_NOT_ALLOWED));
        }
        if let Some(page) = self.generation.admin.get(&key) {
            return page.validate(self).err().map(empty);
        }
        if !self.generation.fpm.contains_key(&key) {
            return None;
        }
        let files = self.generation.files.get(&key)?;
        enum Selection {
            Static(Option<Representation>),
            Script(String, Option<String>),
            Redirect(String),
        }
        let mapping = self.generation.fpm.get(&key)?;
        let approved = mapping.approved_scripts.clone();
        let approved_mode = !approved.is_empty();
        // 1. Evaluate unconditional FastCGI rewrites before static lookup.
        for rw in &mapping.rewrites {
            if !rw.if_missing
                && let Some(query) = rw.matches(&self.target.route_path, self.uri.query())
            {
                let script = rw.script.clone();
                if routing::protected(
                    &script,
                    &self.generation.config.sites().nth(self.site)?.well_known,
                ) || !self.static_request().ok()?.permits_resolved(&script)
                {
                    return Some(self.error_or_empty(StatusCode::FORBIDDEN).await);
                }
                self.resolved_script = Some(script);
                self.rewritten_query = Some(query);
                return match fpm::parameters(self, 0) {
                    Ok(_) => None,
                    Err(status) => Some(self.error_or_empty(status).await),
                };
            }
        }
        let strip_trailing_slash = mapping.strip_trailing_slash;
        let selection = async {
            let request = self.static_request()?;
            if strip_trailing_slash
                && self.target.route_path.len() > 1
                && self.target.route_path.ends_with('/')
                && !files
                    .is_directory(&self.target, self.lease.state.blocking.clone())
                    .await?
            {
                let trimmed = self.target.route_path.trim_end_matches('/');
                let location = match self.uri.query() {
                    Some(q) if !q.is_empty() => format!("{trimmed}?{q}"),
                    _ => trimmed.to_owned(),
                };
                return Ok(Selection::Redirect(location));
            }
            let Handler::Fastcgi {
                script_name,
                path_info,
                ..
            } = &request.site.routes[key.1].get_ref().handler
            else {
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            };
            if !approved.is_empty()
                && let Some(name) = files
                    .prepare_approved_script(
                        request,
                        self.lease.state.blocking.clone(),
                        approved,
                        *path_info,
                    )
                    .await?
            {
                return Ok(Selection::Script(name, None));
            }
            let selected = files
                .prepare_controller(
                    self.static_request()?,
                    self.lease.state.blocking.clone(),
                    script_name,
                )
                .await?;
            Ok(Selection::Static(selected))
        };
        let result = tokio::select! {
            _ = self.lease.state.stop.cancelled() => Err(StatusCode::SERVICE_UNAVAILABLE),
            _ = self.generation.retired.cancelled() => Err(StatusCode::MISDIRECTED_REQUEST),
            result = tokio::time::timeout(seconds(self.lease.state.limits.progress_timeout_seconds), selection) => result.unwrap_or(Err(StatusCode::GATEWAY_TIMEOUT)),
        };
        match result {
            Ok(Selection::Redirect(location)) => {
                let mut response = empty(StatusCode::MOVED_PERMANENTLY);
                response.local_error = false;
                if let Ok(val) = HeaderValue::from_str(&location) {
                    response.headers.insert(header::LOCATION, val);
                    Some(response)
                } else {
                    Some(empty(StatusCode::BAD_REQUEST))
                }
            }
            Ok(Selection::Static(Some(response))) => {
                self.static_selected = true;
                self.prepared = Some(response);
                None
            }
            Ok(Selection::Static(None)) => {
                // 2. Evaluate if_missing FastCGI rewrites before default controller.
                if let Some(mapping) = self.generation.fpm.get(&key) {
                    for rw in &mapping.rewrites {
                        if rw.if_missing
                            && let Some(query) =
                                rw.matches(&self.target.route_path, self.uri.query())
                        {
                            let script = rw.script.clone();
                            let well_known =
                                &self.generation.config.sites().nth(self.site)?.well_known;
                            if routing::protected(&script, well_known)
                                || !self.static_request().ok()?.permits_resolved(&script)
                            {
                                return Some(self.error_or_empty(StatusCode::FORBIDDEN).await);
                            }
                            self.resolved_script = Some(script);
                            self.rewritten_query = Some(query);
                            return match fpm::parameters(self, 0) {
                                Ok(_) => None,
                                Err(status) => Some(self.error_or_empty(status).await),
                            };
                        }
                    }
                }
                let default_allowed = self.static_request().ok().is_some_and(|req| {
                    matches!(
                        &req.site.routes[key.1].get_ref().handler,
                        Handler::Fastcgi { script_name, .. } if req.permits_resolved(script_name)
                    )
                });
                if !default_allowed {
                    return Some(self.error_or_empty(StatusCode::FORBIDDEN).await);
                }
                if approved_mode {
                    match fpm::parameters(self, 0) {
                        Ok(_) => None,
                        Err(status) => Some(self.error_or_empty(status).await),
                    }
                } else {
                    None
                }
            }
            Ok(Selection::Script(name, query)) => {
                self.resolved_script = Some(name);
                if let Some(q) = query {
                    self.rewritten_query = Some(q);
                }
                match fpm::parameters(self, 0) {
                    Ok(_) => None,
                    Err(status) => Some(self.error_or_empty(status).await),
                }
            }
            Err(status) => Some(self.error_or_empty(status).await),
        }
    }

    fn tarpit_deadline(&self) -> Option<tokio::time::Instant> {
        match &self.lease.admission {
            RequestAdmission::Tarpit(lease) => Some(lease.deadline),
            _ => None,
        }
    }
    fn is_tarpit(&self) -> bool {
        matches!(self.lease.admission, RequestAdmission::Tarpit(_))
    }
    fn route_key(&self) -> Result<(usize, usize), StatusCode> {
        self.route
            .map(|route| (self.site, route))
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
    fn is_proxy(&self) -> bool {
        !self.static_selected
            && !self.is_tarpit()
            && !self.agent_policy
            && self
                .route_flags()
                .is_some_and(|flags| flags.is_streaming && !flags.is_fpm && !flags.is_phpd)
    }
    fn is_streaming(&self) -> bool {
        !self.static_selected
            && !self.is_tarpit()
            && !self.agent_policy
            && self.route_flags().is_some_and(|flags| flags.is_streaming)
    }
    #[allow(clippy::too_many_arguments)]
    fn begin(
        state: &Arc<State>,
        generation: &Arc<Generation>,
        peer_slot: &Arc<Peer>,
        worker_id: u16,
        identity: (SocketIdentity, Option<&str>),
        method: Method,
        uri: Uri,
        version: Version,
        headers: HeaderMap,
        response_policy: &mut Option<response_headers::Selection>,
        rejected_log: &mut Option<Box<file_log::PendingAccess>>,
    ) -> Result<Self, StatusCode> {
        let (endpoints, sni) = identity;
        let peer = endpoints.peer.ip();
        let mut reject_site: Option<usize> = None;
        let mut reject_route: Option<usize> = None;
        let mut reject_client_ip = peer;
        let prepared = (|| -> Result<_, StatusCode> {
            let limits = &state.limits;
            if state.stop.is_cancelled() {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            if headers.len() > limits.header_count as usize {
                return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            let mut header_bytes = 0usize;
            let mut auth_count = 0u8;
            let mut cl_count = 0u8;
            let mut cl_value: Option<&HeaderValue> = None;
            let mut expect_count = 0u8;
            let mut expect_valid = true;
            for (name, value) in &headers {
                header_bytes = header_bytes
                    .checked_add(name.as_str().len() + value.as_bytes().len() + 4)
                    .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
                if name == header::AUTHORIZATION {
                    auth_count = auth_count.saturating_add(1);
                } else if name == header::CONTENT_LENGTH {
                    cl_count = cl_count.saturating_add(1);
                    if cl_value.is_none() {
                        cl_value = Some(value);
                    }
                } else if name == header::EXPECT {
                    expect_count = expect_count.saturating_add(1);
                    if !value.as_bytes().eq_ignore_ascii_case(b"100-continue") {
                        expect_valid = false;
                    }
                }
            }
            if header_bytes > limits.header_bytes as usize {
                return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            if uri_byte_len(&uri) > limits.request_target_bytes as usize {
                return Err(StatusCode::URI_TOO_LONG);
            }
            if !matches!(
                version,
                Version::HTTP_10 | Version::HTTP_11 | Version::HTTP_2
            ) {
                return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
            }
            // Authorization is not a list field. Joining or choosing one of several
            // occurrences lets frontend and upstream authentication disagree.
            if auth_count > 1 {
                return Err(StatusCode::BAD_REQUEST);
            }
            let host = routing::hostname_cow(&headers, &uri, version)?;
            let site_index = if sni.is_some() {
                generation.site_for_normalized_tls(&host, endpoints.listener)
            } else {
                generation.site_for_normalized(&host, endpoints.listener)
            }
            .ok_or(StatusCode::NOT_FOUND)?;
            if let Some(sni) = sni
                && generation.site_for_tls(sni, endpoints.listener) != Some(site_index)
            {
                return Err(StatusCode::MISDIRECTED_REQUEST);
            }
            reject_site = Some(site_index);
            let head = method == Method::HEAD;
            let fail = |status: StatusCode,
                        response_policy: &mut Option<response_headers::Selection>,
                        route: Option<usize>,
                        agent_policy: bool,
                        private_response: bool|
             -> StatusCode {
                *response_policy = Some(response_headers::Selection {
                    generation: generation.clone(),
                    site: site_index,
                    route,
                    agent_policy,
                    head,
                    private_response,
                });
                status
            };
            let site = generation.config.sites().nth(site_index).ok_or_else(|| {
                fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    response_policy,
                    None,
                    false,
                    false,
                )
            })?;
            let body_limit = site.limits.body_bytes.unwrap_or(limits.body_bytes);
            let mut policy_private = site.basic_auth.is_some()
                || site.access.allow.is_some()
                || !site.access.deny.is_empty();
            if sni.is_none() && site.requires_tls() {
                return Err(fail(
                    StatusCode::MISDIRECTED_REQUEST,
                    response_policy,
                    None,
                    false,
                    policy_private,
                ));
            }
            let http1_keepalive_requests = site.limits.http1_keepalive_requests;
            let resolved_client =
                crate::client_ip::resolve_detailed(site.client_ip.as_ref(), peer, &headers)
                    .map_err(|s| fail(s, response_policy, None, false, policy_private))?;
            let client_ip = resolved_client.effective_ip();
            reject_client_ip = client_ip;
            let forwarded_untrusted_private = resolved_client.forwarded_untrusted_private;
            if !resolved_client.permits(&site.access) {
                return Err(fail(
                    StatusCode::FORBIDDEN,
                    response_policy,
                    None,
                    false,
                    policy_private,
                ));
            }
            if method == Method::CONNECT || method.as_str().eq_ignore_ascii_case("TRACE") {
                return Err(fail(
                    StatusCode::METHOD_NOT_ALLOWED,
                    response_policy,
                    None,
                    false,
                    policy_private,
                ));
            }
            if uri.path() == "*" {
                let status = if method == Method::OPTIONS {
                    StatusCode::METHOD_NOT_ALLOWED
                } else {
                    StatusCode::BAD_REQUEST
                };
                return Err(fail(status, response_policy, None, false, policy_private));
            }
            let mut target =
                routing::target_with_encoded_slashes(uri.path(), site.preserve_encoded_slashes)
                    .map_err(|s| fail(s, response_policy, None, false, policy_private))?;
            if site.merge_slashes {
                target.merge_slashes();
            }
            let defer_auth_oracles = site.basic_auth.is_some();
            let mut deferred_denial: Option<StatusCode> = None;
            match routing::check_and_guarded_url(
                &site.url_access,
                &target,
                client_ip,
                forwarded_untrusted_private,
                endpoints.peer,
                endpoints.local,
            ) {
                Ok(guarded) => {
                    policy_private |= guarded;
                }
                Err(status) => {
                    policy_private = true;
                    return Err(fail(status, response_policy, None, false, policy_private));
                }
            }
            if let Some(status) = query_guard_status(&site.query_guards, &target, uri.query()) {
                if defer_auth_oracles {
                    deferred_denial.get_or_insert(status);
                } else {
                    return Err(fail(status, response_policy, None, false, policy_private));
                }
            }
            let selected = generation.route_indices[site_index]
                .select_target(site, &target, &host, method.as_str())
                .map_err(|s| fail(s, response_policy, None, false, policy_private))?;
            let agent_policy = site.agent_policy.is_some()
                && crate::agent::path(&target.route_path)
                && target.same_paths();

            let policy_route = selected.map(|(index, _)| index);
            reject_route = policy_route;
            let policy_agent = agent_policy;
            policy_private |= selected.is_some_and(|(_, route)| {
                route.access.allow.is_some() || !route.access.deny.is_empty()
            });
            let delegated = selected
                .is_some_and(|(_, route)| matches!(route.handler, Handler::ApacheFallback { .. }));
            if !delegated
                && !agent_policy
                && !selected
                    .is_some_and(|(_, route)| matches!(route.handler, Handler::Tarpit { .. }))
                && routing::protected(target.file_path(), &site.well_known)
            {
                if defer_auth_oracles {
                    deferred_denial.get_or_insert(StatusCode::FORBIDDEN);
                } else {
                    return Err(fail(
                        StatusCode::FORBIDDEN,
                        response_policy,
                        policy_route,
                        policy_agent,
                        policy_private,
                    ));
                }
            }
            if selected.is_none() && !agent_policy {
                if defer_auth_oracles {
                    deferred_denial.get_or_insert(StatusCode::NOT_FOUND);
                } else {
                    return Err(fail(
                        StatusCode::NOT_FOUND,
                        response_policy,
                        policy_route,
                        policy_agent,
                        policy_private,
                    ));
                }
            }
            let route_index = selected.map(|(index, _)| index);
            let route = selected.map(|(_, route)| route);
            let body_limit = route.and_then(|r| r.body_bytes).unwrap_or(body_limit);
            if body_limit == 0 && headers.contains_key(header::TRANSFER_ENCODING) {
                if defer_auth_oracles {
                    deferred_denial.get_or_insert(StatusCode::PAYLOAD_TOO_LARGE);
                } else {
                    return Err(fail(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        response_policy,
                        policy_route,
                        policy_agent,
                        policy_private,
                    ));
                }
            }
            let upload_policy = route
                .map(|r| r.upload)
                .unwrap_or_default()
                .resolve(site.limits.upload.resolve(limits.upload));
            if route.is_some_and(|r| !resolved_client.permits(&r.access)) {
                if defer_auth_oracles {
                    deferred_denial.get_or_insert(StatusCode::FORBIDDEN);
                } else {
                    return Err(fail(
                        StatusCode::FORBIDDEN,
                        response_policy,
                        policy_route,
                        policy_agent,
                        policy_private,
                    ));
                }
            }
            if agent_policy && !matches!(method, Method::GET | Method::HEAD) {
                if defer_auth_oracles {
                    deferred_denial.get_or_insert(StatusCode::METHOD_NOT_ALLOWED);
                } else {
                    return Err(fail(
                        StatusCode::METHOD_NOT_ALLOWED,
                        response_policy,
                        policy_route,
                        policy_agent,
                        policy_private,
                    ));
                }
            }
            match route.map(|r| &r.handler) {
                Some(Handler::Deny) => {
                    if defer_auth_oracles {
                        deferred_denial.get_or_insert(StatusCode::FORBIDDEN);
                    } else {
                        return Err(fail(
                            StatusCode::FORBIDDEN,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        ));
                    }
                }
                Some(
                    Handler::Proxy {
                        websocket: false, ..
                    }
                    | Handler::ApacheFallback {
                        websocket: false, ..
                    },
                ) if proxy::websocket::requested(&headers) => {
                    if defer_auth_oracles {
                        deferred_denial.get_or_insert(StatusCode::BAD_REQUEST);
                    } else {
                        return Err(fail(
                            StatusCode::BAD_REQUEST,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        ));
                    }
                }
                Some(Handler::Static { .. })
                    if site.read_only.is_none()
                        && !matches!(method, Method::GET | Method::HEAD) =>
                {
                    if defer_auth_oracles {
                        deferred_denial.get_or_insert(StatusCode::METHOD_NOT_ALLOWED);
                    } else {
                        return Err(fail(
                            StatusCode::METHOD_NOT_ALLOWED,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        ));
                    }
                }
                _ => {}
            }
            let preserve_authority = !agent_policy
                && (delegated
                    || matches!(
                        route.map(|r| &r.handler),
                        Some(
                            Handler::Proxy {
                                authority_policy: crate::config::ProxyAuthority::ValidatedRequest,
                                ..
                            } | Handler::Fastcgi {
                                authority_policy: crate::config::ProxyAuthority::ValidatedRequest,
                                ..
                            }
                        )
                    ));
            let validated_authority = if preserve_authority {
                Some(
                    routing::validated_request_authority(
                        &headers,
                        &uri,
                        version,
                        &site.public_origin,
                    )
                    .map_err(|s| {
                        fail(
                            s,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        )
                    })?,
                )
            } else {
                None
            };
            if let Some(length) = cl_value {
                let bytes = length.as_bytes();
                if cl_count > 1
                    || bytes.is_empty()
                    || !bytes.iter().all(u8::is_ascii_digit)
                    || (bytes.len() > 1 && bytes[0] == b'0')
                {
                    state.errors.record(
                        metrics::ErrorDirection::ClientRequest,
                        if version == Version::HTTP_2 {
                            "http2"
                        } else {
                            "http1"
                        },
                        400,
                        Some(site_index),
                        client_ip,
                        "invalid_content_length",
                        bytes,
                    );
                    return Err(fail(
                        StatusCode::BAD_REQUEST,
                        response_policy,
                        policy_route,
                        policy_agent,
                        policy_private,
                    ));
                }
                let length = length
                    .to_str()
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| {
                        fail(
                            StatusCode::BAD_REQUEST,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        )
                    })?;
                if length > body_limit {
                    if defer_auth_oracles {
                        deferred_denial.get_or_insert(StatusCode::PAYLOAD_TOO_LARGE);
                    } else {
                        return Err(fail(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        ));
                    }
                }
            }
            if expect_count > 0 && (expect_count > 1 || !expect_valid) {
                return Err(fail(
                    StatusCode::EXPECTATION_FAILED,
                    response_policy,
                    policy_route,
                    policy_agent,
                    policy_private,
                ));
            }
            let tag =
                route.is_some_and(|r| matches!(r.handler, Handler::Tarpit { tag_peer: true }));
            let is_trusted_proxy_ip = site.client_ip.as_ref().is_some_and(|policy| {
                policy
                    .trusted_proxies
                    .iter()
                    .any(|net| net.contains(&client_ip))
            });
            let can_tag = tag && !is_trusted_proxy_ip;
            let tagged = if is_trusted_proxy_ip {
                false
            } else {
                state
                    .tarpits
                    .divert(generation.id, site_index, client_ip, can_tag)
            };
            let admission =
                if tagged || route.is_some_and(|r| matches!(r.handler, Handler::Tarpit { .. })) {
                    RequestAdmission::Tarpit(state.tarpits.acquire(client_ip).map_err(|s| {
                        fail(
                            s,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        )
                    })?)
                } else {
                    let rejected = &state.stats.0.admission_rejections;
                    if let Err(status) =
                        peer_slot.try_acquire_request_rate(limits.per_peer_requests_per_second)
                    {
                        rejected
                            .per_peer_request_rate
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(fail(
                            status,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        ));
                    }
                    state.try_acquire_request().map_err(|s| {
                        rejected.active_requests.fetch_add(1, Ordering::Relaxed);
                        fail(
                            s,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        )
                    })?;
                    let buffer_bytes = limits.request_reservation();
                    let buffer_permit = match state.buffers.try_acquire_many(buffer_bytes) {
                        Ok(permit) => permit,
                        Err(_) => {
                            rejected.request_buffers.fetch_add(1, Ordering::Relaxed);
                            state.release_request();
                            return Err(fail(
                                StatusCode::SERVICE_UNAVAILABLE,
                                response_policy,
                                policy_route,
                                policy_agent,
                                policy_private,
                            ));
                        }
                    };
                    if let Err(status) = peer_slot.try_acquire_request(limits.per_peer_requests) {
                        rejected.per_peer_requests.fetch_add(1, Ordering::Relaxed);
                        drop(buffer_permit);
                        state.release_request();
                        return Err(fail(
                            status,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        ));
                    }
                    if let Some(budget) = state
                        .site_budgets
                        .as_deref()
                        .and_then(|b| b.get(site_index))
                        && !budget.acquire()
                    {
                        rejected.site_requests.fetch_add(1, Ordering::Relaxed);
                        peer_slot.release_request();
                        state.release_request();
                        return Err(fail(
                            StatusCode::SERVICE_UNAVAILABLE,
                            response_policy,
                            policy_route,
                            policy_agent,
                            policy_private,
                        ));
                    }
                    buffer_permit.forget();
                    RequestAdmission::Normal { buffer_bytes }
                };
            if let Some(worker) = state.workers.get(usize::from(worker_id)) {
                worker.record_request();
            } else {
                state.stats.0.requests.fetch_add(1, Ordering::Relaxed);
            }
            let access_log = generation.config.logging().access;
            let id = if access_log {
                state
                    .stats
                    .0
                    .request_ids
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1)
            } else {
                0
            };
            let started = access_log.then(std::time::Instant::now);
            let file_access = if generation.file_logs.has_file_logs() {
                file_log::PendingAccess::capture_admitted(
                    &generation.file_logs,
                    site_index,
                    route_index,
                    file_log::RequestInfo {
                        vhost: Some(&host),
                        local_port: endpoints.local.port(),
                        client_ip,
                        client_port: endpoints.peer.port(),
                        method: &method,
                        uri: &uri,
                        version,
                        headers: &headers,
                    },
                )
            } else {
                None
            };
            let needs_host = matches!(
                route.map(|r| &r.handler),
                Some(
                    Handler::Static { .. }
                        | Handler::Fastcgi { .. }
                        | Handler::Redirect {
                            authority_policy: config::RedirectAuthority::ValidatedName,
                            ..
                        }
                )
            );
            let host = if needs_host {
                host.into_owned()
            } else {
                String::new()
            };
            let lease = RequestLease {
                state: state.clone(),
                peer: PeerKey::from_ip(peer),
                peer_slot: peer_slot.clone(),
                admission,
                id,
                generation: generation.id,
                site: site_index,
                worker_id,
                status: 500,
                bytes: 0,
                committed: false,
                complete: false,
                term: metrics::TerminationState::default(),
                queue_us: None,
                connect_us: None,
                ttfb_us: None,
                started,
                file_access,
                fpm_rejection: std::cell::Cell::new(None),
            };
            Ok((
                policy_private,
                client_ip,
                forwarded_untrusted_private,
                deferred_denial,
                body_limit,
                http1_keepalive_requests,
                upload_policy,
                validated_authority,
                site_index,
                route_index,
                agent_policy,
                host,
                target,
                lease,
                defer_auth_oracles,
                policy_route,
                policy_agent,
            ))
        })();
        let (
            policy_private,
            client_ip,
            forwarded_untrusted_private,
            deferred_denial,
            body_limit,
            http1_keepalive_requests,
            upload_policy,
            validated_authority,
            site_index,
            route_index,
            agent_policy,
            host,
            target,
            lease,
            defer_auth_oracles,
            policy_route,
            policy_agent,
        ) = match prepared {
            Ok(parts) => parts,
            Err(status) => {
                if generation.file_logs.has_file_logs() {
                    let vhost = routing::hostname_cow(&headers, &uri, version).ok();
                    *rejected_log = file_log::PendingAccess::capture_rejected(
                        &generation.file_logs,
                        reject_site,
                        reject_route,
                        file_log::RequestInfo {
                            vhost: vhost.as_deref().or(sni),
                            local_port: endpoints.local.port(),
                            client_ip: reject_client_ip,
                            client_port: endpoints.peer.port(),
                            method: &method,
                            uri: &uri,
                            version,
                            headers: &headers,
                        },
                    );
                }
                return Err(status);
            }
        };
        let head = method == Method::HEAD;
        let mut context = Self {
            private_response: std::cell::Cell::new(policy_private),
            prepared: None,
            resolved_script: None,
            rewritten_query: None,
            static_selected: false,
            endpoints,
            client_ip,
            forwarded_untrusted_private,
            deferred_denial,
            body_limit,
            http1_keepalive_requests,
            upload_policy,
            response_headers_applied: false,
            omit_proxy_etag: false,
            validated_authority,
            generation: generation.clone(),
            site: site_index,
            route: route_index,
            agent_policy,
            host,
            target,
            method,
            version,
            uri,
            headers,
            informational: None,
            secure: sni.is_some(),
            lease,
        };
        // Approved script identity is resolved by prepare_handler before body
        // admission. Fixed mappings can still validate their URL immediately.
        if context.deferred_denial.is_none()
            && context.is_streaming()
            && context.route_flags().is_some_and(|flags| flags.is_fpm)
            && context.route.is_some_and(|route| {
                context
                    .generation
                    .fpm
                    .get(&(context.site, route))
                    .is_some_and(|mapping| mapping.approved_scripts.is_empty())
            })
            && let Err(status) = fpm::parameters(&context, 0)
        {
            if defer_auth_oracles {
                context.deferred_denial.get_or_insert(status);
            } else {
                context.lease.status = status.as_u16();
                *rejected_log = context.lease.file_access.take();
                *response_policy = Some(response_headers::Selection {
                    generation: generation.clone(),
                    site: site_index,
                    route: policy_route,
                    agent_policy: policy_agent,
                    head,
                    private_response: policy_private,
                });
                return Err(status);
            }
        }
        Ok(context)
    }

    fn apply_response_headers(&mut self, response: &mut Representation) -> bool {
        if self.response_headers_applied {
            return false;
        }
        self.response_headers_applied = true;
        let failed = response_headers::apply_for_generation(
            &self.generation,
            self.site,
            self.route,
            self.agent_policy,
            self.method == Method::HEAD,
            self.private_response.get(),
            response,
            self.omit_proxy_etag,
        );
        if self.route_flags().is_some_and(|flags| flags.is_admin)
            && let Some(page) = self
                .route
                .and_then(|route| self.generation.admin.get(&(self.site, route)))
        {
            page.secure_headers(response);
        }
        if self.is_tarpit()
            || self
                .generation
                .sites_meta
                .get(self.site)
                .is_some_and(|meta| meta.has_auth)
        {
            response_headers::protect_private_response(response);
        }
        failed
    }
    fn try_representation_sync(&mut self) -> Option<Result<Representation, StatusCode>> {
        if let Some(response) = self.prepared.take() {
            return Some(Ok(response));
        }
        if let RequestAdmission::Tarpit(lease) = &self.lease.admission {
            return Some(Ok(lease.representation(self.method == Method::HEAD)));
        }
        if self.agent_policy {
            let Some(Some(bytes)) = self.generation.agent_policies.get(self.site) else {
                return Some(Err(StatusCode::INTERNAL_SERVER_ERROR));
            };
            return Some(crate::agent::representation(
                bytes.clone(),
                &self.method,
                &self.headers,
            ));
        }
        let key = match self.route_key() {
            Ok(key) => key,
            Err(status) => return Some(Err(status)),
        };
        if let Some(page) = self.generation.admin.get(&key) {
            return Some(page.respond(self));
        }
        let Some(site) = self.generation.config.sites().nth(self.site) else {
            return Some(Err(StatusCode::INTERNAL_SERVER_ERROR));
        };
        let Some(route) = site.routes.get(key.1).map(|entry| entry.get_ref()) else {
            return Some(Err(StatusCode::INTERNAL_SERVER_ERROR));
        };
        if let Handler::Status { status } = &route.handler {
            let Ok(code) = StatusCode::from_u16(*status) else {
                return Some(Err(StatusCode::INTERNAL_SERVER_ERROR));
            };
            let mut response = empty(code);
            response.local_error = *status >= 400;
            return Some(Ok(response));
        }
        if let Handler::Redirect {
            status,
            authority_policy,
            query,
            location: raw_location,
            ..
        } = &route.handler
        {
            let Ok(code) = StatusCode::from_u16(*status) else {
                return Some(Err(StatusCode::INTERNAL_SERVER_ERROR));
            };
            let location = if let Some(cached) = self
                .generation
                .redirect_locations
                .get(self.site)
                .and_then(|routes| routes.get(key.1))
                .and_then(|v| v.as_ref())
                && (*query == config::RedirectQuery::Discard
                    || self.uri.query().is_none()
                    || raw_location.contains('?'))
            {
                cached.clone()
            } else {
                let name = (*authority_policy == config::RedirectAuthority::ValidatedName)
                    .then_some(self.host.as_str());
                match crate::redirect::location(
                    route,
                    &self.target,
                    &self.uri,
                    name,
                    (self.generation.config.limits().request_target_bytes as usize).min(
                        (self.generation.config.limits().header_bytes as usize).saturating_sub(512),
                    ),
                ) {
                    Ok(location) => location,
                    Err(status) => return Some(Err(status)),
                }
            };
            let mut response = empty(code);
            response.headers.insert(header::LOCATION, location);
            return Some(Ok(response));
        }
        None
    }

    async fn error_or_empty(&self, status: StatusCode) -> Representation {
        render_static_error_document(
            &self.generation,
            self.site,
            &self.host,
            status,
            &self.method,
            &self.lease.state,
        )
        .await
        .unwrap_or_else(|| empty(status))
    }

    async fn representation_static(&self) -> Result<Representation, StatusCode> {
        let key = self.route_key()?;
        let result = self
            .generation
            .files
            .get(&key)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
            .prepare(self.static_request()?, self.lease.state.blocking.clone())
            .await;
        match result {
            Ok(rep) => Ok(rep),
            Err(status) => {
                if let Some(doc) = render_static_error_document(
                    &self.generation,
                    self.site,
                    &self.host,
                    status,
                    &self.method,
                    &self.lease.state,
                )
                .await
                {
                    Ok(doc)
                } else {
                    Err(status)
                }
            }
        }
    }

    async fn representation(
        &mut self,
        upload: Option<proxy::Upload>,
    ) -> Result<Representation, StatusCode> {
        if let Some(result) = self.try_representation_sync() {
            return result;
        }
        let key = self.route_key()?;
        let site = self
            .generation
            .config
            .sites()
            .nth(self.site)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let route = site
            .routes
            .get(key.1)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
            .get_ref();
        match &route.handler {
            Handler::Static { .. } => Box::pin(self.representation_static()).await,
            Handler::Proxy { .. } | Handler::ApacheFallback { .. } => {
                Box::pin(proxy::respond(
                    self,
                    upload.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
                ))
                .await
            }
            #[cfg(feature = "experimental-phpd")]
            Handler::Phpd {
                authorization,
                peer_uid,
                ..
            } => {
                Box::pin(phpd::respond(
                    self,
                    upload.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
                    *authorization,
                    peer_uid.unwrap_or_else(|| rustix::process::geteuid().as_raw()),
                ))
                .await
            }
            Handler::Fastcgi { .. } => {
                Box::pin(fpm::respond(
                    self,
                    upload.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
                ))
                .await
            }
            _ => Err(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn query_guard_path_matches(exact_path: &str, path: &str) -> bool {
    if exact_path == path {
        return true;
    }
    // Subdirectory guards such as `/sub` also protect `/sub/`.
    exact_path.len() > 1
        && !exact_path.ends_with('/')
        && path.len() == exact_path.len() + 1
        && path.starts_with(exact_path)
        && path.ends_with('/')
}

fn rest_has_closing_bracket(rest: &[u8]) -> bool {
    let mut i = 0;
    while let Some(&b) = rest.get(i) {
        if b == b']' {
            return true;
        }
        if b == b'%'
            && let Some(hi) = rest.get(i + 1).copied().and_then(hex_nibble)
            && let Some(lo) = rest.get(i + 2).copied().and_then(hex_nibble)
        {
            if hi * 16 + lo == b']' {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    false
}

fn query_key_matches(raw_key: &str, param: &str) -> bool {
    if raw_key.eq_ignore_ascii_case(param) {
        return true;
    }
    let param_bytes = param.as_bytes();
    let bytes = raw_key.as_bytes();
    let mut exact_pos = 0usize;
    let mut exact_ok = true;
    let mut php_pos = 0usize;
    let mut php_ok = true;
    let mut php_leading = true;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let decoded = if b == b'%'
            && let Some(hi) = bytes.get(i + 1).copied().and_then(hex_nibble)
            && let Some(lo) = bytes.get(i + 2).copied().and_then(hex_nibble)
        {
            i += 3;
            hi * 16 + lo
        } else if b == b'+' {
            i += 1;
            b' '
        } else {
            i += 1;
            b
        };
        if exact_ok {
            if param_bytes
                .get(exact_pos)
                .is_some_and(|p| decoded.eq_ignore_ascii_case(p))
            {
                exact_pos += 1;
            } else {
                exact_ok = false;
            }
        }
        if php_ok {
            if php_leading && decoded == b' ' {
                continue;
            }
            php_leading = false;
            // PHP array syntax (`param[]=1` or `param[k]=1`) populates `$_GET['param']`.
            if decoded == b'['
                && php_pos == param_bytes.len()
                && rest_has_closing_bracket(&bytes[i..])
            {
                return true;
            }
            // PHP's `$_GET` parser maps `.`, space, and unmatched `[` to `_`.
            let mapped = match decoded {
                b'.' | b' ' | b'[' => b'_',
                other => other,
            };
            if param_bytes
                .get(php_pos)
                .is_some_and(|p| mapped.eq_ignore_ascii_case(p))
            {
                php_pos += 1;
            } else {
                php_ok = false;
            }
        }
        if !exact_ok && !php_ok {
            return false;
        }
    }
    (exact_ok && exact_pos == param_bytes.len()) || (php_ok && php_pos == param_bytes.len())
}

fn query_guard_status(
    guards: &[config::QueryGuard],
    target: &Target,
    query: Option<&str>,
) -> Option<StatusCode> {
    if guards.is_empty() {
        return None;
    }
    let query = query?;
    if query.is_empty() {
        return None;
    }
    let collapsed = routing::collapse_slashes(target.file_path());
    for guard in guards {
        let path_matches = query_guard_path_matches(&guard.exact_path, &target.route_path)
            || (collapsed.as_ref() != target.route_path.as_str()
                && query_guard_path_matches(&guard.exact_path, &collapsed));
        if !path_matches {
            continue;
        }
        let all_match = guard.require_all_params.iter().all(|param| {
            query.split('&').any(|pair| {
                let key = pair.split_once('=').map_or(pair, |(k, _)| k);
                !key.is_empty() && query_key_matches(key, param)
            })
        });
        if all_match {
            return StatusCode::from_u16(guard.status).ok();
        }
    }
    None
}

async fn render_static_error_document(
    generation: &Generation,
    site_index: usize,
    host: &str,
    status: StatusCode,
    method: &Method,
    state: &State,
) -> Option<Representation> {
    let site = generation.config.sites().nth(site_index)?;
    let doc = site
        .error_documents
        .iter()
        .find(|d| d.status == status.as_u16())?;
    let mut fallback = None;
    for (route_index, route) in site.routes.iter().enumerate() {
        let route = route.get_ref();
        if route.prefix.as_deref() != Some("/") || route.exact.is_some() {
            continue;
        }
        if !generation.files.contains_key(&(site_index, route_index)) {
            continue;
        }
        if !route.hosts.is_empty() {
            if route.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                fallback = Some(route_index);
                break;
            }
        } else if fallback.is_none() {
            fallback = Some(route_index);
        }
    }
    let route_index = fallback?;
    let files = generation.files.get(&(site_index, route_index))?;
    files
        .prepare_error_document(
            &doc.path,
            status,
            method,
            state.blocking.clone(),
            state.buffers.clone(),
            state.auxiliary_buffers.clone(),
        )
        .await
}

fn empty(status: StatusCode) -> Representation {
    let mut headers = HeaderMap::with_capacity(4);
    if status != StatusCode::NO_CONTENT {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    }
    Representation {
        local_error: true,
        status,
        headers,
        payload: Payload::Empty,
        close: false,
    }
}

fn seconds(value: u32) -> Duration {
    Duration::from_secs(u64::from(value))
}

fn health_concurrency(limits: &Limits) -> usize {
    (limits.upstream_connections / 2).clamp(1, 2) as usize
}

/// Run the currently implemented handlers. Unsupported handlers fail activation.
#[cold]
pub fn run(path: &Path) -> io::Result<()> {
    let _ = crate::digest::process_key();
    let path = path.canonicalize()?;
    let (generation, initial_log_files) = Generation::prepare_with_logs(&path, 1, None)?;
    let generation = Arc::new(generation);
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(generation.config.runtime().frontend_workers as usize)
            .thread_name("zubio-io")
            .enable_all()
            .max_blocking_threads(generation.config.runtime().blocking_tasks as usize)
            .build()?,
    );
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
        initial_log_files,
        dropped_logs,
        runtime.clone(),
    )));
    Arc::try_unwrap(runtime)
        .map_err(|_| failure("frontend worker retained its runtime"))?
        .shutdown_timeout(shutdown);
    drop(guard);
    result
}

#[cold]
async fn serve(
    path: PathBuf,
    generation: Arc<Generation>,
    initial_log_files: Vec<std::fs::File>,
    dropped_logs: tracing_appender::non_blocking::ErrorCounter,
    runtime: Arc<tokio::runtime::Runtime>,
) -> io::Result<()> {
    let state = State::new(generation.clone(), dropped_logs)?;
    state
        .file_logs
        .activate(generation.id, initial_log_files, vec![])
        .await?;
    let limits = &state.limits;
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
        tcp::configure_listener(&socket);
        socket.bind(&listener.address.into()).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("frontend listener {} bind failed: {error}", listener.name),
            )
        })?;
        socket.listen(
            i32::try_from(limits.connections.min(1024))
                .map_err(|_| failure("invalid backlog limit"))?,
        )?;
        bound.push((TcpListener::from_std(socket.into())?, listener.clone()));
    }
    let control = ControlSocket::bind(&generation.config.runtime().directory)?;
    let workers = workers::Workers::start(
        runtime,
        state.clone(),
        generation.config.listeners().cloned().collect(),
        generation.config.runtime().worker_queue_capacity as usize,
    )
    .await?;
    let mut listeners = JoinSet::new();
    generation.start_health(&state);
    for (index, (socket, listener)) in bound.into_iter().enumerate() {
        listeners.spawn_local(accept(
            socket,
            listener,
            index,
            state.clone(),
            workers.dispatcher.clone(),
        ));
    }
    let mut signals = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut usr1 = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())?;
    tracing::info!(target: "zubio", event = "ready", generation = generation.id);
    state.log_global_error(
        file_log::ErrorLevel::Notice,
        &format!("ready generation={}", generation.id),
    );
    drop(generation);
    let retired = std::rc::Rc::new(tokio::sync::Mutex::new(
        Vec::<std::sync::Weak<Generation>>::new(),
    ));
    let mut control_tasks = JoinSet::new();
    if state.limits.idle_pool_pressure {
        control_tasks.spawn_local(pressure::reclaim(state.clone()));
    }
    let control_slots = Arc::new(Semaphore::new(16));
    // Control has its own backoff but does not contribute to frontend pressure.
    let mut control_backoff = acceptance::Backoff::new(Arc::new(AtomicU64::new(0)));
    let sessions = state.generation().tls_sessions.clone();
    let cleanup_sessions = state.limits.tls_sessions.entries != 0
        && state
            .generation()
            .config
            .listeners()
            .any(|listener| listener.https);
    let mut session_cleanup = tokio::time::interval(Duration::from_secs(1));
    session_cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = state.stop.cancelled() => break,
            _ = signals.recv() => break,
            _ = interrupt.recv() => break,
            _ = hangup.recv() => {
                let mut guard = retired.lock().await;
                let _ = reload(&state, &path, &mut guard).await;
            }
            _ = usr1.recv() => {
                let mut guard = retired.lock().await;
                let _ = reopen_logs(&state, &mut guard).await;
            }
            _ = session_cleanup.tick(), if cleanup_sessions || state.has_pool_maintenance.load(Ordering::Relaxed) || state.peer_rates.is_some() => {
                if cleanup_sessions {
                    sessions.sweep();
                }
                if state.has_pool_maintenance.load(Ordering::Relaxed) {
                    pressure::sweep_pools(&state);
                }
                if let Some(rates) = &state.peer_rates {
                    rates.lock().unwrap_or_else(|p| p.into_inner()).sweep();
                }
            }
            Some(_) = control_tasks.join_next(), if !control_tasks.is_empty() => {}
            accepted = async { control_backoff.wait().await; control.listener.accept().await } => {
                if let Err(error) = &accepted {
                    state.stats.0.control_accept_errors.fetch_add(1, Ordering::Relaxed);
                    let class = acceptance::classify(error);
                    if control_backoff.failed(class) || class == acceptance::Failure::Fatal {
                        tracing::error!(target: "zubio", event = "control_accept_error", class = ?class, os_error = error.raw_os_error());
                        state.log_global_error(
                            file_log::ErrorLevel::Error,
                            &format!("control_accept_error class={class:?} os_error={:?}", error.raw_os_error()),
                        );
                    }
                    if class == acceptance::Failure::Fatal {
                        state.stop.cancel();
                        return Err(failure("control listener accept failed"));
                    }
                }
                if let Ok((mut socket, _)) = accepted {
                    let failures = control_backoff.recovered();
                    if failures != 0 {
                        tracing::info!(target: "zubio", event = "control_accept_recovered", failures);
                        state.log_global_error(
                            file_log::ErrorLevel::Notice,
                            &format!("control_accept_recovered failures={failures}"),
                        );
                    }
                    let Ok(permit) = control_slots.clone().try_acquire_owned() else {
                        drop(socket);
                        continue;
                    };
                    let state = state.clone();
                    let path = path.to_owned();
                    let retired = retired.clone();
                    control_tasks.spawn_local(async move {
                        let _permit = permit;
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut command = [0; 256];
                        let result = tokio::time::timeout(Duration::from_secs(2), async {
                            let mut n = 0;
                            loop {
                                if n == command.len() {
                                    return Err(failure("control command too long"));
                                }
                                socket.read_exact(&mut command[n..n + 1]).await?;
                                n += 1;
                                if command[n - 1] == b'\n' {
                                    return Ok(n);
                                }
                            }
                        })
                        .await;
                        let response = match result {
                            Ok(Ok(n)) if &command[..n] == b"status\n" => {
                                state.status().encoded().unwrap_or_else(|_| b"{\"error\":\"status overflow\"}".to_vec())
                            }
                            Ok(Ok(n)) if &command[..n] == b"errors\n" => {
                                state.errors.snapshot().encoded().unwrap_or_else(|_| b"{\"error\":\"errors overflow\"}".to_vec())
                            }
                            Ok(Ok(n)) if command[..n].starts_with(b"balancer ") => {
                                control_balancer(&state, &command[..n])
                            }
                            Ok(Ok(n)) if &command[..n] == b"reload\n" => {
                                let mut guard = retired.lock().await;
                                let ok = reload(&state, &path, &mut guard).await.is_ok();
                                serde_json::to_vec(&serde_json::json!({ "reloaded": ok, "generation": state.generation().id }))
                                    .unwrap_or_else(|_| b"{\"error\":\"encode failed\"}".to_vec())
                            }
                            Ok(Ok(n)) if &command[..n] == b"reopen-logs\n" => {
                                let mut guard = retired.lock().await;
                                match reopen_logs(&state, &mut guard).await {
                                    Ok(files) => serde_json::to_vec(&serde_json::json!({ "reopened": true, "files": files }))
                                        .unwrap_or_else(|_| b"{\"error\":\"encode failed\"}".to_vec()),
                                    Err(_) => serde_json::to_vec(&serde_json::json!({ "reopened": false, "files": 0 }))
                                        .unwrap_or_else(|_| b"{\"error\":\"encode failed\"}".to_vec()),
                                }
                            }
                            _ => b"{\"error\":\"invalid command\"}".to_vec(),
                        };
                        let _ = tokio::time::timeout(Duration::from_secs(2), socket.write_all(&response)).await;
                    });
                }
            }
            ended = listeners.join_next(), if !listeners.is_empty() => {
                if ended.is_some() { state.stop.cancel(); return Err(failure("listener task ended unexpectedly")); }
            }
        }
    }
    control_tasks.abort_all();
    while control_tasks.join_next().await.is_some() {}
    state.stop.cancel();
    tracing::info!(target: "zubio", event = "draining");
    state.log_global_error(file_log::ErrorLevel::Notice, "draining");
    let drain = async { while listeners.join_next().await.is_some() {} };
    if tokio::time::timeout(seconds(limits.shutdown_timeout_seconds), drain)
        .await
        .is_err()
    {
        listeners.abort_all();
    }
    // Workers share the cancellation instant, so their bounded drains run in
    // parallel. Join them before shutting down the shared IO/blocking runtime.
    drop(workers);
    state.file_logs.shutdown().await;
    if state.worker_failed.load(Ordering::Acquire) {
        return Err(failure("frontend worker terminated unexpectedly"));
    }
    Ok(())
}

#[cold]
fn control_balancer(state: &State, raw: &[u8]) -> Vec<u8> {
    let Ok(line) = std::str::from_utf8(raw) else {
        return b"{\"updated\":false,\"error\":\"invalid utf8\"}".to_vec();
    };
    let parts: Vec<&str> = line.trim_end_matches('\n').split(' ').collect();
    if !(4..=5).contains(&parts.len()) || parts[0] != "balancer" {
        return b"{\"updated\":false,\"error\":\"invalid balancer command\"}".to_vec();
    }
    let group_name = parts[1];
    let target = parts[2];
    let enabled = match parts[3] {
        "enable" => true,
        "disable" => false,
        _ => return b"{\"updated\":false,\"error\":\"state must be enable or disable\"}".to_vec(),
    };
    let weight = match parts.get(4) {
        Some(raw_w) => match raw_w.parse::<u16>() {
            Ok(w) if (1..=1000).contains(&w) && w.to_string() == *raw_w => Some(w),
            _ => return b"{\"updated\":false,\"error\":\"weight must be 1..1000\"}".to_vec(),
        },
        None => None,
    };
    let generation = state.generation();
    let Some(group) = generation.named_balancers.get(group_name) else {
        return b"{\"updated\":false,\"error\":\"unknown balancer\"}".to_vec();
    };
    match group.administer_by_target(target, enabled, weight) {
        Ok(snapshot) => serde_json::to_vec(&serde_json::json!({
            "updated": true,
            "generation": generation.id,
            "group": group_name,
            "member": snapshot,
        }))
        .unwrap_or_else(|_| b"{\"updated\":false,\"error\":\"encode failed\"}".to_vec()),
        Err(_) => b"{\"updated\":false,\"error\":\"invalid member or weight\"}".to_vec(),
    }
}

fn live_generation_ids(retired: &[std::sync::Weak<Generation>], current_id: u64) -> Vec<u64> {
    let mut ids = Vec::with_capacity(retired.len() + 1);
    ids.push(current_id);
    for weak in retired {
        if let Some(generation) = weak.upgrade() {
            ids.push(generation.id);
        }
    }
    ids
}

#[cold]
async fn reopen_logs(
    state: &Arc<State>,
    retired: &mut Vec<std::sync::Weak<Generation>>,
) -> io::Result<usize> {
    retired.retain(|generation| generation.strong_count() > 0);
    let current = state.generation();
    let paths = current.file_logs.paths().to_vec();
    let count = paths.len();
    let retain_ids = live_generation_ids(retired, current.id);
    if count == 0 {
        state
            .file_logs
            .reopen(current.id, Vec::new(), retain_ids)
            .await?;
        tracing::info!(target: "zubio", event = "logs_reopened", files = 0usize);
        return Ok(0);
    }
    let permit = state
        .blocking
        .clone()
        .try_acquire_owned()
        .map_err(|_| failure("blocking work budget exhausted"))?;
    let reopened = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        file_log::reopen_paths(&paths)
    })
    .await
    .map_err(|_| failure("log reopen task failed"))?;
    let files = match reopened {
        Ok(files) => files,
        Err(error) => {
            tracing::error!(
                target: "zubio",
                event = "logs_reopen_error",
                os_error = error.raw_os_error()
            );
            state.log_global_error(
                file_log::ErrorLevel::Error,
                &format!("logs_reopen_error os_error={:?}", error.raw_os_error()),
            );
            return Err(error);
        }
    };
    state
        .file_logs
        .reopen(current.id, files, retain_ids)
        .await?;
    tracing::info!(target: "zubio", event = "logs_reopened", files = count);
    state.log_global_error(
        file_log::ErrorLevel::Notice,
        &format!("logs_reopened files={count}"),
    );
    Ok(count)
}

#[cold]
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
    let sessions = current.tls_sessions.clone();
    let (candidate, candidate_log_files) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Generation::prepare_with_logs(&path, id, Some(sessions))
    })
    .await
    .map_err(|_| failure("candidate preparation failed"))??;
    let candidate = Arc::new(candidate);
    if current.config.limits() != candidate.config.limits()
        || !current.config.same_site_budgets(&candidate.config)
        || current.config.runtime() != candidate.config.runtime()
        || !current.config.listeners().eq(candidate.config.listeners())
    {
        return Err(failure("listener/runtime/limit changes require restart"));
    }
    let retain_ids = live_generation_ids(retired, current.id);
    state
        .file_logs
        .activate(candidate.id, candidate_log_files, retain_ids)
        .await?;
    for (name, group) in &candidate.named_balancers {
        if let Some(previous) = current.named_balancers.get(name) {
            group.carry_over_from(previous);
        }
    }
    candidate.start_health(state);
    let new_id = candidate.id;
    let has_maintenance =
        !candidate.decay_pools.is_empty() || !candidate.reusable_raw_pools.is_empty();
    *state.generation.write().unwrap_or_else(|p| p.into_inner()) = candidate;
    state
        .has_pool_maintenance
        .store(has_maintenance, Ordering::Release);
    state.generation_id.0.store(new_id, Ordering::Release);
    current.retired.cancel();
    retired.push(Arc::downgrade(&current));
    tracing::info!(target: "zubio", event = "reloaded", generation = id);
    state.log_global_error(
        file_log::ErrorLevel::Notice,
        &format!("reloaded generation={id}"),
    );
    Ok(())
}

async fn accept(
    listener: TcpListener,
    options: Listener,
    index: usize,
    state: Arc<State>,
    dispatcher: Arc<workers::Dispatcher>,
) {
    let mut backoff = acceptance::Backoff::new(state.stats.0.listeners_under_pressure.clone());
    let fixed_local = (!options.address.ip().is_unspecified())
        .then(|| listener.local_addr().ok())
        .flatten();
    loop {
        tokio::select! {
            biased;
            _ = state.stop.cancelled() => break,
            accepted = async { backoff.wait().await; listener.accept().await } => {
                let (socket, remote) = match accepted {
                    Ok(accepted) => {
                        let failures = backoff.recovered();
                        if failures != 0 {
                            tracing::info!(target: "zubio", event = "listener_accept_recovered", listener = options.name, failures);
                            state.log_global_error(
                                file_log::ErrorLevel::Notice,
                                &format!("listener_accept_recovered listener={} failures={failures}", options.name),
                            );
                        }
                        accepted
                    }
                    Err(error) => {
                        state.stats.0.accept_errors.fetch_add(1, Ordering::Relaxed);
                        let class = acceptance::classify(&error);
                        if class == acceptance::Failure::Resource { state.stats.0.accept_resource_errors.fetch_add(1, Ordering::Relaxed); }
                        if backoff.failed(class) || class == acceptance::Failure::Fatal {
                            tracing::error!(target: "zubio", event = "listener_accept_error", listener = options.name, class = ?class, os_error = error.raw_os_error());
                            state.log_global_error(
                                file_log::ErrorLevel::Error,
                                &format!(
                                    "listener_accept_error listener={} class={class:?} os_error={:?}",
                                    options.name,
                                    error.raw_os_error()
                                ),
                            );
                        }
                        if class == acceptance::Failure::Fatal { state.stop.cancel(); break; }
                        continue;
                    }
                };
                let accepted_at = tokio::time::Instant::now();
                let peer = match remote.ip() { IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), ip => ip };
                let local = match fixed_local {
                    Some(local) => local,
                    None => match socket.local_addr() {
                        Ok(local) => local,
                        Err(_) => { state.stats.0.rejected.fetch_add(1, Ordering::Relaxed); continue; }
                    },
                };
                let endpoints = SocketIdentity {peer: std::net::SocketAddr::new(peer,remote.port()),local,listener:index};
                let lease = match state.connection(peer) {
                    Ok(lease) => lease,
                    Err(_) => {
                        tcp::abort_close(&socket);
                        state.stats.0.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };
                let handoff = workers::Socket { socket, endpoints, listener: index, generation: state.generation(), lease, accepted_at };
                if dispatcher.dispatch(handoff) {
                    state.stats.0.accepted.fetch_add(1, Ordering::Relaxed);
                } else {
                    state.stats.0.handoff_rejected.fetch_add(1, Ordering::Relaxed);
                    state.stats.0.rejected.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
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
