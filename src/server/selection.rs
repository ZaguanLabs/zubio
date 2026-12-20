//! Native listener and route lookup for synthetic, unauthenticated requests.
//! No file opens, TLS key loading, sockets or generation preparation.
use std::net::{IpAddr, SocketAddr};

use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, Version, header};

use crate::{
    config::{Handler, ProxyAuthority, Route, Site, ValidatedConfig},
    routing::{self, RouteIndex},
};

pub struct Table<'a> {
    config: &'a ValidatedConfig,
    names: super::names::Names,
    routes: Vec<RouteIndex>,
}

pub struct Selection<'a> {
    pub site: &'a Site,
    pub route: Option<&'a Route>,
    pub agent: bool,
    pub private: bool,
    pub path: String,
    pub denial: Option<Denial>,
}

#[derive(Clone, Copy)]
pub struct Denial {
    pub status: u16,
    pub reason: &'static str,
}

impl Table<'_> {
    pub fn new(config: &ValidatedConfig) -> Table<'_> {
        let mut names = super::names::Names::default();
        let mut routes = Vec::new();
        for (index, site) in config.sites().enumerate() {
            let mut mask = 0;
            for (i, listener) in config.listeners().enumerate() {
                if site.listens_on(&listener.name) {
                    mask |= 1u32.checked_shl(i as u32).unwrap_or_default();
                }
            }
            for name in &site.names {
                names.insert(name, index, mask);
            }
            routes.push(RouteIndex::build(site));
        }
        Table {
            config,
            names,
            routes,
        }
    }

    /// Assume an origin-form request with only Host, matching SNI on TLS and
    /// the specified physical peer. Files and runtime state remain unresolved.
    pub fn select(
        &self,
        listener: &str,
        host: &str,
        method: &str,
        path: &str,
        peer: IpAddr,
    ) -> Result<Selection<'_>, Denial> {
        let reject = |status: StatusCode, reason| Denial {
            status: status.as_u16(),
            reason,
        };
        let (index, listener) = self
            .config
            .listeners()
            .enumerate()
            .find(|(_, value)| value.name == listener)
            .ok_or_else(|| reject(StatusCode::NOT_FOUND, "listener missing"))?;
        let limits = self.config.limits();
        if path.len() > limits.request_target_bytes as usize {
            return Err(reject(StatusCode::URI_TOO_LONG, "target length"));
        }
        if !path.starts_with('/') || path.contains('#') {
            return Err(reject(
                StatusCode::BAD_REQUEST,
                "expected origin-form target",
            ));
        }
        let uri = path
            .parse::<Uri>()
            .map_err(|_| reject(StatusCode::BAD_REQUEST, "request target"))?;
        let method = Method::from_bytes(method.as_bytes())
            .map_err(|_| reject(StatusCode::BAD_REQUEST, "method"))?;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            HeaderValue::from_str(host).map_err(|_| reject(StatusCode::BAD_REQUEST, "host"))?,
        );
        let host = routing::hostname_cow(&headers, &uri, Version::HTTP_11)
            .map_err(|s| reject(s, "authority"))?;
        let owner = if listener.https {
            self.names.find_normalized_tls(&host, index)
        } else {
            self.names.find_normalized(&host, index)
        }
        .ok_or_else(|| reject(StatusCode::NOT_FOUND, "no site on listener"))?;
        let site = self
            .config
            .sites()
            .nth(owner)
            .ok_or_else(|| reject(StatusCode::NOT_FOUND, "site missing"))?;
        if !listener.https && site.requires_tls() {
            return Err(reject(StatusCode::MISDIRECTED_REQUEST, "TLS required"));
        }
        let client = crate::client_ip::resolve_detailed(site.client_ip.as_ref(), peer, &headers)
            .map_err(|s| reject(s, "client IP policy"))?;
        if !client.permits(&site.access) {
            return Err(reject(StatusCode::FORBIDDEN, "site access"));
        }
        if method == Method::CONNECT || method.as_str().eq_ignore_ascii_case("TRACE") {
            return Err(reject(StatusCode::METHOD_NOT_ALLOWED, "disabled method"));
        }
        let mut target =
            routing::target_with_encoded_slashes(uri.path(), site.preserve_encoded_slashes)
                .map_err(|s| reject(s, "path normalization"))?;
        if site.merge_slashes {
            target.merge_slashes();
        }
        let guarded = routing::check_and_guarded_url(
            &site.url_access,
            &target,
            client.effective_ip(),
            client.forwarded_untrusted_private,
            SocketAddr::new(peer, 0),
            listener.address,
        )
        .map_err(|s| reject(s, "URL access"))?;
        let query = super::query_guard_status(&site.query_guards, &target, uri.query());
        if let Some(status) = query
            && site.basic_auth.is_none()
        {
            return Err(reject(status, "query guard"));
        }
        let route = self.routes[owner]
            .select_target(site, &target, &host, method.as_str())
            .map_err(|s| reject(s, "ambiguous route"))?
            .map(|(_, r)| r);
        let agent = site.agent_policy.is_some()
            && crate::agent::path(&target.route_path)
            && target.same_paths();
        let handler = route.map(|r| &r.handler);
        let private = guarded
            || site.basic_auth.is_some()
            || site.access.allow.is_some()
            || !site.access.deny.is_empty()
            || route.is_some_and(|r| r.access.allow.is_some() || !r.access.deny.is_empty());
        let denial = if site.basic_auth.is_some() {
            Some(reject(StatusCode::UNAUTHORIZED, "authentication required"))
        } else if !agent
            && !matches!(
                handler,
                Some(Handler::ApacheFallback { .. } | Handler::Tarpit { .. })
            )
            && routing::protected(target.file_path(), &site.well_known)
        {
            Some(reject(StatusCode::FORBIDDEN, "protected path"))
        } else if !agent && route.is_none() {
            Some(reject(StatusCode::NOT_FOUND, "no route"))
        } else if route.is_some_and(|r| !client.permits(&r.access)) {
            Some(reject(StatusCode::FORBIDDEN, "route access"))
        } else if matches!(handler, Some(Handler::Deny)) {
            Some(reject(StatusCode::FORBIDDEN, "deny route"))
        } else if (agent || matches!(handler, Some(Handler::Static { .. })))
            && !matches!(method, Method::GET | Method::HEAD)
            && site.read_only.is_none()
        {
            Some(reject(StatusCode::METHOD_NOT_ALLOWED, "method"))
        } else {
            None
        };
        if !agent
            && (denial.is_none() || site.basic_auth.is_some())
            && matches!(
                handler,
                Some(
                    Handler::ApacheFallback { .. }
                        | Handler::Proxy {
                            authority_policy: ProxyAuthority::ValidatedRequest,
                            ..
                        }
                        | Handler::Fastcgi {
                            authority_policy: ProxyAuthority::ValidatedRequest,
                            ..
                        }
                )
            )
        {
            routing::validated_request_authority(
                &headers,
                &uri,
                Version::HTTP_11,
                &site.public_origin,
            )
            .map_err(|s| reject(s, "origin port"))?;
        }
        Ok(Selection {
            site,
            route,
            agent,
            private,
            denial,
            path: routing::collapse_slashes(target.file_path()).into_owned(),
        })
    }
}
