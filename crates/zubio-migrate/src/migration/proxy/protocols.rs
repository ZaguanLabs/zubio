//! Bounded protocol-list replacement, inheritance and source module evidence.
mod tls_projection;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::migration) enum Contract {
    Strict,
    TlsProjection,
}
use super::{Issue, args, issue, name, parent_name, rule};
use crate::{
    config::HttpProtocols,
    discovery::{Report, Rule, SourceKind},
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Plan {
    protocol: HttpProtocols,
    pub rules: BTreeSet<usize>,
}

impl Plan {
    pub fn value(&self) -> &'static str {
        match self.protocol {
            HttpProtocols::Http1 => "http1",
            HttpProtocols::Http2Http1 => "http2_http1",
        }
    }
}

fn protocols(source: &Report, r: &Rule, contract: Contract) -> Option<HttpProtocols> {
    match args(source, r.id) {
        [h1] if h1 == "http/1.1" => Some(HttpProtocols::Http1),
        [h2, h1] if h2 == "h2" && h1 == "http/1.1" => Some(HttpProtocols::Http2Http1),
        [h2, h2c, h1]
            if contract == Contract::TlsProjection
                && h2 == "h2"
                && h2c == "h2c"
                && h1 == "http/1.1" =>
        {
            Some(HttpProtocols::Http2Http1)
        }
        _ => None,
    }
}

pub(in crate::migration) fn supports(source: &Report, r: &Rule, contract: Contract) -> bool {
    source.source_kind == SourceKind::Apache
        && !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        && match name(source, r).as_str() {
            "protocols" => protocols(source, r, contract).is_some(),
            "h2direct" if contract == Contract::TlsProjection => {
                matches!(args(source, r.id), [v] if v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("off"))
            }
            "protocolshonororder" => {
                matches!(args(source, r.id), [v] if v.eq_ignore_ascii_case("on"))
            }
            _ => false,
        }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    tls: bool,
    contract: Contract,
) -> Result<Plan, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if contract == Contract::TlsProjection && tls {
        tls_projection::prove(source, scope)?;
    }
    let mut declarations = BTreeMap::new();
    let mut rules = BTreeSet::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)).filter(|r| {
        matches!(
            name(source, r).as_str(),
            "protocols" | "protocolshonororder"
        ) || contract == Contract::TlsProjection && name(source, r) == "h2direct"
    }) {
        if !supports(source, r, contract) || !(r.parent.is_none() || r.parent == Some(scope)) {
            return Err(fail(
                "E_HTTP_PROTOCOL_SCOPE",
                "protocol conversion requires literal global/vhost HTTP/1.1 or h2/http/1.1 with server ordering; unknown, conditional, scoped, client-order and cleartext HTTP/2 declarations remain unsupported",
            ));
        }
        if !tls && (name(source, r) == "h2direct" || args(source, r.id).iter().any(|v| v == "h2c"))
        {
            return Err(fail(
                "E_HTTP_PROTOCOL_TRANSPORT",
                "TLS projection cannot discard cleartext HTTP/2 or direct-mode declarations on a plaintext site",
            ));
        }
        if let Some(previous) = declarations.insert((name(source, r), r.parent), r)
            && (contract != Contract::TlsProjection
                || name(source, r) != "protocols"
                || protocols(source, previous, contract) != protocols(source, r, contract))
        {
            return Err(fail(
                "E_HTTP_PROTOCOL_DUPLICATE",
                if contract == Contract::Strict {
                    "repeated protocol or ordering declarations at one scope require separate qualification"
                } else {
                    "repeated protocol or ordering declarations require the same proven TLS projection; other repetitions remain blocking"
                },
            ));
        }
        rules.insert(r.id);
    }
    let selected = declarations
        .get(&("protocols".to_owned(), Some(scope)))
        .or_else(|| declarations.get(&("protocols".to_owned(), None)));
    // Apache's absent Protocols default is HTTP/1.1, even on TLS listeners.
    // A vhost's list replaces the main-server list rather than extending it.
    let protocol = selected
        .and_then(|r| protocols(source, r, contract))
        .unwrap_or(HttpProtocols::Http1);
    if protocol == HttpProtocols::Http2Http1 {
        if !tls {
            return Err(fail(
                "E_HTTP_PROTOCOL_TRANSPORT",
                "dual HTTP/2 conversion requires enabled source TLS; native plaintext supports only HTTP/1",
            ));
        }
        if source.module_resolution.is_none() || !source.observed_modules.contains("http2_module") {
            return Err(fail(
                "E_HTTP_PROTOCOL_MODULE",
                "HTTP/2 conversion requires source-bound observations of the loaded http2_module; a protocol name or LoadModule text alone is insufficient",
            ));
        }
        if !source.observed_modules.contains("mpm_event_module")
            || source
                .observed_modules
                .iter()
                .any(|m| m.starts_with("mpm_") && m != "mpm_event_module")
        {
            return Err(fail(
                "E_HTTP_PROTOCOL_MPM",
                "dual protocol conversion is qualified only with observed mpm_event_module and no conflicting MPM; other source process models require separate wire qualification",
            ));
        }
    }
    Ok(Plan { protocol, rules })
}
