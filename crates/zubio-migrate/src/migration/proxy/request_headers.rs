//! Complete literal forwarding identity; never replay arbitrary header edits.
use super::{Issue, args, issue, name, parent_name, rule, scalar, value};
use crate::discovery::{Report, Rule, SourceKind};
use std::collections::BTreeSet;
mod client_ip_header;
pub(super) use client_ip_header::POLICY as CLIENT_IP_POLICY;
pub(super) use client_ip_header::operand as client_ip_operand;

pub(super) const FIXED_HOST_POLICY: &str = "zubio_proxy_fixed_host_v1";
pub(super) const DERIVED_POLICY: &str = "zubio_proxy_derived_identity_v1";
pub(super) const IDENTITY_V2_POLICY: &str = "zubio_proxy_identity_v2";
pub(super) const XFF_POLICY: &str = "zubio_proxy_xff_v1";
pub(super) const DOCS_IDENTITY_POLICY: &str = "zubio_proxy_docs_identity_v1";

pub(super) struct Plan {
    pub proto_rules: BTreeSet<usize>,
    pub port_rules: BTreeSet<usize>,
    pub host_rules: BTreeSet<usize>,
    pub forwarded_host_rules: BTreeSet<usize>,
    pub fixed_host: Option<String>,
    pub derived_rules: BTreeSet<usize>,
    pub client_ip_header: Option<String>,
    pub strip_request_headers: Vec<String>,
}

pub(super) fn unset_header_name(source: &Report, r: &Rule) -> Option<String> {
    if source.source_kind != SourceKind::Apache
        || r.block
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        || name(source, r) != "requestheader"
        || !(r.parent.is_none()
            || matches!(
                parent_name(source, r).as_deref(),
                Some("virtualhost" | "location")
            ))
    {
        return None;
    }
    let [action, header] = args(source, r.id) else {
        return None;
    };
    if !action.eq_ignore_ascii_case("unset") {
        return None;
    }
    let header = header
        .strip_suffix(':')
        .unwrap_or(header)
        .to_ascii_lowercase();
    if header.is_empty()
        || header.len() > 64
        || matches!(
            header.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "upgrade" | "te"
        )
        || header.parse::<http::header::HeaderName>().is_err()
    {
        return None;
    }
    Some(header)
}

pub(super) fn xff_or_docs_rule(source: &Report, r: &Rule) -> bool {
    if unset_header_name(source, r).is_some()
        || matches!(derived_field(source, r), Some(DerivedField::Client))
    {
        return true;
    }
    if source.source_kind != SourceKind::Apache
        || r.block
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
        || parent_name(source, r).as_deref() != Some("virtualhost")
    {
        return false;
    }
    match (name(source, r).as_str(), args(source, r.id)) {
        ("requestheader", [action, header, val]) if action.eq_ignore_ascii_case("setifempty") => {
            let header = header.strip_suffix(':').unwrap_or(header);
            (header.eq_ignore_ascii_case("x-forwarded-proto") && val == "https")
                || (header.eq_ignore_ascii_case("x-forwarded-host") && val == "%{THE_HOST}e")
        }
        ("setenvif", [attr, pat, val]) => attr == "Host" && pat == "^(.*)$" && val == "THE_HOST=$1",
        _ => false,
    }
}

pub(super) enum DerivedField {
    Client,
    RequestHost,
}

pub(super) fn derived_field(source: &Report, r: &Rule) -> Option<DerivedField> {
    if source.source_kind != SourceKind::Apache
        || r.block
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
        || name(source, r) != "requestheader"
        || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
    {
        return None;
    }
    let [action, header, value] = args(source, r.id) else {
        return None;
    };
    if !action.eq_ignore_ascii_case("set") {
        return None;
    }
    let header = header.strip_suffix(':').unwrap_or(header);
    if header.eq_ignore_ascii_case("x-forwarded-for") && value == "expr=%{REMOTE_ADDR}" {
        Some(DerivedField::Client)
    } else if header.eq_ignore_ascii_case("x-forwarded-host") && value == "%{HTTP_HOST}s" {
        Some(DerivedField::RequestHost)
    } else {
        None
    }
}

fn field(source: &Report, r: &Rule) -> Option<&'static str> {
    let [action, header, value] = args(source, r.id) else {
        return None;
    };
    if !action.eq_ignore_ascii_case("set") {
        return None;
    }
    let header = header.strip_suffix(':').unwrap_or(header);
    if header.eq_ignore_ascii_case("x-forwarded-proto")
        && matches!(value.as_str(), "http" | "https")
    {
        return Some("proto");
    }
    if header.eq_ignore_ascii_case("x-forwarded-port")
        && value
            .parse::<u16>()
            .ok()
            .is_some_and(|port| port != 0 && port.to_string() == *value)
    {
        return Some("port");
    }
    if value.len() <= 255 && crate::config::valid_authority(value) {
        if header.eq_ignore_ascii_case("host") {
            return Some("host");
        }
        if header.eq_ignore_ascii_case("x-forwarded-host") {
            return Some("forwarded_host");
        }
    }
    None
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    source.source_kind == SourceKind::Apache
        && !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && name(source, r) == "requestheader"
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        && field(source, r).is_some()
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
    origin: &http::Uri,
    root_proxy: bool,
) -> Result<Option<Plan>, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let declarations = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "requestheader")
        .collect::<Vec<_>>();
    let Some(policy) = policy else {
        return if declarations.is_empty() {
            Ok(None)
        } else {
            Err(fail(
                "E_REQUEST_HEADER_CONTRACT",
                "source request-header edits require an explicit qualified native contract",
            ))
        };
    };
    if policy == CLIENT_IP_POLICY {
        return client_ip_header::plan(source, scope, &declarations, origin, root_proxy).map(Some);
    }
    if policy == XFF_POLICY {
        if source.source_kind != SourceKind::Apache || !root_proxy || declarations.is_empty() {
            return Err(fail(
                "E_REQUEST_HEADER_CONTRACT",
                "zubio_proxy_xff_v1 requires an Apache proxy site with X-Forwarded-For REMOTE_ADDR and optional RequestHeader unset directives",
            ));
        }
        let mut derived_rules = BTreeSet::new();
        let mut strip_set = BTreeSet::new();
        let mut xff_seen = false;
        for r in &declarations {
            if r.parent != Some(scope) {
                return Err(fail(
                    "E_REQUEST_HEADER_SCOPE",
                    "zubio_proxy_xff_v1 requires vhost-local RequestHeader directives",
                ));
            }
            if matches!(derived_field(source, r), Some(DerivedField::Client)) {
                xff_seen = true;
                derived_rules.insert(r.id);
            } else if let Some(header) = unset_header_name(source, r) {
                strip_set.insert(header);
                derived_rules.insert(r.id);
            } else {
                return Err(fail(
                    "E_REQUEST_HEADER_SCOPE",
                    "zubio_proxy_xff_v1 permits only RequestHeader set X-Forwarded-For expr=%{REMOTE_ADDR} and literal RequestHeader unset <header>",
                ));
            }
        }
        if !xff_seen || strip_set.len() > 16 {
            return Err(fail(
                "E_REQUEST_HEADER_SCOPE",
                "zubio_proxy_xff_v1 requires RequestHeader set X-Forwarded-For expr=%{REMOTE_ADDR} and at most 16 stripped headers",
            ));
        }
        return Ok(Some(Plan {
            proto_rules: BTreeSet::new(),
            port_rules: BTreeSet::new(),
            host_rules: BTreeSet::new(),
            forwarded_host_rules: BTreeSet::new(),
            fixed_host: None,
            derived_rules,
            client_ip_header: None,
            strip_request_headers: strip_set.into_iter().collect(),
        }));
    }
    if policy == DOCS_IDENTITY_POLICY {
        let fail_docs = || {
            fail(
                "E_REQUEST_HEADER_IDENTITY",
                "zubio_proxy_docs_identity_v1 requires SetEnvIf Host \"^(.*)$\" THE_HOST=$1, RequestHeader setifempty X-Forwarded-Proto https, RequestHeader setifempty X-Forwarded-Host %{THE_HOST}e, ProxyAddHeaders Off, ProxyPreserveHost On and SSLEngine On on an HTTPS proxy",
            )
        };
        if source.source_kind != SourceKind::Apache
            || !root_proxy
            || origin.scheme_str() != Some("https")
        {
            return Err(fail_docs());
        }
        let mut derived_rules = BTreeSet::new();
        let mut proto_seen = false;
        let mut host_seen = false;
        for r in &declarations {
            if r.parent != Some(scope) || r.block {
                return Err(fail_docs());
            }
            match args(source, r.id) {
                [action, header, val] if action.eq_ignore_ascii_case("setifempty") => {
                    let header = header.strip_suffix(':').unwrap_or(header);
                    if header.eq_ignore_ascii_case("x-forwarded-proto") && val == "https" {
                        proto_seen = true;
                        derived_rules.insert(r.id);
                    } else if header.eq_ignore_ascii_case("x-forwarded-host")
                        && val == "%{THE_HOST}e"
                    {
                        host_seen = true;
                        derived_rules.insert(r.id);
                    } else {
                        return Err(fail_docs());
                    }
                }
                _ => return Err(fail_docs()),
            }
        }
        let setenvifs: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| name(source, r) == "setenvif")
            .collect();
        let [host_env] = setenvifs.as_slice() else {
            return Err(fail_docs());
        };
        if host_env.block
            || host_env.parent != Some(scope)
            || !matches!(host_env.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
            || args(source, host_env.id) != ["Host", "^(.*)$", "THE_HOST=$1"]
        {
            return Err(fail_docs());
        }
        derived_rules.insert(host_env.id);
        for (key, expected) in [
            ("proxypreservehost", "on"),
            ("sslengine", "on"),
            ("proxyaddheaders", "off"),
        ] {
            if value(
                source,
                scalar(source, scope, ids, key, &[None, Some(scope)])?,
            )
            .is_none_or(|v| !v.eq_ignore_ascii_case(expected))
            {
                return Err(fail_docs());
            }
        }
        for r in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| name(source, r) == "proxyaddheaders")
        {
            if r.block
                || !(r.parent.is_none() || r.parent == Some(scope))
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || !matches!(args(source, r.id), [v] if v.eq_ignore_ascii_case("On") || v.eq_ignore_ascii_case("Off"))
            {
                return Err(fail_docs());
            }
            derived_rules.insert(r.id);
        }
        if !proto_seen || !host_seen {
            return Err(fail_docs());
        }
        return Ok(Some(Plan {
            proto_rules: BTreeSet::new(),
            port_rules: BTreeSet::new(),
            host_rules: BTreeSet::new(),
            forwarded_host_rules: BTreeSet::new(),
            fixed_host: None,
            derived_rules,
            client_ip_header: None,
            strip_request_headers: Vec::new(),
        }));
    }
    let fixed_host_policy = policy == FIXED_HOST_POLICY;
    let derived_policy = policy == DERIVED_POLICY;
    let identity_v2 = policy == IDENTITY_V2_POLICY;
    if !(policy == "zubio_proxy_identity_v1" || identity_v2 || fixed_host_policy || derived_policy)
        || source.source_kind != SourceKind::Apache
        || !root_proxy
    {
        return Err(fail(
            "E_REQUEST_HEADER_CONTRACT",
            "proxy identity conversion requires an explicit Apache identity contract and one qualified fixed root HTTP proxy without mixed file/PHP/upgrade/redirect phases",
        ));
    }
    if declarations.is_empty()
        || derived_policy && declarations.len() > 128
        || declarations.iter().any(|r| {
            if derived_policy {
                derived_field(source, r).is_none()
                    && !(supports(source, r) && matches!(field(source, r), Some("proto" | "port")))
            } else {
                !supports(source, r)
                    || !fixed_host_policy
                        && matches!(field(source, r), Some("host" | "forwarded_host"))
            }
        })
    {
        return Err(fail(
            "E_REQUEST_HEADER_SCOPE",
            "require complete literal server/vhost sets for the selected identity contract; arbitrary, early, conditional, expression, URL and filesystem edits stay blocked",
        ));
    }
    let mut result = Plan {
        proto_rules: BTreeSet::new(),
        port_rules: BTreeSet::new(),
        host_rules: BTreeSet::new(),
        forwarded_host_rules: BTreeSet::new(),
        fixed_host: None,
        derived_rules: BTreeSet::new(),
        client_ip_header: None,
        strip_request_headers: Vec::new(),
    };
    let mut proto = None;
    let mut port = None;
    let mut host = None;
    let mut forwarded_host = None;
    let mut client = false;
    let mut request_host = false;
    for level in [None, Some(scope)] {
        let mut local = declarations
            .iter()
            .copied()
            .filter(|r| r.parent == level)
            .collect::<Vec<_>>();
        local.sort_by_key(|r| r.id);
        for r in local {
            if derived_policy && let Some(kind) = derived_field(source, r) {
                result.derived_rules.insert(r.id);
                match kind {
                    DerivedField::Client => client = true,
                    DerivedField::RequestHost => request_host = true,
                }
                continue;
            }
            match field(source, r) {
                Some("proto") => {
                    result.proto_rules.insert(r.id);
                    proto = Some(args(source, r.id)[2].as_str());
                }
                Some("port") => {
                    result.port_rules.insert(r.id);
                    port = Some(args(source, r.id)[2].as_str());
                }
                Some("host") => {
                    result.host_rules.insert(r.id);
                    host = Some(args(source, r.id)[2].as_str());
                }
                Some("forwarded_host") => {
                    result.forwarded_host_rules.insert(r.id);
                    forwarded_host = Some(args(source, r.id)[2].as_str());
                }
                _ => {
                    return Err(fail(
                        "E_REQUEST_HEADER_SCOPE",
                        "source request-header field lost its qualified binding",
                    ));
                }
            }
        }
    }
    let scheme = origin.scheme_str().ok_or_else(|| {
        fail(
            "E_REQUEST_HEADER_IDENTITY",
            "require a qualified public origin",
        )
    })?;
    let expected_port = origin
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 })
        .to_string();
    if proto.is_some_and(|value| value != scheme)
        || port.is_some_and(|value| value != expected_port)
    {
        return Err(fail(
            "E_REQUEST_HEADER_IDENTITY",
            "effective literal forwarding identity must agree with the qualified public transport/origin; client data or source spoofing is not reproduced",
        ));
    }
    if fixed_host_policy {
        let preserve = value(
            source,
            scalar(
                source,
                scope,
                ids,
                "proxypreservehost",
                &[None, Some(scope)],
            )?,
        );
        if host.is_none()
            || forwarded_host.is_none()
            || forwarded_host != origin.authority().map(http::uri::Authority::as_str)
            || preserve.is_none_or(|v| !v.eq_ignore_ascii_case("on"))
        {
            return Err(fail(
                "E_REQUEST_HEADER_IDENTITY",
                "fixed Host conversion requires an effective literal Host, X-Forwarded-Host exactly matching public origin, and ProxyPreserveHost On; forwarding lists and client hop nominations are replaced by native trusted reconstruction",
            ));
        }
        result.fixed_host = host.map(str::to_owned);
    }
    if derived_policy {
        let fail_scope = || {
            fail(
                "E_REQUEST_HEADER_IDENTITY",
                "derived identity requires explicit client-IP and request-Host templates, HTTPS scheme metadata, effective ProxyPreserveHost On, SSLEngine On and explicit ProxyAddHeaders Off; other expressions and forwarding modes remain unsupported",
            )
        };
        if !client || !request_host || scheme != "https" || proto != Some("https") {
            return Err(fail_scope());
        }
        for (key, expected) in [
            ("proxypreservehost", "on"),
            ("sslengine", "on"),
            ("proxyaddheaders", "off"),
        ] {
            if value(
                source,
                scalar(source, scope, ids, key, &[None, Some(scope)])?,
            )
            .is_none_or(|v| !v.eq_ignore_ascii_case(expected))
            {
                return Err(fail_scope());
            }
        }
        for r in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| name(source, r) == "proxyaddheaders")
        {
            if r.block
                || !(r.parent.is_none() || r.parent == Some(scope))
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || !matches!(args(source,r.id),[v] if v.eq_ignore_ascii_case("On")||v.eq_ignore_ascii_case("Off"))
            {
                return Err(fail_scope());
            }
            result.derived_rules.insert(r.id);
        }
    }
    Ok(Some(result))
}
