//! One explicit unset/set REMOTE_ADDR pair; no general header expression engine.
use super::{Issue, Plan, args, field, issue, name, parent_name, supports};
use crate::{
    config,
    discovery::{Report, Rule, SourceKind},
};
use std::collections::BTreeSet;
pub(crate) const POLICY: &str = "zubio_proxy_client_ip_header_v1";

pub(crate) fn operand(source: &Report, r: &Rule) -> Option<(bool, String)> {
    if source.source_kind != SourceKind::Apache
        || r.block
        || name(source, r) != "requestheader"
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
        || parent_name(source, r).as_deref() != Some("virtualhost")
    {
        return None;
    }
    let a = args(source, r.id);
    let header = a
        .get(1)?
        .strip_suffix(':')
        .unwrap_or(&a[1])
        .to_ascii_lowercase();
    if !config::valid_proxy_client_ip_header(&header) {
        return None;
    }
    match a {
        [action, _] if action.eq_ignore_ascii_case("unset") => Some((false, header)),
        [action, _, value]
            if action.eq_ignore_ascii_case("set") && value == "expr=%{REMOTE_ADDR}" =>
        {
            Some((true, header))
        }
        _ => None,
    }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    declarations: &[&Rule],
    origin: &http::Uri,
    root_proxy: bool,
) -> Result<Plan, Issue> {
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_REQUEST_HEADER_SCOPE",
            "client-IP header conversion requires one ordered vhost-local unset/set expr=%{REMOTE_ADDR} pair, a purpose-limited x-...-ip field and complete matching literal scheme/optional port on an unchanged HTTP root; other edits remain blocked",
        )
    };
    if source.source_kind != SourceKind::Apache
        || !root_proxy
        || !(3..=4).contains(&declarations.len())
    {
        return Err(fail());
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
    let mut unset = None;
    let mut set = None;
    let mut proto = None;
    let mut port = None;
    for r in declarations {
        if let Some((is_set, header)) = operand(source, r) {
            if r.parent != Some(scope) {
                return Err(fail());
            }
            if result
                .client_ip_header
                .as_ref()
                .is_some_and(|old| old != &header)
            {
                return Err(fail());
            }
            result.client_ip_header = Some(header);
            let slot = if is_set { &mut set } else { &mut unset };
            if slot.replace(r.id).is_some() {
                return Err(fail());
            }
            result.derived_rules.insert(r.id);
        } else if supports(source, r) && r.parent == Some(scope) {
            match field(source, r) {
                Some("proto") if proto.is_none() => {
                    proto = Some(args(source, r.id)[2].as_str());
                    result.proto_rules.insert(r.id);
                }
                Some("port") if port.is_none() => {
                    port = Some(args(source, r.id)[2].as_str());
                    result.port_rules.insert(r.id);
                }
                _ => return Err(fail()),
            }
        } else {
            return Err(fail());
        }
    }
    let expected_port = origin
        .port_u16()
        .unwrap_or(if origin.scheme_str() == Some("https") {
            443
        } else {
            80
        })
        .to_string();
    if !matches!((unset,set),(Some(unset),Some(set)) if unset<set)
        || result.client_ip_header.is_none()
        || proto != origin.scheme_str()
        || proto.is_none()
        || port.is_some_and(|port| port != expected_port)
    {
        return Err(fail());
    }
    Ok(result)
}
