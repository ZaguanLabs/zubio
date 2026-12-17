use super::{Issue, args, issue, name, parent_name, rule, scalar, value};
use crate::{
    config::{self, HeaderOperation, ResponseHeader},
    discovery::{Report, Rule, SourceKind},
};
use std::collections::{BTreeMap, BTreeSet};

fn header_name(source: &Report, text: &str) -> Option<String> {
    let text = if source.source_kind == SourceKind::Apache {
        text.strip_suffix(':').unwrap_or(text)
    } else {
        text
    };
    config::configurable_response_header(text).then(|| text.to_ascii_lowercase())
}

fn literal(source: &Report, text: &str) -> bool {
    text.len() <= 2048
        && !text.bytes().any(|b| b.is_ascii_control())
        && text.parse::<http::HeaderValue>().is_ok()
        && !text.contains('$')
        && (source.source_kind != SourceKind::Apache
            || !text.contains('%') && !text.starts_with("expr="))
}

pub(super) const V2_POLICY: &str = "zubio_response_headers_v2";

pub(super) fn supports_v2(source: &Report, r: &Rule) -> bool {
    if supports(source, r) {
        return true;
    }
    if r.block || source.source_kind != SourceKind::Apache || name(source, r) != "header" {
        return false;
    }
    if !(r.parent.is_none()
        || matches!(
            parent_name(source, r).as_deref(),
            Some("virtualhost" | "directory" | "location")
        ))
    {
        return false;
    }
    match args(source, r.id) {
        [set, n, v] => {
            set.eq_ignore_ascii_case("set")
                && header_name(source, n).is_some()
                && literal(source, v)
        }
        [always, op, n, v] => {
            always.eq_ignore_ascii_case("always")
                && (op.eq_ignore_ascii_case("set") || op.eq_ignore_ascii_case("append"))
                && header_name(source, n).is_some()
                && literal(source, v)
        }
        _ => false,
    }
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if r.block {
        return false;
    }
    let a = args(source, r.id);
    match source.source_kind {
        SourceKind::Apache => {
            (r.parent.is_none()
                || matches!(
                    parent_name(source, r).as_deref(),
                    Some("virtualhost" | "directory")
                ))
                && name(source, r) == "header"
                && match a {
                    [always, set, n, v] => {
                        always.eq_ignore_ascii_case("always")
                            && set.eq_ignore_ascii_case("set")
                            && header_name(source, n).is_some()
                            && literal(source, v)
                    }
                    [unset, n] => {
                        unset.eq_ignore_ascii_case("unset") && header_name(source, n).is_some()
                    }
                    [onsuccess, unset, n] => {
                        onsuccess.eq_ignore_ascii_case("onsuccess")
                            && unset.eq_ignore_ascii_case("unset")
                            && header_name(source, n).is_some()
                    }
                    _ => false,
                }
        }
        SourceKind::Nginx => {
            matches!(
                parent_name(source, r).as_deref(),
                Some("http" | "server" | "location")
            ) && match name(source, r).as_str() {
                "add_header" => {
                    (a.len() == 2 || a.len() == 3 && a[2] == "always")
                        && header_name(source, &a[0]).is_some()
                        && literal(source, &a[1])
                }
                "add_header_inherit" => {
                    matches!(a, [v] if matches!(v.as_str(), "on" | "off" | "merge"))
                }
                _ => false,
            }
        }
    }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
) -> Result<(Vec<ResponseHeader>, BTreeSet<usize>), Issue> {
    plan_with_policy(source, scope, ids, levels, false)
}

pub(super) fn plan_with_policy(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
    v2: bool,
) -> Result<(Vec<ResponseHeader>, BTreeSet<usize>), Issue> {
    let mut mapped = BTreeSet::new();
    let mut effective = Vec::new();
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_HEADER_BUDGET",
            "literal response-header policy exceeds supported rule/value/output budgets; no field is dropped",
        )
    };
    match source.source_kind {
        SourceKind::Apache => {
            // The supported always table contains only literal sets. The normal
            // table contains only unsets. Under explicit v2 policy, onsuccess `set`
            // and `always append` are retained in exact declaration order so an
            // earlier global `Header set` can never overwrite a later vhost
            // `Header always set` or `Header unset`.
            if v2 {
                let mut seen_names: BTreeSet<String> = BTreeSet::new();
                for level in levels {
                    for r in ids
                        .iter()
                        .filter_map(|id| rule(source, *id))
                        .filter(|r| r.parent == *level && name(source, r) == "header")
                    {
                        if !supports_v2(source, r) {
                            return Err(issue(
                                scope,
                                Some(r.id),
                                "E_HEADER_POLICY",
                                "Apache response header requires literal always set, always append, onsuccess set or unconditional onsuccess unset in a known server scope",
                            ));
                        }
                        mapped.insert(r.id);
                        if mapped.len() > 256 {
                            return Err(fail());
                        }
                        let a = args(source, r.id);
                        match a {
                            [set, n, v] if set.eq_ignore_ascii_case("set") => {
                                let n = header_name(source, n).ok_or_else(fail)?;
                                seen_names.insert(n.clone());
                                effective.push(ResponseHeader {
                                    name: n,
                                    operation: HeaderOperation::Set,
                                    value: Some(v.trim_matches(' ').to_owned()),
                                    statuses: Some(vec![
                                        200, 201, 204, 206, 301, 302, 303, 304, 307, 308,
                                    ]),
                                });
                            }
                            [always, append, n, v]
                                if always.eq_ignore_ascii_case("always")
                                    && append.eq_ignore_ascii_case("append") =>
                            {
                                let n = header_name(source, n).ok_or_else(fail)?;
                                seen_names.insert(n.clone());
                                effective.push(ResponseHeader {
                                    name: n,
                                    operation: HeaderOperation::Add,
                                    value: Some(v.trim_matches(' ').to_owned()),
                                    statuses: None,
                                });
                            }
                            [always, set, n, v]
                                if always.eq_ignore_ascii_case("always")
                                    && set.eq_ignore_ascii_case("set") =>
                            {
                                let n = header_name(source, n).ok_or_else(fail)?;
                                let operation = if seen_names.contains(&n) {
                                    HeaderOperation::Set
                                } else {
                                    HeaderOperation::Prepend
                                };
                                seen_names.insert(n.clone());
                                effective.push(ResponseHeader {
                                    name: n,
                                    operation,
                                    value: Some(v.trim_matches(' ').to_owned()),
                                    statuses: None,
                                });
                            }
                            _ => {
                                let n = header_name(source, &a[a.len() - 1]).ok_or_else(fail)?;
                                seen_names.insert(n.clone());
                                effective.push(ResponseHeader {
                                    name: n,
                                    operation: HeaderOperation::Remove,
                                    value: None,
                                    statuses: None,
                                });
                            }
                        }
                    }
                }
            } else {
                let mut fields: BTreeMap<String, (Option<String>, bool)> = BTreeMap::new();
                for level in levels {
                    for r in ids
                        .iter()
                        .filter_map(|id| rule(source, *id))
                        .filter(|r| r.parent == *level && name(source, r) == "header")
                    {
                        if !supports(source, r) {
                            return Err(issue(
                                scope,
                                Some(r.id),
                                "E_HEADER_POLICY",
                                "Apache response header requires literal always set or unconditional onsuccess unset in a known server scope",
                            ));
                        }
                        mapped.insert(r.id);
                        if mapped.len() > 256 {
                            return Err(fail());
                        }
                        let a = args(source, r.id);
                        let (n, v) = if a.len() == 4 {
                            (&a[2], Some(a[3].trim_matches(' ').to_owned()))
                        } else {
                            (&a[a.len() - 1], None)
                        };
                        let n = header_name(source, n).ok_or_else(fail)?;
                        let entry = fields.entry(n).or_insert((None, false));
                        if let Some(v) = v {
                            entry.0 = Some(v);
                        } else {
                            entry.1 = true;
                        }
                    }
                }
                for (name, (value, unset)) in fields {
                    let operation = match (value.is_some(), unset) {
                        (true, true) => HeaderOperation::Set,
                        (true, false) => HeaderOperation::Prepend,
                        _ => HeaderOperation::Remove,
                    };
                    effective.push(ResponseHeader {
                        name,
                        operation,
                        value,
                        statuses: None,
                    });
                }
            }
        }
        SourceKind::Nginx => {
            let mut inherited = "on";
            let mut selected: Vec<&Rule> = vec![];
            for level in levels {
                let local_mode = scalar(source, scope, ids, "add_header_inherit", &[*level])?;
                if let Some(mode) = value(source, local_mode) {
                    inherited = mode;
                }
                let mut local = vec![];
                for r in ids.iter().filter_map(|id| rule(source, *id)).filter(|r| {
                    r.parent == *level
                        && matches!(
                            name(source, r).as_str(),
                            "add_header" | "add_header_inherit"
                        )
                }) {
                    if !supports(source, r) {
                        return Err(issue(
                            scope,
                            Some(r.id),
                            "E_HEADER_POLICY",
                            "nginx response header requires literal add_header values and a known inheritance mode",
                        ));
                    }
                    mapped.insert(r.id);
                    if mapped.len() > 768 {
                        return Err(fail());
                    }
                    if name(source, r) == "add_header" {
                        local.push(r);
                    }
                }
                selected = match inherited {
                    "off" => local,
                    "on" if !local.is_empty() => local,
                    "on" => selected,
                    "merge" => {
                        local.extend(selected);
                        local
                    }
                    _ => {
                        return Err(issue(
                            scope,
                            Some(scope),
                            "E_HEADER_POLICY",
                            "unknown response-header inheritance mode",
                        ));
                    }
                };
                if selected.len() > 256 {
                    return Err(fail());
                }
            }
            for r in selected {
                let a = args(source, r.id);
                // An empty nginx value emits no field, but the declaration still
                // participates in inheritance and cannot be removed beforehand.
                if a[1].is_empty() {
                    continue;
                }
                effective.push(ResponseHeader {
                    name: header_name(source, &a[0]).ok_or_else(fail)?,
                    operation: HeaderOperation::Add,
                    value: Some(a[1].trim_matches(' ').to_owned()),
                    statuses: (a.len() == 2)
                        .then(|| vec![200, 201, 204, 206, 301, 302, 303, 304, 307, 308]),
                });
            }
        }
    }
    if effective.len() > 32 {
        return Err(fail());
    }
    Ok((effective, mapped))
}
