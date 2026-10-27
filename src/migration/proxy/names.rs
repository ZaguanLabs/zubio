//! Source identity analysis is separate from native literal-name emission.

use super::{args, issue, name, ownership_port};
use crate::{
    config,
    discovery::{Report, SourceKind},
    migration::Issue,
};
use http::Uri;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Pattern {
    Literal(String),
    Suffix(String), // Includes its separating dot; '*' may span DNS labels.
}

struct Primary {
    host: String,
    scheme: Option<String>,
    port: Option<u16>,
}

struct Identity {
    primary: Primary,
    patterns: Vec<Pattern>,
}

fn dns(value: &str) -> bool {
    config::valid_hostname(value) && value.parse::<IpAddr>().is_err()
}

fn primary(value: &str) -> Option<Primary> {
    let value = value.to_ascii_lowercase();
    let (scheme, authority) = if let Some((scheme, authority)) = value.split_once("://") {
        if !matches!(scheme, "http" | "https") {
            return None;
        }
        (Some(scheme.to_owned()), authority)
    } else {
        (None, value.as_str())
    };
    let (host, port) = if let Some((host, text)) = authority.split_once(':') {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = text.parse::<u16>().ok().filter(|p| *p > 0)?;
        (host, Some(port))
    } else {
        (authority, None)
    };
    dns(host).then(|| Primary {
        host: host.to_owned(),
        scheme,
        port,
    })
}

fn read(source: &Report, scope: usize) -> Result<Identity, Issue> {
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_SITE_NAMES",
            "require a qualified explicit site-local DNS identity; unsupported aliases, variables and name syntax remain unresolved",
        )
    };
    let key = if source.source_kind == SourceKind::Apache {
        "servername"
    } else {
        "server_name"
    };
    let mut declarations = source
        .rules
        .iter()
        .filter(|r| r.parent == Some(scope) && name(source, r) == key);
    let declaration = declarations.next().ok_or_else(fail)?;
    if declarations.next().is_some() {
        return Err(fail());
    }
    let values = args(source, declaration.id);
    let mut patterns = vec![];
    let first = values.first().ok_or_else(fail)?;
    let primary = if source.source_kind == SourceKind::Apache {
        if values.len() != 1 {
            return Err(fail());
        }
        primary(first).ok_or_else(fail)?
    } else {
        if !dns(first) {
            return Err(fail());
        }
        Primary {
            host: first.to_ascii_lowercase(),
            scheme: None,
            port: None,
        }
    };
    patterns.push(Pattern::Literal(primary.host.clone()));
    if source.source_kind == SourceKind::Apache
        && source.rules.iter().any(|r| {
            r.parent == Some(scope)
                && name(source, r) == "serveralias"
                && args(source, r.id).is_empty()
        })
    {
        return Err(fail());
    }
    let aliases: Vec<_> = if source.source_kind == SourceKind::Apache {
        source
            .rules
            .iter()
            .filter(|r| r.parent == Some(scope) && name(source, r) == "serveralias")
            .flat_map(|r| args(source, r.id))
            .collect()
    } else {
        values.iter().skip(1).collect()
    };
    if aliases.len() >= 100 {
        return Err(fail());
    }
    for value in aliases {
        let value = value.to_ascii_lowercase();
        if dns(&value) {
            patterns.push(Pattern::Literal(value));
        } else if source.source_kind == SourceKind::Apache
            && value.len() <= 253
            && value.strip_prefix("*.").is_some_and(dns)
        {
            patterns.push(Pattern::Suffix(value[1..].to_owned()));
        } else {
            return Err(fail());
        }
    }
    let mut seen = BTreeSet::new();
    patterns.retain(|pattern| seen.insert(pattern.clone()));
    Ok(Identity { primary, patterns })
}

pub(super) fn literal(source: &Report, scope: usize) -> Result<Vec<String>, Issue> {
    read(source,scope)?.patterns.into_iter().map(|pattern| match pattern {
        Pattern::Literal(name)=>Ok(name),
        Pattern::Suffix(_)=>Err(issue(scope,Some(scope),"E_SITE_NAMES","selected wildcard aliases have no qualified native routing; explicit fallback does not waive name ownership")),
    }).collect()
}

pub(super) fn validate_origin(source: &Report, scope: usize, origin: &Uri) -> Result<(), Issue> {
    if source.source_kind != SourceKind::Apache {
        return Ok(());
    }
    let primary = read(source, scope)?.primary;
    let port = origin.port_u16().or(match origin.scheme_str() {
        Some("https") => Some(443),
        Some("http") => Some(80),
        _ => None,
    });
    if (primary.port.is_some() || primary.scheme.is_some())
        && (origin
            .host()
            .is_none_or(|host| !host.eq_ignore_ascii_case(&primary.host))
            || primary.port.is_some_and(|declared| Some(declared) != port)
            || primary
                .scheme
                .as_deref()
                .is_some_and(|scheme| Some(scheme) != origin.scheme_str()))
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_PUBLIC_ORIGIN",
            "explicit ServerName scheme/port requires the primary public origin to preserve those canonical hints",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct Port {
    literals: BTreeMap<String, usize>,
    suffixes: BTreeMap<String, usize>,
}

fn overlap(conflicts: &mut BTreeSet<usize>, left: usize, right: usize) {
    if left != right {
        conflicts.insert(left);
        conflicts.insert(right);
    }
}

pub(super) fn ownership(source: &Report, scopes: &[usize]) -> Vec<Issue> {
    let mut ports: BTreeMap<u16, Port> = BTreeMap::new();
    let mut conflicts = BTreeSet::new();
    let mut issues = vec![];
    let scope_set: BTreeSet<_> = scopes.iter().copied().collect();
    for rule in &source.rules {
        let directive = name(source, rule);
        let identity = match source.source_kind {
            SourceKind::Apache => matches!(directive.as_str(), "servername" | "serveralias"),
            SourceKind::Nginx => directive == "server_name",
        };
        let global_primary = source.source_kind == SourceKind::Apache
            && directive == "servername"
            && rule.parent.is_none();
        if identity
            && (rule.block
                || rule.code != "R_BEHAVIOR"
                || (!global_primary && !rule.parent.is_some_and(|p| scope_set.contains(&p))))
        {
            issues.push(Issue { scope: None, rule: Some(rule.id), code: "E_HOST_SELECTION",
                reason: "conditional or unsupported-context source identity can change name ownership" });
        }
    }
    let mut comparisons = 0usize;
    for scope in scopes.iter().copied() {
        let (Some(port), Ok(identity)) = (ownership_port(source, scope), read(source, scope))
        else {
            issues.push(Issue {scope:None,rule:Some(scope),code:"E_HOST_SELECTION",reason:"unresolved source names or listener identity can overlap selected sites; resolve the complete identity set"});
            continue;
        };
        let port = ports.entry(port).or_default();
        for pattern in identity.patterns {
            match pattern {
                Pattern::Literal(host) => {
                    if let Some(owner) = port.literals.get(&host) {
                        overlap(&mut conflicts, *owner, scope);
                    }
                    for (suffix, owner) in &port.suffixes {
                        comparisons += 1;
                        if comparisons > 100_000 {
                            issues.push(Issue {
                                scope: None,
                                rule: None,
                                code: "E_HOST_BUDGET",
                                reason: "source wildcard identity comparisons exceed 100000",
                            });
                            return issues;
                        }
                        if host.len() > suffix.len() && host.ends_with(suffix) {
                            overlap(&mut conflicts, *owner, scope);
                        }
                    }
                    port.literals.entry(host).or_insert(scope);
                }
                Pattern::Suffix(suffix) => {
                    for (host, owner) in &port.literals {
                        comparisons += 1;
                        if comparisons > 100_000 {
                            issues.push(Issue {
                                scope: None,
                                rule: None,
                                code: "E_HOST_BUDGET",
                                reason: "source wildcard identity comparisons exceed 100000",
                            });
                            return issues;
                        }
                        if host.len() > suffix.len() && host.ends_with(&suffix) {
                            overlap(&mut conflicts, *owner, scope);
                        }
                    }
                    for (other, owner) in &port.suffixes {
                        comparisons += 1;
                        if comparisons > 100_000 {
                            issues.push(Issue {
                                scope: None,
                                rule: None,
                                code: "E_HOST_BUDGET",
                                reason: "source wildcard identity comparisons exceed 100000",
                            });
                            return issues;
                        }
                        if suffix.ends_with(other) || other.ends_with(&suffix) {
                            overlap(&mut conflicts, *owner, scope);
                        }
                    }
                    port.suffixes.entry(suffix).or_insert(scope);
                }
            }
        }
    }
    issues.extend(conflicts.into_iter().map(|scope| issue(scope,Some(scope),"E_HOST_SELECTION","overlapping same-port source names require qualified address/default/alias precedence; no partial selection may steal that namespace")));
    issues
}
