//! Source-local groups with explicit native scheduling/health policy.
use super::{args, emit_endpoint, issue, name, numeric_table, parent_name, paths, rule};
use crate::{
    config,
    discovery::{Report, Rule, SourceKind},
    migration::Issue,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

#[derive(Clone)]
pub(super) struct Plan {
    pub id: usize,
    pub name: String,
    pub members: Vec<Member>,
    pub rules: BTreeSet<usize>,
    pub websocket: bool,
    statuses: Vec<u16>,
    retry: u32,
    health: Option<Health>,
}
#[derive(Clone)]
pub(super) struct Member {
    pub url: String,
    name: String,
    endpoint: config::Endpoint,
    authority: String,
    weight: u16,
    pool: config::Pool,
}
#[derive(Clone, PartialEq, Eq)]
struct Health {
    method: &'static str,
    path: String,
    interval: u32,
    passes: u16,
    fails: u16,
}

impl Plan {
    pub(super) fn close_pools(&mut self) {
        for member in &mut self.members {
            member.pool.reuse = false;
            member.pool.idle_connections = 0;
        }
    }
    pub(super) fn inherit_response_timeout(&mut self, seconds: u32) {
        for member in &mut self.members {
            member.pool.response_timeout_seconds.get_or_insert(seconds);
        }
    }
}

pub(super) fn identifier(input: &str) -> Option<&str> {
    let rest = input.strip_prefix("balancer://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    (!rest.is_empty()
        && rest.len() <= 64
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    .then_some(rest)
}
fn group(source: &Report, r: &Rule) -> bool {
    source.source_kind == SourceKind::Apache
        && r.block
        && name(source, r) == "proxy"
        && parent_name(source, r).as_deref() == Some("virtualhost")
        && matches!(args(source,r.id),[url] if identifier(url).is_some())
}
pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if group(source, r) {
        return true;
    }
    source.source_kind == SourceKind::Apache
        && !r.block
        && r.parent
            .and_then(|id| rule(source, id))
            .is_some_and(|r| group(source, r))
        && matches!(name(source, r).as_str(), "balancermember" | "proxyset")
}

fn options<'a>(a: &'a [String], allowed: &[&str]) -> Option<BTreeMap<String, &'a str>> {
    let mut result = BTreeMap::new();
    for option in a {
        let (key, value) = option.split_once('=')?;
        let key = key.to_ascii_lowercase();
        if !allowed.contains(&key.as_str())
            || value.is_empty()
            || result.insert(key, value).is_some()
        {
            return None;
        }
    }
    Some(result)
}
fn number(options: &BTreeMap<String, &str>, key: &str, default: u32, max: u32) -> Option<u32> {
    let Some(value) = options.get(key) else {
        return Some(default);
    };
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok().filter(|n| (1..=max).contains(n))
}
fn boolean(options: &BTreeMap<String, &str>, key: &str) -> Option<bool> {
    match options.get(key) {
        None => Some(false),
        Some(v) if v.eq_ignore_ascii_case("on") => Some(true),
        Some(v) if v.eq_ignore_ascii_case("off") => Some(false),
        _ => None,
    }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    target: &str,
) -> Result<Plan, Issue> {
    let fail = |id, code, reason| issue(scope, id, code, reason);
    let identity = identifier(target).ok_or_else(|| {
        fail(
            None,
            "E_BALANCER_TARGET",
            "balancer references require one literal name and root path",
        )
    })?;
    let matches: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            group(source, r)
                && args(source, r.id).first().and_then(|v| identifier(v)) == Some(identity)
        })
        .collect();
    let [definition] = matches.as_slice() else {
        return Err(fail(
            None,
            "E_BALANCER_SCOPE",
            "each referenced group requires one explicit vhost-local definition; inherited/duplicate groups are unresolved",
        ));
    };
    let children: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.parent == Some(definition.id))
        .collect();
    if children.iter().any(|r| !supports(source, r)) {
        return Err(fail(
            Some(definition.id),
            "E_BALANCER_SCOPE",
            "group contains unqualified authentication, handler or worker context",
        ));
    }
    let mut rules = BTreeSet::from([definition.id]);
    let mut settings = BTreeMap::new();
    for r in children.iter().filter(|r| name(source, r) == "proxyset") {
        if args(source, r.id).is_empty() {
            return Err(fail(
                Some(r.id),
                "E_BALANCER_OPTION",
                "ProxySet requires explicit supported parameters",
            ));
        }
        let opts = options(args(source,r.id), &["lbmethod","failonstatus","forcerecovery"]).ok_or_else(|| fail(Some(r.id),"E_BALANCER_OPTION","unknown/duplicate group parameters; sticky sessions, retries, draining and alternate algorithms cannot be guessed"))?;
        for (key, value) in opts {
            if settings.insert(key, value).is_some() {
                return Err(fail(
                    Some(r.id),
                    "E_DUPLICATE_POLICY",
                    "group parameter is declared more than once",
                ));
            }
        }
        rules.insert(r.id);
    }
    if settings
        .get("lbmethod")
        .is_some_and(|v| !v.eq_ignore_ascii_case("byrequests"))
        || settings
            .get("forcerecovery")
            .is_some_and(|v| !v.eq_ignore_ascii_case("off"))
    {
        return Err(fail(
            Some(definition.id),
            "E_BALANCER_POLICY",
            "only byrequests and explicit forcerecovery Off qualify under native cooldown policy",
        ));
    }
    let statuses: Vec<u16> = if let Some(list) = settings.get("failonstatus") {
        list.split(',')
            .map(|value| {
                value
                    .parse::<u16>()
                    .ok()
                    .filter(|n| (400..=599).contains(n))
            })
            .collect::<Option<_>>()
            .filter(|values: &Vec<_>| {
                values.len() <= 16 && values.iter().collect::<BTreeSet<_>>().len() == values.len()
            })
            .ok_or_else(|| {
                fail(
                    Some(definition.id),
                    "E_BALANCER_POLICY",
                    "failure status list must contain at most 16 unique literal error codes",
                )
            })?
    } else {
        vec![]
    };
    let mut members = vec![];
    let mut seen = BTreeSet::new();
    let mut retry = None;
    let mut health = None;
    let mut protocol = None;
    for r in children
        .iter()
        .filter(|r| name(source, r) == "balancermember")
    {
        let a = args(source, r.id);
        let fail_member = || {
            fail(
                Some(r.id),
                "E_BALANCER_MEMBER",
                "members require distinct numeric HTTP/WS root URLs and bounded literal supported worker options",
            )
        };
        let url = a.first().ok_or_else(fail_member)?;
        let canonical_url = if url.parse::<http::Uri>().ok().is_some_and(|uri| {
            uri.authority()
                .is_some_and(|authority| url.ends_with(authority.as_str()))
        }) {
            format!("{url}/")
        } else {
            url.clone()
        };
        let (endpoint, authority, _, websocket) = paths::target(&canonical_url)
            .filter(|(_, _, path, _)| path == "/")
            .ok_or_else(fail_member)?;
        if members.len() >= 32
            || !seen.insert(canonical_url.clone())
            || protocol.is_some_and(|value| value != websocket)
        {
            return Err(fail_member());
        }
        protocol = Some(websocket);
        let opts = options(
            &a[1..],
            &[
                "loadfactor",
                "route",
                "retry",
                "keepalive",
                "ttl",
                "timeout",
                "connectiontimeout",
                "hcmethod",
                "hcuri",
                "hcinterval",
                "hcpasses",
                "hcfails",
            ],
        )
        .ok_or_else(fail_member)?;
        let weight = u16::try_from(number(&opts, "loadfactor", 1, 100).ok_or_else(fail_member)?)
            .map_err(|_| fail_member())?;
        let member_retry = number(&opts, "retry", 60, 3600).ok_or_else(fail_member)?;
        if retry.is_some_and(|value| value != member_retry) {
            return Err(fail(
                Some(r.id),
                "E_BALANCER_RETRY",
                "per-member retry differences require a native member cooldown policy",
            ));
        }
        retry = Some(member_retry);
        let route = opts.get("route").copied();
        if route.is_some_and(|value| {
            value.len() > 32
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        }) {
            return Err(fail_member());
        }
        let pool = config::Pool {
            tcp_keepalive: boolean(&opts, "keepalive").ok_or_else(fail_member)?,
            idle_timeout_seconds: number(&opts, "ttl", 15, 86400).ok_or_else(fail_member)?,
            connect_timeout_seconds: number(&opts, "connectiontimeout", 5, 86400)
                .ok_or_else(fail_member)?,
            response_timeout_seconds: if opts.contains_key("timeout") {
                Some(number(&opts, "timeout", 30, 86400).ok_or_else(fail_member)?)
            } else {
                None
            },
            ..config::Pool::default()
        };
        let member_health = if let Some(method) = opts.get("hcmethod") {
            let method = match method.to_ascii_uppercase().as_str() {
                "GET" | "GET11" => "GET",
                "HEAD" | "HEAD11" => "HEAD",
                _ => {
                    return Err(fail(
                        Some(r.id),
                        "E_BALANCER_HEALTH",
                        "only literal GET/HEAD health methods qualify; templates/expressions/TCP need separate support",
                    ));
                }
            };
            let path = opts.get("hcuri").copied().unwrap_or("/");
            if !config::valid_redirect_prefix(path) {
                return Err(fail_member());
            }
            Some(Health {
                method,
                path: path.to_owned(),
                interval: number(&opts, "hcinterval", 30, 3600).ok_or_else(fail_member)?,
                passes: u16::try_from(number(&opts, "hcpasses", 1, 10).ok_or_else(fail_member)?)
                    .map_err(|_| fail_member())?,
                fails: u16::try_from(number(&opts, "hcfails", 1, 10).ok_or_else(fail_member)?)
                    .map_err(|_| fail_member())?,
            })
        } else {
            if opts.keys().any(|key| key.starts_with("hc")) {
                return Err(fail(
                    Some(r.id),
                    "E_BALANCER_HEALTH",
                    "health parameters without an explicit supported method are unresolved",
                ));
            }
            None
        };
        if !members.is_empty() && health != member_health {
            return Err(fail(
                Some(r.id),
                "E_BALANCER_HEALTH",
                "mixed per-member health policies require additional native support",
            ));
        }
        health = member_health;
        let suffix = route.map_or(String::new(), |route| format!("_{route}"));
        members.push(Member {
            url: canonical_url,
            name: format!("member_{scope}_{}{suffix}", r.id),
            endpoint,
            authority,
            weight,
            pool,
        });
        rules.insert(r.id);
    }
    if members.is_empty() {
        return Err(fail(
            Some(definition.id),
            "E_BALANCER_MEMBER",
            "group needs at least one explicit physical member",
        ));
    }
    Ok(Plan {
        id: definition.id,
        name: format!("balance_{scope}_{}", definition.id),
        members,
        rules,
        websocket: protocol.unwrap_or(false),
        statuses,
        retry: retry.unwrap_or(60),
        health,
    })
}

pub(super) fn emit(text: &mut String, plan: &Plan) -> io::Result<()> {
    for member in &plan.members {
        text.push_str(&format!(
            "\nupstream {} http {{\n    authority {}\n",
            config::quote(&member.name),
            config::quote(&member.authority)
        ));
        emit_endpoint(text, &member.endpoint)?;
        numeric_table(text, 4, "pool", &member.pool)?;
        text.push_str("}\n");
    }
    text.push_str(&format!("\nbalancer {} {{\n", config::quote(&plan.name)));
    for member in &plan.members {
        text.push_str(&format!(
            "    member {} weight {}\n",
            config::quote(&member.name),
            member.weight
        ));
    }
    if !plan.statuses.is_empty() {
        let codes = plan
            .statuses
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        text.push_str(&format!("    failure_statuses {codes}\n"));
    }
    text.push_str(&format!("    retry_seconds {}\n", plan.retry));
    if let Some(health) = &plan.health {
        text.push_str(&format!(
            "    health {} {{\n        method {}\n        interval_seconds {}\n        timeout_seconds {}\n        passes {}\n        fails {}\n    }}\n",
            config::quote(&health.path),
            health.method,
            health.interval,
            health.interval.min(3),
            health.passes,
            health.fails
        ));
    }
    text.push_str("}\n");
    Ok(())
}
