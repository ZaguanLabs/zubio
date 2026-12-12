//! Explicit native key/provider replacement and bounded stateful session projection.
use super::{args, name};
use crate::{
    config::TlsSessions,
    discovery::{Report, Rule},
};
use std::{
    collections::BTreeSet,
    path::{Component, Path},
};

pub(in crate::migration) struct Plan {
    pub rules: BTreeSet<usize>,
    pub cache_rules: BTreeSet<usize>,
    pub sessions: Option<TlsSessions>,
}

fn single<'a>(source: &'a Report, directive: &str) -> Option<(&'a Rule, &'a str)> {
    let mut found = source.rules.iter().filter(|r| name(source, r) == directive);
    let rule = found.next()?;
    if found.next().is_some()
        || rule.block
        || rule.parent.is_some()
        || !matches!(rule.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
    {
        return None;
    }
    let [value] = args(source, rule.id) else {
        return None;
    };
    Some((rule, value))
}

fn path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && Path::new(value).is_absolute()
        && !value.chars().any(char::is_control)
        && !value.contains("${")
        && !value.contains("%{")
        && !value
            .bytes()
            .any(|c| matches!(c, b'*' | b'?' | b'[' | b' '))
        && Path::new(value)
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn decimal(value: &str) -> Option<u64> {
    (!value.is_empty() && value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

pub(in crate::migration) fn plan(source: &Report, base: &TlsSessions) -> Plan {
    let mut plan = Plan {
        rules: BTreeSet::new(),
        cache_rules: BTreeSet::new(),
        sessions: None,
    };
    if let Some((rule, value)) = single(source, "sslpassphrasedialog")
        && (value.eq_ignore_ascii_case("builtin") || value.strip_prefix("exec:").is_some_and(path))
    {
        plan.rules.insert(rule.id);
    }
    if let Some((rule, value)) = single(source, "sslcryptodevice")
        && value.eq_ignore_ascii_case("builtin")
    {
        plan.rules.insert(rule.id);
    }
    if let Some((cache, value)) = single(source, "sslsessioncache")
        && let Some((timeout, seconds)) = single(source, "sslsessioncachetimeout")
        && let Some(value) = value
            .strip_prefix("shmcb:")
            .and_then(|v| v.strip_suffix(')'))
        && let Some((filename, bytes)) = value.rsplit_once('(')
        && path(filename)
        && let Some(bytes) = decimal(bytes).filter(|n| (2048..=67108864).contains(n))
        && let Some(seconds) = decimal(seconds).filter(|n| (15..=86400).contains(n))
    {
        let mut policy = base.clone();
        policy.bytes = policy.bytes.min(bytes);
        policy.lifetime_seconds = policy.lifetime_seconds.min(seconds as u32);
        plan.sessions = Some(policy);
        plan.cache_rules.extend([cache.id, timeout.id]);
        plan.rules.extend(&plan.cache_rules);
    }
    plan
}
