//! Literal CGI application data at independently proved whole-root scopes.
use super::super::{Issue, args, issue, name, rule};
use crate::{config, discovery::Report};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
    policy: Option<&str>,
) -> Result<(config::FastcgiEnvironment, BTreeSet<usize>), Issue> {
    let Some(policy) = policy else {
        return Ok((Default::default(), BTreeSet::new()));
    };
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_PHP_APPLICATION_ENVIRONMENT",
            "require zubio_php_literal_environment_v1 and 1..64 ordinary literal SetEnv declarations at applicable whole-root scopes; CGI identity, interpreter controls, substitutions and partial directory policy remain blocked",
        )
    };
    if policy != "zubio_php_literal_environment_v1" {
        return Err(fail());
    }
    let mut declarations = Vec::new();
    let mut rules = BTreeSet::new();
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "setenv")
    {
        let [key, value] = args(source, r.id) else {
            return Err(fail());
        };
        let Some(rank) = levels.iter().position(|p| *p == r.parent) else {
            return Err(fail());
        };
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !config::FastcgiEnvironment::valid_variable(key, value)
            || value.contains(['$', '%', '{', '}'])
            || declarations.len() >= 64
        {
            return Err(fail());
        }
        declarations.push((rank, r.id, key.clone(), value.clone()));
        rules.insert(r.id);
    }
    if declarations.is_empty() {
        return Err(fail());
    }
    declarations.sort_by_key(|(rank, id, _, _)| (*rank, *id));
    let mut values = BTreeMap::new();
    for (_, _, key, value) in declarations {
        values.insert(key, value);
    }
    let environment = config::FastcgiEnvironment::from(values);
    if !environment.valid() {
        return Err(fail());
    }
    Ok((environment, rules))
}
