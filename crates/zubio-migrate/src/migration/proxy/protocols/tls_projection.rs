//! Apache checks TLS prior knowledge against the connection's first vhost,
//! before the SNI-selected request server. Never infer this from selected sites.
use super::*;

pub(super) fn prove(source: &Report, scope: usize) -> Result<(), Issue> {
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_HTTP_PROTOCOL_DIRECT",
            "TLS protocol projection requires one unambiguous complete listener cohort whose first vhost has enabled TLS and literal/default disabled H2Direct; effective or uncertain direct mode remains unsupported",
        )
    };
    let address = super::super::apache_address(source, scope).map_err(|_| fail())?;
    let mut first = None;
    for r in source
        .rules
        .iter()
        .filter(|r| r.block && name(source, r) == "virtualhost")
    {
        let other = super::super::apache_address(source, r.id).map_err(|_| fail())?;
        if other.rsplit(':').next() != address.rsplit(':').next() {
            continue;
        }
        if other != address {
            // An exact IP cohort wins over wildcard/default bindings. A
            // wildcard selection with overlapping exact-IP cohorts cannot be
            // represented by this single-cohort proof.
            if address.starts_with("*:") {
                return Err(fail());
            }
            continue;
        }
        first = Some(first.map_or(r.id, |id: usize| id.min(r.id)));
    }
    let first = first.ok_or_else(fail)?;
    let mut values = BTreeMap::new();
    for r in source
        .rules
        .iter()
        .filter(|r| matches!(name(source, r).as_str(), "h2direct" | "sslengine"))
    {
        let mut owner = r.parent;
        while let Some(parent) = owner {
            let block = rule(source, parent).ok_or_else(fail)?;
            if name(source, block) == "virtualhost" {
                break;
            }
            owner = block.parent;
        }
        if owner.is_some_and(|id| id != first) {
            continue;
        }
        if r.block || r.parent != owner || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
            return Err(fail());
        }
        let [value] = args(source, r.id) else {
            return Err(fail());
        };
        if !value.eq_ignore_ascii_case("on") && !value.eq_ignore_ascii_case("off") {
            return Err(fail());
        }
        if values
            .insert((name(source, r), owner), value.eq_ignore_ascii_case("on"))
            .is_some()
        {
            return Err(fail());
        }
    }
    let enabled = |key: &str| {
        values
            .get(&(key.to_owned(), Some(first)))
            .or_else(|| values.get(&(key.to_owned(), None)))
            .copied()
            .unwrap_or(false)
    };
    if !enabled("sslengine") || enabled("h2direct") {
        return Err(fail());
    }
    Ok(())
}
