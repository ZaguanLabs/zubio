//! Finite late-phase declarations bypassed by one literal translate-name redirect.
use super::{
    Issue, RedirectFacts, Selection, args, authorization_environment, error_responses,
    inactive_cgi, inactive_content, inactive_method_directories, inactive_php,
    inactive_representation, issue, name, parent_name, redirects, rule, shadowed_redirects,
    static_files, url_local,
};
use crate::discovery::{Report, SourceKind};

pub(super) const POLICY: &str = "zubio_early_redirect_v1";
pub(super) const HTTPS_POLICY: &str = "zubio_early_https_redirect_v1";
pub(super) const HTTPS_V2_POLICY: &str = "zubio_early_https_redirect_v2";

pub(super) fn policy(value: &str) -> bool {
    matches!(value, POLICY | HTTPS_POLICY | HTTPS_V2_POLICY)
}

pub(super) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
    journal_logging: bool,
) -> Result<RedirectFacts, Issue> {
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_EARLY_REDIRECT_SCOPE",
            "early redirect qualification requires one ordinary literal whole-root Apache Redirect, no file/PHP deployment, proxy, rewrite or competing redirect, and complete known later-phase policy",
        )
    };
    let v2 = selection.redirect_phase_policy.as_deref() == Some(HTTPS_V2_POLICY);
    let https = v2 || selection.redirect_phase_policy.as_deref() == Some(HTTPS_POLICY);
    let rewrite = if https {
        if selection.redirect_rewrite_policy.as_deref() != Some("zubio_https_redirect_v1")
            || selection.redirect_shadow_policy.is_some()
            || selection
                .public_origin
                .parse::<http::Uri>()
                .ok()
                .is_none_or(|u| {
                    u.scheme_str() != Some("http") && !(v2 && u.scheme_str() == Some("https"))
                })
            || super::apache_listener(source, scope).is_err()
        {
            return Err(fail());
        }
        let names = super::names::selected(
            source,
            scope,
            selection.name_policy.as_deref() == Some("zubio_ordered_names_v1"),
        )
        .map_err(|_| fail())?;
        // This existing compiler proves the complete local three-directive
        // template and rejects inherited/extra rewrites and competing proxies.
        let plan = super::https_redirects::plan(
            source,
            scope,
            ids,
            selection.redirect_rewrite_policy.as_deref(),
            &names,
        )
        .map_err(|_| fail())?
        .ok_or_else(fail)?;
        if plan.exact || plan.path != "/" || !plan.hosts.is_empty() {
            return Err(fail());
        }
        Some(plan)
    } else {
        None
    };
    let shadowed = shadowed_redirects::rules(source, scope, ids, selection)?;
    let errors = error_responses::rules(source, scope, ids, selection)?;
    if !selection
        .redirect_phase_policy
        .as_deref()
        .is_some_and(policy)
        || selection.redirect_policy.as_deref() != Some("zubio_redirect_v1")
        || source.source_kind != SourceKind::Apache
        || selection.files.is_some()
        || selection.php.is_some()
        || !https && selection.redirect_rewrite_policy.is_some()
        || ids.len() > 4096
        || ids
            .iter()
            .filter(|id| {
                !shadowed.contains(id)
                    && !errors.contains(id)
                    && !rewrite.as_ref().is_some_and(|p| p.rules.contains(id))
            })
            .filter_map(|id| rule(source, *id))
            .any(|r| {
                let n = name(source, r);
                n.starts_with("proxy")
                    && !matches!(n.as_str(), "proxyrequests" | "proxypreservehost")
                    || n.starts_with("rewrite")
                    || matches!(
                        n.as_str(),
                        "errordocument" | "redirectmatch" | "redirectrelative"
                    )
            })
    {
        return Err(fail());
    }
    let mut inactive = static_files::inactive_for_root_redirect(source, ids);
    inactive.extend(static_files::inactive_proxy_translation(source, ids));
    inactive.extend(inactive_content::rules(source, ids));
    inactive.extend(inactive_cgi::rules(source, ids));
    inactive.extend(inactive_representation::rules(source, ids));
    inactive.extend(inactive_php::rules(source, ids));
    inactive.extend(inactive_method_directories::rules(source, ids));
    // Complete literal Require-local sections can configure the first location
    // walk, but their authorization hook is after translate_name. Unknown
    // children (especially handlers/rewrites/filters/headers) never qualify.
    inactive.extend(url_local::routing_rules(source, scope, ids).ok_or_else(fail)?);
    let filters: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "addoutputfilter")
        .collect();
    if let [r] = filters.as_slice()
        && !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        && matches!(args(source,r.id),[filter,ext] if filter=="INCLUDES" && matches!(ext.as_str(),"shtml"|".shtml"))
    {
        inactive.insert(r.id);
    }
    let environment = if v2 {
        unconsumed_uri_flags(source, ids, journal_logging).ok_or_else(fail)?
    } else {
        Default::default()
    };
    let projected: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| {
            !inactive.contains(id)
                && !shadowed.contains(id)
                && !errors.contains(id)
                && !environment.contains(id)
        })
        .collect();
    let plans = redirects::plan(source, scope, &projected).map_err(|_| fail())?;
    if if https {
        !plans.is_empty()
    } else {
        !matches!(plans.as_slice(),[p] if !p.exact && p.path=="/" && p.hosts.is_empty() && p.rules.len()==1)
    } {
        return Err(fail());
    }
    // Post-read Authorization captures can run before translation. They are
    // omitted only under the existing complete no-consumer proof, after late
    // filesystem/filter declarations have been independently projected out.
    let captures = authorization_environment::rules(source, &projected);
    Ok(RedirectFacts {
        late: inactive,
        captures,
        shadowed,
        errors,
        environment,
    })
}

/// A bare flag can be discarded only when no other captured operand mentions
/// it. This is a finite unused-writer proof, never evaluation of source regexes.
fn unconsumed_uri_flags(
    source: &Report,
    ids: &[usize],
    journal_logging: bool,
) -> Option<std::collections::BTreeSet<usize>> {
    let mut writers = std::collections::BTreeSet::new();
    let mut flags = std::collections::BTreeSet::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if name(source, r) != "setenvif" {
            continue;
        }
        let [attribute, pattern, flag] = args(source, r.id) else {
            return None;
        };
        let prefix = pattern.strip_prefix('^')?;
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
            || attribute != "Request_URI"
            || !prefix.starts_with('/')
            || prefix.len() > 256
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'))
            || flag.is_empty()
            || flag.len() > 64
            // Apache core reads this flag implicitly, without a source operand.
            || flag.eq_ignore_ascii_case("nokeepalive")
            || !flag.as_bytes()[0].is_ascii_alphabetic() && !flag.starts_with('_')
            || !flag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || writers.len() == 32
        {
            return None;
        }
        writers.insert(r.id);
        flags.insert(flag);
    }
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if writers.contains(&r.id) {
            continue;
        }
        // The global logging contract independently replaces these exact
        // declarations, including their source-only environment conditions.
        if journal_logging && super::logging::supports(source, r) {
            continue;
        }
        if args(source, r.id).iter().any(|operand| {
            flags.iter().any(|flag| {
                operand
                    .as_bytes()
                    .windows(flag.len())
                    .any(|part| part.eq_ignore_ascii_case(flag.as_bytes()))
            })
        }) {
            return None;
        }
    }
    Some(writers)
}
