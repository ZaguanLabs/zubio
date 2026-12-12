//! Complete physical Directory method policies skipped by proxy map-to-storage.
use super::{args, name, parent_name, rule};
use crate::discovery::{Report, SourceKind};
use std::collections::{BTreeMap, BTreeSet};

fn physical_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    if path.len() > 8192 || !path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    let mut stars = 0;
    path[1..].split('/').all(|part| {
        if part == "*" {
            stars += 1;
            return stars <= 1;
        }
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

fn methods(a: &[String]) -> bool {
    matches!(a,[provider,rest @ ..] if provider=="method" && (1..=7).contains(&rest.len())
        && rest.iter().all(|m| matches!(m.as_str(),"GET"|"HEAD"|"POST"|"PUT"|"DELETE"|"PATCH"|"OPTIONS"))
        && rest.iter().collect::<BTreeSet<_>>().len()==rest.len())
}

fn overrides(a: &[String]) -> bool {
    if matches!(a,[v] if v.eq_ignore_ascii_case("all") || v.eq_ignore_ascii_case("none")) {
        return true;
    }
    (1..=5).contains(&a.len())
        && a.iter().all(|v| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "authconfig" | "fileinfo" | "indexes" | "limit" | "options"
            )
        })
        && a.iter()
            .map(|v| v.to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
            .len()
            == a.len()
}

fn options(a: &[String]) -> bool {
    if matches!(a,[v] if v.eq_ignore_ascii_case("all") || v.eq_ignore_ascii_case("none")) {
        return true;
    }
    let Some(first) = a.first() else {
        return false;
    };
    let relative = first.starts_with(['+', '-']);
    (1..=8).contains(&a.len())
        && a.iter().all(|v| {
            v.starts_with(['+', '-']) == relative
                && matches!(
                    v.strip_prefix(['+', '-'])
                        .unwrap_or(v)
                        .to_ascii_lowercase()
                        .as_str(),
                    "execcgi"
                        | "followsymlinks"
                        | "includes"
                        | "includesnoexec"
                        | "indexes"
                        | "multiviews"
                        | "symlinksifownermatch"
                )
        })
        && a.iter()
            .map(|v| v.strip_prefix(['+', '-']).unwrap_or(v).to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
            .len()
            == a.len()
}

struct Section {
    rules: BTreeSet<usize>,
    method: bool,
    overrides: bool,
    options: bool,
    valid: bool,
}

pub(super) fn rules(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    if source.source_kind != SourceKind::Apache {
        return BTreeSet::new();
    }
    let mut sections = BTreeMap::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if !r.block
            || name(source, r) != "directory"
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
            || !matches!(args(source,r.id),[path] if physical_path(path))
        {
            continue;
        }
        if sections.len() == 128 {
            return BTreeSet::new();
        }
        sections.insert(
            r.id,
            Section {
                rules: BTreeSet::from([r.id]),
                method: false,
                overrides: false,
                options: false,
                valid: true,
            },
        );
    }
    // Direct-child indexing keeps work logarithmic and each section holds at most four IDs.
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        let Some(s) = r.parent.and_then(|p| sections.get_mut(&p)) else {
            continue;
        };
        if !s.valid {
            continue;
        }
        let a = args(source, r.id);
        let accepted = !r.block
            && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            && match name(source, r).as_str() {
                "require" => methods(a) && !std::mem::replace(&mut s.method, true),
                "allowoverride" => overrides(a) && !std::mem::replace(&mut s.overrides, true),
                "options" => options(a) && !std::mem::replace(&mut s.options, true),
                _ => false,
            };
        if accepted {
            s.rules.insert(r.id);
        } else {
            s.valid = false;
        }
    }
    sections
        .into_values()
        .filter(|s| s.valid && s.method)
        .flat_map(|s| s.rules)
        .collect()
}
