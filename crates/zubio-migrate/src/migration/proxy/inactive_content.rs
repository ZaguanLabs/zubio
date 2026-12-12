//! Narrow inactive declarations for an independently proven root HTTP proxy.
//! These values never become regexes, paths, URLs or handler options at runtime.
use super::{args, name, parent_name, rule};
use crate::discovery::{Report, Rule, SourceKind};
use std::collections::BTreeSet;

fn ordinary(r: &Rule) -> bool {
    matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
}

fn server(source: &Report, r: &Rule) -> bool {
    r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost")
}

fn directory_match(source: &Report, r: &Rule) -> bool {
    r.block
        && ordinary(r)
        && server(source, r)
        && name(source, r) == "directorymatch"
        && matches!(args(source,r.id), [pattern] if matches!(pattern.as_str(),
            ".*" | "^/.*$" | "/\\.(git|svn|hg)(/|$)"))
}

fn filename(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn pattern(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'*' | b'?' | b'~' | b'#')
        })
}

fn icon_path(s: &str) -> bool {
    s.len() <= 1024 && crate::config::valid_redirect_prefix(s)
}

fn icon(s: &str) -> bool {
    if let Some((alt, path)) = s
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .and_then(|s| s.split_once(','))
    {
        !alt.is_empty()
            && alt.len() <= 32
            && alt
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            && icon_path(path)
    } else {
        icon_path(s)
    }
}

fn options(values: &[String]) -> bool {
    let Some(first) = values.first() else {
        return false;
    };
    if first.eq_ignore_ascii_case("none") {
        return values.len() == 1;
    }
    let relative = first.starts_with(['+', '-']);
    values.len() <= 32
        && values.iter().all(|v| {
            v.starts_with(['+', '-']) == relative
                && ["FancyIndexing", "HTMLTable", "VersionSort"]
                    .iter()
                    .any(|known| {
                        v.strip_prefix(['+', '-'])
                            .unwrap_or(v)
                            .eq_ignore_ascii_case(known)
                    })
        })
}

fn autoindex(source: &Report, r: &Rule) -> bool {
    if r.block || !server(source, r) {
        return false;
    }
    let a = args(source, r.id);
    match name(source, r).as_str() {
        "indexoptions" => options(a),
        "headername" | "readmename" => matches!(a,[v] if filename(v)),
        "defaulticon" => matches!(a,[v] if icon_path(v)),
        "indexignore" => {
            !a.is_empty()
                && a.len() <= 32
                && a.iter().all(|v| {
                    pattern(v)
                        || v.len() <= 255
                            && v.split_once(',')
                                .is_some_and(|(stem, suffix)| pattern(stem) && pattern(suffix))
                })
        }
        "addicon" | "addiconbyencoding" | "addiconbytype" => {
            if !(2..=33).contains(&a.len()) || !icon(&a[0]) {
                return false;
            }
            let n = name(source, r);
            a[1..].iter().all(|v| match n.as_str() {
                "addicon" => pattern(v) || matches!(v.as_str(), "^^DIRECTORY^^" | "^^BLANKICON^^"),
                "addiconbyencoding" => pattern(v),
                _ => v
                    .split_once('/')
                    .is_some_and(|(kind, subtype)| pattern(kind) && pattern(subtype)),
            })
        }
        _ => false,
    }
}

pub(super) fn rules(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    if source.source_kind != SourceKind::Apache {
        return BTreeSet::new();
    }
    ids.iter().filter_map(|id|rule(source,*id)).filter(|r| {
        if !ordinary(r) {return false;}
        directory_match(source,r) || autoindex(source,r) || !r.block
            && name(source,r)=="require"
            && matches!(args(source,r.id),[all,decision] if all=="all" && matches!(decision.as_str(),"granted"|"denied"))
            && r.parent.and_then(|id|rule(source,id)).is_some_and(|parent|directory_match(source,parent))
    }).map(|r|r.id).collect()
}
