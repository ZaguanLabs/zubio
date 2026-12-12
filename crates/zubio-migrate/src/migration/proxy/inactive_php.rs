//! Complete reviewed PHP FilesMatch handlers bypassed by root proxy storage mapping.
use super::{args, name, parent_name, rule};
use crate::discovery::{Report, Rule, SourceKind};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Children<'a> {
    first: Option<&'a Rule>,
    multiple: bool,
}

fn ordinary(r: &Rule) -> bool {
    matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
}

fn handler(value: &str) -> bool {
    let Some((socket, authority)) = value
        .strip_prefix("proxy:unix:")
        .and_then(|v| v.split_once('|'))
    else {
        return false;
    };
    matches!(authority, "fcgi://localhost" | "fcgi://localhost/")
        && socket.len() <= 107
        && socket.strip_prefix('/').is_some_and(|path| {
            !path.is_empty()
                && path.split('/').all(|part| {
                    !matches!(part, "" | "." | "..")
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                })
        })
}

pub(super) fn rules(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    collect(source, ids, false)
}

pub(super) fn retirable_v2(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    collect(source, ids, true)
}

fn collect(source: &Report, ids: &[usize], v2: bool) -> BTreeSet<usize> {
    if source.source_kind != SourceKind::Apache {
        return BTreeSet::new();
    }
    let mut sections = BTreeMap::new();
    for section in ids.iter().filter_map(|id| rule(source, *id)) {
        let safe_comment = v2
            && section.code == "R_APACHE_SECTION_SUFFIX"
            && section
                .id
                .checked_sub(1)
                .and_then(|i| source.captured.get(i))
                .is_some_and(|c| c.id == section.id && c.safe_open_comment_suffix);
        if !(ordinary(section) || safe_comment)
            || !section.block
            || name(source, section) != "filesmatch"
            || !(section.parent.is_none()
                || parent_name(source, section).as_deref() == Some("virtualhost"))
            || !matches!(args(source,section.id),[pattern] if matches!(pattern.as_str(),r"\.php$"|r"\.(php|phar)$")
                || v2 && pattern==r"\.(php|phtml)$")
        {
            continue;
        }
        sections.insert(section.id, Children::default());
    }
    // Index direct children once instead of rescanning all IDs per section.
    // Memory is bounded by eligible sections and lookup work is logarithmic.
    for child in ids.iter().filter_map(|id| rule(source, *id)) {
        if let Some(children) = child.parent.and_then(|p| sections.get_mut(&p))
            && children.first.replace(child).is_some()
        {
            children.multiple = true;
        }
    }
    let mut result = BTreeSet::new();
    for (section, children) in sections {
        let Some(child) = children.first else {
            continue;
        };
        // The complete section must qualify, including unknown extra children.
        if children.multiple
            || !ordinary(child)
            || child.block
            || name(source, child) != "sethandler"
            || !matches!(args(source,child.id),[value] if handler(value) || v2 && value.eq_ignore_ascii_case("none"))
        {
            continue;
        }
        result.insert(section);
        result.insert(child.id);
    }
    result
}
