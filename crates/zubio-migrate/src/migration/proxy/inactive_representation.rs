//! Apache 2.4 root-proxy representation facts; no sniffing or SSI is enabled.
use super::{args, name, parent_name, rule};
use crate::discovery::{Report, Rule, SourceKind};
use std::collections::BTreeSet;

fn ordinary(r: &Rule) -> bool {
    matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
}

fn path(value: &str) -> bool {
    let relative = value.strip_prefix('/').unwrap_or(value);
    !relative.is_empty()
        && value.len() <= 8192
        && relative.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

pub(super) fn rules(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    if source.source_kind != SourceKind::Apache {
        return BTreeSet::new();
    }
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            if !ordinary(r)
                || r.block
                || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
            {
                return false;
            }
            match name(source, r).as_str() {
                // magic_find_ct declines APR_NOFILE before opening a resource or
                // inspecting response bytes. The compiler never opens the unused startup database.
                "mimemagicfile" => matches!(args(source,r.id),[value] if path(value)),
                _ => false,
            }
        })
        .map(|r| r.id)
        .collect()
}
