//! Complete finite sections excluded by an unchanged document-root namespace.
use super::{Report, args, directory, name, rule};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

fn excludes(pattern: &str, root: &Path) -> bool {
    if !pattern.contains('*') {
        let path = Path::new(pattern);
        return !root.starts_with(path) && !path.starts_with(root);
    }
    // The caller accepts only the reviewed single whole-component star grammar.
    // A mismatch in the shared prefix excludes both ancestor and descendant
    // intersections. A short root with a potentially matching descendant fails.
    pattern
        .split('/')
        .skip(1)
        .zip(root.iter().skip(1))
        .any(|(part, component)| part != "*" && component != part)
}

pub(in super::super) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    markdown: bool,
    retire_userdir_glob: bool,
) -> BTreeSet<usize> {
    if !super::namespace(source, ids, markdown) {
        return BTreeSet::new();
    }
    let Some(root) = super::root(source, scope, ids) else {
        return BTreeSet::new();
    };
    // Enabled or uncertain UserDir translation could reach a disjoint tree.
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        name(source, r) == "userdir"
            && (r.block
                || r.parent.is_some()
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || args(source, r.id) != ["disabled"])
    }) {
        return BTreeSet::new();
    }
    let methods = super::super::super::inactive_method_directories::rules(source, ids);
    let mut children = BTreeMap::<usize, Vec<_>>::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if let Some(parent) = r.parent {
            children.entry(parent).or_default().push(r);
        }
    }
    let sections: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            r.block
                && name(source, r) == "directory"
                && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                && (r.parent.is_none() || r.parent == Some(scope))
                && args(source, r.id).len() == 1
                && (directory(source, r) || methods.contains(&r.id))
                && (excludes(&args(source, r.id)[0], root)
                    || (retire_userdir_glob && methods.contains(&r.id)))
        })
        .collect();
    if sections.len() > 128 {
        return BTreeSet::new();
    }
    let mut result = BTreeSet::new();
    for section in sections {
        let local = children.get(&section.id).map(Vec::as_slice).unwrap_or(&[]);
        if local.iter().all(|r| {
            !r.block
                && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                && (methods.contains(&section.id) && methods.contains(&r.id)
                    || super::super::supports(source, r)
                    || super::supports_options(source, r)
                    || super::super::super::response_headers::supports(source, r))
        }) {
            result.insert(section.id);
            result.extend(local.iter().map(|r| r.id));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn whole_component_glob_exclusion_never_assumes_matching_subtrees_are_absent() {
        for root in ["/srv/site", "/home/u/public_html-other", "/home/u/private"] {
            assert!(excludes("/home/*/public_html", Path::new(root)));
        }
        for root in [
            "/",
            "/home",
            "/home/u",
            "/home/u/public_html",
            "/home/u/public_html/nested",
        ] {
            assert!(!excludes("/home/*/public_html", Path::new(root)));
        }
    }
}
