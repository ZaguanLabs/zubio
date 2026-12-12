//! Finite reviewed filename-denial templates covered by native path admission.
use super::{args, name, parent_name};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) fn rules(source: &Report) -> BTreeSet<usize> {
    let mut result = BTreeSet::new();
    if source.source_kind != SourceKind::Apache {
        return result;
    }
    for block in &source.rules {
        if !block.block
            || !matches!(block.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(block.parent.is_none()
                || matches!(
                    parent_name(source, block).as_deref(),
                    Some("virtualhost" | "directory")
                ))
        {
            continue;
        }
        let [pattern] = args(source, block.id) else {
            continue;
        };
        let known = match name(source, block).as_str() {
            "files" => matches!(pattern.as_str(), ".ht*" | ".user.ini"),
            "filesmatch" => matches!(
                pattern.as_str(),
                r"^\."
                    | r"^\.(env|git)"
                    | r"^\.(?:htaccess|user\.ini)$"
                    | r"\.(bak|old|orig|save|swp|sql|sql\.gz|log|env)$"
            ),
            _ => false,
        };
        if !known {
            continue;
        }
        let mut denied = None;
        let mut complete = true;
        for child in source.rules.iter().filter(|r| r.parent == Some(block.id)) {
            // Observed false branches have no discovered children; observed
            // true branches have already supplied effective direct children.
            if matches!(
                child.code,
                "S_MODULE_TRUE" | "S_MODULE_FALSE" | "S_DIRECTIVE_TRUE" | "S_DIRECTIVE_FALSE"
            ) {
                continue;
            }
            if !child.block
                && name(source, child) == "require"
                && matches!(child.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                && args(source, child.id) == ["all", "denied"]
                && denied.replace(child.id).is_none()
            {
                continue;
            }
            complete = false;
            break;
        }
        if complete && let Some(denied) = denied {
            result.extend([block.id, denied]);
        }
    }
    result
}
