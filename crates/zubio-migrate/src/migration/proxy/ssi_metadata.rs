//! Metadata-only replacement for a disabled literal SSI output filter.
use super::{Issue, args, authorization_environment, issue, name, parent_name, rule};
use crate::discovery::{Report, SourceKind};

pub(super) struct Plan {
    pub rule: usize,
}

pub(super) fn plan(source: &Report, scope: usize, ids: &[usize]) -> Result<Plan, Issue> {
    let fail = |id, reason| issue(scope, Some(id), "E_SSI_METADATA_SCOPE", reason);
    if source.source_kind != SourceKind::Apache {
        return Err(fail(
            scope,
            "SSI metadata conversion requires Apache source",
        ));
    }
    let mut filter = None;
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        let n = name(source, r);
        let a = args(source, r.id);
        if n == "addoutputfilter" {
            if filter.is_some()
                || r.block
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
                || !matches!(a,[name,ext] if name=="INCLUDES" && matches!(ext.as_str(),"shtml"|".shtml"))
            {
                return Err(fail(
                    r.id,
                    "require exactly one ordinary global/vhost AddOutputFilter INCLUDES .shtml declaration without other filters",
                ));
            }
            filter = Some(r.id);
        } else if n == "options" && !authorization_environment::includes_disabled(source, r) {
            return Err(fail(
                r.id,
                "SSI execution must remain disabled; enabling, unknown or unresolved Options inheritance cannot qualify",
            ));
        } else if n.contains("filter")
            || n.starts_with("ssi")
            || n.starts_with("cache")
            || matches!(
                n.as_str(),
                "xbithack"
                    | "modmimeusepathinfo"
                    | "sethandler"
                    | "addhandler"
                    | "action"
                    | "errordocument"
                    | "fileetag"
            )
        {
            return Err(fail(
                r.id,
                "other filter, SSI/cache/handler/error-document policy prevents metadata-only qualification",
            ));
        }
    }
    filter.map(|rule| Plan { rule }).ok_or_else(|| {
        fail(
            scope,
            "SSI metadata contract needs one explicit INCLUDES .shtml declaration",
        )
    })
}
