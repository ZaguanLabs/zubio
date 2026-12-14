//! Unconsumed local Authorization captures; never an application environment engine.
use super::{args, environment, name, parent_name, request_headers, response_headers, rule};
use crate::discovery::{Report, Rule, SourceKind};
use std::collections::BTreeSet;

pub(super) fn capture(source: &Report, r: &Rule) -> bool {
    !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && name(source, r) == "setenvifnocase"
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        && matches!(args(source,r.id),[attribute,pattern,target]
            if matches!(attribute.as_str(),"Authorization"|"^Authorization$")
            && matches!(pattern.as_str(),"(.+)"|"(.*)") && target=="HTTP_AUTHORIZATION=$1")
}

pub(super) fn php_capture(source: &Report, r: &Rule) -> bool {
    capture(source, r)
        || (!r.block
            && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            && name(source, r) == "setenvif"
            && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
            && matches!(args(source,r.id),[attribute,pattern,target]
                if matches!(attribute.as_str(),"Authorization"|"^Authorization$")
                && matches!(pattern.as_str(),"(.+)"|"(.*)") && target=="HTTP_AUTHORIZATION=$1"))
}

pub(super) fn reference(text: &str) -> bool {
    let needle = b"HTTP_AUTHORIZATION";
    text.as_bytes()
        .windows(needle.len())
        .any(|part| part.eq_ignore_ascii_case(needle))
}

pub(super) fn includes_disabled(source: &Report, r: &Rule) -> bool {
    if r.block
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
    {
        return false;
    }
    let a = args(source, r.id);
    if matches!(a,[v] if v.eq_ignore_ascii_case("none")) {
        return true;
    }
    let Some(first) = a.first() else {
        return false;
    };
    let relative = first.starts_with(['+', '-']);
    (1..=8).contains(&a.len())
        && a.iter().all(|v| {
            v.starts_with(['+', '-']) == relative
                && match v
                    .strip_prefix(['+', '-'])
                    .unwrap_or(v)
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "includes" | "includesnoexec" => v.starts_with('-'),
                    "execcgi"
                    | "followsymlinks"
                    | "indexes"
                    | "multiviews"
                    | "symlinksifownermatch" => true,
                    _ => false,
                }
        })
}

pub(super) fn rules(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    rules_with_identity(source, ids, &BTreeSet::new())
}

pub(super) fn rules_with_identity(
    source: &Report,
    ids: &[usize],
    identity: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    rules_with_options(source, ids, identity, false)
}

pub(super) fn rules_with_options(
    source: &Report,
    ids: &[usize],
    identity: &BTreeSet<usize>,
    v2_headers: bool,
) -> BTreeSet<usize> {
    if source.source_kind != SourceKind::Apache {
        return BTreeSet::new();
    }
    let captures: BTreeSet<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| capture(source, r))
        .map(|r| r.id)
        .collect();
    if captures.is_empty() || captures.len() > 32 {
        return BTreeSet::new();
    }
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if captures.contains(&r.id) {
            continue;
        }
        let a = args(source, r.id);
        if a.iter().any(|v| reference(v)) {
            return BTreeSet::new();
        }
        let n = name(source, r);
        let uncertain = match n.as_str() {
            "options" => !includes_disabled(source, r),
            // A disabled INCLUDES parser cannot read response-body env references.
            // The independent SSI metadata/output gate is deliberately retained.
            "addoutputfilter" => {
                r.block
                    || !matches!(a,[filter,extension] if filter=="INCLUDES" && matches!(extension.as_str(),"shtml"|".shtml"))
            }
            "header" => {
                !(response_headers::supports(source, r)
                    || (v2_headers && response_headers::supports_v2(source, r))
                    || identity.contains(&r.id))
            }
            "requestheader" => {
                !(request_headers::supports(source, r)
                    || identity.contains(&r.id)
                        && (request_headers::derived_field(source, r).is_some()
                            || request_headers::client_ip_operand(source, r).is_some()
                            || request_headers::xff_or_docs_rule(source, r)))
            }
            "setenvif" | "addoutputfilterbytype" => !identity.contains(&r.id),
            "setenv" => !environment::supports(source, r),
            "require" => {
                !matches!(a,[v] if v=="local")
                    && !matches!(a,[provider,value] if provider=="all" && matches!(value.as_str(),"granted"|"denied"))
            }
            "authmerging" => !matches!(a,[v] if v.eq_ignore_ascii_case("off")),
            "ifmodule" | "ifdirective" => !matches!(
                r.code,
                "S_MODULE_TRUE" | "S_DIRECTIVE_TRUE" | "S_MODULE_FALSE" | "S_DIRECTIVE_FALSE"
            ),
            "if" | "elseif" | "else" | "ifdefine" | "ifversion" | "iffile" | "ifsection"
            | "sslrequire" => true,
            _ => {
                n.starts_with("setenv")
                    || n.starts_with("browsermatch")
                    || n.starts_with("auth")
                    || n.starts_with("ssi")
                    || n.starts_with("filter")
                    || matches!(
                        n.as_str(),
                        "passenv"
                            | "unsetenv"
                            | "xbithack"
                            | "setoutputfilter"
                            | "addoutputfilterbytype"
                            | "removeoutputfilter"
                            | "addinputfilter"
                            | "setinputfilter"
                            | "removeinputfilter"
                    )
            }
        };
        if uncertain {
            return BTreeSet::new();
        }
    }
    captures
}
