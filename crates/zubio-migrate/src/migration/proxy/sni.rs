//! Explicit replacement of Apache cross-vhost compatibility with native isolation.
use super::{args, name};
use crate::discovery::{Report, SourceKind};

pub(super) fn rule(source: &Report) -> Option<usize> {
    if source.source_kind != SourceKind::Apache {
        return None;
    }
    let mut declarations = source
        .rules
        .iter()
        .filter(|r| name(source, r) == "sslvhostsnipolicy");
    let rule = declarations.next()?;
    // Repeated or unresolved declarations retain their source-policy gate.
    if declarations.next().is_some() {
        return None;
    }
    (!rule.block
        && rule.parent.is_none()
        && matches!(rule.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && matches!(args(source, rule.id), [value] if ["strict", "secure", "authonly", "insecure"].iter().any(|known| value.eq_ignore_ascii_case(known)))
    ).then_some(rule.id)
}
