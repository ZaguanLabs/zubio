//! Explicit service replacement; never copy Apache identities or execute settings.
use super::{args, name, parent_name};
use crate::discovery::{Report, Rule, SourceKind};

fn server(source: &Report, r: &Rule) -> bool {
    source.source_kind == SourceKind::Apache
        && !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
}

fn account(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && !value.eq_ignore_ascii_case("root")
        && value
            .as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

fn mailbox(value: &str) -> bool {
    if value.len() > 254 || !value.is_ascii() {
        return false;
    }
    let value = value.strip_prefix("mailto:").unwrap_or(value);
    let Some((local, host)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'%' | b'+' | b'-'))
        && !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub(super) fn trace_disabled(source: &Report, r: &Rule) -> bool {
    server(source, r)
        && name(source, r) == "traceenable"
        && matches!(args(source,r.id),[value] if value.eq_ignore_ascii_case("off"))
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if !server(source, r) {
        return false;
    }
    let [value] = args(source, r.id) else {
        return false;
    };
    match name(source, r).as_str() {
        "user" | "group" => r.parent.is_none() && account(value),
        "gracefulshutdowntimeout" => {
            r.parent.is_none()
                && !value.is_empty()
                && value.bytes().all(|c| c.is_ascii_digit())
                && value.parse::<u32>().is_ok_and(|n| n <= 86400)
        }
        "enablesendfile" | "enablemmap" => {
            value.eq_ignore_ascii_case("on") || value.eq_ignore_ascii_case("off")
        }
        "servertokens" => {
            r.parent.is_none()
                && (value.eq_ignore_ascii_case("prod") || value.eq_ignore_ascii_case("productonly"))
        }
        "serversignature" => value.eq_ignore_ascii_case("off"),
        "serveradmin" => mailbox(value),
        _ => false,
    }
}
