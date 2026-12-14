//! Deliberate metadata-only logging replacement, never an Apache log executor.
use super::{args, name, parent_name};
use crate::discovery::{Report, Rule, SourceKind};
use std::path::{Component, Path};

fn scope(source: &Report, r: &Rule) -> bool {
    !r.block && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn file(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && value != "syslog"
        && !value.ends_with('/')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
        && !value.split('/').any(|part| matches!(part, "." | ".."))
        && Path::new(value)
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
}

// Recognize the reviewed field vocabulary; never evaluate it or copy values
// into native output. Unknown fields and expression programs remain blocking.
fn format(mut value: &str) -> bool {
    if value.is_empty()
        || value.len() > 4096
        || value.contains('$')
        || !value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return false;
    }
    while !value.is_empty() {
        if let Some(rest) = value.strip_prefix('%') {
            let token = [
                ">s",
                "{Referer}i",
                "{User-Agent}i",
                "{User-agent}i",
                "{BALANCER_WORKER_NAME}e",
                "%",
                "a",
                "h",
                "l",
                "u",
                "t",
                "s",
                "b",
                "B",
                "m",
                "r",
                "U",
                "H",
                "v",
                "I",
                "O",
            ]
            .into_iter()
            .find(|token| rest.starts_with(token));
            let Some(token) = token else {
                return false;
            };
            value = &rest[token.len()..];
        } else if let Some(rest) = value.strip_prefix('\\') {
            let Some(byte) = rest.bytes().next() else {
                return false;
            };
            if !matches!(byte, b'\\' | b'"' | b'n' | b'r' | b't') {
                return false;
            }
            value = &rest[1..];
        } else {
            value = &value[1..];
        }
    }
    true
}

fn level(value: &str) -> bool {
    matches!(
        value,
        "emerg"
            | "alert"
            | "crit"
            | "error"
            | "warn"
            | "notice"
            | "info"
            | "debug"
            | "trace1"
            | "trace2"
            | "trace3"
            | "trace4"
            | "trace5"
            | "trace6"
            | "trace7"
            | "trace8"
    )
}

fn named_format(source: &Report, r: &Rule, nickname: &str) -> bool {
    if !identifier(nickname) {
        return false;
    }
    for parent in [r.parent, None] {
        let mut declarations = source.rules.iter().filter(|other| {
            other.parent == parent
                && scope(source, other)
                && name(source, other) == "logformat"
                && matches!(args(source, other.id), [_, label] if label == nickname)
        });
        if let Some(declaration) = declarations.next() {
            return declarations.next().is_none() && format(&args(source, declaration.id)[0]);
        }
    }
    false
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if source.source_kind != SourceKind::Apache
        || !scope(source, r)
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
    {
        return false;
    }
    let a = args(source, r.id);
    match name(source, r).as_str() {
        "errorlog" => matches!(a, [path] if file(path)),
        "logformat" => {
            matches!(a, [template, nickname] if format(template) && identifier(nickname))
        }
        "customlog" => {
            matches!(a, [path, template] | [path, template, _]
                if file(path)
                    && (if template.contains('%') { format(template) } else { named_format(source, r, template) })
                    && a.get(2).is_none_or(|condition| condition.strip_prefix("env=")
                        .is_some_and(|key| identifier(key.strip_prefix('!').unwrap_or(key)))))
        }
        "loglevel" => {
            !a.is_empty()
                && a.len() <= 32
                && a.iter().all(|value| {
                    level(value)
                        || value
                            .split_once(':')
                            .is_some_and(|(module, setting)| identifier(module) && level(setting))
                })
        }
        _ => false,
    }
}
