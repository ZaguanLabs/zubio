//! Compile one complete root front-controller program to fixed native checks.
use super::super::{Issue, args, issue, name, normal, rule};
use crate::{config::UrlMatch, discovery::Report};
use std::collections::BTreeSet;

pub(in crate::migration::proxy) struct Guard {
    pub rule: usize,
    pub prefix: String,
    pub kind: &'static str,
    pub insensitive: bool,
}
pub(super) struct Plan {
    pub rules: BTreeSet<usize>,
    pub guards: Vec<Guard>,
    pub front_controller: bool,
}

// A bounded finite-language parser, never a regex executor. Only ASCII literals,
// escaped dots, concatenation and noncapturing alternatives are supported.
pub(in crate::migration::proxy) fn finite(pattern: &str) -> Option<Vec<String>> {
    fn alternatives(input: &[u8], pos: &mut usize, depth: usize) -> Option<Vec<String>> {
        if depth > 3 {
            return None;
        }
        let mut choices = Vec::new();
        loop {
            let mut words = vec![String::new()];
            while let Some(&byte) = input.get(*pos) {
                if matches!(byte, b'|' | b')') {
                    break;
                }
                let tails = if input.get(*pos..(*pos + 3)) == Some(b"(?:") {
                    *pos += 3;
                    let tails = alternatives(input, pos, depth + 1)?;
                    if input.get(*pos) != Some(&b')') {
                        return None;
                    }
                    *pos += 1;
                    tails
                } else {
                    let byte = if input.get(*pos..(*pos + 2)) == Some(b"\\.") {
                        *pos += 2;
                        b'.'
                    } else if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'~') {
                        *pos += 1;
                        byte
                    } else {
                        return None;
                    };
                    vec![char::from(byte).to_string()]
                };
                if words.len().checked_mul(tails.len())? > 16 {
                    return None;
                }
                words = words
                    .iter()
                    .flat_map(|head| tails.iter().map(move |tail| format!("{head}{tail}")))
                    .collect();
                if words.iter().any(|s| s.len() > 64) {
                    return None;
                }
            }
            if words.iter().any(String::is_empty) || choices.len() + words.len() > 16 {
                return None;
            }
            choices.extend(words);
            if input.get(*pos) != Some(&b'|') {
                break;
            }
            *pos += 1;
        }
        Some(choices)
    }
    if pattern.len() > 1024 {
        return None;
    }
    let mut nesting = 0usize;
    for byte in pattern.bytes() {
        match byte {
            b'(' => nesting = nesting.checked_add(1)?,
            b')' => nesting = nesting.checked_sub(1)?,
            b'|' if nesting == 0 => return None,
            _ => {}
        }
    }
    let mut pos = 0;
    let result = alternatives(pattern.as_bytes(), &mut pos, 0)?;
    (pos == pattern.len() && result.iter().all(|s| !s.starts_with('.'))).then_some(result)
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    root: &str,
    primary: &str,
    levels: &[Option<usize>],
    policy: Option<&str>,
) -> Result<Plan, Issue> {
    let mut result = Plan {
        rules: BTreeSet::new(),
        guards: Vec::new(),
        front_controller: false,
    };
    let Some(policy) = policy else {
        return Ok(result);
    };
    if policy == "zubio_php_noop_rewrite_v1" {
        let program: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| name(source, r).starts_with("rewrite"))
            .collect();
        let [engine] = program.as_slice() else {
            return Err(issue(
                scope,
                Some(scope),
                "E_PHP_APPLICATION_REWRITE",
                "zubio_php_noop_rewrite_v1 requires exactly one bare RewriteEngine On with no RewriteCond or RewriteRule directives",
            ));
        };
        if engine.block
            || name(source, engine) != "rewriteengine"
            || !matches!(engine.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(engine.parent == Some(scope) || levels.contains(&engine.parent))
            || !matches!(args(source, engine.id), [v] if v.eq_ignore_ascii_case("on"))
        {
            return Err(issue(
                scope,
                Some(engine.id),
                "E_PHP_APPLICATION_REWRITE",
                "zubio_php_noop_rewrite_v1 requires an unconditional RewriteEngine On at vhost or root Directory scope",
            ));
        }
        result.rules.insert(engine.id);
        return Ok(result);
    }
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_PHP_APPLICATION_REWRITE",
            "require zubio_php_root_front_controller_v1 and one complete ordered literal-root RewriteEngine On, finite denial rules, !-f/!-d conditions and a fixed approved primary script with QSA,L; additional rewrites, flags, substitutions and inheritance remain blocked",
        )
    };
    if policy != "zubio_php_root_front_controller_v1"
        || !super::super::super::static_files::rewrite_enabled(source, ids, levels)
    {
        return Err(fail());
    }
    let mut program: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r).starts_with("rewrite"))
        .collect();
    program.sort_by_key(|r| r.id);
    if !(5..=20).contains(&program.len()) {
        return Err(fail());
    }
    let parent = program[0]
        .parent
        .and_then(|id| rule(source, id))
        .ok_or_else(fail)?;
    if !parent.block
        || name(source, parent) != "directory"
        || !(parent.parent.is_none() || parent.parent == Some(scope))
        || !matches!(args(source,parent.id),[p] if normal(p) && p==root)
        || program.iter().any(|r| {
            r.block
                || r.parent != Some(parent.id)
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
        })
        || name(source, program[0]) != "rewriteengine"
        || !matches!(args(source,program[0].id),[v] if v.eq_ignore_ascii_case("on"))
    {
        return Err(fail());
    }
    let end = program.len();
    for (row, test) in [(program[end - 3], "!-f"), (program[end - 2], "!-d")] {
        if name(source, row) != "rewritecond"
            || args(source, row.id) != ["%{REQUEST_FILENAME}", test]
        {
            return Err(fail());
        }
    }
    let [pattern, target, flags] = args(source, program[end - 1].id) else {
        return Err(fail());
    };
    if name(source, program[end - 1]) != "rewriterule"
        || pattern != "^"
        || flags != "[QSA,L]"
        || format!("/{target}") != primary
        || target.contains('/')
        || !target.ends_with(".php")
    {
        return Err(fail());
    }
    for row in &program[1..end - 3] {
        let [pattern, target, flags] = args(source, row.id) else {
            return Err(fail());
        };
        let insensitive = flags == "[F,L,NC]";
        if name(source, row) != "rewriterule" || target != "-" || !(insensitive || flags == "[F,L]")
        {
            return Err(fail());
        }
        let (paths, kind) = if pattern == r"(^|/)\." && !insensitive {
            (vec!["/".to_owned()], UrlMatch::HiddenSegments)
        } else if let Some(inner) = pattern
            .strip_prefix('^')
            .and_then(|p| p.strip_suffix("(?:/|$)"))
        {
            (
                finite(inner)
                    .ok_or_else(fail)?
                    .into_iter()
                    .map(|s| format!("/{s}"))
                    .collect(),
                UrlMatch::Prefix,
            )
        } else if let Some(inner) = pattern.strip_prefix('^').and_then(|p| p.strip_suffix('$')) {
            (
                finite(inner)
                    .ok_or_else(fail)?
                    .into_iter()
                    .map(|s| format!("/{s}"))
                    .collect(),
                UrlMatch::Exact,
            )
        } else {
            return Err(fail());
        };
        for prefix in paths {
            if result.guards.len() >= 32 || !crate::config::valid_redirect_prefix(&prefix) {
                return Err(fail());
            }
            result.guards.push(Guard {
                rule: row.id,
                prefix,
                kind: match kind {
                    UrlMatch::Prefix => "prefix",
                    UrlMatch::Exact => "exact",
                    UrlMatch::HiddenSegments => "hidden_segments",
                    UrlMatch::Literal => return Err(fail()),
                },
                insensitive,
            });
        }
    }
    if result.guards.is_empty() {
        return Err(fail());
    }
    result.rules.extend(program.iter().map(|r| r.id));
    result.front_controller = true;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::finite;
    #[test]
    fn finite_patterns_expand_only_bounded_literal_alternatives() {
        assert_eq!(
            finite(r"(?:composer\.(?:json|lock)|README\.md)"),
            Some(vec![
                "composer.json".into(),
                "composer.lock".into(),
                "README.md".into()
            ])
        );
        for pattern in [
            ".*",
            "a+",
            "a|b",
            "(?:a|)",
            "a$",
            "(?i:a)",
            "(a|b)",
            r"a\d",
            r"\.env",
            "a/b",
            "(?:a|b){2}",
        ] {
            assert!(finite(pattern).is_none(), "{pattern}");
        }
        assert!(
            finite(&format!(
                "(?:{})",
                std::iter::repeat_n("a", 17).collect::<Vec<_>>().join("|")
            ))
            .is_none()
        );
    }
}
