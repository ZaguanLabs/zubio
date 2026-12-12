//! Explicit public metadata, rendered once per immutable site generation.
use crate::{config::AgentPolicy, static_files::Representation, streaming::Payload};
use bytes::Bytes;
use headers::{HeaderMapExt, IfMatch, IfNoneMatch};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};

pub(crate) const MAX_TOTAL_BYTES: usize = 1024 * 1024;
const MAX_SITE_BYTES: usize = 16384;
pub(crate) fn path(path: &str) -> bool {
    matches!(path, "/llms.txt" | "/.well-known/llms.txt")
}
fn text(value: &str, maximum: usize) -> bool {
    value.len() <= maximum
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}
fn local_path(value: &str) -> bool {
    value.starts_with('/')
        && !value.starts_with("//")
        && value.len() <= 512
        && !value.contains("//")
        && !value.split('/').any(|p| matches!(p, "." | ".."))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
}
fn escaped(value: &str) -> String {
    let mut output = String::new();
    for c in value.chars() {
        if matches!(
            c,
            '\\' | '`'
                | '*'
                | '_'
                | '{'
                | '}'
                | '['
                | ']'
                | '('
                | ')'
                | '<'
                | '>'
                | '!'
                | '#'
                | '|'
                | '~'
        ) {
            output.push('\\');
        }
        output.push(c);
    }
    output
}
pub(crate) fn render(policy: &AgentPolicy, origin: &str) -> Result<Vec<u8>, ()> {
    if policy.title.trim().is_empty()
        || !text(&policy.title, 128)
        || !text(&policy.description, 1024)
        || policy.markdown_paths.len() + policy.documentation_paths.len() > 64
        || !policy
            .markdown_paths
            .iter()
            .chain(&policy.documentation_paths)
            .all(|s| local_path(s))
        || policy
            .requests_per_minute
            .is_some_and(|n| !(1..=1_000_000).contains(&n))
        || policy
            .token_budget
            .is_some_and(|n| !(1..=1_000_000).contains(&n))
    {
        return Err(());
    }
    let mut output = format!("# {}\n", escaped(&policy.title));
    if !policy.description.is_empty() {
        output.push_str(&format!("\n> {}\n", escaped(&policy.description)));
    }
    output.push_str(&format!("\nCanonical origin: {origin}\n"));
    if let Some(n) = policy.requests_per_minute {
        output.push_str(&format!("\nRequested crawl budget: {n} requests/minute.\n"));
    }
    if let Some(n) = policy.token_budget {
        output.push_str(&format!("\nSuggested context budget: {n} tokens.\n"));
    }
    for (title, paths) in [
        ("Markdown", &policy.markdown_paths),
        ("Documentation", &policy.documentation_paths),
    ] {
        if paths.is_empty() {
            continue;
        }
        output.push_str(&format!("\n## {title}\n\n"));
        for path in paths {
            let link = format!(
                "- [{}]({}{path})\n",
                escaped(path),
                origin.trim_end_matches('/')
            );
            if output.len().saturating_add(link.len()) > MAX_SITE_BYTES {
                return Err(());
            }
            output.push_str(&link);
        }
    }
    if output.len() > MAX_SITE_BYTES {
        return Err(());
    }
    Ok(output.into_bytes())
}
pub(crate) fn representation(
    bytes: Bytes,
    method: &Method,
    request: &HeaderMap,
) -> Result<Representation, StatusCode> {
    let matched = request
        .typed_try_get::<IfMatch>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let none = request
        .typed_try_get::<IfNoneMatch>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let status = if matched.is_some_and(|m| !m.is_any()) {
        StatusCode::PRECONDITION_FAILED
    } else if none == Some(IfNoneMatch::any()) {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::OK
    };
    let mut headers = HeaderMap::with_capacity(4);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if status != StatusCode::NOT_MODIFIED {
        headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from(if status == StatusCode::OK {
                bytes.len()
            } else {
                0
            }),
        );
    }
    Ok(Representation {
        local_error: false,
        status,
        headers,
        close: false,
        payload: if method == Method::HEAD || status != StatusCode::OK {
            Payload::Empty
        } else {
            Payload::Bytes(bytes)
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> AgentPolicy {
        AgentPolicy {
            title: "Docs [safe]".into(),
            description: "Use <docs>".into(),
            markdown_paths: vec!["/docs/api_v1.md".into()],
            documentation_paths: vec!["/docs/".into()],
            requests_per_minute: Some(60),
            token_budget: Some(4096),
        }
    }
    #[test]
    fn metadata_is_bounded_escaped_and_uses_only_the_configured_origin()
    -> Result<(), Box<dyn std::error::Error>> {
        let text = String::from_utf8(
            render(&policy(), "https://canonical.test").map_err(|()| "render failed")?,
        )?;
        assert!(text.starts_with("# Docs \\[safe\\]"));
        assert!(text.contains("Use \\<docs\\>"));
        assert!(text.contains("https://canonical.test/docs/api_v1.md"));
        assert!(text.contains("60 requests/minute"));
        for path in [
            "//evil.test/",
            "/../secret",
            "/a//b",
            "/doc?secret=1",
            "/x%2fy",
            "/x)\\n[inject](https://evil.test)",
        ] {
            let mut policy = policy();
            policy.markdown_paths = vec![path.into()];
            assert!(render(&policy, "https://canonical.test").is_err());
        }
        let mut too_large = policy();
        too_large.title = "bad\r\nheader".into();
        assert!(render(&too_large, "https://canonical.test").is_err());
        Ok(())
    }
}
