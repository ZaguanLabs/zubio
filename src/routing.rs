//! Request-target policy. Protocol parsing remains the HTTP library's job.

use http::{HeaderMap, StatusCode, Uri, Version, header};

use crate::config::{Route, Site};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub route_path: String,
    pub file_path: String,
}

impl Target {
    pub(crate) fn merge_slashes(&mut self) {
        for path in [&mut self.route_path, &mut self.file_path] {
            let mut slash = false;
            path.retain(|c| {
                let keep = c != '/' || !slash;
                slash = c == '/';
                keep
            });
        }
    }
}

pub(crate) fn target(path: &str) -> Result<Target, StatusCode> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut unreserved = Vec::with_capacity(path.len());
    let bytes = path.as_bytes();
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex);
            let lo = bytes.get(i + 2).copied().and_then(hex);
            let value = hi
                .zip(lo)
                .map(|(hi, lo)| hi * 16 + lo)
                .ok_or(StatusCode::BAD_REQUEST)?;
            if value < 0x20 || value == 0x7f || matches!(value, b'/' | b'\\') {
                return Err(StatusCode::BAD_REQUEST);
            }
            if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
                unreserved.push(value);
            } else {
                unreserved.extend_from_slice(bytes.get(i..i + 3).ok_or(StatusCode::BAD_REQUEST)?);
            }
            i += 3;
        } else {
            if byte <= 0x20 || byte == 0x7f || matches!(byte, b'\\' | b'#' | b'?') {
                return Err(StatusCode::BAD_REQUEST);
            }
            unreserved.push(byte);
            i += 1;
        }
    }
    let path = String::from_utf8(unreserved).map_err(|_| StatusCode::BAD_REQUEST)?;
    if path.contains("//") && path.split('/').any(|p| matches!(p, "." | "..")) {
        // URI empty segments and filesystem separator collapsing can disagree
        // about the parent removed. Reject this ambiguous combination.
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut segments = Vec::new();
    let mut parts = path
        .get(1..)
        .ok_or(StatusCode::BAD_REQUEST)?
        .split('/')
        .peekable();
    while let Some(segment) = parts.next() {
        match segment {
            "." => {
                if parts.peek().is_none() {
                    segments.push("");
                }
            }
            ".." => {
                if segments.pop().is_none() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                if parts.peek().is_none() {
                    segments.push("");
                }
            }
            _ => segments.push(segment),
        }
    }
    let route_path = format!("/{}", segments.join("/"));
    let mut decoded = Vec::with_capacity(route_path.len());
    let mut bytes = route_path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hi = bytes.next().and_then(hex).ok_or(StatusCode::BAD_REQUEST)?;
            let lo = bytes.next().and_then(hex).ok_or(StatusCode::BAD_REQUEST)?;
            decoded.push(hi * 16 + lo);
        } else {
            decoded.push(byte);
        }
    }
    let file_path = String::from_utf8(decoded).map_err(|_| StatusCode::BAD_REQUEST)?;
    if file_path.chars().any(char::is_control) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Target {
        route_path,
        file_path,
    })
}

/// Encode the already validated, once-decoded path using RFC 3986 path
/// characters. Canonical proxy mode also merges adjacent path separators.
pub(crate) fn canonical_proxy_path(target: &Target) -> String {
    canonical_path(target, false)
}

pub(crate) fn canonical_redirect_path(target: &Target) -> String {
    canonical_path(target, true)
}

fn canonical_path(target: &Target, lowercase_hex: bool) -> String {
    let mut output = String::with_capacity(target.file_path.len());
    let mut slash = false;
    for byte in target.file_path.bytes() {
        if byte == b'/' && slash {
            continue;
        }
        slash = byte == b'/';
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'/'
                    | b':'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            )
        {
            output.push(char::from(byte));
        } else {
            output.push('%');
            let digit = |n: u8| {
                char::from(if n < 10 {
                    b'0' + n
                } else {
                    (if lowercase_hex { b'a' } else { b'A' }) + n - 10
                })
            };
            output.push(digit(byte >> 4));
            output.push(digit(byte & 15));
        }
    }
    output
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn request_authority<'a>(
    headers: &'a HeaderMap,
    uri: &'a Uri,
    version: Version,
) -> Result<&'a str, StatusCode> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = if version == Version::HTTP_2 {
        let authority = uri.authority().ok_or(StatusCode::BAD_REQUEST)?;
        if let Some(host) = host {
            let host = host.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if !host.eq_ignore_ascii_case(authority.as_str()) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        authority.as_str()
    } else {
        if uri.scheme().is_some() || uri.authority().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        host.ok_or(StatusCode::BAD_REQUEST)?
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
    };
    if !crate::config::valid_authority(authority) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(authority)
}

pub(crate) fn hostname(
    headers: &HeaderMap,
    uri: &Uri,
    version: Version,
) -> Result<String, StatusCode> {
    let authority = request_authority(headers, uri, version)?;
    let authority = authority
        .parse::<http::uri::Authority>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(authority.host().trim_end_matches('.').to_ascii_lowercase())
}

/// Names were already matched to the owning site. Preserve spelling/aliases,
/// while refusing a client-selected public port outside the declared origin.
pub(crate) fn validated_request_authority(
    headers: &HeaderMap,
    uri: &Uri,
    version: Version,
    origin: &str,
) -> Result<String, StatusCode> {
    let raw = request_authority(headers, uri, version)?;
    let authority = raw
        .parse::<http::uri::Authority>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let origin = origin
        .parse::<Uri>()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let default_port = if origin.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    if authority.port_u16().unwrap_or(default_port) != origin.port_u16().unwrap_or(default_port) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(raw.to_owned())
}

pub(crate) fn select<'a>(site: &'a Site, path: &str) -> Option<(usize, &'a Route)> {
    site.routes
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            let route = entry.get_ref();
            if route.exact.as_deref() == Some(path) {
                Some((true, path.len(), index, route))
            } else if route
                .prefix
                .as_deref()
                .is_some_and(|prefix| path_prefix(path, prefix))
            {
                Some((
                    false,
                    route.prefix.as_ref().map_or(0, String::len),
                    index,
                    route,
                ))
            } else {
                None
            }
        })
        .max_by_key(|(exact, length, _, _)| (*exact, *length))
        .map(|(_, _, index, route)| (index, route))
}

pub(crate) fn path_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| prefix.ends_with('/') || rest.starts_with('/'))
}

pub(crate) fn protected(path: &str, allowed_well_known: &[String]) -> bool {
    path.trim_start_matches('/')
        .split('/')
        .enumerate()
        .any(|(index, segment)| {
            if segment.starts_with('.') {
                return !(index == 0
                    && segment == ".well-known"
                    && allowed_well_known.iter().any(|p| path_prefix(path, p)));
            }
            let lower = segment.to_ascii_lowercase();
            lower.ends_with('~')
                || [
                    ".bak", ".backup", ".old", ".orig", ".swp", ".swo", ".sql", ".sqlite", ".db",
                    ".toml", ".conf", ".ini", ".yaml", ".yml", ".pem", ".key", ".p12", ".pfx",
                ]
                .iter()
                .any(|e| lower.ends_with(e))
                || [
                    "config.php",
                    "wp-config.php",
                    "composer.json",
                    "composer.lock",
                    "package.json",
                    "package-lock.json",
                    "yarn.lock",
                    "cargo.lock",
                ]
                .contains(&lower.as_str())
        })
}

pub(crate) fn script_source(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".phar", ".inc",
    ]
    .iter()
    .any(|e| lower.ends_with(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoding_occurs_once_and_cannot_introduce_structural_escapes() -> Result<(), StatusCode> {
        let value = target("/a/%2E%2e/public%20file")?;
        assert_eq!(value.route_path, "/public%20file");
        assert_eq!(value.file_path, "/public file");
        assert_eq!(target("/%252e%252e/file")?.file_path, "/%2e%2e/file");
        assert_eq!(target("/a//b")?.route_path, "/a//b");
        for invalid in [
            "/../file",
            "/.%2e/file",
            "/a//../file",
            "/file%2fsecret",
            "/file%5csecret",
            "/%00",
            "/%FF",
            "/%",
            "/%0g",
            "//host/path",
        ] {
            assert!(target(invalid).is_err(), "accepted {invalid}");
        }
        Ok(())
    }

    #[test]
    fn secret_and_script_policies_use_the_filesystem_representation() -> Result<(), StatusCode> {
        assert!(protected(&target("/%2eenv")?.file_path, &[]));
        assert!(protected("/assets/settings.CONF", &[]));
        assert!(protected("/.well-known/acme-challenge/token", &[]));
        let allowed = vec!["/.well-known/acme-challenge/".into()];
        assert!(!protected("/.well-known/acme-challenge/token", &allowed));
        assert!(protected("/.well-known/acme-challenge/.secret", &allowed));
        assert!(protected("/.well-known/private", &allowed));
        assert!(script_source("/INDEX.PHP"));
        assert!(!path_prefix("/apple", "/app"));
        assert!(path_prefix("/app/child", "/app"));
        Ok(())
    }
}
