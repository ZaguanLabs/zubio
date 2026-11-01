use std::collections::BTreeSet;

use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, uri::Authority};
use serde::Deserialize;

use super::Issue;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema_version: u32,
    #[serde(default)]
    disposable: bool,
    #[serde(default = "request_timeout")]
    request_timeout_ms: u64,
    #[serde(default = "run_timeout")]
    run_timeout_ms: u64,
    #[serde(default = "body_limit")]
    body_bytes: u64,
    cases: Vec<SourceCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceCase {
    id: String,
    authority: String,
    method: String,
    path: String,
    expected_status: u16,
    expected_body_sha256: Option<String>,
    request_body: Option<String>,
    request_body_base64: Option<String>,
    #[serde(default)]
    headers: Vec<SourceHeader>,
    #[serde(default)]
    compare_headers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceHeader {
    name: String,
    value: String,
}

pub(super) struct Manifest {
    pub disposable: bool,
    pub request_timeout_ms: u64,
    pub run_timeout_ms: u64,
    pub body_bytes: u64,
    pub cases: Vec<Case>,
}

pub(super) struct Case {
    pub id: String,
    pub authority: HeaderValue,
    pub server_name: rustls::pki_types::ServerName<'static>,
    pub method: Method,
    pub request_body: Bytes,
    pub uri: Uri,
    pub expected_status: u16,
    pub expected_body_sha256: Option<String>,
    pub headers: HeaderMap,
    pub compare_headers: Vec<HeaderName>,
}

fn request_timeout() -> u64 {
    10_000
}
fn run_timeout() -> u64 {
    60_000
}
fn body_limit() -> u64 {
    1_048_576
}

// These checks cannot be disabled by omitting them in a supplied manifest.
const HEADERS: &[&str] = &[
    "location",
    "set-cookie",
    "content-type",
    "content-length",
    "content-encoding",
    "cache-control",
    "etag",
    "last-modified",
    "accept-ranges",
    "content-range",
    "www-authenticate",
    "vary",
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
];

pub(super) fn authority(value: &str) -> Result<Authority, ()> {
    let parsed = value.parse::<Authority>().map_err(|_| ())?;
    if value.len() > 255 || value.contains('@') {
        return Err(());
    }
    // http::Authority::port() returns None for both absent and invalid ports.
    // Inspect the suffix so an invalid explicit port cannot become a default.
    let suffix = value.strip_prefix(parsed.host()).ok_or(())?;
    if !suffix.is_empty() {
        let port = suffix.strip_prefix(':').ok_or(())?;
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok().is_none_or(|p| p == 0)
        {
            return Err(());
        }
    }
    Ok(parsed)
}

pub(super) fn compile(bytes: &[u8], disposable: bool) -> Result<Manifest, Issue> {
    let invalid = || Issue {
        code: "E_VERIFY_MANIFEST",
        case: None,
    };
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    // Parser diagnostics can quote credentials; expose only a stable issue code.
    let source: Document = toml::from_str(text).map_err(|_| invalid())?;
    if source.disposable != disposable {
        return Err(Issue {
            code: "E_VERIFY_DISPOSABLE",
            case: None,
        });
    }
    if source.schema_version != 1
        || source.cases.is_empty()
        || source.cases.len() > 128
        || !(10..=60_000).contains(&source.request_timeout_ms)
        || !(10..=900_000).contains(&source.run_timeout_ms)
        || source.request_timeout_ms > source.run_timeout_ms
        || !(1..=16_777_216).contains(&source.body_bytes)
    {
        return Err(invalid());
    }
    let mut ids = BTreeSet::new();
    let mut cases = Vec::new();
    for (index, case) in source.cases.into_iter().enumerate() {
        let invalid = || Issue {
            code: "E_VERIFY_CASE",
            case: Some(index + 1),
        };
        if case.id.is_empty()
            || case.id.len() > 64
            || !case
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || !ids.insert(case.id.clone())
            || !(200..=599).contains(&case.expected_status)
        {
            return Err(invalid());
        }
        let method = case.method.parse::<Method>().map_err(|_| invalid())?;
        let read_only = matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
        if !source.disposable
            && (!read_only || case.request_body.is_some() || case.request_body_base64.is_some())
        {
            return Err(Issue {
                code: "E_VERIFY_READ_ONLY",
                case: Some(index + 1),
            });
        }
        if !read_only
            && !matches!(
                method.as_str(),
                "POST"
                    | "PUT"
                    | "PATCH"
                    | "DELETE"
                    | "MKCOL"
                    | "PROPFIND"
                    | "PROPPATCH"
                    | "COPY"
                    | "MOVE"
                    | "LOCK"
                    | "UNLOCK"
                    | "REPORT"
            )
        {
            return Err(invalid());
        }
        let request_body = match (case.request_body, case.request_body_base64) {
            (Some(body), None) => body.into_bytes(),
            (None, Some(body)) => base64::engine::general_purpose::STANDARD
                .decode(body)
                .map_err(|_| invalid())?,
            (None, None) => Vec::new(),
            (Some(_), Some(_)) => return Err(invalid()),
        };
        if request_body.len() > 65_536 || method == Method::HEAD && !request_body.is_empty() {
            return Err(invalid());
        }
        let authority = authority(&case.authority).map_err(|_| invalid())?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let server_name =
            rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| invalid())?;
        let uri = case.path.parse::<Uri>().map_err(|_| invalid())?;
        if case.path.len() > 8192
            || !case.path.starts_with('/')
            || case.path.starts_with("//")
            || case.path.contains('#')
            || uri.scheme().is_some()
            || uri.authority().is_some()
        {
            return Err(invalid());
        }
        if case.expected_body_sha256.as_ref().is_some_and(|value| {
            value.len() != 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            return Err(invalid());
        }
        if case.headers.len() > 64 || case.compare_headers.len() > 32 {
            return Err(invalid());
        }
        let mut headers = HeaderMap::new();
        let mut bytes = 0usize;
        for header in case.headers {
            bytes = bytes
                .saturating_add(header.name.len())
                .saturating_add(header.value.len());
            let name = header.name.parse::<HeaderName>().map_err(|_| invalid())?;
            if matches!(
                name.as_str(),
                "host"
                    | "connection"
                    | "content-length"
                    | "transfer-encoding"
                    | "upgrade"
                    | "expect"
                    | "te"
                    | "trailer"
                    | "proxy-connection"
                    | "keep-alive"
            ) || bytes > 16_384
            {
                return Err(invalid());
            }
            let mut value = header.value.parse::<HeaderValue>().map_err(|_| invalid())?;
            value.set_sensitive(true);
            headers.append(name, value);
        }
        let mut compare_headers = BTreeSet::new();
        for header in HEADERS
            .iter()
            .copied()
            .chain(case.compare_headers.iter().map(String::as_str))
        {
            let name = header.parse::<HeaderName>().map_err(|_| invalid())?;
            compare_headers.insert(name.as_str().to_owned());
        }
        cases.push(Case {
            id: case.id,
            authority: case.authority.parse().map_err(|_| invalid())?,
            server_name,
            method,
            request_body: Bytes::from(request_body),
            uri,
            expected_status: case.expected_status,
            expected_body_sha256: case.expected_body_sha256,
            headers,
            compare_headers: compare_headers
                .into_iter()
                .map(|name| name.parse().map_err(|_| invalid()))
                .collect::<Result<_, _>>()?,
        });
    }
    Ok(Manifest {
        disposable: source.disposable,
        request_timeout_ms: source.request_timeout_ms,
        run_timeout_ms: source.run_timeout_ms,
        body_bytes: source.body_bytes,
        cases,
    })
}
