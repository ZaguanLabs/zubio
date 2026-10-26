use std::net::IpAddr;

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version, header};

/// Inspect framing before removing hop-by-hop fields. Never erase evidence.
pub(in crate::server) fn framing(
    headers: &HeaderMap,
    version: Version,
) -> Result<Option<u64>, StatusCode> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let length = lengths.next();
    if lengths.next().is_some() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let mut codings = headers.get_all(header::TRANSFER_ENCODING).iter();
    if let Some(coding) = codings.next()
        && (length.is_some()
            || codings.next().is_some()
            || version != Version::HTTP_11
            || !coding.as_bytes().eq_ignore_ascii_case(b"chunked"))
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    length
        .map(|length| {
            if length.is_empty() || !length.as_bytes().iter().all(u8::is_ascii_digit) {
                return Err(StatusCode::BAD_GATEWAY);
            }
            length
                .to_str()
                .ok()
                .and_then(|length| length.parse().ok())
                .ok_or(StatusCode::BAD_GATEWAY)
        })
        .transpose()
}

pub(in crate::server) fn sanitize(mut headers: HeaderMap) -> Result<HeaderMap, StatusCode> {
    let mut nominated = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        for token in value
            .to_str()
            .map_err(|_| StatusCode::BAD_GATEWAY)?
            .split(',')
        {
            nominated.push(
                HeaderName::from_bytes(token.trim().as_bytes())
                    .map_err(|_| StatusCode::BAD_GATEWAY)?,
            );
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::CONTENT_LENGTH,
        header::UPGRADE,
        header::TE,
        header::TRAILER,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
    ] {
        headers.remove(name);
    }
    for name in ["proxy-connection", "keep-alive"] {
        headers.remove(name);
    }
    Ok(headers)
}

fn discarded_request_field(name: &str) -> bool {
    // CGI-based backends normalize underscores and dashes to the same names.
    // Strip identity/hop aliases before reconstructing trusted metadata.
    let canonical = if name.contains('_') {
        std::borrow::Cow::Owned(name.replace('_', "-"))
    } else {
        std::borrow::Cow::Borrowed(name)
    };
    let name = canonical.as_ref();
    name.starts_with("x-forwarded-")
        || name.starts_with("sec-websocket-")
        || [
            "forwarded",
            "x-real-ip",
            "x-original-url",
            "x-rewrite-url",
            "x-ssl-client-cert",
            "x-authenticated-user",
            "x-remote-user",
            "connection",
            "transfer-encoding",
            "content-length",
            "upgrade",
            "te",
            "trailer",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "keep-alive",
            "expect",
        ]
        .contains(&name)
}

pub(in crate::server) fn request(
    headers: HeaderMap,
    authority: &str,
    public_authority: &str,
    peer: IpAddr,
    secure: bool,
    reuse: bool,
) -> Result<HeaderMap, StatusCode> {
    let mut headers = sanitize(headers).map_err(|_| StatusCode::BAD_REQUEST)?;
    let discard: Vec<_> = headers
        .keys()
        .filter(|name| discarded_request_field(name.as_str()))
        .cloned()
        .collect();
    for name in discard {
        headers.remove(name);
    }
    headers.remove(header::EXPECT);
    headers.remove(header::HOST);
    let value =
        |value: &str| HeaderValue::from_str(value).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR);
    headers.insert(header::HOST, value(authority)?);
    headers.insert("x-forwarded-for", value(&peer.to_string())?);
    let scheme = if secure { "https" } else { "http" };
    headers.insert("x-forwarded-proto", HeaderValue::from_static(scheme));
    headers.insert("x-forwarded-host", value(public_authority)?);
    let forwarded_peer = match peer {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("\"[{ip}]\""),
    };
    headers.insert(
        "forwarded",
        value(&format!(
            "for={forwarded_peer};proto={scheme};host=\"{public_authority}\""
        ))?,
    );
    if !reuse {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    Ok(headers)
}

pub(in crate::server) fn closes(headers: &HeaderMap, version: Version) -> bool {
    let tokens = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .collect::<Vec<_>>();
    tokens
        .iter()
        .any(|token| token.eq_ignore_ascii_case("close"))
        || (version == Version::HTTP_10
            && !tokens
                .iter()
                .any(|token| token.eq_ignore_ascii_case("keep-alive")))
}
