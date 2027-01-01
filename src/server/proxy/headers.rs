use std::{fmt::Write, net::IpAddr};

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version, header};

pub(in crate::server) use crate::framing::response as framing;

/// RFC 9110 §7.6.2. Only called for OPTIONS on HTTP gateway routes, after
/// access checks and before handing an upload to either transport.
pub(in crate::server) fn prepare_options(headers: &mut HeaderMap) -> Option<StatusCode> {
    let mut fields = headers.get_all(header::MAX_FORWARDS).iter();
    let digits = fields.next()?.as_bytes().trim_ascii();
    if fields.next().is_some() || digits.is_empty() {
        return Some(StatusCode::BAD_REQUEST);
    }
    // The grammar permits arbitrarily many digits. Keep validating after
    // saturation, then cap the *outgoing* count after subtracting one.
    let mut hops = 0u64;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return Some(StatusCode::BAD_REQUEST);
        }
        hops = hops
            .saturating_mul(10)
            .saturating_add(u64::from(byte - b'0'));
    }
    if hops == 0 {
        return Some(StatusCode::NO_CONTENT);
    }
    let remaining = u32::try_from(hops - 1).unwrap_or(u32::MAX);
    headers.insert(header::MAX_FORWARDS, HeaderValue::from(remaining));
    None
}

/// Record the received protocol, without disclosing host names or software.
pub(in crate::server) fn via(version: Version) -> Result<HeaderValue, StatusCode> {
    match version {
        Version::HTTP_10 => Ok(HeaderValue::from_static("1.0 gateway")),
        Version::HTTP_11 => Ok(HeaderValue::from_static("1.1 gateway")),
        Version::HTTP_2 => Ok(HeaderValue::from_static("2 gateway")),
        _ => Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED),
    }
}

#[inline]
fn is_hop_by_hop_or_framing(name: &str) -> bool {
    match name.as_bytes().first().copied() {
        Some(b'c') => matches!(name, "content-length" | "connection"),
        Some(b't') => matches!(name, "transfer-encoding" | "te" | "trailer"),
        Some(b'p') => matches!(
            name,
            "proxy-authenticate" | "proxy-authorization" | "proxy-connection"
        ),
        Some(b'u') => name == "upgrade",
        Some(b'k') => name == "keep-alive",
        _ => false,
    }
}

pub(in crate::server) fn sanitize(mut headers: HeaderMap) -> Result<HeaderMap, StatusCode> {
    if headers.is_empty() {
        return Ok(headers);
    }
    if headers.contains_key(header::CONNECTION) {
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
        headers.remove(header::CONNECTION);
    }
    // Single scan avoids 9 unconditional hash lookups on typical clean responses.
    let mut has_other = false;
    let mut has_content_length = false;
    for name in headers.keys() {
        let s = name.as_str();
        if s == "content-length" {
            has_content_length = true;
        } else if is_hop_by_hop_or_framing(s) {
            has_other = true;
            break;
        }
    }
    if has_content_length && !has_other {
        headers.remove(header::CONTENT_LENGTH);
    } else if has_other {
        for name in [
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
        headers.remove("proxy-connection");
        headers.remove("keep-alive");
    }
    Ok(headers)
}

fn discarded_request_field(name: &str) -> bool {
    // CGI-based backends normalize underscores and dashes to the same names.
    // Strip identity/hop aliases before reconstructing trusted metadata.
    // Fast-path: headers are already lowercase ASCII in `http::HeaderName`.
    let canonical = if name.as_bytes().contains(&b'_') {
        std::borrow::Cow::Owned(name.replace('_', "-"))
    } else {
        std::borrow::Cow::Borrowed(name)
    };
    let name = canonical.as_ref();
    let bytes = name.as_bytes();
    match bytes.first().copied() {
        Some(b'x') => {
            name.starts_with("x-forwarded-")
                || matches!(
                    name,
                    "x-real-ip"
                        | "x-zubio-verified-agent"
                        | "x-zubio-admin-token"
                        | "x-zubio-verified-bot"
                        | "x-zubio-agent-tier"
                        | "x-original-url"
                        | "x-rewrite-url"
                        | "x-ssl-client-cert"
                        | "x-authenticated-user"
                        | "x-remote-user"
                )
        }
        Some(b's') => name.starts_with("sec-websocket-"),
        Some(b'c') => matches!(
            name,
            "cf-connecting-ip"
                | "cf-connecting-ipv6"
                | "cf-visitor"
                | "connection"
                | "content-length"
        ),
        Some(b'f') => matches!(name, "forwarded" | "front-end-https"),
        Some(b't') => matches!(
            name,
            "true-client-ip" | "transfer-encoding" | "te" | "trailer"
        ),
        Some(b'p') => matches!(
            name,
            "proxy-authenticate" | "proxy-authorization" | "proxy-connection"
        ),
        Some(b'u') => name == "upgrade",
        Some(b'k') => name == "keep-alive",
        Some(b'e') => name == "expect",
        _ => false,
    }
}

pub(in crate::server) struct RequestForward<'a> {
    pub(in crate::server) authority: &'a HeaderValue,
    pub(in crate::server) public_authority: &'a str,
    pub(in crate::server) public_authority_header: &'a HeaderValue,
    pub(in crate::server) peer: IpAddr,
    pub(in crate::server) secure: bool,
    pub(in crate::server) reuse: bool,
    pub(in crate::server) underscore_headers: crate::config::UnderscoreHeaders,
}

pub(in crate::server) fn request(
    mut headers: HeaderMap,
    forward: RequestForward<'_>,
) -> Result<HeaderMap, StatusCode> {
    let RequestForward {
        authority,
        public_authority,
        public_authority_header,
        peer,
        secure,
        reuse,
        underscore_headers,
    } = forward;
    match underscore_headers {
        crate::config::UnderscoreHeaders::Allow => {}
        crate::config::UnderscoreHeaders::Reject => {
            if headers
                .keys()
                .any(|name| name.as_str().as_bytes().contains(&b'_'))
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        crate::config::UnderscoreHeaders::Strip => {
            if headers
                .keys()
                .any(|name| name.as_str().as_bytes().contains(&b'_'))
            {
                let drop_names: Vec<_> = headers
                    .keys()
                    .filter(|name| name.as_str().as_bytes().contains(&b'_'))
                    .cloned()
                    .collect();
                for name in drop_names {
                    headers.remove(name);
                }
            }
        }
    }
    if headers.contains_key(header::CONNECTION) {
        let mut nominated = Vec::new();
        for value in headers.get_all(header::CONNECTION) {
            for token in value
                .to_str()
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .split(',')
            {
                nominated.push(
                    HeaderName::from_bytes(token.trim().as_bytes())
                        .map_err(|_| StatusCode::BAD_REQUEST)?,
                );
            }
        }
        for name in nominated {
            headers.remove(name);
        }
        headers.remove(header::CONNECTION);
    }
    if headers
        .keys()
        .any(|name| discarded_request_field(name.as_str()))
    {
        let discard: Vec<_> = headers
            .keys()
            .filter(|name| discarded_request_field(name.as_str()))
            .cloned()
            .collect();
        for name in discard {
            headers.remove(name);
        }
    }
    // RFC 9113 section 8.2.3 requires split cookies to be joined before
    // forwarding into HTTP/1. Preserve their bytes and order, including repeats.
    if headers.get_all(header::COOKIE).iter().nth(1).is_some() {
        let mut cookie = Vec::new();
        for (index, value) in headers.get_all(header::COOKIE).iter().enumerate() {
            if index > 0 {
                cookie.extend_from_slice(b"; ");
            }
            cookie.extend_from_slice(value.as_bytes());
        }
        let mut value = HeaderValue::from_bytes(&cookie).map_err(|_| StatusCode::BAD_REQUEST)?;
        value.set_sensitive(true);
        headers.insert(header::COOKIE, value);
    }
    headers.insert(header::HOST, authority.clone());
    let scheme = if secure { "https" } else { "http" };
    const FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
    const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
    const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
    headers.insert(FORWARDED_PROTO, HeaderValue::from_static(scheme));
    headers.insert(FORWARDED_HOST, public_authority_header.clone());

    // Format peer IP on the stack once and reuse for both `x-forwarded-for` and `forwarded`.
    struct StackBuf<const N: usize> {
        buf: [u8; N],
        len: usize,
    }
    impl<const N: usize> StackBuf<N> {
        fn new() -> Self {
            Self {
                buf: [0u8; N],
                len: 0,
            }
        }
        fn push_bytes(&mut self, bytes: &[u8]) -> bool {
            if self.len + bytes.len() > N {
                return false;
            }
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            true
        }
        fn as_slice(&self) -> &[u8] {
            &self.buf[..self.len]
        }
    }
    impl<const N: usize> Write for StackBuf<N> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            if self.push_bytes(s.as_bytes()) {
                Ok(())
            } else {
                Err(std::fmt::Error)
            }
        }
    }

    let mut ip_buf = StackBuf::<64>::new();
    write!(&mut ip_buf, "{peer}").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let xff = HeaderValue::from_bytes(ip_buf.as_slice())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    headers.insert(FORWARDED_FOR, xff);

    let mut fwd = StackBuf::<320>::new();
    let ok = fwd.push_bytes(b"for=")
        && match peer {
            IpAddr::V4(_) => fwd.push_bytes(ip_buf.as_slice()),
            IpAddr::V6(_) => {
                fwd.push_bytes(b"\"[")
                    && fwd.push_bytes(ip_buf.as_slice())
                    && fwd.push_bytes(b"]\"")
            }
        }
        && fwd.push_bytes(b";proto=")
        && fwd.push_bytes(scheme.as_bytes())
        && fwd.push_bytes(b";host=\"")
        && fwd.push_bytes(public_authority.as_bytes())
        && fwd.push_bytes(b"\"");
    let forwarded_header = if ok {
        HeaderValue::from_bytes(fwd.as_slice()).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    } else {
        let mut s = String::with_capacity(ip_buf.len + public_authority.len() + 28);
        let _ = match peer {
            IpAddr::V4(_) => write!(
                &mut s,
                "for={peer};proto={scheme};host=\"{public_authority}\""
            ),
            IpAddr::V6(_) => write!(
                &mut s,
                "for=\"[{peer}]\";proto={scheme};host=\"{public_authority}\""
            ),
        };
        HeaderValue::from_str(&s).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    };
    headers.insert(header::FORWARDED, forwarded_header);
    if !reuse {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    Ok(headers)
}

pub(super) fn client_ip_header(
    headers: &mut HeaderMap,
    name: &str,
    peer: IpAddr,
) -> Result<(), StatusCode> {
    let aliases = headers
        .keys()
        .filter(|key| {
            key.as_str()
                .bytes()
                .map(|b| if b == b'_' { b'-' } else { b })
                .eq(name.bytes())
        })
        .cloned()
        .collect::<Vec<_>>();
    for key in aliases {
        headers.remove(key);
    }
    let name =
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    headers.insert(
        name,
        HeaderValue::from_str(&peer.to_string()).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    Ok(())
}

pub(in crate::server) fn closes(headers: &HeaderMap, version: Version) -> bool {
    if version == Version::HTTP_10 {
        // Never pool HTTP/1.0 upstream connections (avoids Hyper silently dropping
        // chunked request bodies on reused HTTP/1.0 keep-alive sockets).
        return true;
    }
    for value in headers.get_all(header::CONNECTION) {
        if let Ok(value) = value.to_str() {
            for token in value.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    return true;
                }
            }
        }
    }
    false
}
