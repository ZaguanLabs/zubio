//! Trusted frontend context, separate from caller-supplied HTTP headers.

use crate::protocol::invalid;
use std::{
    collections::BTreeSet,
    fmt, io,
    net::{IpAddr, SocketAddr},
};

/// Context supplied by an authenticated local frontend, never inferred from forwarding headers.
#[derive(Clone)]
pub struct FrontendContext {
    /// Actual frontend TLS state.
    pub secure: bool,
    /// Negotiated HTTP version.
    pub version: http::Version,
    /// Configured/validated public server name.
    pub server_name: String,
    /// Public origin port (which can differ from the private listener port).
    pub server_port: u16,
    /// Verified client identity and transport peer port chosen by the frontend policy.
    pub peer: SocketAddr,
    /// Actual frontend local address.
    pub local_address: IpAddr,
    /// Explicitly authorized credential forwarding. Empty by default at construction.
    pub authorization: String,
    /// Unique normalized application headers, excluding identity/framing/credential headers.
    pub headers: Vec<(String, String)>,
}

impl fmt::Debug for FrontendContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrontendContext")
            .field("secure", &self.secure)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

pub(crate) fn reserved(name: &str) -> bool {
    // CGI folds '-' and '_' together. Apply the identity denylist to that same namespace.
    let canonical = name.replace('_', "-");
    let name = canonical.as_str();
    matches!(
        name,
        "authorization"
            | "content-type"
            | "content-length"
            | "cookie"
            | "host"
            | "proxy"
            | "forwarded"
            | "front-end-https"
            | "x-real-ip"
            | "cf-connecting-ip"
            | "cf-connecting-ipv6"
            | "cf-visitor"
            | "true-client-ip"
            | "x-original-url"
            | "x-rewrite-url"
            | "x-authenticated-user"
            | "x-remote-user"
            | "x-ssl-client-cert"
            | "connection"
            | "transfer-encoding"
            | "trailer"
            | "upgrade"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
    ) || name.starts_with("x-forwarded-")
        || name.starts_with("x-zubio-")
}

pub(crate) fn environment_name(name: &str) -> io::Result<String> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(invalid());
    }
    Ok(format!(
        "HTTP_{}",
        name.replace('-', "_").to_ascii_uppercase()
    ))
}

fn clean(value: &str, limit: usize) -> bool {
    value.len() <= limit && !value.bytes().any(|b| b.is_ascii_control())
}

impl FrontendContext {
    pub(crate) fn protocol(&self) -> io::Result<&'static str> {
        match self.version {
            http::Version::HTTP_10 => Ok("HTTP/1.0"),
            http::Version::HTTP_11 => Ok("HTTP/1.1"),
            http::Version::HTTP_2 => Ok("HTTP/2.0"),
            _ => Err(invalid()),
        }
    }

    /// Validate explicit identities and prevent CGI name collisions or reserved header overrides.
    pub fn validate(&self) -> io::Result<()> {
        self.protocol()?;
        if self.server_port == 0
            || self.peer.port() == 0
            || self.server_name.is_empty()
            || !clean(&self.server_name, 255)
            || self.server_name.contains(['@', '/', '?', '#', ' '])
            || self.server_name.parse::<http::uri::Authority>().is_err()
            || !clean(&self.authorization, 4096)
            || self.headers.len() > 32
        {
            return Err(invalid());
        }
        let mut names = BTreeSet::new();
        for (name, value) in &self.headers {
            if reserved(name) || !clean(value, 4096) || !names.insert(environment_name(name)?) {
                return Err(invalid());
            }
            http::HeaderValue::from_bytes(value.as_bytes()).map_err(|_| invalid())?;
        }
        Ok(())
    }

    pub(crate) fn encoded_len(&self) -> io::Result<usize> {
        let mut total = 0usize;
        let mut add = |n: usize| -> io::Result<()> {
            total = total
                .checked_add(4)
                .and_then(|t| t.checked_add(n))
                .ok_or_else(invalid)?;
            Ok(())
        };
        add(if self.secure { 5 } else { 4 })?;
        add(self.protocol()?.len())?;
        add(self.server_name.len())?;
        add(decimal_len_u16(self.server_port))?;
        add(ip_str_len(self.peer.ip()))?;
        add(decimal_len_u16(self.peer.port()))?;
        add(ip_str_len(self.local_address))?;
        add(self.authorization.len())?;
        add(0)?;
        for (name, value) in &self.headers {
            add(name.len())?;
            add(value.len())?;
        }
        Ok(total)
    }

    pub(crate) fn encode_validated(&self, metadata: &mut Vec<u8>) -> io::Result<()> {
        use std::fmt::Write;
        push(metadata, if self.secure { "https" } else { "http" })?;
        push(metadata, self.protocol()?)?;
        push(metadata, &self.server_name)?;
        let mut num = String::with_capacity(48);
        let _ = write!(&mut num, "{}", self.server_port);
        push(metadata, &num)?;
        num.clear();
        let _ = write!(&mut num, "{}", self.peer.ip());
        push(metadata, &num)?;
        num.clear();
        let _ = write!(&mut num, "{}", self.peer.port());
        push(metadata, &num)?;
        num.clear();
        let _ = write!(&mut num, "{}", self.local_address);
        push(metadata, &num)?;
        push(metadata, &self.authorization)?;
        metadata.extend_from_slice(
            &u32::try_from(self.headers.len())
                .map_err(|_| invalid())?
                .to_be_bytes(),
        );
        for (name, value) in &self.headers {
            push(metadata, name)?;
            push(metadata, value)?;
        }
        Ok(())
    }

    pub(crate) fn decode(input: &mut &[u8]) -> io::Result<Self> {
        let scheme = take(input, 5)?;
        let secure = match scheme.as_str() {
            "https" => true,
            "http" => false,
            _ => return Err(invalid()),
        };
        let version = match take(input, 8)?.as_str() {
            "HTTP/1.0" => http::Version::HTTP_10,
            "HTTP/1.1" => http::Version::HTTP_11,
            "HTTP/2.0" => http::Version::HTTP_2,
            _ => return Err(invalid()),
        };
        let server_name = take(input, 255)?;
        let server_port = port(&take(input, 5)?)?;
        let address: IpAddr = take(input, 45)?.parse().map_err(|_| invalid())?;
        let peer_port = port(&take(input, 5)?)?;
        let local_address = take(input, 45)?.parse().map_err(|_| invalid())?;
        let authorization = take(input, 4096)?;
        if input.len() < 4 {
            return Err(invalid());
        }
        let count = u32::from_be_bytes(input[..4].try_into().map_err(|_| invalid())?);
        *input = &input[4..];
        if count > 32 {
            return Err(invalid());
        }
        let mut headers = Vec::new();
        for _ in 0..count {
            headers.push((take(input, 128)?, take(input, 4096)?));
        }
        let context = Self {
            secure,
            version,
            server_name,
            server_port,
            peer: SocketAddr::new(address, peer_port),
            local_address,
            authorization,
            headers,
        };
        context.validate()?;
        Ok(context)
    }
}

fn port(value: &str) -> io::Result<u16> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    value.parse().map_err(|_| invalid())
}

pub(crate) fn decimal_len_u16(n: u16) -> usize {
    if n >= 10_000 {
        5
    } else if n >= 1_000 {
        4
    } else if n >= 100 {
        3
    } else if n >= 10 {
        2
    } else {
        1
    }
}

fn ip_str_len(ip: IpAddr) -> usize {
    use std::fmt::Write;
    struct Counter(usize);
    impl Write for Counter {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 += s.len();
            Ok(())
        }
    }
    let mut counter = Counter(0);
    let _ = write!(&mut counter, "{ip}");
    counter.0
}

fn push(output: &mut Vec<u8>, value: &str) -> io::Result<()> {
    output.extend_from_slice(
        &u32::try_from(value.len())
            .map_err(|_| invalid())?
            .to_be_bytes(),
    );
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

pub(crate) fn take(input: &mut &[u8], limit: usize) -> io::Result<String> {
    if input.len() < 4 {
        return Err(invalid());
    }
    let size = usize::try_from(u32::from_be_bytes(
        input[..4].try_into().map_err(|_| invalid())?,
    ))
    .map_err(|_| invalid())?;
    *input = &input[4..];
    if size > limit || size > input.len() {
        return Err(invalid());
    }
    let field = std::str::from_utf8(&input[..size])
        .map_err(|_| invalid())?
        .to_owned();
    *input = &input[size..];
    if !clean(&field, limit) {
        return Err(invalid());
    }
    Ok(field)
}
