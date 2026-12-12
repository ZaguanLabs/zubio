//! Version 2, one committed request per client connection. Lengths precede allocation.

use crate::context::{FrontendContext, environment_name, reserved, take};
use std::{collections::BTreeSet, fmt, io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Hard prototype ceilings, shared with the C worker.
pub const MAX_METADATA: usize = 16 * 1024;
/// Bodies are completely buffered, with no implicit disk spill.
pub const MAX_BODY: usize = 1024 * 1024;

/// Construct a bounded error that never includes request or application data.
pub fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid PHP companion frame")
}

/// Explicit HTTP metadata. Script selection and environment variables are not wire inputs.
pub struct Request {
    /// Uppercase supported method.
    pub method: String,
    /// Origin-form request target, including query.
    pub target: String,
    /// Content-Type or empty.
    pub content_type: String,
    /// Cookie or empty. Never logged.
    pub cookie: String,
    /// Public authority supplied by the trusted frontend.
    pub host: String,
    /// Typed frontend identity and explicitly admitted application headers.
    pub context: FrontendContext,
    /// Fully admitted request body.
    pub body: Vec<u8>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl Request {
    fn fields(&self) -> [&str; 5] {
        [
            &self.method,
            &self.target,
            &self.content_type,
            &self.cookie,
            &self.host,
        ]
    }

    /// Validate the deliberately narrow prototype request surface.
    pub fn validate(&self) -> io::Result<()> {
        self.context.validate()?;
        // Bound serialized metadata before a caller acquires any upstream transport.
        let encoded_context_len = self.context.encoded_len()?;
        let size = self
            .fields()
            .iter()
            .try_fold(encoded_context_len, |size, field| {
                size.checked_add(4 + field.len())
            })
            .ok_or_else(invalid)?;
        if size > MAX_METADATA {
            return Err(invalid());
        }
        if !matches!(
            self.method.as_str(),
            "GET"
                | "HEAD"
                | "POST"
                | "PUT"
                | "PATCH"
                | "DELETE"
                | "OPTIONS"
                | "PROPFIND"
                | "PROPPATCH"
                | "MKCOL"
                | "COPY"
                | "MOVE"
                | "LOCK"
                | "UNLOCK"
                | "REPORT"
                | "MKCALENDAR"
                | "ACL"
                | "SEARCH"
        ) || self.body.len() > MAX_BODY
        {
            return Err(invalid());
        }
        for (field, limit) in self.fields().into_iter().zip([16, 8192, 255, 4096, 255]) {
            if field.len() > limit || field.bytes().any(|byte| byte.is_ascii_control()) {
                return Err(invalid());
            }
        }
        if !self.target.starts_with('/')
            || self.target.starts_with("//")
            || self.target.contains(['#', ' '])
            || !self.target.is_ascii()
            || self.host.is_empty()
            || self.host.contains('@')
            || self.host.parse::<http::uri::Authority>().is_err()
        {
            return Err(invalid());
        }
        // Decode only to reject encoded control bytes. Do not reinterpret routing here.
        for window in self.target.as_bytes().windows(3) {
            if window[0] == b'%' {
                let hi = (window[1] as char).to_digit(16);
                let lo = (window[2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo)
                    && (hi * 16 + lo < 32 || hi * 16 + lo == 127)
                {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }

    /// Build from already validated frontend authority/context. Header hints never set TLS/peer.
    /// Authorization requires explicit opt-in; ambiguous singular fields fail even when dropped.
    pub fn from_http(
        method: &http::Method,
        target: &str,
        headers: &http::HeaderMap,
        mut context: FrontendContext,
        body: Vec<u8>,
        forward_authorization: bool,
    ) -> io::Result<Self> {
        let singular = |name: &str| -> io::Result<String> {
            let values: Vec<_> = headers.get_all(name).iter().collect();
            if values.len() > 1 {
                return Err(invalid());
            }
            values
                .first()
                .map(|value| value.to_str().map(str::to_owned).map_err(|_| invalid()))
                .unwrap_or_else(|| Ok(String::new()))
        };
        let host = singular("host")?;
        let content_type = singular("content-type")?;
        let authorization = singular("authorization")?;
        let content_length = singular("content-length")?;
        if headers.contains_key("content-length")
            && (headers.contains_key("transfer-encoding")
                || content_length.is_empty()
                || !content_length.bytes().all(|byte| byte.is_ascii_digit())
                || content_length.parse::<u64>().map_err(|_| invalid())?
                    != u64::try_from(body.len()).map_err(|_| invalid())?)
        {
            return Err(invalid());
        }
        let mut nominated = BTreeSet::new();
        for value in headers.get_all("connection") {
            for token in value.to_str().map_err(|_| invalid())?.split(',') {
                let name =
                    http::HeaderName::from_bytes(token.trim().as_bytes()).map_err(|_| invalid())?;
                if matches!(
                    name.as_str(),
                    "host" | "content-type" | "content-length" | "cookie" | "authorization"
                ) {
                    return Err(invalid());
                }
                nominated.insert(name.as_str().to_owned());
            }
        }
        context.authorization = if forward_authorization {
            authorization
        } else {
            String::new()
        };
        context.headers.clear();
        for name in headers.keys() {
            if reserved(name.as_str()) || nominated.contains(name.as_str()) {
                continue;
            }
            environment_name(name.as_str())?;
            let value = singular(name.as_str())?;
            context.headers.push((name.as_str().to_owned(), value));
        }
        let mut cookies = Vec::new();
        for value in headers.get_all("cookie") {
            cookies.push(value.to_str().map_err(|_| invalid())?);
        }
        let request = Self {
            method: method.as_str().to_owned(),
            target: target.to_owned(),
            content_type,
            cookie: cookies.join("; "),
            host,
            context,
            body,
        };
        request.validate()?;
        Ok(request)
    }

    /// Write a validated request. A cancelled write poisons its transport.
    pub async fn write(&self, output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        write_frame(output, 1, 0, &self.metadata()?, &self.body).await
    }

    pub(crate) fn metadata(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let capacity =
            self.context.encoded_len()? + self.fields().iter().map(|f| 4 + f.len()).sum::<usize>();
        let mut metadata = Vec::with_capacity(capacity);
        for field in self.fields() {
            metadata.extend_from_slice(
                &u32::try_from(field.len())
                    .map_err(|_| invalid())?
                    .to_be_bytes(),
            );
            metadata.extend_from_slice(field.as_bytes());
        }
        self.context.encode_validated(&mut metadata)?;
        Ok(metadata)
    }

    /// Read one bounded request. Does not accept a second frame as request data.
    pub async fn read(input: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let (status, metadata, body) = read_frame(input, 1).await?;
        if status != 0 {
            return Err(invalid());
        }
        Self::decode_metadata(&metadata, body)
    }

    pub(crate) fn decode_metadata(metadata: &[u8], body: Vec<u8>) -> io::Result<Self> {
        let mut remaining = metadata;
        let mut fields = Vec::with_capacity(5);
        for limit in [16, 8192, 255, 4096, 255] {
            fields.push(take(&mut remaining, limit)?);
        }
        let context = FrontendContext::decode(&mut remaining)?;
        if !remaining.is_empty() {
            return Err(invalid());
        }
        let mut fields = fields.into_iter();
        let request = Self {
            method: fields.next().ok_or_else(invalid)?,
            target: fields.next().ok_or_else(invalid)?,
            content_type: fields.next().ok_or_else(invalid)?,
            cookie: fields.next().ok_or_else(invalid)?,
            host: fields.next().ok_or_else(invalid)?,
            context,
            body,
        };
        request.validate()?;
        Ok(request)
    }
}

/// Commit a complete upload while keeping the write half open for cancellation.
pub async fn commit(output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    write_frame(output, 3, 0, &[], &[]).await
}

/// Cancel an outstanding request. EOF or any post-commit input also cancels it.
pub async fn cancel(output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    write_frame(output, 4, 0, &[], &[]).await
}

/// Require the exact zero-payload commit frame before allowing PHP acquisition.
pub async fn read_commit(input: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut control = [0; 16];
    input.read_exact(&mut control).await?;
    if &control != b"ZPH2\x03\0\0\0\0\0\0\0\0\0\0\0" {
        return Err(invalid());
    }
    Ok(())
}

/// Buffered response. Headers retain duplicates such as Set-Cookie.
#[derive(Debug)]
pub struct Response {
    /// Final HTTP status, excluding upgrades/informational responses.
    pub status: u16,
    /// CRLF-terminated header block, including the final empty line.
    pub headers: Vec<u8>,
    /// Complete body, bounded independently of headers.
    pub body: Vec<u8>,
}

impl Response {
    /// Construct the companion's generic bounded failure response.
    pub fn failure(status: u16) -> Self {
        Self {
            status,
            headers: b"Content-Type: text/plain; charset=utf-8\r\n\r\n".to_vec(),
            body: b"PHP companion request failed\n".to_vec(),
        }
    }

    /// Parse and validate a response before exposing it to a frontend.
    pub async fn read(input: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let (status, headers, body) = read_frame(input, 2).await?;
        let response = Self {
            status,
            headers,
            body,
        };
        response.validate()?;
        Ok(response)
    }

    /// Validate framing and header syntax. The caller must apply HEAD semantics.
    pub fn validate(&self) -> io::Result<()> {
        if !(200..=599).contains(&self.status)
            || self.body.len() > MAX_BODY
            || self.headers.len() > MAX_METADATA
            || matches!(self.status, 204 | 205 | 304) && !self.body.is_empty()
        {
            return Err(invalid());
        }
        // httparse accepts some HTTP whitespace variants; this private protocol requires CRLF.
        for (index, byte) in self.headers.iter().enumerate() {
            if (*byte == b'\n' && (index == 0 || self.headers[index - 1] != b'\r'))
                || (*byte == b'\r' && self.headers.get(index + 1) != Some(&b'\n'))
            {
                return Err(invalid());
            }
        }
        let mut storage = [httparse::EMPTY_HEADER; 64];
        let httparse::Status::Complete((count, headers)) =
            httparse::parse_headers(&self.headers, &mut storage).map_err(|_| invalid())?
        else {
            return Err(invalid());
        };
        if count != self.headers.len() {
            return Err(invalid());
        }
        let mut length_seen = false;
        for header in headers {
            let name =
                http::HeaderName::from_bytes(header.name.as_bytes()).map_err(|_| invalid())?;
            http::HeaderValue::from_bytes(header.value).map_err(|_| invalid())?;
            if matches!(
                name.as_str(),
                "connection"
                    | "transfer-encoding"
                    | "trailer"
                    | "upgrade"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
            ) {
                return Err(invalid());
            }
            if name == http::header::CONTENT_LENGTH {
                if length_seen
                    || header.value.is_empty()
                    || !header.value.iter().all(u8::is_ascii_digit)
                    || self.status == 204
                    || std::str::from_utf8(header.value)
                        .map_err(|_| invalid())?
                        .parse::<u64>()
                        .is_err()
                {
                    return Err(invalid());
                }
                length_seen = true;
            }
        }
        Ok(())
    }

    /// Write the complete validated response; never retry a partial write.
    pub async fn write(&self, output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        self.validate()?;
        write_frame(output, 2, self.status, &self.headers, &self.body).await
    }
}

async fn write_frame(
    output: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    status: u16,
    metadata: &[u8],
    body: &[u8],
) -> io::Result<()> {
    if metadata.len() > MAX_METADATA || body.len() > MAX_BODY {
        return Err(invalid());
    }
    let mut header = [0; 16];
    header[..4].copy_from_slice(b"ZPH2");
    header[4] = kind;
    header[6..8].copy_from_slice(&status.to_be_bytes());
    header[8..12].copy_from_slice(
        &u32::try_from(metadata.len())
            .map_err(|_| invalid())?
            .to_be_bytes(),
    );
    header[12..16].copy_from_slice(
        &u32::try_from(body.len())
            .map_err(|_| invalid())?
            .to_be_bytes(),
    );
    output.write_all(&header).await?;
    output.write_all(metadata).await?;
    output.write_all(body).await
}

async fn read_frame(
    input: &mut (impl AsyncRead + Unpin),
    kind: u8,
) -> io::Result<(u16, Vec<u8>, Vec<u8>)> {
    let mut header = [0; 16];
    input.read_exact(&mut header).await?;
    if &header[..4] != b"ZPH2" || header[4] != kind || header[5] != 0 {
        return Err(invalid());
    }
    let metadata_len = usize::try_from(u32::from_be_bytes(
        header[8..12].try_into().map_err(|_| invalid())?,
    ))
    .map_err(|_| invalid())?;
    let body_len = usize::try_from(u32::from_be_bytes(
        header[12..16].try_into().map_err(|_| invalid())?,
    ))
    .map_err(|_| invalid())?;
    if metadata_len > MAX_METADATA || body_len > MAX_BODY {
        return Err(invalid());
    }
    let mut metadata = vec![0; metadata_len];
    let mut body = vec![0; body_len];
    input.read_exact(&mut metadata).await?;
    input.read_exact(&mut body).await?;
    Ok((u16::from_be_bytes([header[6], header[7]]), metadata, body))
}

/// Validate counted output against request method and response status.
pub fn validate_length(response: &Response, method: &str) -> io::Result<()> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let httparse::Status::Complete((_, headers)) =
        httparse::parse_headers(&response.headers, &mut headers).map_err(|_| invalid())?
    else {
        return Err(invalid());
    };
    for header in headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            let length: u64 = std::str::from_utf8(header.value)
                .map_err(|_| invalid())?
                .parse()
                .map_err(|_| invalid())?;
            if method != "HEAD"
                && response.status != 304
                && length != u64::try_from(response.body.len()).map_err(|_| invalid())?
            {
                return Err(invalid());
            }
        }
    }
    if method == "HEAD" && !response.body.is_empty() {
        return Err(invalid());
    }
    Ok(())
}
