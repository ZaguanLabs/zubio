use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version, header};

use super::super::proxy;

pub(super) struct Head {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub length: Option<u64>,
}

pub(super) struct Decoder {
    buffer: BytesMut,
    limit: usize,
    count: usize,
    finished: bool,
}

impl Decoder {
    pub fn new(limit: usize, count: usize) -> Self {
        Self {
            buffer: BytesMut::new(),
            limit,
            count,
            finished: false,
        }
    }
    pub fn push(&mut self, bytes: Bytes) -> Result<Option<(Head, [Bytes; 2])>, StatusCode> {
        if self.finished {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let take = bytes
            .len()
            .min(self.limit.saturating_sub(self.buffer.len()));
        self.buffer.extend_from_slice(&bytes[..take]);
        let mut stack_fields = [httparse::EMPTY_HEADER; 96];
        let mut heap_fields = Vec::new();
        let slots: &mut [httparse::Header<'_>] = if self.count <= stack_fields.len() {
            &mut stack_fields[..self.count]
        } else {
            heap_fields.resize(self.count, httparse::EMPTY_HEADER);
            &mut heap_fields
        };
        let (end, fields) = match httparse::parse_headers(&self.buffer, slots)
            .map_err(|_| StatusCode::BAD_GATEWAY)?
        {
            httparse::Status::Partial if self.buffer.len() >= self.limit || take < bytes.len() => {
                return Err(StatusCode::BAD_GATEWAY);
            }
            httparse::Status::Partial => return Ok(None),
            httparse::Status::Complete(parsed) => parsed,
        };
        let mut headers = HeaderMap::with_capacity(fields.len());
        let mut status = None;
        for field in fields {
            let name = HeaderName::from_bytes(field.name.as_bytes())
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            let value =
                HeaderValue::from_bytes(field.value).map_err(|_| StatusCode::BAD_GATEWAY)?;
            if name == "status" {
                if status.is_some()
                    || field.value.len() < 3
                    || !field.value[..3].iter().all(u8::is_ascii_digit)
                    || (field.value.len() > 3 && field.value[3] != b' ')
                {
                    return Err(StatusCode::BAD_GATEWAY);
                }
                let parsed = StatusCode::from_bytes(&field.value[..3])
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                if !(200..600).contains(&parsed.as_u16()) {
                    return Err(StatusCode::BAD_GATEWAY);
                }
                status = Some(parsed);
            } else {
                headers.append(name, value);
            }
        }
        if headers.contains_key(header::TRANSFER_ENCODING) {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let length = proxy::headers::framing(&headers, Version::HTTP_11)?;
        let status = status.unwrap_or(if headers.contains_key(header::LOCATION) {
            StatusCode::FOUND
        } else {
            StatusCode::OK
        });
        // CGI stream framing is authoritative. A declared length is checked by
        // the body reader, never trusted to hide an unvalidated END_REQUEST.
        let mut headers = proxy::headers::sanitize(headers)?;
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        let head = Head {
            status,
            headers,
            length,
        };
        self.finished = true;
        Ok(Some((
            head,
            [
                self.buffer.split().freeze().slice(end..),
                bytes.slice(take..),
            ],
        )))
    }
}
