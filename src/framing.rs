//! Shared strict upstream/verification response framing policy.

use http::{HeaderMap, StatusCode, Version, header};

/// Inspect framing before removing hop-by-hop fields. Never erase evidence.
pub(crate) fn response(headers: &HeaderMap, version: Version) -> Result<Option<u64>, StatusCode> {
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
