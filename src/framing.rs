//! Shared strict upstream/verification response framing policy.

use http::{HeaderMap, StatusCode, Version, header};

/// Inspect framing before removing hop-by-hop fields. Never erase evidence.
pub fn response(headers: &HeaderMap, version: Version) -> Result<Option<u64>, StatusCode> {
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
            let bytes = length.as_bytes();
            if bytes.is_empty()
                || !bytes.iter().all(u8::is_ascii_digit)
                || (bytes.len() > 1 && bytes[0] == b'0')
            {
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

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn rejects_leading_zero_content_length_and_preserves_zero() {
        let mut ok_zero = HeaderMap::new();
        ok_zero.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert_eq!(response(&ok_zero, Version::HTTP_11), Ok(Some(0)));

        let mut ok_ten = HeaderMap::new();
        ok_ten.insert(header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert_eq!(response(&ok_ten, Version::HTTP_11), Ok(Some(10)));

        for bad in ["00", "01", "0010"] {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(bad).unwrap_or_else(|_| HeaderValue::from_static("00")),
            );
            assert_eq!(
                response(&headers, Version::HTTP_11),
                Err(StatusCode::BAD_GATEWAY)
            );
        }
    }
}
