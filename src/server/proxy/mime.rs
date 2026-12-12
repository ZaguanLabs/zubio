//! Shared filename metadata only; no filesystem access or content dispatch.
use http::{HeaderMap, HeaderValue, StatusCode, header};
use std::{collections::BTreeMap, io};

pub(in crate::server) struct Table {
    types: BTreeMap<String, HeaderValue>,
}
impl Table {
    pub(in crate::server) fn prepare(table: &crate::config::ProxyMimeTable) -> io::Result<Self> {
        Ok(Self {
            types: table
                .types
                .iter()
                .map(|(ext, kind)| {
                    Ok((
                        ext.clone(),
                        HeaderValue::from_str(kind).map_err(io::Error::other)?,
                    ))
                })
                .collect::<io::Result<_>>()?,
        })
    }
    pub(super) fn lookup(&self, path: &str) -> Option<&HeaderValue> {
        let filename = path.rsplit('/').next()?.trim_start_matches('.');
        let (_, extensions) = filename.split_once('.')?;
        let mut lower = [0u8; 32];
        for ext in extensions.rsplit('.') {
            if ext.is_empty() {
                continue;
            }
            let Some(key) = extension(ext, &mut lower) else {
                continue;
            };
            if let Some(kind) = self.types.get(key) {
                return Some(kind);
            }
        }
        None
    }
}

fn extension<'a>(raw: &str, buffer: &'a mut [u8; 32]) -> Option<&'a str> {
    let mut bytes = raw.bytes();
    let mut length = 0;
    while let Some(byte) = bytes.next() {
        if length == buffer.len() {
            return None;
        }
        let decoded = if byte == b'%' {
            let high = (bytes.next()? as char).to_digit(16)?;
            let low = (bytes.next()? as char).to_digit(16)?;
            (high * 16 + low) as u8
        } else {
            byte
        };
        buffer[length] = decoded.to_ascii_lowercase();
        length += 1;
    }
    std::str::from_utf8(&buffer[..length]).ok()
}

pub(super) fn apply(
    headers: &mut HeaderMap,
    kind: Option<&HeaderValue>,
    limit: usize,
    count_limit: usize,
) -> Result<(), StatusCode> {
    if headers.contains_key(header::CONTENT_TYPE) {
        return Ok(());
    }
    let Some(kind) = kind else {
        return Ok(());
    };
    if headers.len() >= count_limit {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let extra = header::CONTENT_TYPE.as_str().len() + kind.as_bytes().len() + 4;
    let bytes = headers.iter().try_fold(extra, |n, (name, value)| {
        n.checked_add(name.as_str().len() + value.as_bytes().len() + 4)
    });
    if bytes.is_none_or(|n| n > limit) {
        return Err(StatusCode::BAD_GATEWAY);
    }
    headers.insert(header::CONTENT_TYPE, kind.clone());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_uses_last_recognized_extension_and_preserves_backend_metadata()
    -> Result<(), Box<dyn std::error::Error>> {
        let table = Table::prepare(&crate::config::ProxyMimeTable {
            name: "test".into(),
            types: BTreeMap::from([
                ("txt".into(), "text/plain".into()),
                ("tar".into(), "application/x-tar".into()),
                ("gz".into(), "application/gzip".into()),
                ("g³".into(), "image/g3fax".into()),
                ("1905.1".into(), "application/x-dead".into()),
            ]),
        })?;
        for (path, expected) in [
            ("/file.g%C2%B3", Some("image/g3fax")),
            ("/file.g%25C2%25B3", None),
            ("/file.1905.1", None),
            ("/file.TXT", Some("text/plain")),
            ("/archive.tar.gz", Some("application/gzip")),
            ("/archive.gz.tar", Some("application/x-tar")),
            ("/archive.tar.unknown", Some("application/x-tar")),
            ("/archive.tar..unknown", Some("application/x-tar")),
            ("/archive.tar.", Some("application/x-tar")),
            ("/dir.txt/noextension", None),
            ("/file.txt/", None),
            ("/file%2Etxt", None),
            ("/txt", None),
        ] {
            assert_eq!(
                table.lookup(path).and_then(|v| v.to_str().ok()),
                expected,
                "{path}"
            );
        }
        let mut headers = HeaderMap::new();
        let kind = table.lookup("/file.txt");
        let exact = "content-type".len() + "text/plain".len() + 4;
        assert_eq!(
            apply(&mut headers, kind, 8192, 0),
            Err(StatusCode::BAD_GATEWAY)
        );
        assert_eq!(
            apply(&mut headers, kind, exact - 1, 1),
            Err(StatusCode::BAD_GATEWAY)
        );
        apply(&mut headers, kind, exact, 1).map_err(|e| e.to_string())?;
        assert_eq!(headers[header::CONTENT_TYPE], "text/plain");
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        apply(&mut headers, kind, 1, 1).map_err(|e| e.to_string())?;
        assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        headers.clear();
        apply(&mut headers, None, 1, 1).map_err(|e| e.to_string())?;
        assert!(headers.is_empty());
        Ok(())
    }
}
