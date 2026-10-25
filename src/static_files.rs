//! Confined static-file selection and HTTP representation metadata.

use std::{
    collections::BTreeMap,
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use headers::{ETag, HeaderMapExt, IfMatch, IfNoneMatch, IfRange, LastModified};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use tokio::sync::Semaphore;

use crate::{
    routing::{self, Target},
    source::ReadRoot,
};

pub(crate) struct StaticFiles {
    root: Arc<ReadRoot>,
    index: Vec<String>,
    mime_types: BTreeMap<String, String>,
    cache_control: HeaderValue,
    utf8_text: bool,
}

pub(crate) struct StaticRequest<'a> {
    pub method: &'a Method,
    pub uri: &'a Uri,
    pub target: &'a Target,
    pub headers: &'a HeaderMap,
    pub public_origin: &'a str,
    pub well_known: &'a [String],
}

pub(crate) struct Representation {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub file: Option<File>,
    pub offset: u64,
    pub length: u64,
}

impl StaticFiles {
    pub(crate) fn new(
        root: &Path,
        index: &[String],
        mime_types: &BTreeMap<String, String>,
        cache: &str,
        utf8_text: bool,
    ) -> io::Result<Self> {
        Ok(Self {
            root: Arc::new(ReadRoot::new(root)?),
            index: index.to_vec(),
            mime_types: mime_types.clone(),
            cache_control: HeaderValue::from_str(cache).map_err(io::Error::other)?,
            utf8_text,
        })
    }

    pub(crate) async fn prepare(
        &self,
        request: StaticRequest<'_>,
        blocking: Arc<Semaphore>,
    ) -> Result<Representation, StatusCode> {
        let StaticRequest {
            method,
            uri,
            target,
            headers,
            public_origin,
            well_known,
        } = request;
        if !matches!(*method, Method::GET | Method::HEAD) {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let root = self.root.clone();
        let path = PathBuf::from(target.file_path.trim_start_matches('/'));
        let indexes = self.index.clone();
        let lease = blocking
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let opened = tokio::task::spawn_blocking(move || {
            let _lease = lease;
            let file = root.open(&path)?;
            let metadata = file.metadata()?;
            if metadata.is_dir() {
                for index in indexes {
                    let indexed = path.join(index);
                    match root.open(&indexed) {
                        Ok(file) => {
                            let metadata = file.metadata()?;
                            return Ok((file, metadata, indexed, true));
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
                return Ok((file, metadata, path, true));
            }
            Ok((file, metadata, path, false))
        })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(file_error)?;
        let (file, metadata, selected, directory) = opened;
        if directory && !target.route_path.ends_with('/') {
            let query = uri.query().map_or_else(String::new, |q| format!("?{q}"));
            let location = format!(
                "{}{}/{query}",
                public_origin.trim_end_matches('/'),
                target.route_path
            );
            let mut headers = HeaderMap::new();
            headers.insert(
                header::LOCATION,
                HeaderValue::from_str(&location).map_err(|_| StatusCode::BAD_REQUEST)?,
            );
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
            return Ok(Representation {
                status: StatusCode::PERMANENT_REDIRECT,
                headers,
                file: None,
                offset: 0,
                length: 0,
            });
        }
        if !metadata.is_file()
            || routing::script_source(&selected.to_string_lossy())
            || routing::protected(&format!("/{}", selected.to_string_lossy()), well_known)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        use std::os::unix::fs::MetadataExt;
        let etag: ETag = format!(
            "W/\"{:x}-{:x}-{:x}-{:x}\"",
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ino()
        )
        .parse()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let now = SystemTime::now();
        let modified = metadata
            .modified()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .min(now);
        let seconds = modified
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let modified = UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let last_modified = LastModified::from(modified);
        let mut output = HeaderMap::new();
        output.typed_insert(etag.clone());
        output.typed_insert(last_modified);
        output.insert(header::CACHE_CONTROL, self.cache_control.clone());
        output.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        output.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        let content_type = self.mime(&selected);
        output.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(&content_type).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        );
        let condition = conditions(headers, &etag, modified, now)?;
        if condition != StatusCode::OK {
            if condition != StatusCode::NOT_MODIFIED {
                output.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
            }
            return Ok(Representation {
                status: condition,
                headers: output,
                file: None,
                offset: 0,
                length: 0,
            });
        }
        let length = metadata.len();
        let requested = if method == Method::GET && range_allowed(headers, &etag, modified, now) {
            let mut values = headers.get_all(header::RANGE).iter();
            match (values.next(), values.next()) {
                (Some(value), None) => value
                    .to_str()
                    .ok()
                    .map_or(ByteRange::Ignore, |v| byte_range(v, length)),
                _ => ByteRange::Ignore,
            }
        } else {
            ByteRange::Ignore
        };
        let (status, offset, count) = match requested {
            ByteRange::Ignore => (StatusCode::OK, 0, length),
            ByteRange::Unsatisfiable => {
                output.insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{length}"))
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                );
                output.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                return Ok(Representation {
                    status: StatusCode::RANGE_NOT_SATISFIABLE,
                    headers: output,
                    file: None,
                    offset: 0,
                    length: 0,
                });
            }
            ByteRange::Slice { start, end } => {
                output.insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes {start}-{end}/{length}"))
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                );
                (
                    StatusCode::PARTIAL_CONTENT,
                    start,
                    end.checked_sub(start)
                        .and_then(|n| n.checked_add(1))
                        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
                )
            }
        };
        output.insert(header::CONTENT_LENGTH, HeaderValue::from(count));
        Ok(Representation {
            status,
            headers: output,
            file: if method == Method::HEAD {
                None
            } else {
                Some(file)
            },
            offset,
            length: count,
        })
    }

    fn mime(&self, path: &Path) -> String {
        if let Some(override_type) = path
            .extension()
            .and_then(|e| e.to_str())
            .and_then(|e| self.mime_types.get(&e.to_ascii_lowercase()))
        {
            return override_type.clone();
        }
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        if self.utf8_text
            && (mime.type_() == mime_guess::mime::TEXT || mime.as_ref() == "application/javascript")
        {
            format!("{mime}; charset=utf-8")
        } else {
            mime.to_string()
        }
    }
}

fn file_error(error: io::Error) -> StatusCode {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => StatusCode::NOT_FOUND,
        _ => StatusCode::FORBIDDEN,
    }
}

fn conditions(
    headers: &HeaderMap,
    etag: &ETag,
    modified: SystemTime,
    now: SystemTime,
) -> Result<StatusCode, StatusCode> {
    if let Some(condition) = headers
        .typed_try_get::<IfMatch>()
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        if !condition.precondition_passes(etag) {
            return Ok(StatusCode::PRECONDITION_FAILED);
        }
    } else if let Some(date) = header_date(headers, header::IF_UNMODIFIED_SINCE)
        && modified > date
    {
        return Ok(StatusCode::PRECONDITION_FAILED);
    }
    if let Some(condition) = headers
        .typed_try_get::<IfNoneMatch>()
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        if !condition.precondition_passes(etag) {
            return Ok(StatusCode::NOT_MODIFIED);
        }
    } else if let Some(date) = header_date(headers, header::IF_MODIFIED_SINCE)
        && date <= now
        && modified <= date
    {
        return Ok(StatusCode::NOT_MODIFIED);
    }
    Ok(StatusCode::OK)
}

fn header_date(headers: &HeaderMap, name: http::header::HeaderName) -> Option<SystemTime> {
    httpdate::parse_http_date(headers.get(name)?.to_str().ok()?).ok()
}

fn range_allowed(headers: &HeaderMap, etag: &ETag, modified: SystemTime, now: SystemTime) -> bool {
    if !headers.contains_key(header::IF_RANGE) {
        return true;
    }
    if let Some(date) = header_date(headers, header::IF_RANGE) {
        // A date from the most recent minute is not a known strong validator.
        return date == modified
            && now
                .duration_since(modified)
                .is_ok_and(|age| age >= Duration::from_secs(60));
    }
    headers.typed_get::<IfRange>().is_some_and(|condition| {
        !condition.is_modified(Some(etag), Some(&LastModified::from(modified)))
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ByteRange {
    Ignore,
    Unsatisfiable,
    Slice { start: u64, end: u64 },
}

fn byte_range(value: &str, length: u64) -> ByteRange {
    let Some((unit, value)) = value.split_once('=') else {
        return ByteRange::Ignore;
    };
    if !unit.eq_ignore_ascii_case("bytes") || value.contains(',') {
        return ByteRange::Ignore;
    }
    let Some((first, last)) = value.trim().split_once('-') else {
        return ByteRange::Ignore;
    };
    let number = |s: &str| {
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<u64>().ok()
        } else {
            None
        }
    };
    if first.is_empty() {
        let Some(suffix) = number(last) else {
            return ByteRange::Ignore;
        };
        if suffix == 0 || length == 0 {
            return ByteRange::Unsatisfiable;
        }
        return ByteRange::Slice {
            start: length.saturating_sub(suffix),
            end: length - 1,
        };
    }
    let Some(start) = number(first) else {
        return ByteRange::Ignore;
    };
    let end = if last.is_empty() {
        None
    } else {
        let Some(end) = number(last) else {
            return ByteRange::Ignore;
        };
        if end < start {
            return ByteRange::Ignore;
        }
        Some(end)
    };
    if start >= length {
        return ByteRange::Unsatisfiable;
    }
    ByteRange::Slice {
        start,
        end: end.map_or(length - 1, |end| end.min(length - 1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_are_bounded_and_checked() {
        assert_eq!(
            byte_range("bytes=2-5", 10),
            ByteRange::Slice { start: 2, end: 5 }
        );
        assert_eq!(
            byte_range("bytes=-3", 10),
            ByteRange::Slice { start: 7, end: 9 }
        );
        assert_eq!(
            byte_range("bytes=-100", 10),
            ByteRange::Slice { start: 0, end: 9 }
        );
        assert_eq!(
            byte_range("bytes=8-", 10),
            ByteRange::Slice { start: 8, end: 9 }
        );
        for value in ["bytes=10-", "bytes=-0"] {
            assert_eq!(byte_range(value, 10), ByteRange::Unsatisfiable);
        }
        assert_eq!(byte_range("bytes=0-1", 0), ByteRange::Unsatisfiable);
        for value in [
            "bytes=2-1",
            "bytes=+1-3",
            "bytes=1-2,4-5",
            "bytes=18446744073709551616-",
            "items=0-1",
        ] {
            assert_eq!(byte_range(value, 10), ByteRange::Ignore);
        }
    }
}
