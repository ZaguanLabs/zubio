//! Precompressed, read-only releases. The offline builder owns compression,
//! round-trip verification and hashing. The server pins both directories.

use headers::ETag;
use http::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use std::{
    fs::{File, Metadata},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Semaphore;

use crate::source::ReadRoot;

pub(crate) const GENERATION_LIMIT: u64 = 4 * 1024 * 1024;
const FILE_LIMIT: u64 = 1024 * 1024;

fn invalid() -> io::Error {
    io::Error::other("invalid, writable or stale asset release")
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    sha256: String,
}

fn protected(meta: &Metadata) -> bool {
    (meta.uid() == 0 || meta.uid() == rustix::process::geteuid().as_raw())
        && meta.mode() & 0o222 == 0
}

impl Stamp {
    fn matches(&self, meta: &Metadata) -> bool {
        let ns = |s: i64, n: i64| s.checked_mul(1_000_000_000)?.checked_add(n);
        meta.is_file()
            && protected(meta)
            && self.dev == meta.dev()
            && self.ino == meta.ino()
            && self.size == meta.len()
            && Some(self.mtime_ns) == ns(meta.mtime(), meta.mtime_nsec())
            && Some(self.ctime_ns) == ns(meta.ctime(), meta.ctime_nsec())
    }

    fn check(&self) -> io::Result<()> {
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn open(&self, private: &ReadRoot, coding: &str) -> io::Result<(File, Metadata)> {
        let file = private.open(Path::new(&format!("{}.{coding}", self.sha256)))?;
        let meta = file.metadata()?;
        if !self.matches(&meta) || meta.mode() & 0o007 != 0 || meta.nlink() != 1 {
            return Err(invalid());
        }
        Ok((file, meta))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: PathBuf,
    identity: Stamp,
    gzip: Option<Stamp>,
    br: Option<Stamp>,
    immutable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    entries: Vec<Entry>,
}

pub(crate) struct Catalog {
    private: Arc<ReadRoot>,
    entries: Box<[Entry]>,
}

pub(crate) struct Selected {
    pub encoded: Option<(File, Metadata)>,
    pub coding: Option<&'static str>,
    pub etag: ETag,
    pub immutable: bool,
}

impl Catalog {
    pub(crate) fn load(
        public: &ReadRoot,
        manifest: Option<&Path>,
        budget: &mut u64,
    ) -> io::Result<Option<Self>> {
        let Some(path) = manifest else {
            return Ok(None);
        };
        let private = Arc::new(ReadRoot::new_private(path.parent().ok_or_else(invalid)?)?);
        let dir = private.open(Path::new(""))?.metadata()?;
        if !protected(&dir)
            || dir.mode() & 0o007 != 0
            || !protected(&public.open(Path::new(""))?.metadata()?)
        {
            return Err(invalid());
        }
        let file = private.open(Path::new(path.file_name().ok_or_else(invalid)?))?;
        let meta = file.metadata()?;
        let limit = FILE_LIMIT.min(*budget);
        if !meta.is_file()
            || meta.len() > limit
            || !protected(&meta)
            || meta.mode() & 0o007 != 0
            || meta.nlink() != 1
        {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize + 1);
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != meta.len() {
            return Err(invalid());
        }
        *budget -= meta.len();
        let parsed: Manifest = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        drop(bytes);
        if parsed.version != 1 || !(1..=2048).contains(&parsed.entries.len()) {
            return Err(invalid());
        }
        // Keep a single contiguous index while old releases drain on reload.
        let mut entries = parsed.entries.into_boxed_slice();
        entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        if entries.windows(2).any(|pair| pair[0].path == pair[1].path) {
            return Err(invalid());
        }
        for entry in &entries {
            let name = entry.path.to_str().ok_or_else(invalid)?;
            if name.len() > 1024
                || name
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
                || entry.br.is_none() && entry.gzip.is_none()
            {
                return Err(invalid());
            }
            entry.identity.check()?;
            if !entry
                .identity
                .matches(&public.open(&entry.path)?.metadata()?)
                || entry.immutable && !fingerprinted(name, &entry.identity.sha256)
            {
                return Err(invalid());
            }
            for (coding, stamp) in [("br", &entry.br), ("gzip", &entry.gzip)] {
                if let Some(stamp) = stamp {
                    stamp.check()?;
                    stamp.open(&private, coding)?;
                }
            }
        }
        Ok(Some(Self { private, entries }))
    }

    pub(crate) async fn select(
        &self,
        path: &Path,
        public_path: &str,
        meta: &Metadata,
        headers: &HeaderMap,
        blocking: Arc<Semaphore>,
    ) -> Result<Option<Selected>, StatusCode> {
        let prefs = Preferences::parse(headers)?;
        let Ok(index) = self
            .entries
            .binary_search_by(|entry| entry.path.as_path().cmp(path))
        else {
            return prefs.choose(false, false).map(|_| None);
        };
        let entry = &self.entries[index];
        if !entry.identity.matches(meta) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let coding = prefs.choose(entry.br.is_some(), entry.gzip.is_some())?;
        let stamp = match coding {
            Some("br") => entry.br.as_ref(),
            Some("gzip") => entry.gzip.as_ref(),
            _ => Some(&entry.identity),
        }
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let etag = format!("\"{}-{}\"", coding.unwrap_or("identity"), stamp.sha256)
            .parse()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let encoded = if let Some(coding) = coding {
            let private = self.private.clone();
            let stamp = stamp.clone();
            let permit = blocking
                .try_acquire_owned()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            Some(
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    stamp.open(&private, coding)
                })
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            )
        } else {
            None
        };
        Ok(Some(Selected {
            encoded,
            coding,
            etag,
            immutable: entry.immutable && fingerprinted(public_path, &entry.identity.sha256),
        }))
    }
}

fn fingerprinted(path: &str, hash: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|file| file.split('.').any(|part| part == hash))
}

#[derive(Default)]
struct Preferences {
    br: Option<u16>,
    gzip: Option<u16>,
    identity: Option<u16>,
    wildcard: Option<u16>,
}

impl Preferences {
    fn parse(headers: &HeaderMap) -> Result<Self, StatusCode> {
        let mut prefs = Self::default();
        for value in headers.get_all(header::ACCEPT_ENCODING) {
            let text = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            for item in text.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                let (name, weight) = match item.split_once(';') {
                    Some((name, params)) => {
                        let (key, q) = params
                            .trim()
                            .split_once('=')
                            .ok_or(StatusCode::BAD_REQUEST)?;
                        if !key.eq_ignore_ascii_case("q") {
                            return Err(StatusCode::BAD_REQUEST);
                        }
                        (name.trim(), crate::negotiation::quality(q)?)
                    }
                    None => (item, 1000),
                };
                let slot = if name.eq_ignore_ascii_case("br") {
                    &mut prefs.br
                } else if name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip") {
                    &mut prefs.gzip
                } else if name.eq_ignore_ascii_case("identity") {
                    &mut prefs.identity
                } else if name == "*" {
                    &mut prefs.wildcard
                } else {
                    continue;
                };
                // Honor an explicit exclusion even across repeated fields.
                *slot = Some(slot.unwrap_or(1000).min(weight));
            }
        }
        Ok(prefs)
    }

    fn choose(&self, br: bool, gzip: bool) -> Result<Option<&'static str>, StatusCode> {
        let weight = |available: bool, value: Option<u16>| {
            if available {
                value.or(self.wildcard).unwrap_or(0)
            } else {
                0
            }
        };
        let br = weight(br, self.br);
        let gzip = weight(gzip, self.gzip);
        if br.max(gzip) > 0 && br.max(gzip) >= self.identity.unwrap_or(0) {
            Ok(Some(if br >= gzip { "br" } else { "gzip" }))
        } else if self
            .identity
            .unwrap_or(if self.wildcard == Some(0) { 0 } else { 1000 })
            > 0
        {
            Ok(None)
        } else {
            Err(StatusCode::NOT_ACCEPTABLE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_weights_and_exclusions_override_the_wildcard() -> Result<(), StatusCode> {
        for (fields, expected) in [
            ("", None),
            ("gzip, br", Some("br")),
            ("BR;q=0.5, gzip;q=0.7", Some("gzip")),
            ("br;q=0, *;q=0.5", Some("gzip")),
            ("identity;q=0.9, *;q=0.4", None),
            ("*;q=0, identity;q=1", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::ACCEPT_ENCODING,
                http::HeaderValue::from_static(fields),
            );
            assert_eq!(Preferences::parse(&headers)?.choose(true, true)?, expected);
        }
        Ok(())
    }
}
