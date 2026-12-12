//! Trusted, bounded URL-to-script configuration. No filesystem name comes from a request.

use crate::protocol::invalid;
use std::{collections::BTreeSet, io, path::PathBuf};

/// An explicitly configured PHP entrypoint sharing the application's total worker budget.
#[derive(Clone, Debug)]
pub struct EntryPoint {
    /// Literal public URL ending in .php.
    pub script_name: String,
    /// Fixed relative .php file beneath the common document root.
    pub script: PathBuf,
    /// Admit and expose a validated suffix as PATH_INFO.
    pub path_info: bool,
    /// Reserved execution slots, included in Config::workers rather than added to it.
    pub workers: usize,
}

impl EntryPoint {
    /// Parse trusted CLI configuration: /public.php=relative.php[,workers].
    pub fn parse(value: &str, path_info: bool) -> Result<Self, String> {
        let parse = || {
            let (name, file) = value.split_once('=')?;
            let (file, workers) = match file.rsplit_once(',') {
                Some((file, count)) => (file, count.parse().ok()?),
                None => (file, 1),
            };
            Some(Self {
                script_name: name.into(),
                script: file.into(),
                path_info,
                workers,
            })
        };
        parse().filter(|entry| entry.valid()).ok_or_else(|| {
            "entrypoint requires /public.php=relative.php[,workers] with 1..16 slots".into()
        })
    }

    fn valid(&self) -> bool {
        valid_name(&self.script_name)
            && !self.script.as_os_str().is_empty()
            && self.script.as_os_str().len() <= 4096
            && self.script.extension().is_some_and(|ext| ext == "php")
            && self.script.components().all(|part| {
                matches!(part, std::path::Component::Normal(_))
                    && !part
                        .as_os_str()
                        .as_encoded_bytes()
                        .iter()
                        .any(u8::is_ascii_control)
            })
            && (1..=16).contains(&self.workers)
    }
}

pub(crate) fn valid_name(name: &str) -> bool {
    name.starts_with('/')
        && name.ends_with(".php")
        && name.len() <= 8192
        && !name.contains("//")
        && !name.split('/').any(|part| matches!(part, "." | ".."))
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_'))
}

/// Return the reserved mapped slots; at least one slot always remains for the default script.
pub(crate) fn validate_table(
    entries: &[EntryPoint],
    default_name: &str,
    workers: usize,
) -> io::Result<usize> {
    if entries.is_empty() {
        return Ok(0);
    }
    if entries.len() > 15 || !valid_name(default_name) {
        return Err(invalid());
    }
    let mut names = BTreeSet::new();
    let mut size = 0usize;
    let mut slots = 0usize;
    for entry in entries {
        if !entry.valid() || !names.insert(&entry.script_name) {
            return Err(invalid());
        }
        size = size
            .checked_add(entry.script_name.len() + entry.script.as_os_str().len())
            .ok_or_else(invalid)?;
        slots = slots.checked_add(entry.workers).ok_or_else(invalid)?;
    }
    if size > 65536 || slots >= workers {
        return Err(invalid());
    }
    Ok(slots)
}

pub(crate) fn path_info_admits(target: &str, script_name: &str, path_info: bool) -> bool {
    if !path_info {
        return true;
    }
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let Some(suffix) = path.strip_prefix(script_name) else {
        return false;
    };
    if suffix.is_empty() {
        return true;
    }
    if !suffix.starts_with('/') {
        return false;
    }
    let Some(decoded) = decode(suffix) else {
        return false;
    };
    let mut segments = decoded[1..].split(|byte| *byte == b'/').peekable();
    while let Some(segment) = segments.next() {
        if matches!(segment, b"." | b"..") || (segment.is_empty() && segments.peek().is_some()) {
            return false;
        }
    }
    true
}

fn decode(path: &str) -> Option<std::borrow::Cow<'_, [u8]>> {
    // Called only after protocol admission bounds the entire target to 8192 bytes.
    let raw = path.as_bytes();
    if !raw.contains(&b'%') {
        if raw.iter().any(|&b| b.is_ascii_control() || b == b'\\') {
            return None;
        }
        return Some(std::borrow::Cow::Borrowed(raw));
    }
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(mut byte) = bytes.next() {
        if byte == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            byte = u8::try_from(hi * 16 + lo).ok()?;
            if byte == b'/' {
                return None;
            }
        }
        if byte.is_ascii_control() || byte == b'\\' {
            return None;
        }
        decoded.push(byte);
    }
    Some(std::borrow::Cow::Owned(decoded))
}

pub(crate) fn select(
    target: &str,
    default_name: &str,
    default_path_info: bool,
    entries: &[EntryPoint],
) -> Option<usize> {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    if let Some((index, entry)) = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            path == entry.script_name
                || path
                    .strip_prefix(&entry.script_name)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|(_, entry)| entry.script_name.len())
    {
        return ((entry.path_info || path == entry.script_name)
            && path_info_admits(target, &entry.script_name, entry.path_info))
        .then_some(index + 1);
    }
    if !entries.is_empty()
        && path != default_name
        && !path
            .strip_prefix(default_name)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        if path.starts_with(default_name)
            || entries
                .iter()
                .any(|entry| path.starts_with(&entry.script_name))
        {
            return None;
        }
        let decoded = decode(path)?;
        if decoded.split(|byte| *byte == b'/').any(|segment| {
            segment.split(|byte| *byte == b'.').skip(1).any(|ext| {
                [
                    b"php".as_slice(),
                    b"php3",
                    b"php4",
                    b"php5",
                    b"php7",
                    b"php8",
                    b"phtml",
                    b"phar",
                    b"inc",
                ]
                .iter()
                .any(|kind| ext.eq_ignore_ascii_case(kind))
            })
        }) {
            return None;
        }
    }
    path_info_admits(target, default_name, default_path_info).then_some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, file: &str, path_info: bool, workers: usize) -> EntryPoint {
        EntryPoint {
            script_name: name.into(),
            script: file.into(),
            path_info,
            workers,
        }
    }

    #[test]
    fn configuration_is_bounded_unique_and_leaves_default_capacity() -> io::Result<()> {
        let entries = vec![
            entry("/status.php", "status.php", false, 1),
            entry("/remote.php", "rpc/remote.php", true, 2),
        ];
        assert_eq!(validate_table(&entries, "/index.php", 5)?, 3);
        assert!(validate_table(&entries, "/index.php", 3).is_err());
        let mut duplicate = entries.clone();
        duplicate.push(entries[0].clone());
        assert!(validate_table(&duplicate, "/index.php", 8).is_err());
        assert!(validate_table(&vec![entries[0].clone(); 16], "/index.php", 16).is_err());
        assert!(validate_table(&entries, "//index.php", 8).is_err());
        let oversized = (0..9)
            .map(|i| {
                entry(
                    &format!("/{}-{i}.php", "a".repeat(8100)),
                    "index.php",
                    false,
                    1,
                )
            })
            .collect::<Vec<_>>();
        assert!(validate_table(&oversized, "/index.php", 16).is_err());
        Ok(())
    }

    #[test]
    fn cli_mappings_reject_unsafe_names_paths_and_slot_counts() {
        let mapped = EntryPoint::parse("/remote.php=rpc/remote.php,2", true);
        assert!(
            matches!(mapped, Ok(ref e) if e.path_info && e.workers == 2 && e.script == std::path::Path::new("rpc/remote.php"))
        );
        for value in [
            "/a.php=/tmp/a.php",
            "/a.php=../a.php",
            "/a.php=./a.php",
            "/a.php=dir",
            "/a.php=a.php,0",
            "/a.php=a.php,17",
            "/a.php=a.php,184467440737095516160",
            "/a.php=a.php,none",
            "//a.php=a.php",
            "/a/../a.php=a.php",
            "/%61.php=a.php",
            "/a.php?x=a.php",
            "/a.php=bad\nname.php",
            "a.php=a.php",
            "/a.php=",
        ] {
            assert!(
                EntryPoint::parse(value, false).is_err(),
                "unsafe mapping admitted"
            );
        }
    }

    #[test]
    fn selection_uses_literal_longest_configured_prefix_and_rejects_unknown_scripts() {
        let entries = vec![
            entry("/status.php", "status.php", false, 1),
            entry("/remote.php", "remote.php", true, 1),
            entry("/remote.php/service.php", "nested.php", true, 1),
        ];
        for (target, expected) in [
            ("/", Some(0)),
            ("/login?next=/remote.php", Some(0)),
            ("/index.php/login", Some(0)),
            ("/status.php?x=1", Some(1)),
            ("/status.php/path", None),
            ("/remote.php/dav/a%20b", Some(2)),
            ("/remote.php/service.php/dav", Some(3)),
            ("/remote.php/unlisted.php", Some(2)),
            ("/unlisted.php", None),
            ("/unlisted.PHP/dav", None),
            ("/unlisted.php.txt", None),
            ("/unlisted.phar", None),
            ("/remote.phpx/dav", None),
            ("/%72emote.php/dav", None),
            ("/missing%2ephp", None),
            ("/remote.php/dav/%2e%2e", None),
            ("/remote.php/a%2fb", None),
        ] {
            assert_eq!(
                select(target, "/index.php", false, &entries),
                expected,
                "target selection disagreed for {target}"
            );
        }
        assert_eq!(select("/unlisted.php", "/index.php", false, &[]), Some(0));
    }
}
