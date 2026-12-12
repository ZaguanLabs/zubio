//! Supplied target-type observations. Importing them never opens an alias target.
use super::{Budgets, Report, SourceKind};
use crate::source::ReadRoot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io,
    path::{Component, Path},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Directory,
    File,
    Unqualified,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub rule: usize,
    pub kind: Kind,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    source_sha256: String,
    observation_sha256: String,
    targets: Vec<Target>,
}

/// Source-bound, supplied observations, not live type or filesystem attestation.
#[derive(Clone, Debug, Serialize)]
pub struct Inventory {
    pub base_source_sha256: String,
    pub evidence_sha256: String,
    pub observation_sha256: String,
    pub targets: Vec<Target>,
}

impl Inventory {
    pub fn kind(&self, rule: usize) -> Option<Kind> {
        self.targets
            .binary_search_by_key(&rule, |target| target.rule)
            .ok()
            .map(|i| self.targets[i].kind)
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid, stale, unconfined or over-budget Apache alias target-type evidence",
    )
}
fn digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn literal(text: &str) -> bool {
    let path = Path::new(text);
    path.is_absolute()
        && text.len() <= 8192
        && !text.contains("//")
        && !text.bytes().any(|b| {
            b.is_ascii_control() || matches!(b, b'\\' | b'$' | b'%' | b'*' | b'?' | b'[' | b']')
        })
        && !text.split('/').any(|p| matches!(p, "." | ".."))
        && path
            .components()
            .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
}

/// Attach last, after module and optional access-file discovery. The only file
/// opened is the bounded, non-followed manifest; original arguments stay private.
pub fn inspect_file(mut report: Report, path: &Path, budgets: Budgets) -> io::Result<Report> {
    if report.source_kind != SourceKind::Apache || report.alias_targets.is_some() {
        return Err(invalid());
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let reader = ReadRoot::new(absolute.parent().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let bytes = reader
        .read(
            Path::new(absolute.file_name().ok_or_else(invalid)?),
            budgets.file_bytes.min(65_536),
        )
        .map_err(|_| invalid())?;
    let mut manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if manifest.schema_version != 1
        || manifest.source_sha256 != report.source_sha256
        || !digest(&manifest.observation_sha256)
        || manifest.targets.is_empty()
        || manifest.targets.len() > 256
    {
        return Err(invalid());
    }
    let prior = report
        .files
        .iter()
        .chain(report.mime_files.iter().map(|a| &a.source))
        .chain(report.proxy_files.iter().map(|a| &a.source))
        .chain(
            report
                .access_inventory
                .iter()
                .flat_map(|i| i.files.iter().map(|a| &a.source)),
        )
        .collect::<Vec<_>>();
    let total = prior
        .iter()
        .try_fold(bytes.len() as u64, |sum, file| {
            sum.checked_add(file.bytes as u64).ok_or_else(invalid)
        })?
        .checked_add(
            report
                .access_inventory
                .as_ref()
                .map_or(0, |i| i.manifest_bytes as u64),
        )
        .ok_or_else(invalid)?;
    if prior
        .len()
        .saturating_add(1)
        .saturating_add(usize::from(report.access_inventory.is_some()))
        > budgets.files
        || total > budgets.total_bytes
    {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for target in &manifest.targets {
        let index = target.rule.checked_sub(1).ok_or_else(invalid)?;
        let rule = report
            .rules
            .get(index)
            .filter(|r| r.id == target.rule)
            .ok_or_else(invalid)?;
        let captured = report
            .captured
            .get(index)
            .filter(|r| r.id == target.rule)
            .ok_or_else(invalid)?;
        if !seen.insert(target.rule)
            || rule.block
            || !rule.directive.eq_ignore_ascii_case("alias")
            || captured.arguments.len() != 2
            || !literal(&captured.arguments[1])
        {
            return Err(invalid());
        }
    }
    manifest.targets.sort_by_key(|target| target.rule);
    report.alias_targets = Some(Inventory {
        base_source_sha256: report.source_sha256.clone(),
        evidence_sha256: super::hex_digest(&Sha256::digest(&bytes)),
        observation_sha256: manifest.observation_sha256,
        targets: manifest.targets,
    });
    report.source_sha256 = report.fingerprint();
    Ok(report)
}

/// Explicit directory-only capture. Never read contents, list children, execute
/// source code or fall back after a failed no-symlink directory open.
pub fn capture_directories_file(report: &Report, path: &Path, budgets: Budgets) -> io::Result<()> {
    if report.source_kind != SourceKind::Apache
        || report.snapshot_root.is_some()
        || report.alias_targets.is_some()
    {
        return Err(invalid());
    }
    let effective = report.effective().ok_or_else(invalid)?;
    let mut skipped = Vec::new();
    let mut selected = Vec::new();
    for rule in effective
        .rules
        .iter()
        .filter(|rule| rule.directive.eq_ignore_ascii_case("alias"))
    {
        let Some(captured) = report
            .captured
            .get(rule.id.checked_sub(1).ok_or_else(invalid)?)
        else {
            return Err(invalid());
        };
        let parent = rule
            .parent
            .and_then(|id| effective.rules.get(id.checked_sub(1)?));
        if rule.block
            || !matches!(rule.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !rule.parent.is_none_or(|_| {
                parent.is_some_and(|r| r.directive.eq_ignore_ascii_case("virtualhost"))
            })
            || captured.arguments.len() != 2
            || !crate::config::valid_redirect_prefix(&captured.arguments[0])
            || !literal(&captured.arguments[1])
        {
            skipped.push(rule.id);
            continue;
        }
        selected.push((rule.id, captured.arguments[1].as_str()));
    }
    if selected.len() > 256 || selected.len() > budgets.directory_entries {
        return Err(invalid());
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    for rule in &effective.rules {
        let Some(captured) = report
            .captured
            .get(rule.id.checked_sub(1).ok_or_else(invalid)?)
        else {
            return Err(invalid());
        };
        let root = if rule.directive.eq_ignore_ascii_case("documentroot")
            && captured.arguments.len() == 1
        {
            Some(&captured.arguments[0])
        } else if rule.directive.eq_ignore_ascii_case("alias") && captured.arguments.len() == 2 {
            Some(&captured.arguments[1])
        } else {
            None
        };
        if root.is_some_and(|root| literal(root) && absolute.starts_with(root)) {
            return Err(invalid());
        }
    }
    let writer = ReadRoot::new(absolute.parent().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let name = absolute
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    let mut targets = Vec::new();
    let mut observations = Vec::new();
    for (rule, path) in selected {
        // O_DIRECTORY plus the resolver's complete no-symlink lookup establish
        // a readable directory without opening devices or reading file data.
        let result = if Path::new(path).starts_with(&report.boundary) {
            ReadRoot::new(Path::new(path))
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "outside capture root",
            ))
        };
        let qualified = result.is_ok();
        observations.push(serde_json::json!({"rule":rule,"source_path":path,"readable_directory":qualified,"errno":result.err().and_then(|e|e.raw_os_error())}));
        if qualified {
            targets.push(Target {
                rule,
                kind: Kind::Directory,
            });
        }
    }
    let receipt = serde_json::json!({"schema_version":1,"source_sha256":report.source_sha256,"source_executed":false,
        "method":"ReadRoot directory-only no-symlink opens","globally_atomic":false,"skipped_rules":skipped,"targets":observations,
        "captured_unix_seconds":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_secs()});
    let bytes = serde_json::to_vec_pretty(&receipt).map_err(io::Error::other)?;
    if bytes.len() as u64 > budgets.file_bytes || bytes.len() as u64 > budgets.total_bytes {
        return Err(invalid());
    }
    writer.write_new(&format!("{name}.observation.json"), &bytes)?;
    if targets.is_empty() || targets.len() != observations.len() {
        writer.sync()?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "directory alias capture incomplete; protected observation file was retained",
        ));
    }
    let manifest = Manifest {
        schema_version: 1,
        source_sha256: report.source_sha256.clone(),
        observation_sha256: Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        targets,
    };
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?;
    if bytes.len() > 65_536 || bytes.len() as u64 > budgets.file_bytes {
        return Err(invalid());
    }
    // Manifest last: a retained receipt alone never claims completed capture.
    writer.write_new(name, &bytes)?;
    writer.sync()
}
