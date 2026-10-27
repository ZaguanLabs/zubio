//! Explicit observed module facts; never load a DSO or infer an absent module.

use super::{Options, Report, SourceKind};
use crate::source::ReadRoot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    schema_version: u32,
    source_sha256: String,
    server_sha256: String,
    observation_sha256: String,
    loaded_modules: Vec<String>,
}

pub(super) struct Facts {
    pub source_sha256: String,
    pub loaded: BTreeSet<String>,
    pub resolution: Resolution,
}

#[derive(Clone, Debug, Serialize)]
pub struct Resolution {
    pub evidence_sha256: String,
    pub server_sha256: String,
    pub observation_sha256: String,
    pub observed_module_count: usize,
    pub conditions: Vec<Condition>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Condition {
    pub rule: usize,
    pub loaded_by: usize,
    pub result: bool,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "require bounded source-bound Apache module evidence; module absence, aliases and arbitrary condition overrides are not accepted",
    )
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn parse(bytes: &[u8]) -> io::Result<Facts> {
    if bytes.len() > 65_536 {
        return Err(invalid());
    }
    let data: Evidence = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let loaded: BTreeSet<_> = data.loaded_modules.iter().cloned().collect();
    if data.schema_version != 1
        || !digest(&data.source_sha256)
        || !digest(&data.server_sha256)
        || !digest(&data.observation_sha256)
        || loaded.len() != data.loaded_modules.len()
        || loaded.len() > 256
        || loaded.iter().any(|s| {
            !s.ends_with("_module")
                || s.len() > 128
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    {
        return Err(invalid());
    }
    Ok(Facts {
        source_sha256: data.source_sha256,
        resolution: Resolution {
            evidence_sha256: Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            server_sha256: data.server_sha256,
            observation_sha256: data.observation_sha256,
            observed_module_count: loaded.len(),
            conditions: vec![],
        },
        loaded,
    })
}

/// Read only a bounded regular evidence file; never run the referenced server.
pub fn inspect_file(options: Options, path: &Path) -> io::Result<Report> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(invalid)?;
    let bytes = ReadRoot::new(parent)?.read(Path::new(name), 65_536)?;
    inspect(options, &bytes)
}

pub fn inspect(options: Options, bytes: &[u8]) -> io::Result<Report> {
    if options.kind != SourceKind::Apache {
        return Err(invalid());
    }
    let facts = parse(bytes)?;
    let baseline = super::inspect(options.clone())?;
    if baseline.source_sha256 != facts.source_sha256 || !baseline.diagnostics.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "module evidence must bind the complete current unresolved source inspection",
        ));
    }
    let resolved = super::inspect_inner(options, Some(facts))?;
    let before = baseline
        .files
        .iter()
        .chain(baseline.mime_files.iter().map(|m| &m.source));
    if before.into_iter().any(|before| {
        !resolved
            .files
            .iter()
            .chain(resolved.mime_files.iter().map(|m| &m.source))
            .any(|after| {
                after.resolved_path == before.resolved_path && after.sha256 == before.sha256
            })
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source changed while applying module evidence",
        ));
    }
    Ok(resolved)
}
