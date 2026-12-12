//! Explicit access snapshots are data, never includes or instructions to walk a host.
use super::{Budgets, Captured, Disposition, Intent, Report, Rule, SourceFile, SourceKind, syntax};
use crate::{
    diagnostic::{Diagnostic, Location},
    source::ReadRoot,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io,
    path::{Component, Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    source_sha256: String,
    access_file_names: Vec<String>,
    roots: Vec<Coverage>,
    files: Vec<File>,
}

/// Supplied capture coverage, not a proof of effective Apache AllowOverride policy.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub root: PathBuf,
    pub resolved_root: Option<PathBuf>,
    pub complete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: PathBuf,
    snapshot: PathBuf,
    sha256: String,
}

/// Access-file rule IDs are local to this asset; they never enter server scope.
#[derive(Clone, Debug, Serialize)]
pub struct Asset {
    pub source: SourceFile,
    pub rules: Vec<Rule>,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(skip)]
    pub(crate) captured: Vec<Captured>,
}

/// Redacted parsed access files, with source binding and explicit coverage gaps.
#[derive(Clone, Debug, Serialize)]
pub struct Inventory {
    #[serde(skip)]
    pub(crate) manifest_bytes: usize,
    pub config_source_sha256: String,
    pub access_file_names: Vec<String>,
    pub roots: Vec<Coverage>,
    pub files: Vec<Asset>,
    pub effective_policy_qualified: bool,
}

impl Inventory {
    pub(super) fn fingerprint_bytes(&self) -> Vec<u8> {
        // Physical snapshot placement is deliberately absent. Syntax and arguments
        // derive from the hashed bytes; no source argument is serialized here.
        let mut out = Vec::new();
        let mut part = |bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        };
        part(self.config_source_sha256.as_bytes());
        for name in &self.access_file_names {
            part(name.as_bytes());
        }
        for root in &self.roots {
            part(root.root.as_os_str().as_encoded_bytes());
            part(
                root.resolved_root
                    .as_deref()
                    .unwrap_or(&root.root)
                    .as_os_str()
                    .as_encoded_bytes(),
            );
            part(&[u8::from(root.complete)]);
        }
        for asset in &self.files {
            part(asset.source.path.as_bytes());
            part(asset.source.sha256.as_bytes());
        }
        out
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid, stale, unconfined or over-budget Apache access inventory",
    )
}
fn normal(path: &Path, absolute: bool) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    path.is_absolute() == absolute
        && !text.is_empty()
        && text.len() <= 8192
        && !text.contains("//")
        && !text.bytes().any(|c| c.is_ascii_control() || c == b'\\')
        && !text.split('/').any(|c| matches!(c, "." | ".."))
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn read(reader: &ReadRoot, path: &Path, max: u64) -> io::Result<Vec<u8>> {
    reader.read(path, max).map_err(|_| invalid())
}

/// Read a bounded manifest and confined relative snapshots after ordinary/module discovery.
/// Never evaluate conditions, expand includes, open logical source paths or execute handlers.
pub fn inspect_file(mut report: Report, path: &Path, budgets: Budgets) -> io::Result<Report> {
    if report.source_kind != SourceKind::Apache
        || report.access_inventory.is_some()
        || report.alias_targets.is_some()
    {
        return Err(invalid());
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let reader = ReadRoot::new(absolute.parent().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let bytes = read(
        &reader,
        Path::new(absolute.file_name().ok_or_else(invalid)?),
        budgets.file_bytes.min(1_048_576),
    )?;
    let mut manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if manifest.schema_version != 1
        || manifest.source_sha256 != report.source_sha256
        || manifest.roots.is_empty()
        || manifest.roots.len() > 1024
        || manifest.access_file_names.is_empty()
        || manifest.access_file_names.len() > 8
        || manifest.files.len() > budgets.files
    {
        return Err(invalid());
    }
    let mut names = BTreeSet::new();
    for name in &manifest.access_file_names {
        if name.is_empty()
            || name.len() > 255
            || matches!(name.as_str(), "." | "..")
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            || !names.insert(name.clone())
        {
            return Err(invalid());
        }
    }
    manifest.access_file_names.sort();
    manifest.roots.sort_by(|a, b| a.root.cmp(&b.root));
    let mut roots = BTreeSet::new();
    for root in &manifest.roots {
        if !normal(&root.root, true)
            || root.root == Path::new("/")
            || root
                .resolved_root
                .as_ref()
                .is_some_and(|p| !normal(p, true) || p == Path::new("/"))
            || !roots.insert(&root.root)
        {
            return Err(invalid());
        }
    }
    let prior: Vec<_> = report
        .files
        .iter()
        .chain(report.mime_files.iter().map(|f| &f.source))
        .chain(report.proxy_files.iter().map(|f| &f.source))
        .collect();
    let mut total = prior.iter().try_fold(bytes.len() as u64, |sum, file| {
        sum.checked_add(file.bytes as u64).ok_or_else(invalid)
    })?;
    if prior
        .len()
        .saturating_add(manifest.files.len())
        .saturating_add(1)
        > budgets.files
        || total > budgets.total_bytes
    {
        return Err(invalid());
    }
    manifest.files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut files = Vec::new();
    let mut paths = BTreeSet::new();
    let mut rules_left = budgets
        .rules
        .checked_sub(report.rules.len())
        .ok_or_else(invalid)?;
    for file in manifest.files {
        let parent = file.path.parent().ok_or_else(invalid)?;
        if !normal(&file.path, true)
            || !normal(&file.snapshot, false)
            || !file
                .path
                .file_name()
                .and_then(|p| p.to_str())
                .is_some_and(|p| names.contains(p))
            || !paths.insert(file.path.clone())
            || !manifest.roots.iter().any(|root| {
                let root = root.resolved_root.as_deref().unwrap_or(&root.root);
                parent.starts_with(root) || root.starts_with(parent)
            })
        {
            return Err(invalid());
        }
        let remaining = budgets.total_bytes.checked_sub(total).ok_or_else(invalid)?;
        let data = read(&reader, &file.snapshot, budgets.file_bytes.min(remaining))?;
        if hash(&data) != file.sha256 {
            return Err(invalid());
        }
        total = total.checked_add(data.len() as u64).ok_or_else(invalid)?;
        let text = std::str::from_utf8(&data).map_err(|_| invalid())?;
        let mut asset = Asset {
            source: SourceFile {
                path: file.path.display().to_string(),
                snapshot_path: Some(
                    absolute
                        .parent()
                        .ok_or_else(invalid)?
                        .join(&file.snapshot)
                        .display()
                        .to_string(),
                ),
                resolved_path: file.path.display().to_string(),
                bytes: data.len(),
                sha256: file.sha256,
            },
            rules: vec![],
            diagnostics: vec![],
            captured: vec![],
        };
        match syntax::parse(text, SourceKind::Apache) {
            Ok(nodes) => parse_nodes(&mut asset, &file.path, text, nodes, None, &mut rules_left)?,
            Err(error) => asset.diagnostics.push(Diagnostic::new(
                "E_ACCESS_SYNTAX",
                error.message,
                &file.path,
                text,
                error.span,
            )),
        }
        files.push(asset);
    }
    report.access_inventory = Some(Inventory {
        manifest_bytes: bytes.len(),
        config_source_sha256: report.source_sha256.clone(),
        access_file_names: manifest.access_file_names,
        roots: manifest.roots,
        files,
        effective_policy_qualified: false,
    });
    report.source_sha256 = report.fingerprint();
    report.limitations.push("access snapshots are parsed separately; supplied coverage, effective AllowOverride/AllowOverrideList, conditions, aliases and policy conversion remain unqualified");
    Ok(report)
}

fn parse_nodes(
    asset: &mut Asset,
    path: &Path,
    text: &str,
    nodes: Vec<syntax::Node>,
    parent: Option<usize>,
    left: &mut usize,
) -> io::Result<()> {
    for node in nodes {
        *left = left.checked_sub(1).ok_or_else(invalid)?;
        let id = asset.rules.len() + 1;
        let mut context = parent
            .and_then(|p| asset.rules.get(p - 1))
            .map(|p| p.context.clone())
            .unwrap_or_else(|| vec!["accessfile".to_owned()]);
        if let Some(parent) = parent {
            context.push(asset.rules[parent - 1].directive.to_ascii_lowercase());
        }
        asset.rules.push(Rule { id, parent, block: node.block, directive: node.name.clone(), context, intent: Intent::AccessPolicy, disposition: Disposition::ReviewRequired, code: if node.section_suffix { "R_APACHE_SECTION_SUFFIX" } else { "R_ACCESS_FILE_POLICY" }, reason: "captured access-file policy requires effective override, condition and path-scoped conversion", location: Location::new(path,text,node.span), include_chain: vec![] });
        asset.captured.push(Captured {
            id,
            directive: node.name,
            arguments: node.arguments,
            block: node.block,
            safe_open_comment_suffix: node.safe_open_comment_suffix,
        });
        parse_nodes(asset, path, text, node.children, Some(id), left)?;
    }
    Ok(())
}
