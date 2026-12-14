//! Read-only, source-aware discovery. No conversion or equivalence is claimed.

pub(crate) mod access_files;
mod alias_targets;
mod modules;
mod paths;
mod syntax;
pub use access_files::{Inventory as AccessInventory, inspect_file as inspect_with_access_file};
pub use alias_targets::capture_directories_file as capture_alias_directories_file;
pub use alias_targets::{
    Inventory as AliasTargetTypes, Kind as AliasTargetKind,
    inspect_file as inspect_with_alias_target_file,
};
pub use modules::{Condition as ModuleCondition, Resolution as ModuleResolution};
pub use modules::{inspect as inspect_with_modules, inspect_file as inspect_with_module_file};

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Component, Path, PathBuf},
};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    diagnostic::{Diagnostic, Location},
    source::ReadRoot,
};
use syntax::Node;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Apache,
    Nginx,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Supported,
    ReviewRequired,
    Blocking,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    Context,
    Include,
    Names,
    StaticFiles,
    Proxy,
    Fastcgi,
    Tls,
    AccessPolicy,
    Rewrite,
    Headers,
    Operational,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
pub struct Rule {
    pub id: usize,
    /// Owning block occurrence; include expansion keeps the caller's scope.
    pub parent: Option<usize>,
    pub block: bool,
    pub directive: String,
    pub context: Vec<String>,
    pub intent: Intent,
    pub disposition: Disposition,
    pub code: &'static str,
    pub reason: &'static str,
    pub location: Location,
    pub include_chain: Vec<Location>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SourceFile {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_path: Option<String>,
    pub resolved_path: String,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub report_version: u32,
    pub source_sha256: String,
    pub source_kind: SourceKind,
    pub deployable: bool,
    pub files: Vec<SourceFile>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mime_files: Vec<SourceAsset>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub proxy_files: Vec<SourceAsset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_resolution: Option<ModuleResolution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_inventory: Option<AccessInventory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias_targets: Option<AliasTargetTypes>,
    pub rules: Vec<Rule>,
    pub diagnostics: Vec<Diagnostic>,
    pub limitations: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_root: Option<String>,
    #[serde(skip)]
    pub(crate) captured: Vec<Captured>,
    #[serde(skip)]
    pub(crate) mime_data: BTreeMap<usize, CapturedText>,
    #[serde(skip)]
    pub(crate) proxy_data: BTreeMap<usize, CapturedText>,
    #[serde(skip)]
    pub(crate) boundary: PathBuf,
    /// Derived only from parsed, source-bound evidence; its digest is already
    /// included in the fingerprint through module_resolution.
    #[serde(skip)]
    pub(crate) observed_modules: ObservedModules,
}

#[derive(Clone, Debug, Serialize)]
pub struct SourceAsset {
    pub rule: usize,
    pub source: SourceFile,
}

#[derive(Clone)]
pub(crate) struct CapturedText(pub String);

#[derive(Clone, Default)]
pub(crate) struct ObservedModules(BTreeSet<String>);
impl ObservedModules {
    pub(crate) fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }
    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}
impl std::fmt::Debug for ObservedModules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ObservedModules([redacted])")
    }
}
impl std::fmt::Debug for CapturedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CapturedText([redacted])")
    }
}

impl Report {
    /// Compiler-only view. Serialized discovery keeps original parent provenance.
    pub(crate) fn effective(&self) -> Option<Self> {
        let transparent: BTreeSet<_> = self
            .module_resolution
            .as_ref()
            .into_iter()
            .flat_map(|resolution| &resolution.conditions)
            .filter(|condition| condition.result)
            .map(|condition| condition.rule)
            .collect();
        let mut result = self.clone();
        for rule in &mut result.rules {
            let mut parent = rule.parent;
            for _ in 0..syntax::MAX_DEPTH {
                let Some(id) = parent else {
                    break;
                };
                if id >= rule.id {
                    return None;
                }
                if !transparent.contains(&id) {
                    break;
                }
                parent = self.rules.get(id.checked_sub(1)?)?.parent;
            }
            rule.parent = parent;
        }
        for index in 0..result.rules.len() {
            let mut context = vec![];
            let mut parent = result.rules[index].parent;
            for _ in 0..syntax::MAX_DEPTH {
                let Some(id) = parent else {
                    break;
                };
                if id >= result.rules[index].id {
                    return None;
                }
                let rule = result.rules.get(id.checked_sub(1)?)?;
                context.push(if self.source_kind == SourceKind::Apache {
                    rule.directive.to_ascii_lowercase()
                } else {
                    rule.directive.clone()
                });
                parent = rule.parent;
            }
            if parent.is_some() {
                return None;
            }
            context.reverse();
            result.rules[index].context = context;
        }
        Some(result)
    }

    /// Bind logical source bytes and expanded occurrence order without exposing values.
    fn fingerprint(&self) -> String {
        let mut hash = Sha256::new();
        let mut part = |value: &[u8]| {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value);
        };
        part(b"zubio-source-v1");
        part(match self.source_kind {
            SourceKind::Apache => b"apache",
            SourceKind::Nginx => b"nginx",
        });
        for file in &self.files {
            part(file.path.as_bytes());
            part(file.sha256.as_bytes());
        }
        for (rule, captured) in self.rules.iter().zip(&self.captured) {
            part(&(rule.id as u64).to_be_bytes());
            part(&(rule.parent.unwrap_or(0) as u64).to_be_bytes());
            part(&[u8::from(rule.block)]);
            part(captured.directive.as_bytes());
            part(rule.location.file.as_bytes());
            part(&(rule.location.start as u64).to_be_bytes());
            part(&(captured.arguments.len() as u64).to_be_bytes());
            for argument in &captured.arguments {
                part(argument.as_bytes());
            }
        }
        if !self.mime_files.is_empty() {
            part(b"zubio-mime-assets-v1");
            for asset in &self.mime_files {
                part(&(asset.rule as u64).to_be_bytes());
                part(asset.source.path.as_bytes());
                part(asset.source.sha256.as_bytes());
            }
        }
        if !self.proxy_files.is_empty() {
            part(b"zubio-trusted-proxy-assets-v1");
            for asset in &self.proxy_files {
                part(&(asset.rule as u64).to_be_bytes());
                part(asset.source.path.as_bytes());
                part(asset.source.sha256.as_bytes());
            }
        }
        if let Some(resolution) = &self.module_resolution {
            part(b"zubio-apache-module-evidence-v1");
            part(resolution.evidence_sha256.as_bytes());
            for condition in &resolution.conditions {
                part(&(condition.rule as u64).to_be_bytes());
                part(&(condition.loaded_by.unwrap_or(0) as u64).to_be_bytes());
                part(&[u8::from(condition.result)]);
                if let Some(alias) = condition.alias {
                    part(b"zubio-observed-source-alias-v1");
                    part(&(alias as u64).to_be_bytes());
                }
                if let Some(absence) = condition.absence {
                    part(b"zubio-observed-module-absence-v1");
                    part(&(absence as u64).to_be_bytes());
                }
                if let Some(directive) = condition.directive {
                    part(b"zubio-observed-directive-v1");
                    part(&(directive as u64).to_be_bytes());
                }
            }
        }
        if let Some(inventory) = &self.access_inventory {
            part(b"zubio-apache-access-inventory-v1");
            part(&inventory.fingerprint_bytes());
        }
        if let Some(inventory) = &self.alias_targets {
            part(b"zubio-apache-alias-target-types-v1");
            part(inventory.base_source_sha256.as_bytes());
            part(inventory.evidence_sha256.as_bytes());
        }
        hex_digest(&hash.finalize())
    }
}

pub(crate) fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Argument values remain process-local; Debug and serialized reports redact them.
#[derive(Clone)]
pub(crate) struct Captured {
    pub id: usize,
    pub directive: String,
    pub arguments: Vec<String>,
    pub block: bool,
    pub safe_open_comment_suffix: bool,
}
impl std::fmt::Debug for Captured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Captured")
            .field("id", &self.id)
            .field("argument_count", &self.arguments.len())
            .field("arguments", &"redacted")
            .field("block", &self.block)
            .finish()
    }
}

/// Fixed discovery budgets; deliberately separate from HTTP serving limits.
#[derive(Clone, Debug)]
pub struct Budgets {
    pub file_bytes: u64,
    pub total_bytes: u64,
    pub files: usize,
    pub include_depth: usize,
    pub rules: usize,
    pub directory_entries: usize,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            file_bytes: 1_048_576,
            total_bytes: 8_388_608,
            files: 512,
            include_depth: 16,
            rules: 10_000,
            directory_entries: 4096,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Options {
    pub kind: SourceKind,
    pub source: PathBuf,
    /// Explicit containment boundary for includes. Defaults to the source parent.
    pub root: Option<PathBuf>,
    /// Physical snapshot containing the original absolute namespace below `/`.
    /// Mutually exclusive with `root`; ServerRoot values stay logical paths.
    pub snapshot_root: Option<PathBuf>,
    /// Apache's actual ServerRoot, when not established by a literal directive.
    pub server_root: Option<PathBuf>,
    pub budgets: Budgets,
}

/// Inspect supplied files only. Never invoke a server, shell, module or directive.
/// An unavailable initial source/root is an I/O error; nested failures are blocking findings.
pub fn inspect(options: Options) -> io::Result<Report> {
    inspect_inner(options, None)
}

fn inspect_inner(options: Options, module_facts: Option<modules::Facts>) -> io::Result<Report> {
    if options.root.is_some() && options.snapshot_root.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "root and snapshot-root are mutually exclusive",
        ));
    }
    // Preserve supplied aliases for source provenance and nginx's initial prefix.
    let absolute = |path: &Path| -> io::Result<PathBuf> {
        if path.is_absolute() {
            Ok(path.into())
        } else {
            Ok(std::env::current_dir()?.join(path))
        }
    };
    let input = absolute(&options.source)?;
    if input.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source needs a filename",
        ));
    }
    let declared_root = options
        .snapshot_root
        .as_ref()
        .or(options.root.as_ref())
        .map(|path| absolute(path))
        .transpose()?
        .unwrap_or_else(|| input.parent().unwrap_or(Path::new("/")).to_path_buf());
    let root = declared_root.canonicalize()?;
    let relative = input
        .strip_prefix(&declared_root)
        .or_else(|_| input.strip_prefix(&root))
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "source must be contained in the discovery root",
            )
        })?;
    let source = root.join(relative);
    if !root.is_dir() || !source.starts_with(&root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source must be contained in the discovery root",
        ));
    }
    let namespace = paths::Namespace {
        root: root.clone(),
        snapshot: options.snapshot_root.is_some(),
    };
    let source_identity = namespace.identity(&source)?;
    let server_root = options
        .server_root
        .as_ref()
        .map(|p| namespace.absolute(p)?.canonicalize())
        .transpose()?;
    if server_root
        .as_ref()
        .is_some_and(|p| !p.is_dir() || !p.starts_with(&root))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ServerRoot must be a directory within the discovery root",
        ));
    }
    let reader = ReadRoot::new(&root)?;
    let relative = source_identity
        .strip_prefix(&root)
        .map_err(io::Error::other)?;
    let bytes = reader.read(relative, options.budgets.file_bytes)?;
    let config_prefix = source.parent().unwrap_or(Path::new("/")).to_path_buf();
    let entry_logical = namespace.logical(&source);
    let boundary = root.clone();
    let mut discovery = Discovery {
        kind: options.kind,
        root,
        namespace,
        config_prefix,
        reader,
        server_root,
        budgets: options.budgets,
        total_bytes: 0,
        reads: 0,
        scanned_entries: 0,
        active: BTreeSet::new(),
        identities: BTreeMap::new(),
        files: BTreeMap::new(),
        pending_mime: vec![],
        pending_proxy_lists: vec![],
        module_facts,
        loaded_before: BTreeMap::new(),
        uncertain_module_prefix: false,
        transparent: BTreeSet::new(),
        report: Report {
            report_version: 2,
            source_sha256: String::new(),
            source_kind: options.kind,
            deployable: false,
            files: vec![],
            mime_files: vec![],
            proxy_files: vec![],
            module_resolution: None,
            access_inventory: None,
            alias_targets: None,
            rules: vec![],
            diagnostics: vec![],
            limitations: vec![
                "inspection only: this command does not generate or qualify a runnable candidate",
                "directive argument values and source excerpts are omitted to avoid credential leakage",
                "module/define/variable evaluation and effective inheritance require external evidence",
                "document roots and active access files have not been inventoried by inspection; native static conversion requires its explicit target and override policy",
            ],
            snapshot_root: None,
            captured: vec![],
            mime_data: BTreeMap::new(),
            proxy_data: BTreeMap::new(),
            boundary,
            observed_modules: ObservedModules::default(),
        },
    };
    discovery.report.snapshot_root = if discovery.namespace.snapshot {
        Some(discovery.root.display().to_string())
    } else {
        None
    };
    discovery.visit(source, bytes, &[], &[], None);
    for (index, operand) in std::mem::take(&mut discovery.pending_mime) {
        discovery.mime_file(index, &operand);
    }
    for (index, operand) in std::mem::take(&mut discovery.pending_proxy_lists) {
        discovery.proxy_file(index, &operand);
    }
    discovery.report.files = discovery.files.into_values().collect();
    if let Some(facts) = discovery.module_facts {
        discovery.report.observed_modules = ObservedModules(facts.loaded);
        discovery.report.module_resolution = Some(facts.resolution);
    }
    discovery.report.source_sha256 = discovery.report.fingerprint();
    if discovery.report.rules.is_empty() && discovery.report.diagnostics.is_empty() {
        discovery.report.diagnostics.push(Diagnostic::new(
            "E_EMPTY_SOURCE",
            "no source directives were discovered",
            &entry_logical,
            "",
            0..0,
        ));
    }
    Ok(discovery.report)
}

struct Discovery {
    kind: SourceKind,
    root: PathBuf,
    namespace: paths::Namespace,
    config_prefix: PathBuf,
    reader: ReadRoot,
    server_root: Option<PathBuf>,
    budgets: Budgets,
    total_bytes: u64,
    reads: usize,
    scanned_entries: usize,
    active: BTreeSet<PathBuf>,
    identities: BTreeMap<PathBuf, String>,
    files: BTreeMap<PathBuf, SourceFile>,
    pending_mime: Vec<(usize, String)>,
    pending_proxy_lists: Vec<(usize, String)>,
    module_facts: Option<modules::Facts>,
    loaded_before: BTreeMap<String, (usize, String)>,
    uncertain_module_prefix: bool,
    transparent: BTreeSet<usize>,
    report: Report,
}

impl Discovery {
    fn effective_parent(&self, mut parent: Option<usize>) -> Option<usize> {
        while let Some(id) = parent {
            if !self.transparent.contains(&id) {
                return parent;
            }
            parent = self
                .report
                .rules
                .get(id.checked_sub(1)?)
                .and_then(|r| r.parent);
        }
        None
    }

    fn conditional_context(&self, mut parent: Option<usize>) -> bool {
        while let Some(id) = parent {
            let Some(rule) = id.checked_sub(1).and_then(|i| self.report.rules.get(i)) else {
                return true;
            };
            let name = if self.kind == SourceKind::Apache {
                rule.directive.to_ascii_lowercase()
            } else {
                rule.directive.clone()
            };
            if !self.transparent.contains(&id)
                && (matches!(
                    name.as_str(),
                    "ifmodule" | "ifdirective" | "ifdefine" | "if" | "ifversion" | "macro"
                ) || matches!(classify(&name, self.kind, true), Intent::Unknown))
            {
                return true;
            }
            parent = rule.parent;
        }
        false
    }

    fn auxiliary_file(&mut self, operand: &str) -> io::Result<(String, SourceFile)> {
        (|| -> io::Result<_> {
            let operand = Path::new(operand);
            let path = if operand.is_absolute() {
                self.namespace.absolute(operand)?
            } else {
                self.server_root
                    .as_ref()
                    .ok_or_else(|| io::Error::other("ServerRoot required"))?
                    .join(operand)
            };
            let identity = self.namespace.identity(&path)?;
            if self.reads >= self.budgets.files {
                return Err(io::Error::other("file budget"));
            }
            let bytes = self.reader.read(
                identity
                    .strip_prefix(&self.root)
                    .map_err(io::Error::other)?,
                self.budgets.file_bytes,
            )?;
            if self.total_bytes.saturating_add(bytes.len() as u64) > self.budgets.total_bytes {
                return Err(io::Error::other("byte budget"));
            }
            self.reads += 1;
            self.total_bytes += bytes.len() as u64;
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if self
                .identities
                .get(&identity)
                .is_some_and(|old| *old != digest)
            {
                return Err(io::Error::other("source changed"));
            }
            self.identities.insert(identity.clone(), digest.clone());
            let text = String::from_utf8(bytes).map_err(io::Error::other)?;
            let file = SourceFile {
                path: self.namespace.logical(&path).display().to_string(),
                snapshot_path: self.namespace.snapshot.then(|| path.display().to_string()),
                resolved_path: identity.display().to_string(),
                bytes: text.len(),
                sha256: digest,
            };
            Ok((text, file))
        })()
    }
    fn proxy_file(&mut self, index: usize, operand: &str) {
        match self.auxiliary_file(operand) {
            Ok((text, source)) => {
                self.report.proxy_files.push(SourceAsset { rule: index + 1, source });
                self.report.proxy_data.insert(index + 1, CapturedText(text));
            }
            Err(_) => self.block_rule(index, "E_REMOTEIP_SOURCE", "trusted proxy lists require a bounded regular UTF-8 file within the explicit source namespace and share discovery file/byte budgets"),
        }
    }
    fn mime_file(&mut self, index: usize, operand: &str) {
        match self.auxiliary_file(operand) {
            Ok((text, source)) => {
                self.report.mime_files.push(SourceAsset { rule: index + 1, source });
                self.report.mime_data.insert(index + 1, CapturedText(text));
            }
            Err(_) => self.block_rule(index, "E_MIME_SOURCE", "TypesConfig requires a readable bounded UTF-8 regular file inside the explicit source namespace; MIME assets share discovery file/byte budgets"),
        }
    }
    fn visit(
        &mut self,
        path: PathBuf,
        bytes: Vec<u8>,
        context: &[String],
        chain: &[Location],
        parent: Option<usize>,
    ) {
        if self.reads >= self.budgets.files
            || chain.len() > self.budgets.include_depth
            || self.total_bytes.saturating_add(bytes.len() as u64) > self.budgets.total_bytes
        {
            self.problem(
                "E_DISCOVERY_LIMIT",
                "discovery file/byte/include-depth budget exceeded",
                &path,
                "",
                0..0,
            );
            return;
        }
        let identity = match self.namespace.identity(&path) {
            Ok(identity) => identity,
            Err(_) => {
                self.problem(
                    "E_INCLUDE_ESCAPE",
                    "source escapes the discovery boundary",
                    &path,
                    "",
                    0..0,
                );
                return;
            }
        };
        if !self.active.insert(identity.clone()) {
            self.problem("E_INCLUDE_CYCLE", "include cycle detected", &path, "", 0..0);
            return;
        }
        self.reads += 1;
        self.total_bytes += bytes.len() as u64;
        let digest = hex_digest(&Sha256::digest(&bytes));
        if self
            .identities
            .get(&identity)
            .is_some_and(|previous| *previous != digest)
        {
            self.problem(
                "E_SOURCE_CHANGED",
                "source changed during discovery",
                &path,
                "",
                0..0,
            );
        }
        self.identities.insert(identity.clone(), digest.clone());
        let logical_file = self.namespace.logical(&path).display().to_string();
        self.files.insert(
            path.clone(),
            SourceFile {
                path: logical_file.clone(),
                snapshot_path: if self.namespace.snapshot {
                    Some(path.display().to_string())
                } else {
                    None
                },
                resolved_path: identity.display().to_string(),
                bytes: bytes.len(),
                sha256: digest,
            },
        );
        match String::from_utf8(bytes) {
            Ok(text) => match syntax::parse(&text, self.kind) {
                Ok(nodes) => {
                    let lines = zubio::diagnostic::LineIndex::new(&text);
                    self.walk(
                        &path,
                        &logical_file,
                        &lines,
                        &text,
                        &nodes,
                        context,
                        chain,
                        parent,
                    );
                }
                Err(e) => self.problem("E_SOURCE_SYNTAX", e.message, &path, &text, e.span),
            },
            Err(_) => self.problem(
                "E_SOURCE_UTF8",
                "source configuration must be UTF-8",
                &path,
                "",
                0..0,
            ),
        }
        self.active.remove(&identity);
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &mut self,
        path: &Path,
        logical_file: &str,
        lines: &zubio::diagnostic::LineIndex,
        text: &str,
        nodes: &[Node],
        context: &[String],
        chain: &[Location],
        parent: Option<usize>,
    ) {
        for node in nodes {
            if self.report.rules.len() >= self.budgets.rules || context.len() >= syntax::MAX_DEPTH {
                self.problem(
                    "E_DISCOVERY_LIMIT",
                    "discovery rule/context budget exceeded",
                    path,
                    text,
                    node.span.clone(),
                );
                return;
            }
            let name = match self.kind {
                SourceKind::Apache => node.name.to_ascii_lowercase(),
                SourceKind::Nginx => node.name.clone(),
            };
            let intent = classify(&name, self.kind, node.block);
            let conditional = self.conditional_context(parent);
            let variable = node.arguments.iter().any(|value| match self.kind {
                SourceKind::Apache => value.contains("${") || value.contains("%{"),
                SourceKind::Nginx => value.as_bytes().windows(2).any(|pair| {
                    pair[0] == b'$'
                        && (pair[1].is_ascii_alphanumeric() || matches!(pair[1], b'_' | b'{'))
                }),
            });
            let condition_proof = if self.kind == SourceKind::Apache
                && node.block
                && matches!(name.as_str(), "ifmodule" | "ifdirective")
                && !conditional
                && !variable
                && !node.section_suffix
                && node.arguments.len() == 1
            {
                let operand = &node.arguments[0];
                let (negated, identity) = operand
                    .strip_prefix('!')
                    .map_or((false, operand.as_str()), |s| (true, s));
                self.module_facts
                    .as_ref()
                    .and_then(|facts| {
                        if name == "ifmodule" {
                            facts.proof(identity, &self.loaded_before)
                        } else if !self.uncertain_module_prefix {
                            facts.directive_proof(identity, &self.loaded_before)
                        } else {
                            None
                        }
                    })
                    .map(|mut proof| {
                        proof.present ^= negated;
                        proof
                    })
            } else {
                None
            };
            let include = matches!(intent, Intent::Include);
            let (disposition, code, reason) = if conditional {
                (
                    Disposition::Blocking,
                    "E_CONDITIONAL",
                    "effective conditional/macro context is unresolved; nested includes are not executed",
                )
            } else if let Some(proof) = condition_proof {
                (
                    Disposition::Supported,
                    if name == "ifdirective" {
                        if proof.present {
                            "S_DIRECTIVE_TRUE"
                        } else {
                            "S_DIRECTIVE_FALSE"
                        }
                    } else if proof.present {
                        "S_MODULE_TRUE"
                    } else {
                        "S_MODULE_FALSE"
                    },
                    "source-bound observed module identity/absence or directive availability at the exact ordered module-load prefix establishes this condition; unknown absence is not inferred",
                )
            } else if variable {
                (
                    Disposition::Blocking,
                    "E_VARIABLE",
                    "source variables/expressions require explicit resolution; nothing was evaluated",
                )
            } else if matches!(intent, Intent::Unknown) {
                (
                    Disposition::Blocking,
                    "E_UNSUPPORTED",
                    "unrecognized directive/context may affect behavior or security",
                )
            } else if matches!(
                name.as_str(),
                "ifmodule" | "ifdirective" | "ifdefine" | "if" | "ifversion" | "macro"
            ) {
                (
                    Disposition::Blocking,
                    "E_CONDITIONAL",
                    "condition or macro requires evidence and is not evaluated",
                )
            } else if include {
                (
                    Disposition::Supported,
                    "I_INCLUDE",
                    "literal include discovery; this does not imply effective behavior is translated",
                )
            } else if node.section_suffix {
                (
                    Disposition::ReviewRequired,
                    "R_APACHE_SECTION_SUFFIX",
                    "trailing section annotation is a legacy syntax case, not general inline-comment support; conversion remains blocked",
                )
            } else {
                (
                    Disposition::ReviewRequired,
                    "R_BEHAVIOR",
                    "source intent identified; effective scope and native equivalence are not established",
                )
            };
            let index = self.report.rules.len();
            self.report.rules.push(Rule {
                id: index + 1,
                parent,
                block: node.block,
                directive: if self.kind == SourceKind::Nginx
                    && context.last().is_some_and(|s| s == "types")
                    && name != "include"
                {
                    "mime_type".into()
                } else {
                    node.name.clone()
                },
                context: context.to_vec(),
                intent,
                disposition,
                code,
                reason,
                location: lines.location(logical_file, text, node.span.clone()),
                include_chain: chain.to_vec(),
            });
            self.report.captured.push(Captured {
                id: index + 1,
                directive: node.name.clone(),
                arguments: node.arguments.clone(),
                block: node.block,
                safe_open_comment_suffix: node.safe_open_comment_suffix,
            });
            if let Some(proof) = condition_proof {
                if let Some(facts) = &mut self.module_facts {
                    facts.resolution.conditions.push(ModuleCondition {
                        rule: index + 1,
                        loaded_by: proof.loaded_by,
                        result: proof.present,
                        alias: proof.alias,
                        absence: proof.absence,
                        directive: proof.directive,
                    });
                }
                if proof.present {
                    self.transparent.insert(index + 1);
                }
            }
            if self.kind == SourceKind::Apache
                && name == "loadmodule"
                && !node.block
                && !conditional
                && !variable
                && node.arguments.len() == 2
                && self.effective_parent(parent).is_none()
            {
                if self.loaded_before.contains_key(&node.arguments[0]) {
                    self.uncertain_module_prefix = true;
                } else {
                    self.loaded_before.insert(
                        node.arguments[0].clone(),
                        (index + 1, node.arguments[1].clone()),
                    );
                }
            } else if self.kind == SourceKind::Apache
                && matches!(name.as_str(), "loadmodule" | "loadfile" | "use")
            {
                // A conditional, variable, duplicate or otherwise ineligible load
                // prevents proving the complete prefix at later directive checks.
                self.uncertain_module_prefix = true;
            }
            if self.kind == SourceKind::Apache
                && include
                && (conditional || variable || node.section_suffix || node.arguments.len() != 1)
            {
                // A skipped include may contain another load or macro use.
                self.uncertain_module_prefix = true;
            }
            if self.kind == SourceKind::Apache && name == "typesconfig" && !conditional && !variable
            {
                if node.arguments.len() == 1 && self.effective_parent(parent).is_none() {
                    self.pending_mime.push((index, node.arguments[0].clone()));
                } else {
                    self.block_rule(
                        index,
                        "E_MIME_SOURCE",
                        "TypesConfig requires one literal operand at global scope; per-vhost declarations are not treated as separate MIME tables",
                    );
                }
            }
            if self.kind == SourceKind::Apache
                && name == "remoteiptrustedproxylist"
                && !conditional
                && !variable
            {
                let parent = self.effective_parent(parent);
                let eligible = parent.is_none()
                    || parent
                        .and_then(|id| self.report.rules.get(id - 1))
                        .is_some_and(|r| {
                            r.block && r.directive.eq_ignore_ascii_case("virtualhost")
                        });
                if !node.block && node.arguments.len() == 1 && eligible {
                    self.pending_proxy_lists
                        .push((index, node.arguments[0].clone()));
                } else {
                    self.block_rule(index, "E_REMOTEIP_SOURCE", "trusted proxy lists require one literal operand at global/virtual-host scope");
                }
            }
            if self.kind == SourceKind::Apache && name == "serverroot" && !conditional && !variable
            {
                if self.effective_parent(parent).is_some() {
                    self.block_rule(
                        index,
                        "E_SERVER_ROOT_CONTEXT",
                        "ServerRoot outside global scope cannot establish include semantics",
                    );
                } else if node.arguments.len() == 1 {
                    let candidate = Path::new(&node.arguments[0]);
                    match self.namespace.absolute(candidate).and_then(|candidate| candidate.canonicalize()) {
                        Ok(p) if candidate.is_absolute() && p.is_dir() && p.starts_with(&self.root) => self.server_root = Some(p),
                        _ => self.block_rule(index, "E_SERVER_ROOT", "literal ServerRoot must be an existing absolute directory within discovery root"),
                    }
                } else {
                    self.block_rule(
                        index,
                        "E_SERVER_ROOT",
                        "ServerRoot requires one literal absolute directory",
                    );
                }
            }
            if include && disposition == Disposition::Supported {
                if node.arguments.len() != 1 {
                    self.block_rule(
                        index,
                        "E_INCLUDE_ARGS",
                        "include requires exactly one literal path",
                    );
                } else {
                    let mut next_chain = chain.to_vec();
                    next_chain.push(lines.location(logical_file, text, node.span.clone()));
                    let optional = name == "includeoptional"
                        || self.kind == SourceKind::Nginx && contains_glob(&node.arguments[0]);
                    let before = self.report.diagnostics.len();
                    match self.resolve_include(&node.arguments[0]) {
                        Ok(paths) if paths.is_empty() && !optional => self.block_rule(
                            index,
                            "E_INCLUDE_MISSING",
                            "mandatory include matched no files",
                        ),
                        Ok(paths) => {
                            for included in paths {
                                if next_chain.len() > self.budgets.include_depth
                                    || self.reads >= self.budgets.files
                                {
                                    self.block_rule(
                                        index,
                                        "E_DISCOVERY_LIMIT",
                                        "include file/depth budget exceeded",
                                    );
                                    break;
                                }
                                let result =
                                    self.namespace.identity(&included).and_then(|canonical| {
                                        canonical
                                            .strip_prefix(&self.root)
                                            .map_err(io::Error::other)
                                            .and_then(|relative| {
                                                self.reader.read(relative, self.budgets.file_bytes)
                                            })
                                    });
                                match result {
                                Ok(bytes) => self.visit(included, bytes, context, &next_chain, parent),
                                Err(_) => self.block_rule(index, "E_INCLUDE_READ", "included file is unreadable, nonregular or exceeds the byte budget"),
                            }
                            }
                        }
                        Err((code, reason)) => self.block_rule(index, code, reason),
                    }
                    if self.report.diagnostics.len() > before {
                        self.block_rule(
                            index,
                            "E_INCLUDE_INCOMPLETE",
                            "included source has blocking discovery errors; inspect diagnostics",
                        );
                    }
                }
            }
            if node.block && condition_proof.is_none_or(|proof| proof.present) {
                let mut nested = context.to_vec();
                nested.push(name);
                self.walk(
                    path,
                    logical_file,
                    lines,
                    text,
                    &node.children,
                    &nested,
                    chain,
                    Some(index + 1),
                );
            }
        }
    }

    fn resolve_include(
        &mut self,
        value: &str,
    ) -> Result<Vec<PathBuf>, (&'static str, &'static str)> {
        let input = Path::new(value);
        if input.is_absolute() {
            self.namespace.absolute(input).map_err(|_| {
                (
                    "E_INCLUDE_PATH",
                    "include path has invalid absolute components",
                )
            })?;
        }
        if value.is_empty()
            || value.contains("**")
            || value.as_bytes().contains(&0)
            || value.split('/').any(|part| matches!(part, "." | ".."))
        {
            return Err((
                "E_INCLUDE_PATH",
                "empty, recursive-glob or invalid include path is unsupported",
            ));
        }
        let base = if input.is_absolute() {
            if self.namespace.snapshot {
                self.root.as_path()
            } else {
                Path::new("/")
            }
        } else if self.kind == SourceKind::Apache {
            self.server_root.as_deref().ok_or((
                "E_SERVER_ROOT_REQUIRED",
                "relative Apache includes require a literal ServerRoot or --server-root",
            ))?
        } else {
            &self.config_prefix
        };
        let mut paths = vec![base.to_path_buf()];
        for component in input.components() {
            match component {
                Component::RootDir => continue,
                Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                    return Err((
                        "E_INCLUDE_PATH",
                        "include dot/prefix components are unsupported",
                    ));
                }
                Component::Normal(part) => {
                    let Some(part) = part.to_str() else {
                        return Err(("E_INCLUDE_PATH", "include path must be UTF-8"));
                    };
                    let mut next = BTreeSet::new();
                    if contains_glob(part) {
                        if part.contains('\\')
                            || part.contains("[:")
                            || part.contains("[.")
                            || part.contains("[=")
                        {
                            return Err((
                                "E_INCLUDE_PATTERN",
                                "escaped or locale-sensitive glob components require explicit source-server support",
                            ));
                        }
                        let pattern = glob::Pattern::new(part)
                            .map_err(|_| ("E_INCLUDE_PATTERN", "invalid include glob pattern"))?;
                        for parent in &paths {
                            match parent.canonicalize() {
                                Ok(p) if p.starts_with(&self.root) => {}
                                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                                _ => {
                                    return Err((
                                        "E_INCLUDE_ESCAPE",
                                        "include glob would scan outside the discovery root",
                                    ));
                                }
                            }
                            let entries = match std::fs::read_dir(parent) {
                                Ok(entries) => entries,
                                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                                Err(_) => {
                                    return Err((
                                        "E_INCLUDE_READ",
                                        "include glob directory is unreadable",
                                    ));
                                }
                            };
                            for entry in entries {
                                self.scanned_entries = self.scanned_entries.saturating_add(1);
                                if self.scanned_entries > self.budgets.directory_entries {
                                    return Err((
                                        "E_DISCOVERY_LIMIT",
                                        "directory scan budget exceeded",
                                    ));
                                }
                                let entry = entry.map_err(|_| {
                                    ("E_INCLUDE_READ", "cannot read include directory entry")
                                })?;
                                if pattern.matches_path_with(
                                    Path::new(&entry.file_name()),
                                    glob::MatchOptions {
                                        case_sensitive: true,
                                        require_literal_separator: true,
                                        require_literal_leading_dot: true,
                                    },
                                ) {
                                    next.insert(parent.join(entry.file_name()));
                                }
                            }
                        }
                    } else {
                        next.extend(paths.iter().map(|p| p.join(part)));
                    }
                    paths = next.into_iter().collect();
                }
            }
        }
        let mut result = Vec::new();
        for path in paths {
            match path.canonicalize() {
                Ok(canonical) if canonical.starts_with(&self.root) => result.push(path),
                Ok(_) => {
                    return Err((
                        "E_INCLUDE_ESCAPE",
                        "include escapes the explicit discovery root, possibly through a symlink",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(("E_INCLUDE_READ", "cannot resolve included path")),
            }
        }
        result.sort();
        result.dedup();
        Ok(result)
    }

    fn block_rule(&mut self, index: usize, code: &'static str, reason: &'static str) {
        if let Some(rule) = self.report.rules.get_mut(index) {
            rule.disposition = Disposition::Blocking;
            rule.code = code;
            rule.reason = reason;
        }
    }

    fn problem(
        &mut self,
        code: &'static str,
        message: &'static str,
        path: &Path,
        text: &str,
        span: std::ops::Range<usize>,
    ) {
        // Bound diagnostics too: stopping discovery must not grow another unbounded queue.
        if self.report.diagnostics.len() < 128 {
            self.report.diagnostics.push(Diagnostic::new(
                code,
                message,
                &self.namespace.logical(path),
                text,
                span,
            ));
        }
    }
}

fn contains_glob(s: &str) -> bool {
    s.bytes().any(|c| matches!(c, b'*' | b'?' | b'['))
}

fn classify(name: &str, format: SourceKind, block: bool) -> Intent {
    use Intent::*;
    match (format, name) {
        (_, "include" | "includeoptional") => Include,
        (
            SourceKind::Apache,
            "virtualhost" | "directory" | "directorymatch" | "location" | "locationmatch" | "files"
            | "filesmatch" | "proxy" | "proxymatch" | "ifmodule" | "ifdirective" | "ifdefine"
            | "if" | "ifversion" | "macro",
        ) if block => Context,
        (SourceKind::Nginx, "http" | "server" | "location" | "upstream" | "events" | "if")
            if block =>
        {
            Context
        }
        (_, "servername" | "serveralias" | "server_name" | "listen") => Names,
        (
            _,
            "documentroot" | "directoryindex" | "root" | "alias" | "index" | "options"
            | "typesconfig" | "allowoverride" | "allowoverridelist" | "accessfilename",
        ) => StaticFiles,
        (
            _,
            "proxypass"
            | "proxypassmatch"
            | "proxypassreverse"
            | "proxypreservehost"
            | "proxy_pass"
            | "proxy_set_header"
            | "proxy_http_version"
            | "proxy_buffering"
            | "proxy_request_buffering"
            | "proxy_next_upstream"
            | "keepalive"
            | "keepalive_timeout"
            | "keepalive_requests",
        ) => Proxy,
        (
            _,
            "sethandler"
            | "proxyfcgibackendtype"
            | "addhandler"
            | "fastcgi_pass"
            | "fastcgi_param"
            | "fastcgi_index"
            | "fastcgi_split_path_info"
            | "fastcgi_keep_conn",
        ) => Fastcgi,
        (
            _,
            "sslengine"
            | "sslcertificatefile"
            | "sslcertificatekeyfile"
            | "sslcertificatechainfile"
            | "sslprotocol"
            | "ssl_certificate"
            | "ssl_certificate_key"
            | "ssl_protocols",
        ) => Tls,
        (
            _,
            "require"
            | "remoteipheader"
            | "remoteiptrustedproxy"
            | "remoteiptrustedproxylist"
            | "cgipassauth"
            | "order"
            | "allow"
            | "deny"
            | "authtype"
            | "authname"
            | "authuserfile"
            | "auth_basic"
            | "auth_basic_user_file"
            | "satisfy",
        ) => AccessPolicy,
        (
            _,
            "rewriteengine" | "rewritecond" | "rewriterule" | "redirect" | "redirectmatch"
            | "redirectpermanent" | "redirecttemp" | "return" | "rewrite" | "try_files",
        ) => Rewrite,
        (_, "header" | "add_header" | "expires" | "addtype" | "types") => Headers,
        (
            _,
            "serverroot" | "loadmodule" | "user" | "group" | "pid" | "pidfile" | "errorlog"
            | "customlog" | "logformat" | "error_log" | "access_log" | "worker_processes"
            | "worker_connections" | "sendfile" | "server_tokens" | "mergeslashes"
            | "merge_slashes",
        ) => Operational,
        _ => Unknown,
    }
}
