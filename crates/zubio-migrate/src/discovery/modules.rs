//! Explicit observed module facts; never load a DSO or infer an absent module.

use super::{Options, Report, SourceKind};
use crate::source::ReadRoot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    schema_version: u32,
    source_sha256: String,
    server_sha256: String,
    observation_sha256: String,
    loaded_modules: Vec<String>,
    #[serde(default, deserialize_with = "alias_records")]
    module_aliases: Option<Vec<Alias>>,
    #[serde(default, deserialize_with = "absence_records")]
    absent_modules: Option<Vec<Absence>>,
    #[serde(default, deserialize_with = "directive_records")]
    directive_checks: Option<Vec<Directive>>,
}

fn directive_records<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<Vec<Directive>>, D::Error> {
    Vec::<Directive>::deserialize(value).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Directive {
    name: String,
    present: bool,
    server_sha256: String,
    observation_sha256: String,
    module_inventory_sha256: String,
    /// Complete ordered, eligible LoadModule prefix at the condition, not the final inventory.
    module_loads: Vec<ModuleLoad>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleLoad {
    symbol: String,
    load_path: String,
    module_sha256: String,
}

fn alias_records<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<Vec<Alias>>, D::Error> {
    Vec::<Alias>::deserialize(value).map(Some)
}

fn absence_records<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<Vec<Absence>>, D::Error> {
    Vec::<Absence>::deserialize(value).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Absence {
    source_name: String,
    server_sha256: String,
    observation_sha256: String,
    /// Digest of the complete module-file identity inventory used for the probe.
    module_inventory_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alias {
    source_name: String,
    symbol: String,
    load_path: String,
    module_sha256: String,
    observation_sha256: String,
    server_sha256: String,
}

pub(super) struct Facts {
    pub source_sha256: String,
    pub loaded: BTreeSet<String>,
    pub resolution: Resolution,
    aliases: BTreeMap<String, (usize, Alias)>,
    absent: BTreeMap<String, (usize, Absence)>,
    directives: Vec<Directive>,
}

#[derive(Clone, Copy)]
pub(super) struct Proof {
    pub present: bool,
    pub loaded_by: Option<usize>,
    pub alias: Option<usize>,
    pub absence: Option<usize>,
    pub directive: Option<usize>,
}

impl Facts {
    pub fn proof(
        &self,
        operand: &str,
        loaded_before: &BTreeMap<String, (usize, String)>,
    ) -> Option<Proof> {
        if let Some((index, _)) = self.absent.get(operand) {
            if loaded_before.contains_key(operand) {
                return None;
            }
            return Some(Proof {
                present: false,
                loaded_by: None,
                alias: None,
                absence: Some(*index),
                directive: None,
            });
        }
        if self.loaded.contains(operand) {
            return loaded_before.get(operand).map(|(rule, _)| Proof {
                present: true,
                loaded_by: Some(*rule),
                alias: None,
                absence: None,
                directive: None,
            });
        }
        let (index, alias) = self.aliases.get(operand)?;
        loaded_before
            .get(&alias.symbol)
            .filter(|(_, path)| *path == alias.load_path)
            .map(|(rule, _)| Proof {
                present: true,
                loaded_by: Some(*rule),
                alias: Some(*index),
                absence: None,
                directive: None,
            })
    }

    pub fn directive_proof(
        &self,
        operand: &str,
        loaded_before: &BTreeMap<String, (usize, String)>,
    ) -> Option<Proof> {
        let mut prefix: Vec<_> = loaded_before.iter().collect();
        prefix.sort_unstable_by_key(|(_, (rule, _))| rule);
        self.directives
            .iter()
            .enumerate()
            .find_map(|(index, fact)| {
                (fact.name == operand
                    && fact.module_loads.len() == prefix.len()
                    && fact.module_loads.iter().zip(&prefix).all(
                        |(observed, (symbol, (_, path)))| {
                            observed.symbol == **symbol && observed.load_path == *path
                        },
                    ))
                .then_some(Proof {
                    present: fact.present,
                    loaded_by: None,
                    alias: None,
                    absence: None,
                    directive: Some(index + 1),
                })
            })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Resolution {
    pub evidence_sha256: String,
    pub server_sha256: String,
    pub observation_sha256: String,
    pub observed_module_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_alias_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_absence_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_directive_count: Option<usize>,
    pub conditions: Vec<Condition>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Condition {
    pub rule: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_by: Option<usize>,
    pub result: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub absence: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directive: Option<usize>,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "require bounded source-bound Apache module evidence; aliases and explicit absence need bound observations; arbitrary condition overrides are not accepted",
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
    if !matches!(
        (
            data.schema_version,
            &data.module_aliases,
            &data.absent_modules,
            &data.directive_checks
        ),
        (1, None, None, None)
            | (2, Some(_), None, None)
            | (3, Some(_), Some(_), None)
            | (4, Some(_), Some(_), Some(_))
    ) || !digest(&data.source_sha256)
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
    let observed_alias_count = data.module_aliases.as_ref().map(Vec::len);
    let observed_absence_count = data.absent_modules.as_ref().map(Vec::len);
    let observed_directive_count = data.directive_checks.as_ref().map(Vec::len);
    let mut aliases = BTreeMap::new();
    let mut alias_symbols = BTreeSet::new();
    if let Some(entries) = data.module_aliases {
        if (entries.is_empty() && data.schema_version == 2) || entries.len() > 256 {
            return Err(invalid());
        }
        for (index, alias) in entries.into_iter().enumerate() {
            let stem = alias
                .source_name
                .strip_prefix("mod_")
                .and_then(|s| s.strip_suffix(".c"));
            if alias.source_name.len() > 128
                || stem.is_none_or(|s| {
                    s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
                || !loaded.contains(&alias.symbol)
                || !alias_symbols.insert(alias.symbol.clone())
                || alias.load_path.is_empty()
                || alias.load_path.len() > 4096
                || alias.load_path.chars().any(char::is_control)
                || alias.load_path.contains("${")
                || alias.load_path.contains("%{")
                || !digest(&alias.module_sha256)
                || !digest(&alias.observation_sha256)
                || alias.server_sha256 != data.server_sha256
                || aliases
                    .insert(alias.source_name.clone(), (index + 1, alias))
                    .is_some()
            {
                return Err(invalid());
            }
        }
    }
    let mut absent = BTreeMap::new();
    let mut inventory = None;
    if let Some(entries) = data.absent_modules {
        if (entries.is_empty() && data.schema_version == 3) || entries.len() > 256 {
            return Err(invalid());
        }
        for (index, entry) in entries.into_iter().enumerate() {
            let identifier = entry
                .source_name
                .strip_suffix("_module")
                .or_else(|| entry.source_name.strip_suffix(".c"));
            if entry.source_name.len() > 128
                || identifier.is_none_or(|s| {
                    s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
                || loaded.contains(&entry.source_name)
                || aliases.contains_key(&entry.source_name)
                || entry.server_sha256 != data.server_sha256
                || !digest(&entry.observation_sha256)
                || !digest(&entry.module_inventory_sha256)
                || inventory
                    .as_ref()
                    .is_some_and(|digest| digest != &entry.module_inventory_sha256)
            {
                return Err(invalid());
            }
            inventory = Some(entry.module_inventory_sha256.clone());
            if absent
                .insert(entry.source_name.clone(), (index + 1, entry))
                .is_some()
            {
                return Err(invalid());
            }
        }
    }
    let directives = data.directive_checks.unwrap_or_default();
    if data.schema_version == 4 && (directives.is_empty() || directives.len() > 64) {
        return Err(invalid());
    }
    let mut identities = BTreeSet::new();
    let mut components = BTreeMap::new();
    let mut total_loads = 0usize;
    for fact in &directives {
        total_loads += fact.module_loads.len();
        if fact.name.is_empty()
            || fact.name.len() > 128
            || !fact
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || fact.server_sha256 != data.server_sha256
            || !digest(&fact.observation_sha256)
            || !digest(&fact.module_inventory_sha256)
            || fact.module_loads.len() > 256
            || total_loads > 4096
        {
            return Err(invalid());
        }
        let mut seen = BTreeSet::new();
        let mut prefix = Vec::new();
        for entry in &fact.module_loads {
            if !loaded.contains(&entry.symbol)
                || !seen.insert(&entry.symbol)
                || entry.load_path.is_empty()
                || entry.load_path.len() > 4096
                || entry.load_path.chars().any(char::is_control)
                || entry.load_path.contains("${")
                || entry.load_path.contains("%{")
                || !digest(&entry.module_sha256)
            {
                return Err(invalid());
            }
            let identity = (&entry.load_path, &entry.module_sha256);
            if components
                .insert(&entry.symbol, identity)
                .is_some_and(|old| old != identity)
                || aliases.values().any(|(_, alias)| {
                    alias.symbol == entry.symbol
                        && (alias.load_path != entry.load_path
                            || alias.module_sha256 != entry.module_sha256)
                })
            {
                return Err(invalid());
            }
            prefix.push((&entry.symbol, &entry.load_path));
        }
        if !identities.insert((&fact.name, prefix)) {
            return Err(invalid());
        }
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
            observed_alias_count,
            observed_absence_count,
            observed_directive_count,
            conditions: vec![],
        },
        loaded,
        aliases,
        absent,
        directives,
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
        .chain(baseline.mime_files.iter().map(|m| &m.source))
        .chain(baseline.proxy_files.iter().map(|m| &m.source));
    if before.into_iter().any(|before| {
        !resolved
            .files
            .iter()
            .chain(resolved.mime_files.iter().map(|m| &m.source))
            .chain(resolved.proxy_files.iter().map(|m| &m.source))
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
