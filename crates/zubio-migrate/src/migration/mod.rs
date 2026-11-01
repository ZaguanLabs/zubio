//! Conservative source-policy compilation. Unknown inherited behavior blocks.

mod proxy;

use crate::{
    config,
    diagnostic::Diagnostic,
    discovery::{Disposition, Report as Source, SourceKind},
    source::ReadRoot,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Deployment {
    schema_version: u32,
    source_sha256: String,
    frontend_policy: String,
    runtime_directory: PathBuf,
    listener: SocketAddr,
    limits: Option<config::Limits>,
    sites: Vec<Selection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    scope: usize,
    mode: Mode,
    public_origin: String,
    fallback: Option<Fallback>,
    files: Option<StaticDeployment>,
    redirect_policy: Option<String>,
    php: Option<PhpDeployment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PhpDeployment {
    parameter_policy: String,
    entries: Vec<PhpEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PhpEntry {
    path: String,
    source_script: PathBuf,
    script: PathBuf,
    authorization: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StaticDeployment {
    root: PathBuf,
    representation_policy: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Native,
    ApacheFallback,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fallback {
    endpoint: config::Endpoint,
    authority_policy: String,
    https_policy: String,
    client_ip_policy: String,
    application_policy: String,
    #[serde(default = "proxy::closed_pool")]
    pool: config::Pool,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub report_version: u32,
    /// This is a staging candidate, never a production acceptance certificate.
    pub deployable: bool,
    pub candidate_ready: bool,
    pub compatible: bool,
    pub deployment_sha256: Option<String>,
    pub candidate_sha256: Option<String>,
    pub source: Source,
    pub issues: Vec<Issue>,
    pub sites: Vec<Site>,
    pub rules: Vec<Evaluation>,
    pub native_diagnostics: Vec<Diagnostic>,
    pub policy_differences: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Issue {
    pub code: &'static str,
    pub scope: Option<usize>,
    pub rule: Option<usize>,
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Site {
    pub scope: usize,
    pub selected: bool,
    pub candidate: bool,
    pub mode: Option<Mode>,
    pub retained_rule_ids: Vec<usize>,
    pub inactive_rule_ids: Vec<usize>,
    pub rule_ids: Vec<usize>,
    pub issue_ids: Vec<usize>,
}

#[derive(Debug, Serialize)]
pub struct Evaluation {
    pub rule: usize,
    pub disposition: Disposition,
    pub code: &'static str,
    pub reason: &'static str,
    pub affected_scopes: Vec<usize>,
    pub generated: Vec<String>,
    pub retained_scopes: Vec<usize>,
    /// Source occurrences remain intact; inactivity is specific to a site.
    pub inactive_scopes: Vec<usize>,
    pub inactive_reason: Option<&'static str>,
}

/// Native bytes remain separate from redacted reports and Debug output.
pub struct Compilation {
    pub report: Report,
    candidate: Option<String>,
}
impl std::fmt::Debug for Compilation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compilation")
            .field("report", &self.report)
            .field("candidate", &self.candidate.as_ref().map(|_| "redacted"))
            .finish()
    }
}
impl Compilation {
    pub fn candidate(&self) -> Option<&str> {
        self.candidate.as_deref()
    }

    /// A fresh directory outside the source boundary; all files are create-new.
    /// Errors may leave a partial new directory: discard it, never activate it.
    pub fn write_output(&self, output: &Path) -> io::Result<()> {
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = parent.canonicalize()?;
        if parent.starts_with(&self.report.source.boundary) {
            return Err(io::Error::other(
                "migration output must be outside the source boundary",
            ));
        }
        let name = output
            .file_name()
            .ok_or_else(|| io::Error::other("output needs a new directory name"))?;
        if matches!(name.as_encoded_bytes(), b"." | b"..") {
            return Err(io::Error::other("invalid output directory name"));
        }
        let parent = ReadRoot::new(&parent)?;
        let directory = parent.create_private_directory(name)?;
        if let Some(candidate) = &self.candidate {
            directory.write_new("zubio.toml", candidate.as_bytes())?;
        }
        let provenance = serde_json::to_vec_pretty(&self.report.rules)?;
        directory.write_new("provenance.json", &provenance)?;
        // Report is the last artifact. A write error is never a completed export.
        directory.write_new("report.json", &serde_json::to_vec_pretty(&self.report)?)?;
        directory.sync()?;
        parent.sync()
    }
}

pub fn compile(source: Source, deployment: &[u8]) -> Compilation {
    let mut result = Compilation {
        candidate: None,
        report: Report {
            report_version: 1,
            deployable: false,
            candidate_ready: false,
            compatible: false,
            deployment_sha256: (deployment.len() <= 1_048_576).then(|| hash(deployment)),
            candidate_sha256: None,
            source,
            issues: vec![],
            sites: vec![],
            rules: vec![],
            native_diagnostics: vec![],
            policy_differences: vec![
                "zubio_strict_v1 deliberately replaces source unknown/default-host behavior, generic error responses and malformed/ambiguous request admission",
                "normalized target validation, trusted forwarding metadata, finite budgets and no request replay remain mandatory; native routes retain secret/dotfile guards while explicit Apache fallback delegates namespace policy",
                "qualified fixed Apache reverse proxies use documented Off defaults for ProxyRequests/ProxyPreserveHost and preserve On through validated public request authority; enabled worker reuse uses bounded native pool budgets rather than Apache process/thread-derived capacity",
                "qualified full-root Apache proxies bypass filesystem walking; narrowly recognized literal Directory policy and DocumentRoot remain in provenance as inactive only for that selected proxy site, while server MIME/charset, unknown contexts and URL policy retain their own mapping gates",
                "the explicit staging listener/public origin replace source exposure; TLS uses Zubio's reviewed policy and requires qualified renewal",
                "generated ordinary-HTTP mappings disable WebSocket upgrades; explicit source upgrade policy and its comparison suite are required before enabling them",
                "source-server/application comparisons, deployment inventory and release approval remain separate gates",
                "Apache fallback delegates the complete application namespace/policy to the explicitly declared backend; trust, access identity and source equivalence still require live qualification",
                "explicit zubio_static_v1 chooses weak native ETag identities, conservative If-Range dates, nosniff/protected-file policy and octet-stream fallback where Apache supplies no type; source validators and error pages may differ and verification must report differences",
                "zubio_static_v1 applies the selected literal directory header policy to native filesystem errors too; Apache can fail a directory walk before installing those filters, so error-header differences require explicit qualification",
                "zubio_static_v1 finalizes configured headers once on range errors; nginx may re-enter its filter and duplicate add_header fields on 416, and verification must retain that difference",
                "explicit zubio_redirect_v1 preserves qualified redirect status/Location and scoped literal headers while choosing empty native bodies, no-store/nosniff metadata, strict namespace guards and bounded output; source generated pages remain observable differences",
                "explicit zubio_fastcgi_v1 maps approved scripts with native canonical public Host/name/port and request paths, observed socket identity, HTTPS on/off, DOCUMENT_URI and sanitized bounded CGI parameters; source absent/software/connection metadata and generic backend errors can differ and require application verification",
            ],
        },
    };
    if deployment.len() > 1_048_576 {
        result.problem(
            "E_DEPLOYMENT_SIZE",
            None,
            None,
            "deployment exceeds 1 MiB; no digest or native output produced",
        );
        return result;
    }
    let Ok(text) = std::str::from_utf8(deployment) else {
        result.problem(
            "E_DEPLOYMENT",
            None,
            None,
            "deployment must be bounded UTF-8 TOML",
        );
        return result;
    };
    let parsed = toml::from_str::<Deployment>(text).ok();
    let Some(deployment) = parsed else {
        result.problem(
            "E_DEPLOYMENT",
            None,
            None,
            "invalid deployment contract, unknown field or ill-typed value",
        );
        return result;
    };
    if deployment.schema_version != 1
        || deployment.frontend_policy != "zubio_strict_v1"
        || deployment.source_sha256 != result.report.source.source_sha256
        || deployment.sites.is_empty()
        || deployment.sites.len() > 1024
        || deployment.listener.port() == 0
        || !deployment.runtime_directory.is_absolute()
    {
        result.problem("E_DEPLOYMENT_BINDING", None, None, "require schema/profile 1, exact source fingerprint, explicit runtime/listener and 1..1024 selections");
        return result;
    }
    let Some(effective) = result.report.source.effective() else {
        result.problem(
            "E_SOURCE_STRUCTURE",
            None,
            None,
            "invalid source parent structure",
        );
        return result;
    };
    let source = &effective;
    let mut scopes = BTreeSet::new();
    for rule in &source.rules {
        let name = if source.source_kind == SourceKind::Apache {
            rule.directive.to_ascii_lowercase()
        } else {
            rule.directive.clone()
        };
        if rule.block
            && matches!(
                (source.source_kind, name.as_str()),
                (SourceKind::Apache, "virtualhost") | (SourceKind::Nginx, "server")
            )
        {
            scopes.insert(rule.id);
        }
    }
    if scopes.is_empty() || scopes.len() > 1024 {
        result.problem("E_SITE_SCOPES", None, None, "require 1..1024 explicit VirtualHost/server occurrences; main-server-only and non-HTTP sources remain blocked");
        return result;
    }
    let mut selected = BTreeMap::new();
    for selection in deployment.sites {
        let scope = selection.scope;
        if !scopes.contains(&scope)
            || (selection.mode == Mode::Native) != selection.fallback.is_none()
            || (selection.mode == Mode::ApacheFallback
                && (selection.files.is_some()
                    || selection.redirect_policy.is_some()
                    || selection.php.is_some()))
            || selected.insert(scope, selection).is_some()
        {
            result.problem("E_SITE_SELECTION", Some(scope), None, "select a unique scope; apache_fallback requires its complete fallback contract and native mode forbids it");
            return result;
        }
    }
    let source = &effective;
    let mut owners = BTreeMap::new();
    let mut affiliations = 0usize;
    for rule in &source.rules {
        let owner = if scopes.contains(&rule.id) {
            Some(rule.id)
        } else {
            rule.parent
                .and_then(|parent| owners.get(&parent).copied().flatten())
        };
        owners.insert(rule.id, owner);
        let affected: Vec<_> =
            owner.map_or_else(|| scopes.iter().copied().collect(), |scope| vec![scope]);
        affiliations = affiliations.saturating_add(affected.len());
        if affiliations > 100_000 {
            result.problem(
                "E_POLICY_BUDGET",
                None,
                None,
                "effective rule/site affiliations exceed 100000",
            );
            return result;
        }
        let (disposition, code, reason) = proxy::evaluate(source, rule);
        result.report.rules.push(Evaluation {
            rule: rule.id,
            disposition,
            code,
            reason,
            affected_scopes: affected,
            generated: vec![],
            retained_scopes: vec![],
            inactive_scopes: vec![],
            inactive_reason: None,
        });
    }
    for scope in scopes {
        let rule_ids = result
            .report
            .rules
            .iter()
            .filter(|r| r.affected_scopes.contains(&scope))
            .map(|r| r.rule)
            .collect();
        result.report.sites.push(Site {
            scope,
            selected: selected.contains_key(&scope),
            candidate: false,
            mode: selected.get(&scope).map(|selection| selection.mode),
            retained_rule_ids: vec![],
            inactive_rule_ids: vec![],
            rule_ids,
            issue_ids: vec![],
        });
    }
    let all_scopes: Vec<_> = result.report.sites.iter().map(|s| s.scope).collect();
    for issue in proxy::ownership_issues(&effective, &all_scopes) {
        result.problem(issue.code, issue.scope, issue.rule, issue.reason);
    }
    for issue in proxy::structure(&effective) {
        result.problem(issue.code, issue.scope, issue.rule, issue.reason);
    }
    if !result.report.source.diagnostics.is_empty() {
        result.problem(
            "E_SOURCE_INCOMPLETE",
            None,
            None,
            "source discovery has blocking diagnostics; no native output can be emitted",
        );
    }
    // Retention is explicit and separate from translation. Unreadable/ambiguous
    // identity, include and frontend TLS policy cannot be waived by fallback.
    let retained = proxy::retained_rules(&effective);
    for evaluation in &mut result.report.rules {
        if retained.contains(&evaluation.rule) {
            for scope in &evaluation.affected_scopes {
                if selected
                    .get(scope)
                    .is_some_and(|s| s.mode == Mode::ApacheFallback)
                {
                    evaluation.retained_scopes.push(*scope);
                    if let Some(site) = result.report.sites.iter_mut().find(|s| s.scope == *scope) {
                        site.retained_rule_ids.push(evaluation.rule);
                    }
                }
            }
        }
    }
    for site in &mut result.report.sites {
        if selected.get(&site.scope).is_some_and(|selection| {
            selection.mode == Mode::Native
                && selection.files.is_none()
                && selection.php.is_none()
                && selection.redirect_policy.is_none()
        }) {
            site.inactive_rule_ids =
                proxy::inactive_filesystem_rules(source, site.scope, &site.rule_ids)
                    .into_iter()
                    .collect();
            for evaluation in &mut result.report.rules {
                if site
                    .inactive_rule_ids
                    .binary_search(&evaluation.rule)
                    .is_ok()
                {
                    evaluation.inactive_scopes.push(site.scope);
                    evaluation.inactive_reason =
                        Some("qualified_apache_root_proxy_bypasses_filesystem_walk");
                }
            }
        }
    }
    let evaluations: Vec<_> = result
        .report
        .rules
        .iter()
        .filter(|r| r.disposition != Disposition::Supported)
        .map(|r| {
            (
                r.rule,
                r.code,
                r.reason,
                r.affected_scopes
                    .iter()
                    .copied()
                    .filter(|scope| {
                        !r.retained_scopes.contains(scope) && !r.inactive_scopes.contains(scope)
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    for (rule, code, reason, scopes) in evaluations {
        for scope in scopes {
            result.problem(code, Some(scope), Some(rule), reason);
        }
    }
    let mut plans = Vec::new();
    let mut mime_entries = 0usize;
    let mut redirects = 0usize;
    let mut php_entries = 0usize;
    for (scope, selection) in selected {
        let ids = result
            .report
            .sites
            .iter()
            .find(|s| s.scope == scope)
            .map(|s| {
                s.rule_ids
                    .iter()
                    .copied()
                    .filter(|id| s.inactive_rule_ids.binary_search(id).is_err())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let plan = match selection.mode {
            Mode::Native => proxy::plan(
                &effective,
                scope,
                &ids,
                selection.public_origin,
                selection.files,
                selection.redirect_policy,
                selection.php,
            ),
            Mode::ApacheFallback => match selection.fallback {
                Some(fallback) => {
                    proxy::fallback_plan(&effective, scope, &ids, selection.public_origin, fallback)
                }
                None => Err(vec![Issue {
                    code: "E_FALLBACK_CONTRACT",
                    scope: Some(scope),
                    rule: None,
                    reason: "missing explicit fallback contract",
                }]),
            },
        };
        match plan {
            Ok(plan) => {
                php_entries = php_entries.saturating_add(plan.php_count());
                if php_entries > 256 {
                    result.problem(
                        "E_PHP_BUDGET",
                        None,
                        None,
                        "combined candidate PHP entries exceed 256; reduce the selected site batch",
                    );
                    return result;
                }
                redirects = redirects.saturating_add(plan.redirect_count());
                if redirects > 2048 {
                    result.problem(
                        "E_REDIRECT_BUDGET",
                        None,
                        None,
                        "combined candidate redirects exceed 2048; reduce the selected site batch",
                    );
                    return result;
                }
                mime_entries = mime_entries.saturating_add(plan.mime_entries());
                if mime_entries > 16384 {
                    result.problem("E_MIME_BUDGET", None, None, "combined candidate MIME mappings exceed 16384 entries; reduce the selected site batch");
                    return result;
                }
                if !result
                    .report
                    .issues
                    .iter()
                    .any(|issue| issue.scope.is_none() || issue.scope == Some(scope))
                {
                    plans.push(plan);
                }
            }
            Err(issues) => {
                for issue in issues {
                    result.problem(issue.code, issue.scope, issue.rule, issue.reason);
                }
            }
        }
    }
    if !plans.is_empty() {
        // Cross-site/default/listener/name selection must be resolved together.
        let cohort = plans[0].cohort.clone();
        let tls = plans[0].certificate.is_some();
        if plans
            .iter()
            .any(|p| p.cohort != cohort || p.certificate.is_some() != tls)
        {
            result.problem(
                "E_LISTENER_COHORT",
                None,
                None,
                "all emitted sites must share one resolved source address/port/TLS cohort",
            );
        } else {
            match proxy::emit(
                &deployment.runtime_directory,
                deployment.listener,
                deployment.limits.as_ref(),
                &plans,
            ) {
                Ok(candidate) => match config::parse(Path::new("zubio.toml"), &candidate)
                    .and_then(|native| native.preflight())
                {
                    Ok(()) => {
                        result.report.candidate_sha256 = Some(hash(candidate.as_bytes()));
                        result.report.candidate_ready = true;
                        result.candidate = Some(candidate);
                        for (index, plan) in plans.iter().enumerate() {
                            if let Some(site) = result
                                .report
                                .sites
                                .iter_mut()
                                .find(|s| s.scope == plan.scope)
                            {
                                site.candidate = true;
                            }
                            for evaluation in &mut result.report.rules {
                                if evaluation.affected_scopes.contains(&plan.scope)
                                    && !evaluation.retained_scopes.contains(&plan.scope)
                                    && !evaluation.inactive_scopes.contains(&plan.scope)
                                {
                                    evaluation
                                        .generated
                                        .extend(plan.generated(index, evaluation.rule));
                                }
                            }
                        }
                    }
                    Err(diagnostics) => {
                        result.report.native_diagnostics = diagnostics;
                        result.problem("E_NATIVE_PREFLIGHT", None, None, "generated configuration failed schema or local preflight; no candidate file is emitted");
                    }
                },
                Err(_) => result.problem(
                    "E_GENERATE",
                    None,
                    None,
                    "could not encode deterministic native configuration",
                ),
            }
        }
    }
    result.report.compatible =
        result.report.issues.is_empty() && result.report.sites.iter().all(|s| s.candidate);
    result
}

pub fn compile_file(source: Source, deployment: &Path) -> io::Result<Compilation> {
    Ok(compile(
        source,
        &crate::source::read_bounded(deployment, 1_048_576)?,
    ))
}

impl Compilation {
    fn problem(
        &mut self,
        code: &'static str,
        scope: Option<usize>,
        rule: Option<usize>,
        reason: &'static str,
    ) {
        if self.report.issues.len() >= 100_128 {
            return;
        }
        let id = self.report.issues.len() + 1;
        self.report.issues.push(Issue {
            code,
            scope,
            rule,
            reason,
        });
        for site in &mut self.report.sites {
            if scope.is_none() || scope == Some(site.scope) {
                site.issue_ids.push(id);
            }
        }
    }
}

fn hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
