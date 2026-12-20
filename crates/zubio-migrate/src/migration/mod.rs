//! Conservative source-policy compilation. Unknown inherited behavior blocks.

mod acme_http01;
mod proxy;
mod standalone_relay;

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
    module_policy: Option<String>,
    logging_policy: Option<String>,
    protected_files_policy: Option<String>,
    service_policy: Option<String>,
    sni_policy: Option<String>,
    tls_lifecycle_policy: Option<String>,
    http_protocol_policy: Option<String>,
    mime_table_policy: Option<String>,
    standalone_relay_policy: Option<String>,
    runtime_directory: PathBuf,
    spool_directory: Option<PathBuf>,
    frontend_workers: Option<u32>,
    listener: Option<SocketAddr>,
    listeners: Option<Vec<config::Listener>>,
    limits: Option<config::Limits>,
    default_site_body_bytes: Option<u64>,
    acme_http01: Option<AcmeHttp01Deployment>,
    sites: Vec<Selection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcmeHttp01Deployment {
    policy: String,
    root: PathBuf,
    scopes: Vec<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    scope: usize,
    mode: Mode,
    public_origin: String,
    listener: Option<String>,
    name_policy: Option<String>,
    tls: Option<TlsDeployment>,
    tls_security_policy: Option<String>,
    encoded_slash_policy: Option<String>,
    fallback: Option<Fallback>,
    files: Option<StaticDeployment>,
    redirect_policy: Option<String>,
    redirect_rewrite_policy: Option<String>,
    redirect_phase_policy: Option<String>,
    redirect_shadow_policy: Option<String>,
    error_response_policy: Option<String>,
    retired_package_routes: Option<RetiredPackageDeployment>,
    client_ip_policy: Option<String>,
    url_local_policy: Option<String>,
    proxy_policy: Option<String>,
    proxy_pool_policy: Option<String>,
    read_only_policy: Option<String>,
    proxy_shadow_policy: Option<String>,
    proxy_reverse_policy: Option<String>,
    proxy_charset_policy: Option<String>,
    site_charset_policy: Option<String>,
    proxy_mime_policy: Option<String>,
    body_policy: Option<String>,
    site_body_bytes: Option<u64>,
    header_limit_policy: Option<String>,
    request_header_policy: Option<String>,
    response_header_policy: Option<String>,
    proxy_environment_policy: Option<String>,
    proxy_authorization_policy: Option<String>,
    ssi_metadata_policy: Option<String>,
    balancer_policy: Option<String>,
    web_admin_policy: Option<String>,
    denial_policy: Option<String>,
    balancer_metadata_policy: Option<String>,
    proxy_transport_policy: Option<String>,
    options_preflight_policy: Option<String>,
    proxy_allowlist_policy: Option<String>,
    log_flag_policy: Option<String>,
    compression_policy: Option<String>,
    internal_recursion_policy: Option<String>,
    location_header_policy: Option<String>,
    inactive_upstream_tls_policy: Option<String>,
    websocket_policy: Option<String>,
    proxy_alias_policy: Option<String>,
    #[serde(default)]
    proxy_aliases: Vec<StaticAliasDeployment>,
    #[serde(default)]
    proxy_tunnels: Vec<ProxyTunnel>,
    php: Option<PhpDeployment>,
}

/// Deliberate endpoint removal, bound to exact source occurrences and paths.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetiredPackageDeployment {
    policy: String,
    aliases: Vec<RetiredAlias>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetiredAlias {
    rule: usize,
    path: String,
    target: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyTunnel {
    kind: config::TunnelKind,
    address: SocketAddr,
    interface: String,
}

/// Explicit resource relocation; source TLS policy is still compiled separately.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TlsDeployment {
    asset_policy: String,
    source_certificate: PathBuf,
    source_key: PathBuf,
    source_chain_certificate: Option<PathBuf>,
    certificate: PathBuf,
    key: PathBuf,
    chain_certificate: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PhpDeployment {
    parameter_policy: String,
    rewrite_policy: Option<String>,
    environment_policy: Option<String>,
    entries: Vec<PhpEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PhpEntry {
    path: String,
    source_script: PathBuf,
    script: PathBuf,
    authorization: bool,
    response_buffering: Option<config::FastcgiResponseBuffering>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StaticDeployment {
    // Populated only after complete native PHP application proof. Deployment
    // input cannot use this internal field to authorize executable indexes.
    #[serde(skip)]
    approved_php_indexes: BTreeSet<String>,
    root: PathBuf,
    representation_policy: String,
    cgi_policy: Option<String>,
    php_policy: Option<String>,
    mime_extension_policy: Option<String>,
    mime_fallback_policy: Option<String>,
    inactive_content_policy: Option<String>,
    ssi_policy: Option<String>,
    authorization_policy: Option<String>,
    encoded_slash_policy: Option<String>,
    upstream_tls_policy: Option<String>,
    protected_directory_policy: Option<String>,
    markdown_policy: Option<String>,
    access_policy: Option<String>,
    directory_policy: Option<String>,
    alias_policy: Option<String>,
    #[serde(default)]
    aliases: Vec<StaticAliasDeployment>,
    basic_auth: Option<BasicAuthDeployment>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StaticAliasDeployment {
    path: String,
    root: PathBuf,
    #[serde(default)]
    file: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BasicAuthDeployment {
    parameter_policy: String,
    source_user_file: PathBuf,
    user_file: PathBuf,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub access_rules: Vec<AccessEvaluation>,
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

/// Local access-file identity remains separate from server rule IDs.
#[derive(Debug, Serialize)]
pub struct AccessEvaluation {
    pub scope: usize,
    pub file: String,
    pub rule: usize,
    pub code: &'static str,
    pub generated: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Site {
    pub scope: usize,
    pub selected: bool,
    pub candidate: bool,
    /// A partial planner result, independent of source coverage or preflight.
    pub native_handler_plan: bool,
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
    /// Qualified native translations are site-specific, not inactive source.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mapped_scopes: Vec<usize>,
    /// Source occurrences remain intact; inactivity is specific to a site.
    pub inactive_scopes: Vec<usize>,
    pub inactive_reason: Option<&'static str>,
    /// Serialized for mixed proofs; the legacy scalar stays exact for one reason.
    #[serde(skip_serializing_if = "one_inactive_reason")]
    pub inactive_reasons: BTreeMap<usize, &'static str>,
}

fn one_inactive_reason(reasons: &BTreeMap<usize, &'static str>) -> bool {
    reasons
        .values()
        .all(|reason| Some(reason) == reasons.values().next())
}

impl Evaluation {
    fn inactive(&mut self, scope: usize, reason: &'static str) {
        let replaced = self.inactive_reasons.insert(scope, reason).is_some();
        if !replaced {
            self.inactive_scopes.push(scope);
        }
        self.inactive_reason = if replaced {
            one_inactive_reason(&self.inactive_reasons).then_some(reason)
        } else if self.inactive_reasons.len() == 1 || self.inactive_reason == Some(reason) {
            Some(reason)
        } else {
            None
        };
    }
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
            directory.write_new("zubio.conf", candidate.as_bytes())?;
        }
        let provenance = serde_json::to_vec_pretty(&self.report.rules)?;
        directory.write_new("provenance.json", &provenance)?;
        if !self.report.access_rules.is_empty() {
            directory.write_new(
                "access-provenance.json",
                &serde_json::to_vec_pretty(&self.report.access_rules)?,
            )?;
        }
        // Report is the last artifact. A write error is never a completed export.
        directory.write_new("report.json", &serde_json::to_vec_pretty(&self.report)?)?;
        directory.sync()?;
        parent.sync()
    }
}

pub fn compile(source: Source, deployment: &[u8]) -> Compilation {
    compile_inner(source, deployment, false)
}

pub fn compile_schema_only(source: Source, deployment: &[u8]) -> Compilation {
    compile_inner(source, deployment, true)
}

fn compile_inner(source: Source, deployment: &[u8], schema_only: bool) -> Compilation {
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
            access_rules: vec![],
            native_diagnostics: vec![],
            policy_differences: vec![
                "native shared H1/H2 admission rejects duplicate Authorization field occurrences with 400 before site/authentication/body/handler work, including Apache fallback, rather than joining fields as Apache does; a single opaque value, including Digest commas, is preserved, while explicit Apache-only zubio_proxy_authorization_v1 can omit reviewed local HTTP_AUTHORIZATION captures only for an unchanged root HTTP proxy with no possible active environment consumer and disabled SSI execution; independent SSI metadata, authorization and application gates remain",
                "explicit Apache-only zubio_tls_lifecycle_v1 replaces literal global builtin/exec key dialogs with noninteractive unencrypted-key preflight and builtin crypto device with the fixed native provider; paired literal global shmcb/timeout settings cap native global retained-session bytes and lifetime without raising operator budgets, while resumption is stateful, cohort/generation-isolated, stateless tickets and early data remain disabled, and encrypted keys, external engines/FIPS/system crypto/ciphers/client authentication and applications require separate qualification",
                "explicit Apache-only zubio_strict_sni_v1 replaces one literal global SSLVHostSNIPolicy with mandatory native same-site SNI/request-authority ownership; secure/authonly/insecure cross-site connection reuse is deliberately rejected with 421, unknown/missing SNI has no default-site fallback, same-site aliases remain allowed, and certificates, client authentication, cipher/protocol policy and applications retain independent qualification",
                "explicit Apache-only zubio_proxy_mime_v1 maps a captured TypesConfig plus literal server/vhost AddType to shared bounded response-only MIME tables; the last recognized extension of the canonical mapped filename supplies only an absent backend Content-Type before default charset, with no sniffing/handler/filesystem/body changes, while filters, forced types and all other source/application gates remain independent",
                "explicit Apache-only zubio_proxy_charset_v1 maps literal server/vhost AddDefaultCharset inheritance to bounded proxy response metadata (On=iso-8859-1, Off=disabled); it preserves Apache's substring/charset-presence checks without transcoding, rejects ambiguous/non-ASCII Content-Type when enabled, does not infer missing MIME types, normalize 204/304 metadata or transform synthetic/upgrade responses, and retains all independent source/application gates",
                "explicit Apache-only zubio_proxy_reverse_aliases_v1 allows source-ordered literal response URL aliases on one fixed root HTTP proxy; aliases rewrite only Location/Content-Location/URI through native bounded header policy, never create endpoints, resolve DNS or authorize network/TLS destinations, and native canonical origin, case-sensitive paths and explicit/default ports require application qualification",
                "explicit Apache-only zubio_proxy_environment_v1 interprets reviewed SetEnv transport flags by presence (empty and 0 remain enabled), preserves native bounded HTTP/1.1 streaming, and disables all upstream reuse for proxy-nokeepalive or proxy-initial-not-pooled; the latter is stronger than Apache's first-frontend-request rule, small-body prefetch/framing and connection lifetimes can differ, force-proxy-request-1.0 and forced unknown-length spooling remain blocked, and upstream applications require qualification",
                "explicit Apache-only zubio_proxy_identity_v1 qualifies literal server/vhost RequestHeader set X-Forwarded-Proto/Port on a fixed root HTTP proxy against its actual transport/public origin; native identity is reconstructed after stripping client forwarding aliases and hop nominations, while early/conditional/expression edits and other phases remain blocked",
                "explicit Apache-only zubio_proxy_fixed_host_v1 requires a literal Host/X-Forwarded-Host pair, ProxyPreserveHost On, one unchanged fixed root HTTP mapping, and X-Forwarded-Host exactly matching public origin; the fixed Host becomes upstream authority without changing endpoint/DNS/TLS trust, native configured authority reconstructs one trusted public forwarding host instead of Apache's appended backend-host list or client hop-nomination effects, and actual application host/proxy trust requires qualification",
                "explicit Apache-only zubio_body_limit_v1 projects a finite literal server/vhost LimitRequestBody into early site-wide native admission, including Content-Length and streamed bodies; source defaults/unlimited values, narrower contexts and early redirects are not inferred, native global quotas are never raised automatically, and rejection timing/error metadata or upstream contact before streamed overflow can differ",
                "supplied source-bound alias target types are observations, not runtime filesystem or authorization attestation; nonslash directory aliases need explicit directory evidence and retain all namespace/resource gates; file observations do not enable file aliases or CGI",
                "native_handler_plan records only construction of a partial native handler plan; complete source coverage, budgets, cohort checks, emission, local preflight, application and release qualification remain independent gates",
                "explicit zubio_alias_directories_v1 compiles complete disjoint trailing-slash directory aliases with separate destination tree/index/MIME/header policies and bounded native mounts; file/script/regex aliases, enabled overrides, auth and other URL/handler phases remain blocked",
                "explicit zubio_directory_tree_v1 merges literal global ancestors and exact-root virtual-host directories with disabled ancestor access files and Options None at every boundary; unrelated known directory declarations are inactive only for the proven static namespace, while aliases, handlers, descendants, regex/conditional or unknown policy remain gated",
                "explicit zubio_access_restrictive_v1 compiles complete permitted flat all/IP access snapshots into immutable parent-preserving URL-prefix restrictions; recapture/recompile/reload after access-file changes, directory-to-file replacement retains restrictions, and widening grants/conditions/mixed handlers remain blocked",
                "zubio_strict_v1 deliberately replaces source unknown/default-host behavior, generic error responses and malformed/ambiguous request admission",
                "native admission rejects TRACE and ASCII case variants before authentication, body buffering and upstream acquisition on HTTP/1 and HTTP/2, including Apache fallback; only literal server-scope TraceEnable Off is qualified, with other TRACE settings and unresolved contexts remaining blocked",
                "explicit Apache-only zubio_service_v1 replaces reviewed User/Group, graceful-stop duration, file-I/O switches and minimal generated metadata/contact declarations with the selected native service profile; it does not switch accounts or install a unit, copy source process settings, suppress application headers or waive request/TLS/access limits, and actual identity/namespace/storage/resource/shutdown qualification is mandatory",
                "explicit zubio_compiled_modules_v1 replaces only reviewed global standard-path Apache loading declarations with the fixed Zubio binary; dynamic plugins, implicit module environment/outputs and Apache process mechanics are not emulated, while every active module directive and application dependency requires separate qualification",
                "explicit Apache-only zubio_journal_v1 replaces qualified file logs, known formats, environment-only log conditions and level selections with one bounded lossy JSON stderr queue at INFO and logging.access=true; native metadata excludes request targets, headers, user identity and peer addresses, source files/rotation/format/conditions/debug output are not retained and journal delivery/retention must be qualified separately",
                "explicit Apache-only zubio_protected_files_v1 maps complete reviewed Files/FilesMatch deny-only sections to mandatory native protected-resource admission; native guards are case-insensitive, apply across static/proxy/FPM paths and may deny more than the source; unknown patterns, grants, children, conditions and active override policy remain gated",
                "normalized target validation, trusted forwarding metadata, finite budgets and no request replay remain mandatory; native routes retain secret/dotfile guards while explicit Apache fallback delegates namespace policy",
                "qualified fixed Apache reverse proxies use documented Off defaults for ProxyRequests/ProxyPreserveHost and preserve On through validated public request authority; enabled worker reuse uses bounded native pool budgets rather than Apache process/thread-derived capacity",
                "qualified full-root Apache proxies bypass filesystem walking; narrowly recognized literal Directory policy and DocumentRoot remain in provenance as inactive only for that selected proxy site, while server MIME/charset, unknown contexts and URL policy retain their own mapping gates",
                "the explicit staging listener/public origin replace source exposure; TLS uses Zubio's reviewed policy and requires qualified renewal",
                "explicit zubio_ordered_names_v1 preserves source literal/suffix first-match order within listener cohorts; every opted-in owner must qualify together, unknown/default identities remain gated and TLS requires the exact wildcard SAN with normal client name validation",
                "explicit zubio_remoteip_v1 preserves literal trusted-proxy boundaries and vhost trust replacement while adopting strict identity header/chain bounds, raw identity stripping and physical-peer admission; internal proxies and DNS trust remain unsupported",
                "generated ordinary-HTTP mappings disable WebSocket upgrades; explicit zubio_proxy_paths_v1 maps qualified WS targets with literal canonical prefix replacement and bounded reverse references; upgrade/non-upgrade behavior and application comparisons remain required",
                "explicit zubio_balancer_v1 selects bounded shared weighted pools, no request replay or forced recovery, independent passive cooldown and HTTP/1.1 health probes capped at two, 16 KiB and min(interval,3 seconds); source process capacities and HTTP/1.0 probe modes require backend qualification",
                "explicit zubio_websocket_rewrite_v1 maps one root Upgrade/Connection rewrite to a distinct WS destination after strict native GET/key/version/token validation; arbitrary regex, partial mappings and malformed upgrade behavior are not emulated",
                "source-server/application comparisons, deployment inventory and release approval remain separate gates",
                "Apache fallback delegates the complete application namespace/policy to the explicitly declared backend; trust, access identity and source equivalence still require live qualification",
                "explicit zubio_static_v1 chooses weak native ETag identities, conservative If-Range dates, nosniff/protected-file policy and octet-stream fallback where Apache supplies no type; source validators and error pages may differ and verification must report differences",
                "explicit Apache-only zubio_static_request_host_v1 retains static file gates while mapping canonical-name Off/default to matched normalized DNS names for directory redirects, always retaining configured public ports; client ports, raw Host spelling, DNS canonicalization and physical ports are not emulated",
                "zubio_static_v1 applies the selected literal directory header policy to native filesystem errors too; Apache can fail a directory walk before installing those filters, so error-header differences require explicit qualification",
                "zubio_static_v1 finalizes configured headers once on range errors; nginx may re-enter its filter and duplicate add_header fields on 416, and verification must retain that difference",
                "explicit zubio_redirect_v1 preserves qualified redirect status/Location and scoped literal headers while choosing empty native bodies, no-store/nosniff metadata, strict namespace guards and bounded output; source generated pages remain observable differences",
                "explicit zubio_https_redirect_v1 maps exact whole-root HTTPS-off (302), fully covered SERVER_NAME equality (301), or THE_REQUEST/literal HTTPS-origin capture (301/308) templates with canonical path/query handling; name targets follow On/Off canonical policy, exclude client ports/forwarding headers and retain normal Host/SNI ownership; raw source escaping and generated bodies can differ",
                "explicit zubio_host_redirect_v1 maps one literal owned-host/captured-path redirect before qualified application proxy routes or one final unconditional redirect; native normalized-name matching ignores raw Host ports/trailing-dot spelling and forwarding headers, and canonical encoding/bounded responses replace source raw regex substitution",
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
        || deployment
            .listener
            .is_some_and(|listener| listener.port() == 0)
        || !deployment.runtime_directory.is_absolute()
        || deployment
            .spool_directory
            .as_ref()
            .is_some_and(|p| !p.is_absolute())
    {
        result.problem("E_DEPLOYMENT_BINDING", None, None, "require schema/profile 1, exact source fingerprint, explicit runtime/listener and 1..1024 selections");
        return result;
    }
    let explicit_listeners = deployment.listeners.is_some();
    if deployment
        .frontend_workers
        .is_some_and(|workers| !(1..=64).contains(&workers))
    {
        result.problem("E_DEPLOYMENT_RUNTIME",None,None,"explicit frontend_workers must be in 1..64; omitted worker count retains the native default");
        return result;
    }
    let mut target_listeners = deployment.listeners.clone().unwrap_or_default();
    let mut target_names = BTreeSet::new();
    if explicit_listeners == deployment.listener.is_some()
        || (explicit_listeners
            && (target_listeners.is_empty()
                || target_listeners.len() > 32
                || target_listeners.iter().any(|listener| {
                    listener.address.port() == 0 || !target_names.insert(listener.name.clone())
                })))
    {
        result.problem(
            "E_DEPLOYMENT_BINDING",
            None,
            None,
            "require either one legacy listener or 1..32 distinct explicitly named listeners, never both",
        );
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
    if let Some(policy) = deployment.standalone_relay_policy.as_deref() {
        if policy != standalone_relay::POLICY || !scopes.is_empty() {
            result.problem(
                "E_RELAY_CONTRACT",
                None,
                None,
                "standalone_relay_policy requires zubio_standalone_tls_relay_v1 on a zero-VirtualHost Apache source",
            );
            return result;
        }
        return standalone_relay::compile(result, source, &deployment, schema_only);
    }
    if scopes.is_empty() || scopes.len() > 1024 {
        result.problem("E_SITE_SCOPES", None, None, "require 1..1024 explicit VirtualHost/server occurrences; main-server-only and non-HTTP sources remain blocked");
        return result;
    }
    let compiled_modules = deployment.module_policy.as_deref() == Some("zubio_compiled_modules_v1");
    if deployment.module_policy.is_some()
        && (!compiled_modules
            || source.source_kind != SourceKind::Apache
            || source.module_resolution.is_none()
            || deployment.sites.iter().any(|s| s.mode != Mode::Native))
    {
        result.problem("E_MODULE_CONTRACT",None,None,"compiled-module replacement requires explicit zubio_compiled_modules_v1, source-bound Apache module observations and exclusively native selections");
        return result;
    }
    let journal_logging = deployment.logging_policy.as_deref() == Some("zubio_journal_v1");
    if deployment.logging_policy.is_some()
        && (!journal_logging
            || source.source_kind != SourceKind::Apache
            || deployment.sites.iter().any(|s| s.mode != Mode::Native))
    {
        result.problem("E_LOGGING_CONTRACT",None,None,"journal replacement requires explicit Apache zubio_journal_v1 and exclusively native selections; delivery and retention remain target qualification requirements");
        return result;
    }
    let protected_files =
        deployment.protected_files_policy.as_deref() == Some("zubio_protected_files_v1");
    if deployment.protected_files_policy.is_some()
        && (!protected_files
            || source.source_kind != SourceKind::Apache
            || deployment.sites.iter().any(|s| s.mode != Mode::Native))
    {
        result.problem("E_PROTECTED_FILES_CONTRACT",None,None,"protected-file conversion requires explicit Apache zubio_protected_files_v1 and exclusively native selections; only complete reviewed deny-only sections qualify");
        return result;
    }
    let native_service = deployment.service_policy.as_deref() == Some("zubio_service_v1");
    if deployment.service_policy.is_some()
        && (!native_service
            || source.source_kind != SourceKind::Apache
            || deployment.sites.iter().any(|s| s.mode != Mode::Native))
    {
        result.problem("E_SERVICE_CONTRACT", None, None, "native service replacement requires explicit Apache zubio_service_v1 and exclusively native selections; actual identity, permissions, storage, shutdown and resource budgets remain deployment qualification requirements");
        return result;
    }
    let protected_rules = if protected_files {
        proxy::protected_file_rules(source)
    } else {
        BTreeSet::new()
    };
    let strict_sni = deployment.sni_policy.as_deref() == Some("zubio_strict_sni_v1");
    if deployment.sni_policy.is_some()
        && (!strict_sni
            || source.source_kind != SourceKind::Apache
            || deployment.sites.iter().any(|s| s.mode != Mode::Native))
    {
        result.problem("E_SNI_CONTRACT", None, None, "strict SNI replacement requires explicit Apache zubio_strict_sni_v1 and exclusively native selections; cross-site connection reuse and missing/unknown SNI are rejected, while all other TLS and authentication policy retains its own qualification");
        return result;
    }
    let sni_rule = strict_sni.then(|| proxy::native_sni_rule(source)).flatten();
    let native_tls = deployment.tls_lifecycle_policy.as_deref() == Some("zubio_tls_lifecycle_v1");
    if deployment.tls_lifecycle_policy.is_some()
        && (!native_tls
            || source.source_kind != SourceKind::Apache
            || deployment.sites.iter().any(|s| s.mode != Mode::Native))
    {
        result.problem("E_TLS_LIFECYCLE_CONTRACT", None, None, "TLS lifecycle replacement requires explicit Apache zubio_tls_lifecycle_v1 and exclusively native selections; no helper or external crypto provider is invoked, source cache bytes/lifetime never raise native budgets, and other TLS/security/application policy retains its own qualification");
        return result;
    }
    let http_protocols = match deployment.http_protocol_policy.as_deref() {
        Some("zubio_http_protocols_v1") => Some(proxy::HttpProtocolContract::Strict),
        Some("zubio_tls_http_protocols_v1") => Some(proxy::HttpProtocolContract::TlsProjection),
        _ => None,
    };
    if deployment.http_protocol_policy.is_some()
        && (http_protocols.is_none()
            || source.source_kind != SourceKind::Apache
            || deployment.sites.iter().any(|s| s.mode != Mode::Native))
    {
        result.problem("E_HTTP_PROTOCOL_CONTRACT", None, None, "HTTP protocol conversion requires explicit Apache zubio_http_protocols_v1 and exclusively native selections; only HTTP/1.1 or server-preferred h2/http/1.1 are representable, HTTP/2 needs source-bound module observations, and all other TLS/application policy retains independent qualification");
        return result;
    }
    if http_protocols == Some(proxy::HttpProtocolContract::Strict) {
        result.report.policy_differences.push("explicit Apache-only zubio_http_protocols_v1 preserves recognized global/vhost HTTP protocol lists and server ordering through per-site SNI-selected ALPN; absent lists use Apache's HTTP/1.1 default, dual protocol needs source-bound loaded http2_module observations and TLS, while client ordering, reversed lists, repeats, unknown/conditional scopes and h2c remain blocking and other TLS/application gates are independent");
    }
    if http_protocols == Some(proxy::HttpProtocolContract::TlsProjection) {
        result.report.policy_differences.push("explicit Apache-only zubio_tls_http_protocols_v1 projects finite h2/h2c/http/1.1 declarations onto enabled TLS, accepts repeated lists only when their TLS projections agree, and proves direct mode disabled on the complete first-vhost listener cohort including unselected sites; ineffective later H2Direct declarations are recorded without adding prior-knowledge dispatch, while plaintext h2c, effective direct mode, uncertain cohorts, client ordering and all independent TLS/application gates remain blocking");
    }
    let shared_static_mime =
        deployment.mime_table_policy.as_deref() == Some("zubio_shared_mime_tables_v1");
    if deployment.mime_table_policy.is_some() && !shared_static_mime {
        result.problem(
            "E_MIME_TABLE_CONTRACT",
            None,
            None,
            "unknown mime_table_policy; require zubio_shared_mime_tables_v1",
        );
        return result;
    }
    if shared_static_mime {
        result.report.policy_differences.push("explicit zubio_shared_mime_tables_v1 deduplicates large (>64 entry) plain-media-type static/FastCGI MIME maps into shared top-level mime_table blocks referenced by hash");
    }
    let mut emission_limits = deployment.limits.clone();
    let default_site_body_bytes = deployment.default_site_body_bytes;
    if default_site_body_bytes.is_some_and(|bytes| {
        bytes == 0 || bytes > deployment.limits.clone().unwrap_or_default().body_bytes
    }) {
        result.problem("E_DEPLOYMENT_BODY_DEFAULT",None,None,"an explicit default_site_body_bytes must be nonzero and no greater than the deployment-wide body_bytes ceiling; converted explicit source limits remain authoritative");
        return result;
    }
    if default_site_body_bytes.is_some() {
        result.report.policy_differences.push("explicit default_site_body_bytes emits a bounded native per-site fallback only where no explicit source body limit was converted; it never replaces a converted source limit, must fit the global body_bytes ceiling, and allows that ceiling to accommodate larger explicit sites without widening other generated sites' admission");
    }
    let tls_lifecycle: Option<proxy::TlsLifecycle> = native_tls.then(|| {
        proxy::tls_lifecycle(
            source,
            &deployment.limits.clone().unwrap_or_default().tls_sessions,
        )
    });
    if let Some(policy) = tls_lifecycle.as_ref().and_then(|p| p.sessions.as_ref()) {
        emission_limits
            .get_or_insert_with(config::Limits::default)
            .tls_sessions = policy.clone();
    }
    let mut selected = BTreeMap::new();
    let mut listener_bindings = BTreeMap::new();
    for selection in deployment.sites {
        let scope = selection.scope;
        if selection
            .name_policy
            .as_deref()
            .is_some_and(|policy| policy != "zubio_ordered_names_v1")
            || selection.name_policy.is_some() && source.source_kind != SourceKind::Apache
        {
            result.problem(
                "E_NAME_CONTRACT",
                Some(scope),
                None,
                "ordered names require the explicit Apache zubio_ordered_names_v1 policy",
            );
            return result;
        }
        if (explicit_listeners
            && selection
                .listener
                .as_ref()
                .is_none_or(|name| !target_names.contains(name)))
            || (!explicit_listeners && selection.listener.is_some())
        {
            result.problem(
                "E_SITE_LISTENER_BINDING",
                Some(scope),
                None,
                "each selection must name a configured target listener in explicit-listener mode; legacy mode has no per-site binding",
            );
            return result;
        }
        if let Some(name) = &selection.listener {
            listener_bindings.insert(scope, name.clone());
        }
        if !scopes.contains(&scope)
            || (selection.mode == Mode::Native) != selection.fallback.is_none()
            || (selection.mode == Mode::ApacheFallback
                && (selection.tls.is_some()
                    || selection.tls_security_policy.is_some()
                    || selection.encoded_slash_policy.is_some()
                    || selection.files.is_some()
                    || selection.redirect_policy.is_some()
                    || selection.redirect_rewrite_policy.is_some()
                    || selection.redirect_phase_policy.is_some()
                    || selection.redirect_shadow_policy.is_some()
                    || selection.error_response_policy.is_some()
                    || selection.retired_package_routes.is_some()
                    || selection.proxy_policy.is_some()
                    || selection.proxy_pool_policy.is_some()
                    || selection.proxy_shadow_policy.is_some()
                    || selection.proxy_reverse_policy.is_some()
                    || selection.proxy_charset_policy.is_some()
                    || selection.site_charset_policy.is_some()
                    || selection.proxy_mime_policy.is_some()
                    || selection.body_policy.is_some()
                    || selection.site_body_bytes.is_some()
                    || selection.header_limit_policy.is_some()
                    || selection.request_header_policy.is_some()
                    || selection.response_header_policy.is_some()
                    || selection.proxy_environment_policy.is_some()
                    || selection.proxy_authorization_policy.is_some()
                    || selection.ssi_metadata_policy.is_some()
                    || selection.url_local_policy.is_some()
                    || selection.balancer_policy.is_some()
                    || selection.denial_policy.is_some()
                    || selection.read_only_policy.is_some()
                    || selection.web_admin_policy.is_some()
                    || selection.balancer_metadata_policy.is_some()
                    || selection.proxy_transport_policy.is_some()
                    || selection.options_preflight_policy.is_some()
                    || selection.proxy_allowlist_policy.is_some()
                    || selection.log_flag_policy.is_some()
                    || selection.compression_policy.is_some()
                    || selection.internal_recursion_policy.is_some()
                    || selection.location_header_policy.is_some()
                    || selection.inactive_upstream_tls_policy.is_some()
                    || selection.websocket_policy.is_some()
                    || selection.proxy_alias_policy.is_some()
                    || !selection.proxy_aliases.is_empty()
                    || !selection.proxy_tunnels.is_empty()
                    || selection.name_policy.is_some()
                    || selection.php.is_some()))
            || selected.insert(scope, selection).is_some()
        {
            result.problem("E_SITE_SELECTION", Some(scope), None, "select a unique scope; apache_fallback requires its complete fallback contract and native mode forbids it");
            return result;
        }
    }
    if selected.values().any(|s| s.proxy_pool_policy.is_some()) {
        result.report.policy_differences.push("explicit zubio_literal_http_pool_v1 maps finite whole-second connectiontimeout/timeout and explicit disablereuse on one private numeric unchanged root HTTP mapping into native pool options, without changing independent frontend upload/downstream timers; literal HTTP-only flushpackets on/off has no source HTTP effect and adds no buffering; native upstream-header timeout errors remain 504 while Apache 2.4.62 returns 502 for a timed-out status line; sharing, multiple mappings, explicit worker definitions, units, unknown options and upgrades remain blocked");
    }
    if selected.values().any(|s| s.read_only_policy.is_some()) {
        result.report.policy_differences.push("explicit zubio_read_only_admission_v1 maps one complete ordered literal marker/-f, GET/HEAD/OPTIONS and finite anchored URI exception sequence returning 503 into native pre-body write admission and a bounded inline local 503 page; source occurrences remain active mapped policy; missing markers allow writes while unsafe/nonregular markers, metadata errors, exhausted blocking quota and lookup deadlines fail closed; administrator/service-owned stable marker parents are required; existing protocol/access/body limits and application-generated errors remain independently enforced");
    }
    if selected.values().any(|s| {
        s.php
            .as_ref()
            .is_some_and(|p| p.parameter_policy == proxy::php_application_policy())
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_fastcgi_filesmatch_v1 maps complete literal PHP FilesMatch Unix-FPM sections to one unchanged-root application with an administrator-supplied bounded script allowlist, validated request Host/CGI identity, counted request and bounded response buffering; only listed .php files and approved indexes execute, future/unapproved script names and other script suffixes are denied until a validated reload; PATH_INFO and arbitrary rewrites, aliases, authentication and access-file snapshots are not inferred; native no-follow/protected-resource rules and resolved-URL access checks remain mandatory, and application code/ancestors must remain protected because PHP-FPM reopens SCRIPT_FILENAME itself");
    }
    if selected
        .values()
        .any(|s| s.php.as_ref().is_some_and(|p| p.rewrite_policy.is_some()))
    {
        result.report.policy_differences.push("explicit zubio_php_root_front_controller_v1 compiles only one complete ordered literal-root denial and !-f/!-d fixed-primary QSA,L program into pre-body fixed URL selectors and native front-controller fallback; source effective Options must permit per-directory rewrites, while native no-follow confinement, protected resources and the explicit executable allowlist remain mandatory; original queries are retained, future/unapproved script names remain denied, and arbitrary regex, substitutions, flags, inheritance and competing routing stay gated");
    }
    if selected.values().any(|s| {
        s.php
            .as_ref()
            .is_some_and(|p| p.environment_policy.is_some())
    }) {
        result.report.policy_differences.push("explicit zubio_php_literal_environment_v1 maps bounded literal SetEnv data at complete applicable scopes to per-handler FastCGI parameters with more-specific source values winning; values do not enter process environments and request headers cannot replace them; CGI identity, HTTP, PHP interpreter and loader/shell controls, substitutions and unknown environment consumers remain gated");
    }
    if selected
        .values()
        .any(|s| s.request_header_policy.as_deref() == Some("zubio_proxy_client_ip_header_v1"))
    {
        result.report.policy_differences.push("explicit zubio_proxy_client_ip_header_v1 maps exactly one ordered vhost-local unset/set expr=%{REMOTE_ADDR} pair for a bounded x-...-ip application header, with matching literal scheme and optional port on an unchanged root HTTP proxy; native reconstruction uses only the independently resolved trusted client address, removes all original/duplicate/underscore aliases after hop sanitization, and does not let client Connection nominations remove the reconstructed field; other expressions, request edits, identity trust and authorization consumers stay gated");
    }
    if selected
        .values()
        .any(|s| s.request_header_policy.as_deref() == Some("zubio_proxy_derived_identity_v1"))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_proxy_derived_identity_v1 maps only exact REMOTE_ADDR and SSL HTTP_HOST forwarding templates to existing native trusted client-IP and validated request-authority reconstruction on one unchanged HTTPS-origin root HTTP proxy, with explicit ProxyPreserveHost On, ProxyAddHeaders Off and matching literal scheme/optional port; no source expression is evaluated, all client identity aliases and hop nominations are stripped, native Forwarded is synthesized, and client-IP trust, authorization consumers and other source policy remain independently gated");
    }
    if selected.values().any(|s| s.proxy_shadow_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_shadowed_proxy_v1 marks bounded finite whole-path ProxyPassMatch captures inactive only after an independently qualified ordinary unchanged root HTTP ProxyPass in the same vhost; earlier/global captures, unknown patterns, interpolation, worker options and competing handlers stay blocked, dead destinations are never opened/emitted, and all other native frontend, transport, representation and application gates remain independent");
    }
    if selected.values().any(|s| s.site_charset_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_uniform_charset_v1 maps complete literal server/vhost defaults and identical physical-directory charset values to a native site-wide metadata default across ordinary static, PHP and HTTP responses; it does not transcode bodies, replace existing response charsets or alter informational/204/304 metadata, and nonuniform, conditional, URL, upgrade and unknown settings remain gated");
    }
    if selected.values().any(|s| s.encoded_slash_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_encoded_slashes_v1 preserves encoded forward slashes for one unchanged canonical root HTTP proxy; decoded-resource authorization and protected-path checks still apply, and encoded traversal, nested percent spellings, backslashes, controls, leading decoded authority forms and mixed/group/upgrade routes remain rejected; unknown scopes and On decoding semantics remain blocking, and application URL behavior requires qualification");
    }
    if selected.values().any(|s| s.tls_security_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_modern_tls_v1 adopts TLS 1.2/1.3 only, filters a finite literal source cipher list to native forward-secret AEAD suites while preserving their TLS 1.2 order and server/client preference, and uses fixed native TLS 1.3 suite order; legacy protocols/CBC/static RSA/finite-field DHE are removed, not emulated, unknown expressions and other TLS/client-authentication/system-policy gates remain blocking, and actual clients and crypto policy require qualification");
    }
    if selected.values().any(|s| s.tls.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_tls_assets_v1 relocates an enabled native site's exact effective source certificate/key/optional chain paths to explicit target assets; it copies no secrets and does not inspect inaccessible source assets, so byte identity, private provisioning, renewal and service-identity access require separate qualification; native TLS preflight and all source transport/security/application gates remain mandatory");
    }
    if let Some(acme) = &deployment.acme_http01 {
        if let Err(reason) = acme_http01::validate(source.source_kind, acme, &selected) {
            result.problem("E_ACME_HTTP01_CONTRACT", None, None, reason);
            return result;
        }
        result.report.policy_differences.push("explicit zubio_acme_http01_v1 adds a confined static HTTP-01 exception before selected plaintext whole-root redirects, using a purpose-only directory and the existing mandatory source/secret, no-follow, method, framing, admission and deadline guards; it does not issue certificates, modify source rules, waive application policy or prove external CA reachability, and certificate publication/renewal hooks require separate operational qualification");
    }
    if selected
        .values()
        .any(|s| s.ssi_metadata_policy.as_deref() == Some("zubio_disabled_ssi_metadata_v1"))
    {
        result.report.policy_differences.push("explicit zubio_disabled_ssi_metadata_v1 replaces one disabled AddOutputFilter INCLUDES .shtml on an unchanged root HTTP proxy with bounded final ETag omission for matching mapped filename extensions; no SSI body parsing/execution or local conditional response generation is introduced, and enabled SSI, other filters/cache/handler/error policy and application behavior remain independently gated");
    }
    if selected
        .values()
        .any(|s| s.redirect_phase_policy.as_deref() == Some("zubio_early_redirect_v1"))
    {
        result.report.policy_differences.push("explicit zubio_early_redirect_v1 qualifies finite inherited filesystem, MIME/SSI, CGI/PHP and literal Require-local policy bypassed by one literal whole-root Apache translate-name Redirect; unconsumed Authorization captures require an independent no-consumer proof, unknown/earlier/competing policy stays gated, and native frontend/protected-path/redirect response differences remain explicit");
    }
    if selected
        .values()
        .any(|s| s.redirect_phase_policy.as_deref() == Some("zubio_early_https_redirect_v1"))
    {
        result.report.policy_differences.push("explicit zubio_early_https_redirect_v1 requires the complete existing zubio_https_redirect_v1 whole-root HTTP template and qualifies only finite later filesystem, MIME/SSI, CGI/PHP and Require-local declarations bypassed by its translate-name response; earlier environment consumers, unknown hooks, competing or inherited rewrites, file/PHP deployments and other policies remain blocking; native frontend/protected-path and redirect differences remain explicit");
    }
    if selected
        .values()
        .any(|s| s.redirect_phase_policy.as_deref() == Some("zubio_early_https_redirect_v2"))
    {
        result.report.policy_differences.push("explicit zubio_early_https_redirect_v2 retains the complete fixed whole-root HTTPS rewrite proof, permits its unconditional request-line form on source TLS listeners and projects at most 32 ordinary Request_URI literal-prefix bare flags only when no other active source operand mentions their names, allowing readers solely in log declarations independently replaced by explicit zubio_journal_v1; no regex or environment engine is emitted, Authorization capture inactivity remains independently proved, and unknown readers, competing handlers, conditional redirects and frontend TLS policies keep their gates");
    }
    if selected
        .values()
        .any(|s| s.redirect_shadow_policy.as_deref() == Some("zubio_shadowed_redirect_v1"))
    {
        result.report.policy_differences.push("explicit zubio_shadowed_redirect_v1 can mark bounded permanent ^/(.*)$ capture redirects inactive only after one literal whole-root Redirect in Apache vhost-before-global parse order, with a separate complete early-phase proof; earlier, unknown, nested, competing and unqualified rules remain blocking and no native regex evaluator is added");
    }
    if selected
        .values()
        .any(|s| s.error_response_policy.as_deref() == Some("zubio_redirect_errors_v1"))
    {
        result.report.policy_differences.push("explicit zubio_redirect_errors_v1 replaces bounded global/vhost ErrorDocument 403/404 local-URI routing on proven literal root-redirect sites with Zubio's fixed bounded native errors; source custom routes and internal redirects are not executed, and error status/body/Location can differ; active source rules remain mapped per owner rather than being called inactive, while other authorization/handler/namespace policy stays gated");
    }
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
        let (disposition, code, reason) = if protected_rules.contains(&rule.id) {
            (
                Disposition::Supported,
                "S_PROTECTED_RESOURCE_GUARD",
                "complete reviewed deny-only filename section is covered by mandatory native protected-resource admission; native case-insensitive path guards can deny more, while other access/override/context policy retains independent qualification",
            )
        } else if http_protocols
            .is_some_and(|contract| proxy::http_protocol_rule(source, rule, contract))
        {
            (
                Disposition::Supported,
                "S_HTTP_PROTOCOL_COMPONENT",
                "explicit native protocol conversion component; complete literal global/vhost inheritance, server ordering, transport and observed HTTP/2 module availability must qualify before emission; other TLS/security/application gates remain",
            )
        } else if tls_lifecycle
            .as_ref()
            .is_some_and(|p| p.rules.contains(&rule.id))
        {
            (
                Disposition::Supported,
                "S_NATIVE_TLS_LIFECYCLE",
                "explicit native noninteractive unencrypted-key loading/fixed provider and bounded stateful session cache replace the recognized global lifecycle declaration; helpers/shared-memory files are not used, cache bytes/lifetime cannot exceed native or recognized source ceilings, and all independent TLS/authentication/application gates remain",
            )
        } else if sni_rule == Some(rule.id) {
            (
                Disposition::Supported,
                "S_NATIVE_SNI_POLICY",
                "explicit strict native SNI replacement requires SNI and request authority to select the same site before access/body/upstream work; same-site aliases remain allowed, cross-site reuse is rejected, missing/unknown SNI has no default-site fallback, and all independent TLS/authentication/application gates remain",
            )
        } else if native_service && proxy::native_service(source, rule) {
            (
                Disposition::Supported,
                "S_NATIVE_SERVICE_REPLACEMENT",
                "explicit native service identity/lifecycle, bounded file reads and generated metadata replace the recognized Apache operational declaration; source values are not copied, while target permissions, budgets and application metadata remain independently qualified",
            )
        } else if journal_logging && proxy::journal_logging(source, rule) {
            (
                Disposition::Supported,
                "S_JOURNAL_LOGGING",
                "explicit bounded redacted JSON stderr replacement; source file destinations, formats, environment conditions and debug levels are not reproduced; native access logging is enabled and journal delivery/retention need target qualification",
            )
        } else if compiled_modules && proxy::compiled_module(source, rule) {
            (
                Disposition::Supported,
                "S_COMPILED_MODULE_DECLARATION",
                "explicit fixed-binary replacement of a reviewed loading declaration; every active module directive, implicit output difference and application behavior retains its own qualification",
            )
        } else {
            proxy::evaluate(source, rule)
        };
        result.report.rules.push(Evaluation {
            rule: rule.id,
            disposition,
            code,
            reason,
            affected_scopes: affected,
            generated: vec![],
            retained_scopes: vec![],
            mapped_scopes: vec![],
            inactive_scopes: vec![],
            inactive_reason: None,
            inactive_reasons: BTreeMap::new(),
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
            native_handler_plan: false,
            mode: selected.get(&scope).map(|selection| selection.mode),
            retained_rule_ids: vec![],
            inactive_rule_ids: vec![],
            rule_ids,
            issue_ids: vec![],
        });
    }
    let mut effective = effective;
    let mut http_pool_proofs = BTreeMap::new();
    let mut http_pool_issues = vec![];
    for site in &result.report.sites {
        if let Some(selection) = selected.get(&site.scope) {
            match proxy::project_http_pool(&mut effective, site.scope, &site.rule_ids, selection) {
                Ok(Some(proof)) => {
                    http_pool_proofs.insert(site.scope, proof);
                }
                Ok(None) => {}
                Err(problem) => http_pool_issues.push(problem),
            }
        }
    }
    for problem in http_pool_issues {
        result.problem(problem.code, problem.scope, problem.rule, problem.reason);
    }
    let source = &effective;
    let all_scopes: Vec<_> = result.report.sites.iter().map(|s| s.scope).collect();
    let ordered_names = selected
        .iter()
        .filter(|(_, s)| s.name_policy.as_deref() == Some("zubio_ordered_names_v1"))
        .map(|(scope, _)| *scope)
        .collect();
    for issue in proxy::ownership_issues(&effective, &all_scopes, &ordered_names) {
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
    if selected
        .values()
        .any(|s| s.tls_security_policy.as_deref() == Some("zubio_tls13_defaults_v1"))
    {
        result.report.policy_differences.push("explicit zubio_tls13_defaults_v1 retains an explicit effective TLS1.3-only source protocol set while replacing unspecified source cipher/order defaults with the native provider's three fixed TLS1.3 AEAD suites and server preference; explicit cipher/order, system crypto, client authentication and other transport declarations remain independently gated; unsigned Apache protocol operands replace the preceding protocol set rather than accumulating");
    }
    if selected.values().any(|s| s.header_limit_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_header_limit_v1 verifies global limits.header_bytes accommodates source LimitRequestFieldSize without silently widening native admission ceilings");
    }
    if selected
        .values()
        .any(|s| s.proxy_transport_policy.as_deref() == Some("zubio_proxy_tuning_v1"))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_proxy_tuning_v1 maps vhost-local ProxyTimeout into upstream response/WebSocket idle timers and MaxKeepAliveRequests into site http1_keepalive_requests, while replacing Apache buffer and H2 window tuning with bounded native frontend limits");
    }
    if selected
        .values()
        .any(|s| s.options_preflight_policy.is_some())
    {
        result.report.policy_differences.push("explicit Apache-only zubio_options_preflight_v1 replaces literal OPTIONS 200 preflight rewrites with a method-scoped native status 200 route preserving vhost response headers");
    }
    if selected
        .values()
        .any(|s| s.proxy_allowlist_policy.is_some())
    {
        result.report.policy_differences.push("explicit Apache-only zubio_proxy_allowlist_v1 converts closed URI-allowlist and KeptBodySize/LimitRequestBody vhosts into site body_bytes admission plus only the allowlisted exact/prefix proxy routes, returning native 404 for every other path");
    }
    if selected.values().any(|s| s.compression_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_omit_origin_brotli_v1 omits origin Brotli compression filters; upstream/edge compression handles transfer encoding");
    }
    if selected.values().any(|s| s.log_flag_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_log_uri_flags_v1 marks proven logging-only SetEnvIf Request_URI flags inactive when zubio_journal_v1 replaces file access logs");
    }
    if selected
        .values()
        .any(|s| s.response_header_policy.is_some())
    {
        result.report.policy_differences.push("explicit Apache-only zubio_response_headers_v2 adds bounded onsuccess Header set and Header always append rules while preserving mandatory header safety checks");
    }
    if selected.values().any(|s| {
        s.proxy_environment_policy.as_deref() == Some("zubio_proxy_environment_modern_http11_v1")
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_proxy_environment_modern_http11_v1 interprets SetEnv force-proxy-request-1.0 0 as native HTTP/1.1 rather than Apache's presence-truthy HTTP/1.0 downgrade");
    }
    if selected
        .values()
        .any(|s| s.body_policy.as_deref() == Some("zubio_body_limit_cap_v1"))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_body_limit_cap_v1 replaces Apache LimitRequestBody 0 (unlimited) with an operator-declared finite site_body_bytes cap");
    }
    if selected
        .values()
        .any(|s| s.proxy_transport_policy.as_deref() == Some("zubio_web_admin_transport_v1"))
    {
        result.report.policy_differences.push("explicit zubio_web_admin_transport_v1 retains a finite HTTP/1 connection request cap and inherits the source ProxyTimeout into balanced worker response-progress timers only where workers have no explicit timeout; source long frontend idle/general timers are replaced by configured native header, progress, upload and idle bounds, with header/progress/idle at most 60 seconds and no longer than source; HTTP/2 stream admission remains governed by native limits rather than an HTTP/1 connection request count");
    }
    if selected
        .values()
        .any(|s| s.ssi_metadata_policy.as_deref() == Some("zubio_web_admin_ssi_metadata_v1"))
    {
        result.report.policy_differences.push("explicit zubio_web_admin_ssi_metadata_v1 replaces disabled INCLUDES .shtml metadata with final ETag omission on ordinary HTTP responses of the closed balanced native-administration namespace; no SSI execution occurs and WebSocket handshake metadata and opaque frames remain unchanged");
    }
    if selected
        .values()
        .any(|s| s.site_charset_policy.as_deref() == Some("zubio_web_admin_charset_v1"))
    {
        result.report.policy_differences.push("explicit zubio_web_admin_charset_v1 maps only complete uniform source charset defaults inside the independently qualified native web-administration namespace, including balanced HTTP and WebSocket routes; ordinary response metadata receives the default without transcoding or replacing an existing charset, while informational handshakes and opaque upgraded frames are preserved; nonuniform or unknown charset contexts remain blocking");
    }
    if selected
        .values()
        .any(|s| s.proxy_mime_policy.as_deref() == Some("zubio_web_admin_mime_v1"))
    {
        result.report.policy_differences.push("explicit zubio_web_admin_mime_v1 retains captured literal MIME fallback tables only in a complete native web-administration balanced root namespace; it fills missing ordinary upstream Content-Type without file reads, sniffing, handler execution or body transformation, and upgraded streams retain their independent handshake semantics");
    }
    if selected
        .values()
        .any(|s| s.proxy_environment_policy.as_deref() == Some("zubio_web_admin_environment_v1"))
    {
        result.report.policy_differences.push("explicit zubio_web_admin_environment_v1 applies the existing complete literal Apache transport-flag proof only inside a qualified balanced native-administration namespace; no-keepalive/initial-not-pooled disable reuse and idle retention for all ordinary/upgrade members without replacing their independent timeouts or quotas, chunked upload precedence remains bounded native streaming, and HTTP1.0 forcing, unpaired sendcl, application environment and unknown consumers remain blocking");
    }
    if selected.values().any(|s| s.denial_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_root_denial_v1 preserves one unconditional plaintext vhost-root Require all denied with default/explicit AuthMerging Off as early native deny-all access and a deny handler; finite known content/handler metadata cannot reach execution, native bounded default errors replace legacy default error bodies/representation, and no filesystem or upstream operation or 100 Continue is needed; earlier translations, custom errors, merged/conditional access, authentication and physical response headers remain blocking");
    }
    if selected.values().any(|s| s.web_admin_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_native_web_admin_v1 preserves literal IP-restricted balancer-manager/server-status namespaces as bounded native operational pages, with no upstream or legacy package dependency; native route precedence deliberately restores the declared administration handlers when source proxy exclusions were late or missing; native JSON replaces the Apache scoreboard format and omits request URLs/secrets, while enable/disable and weight changes require HTTPS same-origin CSRF-protected empty POST requests and last only until reload/restart; no arbitrary destinations, web configuration editing or remote reload are supplied, and every other routing/access/transport rule remains independently gated");
    }
    if selected
        .values()
        .any(|s| s.balancer_metadata_policy.is_some())
    {
        result.report.policy_differences.push("explicit zubio_private_balancer_metadata_v1 replaces exact ordinary vhost-local diagnostic BALANCER_WORKER_NAME response headers with native unconditional removal of those names, including upstream copies; public backend URLs are intentionally suppressed, while unknown headers/interpolations, sticky-session cookies and other response policy remain independently gated");
    }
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
    if selected
        .values()
        .any(|s| s.files.as_ref().is_some_and(|f| f.cgi_policy.is_some()))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_disabled_static_cgi_v1 maps exact ordinary cgi-script/.cgi handlers with complete disabled execution/override policy to a static source-denial guard over every case-insensitive filename extension, including indexes and Markdown alternates; no CGI interpreter or package assets are installed, unknown options/handlers/contexts and mixed namespaces retain independent gates");
    }
    if selected
        .values()
        .any(|s| s.url_local_policy.as_deref() == Some("zubio_static_url_local_v1"))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_static_url_local_v1 maps complete literal Require-local Location sections to early native URL admission for one unchanged no-follow static root; native guards intersect with independently converted Basic authentication and restrictive access snapshots instead of replacing physical authorization as Apache AuthMerging Off may do, so local requests can still require credentials or satisfy narrower IP policy, while nonlocal denials precede authentication/body/filesystem work; unknown URL/physical authorization, aliases, mixed handlers and all other source policy remain gated");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.php_policy.as_deref() == Some("zubio_retired_static_php_v1"))
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_retired_static_php_v1 retires complete literal global/vhost PHP/PHAR Unix-FPM FilesMatch handlers and their lowercase PHP/PHAR index choices on one unchanged static root; mandatory native PHP source denial remains, no upstream is emitted, and future PHP requires an explicit mapping; this is an operator-approved execution retirement, not an application inventory scanner or proof of PHP absence, so complete source-bound inventory and revalidation before cutover remain required, while unknown handlers, mixed namespaces and all other policy stay gated");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.php_policy.as_deref() == Some("zubio_retired_static_php_v2"))
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_retired_static_php_v2 extends approved static PHP retirement to exact PHP/PHTML and PHP-only FilesMatch patterns plus bounded ASCII opening-tag comments without escapes, variables, delimiters or closing annotations; private source-bound syntax facts qualify only complete single Unix-FPM handlers or literal SetHandler None overrides; None may expose script bytes under Apache whereas native mandatory script denial remains, and original discovery gates/provenance remain visible, plain lowercase PHP/PHAR/PHTML indexes are removed and mandatory source denial stays active; operators must separately verify PHP absence and unknown syntax/handlers retain all gates");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.protected_directory_policy.is_some())
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_static_protected_directories_v1 binds complete literal VCS DirectoryMatch deny-only sections to mandatory native dot-resource admission for one unchanged static root; no runtime regex is installed, native denials are earlier, case-insensitive, cover missing/dot resources more broadly and use bounded built-in errors, while aliases, relocated/VCS roots, unknown children and other source policy remain gated");
    }
    if selected.values().any(|s| {
        s.files.as_ref().is_some_and(|f| {
            f.protected_directory_policy.as_deref() == Some("zubio_static_protected_directories_v2")
        })
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_static_protected_directories_v2 extends zubio_static_protected_directories_v1 by compiling bounded root-anchored DirectoryMatch alternation Require-all-denied sections into pre-body native url_access path-prefix guards");
    }
    if selected
        .values()
        .any(|s| s.location_header_policy.is_some())
    {
        result.report.policy_differences.push("explicit Apache-only zubio_location_headers_v1 propagates vhost-local <Location> literal response headers and native HTTPS X-Forwarded-Proto onto matching alias and proxy routes");
    }
    if selected
        .values()
        .any(|s| s.error_response_policy.as_deref() == Some("zubio_static_error_documents_v1"))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_static_error_documents_v1 compiles ErrorDocument 4xx/5xx local URI mappings into native site error_document static/Markdown pages");
    }
    if selected
        .values()
        .any(|s| s.redirect_policy.as_deref() == Some("zubio_redirect_v2"))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_redirect_v2 extends zubio_redirect_v1 with exact literal anchored RedirectMatch rules and site-relative targets alongside disjoint proxy routes");
    }
    if selected
        .values()
        .any(|s| s.internal_recursion_policy.is_some())
    {
        result.report.policy_differences.push("explicit Apache-only zubio_omit_internal_recursion_v1 retires LimitInternalRecursion declarations because Zubio routes requests without recursive internal redirects");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.access_policy.as_deref() == Some("zubio_static_htaccess_v1"))
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_static_htaccess_v1 compiles bounded static .htaccess exact/prefix redirects, query-parameter deny guards, dead subdirectory leading-slash rules and Matomo deny-only blocks into native Zubio rules; operators must re-verify .htaccess snapshots and completeness on the target host before cutover");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.access_policy.as_deref() == Some("zubio_php_laravel_htaccess_v1"))
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_php_laravel_htaccess_v1 compiles standard Laravel public/.htaccess (Authorization pass-through, trailing-slash canonical redirect, front controller to /index.php, and Options -MultiViews -Indexes) into native FastCGI strip_trailing_slash + front_controller");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.access_policy.as_deref() == Some("zubio_php_nextcloud_htaccess_v1"))
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_php_nextcloud_htaccess_v1 compiles Nextcloud root, config/, and data/ .htaccess rules into native FastCGI segment rewrites, /.well-known/ pass-through, response headers, modHeadersAvailable=true environment, MIME extensions and url_access denies; operators must re-verify .htaccess completeness and PHP script allowlists on the target host");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.access_policy.as_deref() == Some("zubio_php_zrep_htaccess_v1"))
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_php_zrep_htaccess_v1 compiles zrep multi-directory .htaccess rewrite rules into ordered linear-time native FastCGI segment rewrites while superseding the .git/config honeypot redirect with Zubio's mandatory 403 hidden-segment protection");
    }
    if selected
        .values()
        .any(|s| s.url_local_policy.as_deref() == Some("zubio_php_url_deny_v1"))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_php_url_deny_v1 compiles bounded vhost-local LocationMatch Require-all-denied guards alongside global Require-local Location sections into pre-body native url_access rules");
    }
    if selected.values().any(|s| s.proxy_alias_policy.is_some()) {
        result.report.policy_differences.push("explicit Apache-only zubio_proxy_static_aliases_v1 maps ProxyPass <path> ! exclusions paired with trailing-slash Alias and Options-None/AllowOverride-None Directory blocks into static routes alongside a root reverse proxy");
    }
    if selected.values().any(|s| {
        s.files.as_ref().is_some_and(|f| {
            f.directory_policy.as_deref() == Some("zubio_directory_tree_nofollow_v2")
        })
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_directory_tree_nofollow_v2 evaluates finite literal-directory Options inheritance with FollowSymLinks and disabled override-list defaults, requires Indexes/Includes/ExecCGI/MultiViews disabled at the document root, and adopts mandatory native no-follow resolution even when source links were allowed; complete known disjoint literal/single-component-star method directories may be excluded only in the proven static namespace, while aliases, matching/descendant globs, unknown children, multiple Options per section, access-file coverage/widening and other authorization/handler policy stay gated");
    }
    if selected.values().any(|s| {
        s.files.as_ref().is_some_and(|f| {
            f.directory_policy.as_deref() == Some("zubio_directory_tree_nofollow_v3")
        })
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_directory_tree_nofollow_v3 extends zubio_directory_tree_nofollow_v2 by explicitly retiring Apache Indexes and MultiViews options since Zubio never generates directory listings or negotiates variants, while keeping Includes and ExecCGI strictly gated and retaining mandatory no-follow confinement");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.mime_extension_policy.is_some())
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_literal_mime_extensions_v1 preserves bounded captured TypesConfig Unicode-alphanumeric/dot/plus extension keys using the existing native MIME-token grammar; ASCII case is folded without Unicode normalization, dotted keys remain literal and never become multi-suffix match rules, AddType and handler-related media types retain their independent gates, and omission preserves the earlier ASCII-only conversion subset");
    }
    let mut package_proofs = BTreeMap::new();
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.encoded_slash_policy.is_some())
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_static_encoded_slash_reject_v1 retains native encoded-separator rejection on one complete unchanged no-follow static root instead of preserving source NoDecode spellings; ordinary Off/NoDecode declarations map to preserve_encoded_slashes=false, native 400 can replace source 404 or literal-percent-file success, while On, duplicates, narrower and unknown policy stay gated");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.upstream_tls_policy.is_some())
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_unused_static_upstream_tls_v1 proves finite SSLProxy engine/verification fields unused only in the complete unchanged no-follow static namespace with no possible upstream handler; unknown directives/contexts and other SSLProxy controls prevent the proof, frontend TLS remains independently qualified, and no upstream TLS or relaxed verification setting is emitted");
    }
    if selected
        .values()
        .any(|s| s.files.as_ref().is_some_and(|f| f.ssi_policy.is_some()))
    {
        result.report.policy_differences.push("explicit Apache-only zubio_disabled_static_ssi_v1 maps one INCLUDES .shtml declaration only after complete no-follow static planning proves parsing disabled; bytes stay unparsed while ordinary native weak/configured ETags and conditional/range semantics deliberately replace Apache's disabled-filter no-etag/no-local-copy behavior; SSI execution, alternate filters, cache/error handlers and unknown contexts remain gated");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.authorization_policy.is_some())
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_static_authorization_capture_v1 proves exact HTTP_AUTHORIZATION SetEnvIfNoCase captures unused only after complete unchanged no-follow static/override/handler/Basic planning; Basic authentication still consumes the original HTTP field, unknown directives and possible environment readers prevent the proof, and no capture is forwarded to native applications");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.mime_fallback_policy.is_some())
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_static_binary_fallback_v1 replaces bounded MIMEMagicFile content sniffing on a no-follow static root with application/octet-stream and native nosniff for unrecognized extensions; known TypesConfig/AddType mappings remain active, the source magic database is never read or required, forced types and other execution/filter policy keep their gates, and future types require explicit MIME mappings");
    }
    if selected.values().any(|s| {
        s.files
            .as_ref()
            .is_some_and(|f| f.inactive_content_policy.is_some())
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_disabled_static_content_v1 proves finite autoindex display declarations and exact UserDir disabled inactive only on a completely qualified unchanged no-follow static root with listing/SSI/CGI/negotiation disabled and no aliases or active handlers; no icons, header/readme assets, user lookup or directory listing are installed, and unknown contexts, authorization captures and active filters remain gated");
    }
    if selected
        .values()
        .any(|s| s.retired_package_routes.is_some())
    {
        result.report.policy_differences.push("explicit Apache-only zubio_retired_package_routes_v1 retires exact approved global Alias/ScriptAlias occurrences and their complete finite disjoint physical Directory policy; their URL prefixes return bounded native 403 responses without package assets, CGI execution or filesystem contact; site application roots, remaining aliases, global handlers, unknown children and other policy retain independent gates");
    }
    if selected.values().any(|s| {
        s.retired_package_routes
            .as_ref()
            .is_some_and(|r| r.policy == "zubio_retired_package_routes_v2")
    }) {
        result.report.policy_differences.push("explicit Apache-only zubio_retired_package_routes_v2 extends zubio_retired_package_routes_v1 to sites that combine a static or PHP document root with URL-disjoint proxy, aliasmatch or redirect routes");
    }
    let mut package_issues = Vec::new();
    for site in &mut result.report.sites {
        let Some(selection) = selected
            .get(&site.scope)
            .filter(|s| s.retired_package_routes.is_some())
        else {
            continue;
        };
        match proxy::retired_package_plan(source, site.scope, &site.rule_ids, selection) {
            Ok(plan) => {
                site.inactive_rule_ids.extend(plan.inactive.iter().copied());
                for evaluation in &mut result.report.rules {
                    if plan.inactive.contains(&evaluation.rule) {
                        evaluation
                            .inactive(site.scope, "explicitly_retired_disjoint_package_directory");
                    }
                    if plan.aliases.contains_key(&evaluation.rule) {
                        evaluation.mapped_scopes.push(site.scope);
                    }
                }
                package_proofs.insert(site.scope, plan);
            }
            Err(issue) => package_issues.push(issue),
        }
    }
    for issue in package_issues {
        result.problem(issue.code, issue.scope, issue.rule, issue.reason);
    }
    let mut denial_proofs = BTreeSet::new();
    let mut authorization_proofs = BTreeSet::new();
    let mut early_redirect_proofs = BTreeSet::new();
    let mut shadowed_proxy_proofs = BTreeSet::new();
    for site in &mut result.report.sites {
        if selected.get(&site.scope).is_some_and(|selection| {
            selection.mode == Mode::Native && selection.files.is_none() && selection.php.is_none()
        }) {
            let shadowed_proxy = selected
                .get(&site.scope)
                .and_then(|selection| {
                    proxy::inactive_shadowed_proxy_rules(
                        source,
                        site.scope,
                        &site.rule_ids,
                        selection,
                    )
                    .ok()
                })
                .unwrap_or_default();
            if !shadowed_proxy.is_empty() {
                shadowed_proxy_proofs.insert(site.scope);
            }
            let redirect_contract = selected
                .get(&site.scope)
                .is_some_and(|s| s.redirect_policy.as_deref() == Some("zubio_redirect_v1"));
            let redirect_rules = if redirect_contract {
                proxy::inactive_redirect_filesystem_rules(
                    source,
                    site.scope,
                    &site.rule_ids,
                    ordered_names.contains(&site.scope),
                    selected
                        .get(&site.scope)
                        .and_then(|s| s.redirect_rewrite_policy.as_deref()),
                    selected.get(&site.scope).is_some_and(|s| {
                        s.response_header_policy.as_deref() == Some("zubio_response_headers_v2")
                    }),
                )
            } else {
                BTreeSet::new()
            };
            let redirect = !redirect_rules.is_empty();
            let mut inactive = if redirect {
                redirect_rules
            } else if redirect_contract
                || selected
                    .get(&site.scope)
                    .is_some_and(|s| s.redirect_policy.is_none())
            {
                selected
                    .get(&site.scope)
                    .map(|selection| {
                        proxy::inactive_filesystem_rules(
                            source,
                            site.scope,
                            &site.rule_ids,
                            selection,
                        )
                    })
                    .unwrap_or_default()
            } else {
                BTreeSet::new()
            };
            let proxy_tls = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_proxy_tls_rules(source, site.scope, &site.rule_ids, selection)
                })
                .unwrap_or_default();
            let proxy_translation = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_proxy_translation_rules(
                        source,
                        site.scope,
                        &site.rule_ids,
                        selection,
                    )
                })
                .unwrap_or_default();
            inactive.extend(&proxy_translation);
            inactive.extend(&shadowed_proxy);
            let proxy_content = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_proxy_content_rules(
                        source,
                        site.scope,
                        &site.rule_ids,
                        selection,
                    )
                })
                .unwrap_or_default();
            inactive.extend(&proxy_content);
            let proxy_cgi = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_proxy_cgi_rules(source, site.scope, &site.rule_ids, selection)
                })
                .unwrap_or_default();
            inactive.extend(&proxy_cgi);
            let proxy_representation = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_proxy_representation_rules(
                        source,
                        site.scope,
                        &site.rule_ids,
                        selection,
                    )
                })
                .unwrap_or_default();
            inactive.extend(&proxy_representation);
            let proxy_php_handlers = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_proxy_php_handler_rules(
                        source,
                        site.scope,
                        &site.rule_ids,
                        selection,
                    )
                })
                .unwrap_or_default();
            inactive.extend(&proxy_php_handlers);
            let proxy_method_directories = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_proxy_method_directory_rules(
                        source,
                        site.scope,
                        &site.rule_ids,
                        selection,
                        &inactive,
                        &protected_rules,
                    )
                })
                .unwrap_or_default();
            inactive.extend(&proxy_method_directories);
            inactive.extend(&proxy_tls);
            let log_flags = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_log_flag_rules(
                        source,
                        &site.rule_ids,
                        selection,
                        journal_logging,
                    )
                })
                .unwrap_or_default();
            inactive.extend(&log_flags);
            let proxy_authorization = selected
                .get(&site.scope)
                .map(|selection| {
                    proxy::inactive_proxy_authorization_rules(
                        source,
                        site.scope,
                        &site.rule_ids,
                        selection,
                        &inactive,
                        &protected_rules,
                    )
                })
                .unwrap_or_default();
            if !proxy_authorization.is_empty() {
                authorization_proofs.insert(site.scope);
            }
            inactive.extend(&proxy_authorization);
            let denial = selected.get(&site.scope).and_then(|selection| {
                let ids: Vec<_> = site
                    .rule_ids
                    .iter()
                    .copied()
                    .filter(|id| {
                        !protected_rules.contains(id) && !site.inactive_rule_ids.contains(id)
                    })
                    .collect();
                proxy::root_denial_rules(source, site.scope, &ids, selection)
                    .ok()
                    .flatten()
            });
            let denied_late = if let Some(proxy::DenialRules { late, .. }) = denial {
                denial_proofs.insert(site.scope);
                inactive.extend(site.inactive_rule_ids.iter().copied());
                inactive.extend(&late);
                late
            } else {
                BTreeSet::new()
            };
            let early_redirect = selected.get(&site.scope).and_then(|selection| {
                let ids: Vec<_> = site
                    .rule_ids
                    .iter()
                    .copied()
                    .filter(|id| !protected_rules.contains(id))
                    .collect();
                proxy::inactive_early_redirect_rules(
                    source,
                    site.scope,
                    &ids,
                    selection,
                    journal_logging,
                )
                .ok()
            });
            if early_redirect.is_some() {
                early_redirect_proofs.insert(site.scope);
            }
            let proxy::RedirectFacts {
                late: early_redirect,
                captures: early_captures,
                shadowed: shadowed_redirects,
                errors: native_error_rules,
                environment: early_environment,
            } = early_redirect.unwrap_or_default();
            inactive.extend(&early_redirect);
            inactive.extend(&early_captures);
            inactive.extend(&early_environment);
            inactive.extend(&shadowed_redirects);
            site.inactive_rule_ids = inactive.into_iter().collect();
            for evaluation in &mut result.report.rules {
                if native_error_rules.contains(&evaluation.rule) {
                    evaluation.mapped_scopes.push(site.scope);
                }
                if site
                    .inactive_rule_ids
                    .binary_search(&evaluation.rule)
                    .is_ok()
                {
                    evaluation.inactive(
                        site.scope,
                        if denied_late.contains(&evaluation.rule) {
                            "qualified_apache_unconditional_root_denial_skips_content_and_replaces_default_error_metadata"
                        } else if shadowed_proxy.contains(&evaluation.rule) {
                            "qualified_apache_root_proxy_shadows_later_capture_proxy"
                        } else if shadowed_redirects.contains(&evaluation.rule) {
                            "qualified_apache_root_redirect_shadows_later_capture_redirect"
                        } else if log_flags.contains(&evaluation.rule) {
                            "qualified_apache_log_only_uri_flag_replaced_by_journal"
                        } else if early_environment.contains(&evaluation.rule) {
                            "qualified_apache_translate_redirect_has_no_environment_flag_consumer"
                        } else if early_captures.contains(&evaluation.rule) {
                            "qualified_apache_translate_redirect_has_no_authorization_environment_consumer"
                        } else if early_redirect.contains(&evaluation.rule) {
                            "qualified_apache_translate_redirect_skips_later_phases"
                        } else if proxy_tls.contains(&evaluation.rule) {
                            "qualified_apache_http_ws_proxy_does_not_use_upstream_tls"
                        } else if proxy_authorization.contains(&evaluation.rule) {
                            "qualified_apache_root_proxy_has_no_authorization_environment_consumer"
                        } else if proxy_method_directories.contains(&evaluation.rule) {
                            "qualified_apache_root_proxy_bypasses_physical_directory_methods"
                        } else if proxy_php_handlers.contains(&evaluation.rule) {
                            "qualified_apache_root_proxy_bypasses_php_filesmatch_handlers"
                        } else if proxy_representation.contains(&evaluation.rule) {
                            "qualified_apache_root_proxy_has_no_local_magic_resource"
                        } else if proxy_cgi.contains(&evaluation.rule) {
                            "qualified_apache_root_proxy_bypasses_cgi_and_local_directory_access"
                        } else if proxy_content.contains(&evaluation.rule) {
                            "qualified_apache_root_proxy_bypasses_directory_match_and_autoindex"
                        } else if proxy_translation.contains(&evaluation.rule) {
                            "qualified_apache_root_proxy_precedes_alias_and_index"
                        } else if redirect {
                            "qualified_apache_root_redirect_bypasses_filesystem_walk"
                        } else {
                            "qualified_apache_root_proxy_bypasses_filesystem_walk"
                        },
                    );
                }
            }
        }
    }
    for site in &mut result.report.sites {
        let Some(selection) = selected.get(&site.scope).filter(|s| s.mode == Mode::Native) else {
            continue;
        };
        let package_view: Vec<_> = site
            .rule_ids
            .iter()
            .copied()
            .filter(|id| {
                !package_proofs
                    .get(&site.scope)
                    .is_some_and(|p| p.aliases.contains_key(id) || p.inactive.contains(id))
            })
            .collect();
        let mut inactive = proxy::inactive_static_directory_rules(
            &effective,
            site.scope,
            &package_view,
            selection,
        );
        let content_view: Vec<_> = package_view
            .iter()
            .copied()
            .filter(|id| {
                !inactive.contains(id)
                    && site.inactive_rule_ids.binary_search(id).is_err()
                    && !protected_rules.contains(id)
            })
            .collect();
        let content =
            proxy::inactive_static_content_rules(&effective, site.scope, &content_view, selection);
        inactive.extend(&content);
        let mut qualified: BTreeSet<_> = result
            .report
            .rules
            .iter()
            .filter(|r| {
                r.disposition == Disposition::Supported
                    || r.mapped_scopes.contains(&site.scope)
                    || r.inactive_scopes.contains(&site.scope)
            })
            .map(|r| r.rule)
            .collect();
        qualified.extend(&inactive);
        let mut upstream_tls = proxy::inactive_static_upstream_tls_rules(
            &effective,
            site.scope,
            &content_view,
            selection,
            &qualified,
        );
        upstream_tls.extend(proxy::inactive_unused_static_proxy_tls_rules(
            &effective,
            site.scope,
            &content_view,
            selection,
        ));
        inactive.extend(&upstream_tls);
        qualified.extend(&upstream_tls);
        let authorization = proxy::inactive_static_authorization_rules(
            &effective,
            site.scope,
            &content_view,
            selection,
            &qualified,
        );
        inactive.extend(&authorization);
        site.inactive_rule_ids.extend(inactive.iter().copied());
        site.inactive_rule_ids.sort_unstable();
        site.inactive_rule_ids.dedup();
        for evaluation in &mut result.report.rules {
            if inactive.contains(&evaluation.rule) {
                evaluation.inactive(
                    site.scope,
                    if upstream_tls.contains(&evaluation.rule) {
                        "qualified_apache_static_tree_has_no_upstream_tls_handler"
                    } else if authorization.contains(&evaluation.rule) {
                        "qualified_apache_static_tree_has_no_authorization_environment_consumer"
                    } else if content.contains(&evaluation.rule) {
                        if selection
                            .php
                            .as_ref()
                            .is_some_and(|p| p.parameter_policy == proxy::php_application_policy())
                        {
                            "qualified_native_php_application_disables_autoindex_and_userdir"
                        } else {
                            "qualified_apache_static_tree_disables_autoindex_and_userdir"
                        }
                    } else if selection
                        .php
                        .as_ref()
                        .is_some_and(|p| p.parameter_policy == proxy::php_application_policy())
                    {
                        "qualified_native_php_application_excludes_disjoint_directory"
                    } else {
                        "qualified_apache_static_tree_excludes_disjoint_directory"
                    },
                );
            }
        }
    }
    // A translated global URL guard can remain unresolved for other sites.
    // It is active source policy, so never describe this as inactivity or fallback retention.
    for site in &result.report.sites {
        let Some(selection) = selected.get(&site.scope).filter(|s| s.mode == Mode::Native) else {
            continue;
        };
        if selection.denial_policy.is_none()
            && selection
                .php
                .as_ref()
                .is_none_or(|p| p.parameter_policy != proxy::php_application_policy())
            && selection.read_only_policy.is_none()
            && selection.url_local_policy.is_none()
            && selection.web_admin_policy.is_none()
            && selection.balancer_metadata_policy.is_none()
            && selection.header_limit_policy.is_none()
            && selection.proxy_transport_policy.is_none()
            && selection.options_preflight_policy.is_none()
            && selection.proxy_allowlist_policy.is_none()
            && selection.compression_policy.is_none()
            && selection.internal_recursion_policy.is_none()
            && selection.location_header_policy.is_none()
            && selection.error_response_policy.is_none()
            && selection.redirect_policy.as_deref() != Some("zubio_redirect_v2")
            && selection.response_header_policy.is_none()
            && selection.websocket_policy.is_none()
            && selection.proxy_alias_policy.is_none()
            && selection.proxy_aliases.is_empty()
            && selection.ssi_metadata_policy.is_none()
            && selection.tls_security_policy.is_none()
            && selection.encoded_slash_policy.is_none()
            && selection.site_charset_policy.is_none()
            && !matches!(
                selection.request_header_policy.as_deref(),
                Some(
                    "zubio_proxy_derived_identity_v1"
                        | "zubio_proxy_client_ip_header_v1"
                        | "zubio_proxy_xff_v1"
                        | "zubio_proxy_docs_identity_v1"
                )
            )
            && selection.files.as_ref().is_none_or(|f| {
                f.cgi_policy.is_none()
                    && f.php_policy.is_none()
                    && f.protected_directory_policy.is_none()
                    && f.mime_fallback_policy.is_none()
                    && f.ssi_policy.is_none()
                    && f.encoded_slash_policy.is_none()
                    && !matches!(
                        f.directory_policy.as_deref(),
                        Some(
                            "zubio_directory_tree_nofollow_v2" | "zubio_directory_tree_nofollow_v3"
                        )
                    )
            })
        {
            continue;
        }
        let ids: Vec<_> = site
            .rule_ids
            .iter()
            .copied()
            .filter(|id| {
                site.inactive_rule_ids.binary_search(id).is_err()
                    && !protected_rules.contains(id)
                    && !package_proofs
                        .get(&site.scope)
                        .is_some_and(|p| p.aliases.contains_key(id))
            })
            .collect();
        let mut mapped = proxy::mapped_url_local_rules(source, site.scope, &ids, selection);
        mapped.extend(proxy::mapped_php_application_rules(
            &effective, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_read_only_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(
            proxy::root_denial_rules(source, site.scope, &ids, selection)
                .ok()
                .flatten()
                .map(|proof| proof.active)
                .unwrap_or_default(),
        );
        mapped.extend(proxy::mapped_admin_transport_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_header_limit_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_proxy_tuning_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_options_preflight_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_proxy_allowlist_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_compression_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_internal_recursion_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_error_document_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_location_header_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_v2_redirect_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_standalone_balancer_metadata_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_websocket_location_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_v2_response_header_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_proxy_alias_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_web_admin_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_static_cgi_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_static_php_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_static_binary_fallback_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_static_ssi_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_static_separator_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_static_nofollow_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_static_protected_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_derived_identity_rules(
            &effective, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_site_charset_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_encoded_slash_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_tls_security_rules(
            source, site.scope, &ids, selection,
        ));
        mapped.extend(proxy::mapped_ssi_rules(source, site.scope, &ids, selection));
        for id in mapped {
            if let Some(evaluation) = id
                .checked_sub(1)
                .and_then(|i| result.report.rules.get_mut(i))
            {
                evaluation.mapped_scopes.push(site.scope);
            }
        }
    }
    for (scope, proof) in &http_pool_proofs {
        for &rule_id in proof.rules.keys() {
            if let Some(evaluation) = rule_id
                .checked_sub(1)
                .and_then(|i| result.report.rules.get_mut(i))
                && !evaluation.mapped_scopes.contains(scope)
            {
                evaluation.mapped_scopes.push(*scope);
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
                        !r.retained_scopes.contains(scope)
                            && !r.inactive_scopes.contains(scope)
                            && !r.mapped_scopes.contains(scope)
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
    let mut proxy_mime = BTreeMap::new();
    let mut redirects = 0usize;
    let mut php_entries = 0usize;
    let mut php_application_entries = 0usize;
    let mut alias_entries = 0usize;
    let mut access_rules = 0usize;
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
                    .filter(|id| !protected_rules.contains(id))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let plan = match selection.mode {
            Mode::Native => proxy::plan(
                &effective,
                scope,
                &ids,
                selection,
                http_protocols,
                proxy::Proofs {
                    http_pool: http_pool_proofs.remove(&scope),
                    denial: denial_proofs.contains(&scope),
                    authorization: authorization_proofs.contains(&scope),
                    early_redirect: early_redirect_proofs.contains(&scope),
                    shadowed_proxy: shadowed_proxy_proofs.contains(&scope),
                    retired_packages: package_proofs.remove(&scope),
                },
            ),
            Mode::ApacheFallback
                if selection.web_admin_policy.is_some()
                    || selection.balancer_metadata_policy.is_some() =>
            {
                Err(vec![Issue {
                    code: "E_WEB_ADMIN_CONTRACT",
                    scope: Some(scope),
                    rule: None,
                    reason: "native operational web routes cannot be silently applied to an Apache-delegated site",
                }])
            }
            Mode::ApacheFallback if selection.client_ip_policy.is_some() => Err(vec![Issue {
                code: "E_REMOTEIP_CONTRACT",
                scope: Some(scope),
                rule: None,
                reason: "native client-IP policy cannot be silently applied to an Apache-delegated site",
            }]),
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
            Ok(mut plan) => {
                if let Err(problem) =
                    proxy::validate_admin_transport(&plan, deployment.limits.as_ref())
                {
                    result.report.issues.push(problem);
                    continue;
                }
                if deployment
                    .acme_http01
                    .as_ref()
                    .is_some_and(|p| p.scopes.contains(&scope))
                    && !proxy::acme_http01_eligible(&plan)
                {
                    result.problem("E_ACME_HTTP01_SCOPE", Some(scope), Some(scope), "HTTP-01 overlay requires one plaintext whole-root redirect without competing routes, application handlers or site authorization; source policy remains independently qualified");
                    continue;
                }
                if let Some(bytes) = default_site_body_bytes {
                    proxy::apply_default_body_limit(&mut plan, bytes);
                }
                if let Some(site) = result.report.sites.iter_mut().find(|s| s.scope == scope) {
                    site.native_handler_plan = site.mode == Some(Mode::Native);
                }
                alias_entries = alias_entries.saturating_add(plan.alias_count());
                if alias_entries > 256 {
                    result.problem(
                        "E_ALIAS_BUDGET",
                        None,
                        None,
                        "combined directory aliases exceed 256; reduce the selected site batch",
                    );
                    return result;
                }
                access_rules = access_rules.saturating_add(plan.access_rule_count());
                if access_rules > 16384 {
                    result.problem("E_ACCESS_FILE_BUDGET",None,None,"combined access-file rule bindings exceed 16384; reduce the selected site batch");
                    return result;
                }
                php_entries = php_entries.saturating_add(plan.php_count());
                php_application_entries =
                    php_application_entries.saturating_add(plan.php_application_count());
                if php_application_entries > 16384 {
                    result.problem("E_PHP_BUDGET", None, None, "combined approved PHP application entries exceed 16384; reduce the selected site batch");
                    return result;
                }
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
                mime_entries = mime_entries.saturating_add(plan.mime_entries(shared_static_mime));
                for (name, types) in plan.shared_mime_tables(shared_static_mime) {
                    if let Some(previous) = proxy_mime.get(&name) {
                        if previous != &types {
                            result.problem(
                                "E_PROXY_MIME_DATA",
                                None,
                                None,
                                "conflicting MIME table identity",
                            );
                            return result;
                        }
                    } else {
                        mime_entries = mime_entries.saturating_add(types.len());
                        proxy_mime.insert(name, types);
                    }
                    if proxy_mime.len() > 32 {
                        result.problem(
                            "E_PROXY_MIME_BUDGET",
                            None,
                            None,
                            "combined candidate exceeds 32 unique shared MIME tables",
                        );
                        return result;
                    }
                }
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
    // Ordered overlap is qualified only while every opted-in owner survives
    // planning. Emitting a successful literal site after dropping an earlier
    // wildcard would otherwise transfer that wildcard's namespace to it.
    if ordered_names
        .iter()
        .any(|scope| !plans.iter().any(|plan| plan.scope == *scope))
    {
        plans.retain(|plan| !ordered_names.contains(&plan.scope));
        for scope in &ordered_names {
            result.problem("E_NAME_COHORT",Some(*scope),None,"ordered-name selections qualify together; a failed owner cannot be omitted from the emitted routing namespace");
        }
    }
    if !plans.is_empty() {
        // Cross-site/default/listener/name selection must be resolved together.
        let cohort = plans[0].cohort.clone();
        let tls = plans[0].certificate.is_some();
        let mut cohorts_valid = true;
        if explicit_listeners {
            let mut cohorts = BTreeMap::new();
            for plan in &plans {
                let Some(name) = listener_bindings.get(&plan.scope) else {
                    cohorts_valid = false;
                    break;
                };
                let Some(target) = target_listeners.iter().find(|target| target.name == *name)
                else {
                    cohorts_valid = false;
                    break;
                };
                if target.https != plan.certificate.is_some()
                    || cohorts
                        .insert(name, &plan.cohort)
                        .is_some_and(|previous| previous != &plan.cohort)
                {
                    cohorts_valid = false;
                }
            }
        } else {
            cohorts_valid = !plans
                .iter()
                .any(|p| p.cohort != cohort || p.certificate.is_some() != tls);
            if let Some(address) = deployment.listener {
                target_listeners.push(config::Listener {
                    name: "migration".into(),
                    address,
                    https: tls,
                });
            }
        }
        if !cohorts_valid {
            result.problem(
                "E_LISTENER_COHORT",
                None,
                None,
                "each target listener must retain one resolved source address/port/TLS cohort and matching TLS policy",
            );
        } else {
            match proxy::emit(
                proxy::RuntimeTarget {
                    directory: &deployment.runtime_directory,
                    spool_directory: deployment.spool_directory.as_deref(),
                    frontend_workers: deployment.frontend_workers,
                    acme_http01: deployment.acme_http01.as_ref(),
                },
                &target_listeners,
                explicit_listeners.then_some(&listener_bindings),
                emission_limits.as_ref(),
                journal_logging,
                shared_static_mime,
                &plans,
            ) {
                Ok(candidate) => {
                    if schema_only {
                        result.report.policy_differences.push(
                            "--schema-only validated native configuration schema offline without local filesystem/TLS/socket preflight; run zubioctl check on the target host before activation",
                        );
                    }
                    match config::parse(Path::new("zubio.conf"), &candidate).and_then(|native| {
                        if schema_only {
                            Ok(())
                        } else {
                            native.preflight()
                        }
                    }) {
                        Ok(()) => {
                            result.report.candidate_sha256 = Some(hash(candidate.as_bytes()));
                            result.report.candidate_ready = true;
                            result.candidate = Some(candidate);
                            for (index, plan) in plans.iter().enumerate() {
                                result
                                    .report
                                    .access_rules
                                    .extend(plan.access_evaluations(index));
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
                                        if evaluation.code == "S_JOURNAL_LOGGING" {
                                            if evaluation.generated.is_empty() {
                                                evaluation.generated.push("logging.access".into());
                                            }
                                        } else if tls_lifecycle.as_ref().is_some_and(|p| {
                                            p.cache_rules.contains(&evaluation.rule)
                                        }) {
                                            if evaluation.generated.is_empty() {
                                                evaluation
                                                    .generated
                                                    .push("limits.tls_sessions".into());
                                            }
                                        } else {
                                            evaluation
                                                .generated
                                                .extend(plan.generated(index, evaluation.rule));
                                        }
                                    }
                                }
                            }
                        }
                        Err(diagnostics) => {
                            result.report.native_diagnostics = diagnostics;
                            result.problem("E_NATIVE_PREFLIGHT", None, None, "generated configuration failed schema or local preflight; no candidate file is emitted");
                        }
                    }
                }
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

pub fn compile_file_schema_only(source: Source, deployment: &Path) -> io::Result<Compilation> {
    Ok(compile_schema_only(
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
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
