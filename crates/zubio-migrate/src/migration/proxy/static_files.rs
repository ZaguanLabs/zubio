use super::{Issue, args, issue, name, parent_name, rule, scalar, value};
use crate::{
    config::{BasicAuth, MimeMode, RedirectAuthority, StaticRepresentation},
    discovery::{Report, Rule, SourceKind},
    migration::{BasicAuthDeployment, StaticDeployment},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Component, Path, PathBuf},
};

mod access_files;
mod aliases;
mod content;
mod directories;
mod disabled_cgi;
mod htaccess_rules;
mod protected_directories;
mod retired_php;
mod transport;
pub(super) use content::{
    authorization as inactive_authorization_rules, binary_fallback as binary_fallback_rules,
    inactive as inactive_content_rules,
};
pub(super) use directories::rewrite_enabled;
pub(super) use disabled_cgi::rules as cgi_rules;
pub(super) use htaccess_rules::{STATIC_HTACCESS_POLICY, is_php_htaccess_policy};
pub(super) use protected_directories::{
    guards as protected_directory_guards, rules as protected_directory_rules,
};
pub(super) use retired_php::rules as retired_php_rules;
pub(super) use transport::inactive_tls as inactive_upstream_tls_rules;

pub(super) const NOFOLLOW_V2: &str = "zubio_directory_tree_nofollow_v2";
pub(super) const NOFOLLOW_V3: &str = "zubio_directory_tree_nofollow_v3";
pub(super) const ALIAS_V2: &str = "zubio_alias_directories_v2";

pub(super) fn is_nofollow(policy: Option<&str>) -> bool {
    matches!(policy, Some(NOFOLLOW_V2 | NOFOLLOW_V3))
}

pub(super) fn retires_indexes_multiviews(policy: Option<&str>) -> bool {
    policy == Some(NOFOLLOW_V3)
}

pub(super) fn root_matches(
    source: &Report,
    source_root: &str,
    target_root: &Path,
    allow_resolved: bool,
) -> bool {
    if Path::new(source_root) == target_root {
        return true;
    }
    allow_resolved
        && source.access_inventory.as_ref().is_some_and(|inv| {
            inv.roots.iter().any(|r| {
                r.root == Path::new(source_root) && r.resolved_root.as_deref() == Some(target_root)
            })
        })
}

pub(super) struct Plan {
    pub policy_levels: Vec<Option<usize>>,
    pub root: PathBuf,
    pub source_root: PathBuf,
    pub index: Vec<String>,
    pub mime_types: BTreeMap<String, String>,
    pub representation: StaticRepresentation,
    pub basic_auth: Option<BasicAuth>,
    pub auth_rules: BTreeSet<usize>,
    pub cgi_rules: BTreeSet<usize>,
    pub protected_directory_rules: BTreeSet<usize>,
    pub binary_fallback_rules: BTreeSet<usize>,
    pub disabled_ssi_rules: BTreeSet<usize>,
    pub separator_rules: BTreeSet<usize>,
    pub access_files: Option<Box<access_files::Plan>>,
    pub aliases: Vec<Mount>,
    pub sealed_denied_prefixes: Vec<String>,
}

pub(super) struct Mount {
    pub path: String,
    pub exact: bool,
    pub file: Option<String>,
    pub files: Box<Plan>,
    pub rules: BTreeSet<usize>,
    pub response_headers: Vec<crate::config::ResponseHeader>,
    pub header_rules: BTreeSet<usize>,
}

pub(super) fn path(text: &str) -> bool {
    let p = Path::new(text);
    p.is_absolute()
        && !text
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'*' | b'?' | b'[' | b']'))
        && !text.split('/').any(|p| matches!(p, "." | ".."))
        && p.components()
            .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
}
fn extension(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn media(text: &str, apache: bool) -> bool {
    if text.len() > 1024
        || text.bytes().any(|b| b.is_ascii_control())
        || text.parse::<http::HeaderValue>().is_err()
    {
        return false;
    }
    let Ok(media) = text.parse::<mime_guess::mime::Mime>() else {
        return false;
    };
    let essence = media.essence_str().to_ascii_lowercase();
    !apache
        || !(essence.starts_with("application/x-httpd")
            || [
                "application/x-type-map",
                "text/x-server-parsed-html",
                "text/x-server-parsed-html3",
                "httpd/send-as-is",
                "httpd/unix-directory",
            ]
            .contains(&essence.as_str()))
}
pub(super) fn directory(source: &Report, r: &Rule) -> bool {
    r.block
        && name(source, r) == "directory"
        && args(source, r.id).len() == 1
        && path(&args(source, r.id)[0])
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
}
fn basic_context(source: &Report, directory: usize) -> bool {
    let mut fields = BTreeSet::new();
    for child in source
        .rules
        .iter()
        .filter(|rule| rule.parent == Some(directory))
    {
        let key = name(source, child);
        if !matches!(
            key.as_str(),
            "authtype" | "authname" | "authuserfile" | "authbasicprovider"
        ) {
            continue;
        }
        let values = args(source, child.id);
        if child.block || !fields.insert(key.clone()) || values.len() != 1 {
            return false;
        }
        let valid = match key.as_str() {
            "authtype" => values[0].eq_ignore_ascii_case("basic"),
            "authname" => !values[0].is_empty() && values[0].len() <= 128,
            "authuserfile" => path(&values[0]),
            "authbasicprovider" => values[0] == "file",
            _ => false,
        };
        if !valid {
            return false;
        }
    }
    ["authtype", "authname", "authuserfile"]
        .iter()
        .all(|key| fields.contains(*key))
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if super::markdown::supports(source, r) {
        return true;
    }
    let a = args(source, r.id);
    let n = name(source, r);
    let parent = parent_name(source, r);
    match source.source_kind {
        SourceKind::Apache => {
            if aliases::supports(source, r) {
                return true;
            }
            if directory(source, r) {
                return true;
            }
            let dir = r
                .parent
                .and_then(|id| rule(source, id))
                .is_some_and(|r| directory(source, r));
            let server = r.parent.is_none() || parent.as_deref() == Some("virtualhost");
            !r.block
                && match n.as_str() {
                    "documentroot" => server && a.len() == 1 && path(&a[0]),
                    "typesconfig" => {
                        r.parent.is_none() && a.len() == 1 && source.mime_data.contains_key(&r.id)
                    }
                    "options" => dir && a.len() == 1 && a[0].eq_ignore_ascii_case("none"),
                    "allowoverride" => {
                        dir && matches!(a,[v] if ["none","all","authconfig"].iter().any(|known|v.eq_ignore_ascii_case(known)))
                    }
                    "allowoverridelist" => {
                        dir && (matches!(a,[v] if v.eq_ignore_ascii_case("none"))
                            || !a.is_empty()
                                && a.iter().all(|v| {
                                    ["require", "authmerging"]
                                        .iter()
                                        .any(|known| v.eq_ignore_ascii_case(known))
                                }))
                    }
                    "accessfilename" => server && a.len() == 1 && access_files::filename(&a[0]),
                    "authmerging" => dir && a.len() == 1 && a[0].eq_ignore_ascii_case("off"),
                    "require" => {
                        dir && (matches!(a, [all, decision] if all == "all" && matches!(decision.as_str(), "granted" | "denied"))
                            || a == ["valid-user"]
                                && r.parent.is_some_and(|parent| basic_context(source, parent)))
                    }
                    "authtype" => dir && a.len() == 1 && a[0].eq_ignore_ascii_case("basic"),
                    "authname" => dir && a.len() == 1 && !a[0].is_empty() && a[0].len() <= 128,
                    "authuserfile" => dir && a.len() == 1 && path(&a[0]),
                    "authbasicprovider" => dir && a == ["file"],
                    "directoryindex" => (server || dir) && !a.is_empty() && a.len() <= 16,
                    "directoryslash" => {
                        (server || dir) && a.len() == 1 && a[0].eq_ignore_ascii_case("on")
                    }
                    "directoryindexredirect" | "acceptpathinfo" | "adddefaultcharset" => {
                        (server || dir) && a.len() == 1 && a[0].eq_ignore_ascii_case("off")
                    }
                    "fileetag" => {
                        (server || dir)
                            && (a.len() == 1 && a[0].eq_ignore_ascii_case("none")
                                || a.len() == 2
                                    && a.iter().any(|v| v.eq_ignore_ascii_case("mtime"))
                                    && a.iter().any(|v| v.eq_ignore_ascii_case("size")))
                    }
                    "addtype" => {
                        (server || dir)
                            && a.len() >= 2
                            && media(&a[0], true)
                            && a[1..].iter().all(|e| extension(e.trim_start_matches('.')))
                    }
                    "forcetype" => {
                        (server || dir)
                            && a.len() == 1
                            && (a[0].eq_ignore_ascii_case("none") || media(&a[0], true))
                    }
                    "usecanonicalname" => {
                        (server || dir)
                            && a.len() == 1
                            && matches!(a[0].to_ascii_lowercase().as_str(), "on" | "off")
                    }
                    "usecanonicalphysicalport" => {
                        (server || dir) && a.len() == 1 && a[0].eq_ignore_ascii_case("off")
                    }
                    _ => false,
                }
        }
        SourceKind::Nginx => {
            let scope = matches!(parent.as_deref(), Some("http" | "server" | "location"));
            if r.block {
                return n == "types" && scope && a.is_empty();
            }
            if parent.as_deref() == Some("types") {
                return media(&name(source, r), false)
                    && !a.is_empty()
                    && a.iter().all(|e| extension(e));
            }
            scope
                && match n.as_str() {
                    "root" => a.len() == 1 && path(&a[0]),
                    "index" => !a.is_empty() && a.len() <= 16,
                    "default_type" => a.len() == 1 && media(&a[0], false),
                    "disable_symlinks" => a == ["on"],
                    "server_name_in_redirect" | "absolute_redirect" => a == ["on"],
                    "port_in_redirect" => a == ["off"],
                    "autoindex" | "charset" | "expires" => a == ["off"],
                    "etag" => matches!(a,[v] if matches!(v.as_str(),"on" | "off")),
                    _ => false,
                }
        }
    }
}

fn authentication(
    source: &Report,
    scope: usize,
    ids: &[usize],
    directory: usize,
    contract: Option<BasicAuthDeployment>,
) -> Result<(Option<BasicAuth>, BTreeSet<usize>), Issue> {
    let fail = || {
        issue(
            scope,
            Some(directory),
            "E_AUTH_CONTRACT",
            "require explicit document-root Basic/file/valid-user authentication and an approved source/target bcrypt user-file mapping",
        )
    };
    let required = scalar(source, scope, ids, "require", &[Some(directory)])?;
    let valid_user = required.is_some_and(|rule| args(source, rule.id) == ["valid-user"]);
    let declarations: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|rule| {
            matches!(
                name(source, rule).as_str(),
                "authtype" | "authname" | "authuserfile" | "authbasicprovider"
            )
        })
        .collect();
    if !valid_user {
        if contract.is_some() || !declarations.is_empty() {
            return Err(fail());
        }
        return Ok((None, BTreeSet::new()));
    }
    let contract = contract.ok_or_else(fail)?;
    if contract.parameter_policy != "zubio_basic_auth_bcrypt_v1"
        || !contract.source_user_file.to_str().is_some_and(path)
        || !contract.user_file.to_str().is_some_and(path)
        || declarations
            .iter()
            .any(|rule| rule.parent != Some(directory))
    {
        return Err(fail());
    }
    let mut mapped = BTreeSet::new();
    if let Some(required) = required {
        mapped.insert(required.id);
    }
    let mut policy = BTreeMap::new();
    for key in ["authtype", "authname", "authuserfile", "authbasicprovider"] {
        if let Some(rule) = scalar(source, scope, ids, key, &[Some(directory)])? {
            let [value] = args(source, rule.id) else {
                return Err(fail());
            };
            mapped.insert(rule.id);
            policy.insert(key, value.as_str());
        }
    }
    if !policy
        .get("authtype")
        .is_some_and(|value| value.eq_ignore_ascii_case("basic"))
        || policy.get("authuserfile").map(Path::new) != Some(contract.source_user_file.as_path())
        || policy
            .get("authbasicprovider")
            .is_some_and(|provider| *provider != "file")
    {
        return Err(fail());
    }
    let realm = policy.get("authname").ok_or_else(fail)?.to_string();
    Ok((
        Some(BasicAuth {
            realm,
            user_file: contract.user_file,
        }),
        mapped,
    ))
}

pub(super) fn present(source: &Report, ids: &[usize]) -> bool {
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .any(|r| supports(source, r))
}

/// A proven root proxy wins translation before literal filesystem aliases and
/// never supplies a local directory for mod_dir's index lookup. Target type and
/// contents are immaterial here; do not probe them or infer a static mount.
pub(super) fn inactive_proxy_translation(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            if source.source_kind != SourceKind::Apache
                || r.block
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
            {
                return false;
            }
            let values = args(source, r.id);
            match name(source, r).as_str() {
                "alias" => matches!(values, [url, target]
                    if crate::config::valid_redirect_prefix(url)
                        && target.len() <= 8192 && path(target)),
                "directoryindex" => {
                    !values.is_empty()
                        && values.len() <= 16
                        && values.iter().all(|v| {
                            !v.is_empty()
                                && v.len() <= 255
                                && !v.starts_with('.')
                                && !v.bytes().any(|b| {
                                    b.is_ascii_control()
                                        || matches!(b, b'/' | b'\\' | b'%' | b'?' | b'#')
                                })
                        })
                }
                _ => false,
            }
        })
        .map(|r| r.id)
        .collect()
}

/// Only known declarations in a literal filesystem context qualify. Other
/// children keep their own findings even when their parent qualifies here.
pub(super) fn inactive_for_root_proxy(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED"))
        .filter(|r| {
            if directory(source, r) {
                return true;
            }
            if !r.block && name(source, r) == "documentroot" && supports(source, r) {
                return true;
            }
            if super::markdown::supports(source, r)
                && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
            {
                return true;
            }
            if r.block
                || !r
                    .parent
                    .and_then(|id| rule(source, id))
                    .is_some_and(|parent| {
                        matches!(parent.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                            && directory(source, parent)
                    })
            {
                return false;
            }
            if supports(source, r) || super::response_headers::supports(source, r) {
                return true;
            }
            if name(source, r) == "adddefaultcharset"
                && matches!(args(source,r.id),[label] if crate::config::valid_charset(label))
            {
                // A qualified full-root proxy bypasses this literal directory
                // walk. Server/vhost charset still affects proxied responses.
                return true;
            }
            let values = args(source, r.id);
            match name(source, r).as_str() {
                "allowoverride" => values.len() == 1 && values[0].eq_ignore_ascii_case("all"),
                "options" => inactive_options(values),
                _ => false,
            }
        })
        .map(|r| r.id)
        .collect()
}

/// An early literal Redirect also precedes MIME/index processing, unlike a
/// proxied response whose source server MIME/charset semantics need mapping.
pub(super) fn inactive_for_root_redirect(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    let mut inactive = inactive_for_root_proxy(source, ids);
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        {
            continue;
        }
        let charset = name(source, r) == "adddefaultcharset"
            && matches!(args(source,r.id),[value] if ["on","utf-8","utf8"].iter().any(|known|value.eq_ignore_ascii_case(known)));
        if supports(source, r) || charset {
            inactive.insert(r.id);
        }
    }
    inactive
}

fn inactive_options(values: &[String]) -> bool {
    if values.len() == 1 && values[0].eq_ignore_ascii_case("all") {
        return true;
    }
    let Some(first) = values.first() else {
        return false;
    };
    let relative = first.starts_with(['+', '-']);
    values.iter().all(|value| {
        value.starts_with(['+', '-']) == relative
            && matches!(
                value
                    .strip_prefix(['+', '-'])
                    .unwrap_or(value)
                    .to_ascii_lowercase()
                    .as_str(),
                "execcgi"
                    | "followsymlinks"
                    | "includes"
                    | "includesnoexec"
                    | "indexes"
                    | "multiviews"
                    | "symlinksifownermatch"
            )
    })
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
    deployment: StaticDeployment,
) -> Result<(Plan, BTreeSet<usize>), Issue> {
    if is_nofollow(deployment.directory_policy.as_deref())
        && (deployment.alias_policy.is_some() || !deployment.aliases.is_empty())
        && deployment.alias_policy.as_deref() != Some(ALIAS_V2)
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_DIRECTORY_CONTRACT",
            "the no-follow directory tree subset requires one static document root without aliases",
        ));
    }
    let protected_directory_rules = protected_directories::rules(source, scope, ids, &deployment)?;
    let protected_content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !protected_directory_rules.contains(id))
        .collect();
    let ids = protected_content.as_slice();
    let php_rules = retired_php::rules(source, scope, ids, &deployment)?;
    let php_content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !php_rules.contains(id))
        .collect();
    let ids = php_content.as_slice();
    let cgi_rules = disabled_cgi::rules(source, scope, ids, &deployment)?;
    let content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !cgi_rules.contains(id))
        .collect();
    let result = plan_without_cgi(source, scope, &content, levels, deployment)?;
    let (mut plan, mut mapped) = result;
    if !cgi_rules.is_empty() {
        plan.representation.deny_cgi_sources = true;
    }
    mapped.extend(&cgi_rules);
    mapped.extend(&php_rules);
    mapped.extend(&protected_directory_rules);
    plan.protected_directory_rules = protected_directory_rules;
    plan.cgi_rules = cgi_rules;
    Ok((plan, mapped))
}

fn plan_without_cgi(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
    deployment: StaticDeployment,
) -> Result<(Plan, BTreeSet<usize>), Issue> {
    if deployment.alias_policy.is_some() || !deployment.aliases.is_empty() {
        aliases::plan(source, scope, ids, levels, deployment)
    } else {
        if ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| name(source, r) == "alias")
        {
            return Err(issue(
                scope,
                Some(scope),
                "E_ALIAS_CONTRACT",
                "source Alias declarations require the complete explicit directory-alias contract",
            ));
        }
        plan_root(source, scope, ids, levels, deployment, None)
    }
}

fn plan_root(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
    deployment: StaticDeployment,
    source_override: Option<&Path>,
) -> Result<(Plan, BTreeSet<usize>), Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let binary_fallback_rules = content::binary_fallback(source, scope, ids, &deployment)?;
    let disabled_ssi_rules = content::ssi(source, scope, ids, &deployment)?;
    let separator_rules = transport::separators(source, scope, ids, &deployment)?;
    if deployment.upstream_tls_policy.is_some()
        && (deployment.upstream_tls_policy.as_deref()
            != Some("zubio_unused_static_upstream_tls_v1")
            || !content::single_root(source, &deployment))
    {
        return Err(fail(
            "E_STATIC_UPSTREAM_TLS_CONTRACT",
            "require Apache-only zubio_unused_static_upstream_tls_v1 on one completely qualified unchanged no-follow static root; no upstream transport or verification is enabled",
        ));
    }
    if deployment.authorization_policy.is_some()
        && (source.source_kind != SourceKind::Apache
            || deployment.authorization_policy.as_deref()
                != Some("zubio_static_authorization_capture_v1")
            || deployment.inactive_content_policy.as_deref()
                != Some("zubio_disabled_static_content_v1")
            || !is_nofollow(deployment.directory_policy.as_deref())
            || ((deployment.alias_policy.is_some() || !deployment.aliases.is_empty())
                && deployment.alias_policy.as_deref() != Some(ALIAS_V2)))
    {
        return Err(fail(
            "E_STATIC_AUTHORIZATION_CONTRACT",
            "require Apache-only zubio_static_authorization_capture_v1 on one complete unchanged no-follow static tree with zubio_disabled_static_content_v1; unknown contracts and mixed handlers cannot qualify",
        ));
    }
    let request_host = deployment.representation_policy == "zubio_static_request_host_v1";
    if deployment.mime_extension_policy.is_some()
        && (source.source_kind != SourceKind::Apache
            || deployment.mime_extension_policy.as_deref()
                != Some("zubio_literal_mime_extensions_v1"))
    {
        return Err(fail(
            "E_STATIC_MIME_TOKEN_CONTRACT",
            "captured literal MIME extensions require Apache-only zubio_literal_mime_extensions_v1; unknown policies and source kinds are not inferred",
        ));
    }
    if !matches!(
        deployment.representation_policy.as_str(),
        "zubio_static_v1" | "zubio_static_request_host_v1"
    ) || !deployment.root.is_absolute()
        || request_host && source.source_kind != SourceKind::Apache
    {
        return Err(fail(
            "E_STATIC_CONTRACT",
            "static files require an explicit absolute target root and zubio_static_v1 or Apache-only zubio_static_request_host_v1 representation policy",
        ));
    }
    if deployment
        .root
        .canonicalize()
        .is_ok_and(|actual| actual != deployment.root)
    {
        return Err(fail(
            "E_STATIC_SYMLINKS",
            "mapped target roots must not contain symlinked components under the no-follow source policy",
        ));
    }
    let source_root = source_override
        .and_then(Path::to_str)
        .or(value(
            source,
            scalar(
                source,
                scope,
                ids,
                if source.source_kind == SourceKind::Apache {
                    "documentroot"
                } else {
                    "root"
                },
                levels,
            )?,
        ))
        .filter(|p| path(p))
        .ok_or_else(|| {
            fail(
                "E_STATIC_ROOT",
                "require one effective literal source document root",
            )
        })?;
    if is_nofollow(deployment.directory_policy.as_deref())
        && !root_matches(
            source,
            source_root,
            &deployment.root,
            retires_indexes_multiviews(deployment.directory_policy.as_deref()),
        )
    {
        return Err(fail(
            "E_DIRECTORY_ROOT",
            "the no-follow tree contract requires identical source and target document roots; relocation needs independent proof",
        ));
    }
    let mut policy_levels = levels.to_vec();
    let mut basic_auth = None;
    let mut auth_rules = BTreeSet::new();
    let mut access_files = None;
    if deployment.access_policy.is_some()
        && (source.source_kind != SourceKind::Apache
            || !matches!(
                deployment.access_policy.as_deref(),
                Some(
                    "zubio_access_restrictive_v1"
                        | "zubio_php_root_metadata_v1"
                        | htaccess_rules::STATIC_HTACCESS_POLICY
                        | htaccess_rules::PHP_LARAVEL_POLICY
                        | htaccess_rules::PHP_NEXTCLOUD_POLICY
                        | htaccess_rules::PHP_ZREP_POLICY
                )
            )
            || deployment.access_policy.as_deref() == Some("zubio_php_root_metadata_v1")
                && deployment.approved_php_indexes.is_empty()
            || deployment.basic_auth.is_some())
    {
        return Err(fail(
            "E_ACCESS_FILE_CONTRACT",
            "access files require the Apache-only restrictive authorization contract without Basic authentication",
        ));
    }
    if source.source_kind != SourceKind::Apache && deployment.basic_auth.is_some() {
        return Err(fail(
            "E_AUTH_CONTRACT",
            "this authentication contract requires an Apache document-root directory",
        ));
    }
    if deployment.directory_policy.is_some()
        && (source.source_kind != SourceKind::Apache
            || !matches!(
                deployment.directory_policy.as_deref(),
                Some("zubio_directory_tree_v1" | NOFOLLOW_V2 | NOFOLLOW_V3)
            ))
    {
        return Err(fail(
            "E_DIRECTORY_CONTRACT",
            "directory inheritance requires the explicit Apache-only literal tree policy",
        ));
    }
    let mut descendant_rules = BTreeSet::new();
    if source.source_kind == SourceKind::Apache && deployment.directory_policy.is_some() {
        let resolved_target =
            (Path::new(source_root) != deployment.root).then_some(deployment.root.as_path());
        let tree = directories::plan(
            source,
            scope,
            ids,
            Path::new(source_root),
            resolved_target,
            deployment.access_policy.is_some(),
            is_nofollow(deployment.directory_policy.as_deref()),
            retires_indexes_multiviews(deployment.directory_policy.as_deref()),
            deployment.markdown_policy.as_deref() == Some("zubio_commonmark_v1"),
        )?;
        descendant_rules = tree.descendant_rules;
        (basic_auth, auth_rules) = authentication(
            source,
            scope,
            ids,
            tree.authorization,
            deployment.basic_auth,
        )?;
        policy_levels.extend(tree.levels.iter().copied());
        if deployment.access_policy.is_some() {
            access_files = Some(Box::new(match deployment.access_policy.as_deref() {
                Some(htaccess_rules::STATIC_HTACCESS_POLICY) => htaccess_rules::compile_static(
                    source,
                    scope,
                    ids,
                    Path::new(source_root),
                    &deployment.root,
                    &tree.levels,
                )?,
                Some(htaccess_rules::PHP_LARAVEL_POLICY) => htaccess_rules::compile_php_laravel(
                    source,
                    scope,
                    ids,
                    Path::new(source_root),
                    &tree.levels,
                )?,
                Some(htaccess_rules::PHP_NEXTCLOUD_POLICY) => {
                    htaccess_rules::compile_php_nextcloud(
                        source,
                        scope,
                        ids,
                        Path::new(source_root),
                        &tree.levels,
                    )?
                }
                Some(htaccess_rules::PHP_ZREP_POLICY) => htaccess_rules::compile_php_zrep(
                    source,
                    scope,
                    ids,
                    Path::new(source_root),
                    &tree.levels,
                )?,
                _ => access_files::plan(
                    source,
                    scope,
                    ids,
                    Path::new(source_root),
                    &tree.levels,
                    is_nofollow(deployment.directory_policy.as_deref()),
                    (deployment.access_policy.as_deref() == Some("zubio_php_root_metadata_v1"))
                        .then_some(&deployment.approved_php_indexes),
                )?,
            }));
        }
    } else if source.source_kind == SourceKind::Apache {
        let directories: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.block && name(source, r) == "directory")
            .collect();
        let global: Vec<_> = directories
            .iter()
            .copied()
            .filter(|r| r.parent.is_none() && args(source, r.id) == ["/"])
            .collect();
        let local: Vec<_> = directories
            .iter()
            .copied()
            .filter(|r| {
                r.parent == Some(scope)
                    && args(source, r.id).len() == 1
                    && Path::new(&args(source, r.id)[0]) == Path::new(source_root)
            })
            .collect();
        if directories.len() != 2 || global.len() != 1 || local.len() != 1 {
            return Err(fail(
                "E_STATIC_DIRECTORY",
                "require one global Directory / and one site-local Directory matching DocumentRoot; other directory contexts remain unresolved",
            ));
        }
        for (r, decision) in [(global[0], "denied"), (local[0], "granted")] {
            for (key, expected) in [
                ("allowoverride", "none"),
                ("allowoverridelist", "none"),
                ("options", "none"),
            ] {
                if r.id == local[0].id && deployment.access_policy.is_some() && key != "options" {
                    continue;
                }
                if value(source, scalar(source, scope, ids, key, &[Some(r.id)])?)
                    .is_none_or(|v| !v.eq_ignore_ascii_case(expected))
                {
                    return Err(fail(
                        "E_STATIC_OVERRIDES",
                        "both Directory scopes require explicit AllowOverride None, AllowOverrideList None and Options None; no live htaccess or symlink policy is inferred",
                    ));
                }
            }
            let required = scalar(source, scope, ids, "require", &[Some(r.id)])?;
            if required.is_none_or(|r| {
                args(source, r.id) != ["all", decision]
                    && !(r.parent == Some(local[0].id) && args(source, r.id) == ["valid-user"])
            }) {
                return Err(fail(
                    "E_STATIC_AUTH",
                    "global Directory / must deny all; the document-root Directory must grant all with AuthMerging Off",
                ));
            }
        }
        if value(
            source,
            scalar(source, scope, ids, "authmerging", &[Some(local[0].id)])?,
        )
        .is_none_or(|v| !v.eq_ignore_ascii_case("off"))
        {
            return Err(fail(
                "E_STATIC_AUTH",
                "document-root Directory requires explicit AuthMerging Off",
            ));
        }
        (basic_auth, auth_rules) =
            authentication(source, scope, ids, local[0].id, deployment.basic_auth)?;
        policy_levels.extend([Some(global[0].id), Some(local[0].id)]);
        if deployment.access_policy.is_some() {
            access_files = Some(Box::new(access_files::plan(
                source,
                scope,
                ids,
                Path::new(source_root),
                &[Some(local[0].id)],
                false,
                (deployment.access_policy.as_deref() == Some("zubio_php_root_metadata_v1"))
                    .then_some(&deployment.approved_php_indexes),
            )?));
        }
    } else if value(
        source,
        scalar(source, scope, ids, "disable_symlinks", levels)?,
    ) != Some("on")
    {
        return Err(fail(
            "E_STATIC_SYMLINKS",
            "require effective disable_symlinks on without skipped components",
        ));
    }
    let mut redirect_authority = RedirectAuthority::Configured;
    if request_host {
        let canonical = value(
            source,
            scalar(source, scope, ids, "usecanonicalname", &policy_levels)?,
        );
        redirect_authority = match canonical.map(str::to_ascii_lowercase).as_deref() {
            None | Some("off") => RedirectAuthority::ValidatedName,
            Some("on") => RedirectAuthority::Configured,
            _ => {
                return Err(fail(
                    "E_STATIC_REDIRECT",
                    "canonical DNS/unknown redirect policy is unsupported",
                ));
            }
        };
        if value(
            source,
            scalar(
                source,
                scope,
                ids,
                "usecanonicalphysicalport",
                &policy_levels,
            )?,
        )
        .is_some_and(|v| !v.eq_ignore_ascii_case("off"))
        {
            return Err(fail(
                "E_STATIC_REDIRECT",
                "physical-port directory redirects are unsupported",
            ));
        }
    }
    let canonical: &[(&str, &str)] = if request_host {
        &[]
    } else if source.source_kind == SourceKind::Apache {
        &[
            ("usecanonicalname", "on"),
            ("usecanonicalphysicalport", "off"),
        ]
    } else {
        &[
            ("server_name_in_redirect", "on"),
            ("port_in_redirect", "off"),
            ("absolute_redirect", "on"),
        ]
    };
    for (key, expected) in canonical {
        if value(source, scalar(source, scope, ids, key, &policy_levels)?)
            .is_none_or(|v| !v.eq_ignore_ascii_case(expected))
        {
            return Err(fail(
                "E_STATIC_REDIRECT",
                "require explicit canonical-host directory redirects with protocol-default public port",
            ));
        }
    }
    let mut mapped = BTreeSet::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)).filter(|r| {
        supports(source, r)
            || is_nofollow(deployment.directory_policy.as_deref())
                && directories::supports_options(source, r)
            || retires_indexes_multiviews(deployment.directory_policy.as_deref())
                && !r.block
                && name(source, r) == "dav"
                && matches!(args(source, r.id), [v] if v.eq_ignore_ascii_case("off"))
            || deployment.access_policy.as_deref() == Some(htaccess_rules::PHP_LARAVEL_POLICY)
                && !r.block
                && name(source, r) == "allowoverride"
                && matches!(args(source, r.id), [a, b]
                    if a.eq_ignore_ascii_case("fileinfo")
                        && b.eq_ignore_ascii_case("options=indexes,multiviews"))
    }) {
        mapped.insert(r.id);
    }
    if mapped.len() > 4096 {
        return Err(fail(
            "E_STATIC_BUDGET",
            "static policy rule budget exceeded",
        ));
    }
    let index_key = if source.source_kind == SourceKind::Apache {
        "directoryindex"
    } else {
        "index"
    };
    let mut index = vec!["index.html".to_owned()];
    for level in &policy_levels {
        let local: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == *level && name(source, r) == index_key)
            .collect();
        if !local.is_empty() {
            index.clear();
            for r in local {
                let a = args(source, r.id);
                if source.source_kind == SourceKind::Apache
                    && a.len() == 1
                    && a[0].eq_ignore_ascii_case("disabled")
                {
                    index.clear();
                } else {
                    index.extend_from_slice(a);
                }
                if index.len() > 16 {
                    return Err(fail(
                        "E_STATIC_INDEX",
                        "effective index list exceeds 16 entries",
                    ));
                }
            }
        }
    }
    if let Some(captured_index) = access_files.as_ref().and_then(|p| p.index.as_ref()) {
        index = captured_index.clone();
    }
    let retire_php = matches!(
        deployment.php_policy.as_deref(),
        Some("zubio_retired_static_php_v1" | "zubio_retired_static_php_v2")
    );
    let retire_phtml = deployment.php_policy.as_deref() == Some("zubio_retired_static_php_v2");
    if index.iter().any(|i| {
        i.starts_with('.')
            || i.contains(['/', '\\', '%', '?', '#'])
            || i.is_empty()
            || crate::routing::script_source(i)
                && !(retire_php && retired_php::index(i, retire_phtml))
                && !deployment.approved_php_indexes.contains(i)
    }) {
        return Err(fail(
            "E_STATIC_INDEX",
            "indexes must be literal unprotected plain filenames; no script/front-controller or internal redirect is inferred",
        ));
    }
    if retire_php {
        index.retain(|i| !retired_php::index(i, retire_phtml));
    }
    let mut mime_types = BTreeMap::new();
    let mut representation = StaticRepresentation {
        mime_mode: if source.source_kind == SourceKind::Apache {
            MimeMode::ApacheExtensions
        } else {
            MimeMode::LastExtension
        },
        directory_redirect_status: 301,
        directory_redirect_authority: redirect_authority,
        cache_control: false,
        ..StaticRepresentation::default()
    };
    representation.markdown_html = super::markdown::plan(
        source,
        scope,
        ids,
        &policy_levels,
        Path::new(source_root),
        deployment.markdown_policy.as_deref(),
    )?;
    if source.source_kind == SourceKind::Apache {
        mime_types = parse_types_config(
            source,
            scope,
            ids,
            deployment.mime_extension_policy.as_deref() == Some("zubio_literal_mime_extensions_v1"),
        )?;
        for level in &policy_levels {
            for r in ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| r.parent == *level && name(source, r) == "addtype")
            {
                if !supports(source, r) {
                    return Err(fail(
                        "E_MIME_DATA",
                        "AddType requires a supported literal media type and bounded extension list",
                    ));
                }
                let a = args(source, r.id);
                for ext in &a[1..] {
                    mime_types.insert(
                        ext.trim_start_matches('.').to_ascii_lowercase(),
                        a[0].to_ascii_lowercase(),
                    );
                }
            }
        }
        if let Some(extra) = access_files.as_ref().map(|p| &p.extra_mime_types) {
            for (ext, kind) in extra {
                mime_types.insert(ext.clone(), kind.clone());
            }
        }
        if let Some(kind) = value(
            source,
            scalar(source, scope, ids, "forcetype", &policy_levels)?,
        ) && !kind.eq_ignore_ascii_case("none")
        {
            mime_types.clear();
            representation.default_type = kind.to_owned();
        }
        representation.etag = value(
            source,
            scalar(source, scope, ids, "fileetag", &policy_levels)?,
        )
        .is_none_or(|v| !v.eq_ignore_ascii_case("none"));
        for key in [
            "directoryslash",
            "directoryindexredirect",
            "acceptpathinfo",
            "adddefaultcharset",
        ] {
            let _ = scalar(source, scope, ids, key, &policy_levels)?;
        }
    } else {
        let types=scalar(source,scope,ids,"types",levels)?.ok_or_else(||fail("E_MIME_SOURCE", "require an explicit effective types block, including an empty block for no mappings"))?;
        for r in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == Some(types.id))
        {
            if r.code == "I_INCLUDE" {
                continue;
            }
            if !supports(source, r) {
                return Err(fail(
                    "E_MIME_DATA",
                    "types block contains unsupported MIME declarations",
                ));
            }
            for ext in args(source, r.id) {
                if mime_types
                    .insert(ext.to_ascii_lowercase(), name(source, r))
                    .is_some()
                {
                    return Err(fail(
                        "E_MIME_DATA",
                        "duplicate extensions in one nginx types table leave source validity unresolved",
                    ));
                }
            }
        }
        representation.default_type =
            value(source, scalar(source, scope, ids, "default_type", levels)?)
                .unwrap_or("text/plain")
                .to_owned();
        representation.etag =
            value(source, scalar(source, scope, ids, "etag", levels)?) != Some("off");
        for key in ["autoindex", "charset", "expires"] {
            let _ = scalar(source, scope, ids, key, levels)?;
        }
    }
    if mime_types.len() > 4096 {
        return Err(fail("E_MIME_BUDGET", "MIME table exceeds 4096 extensions"));
    }
    if deployment.inactive_content_policy.is_some()
        && (source.source_kind != SourceKind::Apache
            || deployment.inactive_content_policy.as_deref()
                != Some("zubio_disabled_static_content_v1")
            || !is_nofollow(deployment.directory_policy.as_deref())
            || ((deployment.alias_policy.is_some() || !deployment.aliases.is_empty())
                && deployment.alias_policy.as_deref() != Some(ALIAS_V2)))
    {
        return Err(fail(
            "E_STATIC_INACTIVE_CONTENT_CONTRACT",
            "unknown or unsupported static content inactivity policy; require explicit Apache-only zubio_disabled_static_content_v1 on one no-follow static root without aliases",
        ));
    }
    mapped.extend(&binary_fallback_rules);
    mapped.extend(&disabled_ssi_rules);
    mapped.extend(&separator_rules);
    mapped.extend(&descendant_rules);
    Ok((
        Plan {
            policy_levels,
            root: deployment.root,
            source_root: source_root.into(),
            index,
            mime_types,
            representation,
            basic_auth,
            auth_rules,
            cgi_rules: BTreeSet::new(),
            protected_directory_rules: BTreeSet::new(),
            binary_fallback_rules,
            disabled_ssi_rules,
            separator_rules,
            access_files,
            aliases: vec![],
            sealed_denied_prefixes: vec![],
        },
        mapped,
    ))
}

pub(super) fn inactive_for_tree(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &super::super::Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return BTreeSet::new();
    }
    let Some(files) = selection.files.as_ref() else {
        return BTreeSet::new();
    };
    inactive_for_root(source, scope, ids, files)
}

pub(super) fn inactive_for_root(
    source: &Report,
    scope: usize,
    ids: &[usize],
    files: &StaticDeployment,
) -> BTreeSet<usize> {
    if files
        .directory_policy
        .as_deref()
        .is_some_and(|p| is_nofollow(Some(p)))
    {
        let root = scalar(source, scope, ids, "documentroot", &[None, Some(scope)])
            .ok()
            .flatten();
        let alias_v2 = files.alias_policy.as_deref() == Some(ALIAS_V2);
        if ((files.alias_policy.is_some() || !files.aliases.is_empty()) && !alias_v2)
            || value(source, root).is_none_or(|p| {
                !path(p)
                    || !root_matches(
                        source,
                        p,
                        &files.root,
                        retires_indexes_multiviews(files.directory_policy.as_deref()),
                    )
            })
        {
            return BTreeSet::new();
        }
    }
    if !matches!(
        files.directory_policy.as_deref(),
        Some("zubio_directory_tree_v1" | NOFOLLOW_V2 | NOFOLLOW_V3)
    ) {
        return BTreeSet::new();
    }
    let Ok(php) = retired_php::rules(source, scope, ids, files) else {
        return BTreeSet::new();
    };
    let alias_v2 = files.alias_policy.as_deref() == Some(ALIAS_V2);
    let content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| {
            !php.contains(id)
                && (!alias_v2
                    || !rule(source, *id).is_some_and(|r| {
                        matches!(
                            name(source, r).as_str(),
                            "alias"
                                | "aliasmatch"
                                | "proxypass"
                                | "proxypassreverse"
                                | "redirect"
                                | "redirectmatch"
                                | "redirectpermanent"
                                | "redirecttemp"
                                | "errordocument"
                        )
                    }))
        })
        .collect();
    let mut inactive = if is_nofollow(files.directory_policy.as_deref()) {
        directories::inactive_nofollow(
            source,
            scope,
            &content,
            files.markdown_policy.as_deref() == Some("zubio_commonmark_v1"),
        )
    } else {
        directories::inactive(
            source,
            scope,
            &content,
            files.markdown_policy.as_deref() == Some("zubio_commonmark_v1"),
        )
    };
    if alias_v2 {
        // Never mark alias target directories (or their parent deny dirs or resolved root) as inactive!
        let mut protected_dirs = BTreeSet::new();
        for r in ids.iter().filter_map(|id| rule(source, *id)) {
            if directory(source, r) {
                let p = Path::new(&args(source, r.id)[0]);
                if files.root.starts_with(p)
                    || p.starts_with(&files.root)
                    || files
                        .aliases
                        .iter()
                        .any(|a| a.root.starts_with(p) || p.starts_with(&a.root))
                {
                    protected_dirs.insert(r.id);
                }
            }
        }
        inactive.retain(|id| {
            !protected_dirs.contains(id)
                && !rule(source, *id)
                    .and_then(|r| r.parent)
                    .is_some_and(|p| protected_dirs.contains(&p))
        });
    }
    inactive
}

pub(super) fn url_local_namespace(
    source: &Report,
    scope: usize,
    ids: &[usize],
    files: &StaticDeployment,
) -> bool {
    let alias_v2 = files.alias_policy.as_deref() == Some(ALIAS_V2);
    if source.source_kind != SourceKind::Apache
        || !is_nofollow(files.directory_policy.as_deref())
        || ((files.alias_policy.is_some() || !files.aliases.is_empty()) && !alias_v2)
    {
        return false;
    }
    let Ok(root) = scalar(source, scope, ids, "documentroot", &[None, Some(scope)]) else {
        return false;
    };
    if value(source, root).is_none_or(|p| {
        !path(p)
            || !root_matches(
                source,
                p,
                &files.root,
                retires_indexes_multiviews(files.directory_policy.as_deref()),
            )
    }) {
        return false;
    }
    let Ok(php) = retired_php::rules(source, scope, ids, files) else {
        return false;
    };
    let content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| {
            !php.contains(id)
                && (!alias_v2
                    || !rule(source, *id).is_some_and(|r| {
                        matches!(
                            name(source, r).as_str(),
                            "alias"
                                | "aliasmatch"
                                | "proxypass"
                                | "proxypassreverse"
                                | "redirect"
                                | "redirectmatch"
                                | "redirectpermanent"
                                | "redirecttemp"
                                | "errordocument"
                        )
                    }))
        })
        .collect();
    directories::namespace(
        source,
        &content,
        files.markdown_policy.as_deref() == Some("zubio_commonmark_v1"),
    )
}

pub(super) fn mapped_nofollow_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    files: &StaticDeployment,
) -> BTreeSet<usize> {
    let alias_v2 = files.alias_policy.as_deref() == Some(ALIAS_V2);
    if source.source_kind != SourceKind::Apache
        || !is_nofollow(files.directory_policy.as_deref())
        || ((files.alias_policy.is_some() || !files.aliases.is_empty()) && !alias_v2)
    {
        return BTreeSet::new();
    }
    let Ok(root) = scalar(source, scope, ids, "documentroot", &[None, Some(scope)]) else {
        return BTreeSet::new();
    };
    let Some(root) = value(source, root).filter(|p| {
        path(p)
            && root_matches(
                source,
                p,
                &files.root,
                retires_indexes_multiviews(files.directory_policy.as_deref()),
            )
    }) else {
        return BTreeSet::new();
    };
    let Ok(mut removed) = retired_php::rules(source, scope, ids, files) else {
        return BTreeSet::new();
    };
    let Ok(protected) = protected_directories::rules(source, scope, ids, files) else {
        return BTreeSet::new();
    };
    removed.extend(protected);
    let content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !removed.contains(id))
        .collect();
    if alias_v2 {
        let filtered: Vec<_> = content
            .iter()
            .copied()
            .filter(|id| {
                !rule(source, *id).is_some_and(|r| {
                    matches!(
                        name(source, r).as_str(),
                        "proxypass"
                            | "proxypassreverse"
                            | "redirect"
                            | "redirectmatch"
                            | "redirectpermanent"
                            | "redirecttemp"
                            | "errordocument"
                    )
                })
            })
            .collect();
        if aliases::plan(
            source,
            scope,
            &filtered,
            &[None, Some(scope)],
            files.clone(),
        )
        .is_err()
        {
            return BTreeSet::new();
        }
        return filtered
            .into_iter()
            .filter(|id| {
                rule(source, *id).is_some_and(|r| {
                    directories::supports_options(source, r) || name(source, r) == "aliasmatch"
                })
            })
            .collect();
    }
    let resolved_target = (Path::new(root) != files.root).then_some(files.root.as_path());
    if directories::plan(
        source,
        scope,
        &content,
        Path::new(root),
        resolved_target,
        files.access_policy.is_some(),
        true,
        retires_indexes_multiviews(files.directory_policy.as_deref()),
        files.markdown_policy.as_deref() == Some("zubio_commonmark_v1"),
    )
    .is_err()
    {
        return BTreeSet::new();
    }
    content
        .into_iter()
        .filter(|id| {
            rule(source, *id).is_some_and(|r| {
                directories::supports_options(source, r)
                    || (retires_indexes_multiviews(files.directory_policy.as_deref())
                        && !r.block
                        && name(source, r) == "dav"
                        && matches!(args(source, r.id), [v] if v.eq_ignore_ascii_case("off")))
                    || (files.access_policy.as_deref() == Some(htaccess_rules::PHP_LARAVEL_POLICY)
                        && !r.block
                        && name(source, r) == "allowoverride"
                        && matches!(args(source, r.id), [a, b]
                            if a.eq_ignore_ascii_case("fileinfo")
                                && b.eq_ignore_ascii_case("options=indexes,multiviews")))
            })
        })
        .collect()
}

pub(super) fn parse_types_config(
    source: &Report,
    scope: usize,
    ids: &[usize],
    literal_extensions: bool,
) -> Result<BTreeMap<String, String>, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let mut mime_types = BTreeMap::new();
    let types = scalar(source, scope, ids, "typesconfig", &[None])?
        .and_then(|r| source.mime_data.get(&r.id))
        .ok_or_else(|| {
            fail(
                "E_MIME_SOURCE",
                "require an explicit captured TypesConfig table",
            )
        })?;
    for line in types.0.lines() {
        if line.len() > 4096 {
            return Err(fail(
                "E_MIME_DATA",
                "MIME data line exceeds the literal line budget",
            ));
        }
        let line = line.trim_ascii();
        if line.ends_with('\\') {
            return Err(fail(
                "E_MIME_DATA",
                "MIME data requires bounded literal lines without continuations",
            ));
        }
        if line.starts_with('#') {
            continue;
        }
        if line.contains(['#', '\\', '\'', '\"']) {
            return Err(fail(
                "E_MIME_DATA",
                "MIME data supports whole-line comments and plain unquoted tokens; inline comments/escapes remain unresolved",
            ));
        }
        let mut words = line.split_ascii_whitespace();
        let Some(kind) = words.next() else { continue };
        if !media(kind, true) {
            return Err(fail(
                "E_MIME_DATA",
                "MIME data contains an unsupported type or handler-related media type",
            ));
        }
        for ext in words {
            if !(extension(ext)
                || literal_extensions
                    && crate::config::valid_proxy_mime_extension(&ext.to_ascii_lowercase()))
            {
                return Err(fail(
                    "E_MIME_DATA",
                    "MIME extensions must be bounded plain tokens",
                ));
            }
            mime_types.insert(ext.to_ascii_lowercase(), kind.to_owned());
            if mime_types.len() > 4096 {
                return Err(fail("E_MIME_BUDGET", "MIME table exceeds 4096 extensions"));
            }
        }
    }
    Ok(mime_types)
}

pub(super) fn shared_mime_table_name(mime_types: &BTreeMap<String, String>) -> Option<String> {
    if mime_types.len() <= 64
        || !mime_types
            .values()
            .all(|kind| crate::config::valid_proxy_mime_type(kind))
    {
        return None;
    }
    let bytes = serde_json::to_vec(mime_types).ok()?;
    Some(super::super::hash(&bytes))
}

fn emit_body(
    text: &mut String,
    plan: &Plan,
    indent: usize,
    shared_static_mime: bool,
) -> io::Result<()> {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    let deep = " ".repeat(indent + 8);
    if plan.index.is_empty() {
        text.push_str(&format!("{pad}index\n"));
    } else {
        let index = plan
            .index
            .iter()
            .map(|i| crate::config::quote(i))
            .collect::<Vec<_>>()
            .join(" ");
        text.push_str(&format!("{pad}index {index}\n"));
    }
    text.push_str(&format!("{pad}cache_control \"no-cache\"\n"));
    text.push_str(&format!("{pad}utf8_text false\n"));
    text.push_str(&format!("{pad}representation {{\n"));
    text.push_str(&format!(
        "{inner}mime_mode {}\n",
        if plan.representation.mime_mode == MimeMode::ApacheExtensions {
            "apache_extensions"
        } else {
            "last_extension"
        }
    ));
    text.push_str(&format!(
        "{inner}default_type {}\n",
        crate::config::quote(&plan.representation.default_type)
    ));
    text.push_str(&format!("{inner}directory_redirect_status 301\n"));
    if plan.representation.directory_redirect_authority == RedirectAuthority::ValidatedName {
        text.push_str(&format!(
            "{inner}directory_redirect_authority validated_name\n"
        ));
    }
    text.push_str(&format!("{inner}etag {}\n", plan.representation.etag));
    text.push_str(&format!("{inner}cache_control false\n"));
    if !plan.cgi_rules.is_empty() {
        text.push_str(&format!("{inner}deny_cgi_sources true\n"));
    }
    if let Some(options) = &plan.representation.markdown_html {
        text.push_str(&format!("{inner}markdown_html {{\n"));
        text.push_str(&format!("{deep}raw_html true\n"));
        for (key, path) in [("header", &options.header), ("footer", &options.footer)] {
            if let Some(path) = path {
                let value = path
                    .to_str()
                    .ok_or_else(|| io::Error::other("template must be UTF-8"))?;
                text.push_str(&format!("{deep}{key} {}\n", crate::config::quote(value)));
            }
        }
        text.push_str(&format!("{inner}}}\n"));
    }
    text.push_str(&format!("{pad}}}\n"));
    if let Some(table_name) = shared_static_mime
        .then(|| shared_mime_table_name(&plan.mime_types))
        .flatten()
    {
        text.push_str(&format!(
            "{pad}mime_table {}\n",
            crate::config::quote(&table_name)
        ));
    } else if !plan.mime_types.is_empty() {
        text.push_str(&format!("{pad}mime_types {{\n"));
        for (ext, kind) in &plan.mime_types {
            text.push_str(&format!(
                "{inner}{} {}\n",
                crate::config::quote(ext),
                crate::config::quote(kind)
            ));
        }
        text.push_str(&format!("{pad}}}\n"));
    }
    Ok(())
}

pub(super) fn emit(
    plan: &Plan,
    strip_prefix: bool,
    shared_static_mime: bool,
) -> io::Result<String> {
    emit_with_file(plan, strip_prefix, None, shared_static_mime)
}

pub(super) fn emit_with_file(
    plan: &Plan,
    strip_prefix: bool,
    file: Option<&str>,
    shared_static_mime: bool,
) -> io::Result<String> {
    let root = plan
        .root
        .to_str()
        .ok_or_else(|| io::Error::other("root must be UTF-8"))?;
    let mut text = format!("        static {} {{\n", crate::config::quote(root));
    if let Some(filename) = file {
        text.push_str(&format!(
            "            file {}\n",
            crate::config::quote(filename)
        ));
    } else if strip_prefix {
        text.push_str("            strip_prefix true\n");
    }
    emit_body(&mut text, plan, 12, shared_static_mime)?;
    text.push_str("        }\n");
    Ok(text)
}

pub(super) fn emit_fallback(plan: &Plan, shared_static_mime: bool) -> io::Result<String> {
    let mut text = String::from("            static_fallback {\n");
    emit_body(&mut text, plan, 16, shared_static_mime)?;
    text.push_str("            }\n");
    Ok(text)
}
