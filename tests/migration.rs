#![forbid(unsafe_code)]

#[path = "migration_runtime/access_files.rs"]
mod access_files_migration;
#[path = "migration_runtime/acme_http01.rs"]
mod acme_http01_migration;
#[path = "migration_runtime/alias_proxy.rs"]
mod alias_proxy_migration;
#[path = "migration_runtime/derived_identity.rs"]
mod derived_identity_migration;
#[path = "migration_runtime/directives.rs"]
mod directive_migration;
#[path = "migration_runtime/directory_defaults.rs"]
mod directory_defaults_migration;
#[path = "migration_runtime/directories.rs"]
mod directory_tree_migration;
#[path = "migration_runtime/disabled_static_cgi.rs"]
mod disabled_static_cgi_migration;
#[path = "migration_runtime/early_redirect_batch.rs"]
mod early_redirect_batch_migration;
#[path = "migration_runtime/early_redirect.rs"]
mod early_redirect_migration;
#[path = "migration_runtime/error_responses.rs"]
mod error_response_migration;
#[path = "migration_runtime/retired_packages.rs"]
mod retired_packages_migration;
#[path = "migration_runtime/retired_static_php.rs"]
mod retired_static_php_migration;
#[path = "migration_runtime/retired_static_phtml.rs"]
mod retired_static_phtml_migration;
#[path = "migration_runtime/shadowed_proxy.rs"]
mod shadowed_proxy_migration;
#[path = "migration_runtime/shadowed_redirects.rs"]
mod shadowed_redirect_migration;
#[path = "migration_runtime/static_aliases.rs"]
mod static_alias_migration;
#[path = "migration_runtime/static_protected_directories.rs"]
mod static_protected_directories_migration;

#[path = "migration_runtime/balancers.rs"]
mod balancer_migration;
#[path = "migration_runtime/candidate_json.rs"]
mod candidate_json;
use candidate_json::parse_candidate;
#[path = "migration_runtime/body_limits.rs"]
mod body_limit_migration;
mod common;
#[path = "migration_runtime/modules.rs"]
mod compiled_modules_migration;
#[path = "migration_runtime/encoded_slashes.rs"]
mod encoded_slash_migration;
#[path = "migration_runtime/fpm_identity.rs"]
mod fpm_identity_migration;
#[path = "migration_runtime/host_redirect.rs"]
mod host_redirect_migration;
#[path = "migration_runtime/protocols.rs"]
mod http_protocol_migration;
#[path = "migration_runtime/https_redirect.rs"]
mod https_redirect_migration;
#[path = "migration_runtime/logging.rs"]
mod journal_logging_migration;
#[path = "migration_web_admin/mod.rs"]
mod native_web_admin_migration;
#[path = "migration_runtime/names.rs"]
mod ordered_names_migration;
#[path = "migration_php_application/mod.rs"]
mod php_application_migration;
#[path = "migration_runtime/protected_files.rs"]
mod protected_files_migration;
#[path = "migration_runtime/proxy_authorization.rs"]
mod proxy_authorization_migration;
#[path = "migration_runtime/proxy_cgi.rs"]
mod proxy_cgi_migration;
#[path = "migration_runtime/charset.rs"]
mod proxy_charset_migration;
#[path = "migration_runtime/proxy_content.rs"]
mod proxy_content_migration;
#[path = "migration_runtime/proxy_environment.rs"]
mod proxy_environment_migration;
#[path = "migration_runtime/proxy_method_directories.rs"]
mod proxy_method_directories_migration;
#[path = "migration_runtime/mime.rs"]
mod proxy_mime_migration;
#[path = "migration_runtime/paths.rs"]
mod proxy_paths;
#[path = "migration_runtime/proxy_php_handlers.rs"]
mod proxy_php_handlers_migration;
#[path = "migration_runtime/proxy_representation.rs"]
mod proxy_representation_migration;
#[path = "migration_runtime/proxy_tls.rs"]
mod proxy_tls_applicability;
#[path = "migration_runtime/proxy_translation.rs"]
mod proxy_translation_migration;
#[path = "common/real_fpm.rs"]
mod real_fpm;
#[path = "migration_runtime/request_headers.rs"]
mod request_header_migration;
#[path = "migration_runtime/root_redirect.rs"]
mod root_redirect_migration;
#[path = "migration_runtime/service.rs"]
mod service_migration;
#[path = "migration_runtime/site_charset.rs"]
mod site_charset_migration;
#[path = "migration_runtime/sni.rs"]
mod sni_migration;
#[path = "migration_runtime/mod.rs"]
mod source_runtime;
#[path = "migration_runtime/ssi_metadata.rs"]
mod ssi_metadata_migration;
#[path = "migration_runtime/static_content.rs"]
mod static_content_migration;
#[path = "migration_runtime/static_mime_tokens.rs"]
mod static_mime_tokens_migration;
#[path = "migration_runtime/static_transport.rs"]
mod static_transport_migration;
#[path = "migration_runtime/static_unparsed_ssi.rs"]
mod static_unparsed_ssi_migration;
#[path = "migration_runtime/static_url_local.rs"]
mod static_url_local_migration;
#[path = "migration_runtime/tls_assets.rs"]
mod tls_asset_migration;
#[path = "migration_runtime/tls_lifecycle.rs"]
mod tls_lifecycle_migration;
#[path = "common/tls_resumption.rs"]
mod tls_resumption;
#[path = "migration_runtime/tls_security.rs"]
mod tls_security_migration;
#[path = "migration_runtime/tunnels.rs"]
mod tunnel_migration;
#[path = "migration_runtime/url_local.rs"]
mod url_local_migration;
#[path = "migration_runtime/websocket.rs"]
mod websocket_migration;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zubio_migrate::{
    discovery::{self, Budgets, Options, Report, SourceKind},
    migration,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn apache(extra: &str) -> String {
    format!(
        "Listen 127.0.0.1:18080\nProxyRequests Off\nProxyPreserveHost Off\n<VirtualHost 127.0.0.1:18080>\nServerName public.test\nProxyPass / http://127.0.0.1:5880/ disablereuse=on\n{extra}\n</VirtualHost>\n"
    )
}

#[test]
fn explicit_migration_frontend_workers_are_bounded_and_bound_to_the_candidate() -> Result {
    let scratch = common::Scratch::new()?;
    let source = inspect(&scratch, SourceKind::Apache, &apache(""))?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let default = migration::compile(source.clone(), profile.as_bytes());
    assert!(default.report.compatible);
    assert_eq!(
        zubio::config::parse(
            Path::new("default.toml"),
            default.candidate().ok_or("missing candidate")?
        )
        .map_err(|e| format!("{e:?}"))?
        .runtime()
        .frontend_workers,
        1
    );
    for workers in [1, 4, 64] {
        let contract = profile.replace(
            "runtime_directory",
            &format!("frontend_workers={workers}\nruntime_directory"),
        );
        let compiled = migration::compile(source.clone(), contract.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        let native = zubio::config::parse(
            Path::new("workers.toml"),
            compiled.candidate().ok_or("missing candidate")?,
        )
        .map_err(|e| format!("{e:?}"))?;
        assert_eq!(native.runtime().frontend_workers, workers);
        assert_ne!(
            compiled.report.deployment_sha256,
            default.report.deployment_sha256
        );
        assert_ne!(
            compiled.report.candidate_sha256,
            default.report.candidate_sha256
        );
    }
    for workers in ["0", "65", "4294967295", "-1", "4.0", "'4'", "true"] {
        let contract = profile.replace(
            "runtime_directory",
            &format!("frontend_workers={workers}\nruntime_directory"),
        );
        let compiled = migration::compile(source.clone(), contract.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| matches!(i.code, "E_DEPLOYMENT_RUNTIME" | "E_DEPLOYMENT"))
        );
    }
    Ok(())
}

#[test]
fn explicit_target_listeners_preserve_source_cohorts_and_reject_flattening() -> Result {
    let scratch = common::Scratch::new()?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        let text = match kind {
            SourceKind::Apache => format!(
                "{}<VirtualHost 127.0.0.2:18081>\nServerName public.test\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n</VirtualHost>\n",
                apache("").replace(
                    "Listen 127.0.0.1:18080",
                    "Listen 127.0.0.1:18080\nListen 127.0.0.2:18081"
                )
            ),
            SourceKind::Nginx => {
                nginx("")
                    .strip_suffix("\n}\n")
                    .ok_or("HTTP context missing")?
                    .to_owned()
                    + "server {listen 127.0.0.2:18081;server_name public.test;location / {proxy_pass http://127.0.0.1:5881;}}\n}\n"
            }
        };
        let source = inspect(&scratch, kind, &text)?;
        let ids = scopes(&source);
        let mut profile = format!(
            "schema_version=1\nsource_sha256={:?}\nfrontend_policy='zubio_strict_v1'\nruntime_directory={:?}\n[[listeners]]\nname='first'\naddress='127.0.0.1:19090'\n[[listeners]]\nname='second'\naddress='127.0.0.1:19091'\n",
            source.source_sha256,
            scratch.path()
        );
        for (id, listener) in ids.iter().zip(["first", "second"]) {
            profile.push_str(&format!("[[sites]]\nscope={id}\nmode='native'\npublic_origin='http://public.test'\nlistener='{listener}'\n"));
        }
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.candidate_ready, "{kind:?}: {compiled:?}");
        assert!(compiled.report.compatible, "{kind:?}: {compiled:?}");
        let candidate: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
        assert_eq!(candidate["listeners"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            candidate["sites"][0]["listeners"][0].as_str(),
            Some("first")
        );
        assert_eq!(
            candidate["sites"][1]["listeners"][0].as_str(),
            Some("second")
        );
        for (changed, expected) in [
            (
                profile.replace("listener='second'", "listener='first'"),
                "E_LISTENER_COHORT",
            ),
            (
                profile.replace("listener='second'", "listener='missing'"),
                "E_SITE_LISTENER_BINDING",
            ),
            (
                profile.replace("listener='second'\n", ""),
                "E_SITE_LISTENER_BINDING",
            ),
            (
                profile.replace("name='first'", "name='first'\nhttps=true"),
                "E_LISTENER_COHORT",
            ),
            (
                profile.replace("name='second'", "name='first'"),
                "E_DEPLOYMENT_BINDING",
            ),
            (
                format!("listener='127.0.0.1:19092'\n{profile}"),
                "E_DEPLOYMENT_BINDING",
            ),
            (profile.replace("19091", "19090"), "E_NATIVE_PREFLIGHT"),
        ] {
            let blocked = migration::compile(inspect(&scratch, kind, &text)?, changed.as_bytes());
            assert!(blocked.candidate().is_none(), "{kind:?}: {blocked:?}");
            assert!(
                blocked
                    .report
                    .issues
                    .iter()
                    .any(|issue| issue.code == expected),
                "{kind:?} / {expected}: {blocked:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn http_redirect_and_https_proxy_with_the_same_name_export_as_separate_sites() -> Result {
    let scratch = common::Scratch::new()?;
    let launch = common::process_lock();
    let (certificate, key) = tls_material(&scratch, &launch)?;
    drop(launch);
    let text = format!(
        "Listen 127.0.0.1:18080\nListen 127.0.0.1:18443\nProxyRequests Off\nProxyPreserveHost Off\n<VirtualHost 127.0.0.1:18080>\nServerName public.test\nRedirect permanent / https://public.test/\n</VirtualHost>\n<VirtualHost 127.0.0.1:18443>\nServerName public.test\nSSLEngine On\nSSLCertificateFile {}\nSSLCertificateKeyFile {}\nProxyPass / http://127.0.0.1:5880/ disablereuse=on\n</VirtualHost>\n",
        certificate.display(),
        key.display()
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let ids = scopes(&source);
    let profile = format!(
        "schema_version=1\nsource_sha256={:?}\nfrontend_policy='zubio_strict_v1'\nruntime_directory={:?}\n[[listeners]]\nname='plain'\naddress='127.0.0.1:19080'\n[[listeners]]\nname='secure'\naddress='127.0.0.1:19443'\nhttps=true\n[[sites]]\nscope={}\nmode='native'\npublic_origin='http://public.test'\nlistener='plain'\nredirect_policy='zubio_redirect_v1'\n[[sites]]\nscope={}\nmode='native'\npublic_origin='https://public.test'\nlistener='secure'\n",
        source.source_sha256,
        scratch.path(),
        ids[0],
        ids[1]
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        compiled.report.candidate_ready && compiled.report.compatible,
        "{compiled:?}"
    );
    let candidate = zubio::config::parse(
        Path::new("generated.toml"),
        compiled.candidate().ok_or("candidate missing")?,
    )
    .map_err(|errors| format!("{errors:?}"))?;
    let sites = candidate.sites().collect::<Vec<_>>();
    assert!(sites[0].listens_on("plain") && !sites[0].listens_on("secure"));
    assert!(sites[0].tls.is_none());
    assert!(sites[1].listens_on("secure") && !sites[1].listens_on("plain"));
    assert!(sites[1].tls.is_some());
    Ok(())
}

#[test]
fn static_basic_auth_requires_an_approved_private_file_mapping_and_never_weakens_user_rules()
-> Result {
    use std::os::unix::fs::PermissionsExt;
    let scratch = common::Scratch::new()?;
    let private = common::Scratch::new()?;
    let root = scratch.path().join("public");
    fs::create_dir(&root)?;
    scratch.write("public/index.html", "private fixture content")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let hash = bcrypt::hash_with_salt(b"fixture-password", 4, [8; 16])
        .map_err(|_| "fixture hash failed")?
        .format_for_version(bcrypt::Version::TwoY);
    let users = private.write("users", &format!("fixture:{hash}\n"))?;
    fs::set_permissions(&users, fs::Permissions::from_mode(0o600))?;
    let launch = common::process_lock();
    let (cert, key) = tls_material(&scratch, &launch)?;
    drop(launch);
    let text = static_source(SourceKind::Apache, &root, &mime, &format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}"))
        .replace("ServerAlias alias.test\n", "")
        .replace("Require all granted", "AuthType Basic\nAuthName \"Private fixture\"\nAuthUserFile /legacy/private/users\nRequire valid-user");
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let id = scopes(&source)[0];
    let profile = format!(
        "{}[sites.files]\nroot={root:?}\nrepresentation_policy='zubio_static_v1'\n[sites.files.basic_auth]\nparameter_policy='zubio_basic_auth_bcrypt_v1'\nsource_user_file='/legacy/private/users'\nuser_file={users:?}\n",
        deployment(&source, scratch.path(), &[(id, "https://public.test")])
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        compiled.report.candidate_ready && compiled.report.compatible,
        "issues={:?}, native={:?}",
        compiled.report.issues,
        compiled.report.native_diagnostics
    );
    let candidate = zubio::config::parse(
        Path::new("generated.toml"),
        compiled.candidate().ok_or("candidate missing")?,
    )
    .map_err(|errors| format!("{errors:?}"))?;
    let auth = candidate
        .sites()
        .next()
        .and_then(|site| site.basic_auth.as_ref())
        .ok_or("auth policy missing")?;
    assert_eq!(auth.realm, "Private fixture");
    assert_eq!(auth.user_file, users);
    let auth_rule = compiled
        .report
        .source
        .rules
        .iter()
        .find(|rule| rule.directive.eq_ignore_ascii_case("AuthType"))
        .ok_or("auth source rule missing")?;
    assert!(
        compiled
            .report
            .rules
            .iter()
            .find(|rule| rule.rule == auth_rule.id)
            .ok_or("auth evaluation missing")?
            .generated
            .iter()
            .any(|path| path == "sites[0].basic_auth")
    );
    let json = serde_json::to_string(&compiled.report)?;
    assert!(
        !json.contains(&hash)
            && !json.contains("Private fixture")
            && !json.contains("/legacy/private/users")
    );
    let no_contract = profile
        .split("[sites.files.basic_auth]")
        .next()
        .ok_or("profile missing")?;
    for changed in [
        no_contract.to_owned(),
        profile.replace("zubio_basic_auth_bcrypt_v1", "ignore"),
        profile.replace(
            "source_user_file='/legacy/private/users'",
            "source_user_file='/other/users'",
        ),
    ] {
        let blocked = migration::compile(
            inspect(&scratch, SourceKind::Apache, &text)?,
            changed.as_bytes(),
        );
        assert!(blocked.candidate().is_none());
        assert!(
            blocked
                .report
                .issues
                .iter()
                .any(|issue| issue.code == "E_AUTH_CONTRACT"),
            "{blocked:?}"
        );
    }
    for changed in [
        text.replace("Require valid-user", "Require user fixture"),
        text.replace("AuthType Basic", "AuthType Digest"),
        text.replace("AuthType Basic", "AuthType Basic\nAuthBasicProvider ldap"),
        text.replace(
            "AuthType Basic",
            "AuthType Basic\nAuthBasicAuthoritative Off",
        ),
        text.replace(
            "AuthUserFile /legacy/private/users",
            "AuthUserFile /legacy/private/users\nAuthUserFile /different/users",
        ),
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &changed)?;
        let rebound = profile.replace(&compiled.report.source.source_sha256, &source.source_sha256);
        assert!(
            migration::compile(source, rebound.as_bytes())
                .candidate()
                .is_none()
        );
    }
    fs::set_permissions(&users, fs::Permissions::from_mode(0o644))?;
    let blocked = migration::compile(
        inspect(&scratch, SourceKind::Apache, &text)?,
        profile.as_bytes(),
    );
    assert!(blocked.candidate().is_none());
    assert!(
        blocked
            .report
            .native_diagnostics
            .iter()
            .any(|issue| issue.code == "E_AUTH_FILE")
    );
    fs::set_permissions(&users, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn apache_root_proxy_records_filesystem_inactivity_per_site_without_losing_source() -> Result {
    let scratch = common::Scratch::new()?;
    let global = "DocumentRoot /unused\nHeader always set X-Active source\n<Directory />\nOptions Indexes FollowSymLinks\nAllowOverride All\nAllowOverrideList None\nAuthMerging Off\nRequire all denied\nHeader always set X-Inactive directory\nDirectoryIndex index.html\nDirectorySlash On\nFileETag None\nAddDefaultCharset Off\n</Directory>\n";
    let source = format!(
        "{global}{}<VirtualHost 127.0.0.1:18080>\nServerName files.test\nDocumentRoot /different\n</VirtualHost>\n",
        apache("<Directory /unused>\nOptions +Indexes -ExecCGI\nRequire all granted\n</Directory>")
    );
    let report = inspect(&scratch, SourceKind::Apache, &source)?;
    let fingerprint = report.source_sha256.clone();
    let scope = scopes(&report)[0];
    let other = scopes(&report)[1];
    let profile = deployment(&report, scratch.path(), &[(scope, "http://public.test")]);
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    let candidate: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    let route = &candidate["sites"][0]["routes"][0];
    assert_eq!(route["handler"]["kind"].as_str(), Some("proxy"));
    assert_eq!(route["response_headers"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        route["response_headers"][0]["name"].as_str(),
        Some("x-active")
    );
    let site = compiled
        .report
        .sites
        .iter()
        .find(|s| s.scope == scope)
        .ok_or("site missing")?;
    assert_eq!(site.inactive_rule_ids.len(), 15);
    assert!(
        compiled
            .report
            .sites
            .iter()
            .find(|s| s.scope == other)
            .ok_or("other missing")?
            .inactive_rule_ids
            .is_empty()
    );
    let source_rules = &compiled.report.source.rules;
    for evaluation in &compiled.report.rules {
        assert!(evaluation.retained_scopes.is_empty());
        if evaluation.inactive_scopes.is_empty() {
            assert!(evaluation.inactive_reason.is_none());
            continue;
        }
        assert_eq!(evaluation.inactive_scopes, [scope]);
        assert_eq!(
            evaluation.inactive_reason,
            Some("qualified_apache_root_proxy_bypasses_filesystem_walk")
        );
        assert!(evaluation.generated.is_empty());
        assert!(site.rule_ids.contains(&evaluation.rule));
        assert!(source_rules.iter().any(|r| r.id == evaluation.rule));
        assert!(
            !compiled
                .report
                .issues
                .iter()
                .any(|i| i.scope == Some(scope) && i.rule == Some(evaluation.rule))
        );
    }
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.scope == Some(other) && i.code == "E_UNMAPPED_RULE")
    );
    assert_eq!(compiled.report.source.source_sha256, fingerprint);
    assert_eq!(
        fs::read_to_string(scratch.path().join("source/server.conf"))?,
        source
    );
    let serialized = serde_json::to_value(&compiled.report)?;
    assert_eq!(
        serialized["sites"][0]["inactive_rule_ids"]
            .as_array()
            .map(Vec::len),
        Some(15)
    );
    Ok(())
}

#[test]
fn inactive_directory_policy_cannot_hide_active_unknown_or_unqualified_proxy_rules() -> Result {
    let scratch = common::Scratch::new()?;
    let directory = "<Directory /unused>\nOptions None\nRequire all denied\n</Directory>\n";
    for extra in [
        "<DirectoryMatch ^/unused>\nRequire all denied\n</DirectoryMatch>",
        "<Directory /unused>\nUnknownPolicy On\n</Directory>",
        "<Directory /unused>\nOptions Indexes +ExecCGI\n</Directory>",
        "<Directory /unused>\nOptions UnqualifiedOption\n</Directory>",
        "<Directory ${UNKNOWN}>\nRequire all denied\n</Directory>",
        "<Directory /unused*>\nRequire all denied\n</Directory>",
        "<IfDefine UNKNOWN>\n<Directory /unused>\nRequire all denied\n</Directory>\n</IfDefine>",
        "<FilesMatch ^asset$>\nRequire all denied\n</FilesMatch>",
        "<Proxy *>\nRequire all denied\n</Proxy>",
        "AddType text/x-fixture fixture",
        "AddDefaultCharset UTF-8",
        "ProxyPassReverse / http://127.0.0.1:5880/",
    ] {
        let source = format!("{directory}{}", apache(extra));
        let report = inspect(&scratch, SourceKind::Apache, &source)?;
        let scope = scopes(&report)[0];
        let profile = deployment(&report, scratch.path(), &[(scope, "http://public.test")]);
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.candidate().is_none(), "{extra}: {compiled:?}");
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.scope == Some(scope)),
            "{extra}: {compiled:?}"
        );
        for evaluated in &compiled.report.rules {
            if evaluated.inactive_scopes.contains(&scope) {
                assert!(
                    !compiled
                        .report
                        .issues
                        .iter()
                        .any(|i| i.scope == Some(scope) && i.rule == Some(evaluated.rule))
                );
            }
        }
    }
    for source in [
        apache("").replace("ProxyPass / ", "ProxyPass /api/ "),
        apache("ProxyPass /private !"),
        apache("").replace(" disablereuse=on", " timeout=1"),
        apache("").replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on", ""),
        apache("").replace("ProxyPreserveHost Off", "ProxyPreserveHost unresolved"),
    ] {
        let source = format!("{directory}{source}");
        let report = inspect(&scratch, SourceKind::Apache, &source)?;
        let scope = scopes(&report)[0];
        let profile = deployment(&report, scratch.path(), &[(scope, "http://public.test")]);
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.candidate().is_none(), "{compiled:?}");
        assert!(compiled.report.sites[0].inactive_rule_ids.is_empty());
        assert!(
            compiled
                .report
                .rules
                .iter()
                .all(|r| r.inactive_scopes.is_empty())
        );
    }
    Ok(())
}
fn nginx(extra: &str) -> String {
    format!(
        "worker_processes 1;\nevents {{ worker_connections 64; }}\nhttp {{\nproxy_http_version 1.1;\nproxy_buffering off;\nproxy_request_buffering off;\nproxy_next_upstream off;\nproxy_redirect off;\nproxy_set_header Host backend.test;\nproxy_set_header Connection close;\nserver {{ listen 127.0.0.1:18080; server_name public.test;\nlocation / {{ proxy_pass http://127.0.0.1:5880; {extra} }}\n}}\n}}\n"
    )
}

fn static_source(kind: SourceKind, root: &Path, mime: &Path, extra: &str) -> String {
    match kind {
        SourceKind::Apache => format!(
            "Listen 127.0.0.1:18080\nTypesConfig {mime:?}\n<Directory />\nAllowOverride None\nAllowOverrideList None\nOptions None\nRequire all denied\n</Directory>\n<VirtualHost 127.0.0.1:18080>\nServerName public.test\nServerAlias alias.test\nDocumentRoot {root:?}\nUseCanonicalName On\nUseCanonicalPhysicalPort Off\n<Directory {root:?}>\nAllowOverride None\nAllowOverrideList None\nOptions None\nAuthMerging Off\nRequire all granted\nDirectoryIndex missing.html index.html\nDirectorySlash On\nDirectoryIndexRedirect Off\nAcceptPathInfo Off\nAddDefaultCharset Off\nFileETag None\nHeader always set X-Static-Policy active\n</Directory>\n{extra}\n</VirtualHost>\n"
        ),
        SourceKind::Nginx => format!(
            "worker_processes 1;\nevents {{worker_connections 64;}}\nhttp {{\ntypes {{text/html html; text/plain txt; text/css css;}}\ndefault_type application/octet-stream;\ndisable_symlinks on;\nautoindex off;\ncharset off;\netag off;\nserver_name_in_redirect on;\nport_in_redirect off;\nabsolute_redirect on;\nserver {{listen 127.0.0.1:18080;server_name public.test alias.test;\nlocation / {{root {root:?};index missing.html index.html;\nadd_header X-Static-Policy active always;\n{extra}\n}}\n}}\n}}\n"
        ),
    }
}

fn file_deployment(report: &Report, runtime: &Path, root: &Path) -> String {
    format!(
        "{}[sites.files]\nroot = {root:?}\nrepresentation_policy = 'zubio_static_v1'\n",
        deployment(
            report,
            runtime,
            &[(scopes(report)[0], "http://public.test")]
        )
    )
}

#[test]
fn static_request_host_policy_maps_canonical_defaults_without_waiving_file_guards() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    fs::create_dir(&root)?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let base = static_source(SourceKind::Apache, &root, &mime, "");
    for (canonical, expected) in [
        ("", zubio::config::RedirectAuthority::ValidatedName),
        (
            "UseCanonicalName Off\n",
            zubio::config::RedirectAuthority::ValidatedName,
        ),
        (
            "UseCanonicalName On\n",
            zubio::config::RedirectAuthority::Configured,
        ),
    ] {
        let text = base
            .replace("UseCanonicalName On\n", canonical)
            .replace("UseCanonicalPhysicalPort Off\n", "");
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let legacy = file_deployment(&report, scratch.path(), &root);
        let blocked = migration::compile(report.clone(), legacy.as_bytes());
        assert!(
            blocked.candidate().is_none(),
            "legacy must require explicit canonical policy"
        );
        let profile = legacy.replace("zubio_static_v1", "zubio_static_request_host_v1");
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        let config = zubio::config::parse(
            Path::new("generated.toml"),
            compiled.candidate().ok_or("missing candidate")?,
        )
        .map_err(|e| format!("{e:?}"))?;
        let zubio::config::Handler::Static { representation, .. } =
            &config.sites().next().ok_or("missing site")?.routes[0]
                .get_ref()
                .handler
        else {
            return Err("not static".into());
        };
        assert_eq!(representation.directory_redirect_authority, expected);
    }
    for text in [
        base.replace("UseCanonicalName On", "UseCanonicalName DNS"),
        base.replace(
            "UseCanonicalName On",
            "UseCanonicalName Off\nUseCanonicalName On",
        ),
        base.replace(
            "UseCanonicalPhysicalPort Off",
            "UseCanonicalPhysicalPort On",
        ),
        base.replace("AllowOverride None", "AllowOverride All"),
        base.replace("Options None", "Options FollowSymLinks"),
        base.replace("Require all granted", "Require user private"),
        base.replace(
            "DirectoryIndex missing.html index.html",
            "DirectoryIndex index.php",
        ),
        base.replace("<Directory />", "<Directory />\nUnknownPolicy On"),
    ] {
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = file_deployment(&report, scratch.path(), &root)
            .replace("zubio_static_v1", "zubio_static_request_host_v1");
        let blocked = migration::compile(report, profile.as_bytes());
        assert!(blocked.candidate().is_none(), "{blocked:?}");
    }
    let nginx = inspect(
        &scratch,
        SourceKind::Nginx,
        &static_source(SourceKind::Nginx, &root, &mime, ""),
    )?;
    let profile = file_deployment(&nginx, scratch.path(), &root)
        .replace("zubio_static_v1", "zubio_static_request_host_v1");
    assert!(
        migration::compile(nginx, profile.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

fn redirect_source(kind: SourceKind, rules: &str) -> String {
    match kind {
        SourceKind::Apache => format!(
            "Listen 127.0.0.1:18080\n<VirtualHost 127.0.0.1:18080>\nServerName public.test\nServerAlias alias.test\nHeader always set X-Redirect common\n{rules}\n</VirtualHost>\n"
        ),
        SourceKind::Nginx => format!(
            "worker_processes 1;\nevents {{worker_connections 64;}}\nhttp {{add_header X-Redirect common always;\nserver {{listen 127.0.0.1:18080;server_name public.test alias.test;\n{rules}\n}}\n}}\n"
        ),
    }
}

fn nginx_locations(source: &str, locations: &str) -> Result<String> {
    let prefix = source
        .strip_suffix("\n}\n}\n")
        .ok_or("fixture must close server and http")?;
    Ok(format!("{prefix}\n{locations}\n}}\n}}\n"))
}

fn php_source(
    kind: SourceKind,
    root: &Path,
    mime: &Path,
    endpoint: &str,
    authorization: bool,
    template: bool,
    extra: &str,
) -> Result<String> {
    let script = root.join("index.php");
    Ok(match kind {
        SourceKind::Apache => static_source(
            kind,
            root,
            mime,
            &format!(
                "ProxyRequests Off\n<Proxy *>\nProxyFCGIBackendType FPM\nCGIPassAuth {}\nSetEnv proxy-sendcl 1\nAuthMerging Off\nRequire all granted\n</Proxy>\nHeader always set X-PHP-Policy fixed\nProxyPassMatch ^/index[.]php$ {endpoint}{} disablereuse=on\n{extra}",
                if authorization { "On" } else { "Off" },
                root.display()
            ),
        ),
        SourceKind::Nginx => {
            let filename = if template {
                "$document_root$fastcgi_script_name".to_owned()
            } else {
                script.to_string_lossy().into_owned()
            };
            let mut params = std::collections::BTreeMap::from([
                ("SCRIPT_NAME", "$fastcgi_script_name"),
                ("SCRIPT_FILENAME", filename.as_str()),
                ("REQUEST_URI", "$request_uri"),
                ("DOCUMENT_ROOT", "$document_root"),
                ("SERVER_NAME", "$server_name"),
                ("SERVER_PORT", "$server_port"),
                ("SERVER_ADDR", "$server_addr"),
                ("REMOTE_ADDR", "$remote_addr"),
                ("REMOTE_PORT", "$remote_port"),
                ("REQUEST_METHOD", "$request_method"),
                ("QUERY_STRING", "$query_string"),
                ("CONTENT_LENGTH", "$content_length"),
                ("CONTENT_TYPE", "$content_type"),
                ("SERVER_PROTOCOL", "$server_protocol"),
                ("REQUEST_SCHEME", "$scheme"),
                ("DOCUMENT_URI", "$document_uri"),
                ("GATEWAY_INTERFACE", "CGI/1.1"),
                ("HTTP_PROXY", ""),
                (
                    "HTTP_AUTHORIZATION",
                    if authorization {
                        "$http_authorization"
                    } else {
                        ""
                    },
                ),
            ]);
            params.insert("REDIRECT_STATUS", "200");
            let params = params
                .into_iter()
                .map(|(key, value)| format!("fastcgi_param {key} {value:?};\n"))
                .collect::<String>();
            nginx_locations(
                &static_source(kind, root, mime, ""),
                &format!(
                    "location = /index.php {{\nroot {root:?};\nfastcgi_pass {endpoint};\nfastcgi_buffering off;\nfastcgi_request_buffering on;\nfastcgi_next_upstream off;\n{params}\nadd_header X-PHP-Policy fixed always;\n{extra}\n}}"
                ),
            )?
        }
    })
}

fn php_deployment(
    report: &Report,
    runtime: &Path,
    root: &Path,
    source_script: &Path,
    script: &Path,
    authorization: bool,
) -> String {
    format!(
        "{}[sites.php]\nparameter_policy = 'zubio_fastcgi_v1'\n[[sites.php.entries]]\npath = '/index.php'\nsource_script = {source_script:?}\nscript = {script:?}\nauthorization = {authorization}\n",
        file_deployment(report, runtime, root)
    )
}

#[test]
fn approved_php_entries_preserve_source_paths_transports_parameters_and_provenance() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("legacy");
    let target_root = scratch.path().join("public");
    let script = scratch.write("public/index.php", "<?php echo 'approved';")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let socket = scratch.path().join("fpm.sock");
    let _socket = std::os::unix::net::UnixListener::bind(&socket)?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        for unix in [false, true] {
            for authorization in [false, true] {
                let endpoint = match (kind, unix) {
                    (SourceKind::Apache, false) => "fcgi://127.0.0.1:19001".into(),
                    (SourceKind::Apache, true) => {
                        format!("unix:{}|fcgi://localhost", socket.display())
                    }
                    (SourceKind::Nginx, false) => "127.0.0.1:19001".into(),
                    (SourceKind::Nginx, true) => format!("unix:{}", socket.display()),
                };
                let source = php_source(kind, &root, &mime, &endpoint, authorization, unix, "")?;
                let report = inspect(&scratch, kind, &source)?;
                let profile = php_deployment(
                    &report,
                    scratch.path(),
                    &target_root,
                    &root.join("index.php"),
                    &script,
                    authorization,
                );
                let compiled = migration::compile(report, profile.as_bytes());
                assert!(
                    compiled.report.compatible,
                    "{kind:?} unix={unix} auth={authorization} {compiled:?}"
                );
                let native: serde_json::Value =
                    crate::parse_candidate(compiled.candidate().ok_or("missing PHP candidate")?)?;
                let handler = &native["sites"][0]["routes"][1]["handler"];
                assert_eq!(handler["kind"].as_str(), Some("fastcgi"));
                assert_eq!(handler["script"].as_str(), script.to_str());
                assert_eq!(handler["document_root"].as_str(), target_root.to_str());
                assert_eq!(handler["authorization"].as_bool(), Some(authorization));
                assert_eq!(handler["path_info"].as_bool(), Some(false));
                assert_eq!(
                    handler["request_buffering"].as_bool(),
                    Some(kind == SourceKind::Nginx)
                );
                assert_eq!(native["upstreams"][0]["protocol"].as_str(), Some("fastcgi"));
                assert_eq!(
                    native["upstreams"][0]["pool"]["reuse"].as_bool(),
                    Some(false)
                );
                assert_eq!(
                    native["upstreams"][0]["endpoint"]["transport"].as_str(),
                    Some(if unix { "unix" } else { "tcp" })
                );
                for rule in compiled
                    .report
                    .rules
                    .iter()
                    .filter(|r| r.code == "S_PHP_SUBSET")
                {
                    assert!(
                        rule.generated
                            .iter()
                            .any(|p| p == "sites[0].routes[1].handler"),
                        "{rule:?}"
                    );
                }
                let report = inspect(&scratch, kind, &source)?;
                assert_eq!(
                    compiled.candidate(),
                    migration::compile(report, profile.as_bytes()).candidate()
                );
                if kind == SourceKind::Nginx {
                    let params = source
                        .lines()
                        .filter(|line| line.starts_with("fastcgi_param "))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let inherited = source.replacen(&params, "", 1).replacen(
                        "http {",
                        &format!("http {{\n{params}\n"),
                        1,
                    );
                    let report = inspect(&scratch, kind, &inherited)?;
                    let profile = php_deployment(
                        &report,
                        scratch.path(),
                        &target_root,
                        &root.join("index.php"),
                        &script,
                        authorization,
                    );
                    let inherited = migration::compile(report, profile.as_bytes());
                    assert!(inherited.report.compatible, "{inherited:?}");
                }
                assert!(!serde_json::to_string(&compiled.report)?.contains("SCRIPT_FILENAME"));
                let report = inspect(&scratch, kind, &source)?;
                let missing = file_deployment(&report, scratch.path(), &target_root);
                let blocked = migration::compile(report, missing.as_bytes());
                assert!(blocked.candidate().is_none());
                assert!(
                    blocked
                        .report
                        .issues
                        .iter()
                        .any(|i| i.code == "E_PHP_CONTRACT")
                );
            }
        }
    }
    Ok(())
}

#[test]
fn php_conversion_rejects_script_guessing_unknown_parameters_and_policy_changes() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("legacy");
    let target_root = scratch.path().join("public");
    let script = scratch.write("public/index.php", "<?php echo 'approved';")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        let endpoint = if kind == SourceKind::Apache {
            "fcgi://127.0.0.1:19001"
        } else {
            "127.0.0.1:19001"
        };
        let source = php_source(kind, &root, &mime, endpoint, true, false, "")?;
        let mut invalid = vec![
            if kind == SourceKind::Apache {
                source.replace("^/index[.]php$", "^/other[.]php$")
            } else {
                source.replace("index.php", "other.php")
            },
            source.replace("127.0.0.1:19001", "unresolved.test:19001"),
        ];
        match kind {
            SourceKind::Apache => {
                invalid.extend([
                    source.replace("^/index[.]php$", "^/.*[.]php$"),
                    source.replace("^/index[.]php$", "^/index.php$"),
                    source.replace("disablereuse=on", "enablereuse=on"),
                    source.replace("CGIPassAuth On", "CGIPassAuth Off"),
                    source.replace("SetEnv proxy-sendcl 1\n", ""),
                    source.replace("SetEnv proxy-sendcl 1", "SetEnv arbitrary-command supplied"),
                    source.replace(
                        "AuthMerging Off\nRequire all granted\n</Proxy>",
                        "AuthMerging Off\nRequire all denied\n</Proxy>",
                    ),
                    source.replace("ProxyFCGIBackendType FPM", "ProxyFCGIBackendType GENERIC"),
                ]);
                invalid.push(php_source(
                    kind,
                    &root,
                    &mime,
                    endpoint,
                    true,
                    false,
                    "SetHandler application/x-httpd-php",
                )?);
            }
            SourceKind::Nginx => {
                let params = source
                    .lines()
                    .filter(|line| line.starts_with("fastcgi_param "))
                    .collect::<Vec<_>>()
                    .join("\n");
                let partial = source
                    .replacen(
                        &params,
                        &format!(
                            "fastcgi_param SCRIPT_FILENAME {:?};",
                            root.join("index.php")
                        ),
                        1,
                    )
                    .replacen("http {", &format!("http {{\n{params}\n"), 1);
                invalid.push(partial);
                invalid.extend([
                    source.replace("location = /index.php", "location ~ /.*[.]php"),
                    source.replace(
                        "fastcgi_next_upstream off",
                        "fastcgi_next_upstream error timeout",
                    ),
                    source.replace(
                        "fastcgi_request_buffering on",
                        "fastcgi_request_buffering off",
                    ),
                    source.replace("$remote_addr", "$http_x_forwarded_for"),
                    source.replace("$http_authorization", ""),
                    source.replace("fastcgi_param HTTP_PROXY \"\";", ""),
                    source.replace("$content_length", "$unresolved_length"),
                ]);
                invalid.push(php_source(
                    kind,
                    &root,
                    &mime,
                    endpoint,
                    true,
                    false,
                    "fastcgi_param SCRIPT_FILENAME /unapproved.php;",
                )?);
                invalid.push(php_source(
                    kind,
                    &root,
                    &mime,
                    endpoint,
                    true,
                    false,
                    "UnmappedSecurityRule deny;",
                )?);
            }
        }
        for (index, text) in invalid.into_iter().enumerate() {
            assert_ne!(text, source, "{kind:?} mutation {index} made no change");
            let report = inspect(&scratch, kind, &text)?;
            let profile = php_deployment(
                &report,
                scratch.path(),
                &target_root,
                &root.join("index.php"),
                &script,
                true,
            );
            let blocked = migration::compile(report, profile.as_bytes());
            assert!(
                blocked.candidate().is_none(),
                "{kind:?} mutation={index} issues={:?}",
                blocked.report.issues
            );
            assert!(!blocked.report.issues.is_empty());
        }
        let report = inspect(&scratch, kind, &source)?;
        let profile = php_deployment(
            &report,
            scratch.path(),
            &target_root,
            &root.join("unapproved.php"),
            &script,
            true,
        );
        let blocked = migration::compile(report, profile.as_bytes());
        assert!(blocked.candidate().is_none());
        assert!(
            blocked
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_PHP_PARAMETERS")
        );
    }
    Ok(())
}

#[test]
fn literal_redirects_emit_effective_routes_queries_headers_and_real_provenance() -> Result {
    let scratch = common::Scratch::new()?;
    for (kind, rules, count) in [
        (
            SourceKind::Apache,
            "Redirect 307 /specific https://destination.test/specific?fixed=1\nRedirect permanent / https://destination.test/all/",
            2,
        ),
        (
            SourceKind::Nginx,
            "return 308 https://destination.test/fixed?owned=1;",
            1,
        ),
        (
            SourceKind::Nginx,
            "location / {return https://destination.test/root;}\nlocation /group/ {return 307 https://destination.test/group;}\nlocation = /group/special {return 303 https://destination.test/special; add_header X-Local own always;}",
            3,
        ),
    ] {
        let source = redirect_source(kind, rules);
        let compiled = compile(&scratch, kind, &source)?;
        assert!(compiled.report.compatible, "{compiled:?}");
        let again = compile(&scratch, kind, &source)?;
        assert_eq!(compiled.candidate(), again.candidate());
        let report = inspect(&scratch, kind, &source)?;
        let profile = deployment(
            &report,
            scratch.path(),
            &[(scopes(&report)[0], "http://public.test")],
        )
        .replace("redirect_policy = 'zubio_redirect_v1'\n", "");
        let blocked = migration::compile(report, profile.as_bytes());
        assert!(blocked.candidate().is_none());
        assert!(
            blocked
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_REDIRECT_CONTRACT")
        );
        let output: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("missing redirects")?)?;
        assert!(output.get("upstreams").is_none());
        assert_eq!(output["sites"][0]["merge_slashes"].as_bool(), Some(true));
        let routes = output["sites"][0]["routes"]
            .as_array()
            .ok_or("missing routes")?;
        assert_eq!(routes.len(), count);
        for route in routes {
            assert_eq!(route["handler"]["kind"].as_str(), Some("redirect"));
            assert_eq!(
                route["handler"]["append_path"].as_bool(),
                Some(kind == SourceKind::Apache)
            );
            assert_eq!(
                route["handler"]["query"].as_str(),
                Some(if kind == SourceKind::Apache {
                    "preserve_if_absent"
                } else {
                    "discard"
                })
            );
        }
        for r in compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_REDIRECT_SUBSET")
        {
            assert!(
                r.generated
                    .iter()
                    .any(|p| p.contains(".routes[") && p.ends_with(".handler")),
                "{r:?}"
            );
        }
        let rendered = serde_json::to_string(&compiled.report)?;
        assert!(!rendered.contains("destination.test"));
        assert!(!format!("{compiled:?}").contains("destination.test"));
    }
    let root = scratch.path().join("public");
    scratch.write("public/index.html", "static unchanged")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        let source = match kind {
            SourceKind::Apache => static_source(
                kind,
                &root,
                &mime,
                "Header always set X-Common inherited\nRedirect 302 /moved https://destination.test/new",
            ),
            SourceKind::Nginx => nginx_locations(
                &static_source(kind, &root, &mime, ""),
                "location /moved/ {return 302 https://destination.test/new;}\nlocation = /fixed {return 301 https://destination.test/fixed; add_header X-Local own always;}",
            )?,
        };
        let report = inspect(&scratch, kind, &source)?;
        let profile = file_deployment(&report, scratch.path(), &root);
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        let output: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("missing mixed static")?)?;
        assert_eq!(
            output["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
            Some("static")
        );
        assert_eq!(
            output["sites"][0]["routes"][1]["handler"]["kind"].as_str(),
            Some("redirect")
        );
        let redirected = serde_json::to_string(&output["sites"][0]["routes"][1])?;
        assert!(
            !redirected.contains("x-static-policy"),
            "directory/root-location filters must not leak to an early redirect"
        );
        if kind == SourceKind::Apache {
            let inherited = compiled
                .report
                .rules
                .iter()
                .find(|r| r.code == "S_RESPONSE_HEADERS" && r.generated.len() == 2)
                .ok_or("missing inherited header pointers")?;
            assert_eq!(
                inherited.generated,
                [
                    "sites[0].routes[0].response_headers",
                    "sites[0].routes[1].response_headers"
                ]
            );
        }
    }
    let proxy = nginx_locations(
        &nginx(""),
        "location = /fixed {return 301 https://destination.test/fixed;}",
    )?;
    let compiled = compile(&scratch, SourceKind::Nginx, &proxy)?;
    assert!(compiled.report.compatible, "{compiled:?}");
    Ok(())
}

#[test]
fn redirect_conversion_blocks_phase_order_context_and_resource_ambiguity() -> Result {
    let scratch = common::Scratch::new()?;
    for (kind, rules) in [
        (
            SourceKind::Apache,
            "Redirect permanent / https://destination.test/root/\nRedirect /nested https://destination.test/nested",
        ),
        (
            SourceKind::Apache,
            "Redirect / https://destination.test/root/\nRedirect / https://other.test/root/",
        ),
        (
            SourceKind::Apache,
            "RedirectMatch ^/.* https://destination.test/new",
        ),
        (
            SourceKind::Apache,
            "Redirect 305 / https://destination.test/new/",
        ),
        (
            SourceKind::Apache,
            "Redirect 301 / https://destination.test",
        ),
        (SourceKind::Apache, "Redirect 301 / /new/"),
        (
            SourceKind::Apache,
            "Redirect / https://destination.test/new/\n<Location />\nAuthMerging Off\nRequire all denied\n</Location>",
        ),
        (
            SourceKind::Apache,
            "Redirect / https://destination.test/new/\nProxyPass / http://127.0.0.1:5880/ disablereuse=on",
        ),
        (
            SourceKind::Apache,
            "Redirect / https://destination.test/new/\nMergeSlashes Off",
        ),
        (
            SourceKind::Apache,
            "Redirect / https://destination.test/new/\nUnmappedSecurityRule deny",
        ),
        (
            SourceKind::Nginx,
            "return 301 https://destination.test/new; location / {return 302 https://other.test/new;}",
        ),
        (
            SourceKind::Nginx,
            "location / {return 301 https://destination.test/new; return 302 https://other.test/new;}",
        ),
        (
            SourceKind::Nginx,
            "location / {return 301 https://destination.test/new;} location /word {return 302 https://other.test/new;}",
        ),
        (
            SourceKind::Nginx,
            "location / {return 301 https://destination.test/new;} location ~ /word {return 302 https://other.test/new;}",
        ),
        (SourceKind::Nginx, "return 301 /new;"),
        (
            SourceKind::Nginx,
            "return 301 https://destination.test/$uri;",
        ),
        (
            SourceKind::Nginx,
            "return 301 https://destination.test/new; deny all;",
        ),
        (
            SourceKind::Nginx,
            "return 301 https://destination.test/new; merge_slashes off;",
        ),
        (
            SourceKind::Nginx,
            "location / {return 301 https://destination.test/new; proxy_pass http://127.0.0.1:5880;}",
        ),
        (
            SourceKind::Nginx,
            "location / {return 301 https://destination.test/new;} location = /fixed {return 301 https://destination.test/fixed; root /private;}",
        ),
        (
            SourceKind::Nginx,
            "return 301 https://destination.test/new; UnmappedSecurityRule deny;",
        ),
    ] {
        let blocked = compile(&scratch, kind, &redirect_source(kind, rules))?;
        assert!(!blocked.report.compatible, "{kind:?} {rules}");
        assert!(blocked.candidate().is_none(), "{blocked:?}");
        assert!(!blocked.report.issues.is_empty());
    }
    for count in [128, 129] {
        let mut rules = String::new();
        for n in 0..count - 1 {
            rules.push_str(&format!("Redirect /r{n} https://destination.test/new\n"));
        }
        rules.push_str("Redirect / https://destination.test/root/");
        let compiled = compile(
            &scratch,
            SourceKind::Apache,
            &redirect_source(SourceKind::Apache, &rules),
        )?;
        if count == 128 {
            assert!(compiled.report.compatible, "{compiled:?}");
        } else {
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_REDIRECT_BUDGET"),
                "{compiled:?}"
            );
        }
    }
    for count in [8, 9] {
        let target = format!("https://destination.test/{}", "x".repeat(8000));
        let mut rules = String::new();
        for n in 0..count - 1 {
            rules.push_str(&format!("Redirect /r{n} {target}\n"));
        }
        rules.push_str(&format!("Redirect / {target}"));
        let compiled = compile(
            &scratch,
            SourceKind::Apache,
            &redirect_source(SourceKind::Apache, &rules),
        )?;
        if count == 8 {
            assert!(compiled.report.compatible, "{compiled:?}");
        } else {
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_REDIRECT_BUDGET"),
                "{compiled:?}"
            );
        }
    }
    Ok(())
}
fn inspect(scratch: &common::Scratch, kind: SourceKind, text: &str) -> Result<Report> {
    let source = scratch.write("source/server.conf", text)?;
    Ok(discovery::inspect(Options {
        kind,
        source,
        root: Some(scratch.path().join("source")),
        snapshot_root: None,
        server_root: None,
        budgets: Budgets::default(),
    })?)
}
fn scopes(report: &Report) -> Vec<usize> {
    report
        .rules
        .iter()
        .filter(|r| {
            r.block && (r.directive.eq_ignore_ascii_case("virtualhost") || r.directive == "server")
        })
        .map(|r| r.id)
        .collect()
}
fn deployment(report: &Report, runtime: &Path, selections: &[(usize, &str)]) -> String {
    let mut text = format!(
        "schema_version = 1\nsource_sha256 = {:?}\nfrontend_policy = 'zubio_strict_v1'\nruntime_directory = {runtime:?}\nlistener = '127.0.0.1:19090'\n",
        report.source_sha256
    );
    for (scope, origin) in selections {
        text.push_str(&format!(
            "[[sites]]\nscope = {scope}\nmode = 'native'\npublic_origin = {origin:?}\n"
        ));
        if report.rules.iter().any(|r| {
            matches!(
                r.directive.to_ascii_lowercase().as_str(),
                "redirect" | "redirectpermanent" | "redirecttemp" | "return"
            )
        }) {
            text.push_str("redirect_policy = 'zubio_redirect_v1'\n");
        }
    }
    text
}
fn compile(
    scratch: &common::Scratch,
    kind: SourceKind,
    text: &str,
) -> Result<migration::Compilation> {
    let source = inspect(scratch, kind, text)?;
    let selected = scopes(&source)
        .into_iter()
        .map(|scope| (scope, "http://public.test"))
        .collect::<Vec<_>>();
    let profile = deployment(&source, scratch.path(), &selected);
    Ok(migration::compile(source, profile.as_bytes()))
}

fn fallback_deployment(report: &Report, runtime: &Path, scope: usize, endpoint: &str) -> String {
    let profile = deployment(report, runtime, &[(scope, "http://public.test")])
        .replace("mode = 'native'", "mode = 'apache_fallback'")
        .replace("redirect_policy = 'zubio_redirect_v1'\n", "");
    format!(
        "{profile}[sites.fallback]\nauthority_policy = 'validated_request'\nhttps_policy = 'trusted_forwarded'\nclient_ip_policy = 'trusted_forwarded'\napplication_policy = 'retained_apache'\n[sites.fallback.endpoint]\n{endpoint}\n"
    )
}

fn tls_material(
    scratch: &common::Scratch,
    _launch: &common::ProcessLock,
) -> Result<(PathBuf, PathBuf)> {
    let cert = scratch.path().join("cert.pem");
    let key = scratch.path().join("key.pem");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=public.test",
            "-addext",
            "subjectAltName=DNS:public.test",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(status.success());
    Ok((cert, key))
}

#[test]
fn static_conversion_requires_explicit_roots_and_preserves_file_policy_provenance() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.html", "fixture")?;
    let mime = scratch.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        let source = static_source(kind, &root, &mime, "");
        let report = inspect(&scratch, kind, &source)?;
        let profile = file_deployment(&report, scratch.path(), &root);
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        let candidate: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
        assert!(candidate.get("upstreams").is_none());
        let handler = &candidate["sites"][0]["routes"][0]["handler"];
        assert_eq!(handler["kind"].as_str(), Some("static"));
        assert_eq!(
            handler["representation"]["directory_redirect_status"].as_i64(),
            Some(301)
        );
        assert_eq!(handler["representation"]["etag"].as_bool(), Some(false));
        assert_eq!(handler["mime_types"]["html"].as_str(), Some("text/html"));
        for r in compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_STATIC_SUBSET")
        {
            assert_eq!(r.generated, ["sites[0].routes[0].handler"]);
        }
        let report = inspect(&scratch, kind, &source)?;
        let no_contract = deployment(
            &report,
            scratch.path(),
            &[(scopes(&report)[0], "http://public.test")],
        );
        let blocked = migration::compile(report, no_contract.as_bytes());
        assert!(!blocked.report.compatible);
        assert!(
            blocked
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_STATIC_CONTRACT")
        );
    }
    Ok(())
}

#[test]
fn unrepresented_static_handlers_overrides_contexts_and_mime_data_cannot_export() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.html", "fixture")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let apache_base = static_source(SourceKind::Apache, &root, &mime, "");
    let nginx_base = static_source(SourceKind::Nginx, &root, &mime, "");
    let rows = scratch.write(
        "source/rows.types",
        "text/html html; text/plain txt; text/css css;\n",
    )?;
    let included = nginx_base.replace(
        "types {text/html html; text/plain txt; text/css css;}",
        &format!("types {{include {rows:?};}}"),
    );
    let report = inspect(&scratch, SourceKind::Nginx, &included)?;
    let profile = file_deployment(&report, scratch.path(), &root);
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    for (kind, text) in [
        (
            SourceKind::Apache,
            apache_base.replacen("AllowOverride None", "AllowOverride All", 1),
        ),
        (
            SourceKind::Apache,
            apache_base.replacen("AllowOverrideList None", "AllowOverrideList Require", 1),
        ),
        (
            SourceKind::Apache,
            apache_base.replacen("Options None", "Options FollowSymLinks", 1),
        ),
        (
            SourceKind::Apache,
            apache_base.replace("AuthMerging Off", "AuthMerging And"),
        ),
        (
            SourceKind::Apache,
            apache_base.replace("Require all granted", "Require valid-user"),
        ),
        (
            SourceKind::Apache,
            apache_base.replace(
                "DirectoryIndex missing.html index.html",
                "DirectoryIndex index.php",
            ),
        ),
        (
            SourceKind::Apache,
            static_source(
                SourceKind::Apache,
                &root,
                &mime,
                "<Files private.txt>\nRequire all denied\n</Files>",
            ),
        ),
        (
            SourceKind::Apache,
            static_source(SourceKind::Apache, &root, &mime, "AddType"),
        ),
        (
            SourceKind::Apache,
            static_source(
                SourceKind::Apache,
                &root,
                &mime,
                "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
            ),
        ),
        (
            SourceKind::Nginx,
            nginx_base.replace("disable_symlinks on", "disable_symlinks off"),
        ),
        (
            SourceKind::Nginx,
            nginx_base.replace("autoindex off", "autoindex on"),
        ),
        (
            SourceKind::Nginx,
            nginx_base.replace("charset off", "charset utf-8"),
        ),
        (
            SourceKind::Nginx,
            static_source(
                SourceKind::Nginx,
                &root,
                &mime,
                "try_files $uri /index.html;",
            ),
        ),
        (
            SourceKind::Nginx,
            static_source(
                SourceKind::Nginx,
                &root,
                &mime,
                "types {text/html html; text/plain html;}",
            ),
        ),
    ] {
        let report = inspect(&scratch, kind, &text)?;
        let profile = file_deployment(&report, scratch.path(), &root);
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(!compiled.report.compatible, "accepted {text}: {compiled:?}");
        assert!(compiled.candidate().is_none());
    }
    let per_vhost = static_source(
        SourceKind::Apache,
        &root,
        &mime,
        "TypesConfig /unread/table.types",
    );
    let report = inspect(&scratch, SourceKind::Apache, &per_vhost)?;
    let profile = file_deployment(&report, scratch.path(), &root);
    assert!(
        !migration::compile(report, profile.as_bytes())
            .report
            .compatible
    );
    let alias = scratch.path().join("linked-root");
    std::os::unix::fs::symlink(&root, &alias)?;
    let report = inspect(&scratch, SourceKind::Apache, &apache_base)?;
    let profile = file_deployment(&report, scratch.path(), &alias);
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_STATIC_SYMLINKS")
    );
    for count in [4096, 4097] {
        let extensions = (0..count)
            .map(|i| format!("ext{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let text = nginx_base.replace(
            "types {text/html html; text/plain txt; text/css css;}",
            &format!("types {{text/plain {extensions};}}"),
        );
        let report = inspect(&scratch, SourceKind::Nginx, &text)?;
        let profile = file_deployment(&report, scratch.path(), &root);
        let compiled = migration::compile(report, profile.as_bytes());
        assert_eq!(compiled.report.compatible, count == 4096, "{compiled:?}");
        if count == 4097 {
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_MIME_BUDGET")
            );
        }
    }
    for data in [
        "application/x-httpd-php odd\n",
        "not-a-media-type txt\n",
        "text/plain txt # inline comment\n",
        "text/plain \u{a0}txt\n",
    ] {
        scratch.write("source/mime.types", data)?;
        let report = inspect(&scratch, SourceKind::Apache, &apache_base)?;
        let profile = file_deployment(&report, scratch.path(), &root);
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(!compiled.report.compatible);
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_MIME_DATA")
        );
    }
    Ok(())
}

#[test]
fn literal_response_header_conversion_preserves_real_pointers_and_empty_inheritance() -> Result {
    let scratch = common::Scratch::new()?;
    for (kind, source) in [
        (
            SourceKind::Apache,
            apache("Header always set X-Policy literal\nHeader onsuccess unset X-Old"),
        ),
        (
            SourceKind::Apache,
            apache("Header unset X-Policy\nHeader always set X-Policy literal"),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header X-Policy literal always;"),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header X-Policy '';").replacen(
                "http {",
                "http { add_header X-Policy parent;",
                1,
            ),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header_inherit off;").replacen(
                "http {",
                "http { add_header X-Policy parent;",
                1,
            ),
        ),
    ] {
        let compiled = compile(&scratch, kind, &source)?;
        assert!(compiled.report.compatible, "{compiled:?}");
        let candidate: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
        assert!(candidate["sites"][0]["routes"][0]["response_headers"].is_array());
        for rule in compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_RESPONSE_HEADERS")
        {
            assert_eq!(rule.generated, ["sites[0].routes[0].response_headers"]);
        }
    }
    let compiled = compile(
        &scratch,
        SourceKind::Apache,
        &apache(
            "Header unset X-Policy\nHeader always set X-Policy first\nHeader always set X-Policy last",
        ),
    )?;
    assert!(compiled.report.compatible);
    let candidate: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(
        candidate["sites"][0]["routes"][0]["response_headers"][0]["operation"].as_str(),
        Some("set")
    );
    assert_eq!(
        candidate["sites"][0]["routes"][0]["response_headers"][0]["value"].as_str(),
        Some("last")
    );
    Ok(())
}

#[test]
fn unresolved_response_header_forms_or_budgets_block_native_generation() -> Result {
    let scratch = common::Scratch::new()?;
    for (kind, extra) in [
        (SourceKind::Apache, "Header set X-Policy literal"),
        (
            SourceKind::Apache,
            "Header always set X-Policy literal env=PRIVATE",
        ),
        (SourceKind::Apache, "Header always set X-Policy \"%D\""),
        (SourceKind::Apache, "Header always append X-Policy literal"),
        (SourceKind::Apache, "Header always set Content-Length 9"),
        (SourceKind::Nginx, "add_header X-Policy $host;"),
        (SourceKind::Nginx, "add_header ETag literal;"),
        (SourceKind::Nginx, "add_header X-Policy literal sometimes;"),
        (
            SourceKind::Nginx,
            "add_header_inherit merge; add_header_inherit on;",
        ),
    ] {
        let source = if kind == SourceKind::Apache {
            apache(extra)
        } else {
            nginx(extra)
        };
        let compiled = compile(&scratch, kind, &source)?;
        assert!(!compiled.report.compatible, "accepted {extra}");
        assert!(compiled.candidate().is_none());
    }
    let many = (0..33)
        .map(|i| format!("add_header X-{i} literal;"))
        .collect::<Vec<_>>()
        .join("\n");
    let compiled = compile(&scratch, SourceKind::Nginx, &nginx(&many))?;
    assert!(!compiled.report.compatible);
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_HEADER_BUDGET")
    );
    let source = inspect(
        &scratch,
        SourceKind::Apache,
        &apache("Header always set X-Policy retained"),
    )?;
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:18081'\n",
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    assert!(
        !compiled
            .candidate()
            .ok_or("missing fallback")?
            .contains("response_headers")
    );
    assert!(
        compiled
            .report
            .rules
            .iter()
            .any(|r| r.code == "S_RESPONSE_HEADERS"
                && !r.retained_scopes.is_empty()
                && r.generated.is_empty())
    );
    Ok(())
}

#[test]
fn native_address_policies_have_real_generated_pointers_and_explicit_scopes() -> Result {
    let scratch = common::Scratch::new()?;
    for (kind, source) in [
        (
            SourceKind::Apache,
            apache("<Location />\nAuthMerging Off\nRequire all granted\n</Location>"),
        ),
        (
            SourceKind::Apache,
            apache("<Location />\nAuthMerging Off\nRequire all denied\n</Location>"),
        ),
        (
            SourceKind::Apache,
            apache("<Location />\nAuthMerging Off\nRequire ip 127.0.0.2 2001:db8::7\n</Location>"),
        ),
        (SourceKind::Nginx, nginx("allow 127.0.0.2; deny all;")),
        (SourceKind::Nginx, nginx("allow 127.0.0.2;")),
        (SourceKind::Nginx, nginx("satisfy all; deny all;")),
    ] {
        let compiled = compile(&scratch, kind, &source)?;
        assert!(compiled.report.compatible, "{compiled:?}");
        let candidate: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("no native candidate")?)?;
        assert!(candidate["sites"][0]["routes"][0]["access"].is_object());
        assert!(
            compiled
                .report
                .rules
                .iter()
                .any(|r| r.code == "S_ACCESS_SUBSET")
        );
        for rule in compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_ACCESS_SUBSET")
        {
            assert_eq!(rule.generated, ["sites[0].routes[0].access"]);
            assert!(rule.retained_scopes.is_empty());
        }
    }
    let inherited =
        nginx("deny 127.0.0.3;").replacen("http {", "http { allow 127.0.0.2; deny all;", 1);
    let compiled = compile(&scratch, SourceKind::Nginx, &inherited)?;
    assert!(compiled.report.compatible, "{compiled:?}");
    let candidate: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no inherited candidate")?)?;
    assert_eq!(
        candidate["sites"][0]["routes"][0]["access"]["deny"].as_array(),
        Some(&vec![serde_json::Value::String("127.0.0.3/32".into())])
    );
    assert!(
        candidate["sites"][0]["routes"][0]["access"]
            .get("allow")
            .is_none()
    );
    Ok(())
}

#[test]
fn unqualified_authorization_contexts_and_policies_cannot_generate_native_sites() -> Result {
    let scratch = common::Scratch::new()?;
    for source in [
        apache("<Location />\nRequire ip 127.0.0.2\n</Location>"),
        apache("<Location />\nAuthMerging And\nRequire ip 127.0.0.2\n</Location>"),
        apache("<Location /private>\nAuthMerging Off\nRequire all denied\n</Location>"),
        apache(
            "<Location />\nAuthMerging Off\nRequire ip 127.0.0.2\nRequire all granted\n</Location>",
        ),
        apache("<Location />\nAuthMerging Off\nRequire host trusted.test\n</Location>"),
        apache("<Location />\nAuthMerging Off\nRequire ip 127.0\n</Location>"),
        apache("<Location />\nAuthMerging Off\nRequire ip ::ffff:127.0.0.2\n</Location>"),
        apache(
            "<Location />\nAuthMerging Off\n<RequireAny>\nRequire all granted\n</RequireAny>\n</Location>",
        ),
        apache(
            "<Location />\nAuthMerging Off\nRequire all granted\n</Location>\n<Location />\nAuthMerging Off\nRequire all denied\n</Location>",
        ),
    ] {
        let compiled = compile(&scratch, SourceKind::Apache, &source)?;
        assert!(!compiled.report.candidate_ready, "{compiled:?}");
    }
    for extra in [
        "allow unix:;",
        "satisfy any;",
        "auth_basic fixture;",
        "allow ::ffff:127.0.0.2;",
        "allow trusted.test;",
        "satisfy all; satisfy all;",
    ] {
        let compiled = compile(&scratch, SourceKind::Nginx, &nginx(extra))?;
        assert!(!compiled.report.candidate_ready, "{compiled:?}");
    }
    let compiled = compile(
        &scratch,
        SourceKind::Nginx,
        &nginx(&"deny 127.0.0.2;".repeat(257)),
    )?;
    assert!(!compiled.report.candidate_ready);
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_ACCESS_BUDGET")
    );
    Ok(())
}

#[test]
fn explicit_fallback_retains_application_rules_without_claiming_translation() -> Result {
    let scratch = common::Scratch::new()?;
    let text = apache(
        "DocumentRoot /retained/application\n<Directory /retained/application>\nAllowOverride All\nRequire valid-user\n</Directory>\nRewriteRule ^ /index.php [L]\nHeader always set X-Fixture retained\nRemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 127.0.0.1",
    );
    assert!(
        !compile(&scratch, SourceKind::Apache, &text)?
            .report
            .candidate_ready
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let scope = scopes(&source)[0];
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        scope,
        "transport='tcp'\naddress='127.0.0.1:28080'",
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        compiled.report.compatible && compiled.report.candidate_ready,
        "{compiled:?}"
    );
    assert!(!compiled.report.deployable);
    let candidate = compiled.candidate().ok_or("missing fallback")?;
    assert!(candidate.contains("apache_fallback \"source_"));
    assert!(candidate.contains("authority \"public.test\""));
    assert!(!candidate.contains("request_target"));
    assert!(!candidate.contains("/retained/application"));
    let source_rule = compiled
        .report
        .source
        .rules
        .iter()
        .find(|r| r.directive == "Require")
        .ok_or("missing auth")?;
    let evaluated = compiled
        .report
        .rules
        .iter()
        .find(|r| r.rule == source_rule.id)
        .ok_or("missing mapping")?;
    assert_eq!(evaluated.disposition, discovery::Disposition::Blocking);
    assert_eq!(evaluated.retained_scopes, [scope]);
    assert!(evaluated.generated.is_empty());
    assert!(
        compiled.report.sites[0]
            .retained_rule_ids
            .contains(&source_rule.id)
    );
    Ok(())
}

#[test]
fn shared_application_policy_is_retained_only_for_selected_fallback_scopes() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "Require valid-user\n{}<VirtualHost 127.0.0.1:18080>\nServerName other.test\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n</VirtualHost>\n",
        apache("")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let ids = scopes(&source);
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        ids[0],
        "transport='tcp'\naddress='127.0.0.1:28080'",
    ) + &format!(
        "[[sites]]\nscope={}\nmode='native'\npublic_origin='http://other.test'\n",
        ids[1]
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        compiled.report.candidate_ready && !compiled.report.compatible,
        "{compiled:?}"
    );
    assert_eq!(
        compiled
            .report
            .sites
            .iter()
            .map(|s| s.candidate)
            .collect::<Vec<_>>(),
        [true, false]
    );
    let retained = compiled
        .report
        .rules
        .iter()
        .find(|r| r.rule == 1)
        .ok_or("missing global auth")?;
    assert_eq!(retained.affected_scopes, ids);
    assert_eq!(retained.retained_scopes, [ids[0]]);
    assert!(retained.generated.is_empty());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.rule == Some(1) && i.scope == Some(ids[1]))
    );
    assert!(
        !compiled
            .candidate()
            .ok_or("missing fallback")?
            .contains("other.test")
    );
    Ok(())
}

#[test]
fn fallback_cannot_waive_frontend_identity_tls_incomplete_source_or_contract() -> Result {
    let scratch = common::Scratch::new()?;
    for (kind, text) in [
        (SourceKind::Apache, apache("RemoteIPHeader X-Custom-Client")),
        (SourceKind::Apache, apache("RemoteIPProxyProtocol On")),
        (SourceKind::Apache, apache("SSLVerifyClient require")),
        (SourceKind::Apache, apache("Include missing.conf")),
        (
            SourceKind::Apache,
            apache("<IfModule ssl_module>\nSSLEngine On\n</IfModule>"),
        ),
        (
            SourceKind::Apache,
            apache("").replace("ServerName public.test", "ServerName ${PUBLIC_NAME}"),
        ),
        (
            SourceKind::Apache,
            apache("").replace(
                "Listen 127.0.0.1:18080",
                "Listen 127.0.0.1:18080\nListen 18080",
            ),
        ),
        (SourceKind::Nginx, nginx("")),
    ] {
        let source = inspect(&scratch, kind, &text)?;
        let profile = fallback_deployment(
            &source,
            scratch.path(),
            scopes(&source)[0],
            "transport='tcp'\naddress='127.0.0.1:28080'",
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(
            !compiled.report.candidate_ready && compiled.candidate().is_none(),
            "unexpected accepted {text}: {compiled:?}"
        );
    }
    let source = inspect(&scratch, SourceKind::Apache, &apache("Require valid-user"))?;
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:28080'",
    );
    for bad in [
        profile.replace("validated_request", "fixed"),
        profile.replace("client_ip_policy = 'trusted_forwarded'\n", ""),
        profile.replace("retained_apache", "ignore"),
        profile.replace("127.0.0.1:28080", "8.8.8.8:80"),
        profile.replace("127.0.0.1:28080", "127.0.0.1:19090"),
        profile.replace("mode = 'apache_fallback'", "mode = 'native'"),
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &apache("Require valid-user"))?;
        let compiled = migration::compile(source, bad.as_bytes());
        assert!(
            !compiled.report.candidate_ready && compiled.candidate().is_none(),
            "{compiled:?}"
        );
    }
    Ok(())
}

#[test]
fn fallback_limits_pool_and_unix_endpoint_remain_typed_and_preflighted() -> Result {
    let scratch = common::Scratch::new()?;
    let path = scratch.path().join("retained.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&path)?;
    let source = inspect(&scratch, SourceKind::Apache, &apache("Require valid-user"))?;
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        scopes(&source)[0],
        &format!("transport='unix'\npath={path:?}"),
    );
    let profile = profile.replace("[[sites]]", "[limits]\nbody_bytes=33554432\n[[sites]]")
        + "[sites.fallback.pool]\nreuse=true\nidle_connections=2\n";
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let candidate = zubio::config::parse(
        Path::new("candidate.toml"),
        compiled.candidate().ok_or("missing candidate")?,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(candidate.limits().body_bytes, 33554432);
    let upstream = candidate.upstreams().next().ok_or("no backend")?;
    assert!(upstream.pool.reuse);
    assert_eq!(upstream.pool.idle_connections, 2);
    drop(_listener);
    fs::remove_file(path)?;
    let source = inspect(&scratch, SourceKind::Apache, &apache("Require valid-user"))?;
    assert!(
        !migration::compile(source, profile.as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}

#[test]
fn apache_reverse_proxy_defaults_host_preservation_and_reuse_are_explicit_in_output() -> Result {
    let scratch = common::Scratch::new()?;
    for (host, option, expected_host, reuse) in [
        ("", "", "configured", true),
        ("ProxyPreserveHost On\n", "", "validated_request", true),
        (
            "ProxyPreserveHost oFf\n",
            " disablereuse=off",
            "configured",
            true,
        ),
        (
            "ProxyPreserveHost ON\n",
            " disablereuse=on",
            "validated_request",
            false,
        ),
    ] {
        let text = apache("")
            .replace("ProxyRequests Off\n", "")
            .replace("ProxyPreserveHost Off\n", host)
            .replace(" disablereuse=on", option);
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.candidate_ready, "{compiled:?}");
        let native: serde_json::Value = crate::parse_candidate(
            compiled
                .candidate()
                .ok_or("missing default-policy candidate")?,
        )?;
        assert_eq!(
            native["sites"][0]["routes"][0]["handler"]["authority_policy"].as_str(),
            Some(expected_host)
        );
        assert_eq!(
            native["upstreams"][0]["pool"]["reuse"].as_bool(),
            Some(reuse)
        );
        assert_eq!(
            native["upstreams"][0]["pool"]["idle_connections"].as_i64() == Some(0),
            !reuse
        );
    }
    let inherited = apache("ProxyPreserveHost Off").replace(
        "ProxyPreserveHost Off\n<VirtualHost",
        "ProxyPreserveHost On\n<VirtualHost",
    );
    let compiled = compile(&scratch, SourceKind::Apache, &inherited)?;
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    assert!(
        compiled
            .candidate()
            .ok_or("missing override candidate")?
            .contains("authority_policy configured")
    );
    for extra in [
        "ProxyPreserveHost invalid",
        "ProxyPreserveHost On\nProxyPreserveHost Off",
        "<IfModule unobserved_module>\nProxyRequests On\n</IfModule>",
        "<Location />\nProxyPreserveHost On\n</Location>",
        "ProxyPassReverse / http://127.0.0.1:5880/",
    ] {
        let text = apache(extra).replace("ProxyPreserveHost Off\n<VirtualHost", "<VirtualHost");
        assert!(
            compile(&scratch, SourceKind::Apache, &text)?
                .candidate()
                .is_none()
        );
    }
    for replacement in [
        "timeout=15",
        "disablereuse=off disablereuse=on",
        "enablereuse=on",
    ] {
        let text = apache("").replace("disablereuse=on", replacement);
        assert!(
            compile(&scratch, SourceKind::Apache, &text)?
                .candidate()
                .is_none()
        );
    }
    assert!(
        compile(
            &scratch,
            SourceKind::Apache,
            &apache("").replace("ProxyRequests Off", "ProxyRequests On")
        )?
        .candidate()
        .is_none()
    );
    Ok(())
}

#[test]
fn both_proxy_subsets_emit_deterministic_preflighted_candidates_and_provenance() -> Result {
    for (kind, text, target) in [
        (SourceKind::Apache, apache(""), "canonical"),
        (SourceKind::Nginx, nginx(""), "original"),
    ] {
        let scratch = common::Scratch::new()?;
        let first = compile(&scratch, kind, &text)?;
        assert!(
            first.report.compatible && first.report.candidate_ready,
            "{first:?}"
        );
        assert!(!first.report.deployable);
        if kind == SourceKind::Apache {
            let source = inspect(&scratch, kind, &text)?;
            let template = include_str!("../config/migration.example.toml")
                .replace(&"0".repeat(64), &source.source_sha256)
                .replace("\"/run/zubio-staging\"", &format!("{:?}", scratch.path()))
                .replace("public.example.test", "public.test");
            assert!(
                migration::compile(source, template.as_bytes())
                    .report
                    .compatible
            );
        }
        assert!(
            first
                .candidate()
                .ok_or("missing candidate")?
                .contains(&format!("request_target {target}"))
        );
        let second = compile(&scratch, kind, &text)?;
        assert_eq!(first.candidate(), second.candidate());
        assert_eq!(
            serde_json::to_vec(&first.report)?,
            serde_json::to_vec(&second.report)?
        );
        assert!(
            first
                .report
                .rules
                .iter()
                .all(|r| r.disposition == discovery::Disposition::Supported
                    && !r.generated.is_empty())
        );
        let output = scratch.path().join("export");
        first.write_output(&output)?;
        zubio::config::load(&output.join("zubio.conf"))
            .map_err(|_| "invalid candidate")?
            .preflight()
            .map_err(|_| "failed preflight")?;
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(output.join("report.json"))?)?;
        assert_eq!(report["candidate_ready"], true);
        assert!(output.join("provenance.json").is_file());
        assert_eq!(
            fs::read_to_string(scratch.path().join("source/server.conf"))?,
            text
        );
    }
    Ok(())
}

#[test]
fn unknown_security_rules_propagate_by_scope_and_blocked_proposals_never_enter_native() -> Result {
    let scratch = common::Scratch::new()?;
    let two = format!(
        "{}<VirtualHost 127.0.0.1:18080>\nServerName other.test\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n</VirtualHost>\n",
        apache("Require valid-user")
    );
    let source = inspect(&scratch, SourceKind::Apache, &two)?;
    let ids = scopes(&source);
    let profile = deployment(
        &source,
        scratch.path(),
        &[
            (ids[0], "http://public.test"),
            (ids[1], "http://other.test"),
        ],
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        !compiled.report.compatible && compiled.report.candidate_ready,
        "{compiled:?}"
    );
    assert_eq!(
        compiled
            .report
            .sites
            .iter()
            .map(|s| s.candidate)
            .collect::<Vec<_>>(),
        [false, true]
    );
    let rule = compiled
        .report
        .source
        .rules
        .iter()
        .find(|r| r.directive == "Require")
        .ok_or("missing rule")?;
    let mapped = compiled
        .report
        .rules
        .iter()
        .find(|r| r.rule == rule.id)
        .ok_or("missing evaluation")?;
    assert_eq!(mapped.affected_scopes, [ids[0]]);
    assert!(
        !compiled
            .candidate()
            .ok_or("no safe subset")?
            .contains("public.test")
    );
    let global = format!("Require valid-user\n{two}");
    let source = inspect(&scratch, SourceKind::Apache, &global)?;
    let ids = scopes(&source);
    let profile = deployment(
        &source,
        scratch.path(),
        &[
            (ids[0], "http://public.test"),
            (ids[1], "http://other.test"),
        ],
    );
    let blocked = migration::compile(source, profile.as_bytes());
    assert!(!blocked.report.candidate_ready && blocked.candidate().is_none());
    assert!(
        blocked
            .report
            .sites
            .iter()
            .all(|site| !site.issue_ids.is_empty())
    );
    Ok(())
}

#[test]
fn nginx_scalar_and_header_array_inheritance_and_location_precedence_fail_closed() -> Result {
    let scratch = common::Scratch::new()?;
    let good = compile(&scratch, SourceKind::Nginx, &nginx(""))?;
    assert!(good.report.compatible);
    for text in [
        nginx("proxy_set_header Host override.test;"),
        nginx("").replace(
            "proxy_http_version 1.1;",
            "proxy_http_version 1.1; proxy_http_version 1.1;",
        ),
        nginx("").replace(
            "server_name public.test;",
            "server_name public.test; location /admin { deny all; }",
        ),
        nginx("if ($request_method) { deny all; }"),
        nginx("auth_basic 'private';"),
        nginx("").replace("proxy_next_upstream off;", ""),
        nginx("").replace("proxy_redirect off;", "proxy_redirect default;"),
        nginx("").replace("events { worker_connections 64; }", ""),
        format!("proxy_http_version 1.1;\n{}", nginx("")),
    ] {
        let compiled = compile(&scratch, SourceKind::Nginx, &text)?;
        assert!(
            !compiled.report.candidate_ready && compiled.candidate().is_none(),
            "{compiled:?}"
        );
    }
    let headers = compile(
        &scratch,
        SourceKind::Nginx,
        &nginx("proxy_set_header Host override.test; proxy_set_header Connection close;"),
    )?;
    assert!(headers.report.compatible, "{headers:?}");
    assert!(
        headers
            .candidate()
            .ok_or("missing candidate")?
            .contains("authority \"override.test\"")
    );
    Ok(())
}

#[test]
fn credentials_targets_filesystem_rules_conditions_and_incomplete_includes_block_without_leaks()
-> Result {
    let scratch = common::Scratch::new()?;
    for (kind, text) in [
        (
            SourceKind::Apache,
            apache("").replace(
                "http://127.0.0.1:5880/",
                "http://user:fixture-secret@127.0.0.1:5880/",
            ),
        ),
        (
            SourceKind::Apache,
            apache("<DirectoryMatch ^/private>\nRequire all granted\n</DirectoryMatch>"),
        ),
        (
            SourceKind::Apache,
            apache("ProxyPass /another http://127.0.0.1:5881/ disablereuse=on"),
        ),
        (
            SourceKind::Apache,
            format!(
                "<IfModule mod_authz_core.c>\nRequire valid-user\n</IfModule>\n{}",
                apache("")
            ),
        ),
        (
            SourceKind::Apache,
            apache("").replace("127.0.0.1:5880/", "203.0.113.1:5880/"),
        ),
        (
            SourceKind::Nginx,
            nginx("").replace(
                "http://127.0.0.1:5880;",
                "http://127.0.0.1:5880/replacement/;",
            ),
        ),
        (
            SourceKind::Nginx,
            nginx("").replace("http://127.0.0.1:5880;", "http://group_name;"),
        ),
        (
            SourceKind::Nginx,
            nginx("").replace("http://127.0.0.1:5880;", "http://127.0.0.1:70000;"),
        ),
        (
            SourceKind::Nginx,
            format!("include required-missing.conf;\n{}", nginx("")),
        ),
        (
            SourceKind::Nginx,
            nginx("proxy_set_header Authorization 'Bearer fixture-secret';"),
        ),
    ] {
        let compiled = compile(&scratch, kind, &text)?;
        assert!(
            !compiled.report.candidate_ready && compiled.candidate().is_none(),
            "{compiled:?}"
        );
        let json = serde_json::to_string(&compiled.report)?;
        assert!(
            !json.contains("fixture-secret") && !format!("{compiled:?}").contains("fixture-secret")
        );
    }
    Ok(())
}

#[test]
fn socket_transport_and_authority_remain_distinct_in_both_source_dialects() -> Result {
    let scratch = common::Scratch::new()?;
    let path = scratch.path().join("backend.sock");
    let _socket = std::os::unix::net::UnixListener::bind(&path)?;
    let path = path.to_str().ok_or("socket encoding")?;
    for (kind, text) in [
        (
            SourceKind::Apache,
            apache("").replace(
                "http://127.0.0.1:5880/",
                &format!("unix:{path}|http://backend.test:8080/"),
            ),
        ),
        (
            SourceKind::Nginx,
            nginx("").replace("http://127.0.0.1:5880;", &format!("http://unix:{path};")),
        ),
    ] {
        let compiled = compile(&scratch, kind, &text)?;
        assert!(compiled.report.compatible, "{compiled:?}");
        let native = compiled.candidate().ok_or("missing candidate")?;
        assert!(native.contains("unix \"") && native.contains(path));
        assert!(native.contains("authority \"backend.test"));
        assert!(native.contains("reuse false"));
    }
    let replaced = nginx("").replace(
        "http://127.0.0.1:5880;",
        &format!("http://unix:{path}:/changed/;"),
    );
    assert!(
        compile(&scratch, SourceKind::Nginx, &replaced)?
            .candidate()
            .is_none()
    );
    fs::remove_file(path)?;
    let missing = nginx("").replace("http://127.0.0.1:5880;", &format!("http://unix:{path};"));
    assert!(
        compile(&scratch, SourceKind::Nginx, &missing)?
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn literal_address_cohorts_keep_equal_names_separate_without_flattening_exports() -> Result {
    let scratch = common::Scratch::new()?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        for address in ["127.0.0.2:18080", "[::1]:18080"] {
            let text = match kind {
                SourceKind::Apache => format!(
                    "{}<VirtualHost {address}>\nServerName PUBLIC.TEST\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n</VirtualHost>\n",
                    apache("").replace(
                        "Listen 127.0.0.1:18080",
                        &format!("Listen 127.0.0.1:18080\nListen {address}")
                    )
                ),
                SourceKind::Nginx => {
                    nginx("")
                        .strip_suffix("\n}\n")
                        .ok_or("missing HTTP close")?
                        .to_owned()
                        + &format!(
                            "server {{listen {address};server_name PUBLIC.TEST;location / {{proxy_pass http://127.0.0.1:5881;}}}}\n}}\n"
                        )
                }
            };
            for selection in 0..2 {
                let source = inspect(&scratch, kind, &text)?;
                let ids = scopes(&source);
                let profile = deployment(
                    &source,
                    scratch.path(),
                    &[(ids[selection], "http://public.test")],
                );
                let compiled = migration::compile(source, profile.as_bytes());
                assert!(
                    compiled.report.candidate_ready,
                    "{kind:?} selection={selection}: {compiled:?}"
                );
                assert!(
                    !compiled
                        .report
                        .issues
                        .iter()
                        .any(|i| i.code == "E_HOST_SELECTION")
                );
            }
            let source = inspect(&scratch, kind, &text)?;
            let ids = scopes(&source);
            let profile = deployment(
                &source,
                scratch.path(),
                &[
                    (ids[0], "http://public.test"),
                    (ids[1], "http://public.test"),
                ],
            );
            let compiled = migration::compile(source, profile.as_bytes());
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_LISTENER_COHORT")
            );
        }
        let text = match kind {
            SourceKind::Apache => format!(
                "{}<VirtualHost [::ffff:127.0.0.1]:18080>\nServerName public.test\n</VirtualHost>\n",
                apache("")
            ),
            SourceKind::Nginx => {
                nginx("")
                    .strip_suffix("\n}\n")
                    .ok_or("missing HTTP close")?
                    .to_owned()
                    + "server {listen [::ffff:127.0.0.1]:18080;server_name public.test;}\n}\n"
            }
        };
        let source = inspect(&scratch, kind, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_HOST_SELECTION")
        );
    }
    Ok(())
}

#[test]
fn unknown_names_fence_only_resolved_cohorts_but_unknown_bindings_stay_global() -> Result {
    let scratch = common::Scratch::new()?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        for address in ["127.0.0.1:18080", "127.0.0.2:18080", "127.0.0.1:18081"] {
            let text = match kind {
                SourceKind::Apache => format!(
                    "{}<VirtualHost {address}>\nServerName other.test\n<IfModule unknown_module>\nServerAlias public.test\n</IfModule>\n</VirtualHost>\n",
                    apache("")
                ),
                SourceKind::Nginx => {
                    nginx("")
                        .strip_suffix("\n}\n")
                        .ok_or("missing HTTP close")?
                        .to_owned()
                        + &format!("server {{listen {address};server_name *.test;}}\n}}\n")
                }
            };
            let source = inspect(&scratch, kind, &text)?;
            let selected = scopes(&source)[0];
            let profile = deployment(&source, scratch.path(), &[(selected, "http://public.test")]);
            let compiled = migration::compile(source, profile.as_bytes());
            assert_eq!(
                compiled.report.candidate_ready,
                address != "127.0.0.1:18080",
                "{kind:?} {address}: {compiled:?}"
            );
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_HOST_SELECTION")
            );
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .filter(|i| i.code == "E_HOST_SELECTION")
                    .all(|i| i.scope.is_some())
            );
        }
        let text = match kind {
            SourceKind::Apache => format!(
                "{}<VirtualHost backend.test:18080>\nServerName other.test\n</VirtualHost>\n",
                apache("")
            ),
            SourceKind::Nginx => {
                nginx("")
                    .strip_suffix("\n}\n")
                    .ok_or("missing HTTP close")?
                    .to_owned()
                    + "server {listen backend.test:18080;server_name other.test;}\n}\n"
            }
        };
        let source = inspect(&scratch, kind, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_HOST_SELECTION" && i.scope.is_none())
        );
    }
    let source = inspect(
        &scratch,
        SourceKind::Apache,
        &format!("ServerAlias global-unknown.test\n{}", apache("")),
    )?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_HOST_SELECTION" && i.scope.is_none())
    );
    Ok(())
}

#[test]
fn apache_default_addresses_share_fallback_names_without_shadowing_exact_addresses() -> Result {
    let scratch = common::Scratch::new()?;
    for wildcard in [
        "_default_:18080",
        "_DEFAULT_:018080",
        "*:18080",
        "0.0.0.0:18080",
        "[::]:18080",
    ] {
        let text = format!("<VirtualHost {wildcard}>\n</VirtualHost>\n{}", apache(""));
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let ids = scopes(&source);
        let profile = deployment(&source, scratch.path(), &[(ids[1], "http://public.test")]);
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.candidate_ready, "{wildcard}: {compiled:?}");
        assert!(
            compiled
                .report
                .issues
                .iter()
                .filter(|i| i.code == "E_HOST_SELECTION")
                .all(|i| i.scope == Some(ids[0]))
        );
        let text = format!(
            "{}<VirtualHost {wildcard}>\nServerName other.test\n</VirtualHost>\n<VirtualHost *:18080>\nServerName OTHER.test\n</VirtualHost>\n",
            apache("")
        );
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let ids = scopes(&source);
        let profile = deployment(&source, scratch.path(), &[(ids[0], "http://public.test")]);
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.candidate_ready, "{wildcard}: {compiled:?}");
        assert_eq!(
            compiled
                .report
                .issues
                .iter()
                .filter(|i| i.code == "E_HOST_SELECTION")
                .count(),
            2
        );
    }
    Ok(())
}

#[test]
fn virtual_host_needs_an_address_and_unqualified_scoped_or_wild_ports_fail_closed() -> Result {
    let scratch = common::Scratch::new()?;
    for address in [
        "18080",
        "127.0.0.1",
        "_default_",
        "_default_:*",
        "*:*",
        "[fe80::1%2]:18080",
        "127.0.0.1:0",
        "127.0.0.1:18080 127.0.0.2:18080",
    ] {
        let text = apache("").replace(
            "<VirtualHost 127.0.0.1:18080>",
            &format!("<VirtualHost {address}>"),
        );
        let compiled = compile(&scratch, SourceKind::Apache, &text)?;
        assert!(compiled.candidate().is_none(), "{address}");
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_SOURCE_LISTENER"),
            "{address}: {compiled:?}"
        );
    }
    let text = nginx("")
        .strip_suffix("\n}\n")
        .ok_or("missing HTTP close")?
        .to_owned()
        + "server {listen 18080 default_server;server_name one.test;}\nserver {listen 0.0.0.0:18080 default_server;server_name two.test;}\n}\n";
    let source = inspect(&scratch, SourceKind::Nginx, &text)?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_SOURCE_STRUCTURE")
    );
    Ok(())
}

#[test]
fn unknown_name_fences_are_linear_in_site_count() -> Result {
    let scratch = common::Scratch::new()?;
    let mut text = apache("");
    for site in 0..64 {
        text.push_str(&format!("<VirtualHost 127.0.0.1:18080>\nServerName site{site}.test\n<IfModule unknown_module>\nServerAlias public.test\n</IfModule>\n</VirtualHost>\n"));
    }
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let ids = scopes(&source);
    let profile = deployment(&source, scratch.path(), &[(ids[0], "http://public.test")]);
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert_eq!(
        compiled
            .report
            .issues
            .iter()
            .filter(|i| i.code == "E_HOST_SELECTION")
            .count(),
        ids.len()
    );
    assert!(
        compiled
            .report
            .issues
            .iter()
            .filter(|i| i.code == "E_HOST_SELECTION")
            .all(|i| i.scope.is_some())
    );
    Ok(())
}

#[test]
fn disjoint_source_ports_keep_same_named_sites_separate() -> Result {
    let scratch = common::Scratch::new()?;
    // A declared VirtualHost is not itself a Listen directive. Its explicit
    // different port cannot shadow the selected site even while it is dormant.
    let dormant = format!(
        "{}<VirtualHost 127.0.0.1:18081>\nServerName public.test\n</VirtualHost>\n",
        apache("")
    );
    let source = inspect(&scratch, SourceKind::Apache, &dormant)?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    assert!(
        !compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_HOST_SELECTION")
    );
    for (kind, text) in [
        (
            SourceKind::Apache,
            format!(
                "{}<VirtualHost 127.0.0.1:18081>\nServerName public.test\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n</VirtualHost>\n",
                apache("").replace("Listen 127.0.0.1:18080", "Listen 18080\nListen *:018081")
            ),
        ),
        (
            SourceKind::Nginx,
            nginx("")
                .strip_suffix("\n}\n")
                .ok_or("missing fixture HTTP close")?
                .to_owned()
                + "\nserver {listen 18081;server_name PUBLIC.TEST;location / {proxy_pass http://127.0.0.1:5881;}}\n}\n",
        ),
    ] {
        for selected in 0..2 {
            let source = inspect(&scratch, kind, &text)?;
            let ids = scopes(&source);
            let profile = deployment(
                &source,
                scratch.path(),
                &[(ids[selected], "http://public.test")],
            );
            let compiled = migration::compile(source, profile.as_bytes());
            assert!(
                compiled.report.candidate_ready,
                "{kind:?} selection={selected}: {compiled:?}"
            );
            assert!(
                !compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_HOST_SELECTION")
            );
            let config: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
            assert_eq!(config["sites"].as_array().ok_or("missing sites")?.len(), 1);
            assert_eq!(
                config["upstreams"][0]["endpoint"]["address"].as_str(),
                Some(if selected == 0 {
                    "127.0.0.1:5880"
                } else {
                    "127.0.0.1:5881"
                })
            );
        }
        let source = inspect(&scratch, kind, &text)?;
        let ids = scopes(&source);
        let profile = deployment(
            &source,
            scratch.path(),
            &[
                (ids[0], "http://public.test"),
                (ids[1], "http://public.test"),
            ],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_LISTENER_COHORT")
        );
    }
    Ok(())
}

#[test]
fn apache_listen_protocol_labels_preserve_binding_and_frontend_policy_fences() -> Result {
    let scratch = common::Scratch::new()?;
    for listen in [
        "Listen 127.0.0.1:18080 http",
        "Listen 18080 HTTP",
        "Listen *:018080 HtTp",
        "Listen 127.0.0.1:18080 https",
    ] {
        let text = apache("").replace("Listen 127.0.0.1:18080", listen);
        for fallback in [false, true] {
            let source = inspect(&scratch, SourceKind::Apache, &text)?;
            let scope = scopes(&source)[0];
            let profile = if fallback {
                fallback_deployment(
                    &source,
                    scratch.path(),
                    scope,
                    "transport='tcp'\naddress='127.0.0.1:28080'",
                )
            } else {
                deployment(&source, scratch.path(), &[(scope, "http://public.test")])
            };
            let compiled = migration::compile(source, profile.as_bytes());
            assert!(compiled.report.candidate_ready, "{listen}: {compiled:?}");
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("missing listener candidate")?)?;
            assert!(!native["listeners"][0]["https"].as_bool().unwrap_or(false));
        }
    }
    for listen in [
        "Listen 18080 other-protocol",
        "Listen 18080 http extra",
        "Listen 18080 \"\"",
        "Listen backend.test:18080 http",
        "Listen 0 https",
        "Listen 18080 http\nListen *:018080 https",
        "Listen 18080 http\nListen 127.0.0.1:18080 other-protocol",
        "Listen 18080 http\nListen 127.0.0.1:18080 http extra",
        "Listen 18080 http\n<IfModule unobserved_module>\nListen 18080 https\n</IfModule>",
    ] {
        let text = apache("").replace("Listen 127.0.0.1:18080", listen);
        for fallback in [false, true] {
            let source = inspect(&scratch, SourceKind::Apache, &text)?;
            let scope = scopes(&source)[0];
            let profile = if fallback {
                fallback_deployment(
                    &source,
                    scratch.path(),
                    scope,
                    "transport='tcp'\naddress='127.0.0.1:28080'",
                )
            } else {
                deployment(&source, scratch.path(), &[(scope, "http://public.test")])
            };
            let compiled = migration::compile(source, profile.as_bytes());
            assert!(compiled.candidate().is_none(), "{listen}: {compiled:?}");
        }
    }
    Ok(())
}

#[test]
fn source_port_separation_cannot_hide_ambiguous_names_or_listeners() -> Result {
    let scratch = common::Scratch::new()?;
    for second in [
        "<VirtualHost 127.0.0.1:018080>\nServerName PUBLIC.TEST\n</VirtualHost>",
        "<VirtualHost 127.0.0.1:18080>\nServerName *.test\n</VirtualHost>",
        "<VirtualHost backend.test:18081>\nServerName other.test\n</VirtualHost>",
        "<VirtualHost 127.0.0.1:18081 127.0.0.2:18081>\nServerName other.test\n</VirtualHost>",
        "<IfModule optional_module>\n<VirtualHost 127.0.0.1:18081>\nServerName other.test\n</VirtualHost>\n</IfModule>",
    ] {
        let text = format!(
            "{}\n{second}\n",
            apache("").replace("Listen 127.0.0.1:18080", "Listen 18080\nListen 18081")
        );
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none(), "{compiled:?}");
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_HOST_SELECTION")
        );
    }
    for replacement in ["Listen 18080\nListen *:018080", "Listen 18081"] {
        let text = apache("").replace("Listen 127.0.0.1:18080", replacement);
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = fallback_deployment(
            &source,
            scratch.path(),
            scopes(&source)[0],
            "transport='tcp'\naddress='127.0.0.1:28080'",
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_SOURCE_LISTENER")
        );
    }
    for second in [
        "listen 127.0.0.1:018080;server_name public.test;",
        "listen 127.0.0.1:18080;server_name *.test;",
        "listen 18081;listen 18082;server_name other.test;",
        "listen backend.test:18081;server_name other.test;",
    ] {
        let text = nginx("")
            .strip_suffix("\n}\n")
            .ok_or("missing fixture HTTP close")?
            .to_owned()
            + &format!("server {{{second}location / {{proxy_pass http://127.0.0.1:5881;}}}}\n}}\n");
        let source = inspect(&scratch, SourceKind::Nginx, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none(), "{compiled:?}");
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_HOST_SELECTION")
        );
    }
    Ok(())
}

#[test]
fn explicit_absence_guards_retain_active_access_and_block_unmapped_authentication() -> Result {
    let scratch = common::Scratch::new()?;
    for requirement in ["ip 192.0.2.0/24", "valid-user"] {
        let text = apache(&format!(
            "<Location />\nAuthMerging Off\n<IfModule !missing_module>\nRequire {requirement}\n</IfModule>\n</Location>\n<IfModule missing_module>\nProxyRequests On\n</IfModule>"
        ));
        let base = inspect(&scratch, SourceKind::Apache, &text)?;
        let evidence = serde_json::to_vec(&serde_json::json!({"schema_version":3,
            "source_sha256":base.source_sha256,"server_sha256":"b".repeat(64),
            "observation_sha256":"c".repeat(64),"loaded_modules":["core_module"],
            "module_aliases":[],"absent_modules":[{"source_name":"missing_module",
                "server_sha256":"b".repeat(64),"observation_sha256":"d".repeat(64),
                "module_inventory_sha256":"e".repeat(64)}]}))?;
        let report = discovery::inspect_with_modules(
            Options {
                kind: SourceKind::Apache,
                source: scratch.path().join("source/server.conf"),
                root: Some(scratch.path().join("source")),
                snapshot_root: None,
                server_root: None,
                budgets: Budgets::default(),
            },
            &evidence,
        )?;
        let scope = scopes(&report)[0];
        let profile = deployment(&report, scratch.path(), &[(scope, "http://public.test")]);
        let compiled = migration::compile(report, profile.as_bytes());
        if requirement == "valid-user" {
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.scope == Some(scope))
            );
        } else {
            assert!(
                compiled.report.candidate_ready && compiled.report.compatible,
                "{compiled:?}"
            );
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
            assert_eq!(
                native["sites"][0]["routes"][0]["access"]["allow"][0].as_str(),
                Some("192.0.2.0/24")
            );
        }
    }
    Ok(())
}

#[test]
fn observed_module_guards_use_effective_scope_without_waiving_application_policy() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "LoadModule fixture_module modules/not-executed.so\n<IfModule fixture_module>\n{}\n</IfModule>\n<IfModule !fixture_module>\n<VirtualHost 127.0.0.1:18080>\nServerName *.test\n</VirtualHost>\n</IfModule>\n",
        apache("Require valid-user")
    );
    let base = inspect(&scratch, SourceKind::Apache, &text)?;
    let evidence = serde_json::to_vec(&serde_json::json!({"schema_version":1,
        "source_sha256":base.source_sha256, "server_sha256":"b".repeat(64),
        "observation_sha256":"c".repeat(64), "loaded_modules":["fixture_module"]}))?;
    let source = discovery::inspect_with_modules(
        Options {
            kind: SourceKind::Apache,
            source: scratch.path().join("source/server.conf"),
            root: Some(scratch.path().join("source")),
            snapshot_root: None,
            server_root: None,
            budgets: Budgets::default(),
        },
        &evidence,
    )?;
    let scope = scopes(&source)[0];
    let original_parent = source.rules[scope - 1].parent;
    assert!(original_parent.is_some());
    assert_eq!(scopes(&source).len(), 1);
    let native_profile = deployment(&source, scratch.path(), &[(scope, "http://public.test")]);
    let native = migration::compile(source.clone(), native_profile.as_bytes());
    assert!(native.candidate().is_none());
    let auth = source
        .rules
        .iter()
        .find(|r| r.directive == "Require")
        .ok_or("missing auth")?
        .id;
    assert!(
        native
            .report
            .issues
            .iter()
            .any(|i| i.rule == Some(auth) && i.scope == Some(scope))
    );
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        scope,
        "transport='tcp'\naddress='127.0.0.1:28080'",
    );
    let fallback = migration::compile(source, profile.as_bytes());
    assert!(fallback.report.candidate_ready, "{fallback:?}");
    assert_eq!(
        fallback.report.source.rules[scope - 1].parent,
        original_parent
    );
    assert!(fallback.report.sites[0].retained_rule_ids.contains(&auth));
    assert!(
        fallback
            .report
            .rules
            .iter()
            .find(|r| r.rule == auth)
            .ok_or("missing auth mapping")?
            .generated
            .is_empty()
    );
    assert!(
        !fallback
            .candidate()
            .ok_or("missing fallback")?
            .contains("fixture_module")
    );
    Ok(())
}

#[test]
fn apache_canonical_name_hints_preserve_origin_without_changing_binding() -> Result {
    let scratch = common::Scratch::new()?;
    for (name, origin) in [
        ("PUBLIC.test:00080", "http://public.test"),
        ("HTTP://PUBLIC.test", "http://public.test"),
        ("http://public.test:8080", "http://public.test:8080"),
    ] {
        let text = apache("ServerAlias alias.test")
            .replace("ServerName public.test", &format!("ServerName {name}"));
        for fallback in [false, true] {
            let source = inspect(&scratch, SourceKind::Apache, &text)?;
            let scope = scopes(&source)[0];
            let profile = if fallback {
                fallback_deployment(
                    &source,
                    scratch.path(),
                    scope,
                    "transport='tcp'\naddress='127.0.0.1:28080'",
                )
                .replace("http://public.test", origin)
            } else {
                deployment(&source, scratch.path(), &[(scope, origin)])
            };
            let compiled = migration::compile(source, profile.as_bytes());
            assert!(
                compiled.report.compatible,
                "{name} fallback={fallback}: {compiled:?}"
            );
            let config: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("missing canonical candidate")?)?;
            assert_eq!(
                config["sites"][0]["names"]
                    .as_array()
                    .ok_or("missing names")?,
                &[
                    serde_json::Value::String("public.test".into()),
                    serde_json::Value::String("alias.test".into())
                ]
            );
            for wrong in ["http://alias.test", "http://public.test:8081"] {
                if wrong.ends_with(":8081")
                    && !name.rsplit('/').next().is_some_and(|s| s.contains(':'))
                {
                    continue;
                }
                let source = inspect(&scratch, SourceKind::Apache, &text)?;
                let compiled =
                    migration::compile(source, profile.replace(origin, wrong).as_bytes());
                assert!(compiled.candidate().is_none());
                assert!(
                    compiled
                        .report
                        .issues
                        .iter()
                        .any(|i| i.code == "E_PUBLIC_ORIGIN"),
                    "{compiled:?}"
                );
            }
        }
        let second = "<VirtualHost 127.0.0.1:18080>\nServerName public.test:9090\n</VirtualHost>\n";
        let source = inspect(&scratch, SourceKind::Apache, &format!("{text}{second}"))?;
        let profile = deployment(&source, scratch.path(), &[(scopes(&source)[0], origin)]);
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_HOST_SELECTION")
        );
    }
    for name in [
        "public.test:",
        "public.test:0",
        "public.test:65536",
        "public.test:80junk",
        "public.test:+80",
        "http://public.test/path",
        "ftp://public.test",
        "user@public.test",
        "[::1]:80",
        "public.test extra.test",
    ] {
        let text = apache("").replace("ServerName public.test", &format!("ServerName {name}"));
        let compiled = compile(&scratch, SourceKind::Apache, &text)?;
        assert!(compiled.candidate().is_none(), "{name}");
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_SITE_NAMES"),
            "{name}: {compiled:?}"
        );
    }
    Ok(())
}

#[test]
fn unselected_apache_suffix_aliases_prove_disjointness_without_native_wildcards() -> Result {
    let scratch = common::Scratch::new()?;
    for host in [
        "public.test",
        "other.test",
        "notother.test",
        "one.other.test",
        "one.two.other.test",
    ] {
        for suffix_first in [false, true] {
            let selected =
                apache("").replace("ServerName public.test", &format!("ServerName {host}"));
            let other = "<VirtualHost 127.0.0.1:18080>\nServerName unrelated.test\nServerAlias *.OTHER.test\n</VirtualHost>\n";
            let text = if suffix_first {
                format!("{other}{selected}")
            } else {
                format!("{selected}{other}")
            };
            let source = inspect(&scratch, SourceKind::Apache, &text)?;
            let ids = scopes(&source);
            let scope = ids[usize::from(suffix_first)];
            let origin = format!("http://{host}");
            let profile = deployment(&source, scratch.path(), &[(scope, &origin)]);
            let compiled = migration::compile(source, profile.as_bytes());
            let overlap = host.ends_with(".other.test");
            assert_eq!(
                compiled.report.candidate_ready, !overlap,
                "{host} first={suffix_first}: {compiled:?}"
            );
            let issues: Vec<_> = compiled
                .report
                .issues
                .iter()
                .filter(|i| i.code == "E_HOST_SELECTION")
                .collect();
            assert_eq!(issues.len(), if overlap { 2 } else { 0 });
            assert!(issues.iter().all(|i| i.scope.is_some()));
            let source = inspect(&scratch, SourceKind::Apache, &text)?;
            let scope = ids[usize::from(!suffix_first)];
            let profile = fallback_deployment(
                &source,
                scratch.path(),
                scope,
                "transport='tcp'\naddress='127.0.0.1:28080'",
            )
            .replace("http://public.test", "http://unrelated.test");
            let compiled = migration::compile(source, profile.as_bytes());
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_SITE_NAMES")
            );
        }
    }
    Ok(())
}

#[test]
fn known_unselected_conflicts_and_unknown_names_are_scoped_to_their_cohort() -> Result {
    let scratch = common::Scratch::new()?;
    for (first, second, count) in [
        ("ServerName other.test", "ServerName OTHER.test:80", 2),
        (
            "ServerName one.test\nServerAlias *.other.test",
            "ServerName two.test\nServerAlias *.sub.other.test",
            2,
        ),
        (
            "ServerName one.test\nServerAlias *.other.test",
            "ServerName two.test\nServerAlias *.notother.test",
            0,
        ),
    ] {
        let text = format!(
            "{}<VirtualHost 127.0.0.1:18080>\n{first}\n</VirtualHost>\n<VirtualHost 127.0.0.1:18080>\n{second}\n</VirtualHost>\n",
            apache("")
        );
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.candidate_ready, "{compiled:?}");
        let issues: Vec<_> = compiled
            .report
            .issues
            .iter()
            .filter(|i| i.code == "E_HOST_SELECTION")
            .collect();
        assert_eq!(issues.len(), count);
        assert!(
            issues
                .iter()
                .all(|i| i.scope.is_some_and(|s| s != compiled.report.sites[0].scope))
        );
    }
    for alias in [
        "*other.test",
        "one.*.test",
        "?.other.test",
        "[ab].other.test",
        "${UNKNOWN}",
        "",
    ] {
        let text = format!(
            "{}<VirtualHost 127.0.0.1:18080>\nServerName other.test\nServerAlias {alias}\n</VirtualHost>\n",
            apache("")
        );
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_HOST_SELECTION"
                    && i.scope == Some(compiled.report.sites[0].scope)),
            "{alias}: {compiled:?}"
        );
    }
    let text = format!(
        "{}<VirtualHost 127.0.0.1:18080>\nServerName other.test\n<IfModule unknown_module>\nServerAlias public.test\n</IfModule>\n</VirtualHost>\n",
        apache("")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled.report.issues.iter().any(
            |i| i.code == "E_HOST_SELECTION" && i.scope == Some(compiled.report.sites[0].scope)
        )
    );
    Ok(())
}

#[test]
fn legacy_section_review_does_not_invent_unknown_names_or_authorize_conversion() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "{}<VirtualHost 127.0.0.1:18080> # legacy annotation\nServerName other.test\n</VirtualHost>\n",
        apache("")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let ids = scopes(&source);
    let profile = deployment(&source, scratch.path(), &[(ids[0], "http://public.test")]);
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    assert!(
        !compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_HOST_SELECTION")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        ids[1],
        "transport='tcp'\naddress='127.0.0.1:28080'",
    )
    .replace("http://public.test", "http://other.test");
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_FALLBACK_IDENTITY")
    );
    Ok(())
}

#[test]
fn wildcard_ownership_comparison_budget_blocks_the_complete_selection() -> Result {
    let scratch = common::Scratch::new()?;
    let mut text = apache("");
    for site in 0..8 {
        text.push_str(&format!(
            "<VirtualHost 127.0.0.1:18080>\nServerName site{site}.test\nServerAlias"
        ));
        for alias in 0..80 {
            text.push_str(&format!(" *.s{site}a{alias}.test"));
        }
        text.push_str("\n</VirtualHost>\n");
    }
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_HOST_BUDGET" && i.scope.is_none()),
        "{compiled:?}"
    );
    Ok(())
}

#[test]
fn source_binding_and_complete_host_ownership_prevent_stale_or_ambiguous_selection() -> Result {
    let scratch = common::Scratch::new()?;
    let source = inspect(&scratch, SourceKind::Apache, &apache(""))?;
    let id = scopes(&source)[0];
    let profile = deployment(&source, scratch.path(), &[(id, "http://public.test")]);
    let changed = inspect(&scratch, SourceKind::Apache, &apache("Require valid-user"))?;
    let compiled = migration::compile(changed, profile.as_bytes());
    assert_eq!(compiled.report.issues[0].code, "E_DEPLOYMENT_BINDING");
    assert!(compiled.candidate().is_none());
    for profile in [
        profile.replace("zubio_strict_v1", "ignore-all"),
        profile.replace("mode = 'native'", "mode = 'fallback'"),
        profile.replace("scope = 4", "scope = 9999"),
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &apache(""))?;
        assert!(
            migration::compile(source, profile.as_bytes())
                .candidate()
                .is_none()
        );
    }
    let text = format!(
        "{}<VirtualHost 127.0.0.1:18080>\nServerName public.test\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n</VirtualHost>\n",
        apache("")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let first = scopes(&source)[0];
    let profile = deployment(&source, scratch.path(), &[(first, "http://public.test")]);
    let blocked = migration::compile(source, profile.as_bytes());
    assert!(
        blocked
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_HOST_SELECTION")
    );
    assert!(blocked.candidate().is_none());
    Ok(())
}

#[test]
fn export_is_private_create_new_and_outside_the_source_namespace() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let scratch = common::Scratch::new()?;
    let compiled = compile(&scratch, SourceKind::Apache, &apache(""))?;
    let inside = scratch.path().join("source/export");
    assert!(compiled.write_output(&inside).is_err() && !inside.exists());
    let output = scratch.path().join("export");
    compiled.write_output(&output)?;
    assert_eq!(fs::metadata(&output)?.permissions().mode() & 0o777, 0o700);
    let before = fs::read(output.join("zubio.conf"))?;
    for name in ["zubio.conf", "report.json", "provenance.json"] {
        assert_eq!(
            fs::metadata(output.join(name))?.permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(compiled.write_output(&output).is_err());
    let alias = scratch.path().join("alias");
    std::os::unix::fs::symlink(&output, &alias)?;
    assert!(compiled.write_output(&alias).is_err());
    assert_eq!(fs::read(output.join("zubio.conf"))?, before);
    let blocked = compile(&scratch, SourceKind::Apache, &apache("Require valid-user"))?;
    let output = scratch.path().join("blocked");
    blocked.write_output(&output)?;
    assert!(!output.join("zubio.conf").exists());
    assert!(output.join("report.json").is_file());
    Ok(())
}

#[test]
fn literal_tls_material_is_referenced_and_preflighted_without_exporting_keys() -> Result {
    let launch = common::process_lock();
    let scratch = common::Scratch::new()?;
    let (cert, key) = tls_material(&scratch, &launch)?;
    let key_before = fs::read(&key)?;
    for (kind, text) in [
        (
            SourceKind::Apache,
            apache(&format!(
                "SSLEngine On\nSSLCertificateFile {}\nSSLCertificateKeyFile {}",
                cert.display(),
                key.display()
            )),
        ),
        (
            SourceKind::Nginx,
            nginx("").replace(
                "listen 127.0.0.1:18080;",
                &format!(
                    "listen 127.0.0.1:18080 ssl; ssl_certificate {}; ssl_certificate_key {};",
                    cert.display(),
                    key.display()
                ),
            ),
        ),
    ] {
        let source = inspect(&scratch, kind, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "https://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        assert!(
            compiled
                .candidate()
                .ok_or("missing TLS candidate")?
                .contains(" https\n")
        );
        let json = serde_json::to_string(&compiled.report)?;
        assert!(!json.contains("BEGIN PRIVATE KEY"));
        assert_eq!(fs::read(&key)?, key_before);

        if kind == SourceKind::Apache {
            for protocol in ["http", "HtTpS"] {
                let explicit = text.replace(
                    "Listen 127.0.0.1:18080",
                    &format!("Listen 127.0.0.1:18080 {protocol}"),
                );
                let source = inspect(&scratch, kind, &explicit)?;
                let profile = deployment(
                    &source,
                    scratch.path(),
                    &[(scopes(&source)[0], "https://public.test")],
                );
                assert!(
                    migration::compile(source, profile.as_bytes())
                        .report
                        .candidate_ready
                );
                let implicit = explicit.replace("SSLEngine On\n", "");
                let source = inspect(&scratch, kind, &implicit)?;
                let profile = deployment(
                    &source,
                    scratch.path(),
                    &[(scopes(&source)[0], "https://public.test")],
                );
                assert!(
                    migration::compile(source, profile.as_bytes())
                        .candidate()
                        .is_none()
                );
            }
            for name in ["public.test:443", "https://PUBLIC.test:0443"] {
                let canonical =
                    text.replace("ServerName public.test", &format!("ServerName {name}"));
                for (origin, ready) in [
                    ("https://public.test", true),
                    ("https://public.test:8081", false),
                    ("http://public.test", false),
                ] {
                    let source = inspect(&scratch, kind, &canonical)?;
                    let profile =
                        deployment(&source, scratch.path(), &[(scopes(&source)[0], origin)]);
                    let compiled = migration::compile(source, profile.as_bytes());
                    assert_eq!(
                        compiled.report.candidate_ready, ready,
                        "{name} {origin}: {compiled:?}"
                    );
                }
            }
        }
        let paired = match kind {
            SourceKind::Apache => format!(
                "{}<VirtualHost 127.0.0.1:18081>\nServerName public.test\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n</VirtualHost>\n",
                text.replace(
                    "Listen 127.0.0.1:18080",
                    "Listen 127.0.0.1:18080\nListen 127.0.0.1:18081"
                )
            ),
            SourceKind::Nginx => {
                text.strip_suffix("\n}\n")
                    .ok_or("missing fixture HTTP close")?
                    .to_owned()
                    + "server {listen 127.0.0.1:18081;server_name public.test;location / {proxy_pass http://127.0.0.1:5881;}}\n}\n"
            }
        };
        for (selection, origin, https) in [
            (0, "https://public.test", true),
            (1, "http://public.test", false),
        ] {
            let source = inspect(&scratch, kind, &paired)?;
            let profile = deployment(
                &source,
                scratch.path(),
                &[(scopes(&source)[selection], origin)],
            );
            let compiled = migration::compile(source, profile.as_bytes());
            assert!(
                compiled.report.candidate_ready,
                "{kind:?} {origin}: {compiled:?}"
            );
            assert!(
                !compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_HOST_SELECTION")
            );
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("missing paired candidate")?)?;
            assert_eq!(
                native["listeners"][0]["https"].as_bool().unwrap_or(false),
                https
            );
            assert_eq!(native["sites"][0].get("tls").is_some(), https);
            assert_eq!(fs::read(&key)?, key_before);
        }
    }
    fs::remove_file(&key)?;
    let source = inspect(
        &scratch,
        SourceKind::Apache,
        &apache(&format!(
            "SSLEngine On\nSSLCertificateFile {}\nSSLCertificateKeyFile {}",
            cert.display(),
            key.display()
        )),
    )?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "https://public.test")],
    );
    assert!(
        migration::compile(source, profile.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn apache_separate_certificate_chain_is_preserved_without_waiving_invalid_material() -> Result {
    let launch = common::process_lock();
    let scratch = common::Scratch::new()?;
    let (cert, key) = tls_material(&scratch, &launch)?;
    let chain = scratch.path().join("chain.pem");
    fs::copy(&cert, &chain)?;
    let text = apache(&format!(
        "SSLEngine On\nSSLCertificateFile {}\nSSLCertificateKeyFile {}\nSSLCertificateChainFile {}",
        cert.display(),
        key.display(),
        chain.display()
    ));
    for fallback in [false, true] {
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let scope = scopes(&source)[0];
        let profile = if fallback {
            fallback_deployment(
                &source,
                scratch.path(),
                scope,
                "transport='tcp'\naddress='127.0.0.1:5881'",
            )
            .replace("http://public.test", "https://public.test")
        } else {
            deployment(&source, scratch.path(), &[(scope, "https://public.test")])
        };
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.candidate_ready, "{compiled:?}");
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
        assert_eq!(
            native["sites"][0]["tls"]["chain_certificate"].as_str(),
            chain.to_str()
        );
    }
    for changed in [
        text.replace("SSLEngine On", "SSLEngine Off"),
        text.replace(
            &format!("SSLCertificateChainFile {}", chain.display()),
            "SSLCertificateChainFile relative.pem",
        ),
        text.replace(
            &format!("SSLCertificateChainFile {}", chain.display()),
            &format!(
                "SSLCertificateChainFile {}\nSSLCertificateChainFile {}",
                chain.display(),
                chain.display()
            ),
        ),
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &changed)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "https://public.test")],
        );
        assert!(
            migration::compile(source, profile.as_bytes())
                .candidate()
                .is_none()
        );
    }
    fs::write(chain, "invalid chain material")?;
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "https://public.test")],
    );
    let blocked = migration::compile(source, profile.as_bytes());
    assert!(blocked.candidate().is_none());
    assert!(
        blocked
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_NATIVE_PREFLIGHT")
    );
    Ok(())
}

#[test]
fn trusted_client_ip_conversion_binds_list_bytes_and_requires_explicit_policy() -> Result {
    let scratch = common::Scratch::new()?;
    let list = scratch.write(
        "source/trusted-proxies.txt",
        "# fixture proxy networks\n203.0.113.0/24\n2001:db8::/32\n",
    )?;
    let text = apache(&format!(
        "RemoteIPHeader CF-Connecting-IP\nRemoteIPTrustedProxyList {}",
        list.display()
    ));
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    assert_eq!(source.proxy_files.len(), 1);
    let serialized = serde_json::to_string(&source)?;
    assert!(!serialized.contains("203.0.113.0/24"));
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let blocked = migration::compile(source.clone(), profile.as_bytes());
    assert!(blocked.candidate().is_none());
    assert!(
        blocked
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_REMOTEIP_CONTRACT")
    );
    let approved = format!("{profile}client_ip_policy='zubio_remoteip_v1'\n");
    let compiled = migration::compile(source.clone(), approved.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(
        native["sites"][0]["client_ip"]["header"].as_str(),
        Some("cf-connecting-ip")
    );
    assert_eq!(
        native["sites"][0]["client_ip"]["trusted_proxies"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    for r in compiled
        .report
        .rules
        .iter()
        .filter(|r| r.code == "S_REMOTEIP_SUBSET")
    {
        assert_eq!(r.generated, ["sites[0].client_ip"]);
    }
    fs::write(&list, "198.51.100.0/24\n")?;
    let changed = inspect(&scratch, SourceKind::Apache, &text)?;
    assert_ne!(source.source_sha256, changed.source_sha256);
    assert!(
        migration::compile(changed, approved.as_bytes())
            .candidate()
            .is_none()
    );
    for invalid in [
        "",
        "proxy.example.test\n",
        "0.0.0.0/0\n",
        "203.0.113.1/24\n",
        "::ffff:203.0.113.0/120\n",
    ] {
        fs::write(&list, invalid)?;
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "client_ip_policy='zubio_remoteip_v1'\n";
        assert!(
            migration::compile(source, profile.as_bytes())
                .candidate()
                .is_none(),
            "{invalid}"
        );
    }
    fs::remove_file(&list)?;
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    assert!(source.rules.iter().any(|r| r.code == "E_REMOTEIP_SOURCE"));
    Ok(())
}

#[test]
fn trusted_client_ip_conversion_preserves_vhost_trust_replacement_and_rejects_unsafe_variants()
-> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "RemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 192.0.2.0/24\n{}",
        apache("RemoteIPTrustedProxy 203.0.113.0/24")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    ) + "client_ip_policy='zubio_remoteip_v1'\n";
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(
        native["sites"][0]["client_ip"]["trusted_proxies"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        native["sites"][0]["client_ip"]["trusted_proxies"][0].as_str(),
        Some("203.0.113.0/24")
    );
    for text in [
        apache("RemoteIPHeader CF-Connecting-IP"),
        apache("RemoteIPTrustedProxy 203.0.113.0/24"),
        apache("RemoteIPHeader Authorization\nRemoteIPTrustedProxy 203.0.113.0/24"),
        apache("RemoteIPHeader CF-Connecting-IP\nRemoteIPInternalProxy 127.0.0.1"),
        apache(
            "RemoteIPHeader CF-Connecting-IP\nRemoteIPHeader X-Real-IP\nRemoteIPTrustedProxy 203.0.113.0/24",
        ),
        apache(
            "RemoteIPHeader CF-Connecting-IP\nRemoteIPTrustedProxy 203.0.113.0/24\n<Location />\nRemoteIPTrustedProxy 198.51.100.0/24\n</Location>",
        ),
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "client_ip_policy='zubio_remoteip_v1'\n";
        assert!(
            migration::compile(source, profile.as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn cli_exports_only_explicit_dry_runs_and_rejects_overwrite_and_missing_contract() -> Result {
    let _launch = common::process_lock();
    let scratch = common::Scratch::new()?;
    let source = inspect(&scratch, SourceKind::Apache, &apache(""))?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let contract = scratch.write("deployment.toml", &profile)?;
    let output = scratch.path().join("export");
    let cli = || {
        let mut command = Command::new(common::tool_binary("zubio-migrate"));
        command
            .args(["apache", "--source"])
            .arg(scratch.path().join("source/server.conf"));
        command
    };
    assert_eq!(cli().arg("--dry-run").output()?.status.code(), Some(2));
    let invoke = || {
        let mut command = cli();
        command
            .args(["--dry-run", "--json", "--output"])
            .arg(&output)
            .arg("--deployment")
            .arg(&contract);
        command
    };
    let result = invoke().output()?;
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(json["candidate_ready"], true);
    assert_eq!(json["deployable"], false);
    assert_eq!(invoke().output()?.status.code(), Some(3));
    assert_eq!(invoke().arg("--inspect").output()?.status.code(), Some(2));
    Ok(())
}

#[path = "migration_root_denial/mod.rs"]
mod root_denial_migration;

#[path = "migration_client_ip_header/mod.rs"]
mod client_ip_header_migration;
#[path = "migration_http_pool/mod.rs"]
mod http_pool_migration;
#[path = "migration_read_only/mod.rs"]
mod read_only_migration;
