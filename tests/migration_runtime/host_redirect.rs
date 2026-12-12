use super::*;
use std::os::unix::fs::PermissionsExt;

const CONDITIONAL: &str = r#"RewriteEngine On
RewriteCond %{HTTP_HOST} ^alias\.test(?::80)?$ [NC]
RewriteCond %{THE_REQUEST} "\s(/[^\s?]*)"
RewriteRule ^ https://alias.test%1 [R=301,L,NE]"#;
const FALLBACK: &str = r#"RewriteCond %{THE_REQUEST} "\s(/[^\s?]*)"
RewriteRule ^ https://public.test%1 [R=301,L,NE]"#;

#[test]
fn host_redirect_cannot_promote_directory_authentication_across_its_early_response_phase() -> Result
{
    let scratch = common::Scratch::new()?;
    let private = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.html", "protected fixture")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let hash = bcrypt::hash_with_salt(b"fixture-password", 4, [8; 16])
        .map_err(|_| "fixture hash failed")?
        .format_for_version(bcrypt::Version::TwoY);
    let users = private.write("users", &format!("fixture:{hash}\n"))?;
    fs::set_permissions(&users, fs::Permissions::from_mode(0o600))?;
    let launch = common::process_lock();
    let (cert, key) = tls_material(&scratch, &launch)?;
    drop(launch);
    let base=static_source(SourceKind::Apache,&root,&mime,&format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}"))
        .replace("ServerAlias alias.test\n", "")
        .replace("Require all granted", "AuthType Basic\nAuthName \"Private fixture\"\nAuthUserFile /legacy/private/users\nRequire valid-user");
    for early_redirect in [false, true] {
        let text = if early_redirect {
            base.replace(
                "SSLEngine On",
                &format!(
                    "{}\nSSLEngine On",
                    CONDITIONAL.replace("alias\\.test(?::80)?$", "public\\.test(?::443)?$")
                ),
            )
        } else {
            base.clone()
        };
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let mut profile = deployment(
            &report,
            scratch.path(),
            &[(scopes(&report)[0], "https://public.test")],
        );
        if early_redirect {
            profile += "redirect_policy='zubio_redirect_v1'\nredirect_rewrite_policy='zubio_host_redirect_v1'\n";
        }
        profile += &format!(
            "[sites.files]\nroot={root:?}\nrepresentation_policy='zubio_static_v1'\n[sites.files.basic_auth]\nparameter_policy='zubio_basic_auth_bcrypt_v1'\nsource_user_file='/legacy/private/users'\nuser_file={users:?}\n"
        );
        let compiled = migration::compile(report, profile.as_bytes());
        if early_redirect {
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_AUTH_CONTRACT"),
                "issues={:?}",
                compiled.report.issues
            );
        } else {
            assert!(
                compiled.report.compatible,
                "issues={:?}",
                compiled.report.issues
            );
        }
    }
    Ok(())
}

#[test]
fn host_redirect_tls_port_and_certificate_policy_remain_active() -> Result {
    let launch = common::process_lock();
    let scratch = common::Scratch::new()?;
    let (cert, key) = tls_material(&scratch, &launch)?;
    let text = apache(&format!(
        "SSLEngine On\nSSLCertificateFile {}\nSSLCertificateKeyFile {}\n{}",
        cert.display(),
        key.display(),
        CONDITIONAL.replace("alias\\.test(?::80)?$", "public\\.test(?::443)?$")
    ));
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&report, &scratch).replace("http://public.test", "https://public.test")
        + "proxy_policy='zubio_proxy_paths_v1'\n";
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["hosts"][0].as_str(),
        Some("public.test")
    );
    assert_eq!(
        native["sites"][0]["tls"]["certificate"].as_str(),
        cert.to_str()
    );
    let changed = text.replace("(?::443)?$", "(?::80)?$");
    let report = inspect(&scratch, SourceKind::Apache, &changed)?;
    let profile = contract(&report, &scratch).replace("http://public.test", "https://public.test")
        + "proxy_policy='zubio_proxy_paths_v1'\n";
    assert!(
        migration::compile(report, profile.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

fn contract(report: &Report, scratch: &common::Scratch) -> String {
    deployment(
        report,
        scratch.path(),
        &[(scopes(report)[0], "http://public.test")],
    ) + "redirect_policy='zubio_redirect_v1'\nredirect_rewrite_policy='zubio_host_redirect_v1'\n"
}

#[test]
fn host_redirect_and_fallback_keep_separate_names_targets_and_provenance() -> Result {
    let scratch = common::Scratch::new()?;
    let text = apache(&format!(
        "ServerAlias alias.test\n{CONDITIONAL}\n{FALLBACK}"
    ))
    .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on\n", "");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&report, &scratch);
    let compiled = migration::compile(report.clone(), profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    let routes = native["sites"][0]["routes"]
        .as_array()
        .ok_or("routes missing")?;
    assert_eq!(routes.len(), 2);
    assert!(routes[0].get("hosts").is_none());
    assert_eq!(
        routes[0]["handler"]["location"].as_str(),
        Some("https://public.test/")
    );
    assert_eq!(routes[1]["hosts"][0].as_str(), Some("alias.test"));
    assert_eq!(
        routes[1]["handler"]["location"].as_str(),
        Some("https://alias.test/")
    );
    for r in report
        .rules
        .iter()
        .filter(|r| r.directive.starts_with("Rewrite"))
    {
        let row = compiled
            .report
            .rules
            .iter()
            .find(|row| row.rule == r.id)
            .ok_or("provenance missing")?;
        assert!(
            row.inactive_scopes.is_empty() && row.generated.iter().any(|p| p.ends_with(".handler"))
        );
    }
    for missing in [
        "redirect_policy='zubio_redirect_v1'\n",
        "redirect_rewrite_policy='zubio_host_redirect_v1'\n",
    ] {
        assert!(
            migration::compile(report.clone(), profile.replace(missing, "").as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn host_redirect_precedes_qualified_root_and_specific_proxy_paths_without_claiming_them_inactive()
-> Result {
    let scratch = common::Scratch::new()?;
    let text=apache(&format!("ServerAlias alias.test\n{CONDITIONAL}"))
        .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on", "ProxyPass /api/ http://127.0.0.1:5881/api/\nProxyPass / http://127.0.0.1:5880/ disablereuse=on");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&report, &scratch) + "proxy_policy='zubio_proxy_paths_v1'\n";
    let compiled = migration::compile(report.clone(), profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    let routes = native["sites"][0]["routes"]
        .as_array()
        .ok_or("routes missing")?;
    assert_eq!(routes.len(), 3);
    assert_eq!(routes[0]["hosts"][0].as_str(), Some("alias.test"));
    assert_eq!(routes[0]["handler"]["kind"].as_str(), Some("redirect"));
    assert_eq!(
        routes
            .iter()
            .filter(|r| r["handler"]["kind"].as_str() == Some("proxy"))
            .count(),
        2
    );
    for r in report.rules.iter().filter(|r| r.directive == "ProxyPass") {
        let row = compiled
            .report
            .rules
            .iter()
            .find(|row| row.rule == r.id)
            .ok_or("proxy provenance missing")?;
        assert!(
            row.inactive_scopes.is_empty() && row.generated.iter().any(|p| p.ends_with(".handler"))
        );
    }
    assert!(
        migration::compile(
            report,
            profile
                .replace("proxy_policy='zubio_proxy_paths_v1'\n", "")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    Ok(())
}

#[test]
fn host_redirect_contract_rejects_unknown_hosts_ports_conditions_and_extra_phases() -> Result {
    let scratch = common::Scratch::new()?;
    for rewrite in [
        CONDITIONAL.replace("alias\\.test", "outside\\.test"),
        CONDITIONAL.replace("alias\\.test", ".*\\.test"),
        CONDITIONAL.replace("(?::80)?$", "(?::443)?$"),
        CONDITIONAL.replace("(?::80)?$", ":80$"),
        CONDITIONAL.replace("[NC]", "[NC,OR]"),
        CONDITIONAL.replace("%{HTTP_HOST}", "%{HTTP:X-Forwarded-Host}"),
        CONDITIONAL.replace("%{THE_REQUEST}", "%{REQUEST_URI}"),
        CONDITIONAL.replace("https://alias.test%1", "https://alias.test/path%1"),
        CONDITIONAL.replace("R=301", "R=302"),
        format!("{FALLBACK}\n{CONDITIONAL}"),
        format!("{CONDITIONAL}\nRewriteRule .* /app [L]"),
        format!("{CONDITIONAL}\nRedirect permanent / https://public.test/"),
        format!("{CONDITIONAL}\n{FALLBACK}\n{FALLBACK}"),
        format!("{CONDITIONAL}\nRewriteOptions Inherit"),
    ] {
        let text = apache(&format!("ServerAlias alias.test\n{rewrite}"));
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = contract(&report, &scratch) + "proxy_policy='zubio_proxy_paths_v1'\n";
        assert!(
            migration::compile(report, profile.as_bytes())
                .candidate()
                .is_none(),
            "unqualified rewrite: {rewrite}"
        );
    }
    let report = inspect(
        &scratch,
        SourceKind::Apache,
        &apache(&format!(
            "ServerAlias alias.test\n{CONDITIONAL}\n{FALLBACK}"
        )),
    )?;
    assert!(
        migration::compile(
            report.clone(),
            (contract(&report, &scratch) + "proxy_policy='zubio_proxy_paths_v1'\n").as_bytes()
        )
        .candidate()
        .is_none()
    );
    Ok(())
}
