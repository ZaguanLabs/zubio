use super::*;

pub(super) const REASON: &str = "qualified_apache_translate_redirect_skips_later_phases";
pub(super) fn late() -> &'static str {
    concat!(
        "<DirectoryMatch /\\.(git|svn|hg)(/|$)>\nRequire all denied\n</DirectoryMatch>\n",
        "IndexOptions FancyIndexing HTMLTable VersionSort\nAddIcon /icons/text.png .txt\n",
        "AddOutputFilter INCLUDES .shtml\nMIMEMagicFile /unopened/magic\n",
        "AddHandler cgi-script .cgi\nScriptAlias /cgi-tools/ /unopened/cgi/\nUserDir disabled\n",
        "<FilesMatch \\.(php|phar)$>\nSetHandler proxy:unix:/unopened/fpm.sock|fcgi://localhost\n</FilesMatch>\n",
        "<Directory /unopened/*/public>\nAllowOverride FileInfo AuthConfig Limit Indexes\nOptions MultiViews Indexes SymLinksIfOwnerMatch IncludesNoExec\nRequire method GET POST OPTIONS\n</Directory>\n",
        "<Location /internal>\nRequire local\n</Location>\n",
        "SetEnvIfNoCase Authorization (.+) HTTP_AUTHORIZATION=$1\n",
    )
}
fn text(extra: &str) -> String {
    apache(extra).replace(
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
        "Redirect permanent / https://public.test/",
    )
}
fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "redirect_phase_policy='zubio_early_redirect_v1'\n"
}

#[test]
fn early_redirect_contract_is_scoped_preserves_source_and_never_emits_late_handlers() -> Result {
    let s = common::Scratch::new()?;
    for global in [false, true] {
        let text = if global {
            late().to_owned() + &text("")
        } else {
            text(late())
        };
        let r = inspect(
            &s,
            SourceKind::Apache,
            &(text
                + "<VirtualHost 127.0.0.1:18080>\nServerName other.test\nDocumentRoot /unapproved\n</VirtualHost>\n"),
        )?;
        let scope = scopes(&r)[0];
        let other = scopes(&r)[1];
        let sha = r.source_sha256.clone();
        let old = migration::compile(
            r.clone(),
            deployment(&r, s.path(), &[(scope, "http://public.test")]).as_bytes(),
        );
        assert!(!old.report.candidate_ready);
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(
            c.report.candidate_ready,
            "{:?} {:?}",
            c.report.issues, c.report.native_diagnostics
        );
        assert_eq!(c.report.source.source_sha256, sha);
        let rows: Vec<_> = c
            .report
            .rules
            .iter()
            .filter(|row| row.inactive_reason == Some(REASON))
            .collect();
        assert_eq!(rows.len(), 17);
        assert!(rows.iter().all(|row| row.inactive_scopes == [scope]
            && !row.inactive_scopes.contains(&other)
            && row.mapped_scopes.is_empty()
            && row.generated.is_empty()
            && row.retained_scopes.is_empty()));
        let capture = c
            .report
            .rules
            .iter()
            .find(|row| r.rules[row.rule - 1].directive == "SetEnvIfNoCase")
            .ok_or("capture")?;
        assert_eq!(capture.inactive_scopes, [scope]);
        assert_eq!(
            capture.inactive_reason,
            Some("qualified_apache_translate_redirect_has_no_authorization_environment_consumer")
        );
        let native = c.candidate().ok_or("candidate")?;
        assert!(
            !native.contains("unopened")
                && !native.contains("omit_etag_extensions")
                && !native.contains("url_access")
        );
        let v: serde_json::Value = crate::parse_candidate(native)?;
        assert_eq!(
            v["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
            Some("redirect")
        );
    }
    Ok(())
}

#[test]
fn early_redirect_keeps_unknown_children_earlier_policy_consumers_and_mixed_routes_blocking()
-> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "ProxyPass /api/ http://127.0.0.1:9/",
        "RewriteEngine On\nRewriteRule ^ /other [L]",
        "Redirect /other https://public.test/other",
        "RedirectMatch ^/ https://public.test/",
        "ErrorDocument 301 /error",
        "<Location /internal>\nSetHandler custom\nRequire local\n</Location>",
        "<Directory /unopened/*/public>\nCustomPolicy On\n</Directory>",
        "Header always set X-Capture %{HTTP_AUTHORIZATION}e",
        "SetEnvIf HTTP_AUTHORIZATION .+ READER=1",
        "SSIEtag On",
        "SetOutputFilter INCLUDES",
        "AddOutputFilter DEFLATE .shtml",
    ] {
        let r = inspect(&s, SourceKind::Apache, &text(&(late().to_owned() + extra)))?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{extra}");
        if extra.contains("HTTP_AUTHORIZATION") {
            for row in &c.report.rules {
                if r.rules[row.rule - 1].directive == "SetEnvIfNoCase" {
                    assert!(row.inactive_scopes.is_empty());
                }
            }
        }
    }
    for changed in [
        text(late()).replace("permanent / ", "permanent /partial/ "),
        text(late()).replace(
            "Redirect permanent / https://public.test/",
            "ProxyPass / http://127.0.0.1:9/",
        ),
        text(late()).replace("Redirect permanent / https://public.test/", ""),
    ] {
        let r = inspect(&s, SourceKind::Apache, &changed)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn early_redirect_contract_rejects_wrong_values_missing_redirect_contract_and_other_deployments()
-> Result {
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &text(late()))?;
    let p = profile(&r, &s);
    for bad in [
        p.replace("zubio_early_redirect_v1", "zubio_early_redirect_v2"),
        p.replace("redirect_policy = 'zubio_redirect_v1'\n", ""),
        p.clone() + "[sites.files]\nroot='/unopened'\nrepresentation_policy='zubio_static_v1'\n",
    ] {
        assert!(
            !migration::compile(r.clone(), bad.as_bytes())
                .report
                .candidate_ready
        );
    }
    let r = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    let r = inspect(&s, SourceKind::Apache, &text(""))?;
    assert!(
        migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}

#[test]
fn shared_filter_is_inactive_for_early_redirect_and_active_mapped_for_proxy() -> Result {
    let s = common::Scratch::new()?;
    let input = late().to_owned()
        + &text("")
        + "<VirtualHost 127.0.0.1:18080>\nServerName other.test\nProxyPass / http://127.0.0.1:9/ disablereuse=on\n</VirtualHost>\n";
    let r = inspect(&s, SourceKind::Apache, &input)?;
    let scopes = scopes(&r);
    let first = scopes[0];
    let second = scopes[1];
    let p = profile(&r, &s)
        + &format!(
            "[[sites]]\nscope={second}\nmode='native'\npublic_origin='http://other.test'\nurl_local_policy='zubio_url_local_v1'\nproxy_authorization_policy='zubio_proxy_authorization_v1'\nssi_metadata_policy='zubio_disabled_ssi_metadata_v1'\n"
        );
    let c = migration::compile(r, p.as_bytes());
    assert!(
        c.report.candidate_ready && c.report.compatible,
        "{:?}",
        c.report.issues
    );
    let filter = c
        .report
        .rules
        .iter()
        .find(|row| c.report.source.rules[row.rule - 1].directive == "AddOutputFilter")
        .ok_or("filter")?;
    assert_eq!(filter.inactive_scopes, [first]);
    assert_eq!(filter.mapped_scopes, [second]);
    assert_eq!(filter.inactive_reason, Some(REASON));
    assert_eq!(
        filter.generated,
        ["sites[1].routes[0].handler.omit_etag_extensions"]
    );
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        v["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
        Some("redirect")
    );
    assert_eq!(
        v["sites"][1]["routes"][0]["handler"]["kind"].as_str(),
        Some("proxy")
    );
    Ok(())
}

fn https_text(extra: &str) -> String {
    text(extra).replace("Redirect permanent / https://public.test/", "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule (.*) https://%{SERVER_NAME}$1 [R,L]")
}
fn https_profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "redirect_policy='zubio_redirect_v1'\nredirect_phase_policy='zubio_early_https_redirect_v1'\nredirect_rewrite_policy='zubio_https_redirect_v1'\n"
}

#[test]
fn early_https_redirect_proof_is_explicit_preserves_active_rewrites_and_source_ownership() -> Result
{
    let s = common::Scratch::new()?;
    for global in [false, true] {
        let input = if global {
            late().to_owned() + &https_text("")
        } else {
            https_text(late())
        };
        let r = inspect(
            &s,
            SourceKind::Apache,
            &(input
                + "<VirtualHost 127.0.0.1:18080>\nServerName other.test\nDocumentRoot /unapproved\n</VirtualHost>\n"),
        )?;
        let scope = scopes(&r)[0];
        let other = scopes(&r)[1];
        let p = https_profile(&r, &s);
        let old = migration::compile(
            r.clone(),
            p.replace(
                "redirect_phase_policy='zubio_early_https_redirect_v1'\n",
                "",
            )
            .as_bytes(),
        );
        assert!(!old.report.candidate_ready);
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert_eq!(c.report.source.source_sha256, r.source_sha256);
        let inactive: Vec<_> = c
            .report
            .rules
            .iter()
            .filter(|row| row.inactive_reason == Some(REASON))
            .collect();
        assert_eq!(inactive.len(), 17);
        assert!(inactive.iter().all(|row| row.inactive_scopes == [scope]
            && !row.inactive_scopes.contains(&other)
            && row.mapped_scopes.is_empty()
            && row.generated.is_empty()));
        for row in c
            .report
            .rules
            .iter()
            .filter(|row| r.rules[row.rule - 1].directive.starts_with("Rewrite"))
        {
            assert!(row.inactive_scopes.is_empty());
            assert!(row.mapped_scopes.is_empty() || row.mapped_scopes == [scope]);
            assert_eq!(row.generated, ["sites[0].routes[0].handler"]);
        }
    }
    Ok(())
}

#[test]
fn early_https_redirect_rejects_unqualified_templates_competition_and_earlier_consumers() -> Result
{
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &https_text(late()))?;
    let p = https_profile(&r, &s);
    for bad in [
        p.replace("zubio_early_https_redirect_v1", "zubio_early_redirect_v1"),
        p.replace("redirect_rewrite_policy='zubio_https_redirect_v1'\n", ""),
        p.replace("zubio_https_redirect_v1", "unknown"),
        p.clone() + "[sites.files]\nroot='/unopened'\nrepresentation_policy='zubio_static_v1'\n",
    ] {
        assert!(
            !migration::compile(r.clone(), bad.as_bytes())
                .report
                .candidate_ready
        );
    }
    for extra in [
        "RewriteOptions Inherit\n",
        "RewriteRule ^/private - [F]\n",
        "ProxyPass /remote http://127.0.0.1:9/\n",
        "Redirect /old https://public.test/\n",
        "Header always set X-Capture %{HTTP_AUTHORIZATION}e\n",
        "<Location /secret>\nSetHandler server-status\n</Location>\n",
    ] {
        let r = inspect(
            &s,
            SourceKind::Apache,
            &https_text(&(late().to_owned() + extra)),
        )?;
        assert!(
            !migration::compile(r.clone(), https_profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{extra}"
        );
    }
    for bad in [
        https_text(late()).replace("%{HTTPS} off", "%{HTTPS} on"),
        https_text(late()).replace("[R,L]", "[P,L]"),
        https_text(late()).replace("RewriteEngine On", "RewriteEngine Off"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &bad)?;
        assert!(
            !migration::compile(r.clone(), https_profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn early_https_redirect_custom_errors_need_the_separate_explicit_native_replacement() -> Result {
    let s = common::Scratch::new()?;
    let r = inspect(
        &s,
        SourceKind::Apache,
        &https_text(
            &(late().to_owned()
                + "ErrorDocument 403 /errors/forbidden\nErrorDocument 404 /errors/missing\n"),
        ),
    )?;
    let p = https_profile(&r, &s);
    assert!(
        !migration::compile(r.clone(), p.as_bytes())
            .report
            .candidate_ready
    );
    let c = migration::compile(
        r.clone(),
        (p + "error_response_policy='zubio_redirect_errors_v1'\n").as_bytes(),
    );
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    for row in c
        .report
        .rules
        .iter()
        .filter(|row| r.rules[row.rule - 1].directive == "ErrorDocument")
    {
        assert!(row.inactive_scopes.is_empty());
        assert!(!row.generated.is_empty());
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
    }
    Ok(())
}
