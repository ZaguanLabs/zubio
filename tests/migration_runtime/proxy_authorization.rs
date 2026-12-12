use super::*;

pub(super) const REASON: &str =
    "qualified_apache_root_proxy_has_no_authorization_environment_consumer";
pub(super) fn captures() -> &'static str {
    "SetEnvIfNoCase ^Authorization$ (.+) HTTP_AUTHORIZATION=$1\nSetEnvIfNoCase Authorization (.*) HTTP_AUTHORIZATION=$1\n"
}
fn profile(source: &Report, s: &common::Scratch) -> String {
    deployment(
        source,
        s.path(),
        &[(scopes(source)[0], "http://public.test")],
    ) + "proxy_authorization_policy='zubio_proxy_authorization_v1'\n"
}

#[test]
fn unused_authorization_capture_contract_preserves_source_and_site_ownership() -> Result {
    let s = common::Scratch::new()?;
    let text = captures().to_owned()
        + &apache(captures())
        + "<VirtualHost 127.0.0.1:18080>\nServerName files.test\nDocumentRoot /unapproved\n</VirtualHost>\n";
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let scope = scopes(&source)[0];
    let absent = migration::compile(
        source.clone(),
        deployment(&source, s.path(), &[(scope, "http://public.test")]).as_bytes(),
    );
    assert!(
        !absent.report.candidate_ready
            && !absent
                .report
                .rules
                .iter()
                .any(|r| r.inactive_reason == Some(REASON))
    );
    for paths in [false, true] {
        let p = profile(&source, &s)
            + if paths {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            };
        let c = migration::compile(source.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert!(
            c.report
                .policy_differences
                .iter()
                .any(|v| v.contains("duplicate Authorization"))
        );
        let candidate = c.candidate().ok_or("candidate")?;
        assert!(
            !candidate.contains("HTTP_AUTHORIZATION") && !candidate.contains("Authorization=$1")
        );
        let rows: Vec<_> = c
            .report
            .rules
            .iter()
            .filter(|r| r.inactive_reasons.get(&scope) == Some(&REASON))
            .collect();
        assert_eq!(rows.len(), 4);
        for row in rows {
            assert_eq!(row.inactive_scopes, [scope]);
            assert!(
                row.generated.is_empty()
                    && row.mapped_scopes.is_empty()
                    && row.retained_scopes.is_empty()
            );
            assert_eq!(
                source.rules[row.rule - 1].parent,
                c.report.source.rules[row.rule - 1].parent
            );
        }
        assert_eq!(source.source_sha256, c.report.source.source_sha256);
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            text
        );
    }
    Ok(())
}

#[test]
fn authorization_capture_contract_rejects_possible_readers_and_unknown_regex_edits() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "Header always set X-Capture %{HTTP_AUTHORIZATION}e",
        "Header always set X-Capture %{http_authorization}e",
        "RequestHeader set Authorization fixed",
        "Require env HTTP_AUTHORIZATION",
        "Require expr env('HTTP_' . 'AUTHORIZATION') == 'fixture'",
        "SetEnvIf HTTP_AUTHORIZATION (.+) seen=1",
        "SetEnvIfNoCase X-Other (.*) other=$1",
        "SetEnvIfExpr true seen=1",
        "UnsetEnv HTTP_AUTHORIZATION",
        "PassEnv HTTP_AUTHORIZATION",
        "BrowserMatch bot seen=1",
        "Options Includes",
        "Options IncludesNoExec",
        "Options All",
        "Options +Includes\nOptions None",
        "SSIETag On",
        "XBitHack On",
        "SetOutputFilter INCLUDES",
        "AddOutputFilterByType INCLUDES text/html",
        "AddOutputFilter SUBSTITUTE .shtml",
        "<If true>\nHeader always set X-Foo yes\n</If>",
        "AuthType Basic",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &apache(&(captures().to_owned() + extra)),
        )?;
        let c = migration::compile(source.clone(), profile(&source, &s).as_bytes());
        assert!(!c.report.candidate_ready, "accepted {extra}");
        assert!(
            !c.report
                .rules
                .iter()
                .any(|r| r.inactive_reason == Some(REASON)),
            "reader waived {extra}"
        );
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| i.code == "E_PROXY_AUTHORIZATION_SCOPE"),
            "{:?}",
            c.report.issues
        );
    }
    for edited in [
        captures().replace("(.+)", "(.*.*)"),
        captures().replace("^Authorization$", "^X-Authorization$"),
        captures().replace("HTTP_AUTHORIZATION=$1", "HTTP_AUTHORIZATION=$0"),
        captures().replace("HTTP_AUTHORIZATION=$1", "OTHER=$1"),
        captures().replace("SetEnvIfNoCase", "SetEnvIf"),
        captures().replace("HTTP_AUTHORIZATION=$1", "HTTP_AUTHORIZATION=$1 extra=1"),
        format!("<IfModule missing_module>\n{}</IfModule>\n", captures()),
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(&edited))?;
        let c = migration::compile(source.clone(), profile(&source, &s).as_bytes());
        assert!(!c.report.candidate_ready);
        assert!(
            !c.report
                .rules
                .iter()
                .any(|r| r.inactive_reason == Some(REASON)),
            "partial capture proof {edited}"
        );
    }
    Ok(())
}

#[test]
fn unused_authorization_capture_does_not_waive_disabled_ssi_metadata_or_other_phases() -> Result {
    let s = common::Scratch::new()?;
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache(&(captures().to_owned() + "AddOutputFilter INCLUDES .shtml")),
    )?;
    let c = migration::compile(source.clone(), profile(&source, &s).as_bytes());
    assert!(!c.report.candidate_ready);
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|r| r.inactive_reason == Some(REASON))
            .count(),
        2
    );
    assert!(
        c.report
            .rules
            .iter()
            .filter(|r| r.inactive_reason == Some(REASON))
            .all(|r| r.generated.is_empty())
    );
    for replacement in [
        "ProxyPass /app http://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/base/ disablereuse=on",
        "ProxyPass / ws://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on\nProxyPass /excluded !",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &apache(captures()).replace(
                "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
                replacement,
            ),
        )?;
        let c = migration::compile(
            source.clone(),
            (profile(&source, &s) + "proxy_policy='zubio_proxy_paths_v1'\n").as_bytes(),
        );
        assert!(
            !c.report.candidate_ready
                && !c
                    .report
                    .rules
                    .iter()
                    .any(|r| r.inactive_reason == Some(REASON))
        );
    }
    for count in [32, 33] {
        let text =
            "SetEnvIfNoCase Authorization (.+) HTTP_AUTHORIZATION=$1\n".repeat(count) + &apache("");
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(source.clone(), profile(&source, &s).as_bytes());
        assert_eq!(
            c.report.candidate_ready,
            count == 32,
            "{:?}",
            c.report.issues
        );
    }
    Ok(())
}

#[test]
fn proxy_authorization_contract_rejects_unknown_values_empty_source_and_nginx() -> Result {
    let s = common::Scratch::new()?;
    let source = inspect(&s, SourceKind::Apache, &apache(captures()))?;
    let c = migration::compile(
        source.clone(),
        profile(&source, &s)
            .replace("zubio_proxy_authorization_v1", "other")
            .as_bytes(),
    );
    assert!(
        !c.report.candidate_ready
            && c.report
                .issues
                .iter()
                .any(|i| i.code == "E_PROXY_AUTHORIZATION_CONTRACT")
    );
    for (kind, text) in [
        (SourceKind::Apache, apache("")),
        (SourceKind::Nginx, nginx("")),
    ] {
        let source = inspect(&s, kind, &text)?;
        let c = migration::compile(source.clone(), profile(&source, &s).as_bytes());
        assert!(
            !c.report.candidate_ready
                && c.report.issues.iter().any(|i| matches!(
                    i.code,
                    "E_PROXY_AUTHORIZATION_SCOPE" | "E_PROXY_AUTHORIZATION_CONTRACT"
                ))
        );
    }
    Ok(())
}
