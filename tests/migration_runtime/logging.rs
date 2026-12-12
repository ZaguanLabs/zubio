use super::*;

fn contract(source: &Report, scratch: &common::Scratch) -> String {
    deployment(
        source,
        scratch.path(),
        &[(scopes(source)[0], "http://public.test")],
    )
    .replace(
        "frontend_policy = 'zubio_strict_v1'",
        "frontend_policy = 'zubio_strict_v1'\nlogging_policy='zubio_journal_v1'",
    )
}

#[test]
fn journal_logging_is_explicit_source_bound_redacted_and_preserves_response_policy() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "ErrorLog logs/error_log\nLogLevel warn\nLogFormat \"%a %t %m %U %H %>s %b\" private\n{}",
        apache(
            "ErrorLog /var/log/httpd/site.log\nCustomLog /var/log/httpd/site-access.log private env=!auth_path\nCustomLog logs/counts \"%a %>s %B %{BALANCER_WORKER_NAME}e\"\nLogLevel proxy:debug proxy_wstunnel:trace8\nHeader always set X-Policy required"
        )
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&source, &scratch);
    let compiled = migration::compile(source.clone(), profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let native = compiled.candidate().ok_or("candidate missing")?;
    let config: serde_json::Value = crate::parse_candidate(native)?;
    assert_eq!(config["logging"]["access"].as_bool(), Some(true));
    assert_eq!(
        config["sites"][0]["routes"][0]["response_headers"][0]["value"].as_str(),
        Some("required")
    );
    for forbidden in [
        "site-access.log",
        "/var/log/httpd",
        "BALANCER_WORKER_NAME",
        "auth_path",
        "proxy_wstunnel",
    ] {
        assert!(!native.contains(forbidden));
    }
    let rows: Vec<_> = compiled
        .report
        .rules
        .iter()
        .filter(|r| r.code == "S_JOURNAL_LOGGING")
        .collect();
    assert_eq!(rows.len(), 7);
    for row in rows {
        assert_eq!(row.generated, ["logging.access"]);
        assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
    }
    let omitted = migration::compile(
        source.clone(),
        profile
            .replace("logging_policy='zubio_journal_v1'\n", "")
            .as_bytes(),
    );
    assert!(omitted.candidate().is_none());
    let changed = inspect(
        &scratch,
        SourceKind::Apache,
        &text.replace("site.log", "other.log"),
    )?;
    assert_ne!(changed.source_sha256, source.source_sha256);
    assert!(
        migration::compile(changed, profile.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_DEPLOYMENT_BINDING")
    );
    Ok(())
}

#[test]
fn journal_logging_qualifies_conventional_formats_without_emitting_request_lines() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "LogFormat \"%h %l %u %t \\\"%r\\\" %>s %b\" common\nLogFormat \"%h %l %u %t \\\"%r\\\" %>s %b \\\"%{{Referer}}i\\\" \\\"%{{User-Agent}}i\\\" %I %O\" combinedio\n{}",
        apache("CustomLog logs/access common\nCustomLog logs/io combinedio")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(source.clone(), contract(&source, &scratch).as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let native = compiled.candidate().ok_or("candidate missing")?;
    assert!(
        !native.contains("%r") && !native.contains("User-Agent") && !native.contains("logs/io")
    );
    Ok(())
}

#[test]
fn journal_logging_rejects_programs_unknown_formats_scopes_and_security_behavior() -> Result {
    let scratch = common::Scratch::new()?;
    for extra in [
        "ErrorLog |/bin/logger",
        "ErrorLog ${LOG_DIRECTORY}/out",
        "LogFormat \"$UNKNOWN %a\" unsafe",
        "ErrorLog syslog",
        "ErrorLog syslog:local1",
        "ErrorLog /var/log/../private/log",
        "ErrorLog /var/log/",
        "ErrorLog logs/out extra",
        "CustomLog |/bin/logger combined",
        "CustomLog logs/access absent",
        "LogFormat \"%{Authorization}i\" secret\nCustomLog logs/access secret",
        "LogFormat \"%{Cookie}i\" secret",
        "LogFormat \"%z\" other",
        "CustomLog logs/access \"%a %>s\" expr=true",
        "CustomLog logs/access \"%a %>s\" env=",
        "CustomLog logs/access \"%a %>s\" env=!!key",
        "CustomLog logs/access \"%a %>s\" env=!key extra",
        "LogFormat \"%a\" same\nLogFormat \"%h\" same\nCustomLog logs/access same",
        "<Location />\nLogLevel debug\n</Location>",
        "<IfDefine UNKNOWN>\nErrorLog logs/access\n</IfDefine>",
        "ErrorLog logs/error\nRequire valid-user",
        "LogLevel unknown",
        "LogLevel proxy:trace9",
        "ErrorLog logs/error\nDumpIOInput On",
        "TransferLog logs/access",
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &apache(extra))?;
        let compiled = migration::compile(source.clone(), contract(&source, &scratch).as_bytes());
        assert!(
            compiled.candidate().is_none(),
            "unqualified policy accepted: {extra}"
        );
    }
    // A vhost's local nickname overrides the inherited declaration. Another
    // vhost's nickname must never satisfy this site's unresolved reference.
    let text = format!(
        "LogFormat \"%a\" known\n{}",
        apache("LogFormat \"%m %U\" known\nCustomLog logs/access known")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    assert!(
        migration::compile(source.clone(), contract(&source, &scratch).as_bytes())
            .report
            .compatible
    );
    let text = format!(
        "{}<VirtualHost 127.0.0.1:18081>\nServerName other.test\nLogFormat \"%a\" foreign\n</VirtualHost>\n",
        apache("CustomLog logs/access foreign")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(source.clone(), contract(&source, &scratch).as_bytes());
    assert!(compiled.candidate().is_none());
    let unresolved = source
        .rules
        .iter()
        .find(|r| r.directive == "CustomLog")
        .ok_or("missing log rule")?;
    assert!(
        compiled
            .report
            .rules
            .iter()
            .any(|r| r.rule == unresolved.id && r.code != "S_JOURNAL_LOGGING")
    );
    Ok(())
}

#[test]
fn journal_logging_requires_the_named_apache_native_contract() -> Result {
    let scratch = common::Scratch::new()?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        let text = if kind == SourceKind::Apache {
            apache("")
        } else {
            nginx("")
        };
        let source = inspect(&scratch, kind, &text)?;
        for policy in if kind == SourceKind::Apache {
            vec!["unknown"]
        } else {
            vec!["zubio_journal_v1", "unknown"]
        } {
            let compiled = migration::compile(
                source.clone(),
                contract(&source, &scratch)
                    .replace("zubio_journal_v1", policy)
                    .as_bytes(),
            );
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_LOGGING_CONTRACT")
            );
        }
    }
    let source = inspect(&scratch, SourceKind::Apache, &apache("ErrorLog logs/error"))?;
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:28080'",
    )
    .replace(
        "frontend_policy = 'zubio_strict_v1'",
        "frontend_policy = 'zubio_strict_v1'\nlogging_policy='zubio_journal_v1'",
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_LOGGING_CONTRACT")
    );
    Ok(())
}
