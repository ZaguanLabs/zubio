use super::*;

pub(crate) fn source(extra: &str) -> String {
    format!(
        "Listen 127.0.0.1:18080\n<VirtualHost 127.0.0.1:18080>\nServerName public.test\n<Location />\nRequire all denied\n</Location>\n{extra}\n</VirtualHost>\n"
    )
}
pub(crate) fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "denial_policy='zubio_root_denial_v1'\n"
}
#[test]
fn root_denial_is_explicit_preserves_active_authorization_and_has_no_file_or_upstream_handler()
-> Result {
    let s = common::Scratch::new()?;
    for merging in ["", "AuthMerging Off\n"] {
        let text = source("").replace(
            "Require all denied",
            &format!("{merging}Require all denied"),
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(
            c.report.candidate_ready && c.report.compatible,
            "{:?}",
            c.report.issues
        );
        let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        assert_eq!(
            n["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
            Some("deny")
        );
        assert_eq!(
            n["sites"][0]["routes"][0]["access"]["allow"]
                .as_array()
                .map(Vec::len),
            Some(0)
        );
        assert!(n.get("upstreams").is_none());
        for row in c.report.rules.iter().filter(|row| {
            matches!(
                r.rules[row.rule - 1].directive.as_str(),
                "Location" | "Require" | "AuthMerging"
            )
        }) {
            assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
            assert!(!row.generated.is_empty());
            assert!(row.inactive_scopes.is_empty());
        }
        assert!(
            !migration::compile(
                r.clone(),
                deployment(&r, s.path(), &[(scopes(&r)[0], "http://public.test")]).as_bytes()
            )
            .report
            .candidate_ready
        );
    }
    Ok(())
}
#[test]
fn root_denial_keeps_earlier_translations_errors_authentication_and_unknown_policy_blocking()
-> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "Redirect 302 / https://public.test/",
        "RewriteEngine On\nRewriteRule ^ https://public.test/ [R,L]",
        "ProxyPass / http://127.0.0.1:5880/",
        "ErrorDocument 403 /custom",
        "AuthType Basic\nAuthName private",
        "<Directory /unopened/root>\nHeader always set X-Private secret\n</Directory>",
        "<LocationMatch ^/public>\nRequire all granted\n</LocationMatch>",
        "LuaHookAuthChecker /unopened/hook.lua handler",
        "<If \"true\">\nRequire all granted\n</If>",
        "Satisfy Any",
        "RequestHeader set Host other.test",
    ] {
        let r = inspect(&s, SourceKind::Apache, &source(extra))?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "accepted {extra}");
    }
    for text in [
        source("").replace("all denied", "all granted"),
        source("").replace("all denied", "ip 127.0.0.1"),
        source("").replace("Require all denied", "AuthMerging And\nRequire all denied"),
        source("").replace("<Location />", "<Location /private>"),
        source("").replace(
            "Require all denied",
            "Require all denied\nRequire all denied",
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}
#[test]
fn root_denial_projects_only_known_late_metadata_and_complete_inherited_local_guards() -> Result {
    let s = common::Scratch::new()?;
    let text="DocumentRoot /unopened/root\nDirectoryIndex index.php index.html\nAddDefaultCharset UTF-8\nAddOutputFilter INCLUDES .shtml\n<Location /local>\nRequire local\n</Location>\nSetEnvIfNoCase Authorization (.+) HTTP_AUTHORIZATION=$1\n".to_owned()+&source("");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    for row in c.report.rules.iter().filter(|row| {
        matches!(
            r.rules[row.rule - 1].directive.as_str(),
            "DocumentRoot"
                | "DirectoryIndex"
                | "AddDefaultCharset"
                | "AddOutputFilter"
                | "SetEnvIfNoCase"
        )
    }) {
        assert_eq!(row.inactive_scopes, [scopes(&r)[0]]);
        assert!(row.generated.is_empty());
    }
    assert!(
        c.report
            .policy_differences
            .iter()
            .any(|s| s.contains("native bounded default errors"))
    );
    Ok(())
}
