use super::*;
pub(super) const REASON: &str = "qualified_apache_root_proxy_bypasses_php_filesmatch_handlers";
pub(super) fn section(pattern: &str, socket: &str) -> String {
    format!(
        "<FilesMatch {pattern}>\nSetHandler \"proxy:unix:{socket}|fcgi://localhost\"\n</FilesMatch>\n"
    )
}

#[test]
fn php_filesmatch_inactivity_keeps_complete_source_sections_and_site_ownership() -> Result {
    let s = common::Scratch::new()?;
    for pattern in [r"\.php$", r"\.(php|phar)$"] {
        let text = section(pattern, "/not-opened/global.sock")
            + &apache(&section(pattern, "/not-opened/site.sock"))
            + "<VirtualHost 127.0.0.1:18080>\nServerName files.test\nDocumentRoot /unapproved\n</VirtualHost>\n";
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let ids = scopes(&source);
        for paths in [false, true] {
            let profile = deployment(&source, s.path(), &[(ids[0], "http://public.test")])
                + if paths {
                    "proxy_policy='zubio_proxy_paths_v1'\n"
                } else {
                    ""
                };
            let c = migration::compile(source.clone(), profile.as_bytes());
            assert!(c.report.candidate_ready, "{:?}", c.report.issues);
            let candidate = c.candidate().ok_or("candidate")?;
            assert!(!candidate.contains("not-opened") && !candidate.contains("fastcgi"));
            let v: serde_json::Value = crate::parse_candidate(candidate)?;
            assert_eq!(
                v["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
                Some("proxy")
            );
            let rows = c
                .report
                .rules
                .iter()
                .filter(|r| r.inactive_reason == Some(REASON))
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), 4);
            for row in rows {
                assert_eq!(row.inactive_scopes, [ids[0]]);
                assert!(row.generated.is_empty() && row.retained_scopes.is_empty());
                assert_eq!(
                    c.report.source.rules[row.rule - 1].parent,
                    source.rules[row.rule - 1].parent
                );
            }
            assert!(
                c.report
                    .sites
                    .iter()
                    .find(|s| s.scope == ids[1])
                    .ok_or("files")?
                    .inactive_rule_ids
                    .is_empty()
            );
            assert_eq!(source.source_sha256, c.report.source.source_sha256);
            assert_eq!(
                fs::read_to_string(s.path().join("source/server.conf"))?,
                text
            );
        }
    }
    let overlap = (0..96)
        .map(|i| section(r"\.(php|phar)$", &format!("/not-opened/{i}.sock")))
        .collect::<String>()
        + &apache("");
    let source = inspect(&s, SourceKind::Apache, &overlap)?;
    let c = migration::compile(
        source.clone(),
        deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        )
        .as_bytes(),
    );
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|r| r.inactive_reason == Some(REASON))
            .count(),
        192
    );
    Ok(())
}

#[test]
fn php_filesmatch_proof_rejects_unknown_patterns_children_handlers_and_contexts() -> Result {
    let s = common::Scratch::new()?;
    let known = section(r"\.(php|phar)$", "/not-opened/fpm.sock");
    for text in [
        section(".*", "/not-opened/fpm.sock"),
        section(r"\.cgi$", "/not-opened/fpm.sock"),
        known.replace(r"\.(php|phar)$", r".(php|phar)$"),
        known.replace("/not-opened/fpm.sock", "/not-opened/../fpm.sock"),
        known.replace("/not-opened/fpm.sock", "${SOCKET}"),
        known.replace("fcgi://localhost", "fcgi://other.invalid"),
        known.replace(
            "proxy:unix:/not-opened/fpm.sock|fcgi://localhost",
            "proxy:fcgi://127.0.0.1:9000",
        ),
        known.replace(
            "proxy:unix:/not-opened/fpm.sock|fcgi://localhost",
            "application/x-httpd-php",
        ),
        known.replace("</FilesMatch>", "Require all denied\n</FilesMatch>"),
        known.replace("</FilesMatch>", "UnknownChild On\n</FilesMatch>"),
        known.replace("</FilesMatch>", "SetHandler \"proxy:unix:/not-opened/two.sock|fcgi://localhost\"\nSetHandler \"proxy:unix:/not-opened/three.sock|fcgi://localhost\"\n</FilesMatch>"),
        known.replace(
            "</FilesMatch>",
            "<IfDefine UNKNOWN>\nUnknownChild On\n</IfDefine>\n</FilesMatch>",
        ),
        format!("<Directory /unopened>\n{known}</Directory>"),
        format!("<Location />\n{known}</Location>"),
        format!("<IfDefine UNKNOWN>\n{known}</IfDefine>"),
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(&text))?;
        let profile = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let c = migration::compile(source, profile.as_bytes());
        assert!(c.candidate().is_none(), "{text}");
        assert!(
            !c.report
                .rules
                .iter()
                .any(|r| r.inactive_reason == Some(REASON)),
            "{text}"
        );
    }
    Ok(())
}

#[test]
fn php_handler_inactivity_keeps_environment_url_auth_and_unqualified_phases_blocking() -> Result {
    let s = common::Scratch::new()?;
    let known = section(r"\.(php|phar)$", "/not-opened/fpm.sock");
    for extra in [
        "SetEnvIfNoCase ^Authorization$ (.+) HTTP_AUTHORIZATION=$1",
        "<Location /status>\nRequire local\n</Location>",
        "AddOutputFilter INCLUDES .shtml",
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(&(known.clone() + extra)))?;
        let c = migration::compile(
            source.clone(),
            deployment(
                &source,
                s.path(),
                &[(scopes(&source)[0], "http://public.test")],
            )
            .as_bytes(),
        );
        assert!(c.candidate().is_none());
        assert_eq!(
            c.report
                .rules
                .iter()
                .filter(|r| r.inactive_reason == Some(REASON))
                .count(),
            2
        );
        for r in source.rules.iter().filter(|r| {
            ["SetEnvIfNoCase", "Location", "Require", "AddOutputFilter"]
                .iter()
                .any(|n| r.directive.eq_ignore_ascii_case(n))
        }) {
            assert!(
                c.report
                    .rules
                    .iter()
                    .find(|v| v.rule == r.id)
                    .ok_or("gate")?
                    .inactive_scopes
                    .is_empty()
            );
        }
    }
    for replacement in [
        "ProxyPass /api/ http://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/changed/ disablereuse=on",
        "ProxyPass / ws://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on\nProxyPass /excluded !",
    ] {
        let text = apache(&known).replace(
            "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
            replacement,
        );
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "proxy_policy='zubio_proxy_paths_v1'\n";
        let c = migration::compile(source, profile.as_bytes());
        assert!(c.candidate().is_none());
        assert!(
            !c.report
                .rules
                .iter()
                .any(|r| r.inactive_reason == Some(REASON))
        );
    }
    Ok(())
}
