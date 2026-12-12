use super::*;

const REASON: &str = "qualified_apache_root_proxy_precedes_alias_and_index";

#[test]
fn root_proxy_alias_index_inactivity_preserves_source_and_other_sites() -> Result {
    let s = common::Scratch::new()?;
    // None of these paths need to exist or be inspected for an inactive alias.
    let global = "Alias /assets /unobserved/shared\nAlias /single /unobserved/file\nDirectoryIndex index.html index.php\n";
    let text = format!(
        "{global}{}<VirtualHost 127.0.0.1:18080>\nServerName files.test\nDocumentRoot /unapproved\n</VirtualHost>\n",
        apache(
            "Alias /local/ /unobserved/site/\nDirectoryIndex disabled\nHeader always set X-Active retained"
        )
    );
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let ids = scopes(&r);
    for paths in [false, true] {
        let p = deployment(&r, s.path(), &[(ids[0], "http://public.test")])
            + if paths {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            };
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
        assert_eq!(n["sites"][0]["routes"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            n["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
            Some("proxy")
        );
        let rows: Vec<_> = c
            .report
            .rules
            .iter()
            .filter(|v| v.inactive_reason == Some(REASON))
            .collect();
        assert_eq!(rows.len(), 5);
        for row in rows {
            assert_eq!(row.inactive_scopes, [ids[0]]);
            assert!(row.generated.is_empty() && row.retained_scopes.is_empty());
            assert!(c.report.sites[0].rule_ids.contains(&row.rule));
            assert!(c.report.source.rules.iter().any(|v| v.id == row.rule));
            let original = r
                .rules
                .iter()
                .find(|v| v.id == row.rule)
                .ok_or("missing source")?;
            if original.parent.is_none() {
                assert_eq!(row.affected_scopes, ids);
            }
        }
        assert!(
            c.report
                .sites
                .iter()
                .find(|v| v.scope == ids[1])
                .ok_or("missing other")?
                .inactive_rule_ids
                .is_empty()
        );
        assert!(
            c.report
                .issues
                .iter()
                .any(|v| v.scope == Some(ids[1]) && v.code == "E_UNMAPPED_RULE")
        );
        assert_eq!(c.report.source.source_sha256, r.source_sha256);
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            text
        );
    }
    Ok(())
}

#[test]
fn root_proxy_translation_keeps_other_hooks_and_unqualified_contexts_blocked() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "AliasMatch ^/assets /unobserved/shared",
        "ScriptAliasMatch ^/cgi/ /unobserved/cgi/",
        "Alias /bad relative/path",
        "Alias /bad /unobserved/../shared",
        "Alias /bad* /unobserved/shared",
        "Alias /bad /unobserved/shared extra",
        "<Location /assets>\nAlias /unobserved/shared\n</Location>",
        "<IfDefine UNKNOWN>\nAlias /assets /unobserved/shared\n</IfDefine>",
        "DirectoryIndex /internal/index.php",
        "DirectoryIndex index.html?query=1",
        "DirectoryIndex ${UNKNOWN}",
        "DirectoryIndex .private",
        "<Location />\nDirectoryIndex index.php\n</Location>",
        "RewriteEngine On\nRewriteRule ^/assets /local [L]",
        "<Location /assets>\nRequire valid-user\n</Location>",
        "<Proxy *>\nRequire all denied\n</Proxy>",
        "UnknownTranslationHook On",
        "ForceType text/plain",
        "AddDefaultCharset UTF-8",
    ] {
        let text = apache(&format!(
            "Alias /assets /unobserved/shared\nDirectoryIndex index.php\n{extra}"
        ));
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = deployment(&r, s.path(), &[(scopes(&r)[0], "http://public.test")]);
        let c = migration::compile(r, p.as_bytes());
        assert!(c.candidate().is_none(), "{extra}: {:?}", c.report.issues);
        assert!(
            c.report
                .issues
                .iter()
                .any(|v| v.scope == Some(scopes(&c.report.source)[0]))
        );
    }
    for replacement in [
        "ProxyPass /api/ http://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/changed/ disablereuse=on",
        "ProxyPass / ws://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on\nProxyPass /assets !",
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on\nProxyPass /api/ http://127.0.0.1:5881/",
    ] {
        let text = apache("Alias /assets /unobserved/shared\nDirectoryIndex index.php").replace(
            "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
            replacement,
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = deployment(&r, s.path(), &[(scopes(&r)[0], "http://public.test")])
            + "proxy_policy='zubio_proxy_paths_v1'\n";
        let c = migration::compile(r, p.as_bytes());
        assert!(
            c.candidate().is_none(),
            "{replacement}: {:?}",
            c.report.issues
        );
        assert!(
            !c.report
                .rules
                .iter()
                .any(|v| v.inactive_reason == Some(REASON)),
            "{replacement}"
        );
    }
    Ok(())
}
