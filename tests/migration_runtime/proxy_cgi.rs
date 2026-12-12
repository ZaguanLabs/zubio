use super::*;
const REASON: &str = "qualified_apache_root_proxy_bypasses_cgi_and_local_directory_access";

#[test]
fn root_proxy_cgi_inactivity_retains_scope_provenance_without_dispatch_or_file_lookups() -> Result {
    let s = common::Scratch::new()?;
    let text="ScriptAlias /tools/ /unobserved/cgi/\nAddHandler cgi-script .cgi .zbtest\nUserDir disabled\n<Directory /unobserved/cgi>\nRequire local\nAddHandler cgi-script .sh\n</Directory>\n".to_owned()+&apache("ScriptAlias /local/ /unobserved/local/\n")+"<VirtualHost 127.0.0.1:18080>\nServerName files.test\nDocumentRoot /unapproved\n</VirtualHost>\n";
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let scopes = scopes(&r);
    for paths in [false, true] {
        let p = deployment(&r, s.path(), &[(scopes[0], "http://public.test")])
            + if paths {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            };
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
        assert_eq!(n["upstreams"].as_array().map(Vec::len), Some(1));
        assert_eq!(n["sites"][0]["routes"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            n["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
            Some("proxy")
        );
        assert!(!c.candidate().ok_or("no candidate")?.contains("unobserved"));
        let rows: Vec<_> = c
            .report
            .rules
            .iter()
            .filter(|r| r.inactive_reason == Some(REASON))
            .collect();
        assert_eq!(rows.len(), 6);
        for row in rows {
            assert_eq!(row.inactive_scopes, [scopes[0]]);
            assert!(row.generated.is_empty() && row.retained_scopes.is_empty());
            assert!(c.report.sites[0].rule_ids.contains(&row.rule));
            assert!(c.report.source.rules.iter().any(|r| r.id == row.rule));
        }
        assert!(
            c.report
                .sites
                .iter()
                .find(|r| r.scope == scopes[1])
                .ok_or("no other site")?
                .inactive_rule_ids
                .is_empty()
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
fn root_proxy_cgi_inactivity_keeps_other_handlers_filters_url_auth_and_phases_blocked() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "ScriptAliasMatch ^/tools /unobserved/cgi",
        "ScriptAlias /tools relative/path",
        "ScriptAlias /tools /unobserved/../cgi",
        "ScriptAlias /tools* /unobserved/cgi",
        "ScriptAlias /tools /unobserved/cgi extra",
        "AddHandler arbitrary-script .cgi",
        "AddHandler cgi-script ..cgi",
        "AddHandler cgi-script /cgi",
        "AddHandler cgi-script ${EXT}",
        "<Location />\nAddHandler cgi-script .cgi\n</Location>",
        "<DirectoryMatch .*>\nAddHandler cgi-script .cgi\n</DirectoryMatch>",
        "<Directory /local>\nRequire valid-user\n</Directory>",
        "<Directory /local>\nRequire local extra\n</Directory>",
        "<Location />\nRequire local\n</Location>",
        "UserDir enabled owned",
        "UserDir public_html",
        "UserDir disabled owned",
        "<Location />\nUserDir disabled\n</Location>",
        "SetHandler cgi-script",
        "AddOutputFilter INCLUDES .shtml",
        "MIMEMagicFile /unobserved/../magic",
        "<Proxy *>\nRequire local\n</Proxy>",
        "RewriteEngine On\nRewriteRule ^/tools /local [L]",
    ] {
        let text = apache(&format!("ScriptAlias /tools/ /unobserved/cgi/\n{extra}"));
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = deployment(&r, s.path(), &[(scopes(&r)[0], "http://public.test")]);
        let c = migration::compile(r, p.as_bytes());
        assert!(c.candidate().is_none(), "{extra}: {:?}", c.report.issues);
    }
    for replacement in [
        "ProxyPass /api/ http://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/changed/ disablereuse=on",
        "ProxyPass / ws://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on\nProxyPass /excluded !",
    ] {
        let text = apache("ScriptAlias /tools/ /unobserved/cgi/\nUserDir disabled").replace(
            "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
            replacement,
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = deployment(&r, s.path(), &[(scopes(&r)[0], "http://public.test")])
            + "proxy_policy='zubio_proxy_paths_v1'\n";
        let c = migration::compile(r, p.as_bytes());
        assert!(c.candidate().is_none());
        assert!(
            !c.report
                .rules
                .iter()
                .any(|r| r.inactive_reason == Some(REASON))
        );
    }
    let text = apache(&format!(
        "AddHandler cgi-script {}",
        vec![".cgi"; 33].join(" ")
    ));
    let r = inspect(&s, SourceKind::Apache, &text)?;
    assert!(
        migration::compile(
            r.clone(),
            deployment(&r, s.path(), &[(scopes(&r)[0], "http://public.test")]).as_bytes()
        )
        .candidate()
        .is_none()
    );
    Ok(())
}
