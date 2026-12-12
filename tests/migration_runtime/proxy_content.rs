use super::*;

pub(super) const DECORATION: &str = "IndexOptions FancyIndexing HTMLTable VersionSort\nAddIconByEncoding (ZIP,/icons/compressed.gif) x-gzip x-compress\nAddIconByType (TXT,/icons/text.gif) text/* application/x-test\nAddIcon /icons/file.gif *.txt ^^DIRECTORY^^ ^^BLANKICON^^\nDefaultIcon /icons/unknown.gif\nHeaderName header.html\nReadmeName footer.html\nIndexIgnore header.html footer.html *~ *# *,v *,t\n";
const REASON: &str = "qualified_apache_root_proxy_bypasses_directory_match_and_autoindex";

#[test]
fn proxy_content_inactivity_preserves_each_scope_and_never_creates_file_handlers() -> Result {
    let s = common::Scratch::new()?;
    for pattern in [".*", "^/.*$", "/\\.(git|svn|hg)(/|$)"] {
        let text = format!(
            "<DirectoryMatch {pattern}>\nRequire all denied\n</DirectoryMatch>\n{DECORATION}{}<VirtualHost 127.0.0.1:18080>\nServerName files.test\nDocumentRoot /unapproved\n</VirtualHost>\n",
            apache(
                "<DirectoryMatch ^/.*$>\nRequire all granted\n</DirectoryMatch>\nIndexOptions None\nHeader always set X-Active retained"
            )
        );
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
            let n: serde_json::Value =
                crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
            assert_eq!(n["sites"][0]["routes"].as_array().map(Vec::len), Some(1));
            assert_eq!(
                n["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
                Some("proxy")
            );
            let rows: Vec<_> = c
                .report
                .rules
                .iter()
                .filter(|r| r.inactive_reason == Some(REASON))
                .collect();
            assert_eq!(rows.len(), 13);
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
                    .find(|v| v.scope == scopes[1])
                    .ok_or("no other site")?
                    .inactive_rule_ids
                    .is_empty()
            );
            assert!(
                c.report
                    .issues
                    .iter()
                    .any(|v| v.scope == Some(scopes[1]) && v.code == "E_UNMAPPED_RULE")
            );
            assert_eq!(c.report.source.source_sha256, r.source_sha256);
            assert_eq!(
                fs::read_to_string(s.path().join("source/server.conf"))?,
                text
            );
        }
    }
    Ok(())
}

#[test]
fn proxy_content_inactivity_keeps_unknown_children_url_policy_and_unqualified_phases_blocked()
-> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "<DirectoryMatch ^/unqualified>\nRequire all denied\n</DirectoryMatch>",
        "<DirectoryMatch .*>\nUnknownChild On\n</DirectoryMatch>",
        "<DirectoryMatch .*>\nRequire valid-user\n</DirectoryMatch>",
        "<DirectoryMatch .*>\nHeader always set X-Unknown narrower\n</DirectoryMatch>",
        "<Directory /local>\n<DirectoryMatch .*>\nRequire all denied\n</DirectoryMatch>\n</Directory>",
        "<IfDefine UNKNOWN>\n<DirectoryMatch .*>\nRequire all denied\n</DirectoryMatch>\n</IfDefine>",
        "<Location />\nIndexOptions FancyIndexing\n</Location>",
        "<Location /blocked>\nRequire all denied\n</Location>",
        "<Proxy *>\nRequire all denied\n</Proxy>",
        "IndexOptions UnqualifiedOption",
        "IndexOptions None FancyIndexing",
        "IndexOptions +FancyIndexing HTMLTable",
        "IndexIgnore ${UNRESOLVED}",
        "HeaderName /internal/header.html",
        "ReadmeName footer.html?query=1",
        "AddIcon https://foreign.invalid/icon *.txt",
        "AddIcon /icons/file.gif [ab]",
        "AddIconByType /icons/text.gif text/plain;charset=utf8",
        "AddIconByEncoding /icons/file.gif",
        "DefaultIcon /icons/../secret",
        "IndexStyleSheet /style.css",
        "AddOutputFilter INCLUDES html",
        "ForceType text/plain",
        "RewriteEngine On\nRewriteRule ^/a /b [L]",
    ] {
        let text = DECORATION.to_owned() + &apache(extra);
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
        let text = (DECORATION.to_owned()
            + &apache("<DirectoryMatch .*>\nRequire all denied\n</DirectoryMatch>"))
            .replace(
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
                .any(|v| v.inactive_reason == Some(REASON))
        );
    }
    let text =
        DECORATION.to_owned() + &apache(&format!("IndexIgnore {}", vec!["*.txt"; 33].join(" ")));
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
