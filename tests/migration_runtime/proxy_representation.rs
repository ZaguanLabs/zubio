use super::*;
pub(super) const REASON: &str = "qualified_apache_root_proxy_has_no_local_magic_resource";

#[test]
fn root_proxy_representation_facts_are_scope_bound_and_open_no_inactive_assets() -> Result {
    let s = common::Scratch::new()?;
    for magic in ["conf/magic", "/unopened/magic"] {
        for scoped in [false, true] {
            let text = format!(
                "{global_magic}\n<Directory /unopened>\nOptions Includes\nAllowOverride None\nRequire all granted\n</Directory>\n{}<VirtualHost 127.0.0.1:18080>\nServerName files.test\nDocumentRoot /unapproved\n</VirtualHost>\n",
                apache(&if scoped {
                    format!("MIMEMagicFile {magic}")
                } else {
                    String::new()
                }),
                global_magic = if scoped {
                    String::new()
                } else {
                    format!("MIMEMagicFile {magic}")
                }
            );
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
                assert!(!c.candidate().ok_or("candidate")?.contains("unopened"));
                let rows = c
                    .report
                    .rules
                    .iter()
                    .filter(|r| r.inactive_reason == Some(REASON))
                    .collect::<Vec<_>>();
                assert_eq!(rows.len(), 1);
                for row in rows {
                    assert_eq!(row.inactive_scopes, [ids[0]]);
                    assert!(row.generated.is_empty() && row.retained_scopes.is_empty());
                    assert!(c.report.source.rules.iter().any(|r| r.id == row.rule));
                }
                assert!(
                    c.report
                        .sites
                        .iter()
                        .find(|s| s.scope == ids[1])
                        .ok_or("second")?
                        .inactive_rule_ids
                        .is_empty()
                );
                assert_eq!(c.report.source.source_sha256, source.source_sha256);
                assert_eq!(
                    fs::read_to_string(s.path().join("source/server.conf"))?,
                    text
                );
            }
        }
    }
    Ok(())
}

#[test]
fn representation_inactivity_preserves_active_unknown_and_unqualified_source_gates() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "AddOutputFilter INCLUDES .shtml",
        "Options Includes",
        "Options +Includes",
        "Options IncludesNOEXEC",
        "Options FollowSymLinks",
        "<Location />\nOptions Includes\n</Location>",
        "<Proxy *>\nOptions Includes\n</Proxy>",
        "<IfDefine UNKNOWN>\nOptions Includes\n</IfDefine>",
        "AddOutputFilter DEFLATE .shtml",
        "AddOutputFilter INCLUDES;DEFLATE .shtml",
        "AddOutputFilter INCLUDES html",
        "AddOutputFilter INCLUDES .shtml .html",
        "MIMEMagicFile ${MAGIC}",
        "MIMEMagicFile /bad/../magic",
        "MIMEMagicFile http://foreign.invalid/magic",
        "<Location /blocked>\nRequire all denied\n</Location>",
        "<FilesMatch \\.php$>\nSetHandler application/x-httpd-php\n</FilesMatch>",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &apache(&format!(
                "AddOutputFilter INCLUDES .shtml\nMIMEMagicFile /unopened/magic\n{extra}"
            )),
        )?;
        let c = migration::compile(
            source.clone(),
            deployment(
                &source,
                s.path(),
                &[(scopes(&source)[0], "http://public.test")],
            )
            .as_bytes(),
        );
        assert!(c.candidate().is_none(), "{extra}");
        for r in source
            .rules
            .iter()
            .filter(|r| r.directive.eq_ignore_ascii_case("AddOutputFilter"))
        {
            assert!(
                !c.report
                    .rules
                    .iter()
                    .find(|row| row.rule == r.id)
                    .ok_or("filter")?
                    .inactive_scopes
                    .contains(&scopes(&source)[0])
            );
        }
    }
    for replacement in [
        "ProxyPass /api/ http://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/changed/ disablereuse=on",
        "ProxyPass / ws://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on\nProxyPass /excluded !",
    ] {
        let text = apache("AddOutputFilter INCLUDES .shtml\nMIMEMagicFile /unopened/magic")
            .replace(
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

#[test]
fn magic_inactivity_rejects_unresolved_contexts_and_literal_path_confusion() -> Result {
    let s = common::Scratch::new()?;
    for declaration in [
        "MIMEMagicFile ${MAGIC}",
        "MIMEMagicFile http://foreign.invalid/magic",
        "MIMEMagicFile /bad/../magic",
        "MIMEMagicFile /trailing/",
        "MIMEMagicFile",
        "MIMEMagicFile '/path with spaces'",
        "MIMEMagicFile /one /two",
        "<Location />\nMIMEMagicFile /unopened/magic\n</Location>",
        "<Directory /unopened>\nMIMEMagicFile /unopened/magic\n</Directory>",
        "<IfDefine UNKNOWN>\nMIMEMagicFile /unopened/magic\n</IfDefine>",
    ] {
        // No independent SSI gate can mask a mistaken magic waiver here.
        let source = inspect(&s, SourceKind::Apache, &apache(declaration))?;
        let c = migration::compile(
            source.clone(),
            deployment(
                &source,
                s.path(),
                &[(scopes(&source)[0], "http://public.test")],
            )
            .as_bytes(),
        );
        assert!(c.candidate().is_none(), "{declaration}");
        assert!(
            !c.report
                .rules
                .iter()
                .any(|r| r.inactive_reason == Some(REASON)),
            "{declaration}"
        );
    }
    Ok(())
}
