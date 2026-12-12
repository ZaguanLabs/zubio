use super::*;

pub(super) const REASON: &str = "qualified_apache_root_proxy_bypasses_physical_directory_methods";
pub(super) fn section(path: &str) -> String {
    format!(
        "<Directory {path:?}>\nAllowOverride FileInfo AuthConfig Limit Indexes\nOptions MultiViews Indexes SymLinksIfOwnerMatch IncludesNoExec\nRequire method GET POST OPTIONS\n</Directory>\n"
    )
}

#[test]
fn complete_method_directories_are_inactive_only_for_the_qualified_proxy_site() -> Result {
    let s = common::Scratch::new()?;
    let text = section("/unopened/*/public")
        + &apache(&section("/unopened/site"))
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
        assert!(!c.candidate().ok_or("candidate")?.contains("unopened"));
        let mapped: Vec<_> = c
            .report
            .rules
            .iter()
            .filter(|r| r.inactive_reasons.get(&ids[0]) == Some(&REASON))
            .collect();
        assert_eq!(mapped.len(), 8);
        for row in mapped {
            assert_eq!(row.inactive_scopes, [ids[0]]);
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
    Ok(())
}

#[test]
fn method_directory_proofs_keep_unknown_children_paths_and_methods_unresolved() -> Result {
    let s = common::Scratch::new()?;
    let good = section("/unopened/*/public");
    for fragment in [
        good.replace(
            "Require method GET POST OPTIONS",
            "Require method GET TRACE",
        ),
        good.replace("Require method GET POST OPTIONS", "Require method GET GET"),
        good.replace("Require method GET POST OPTIONS", "Require method get"),
        good.replace("Require method GET POST OPTIONS", "Require method"),
        good.replace("Require method GET POST OPTIONS", "Require method CUSTOM"),
        good.replace("Require method GET POST OPTIONS", "Require all denied"),
        good.replace(
            "Require method GET POST OPTIONS",
            "Require method GET\nRequire method POST",
        ),
        good.replace(
            "Require method GET POST OPTIONS",
            "Require method GET\nAuthMerging Off",
        ),
        good.replace(
            "Require method GET POST OPTIONS",
            "Require method GET\nUnknownThing x",
        ),
        good.replace(
            "Require method GET POST OPTIONS",
            "<RequireAll>\nRequire method GET\n</RequireAll>",
        ),
        good.replace(
            "AllowOverride FileInfo AuthConfig Limit Indexes",
            "AllowOverride FileInfo FileInfo",
        ),
        good.replace(
            "AllowOverride FileInfo AuthConfig Limit Indexes",
            "AllowOverride All FileInfo",
        ),
        good.replace(
            "Options MultiViews Indexes SymLinksIfOwnerMatch IncludesNoExec",
            "Options +Indexes FollowSymLinks",
        ),
        good.replace(
            "Options MultiViews Indexes SymLinksIfOwnerMatch IncludesNoExec",
            "Options Indexes Indexes",
        ),
        good.replace("/unopened/*/public", "/unopened/**/public"),
        good.replace("/unopened/*/public", "/unopened/*/*/public"),
        good.replace("/unopened/*/public", "/unopened/user?/public"),
        good.replace("/unopened/*/public", "/unopened/[a-z]/public"),
        good.replace("/unopened/*/public", "unopened/public"),
        good.replace("/unopened/*/public", "/unopened/../public"),
        good.replace("<Directory ", "<DirectoryMatch ")
            .replace("</Directory>", "</DirectoryMatch>"),
        format!("<IfModule missing_module>\n{good}</IfModule>\n"),
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(&fragment))?;
        let p = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let c = migration::compile(source, p.as_bytes());
        assert!(!c.report.candidate_ready, "accepted {fragment}");
        assert!(
            !c.report
                .rules
                .iter()
                .any(|r| r.inactive_reasons.values().any(|v| *v == REASON)),
            "partial proof {fragment}"
        );
    }
    Ok(())
}

#[test]
fn method_directory_proofs_compose_with_url_guards_but_not_changed_or_mixed_handlers() -> Result {
    let s = common::Scratch::new()?;
    let global = section("/unopened/*/public");
    let local = crate::url_local_migration::location("/internal", false);
    let source = inspect(&s, SourceKind::Apache, &(global.clone() + &apache(&local)))?;
    for paths in [false, true] {
        let p = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "url_local_policy='zubio_url_local_v1'\n"
            + if paths {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            };
        let c = migration::compile(source.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert_eq!(
            c.report
                .rules
                .iter()
                .filter(|r| !r.mapped_scopes.is_empty())
                .count(),
            2
        );
    }
    for replacement in [
        "ProxyPass / http://127.0.0.1:5880/base/ disablereuse=on",
        "ProxyPass /app http://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / ws://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on\nProxyPass /excluded !",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &(global.clone()
                + &apache("").replace(
                    "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
                    replacement,
                )),
        )?;
        let p = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "proxy_policy='zubio_proxy_paths_v1'\n";
        let c = migration::compile(source, p.as_bytes());
        assert!(
            !c.report
                .rules
                .iter()
                .any(|r| r.inactive_reasons.values().any(|v| *v == REASON))
        );
    }
    for count in [128, 129] {
        let text = (0..count)
            .map(|i| section(&format!("/unopened/*/p{i}")))
            .collect::<String>()
            + &apache("");
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(
            source.clone(),
            deployment(
                &source,
                s.path(),
                &[(scopes(&source)[0], "http://public.test")],
            )
            .as_bytes(),
        );
        assert_eq!(
            c.report.candidate_ready,
            count == 128,
            "{:?}",
            c.report.issues
        );
    }
    Ok(())
}
