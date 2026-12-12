use super::*;
use crate::static_alias_migration::{apache_source, profile, with_alias_types};

#[test]
fn alias_proxy_namespaces_preserve_component_boundaries() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    for trailing in [true, false] {
        for (path, accepted) in [
            ("/api/", true),
            ("/assets-other", true),
            ("/asset/", true),
            ("/", false),
            ("/assets", false),
            ("/assets/", false),
            ("/assets/nested/", false),
            ("/asset", true),
        ] {
            let mut text = apache_source(&root, &shared, &mime).replace(
                "ServerName public.test",
                &format!("ServerName public.test\nProxyPass {path} http://127.0.0.1:5880/backend/\nProxyPassReverse {path} http://127.0.0.1:5880/backend/"),
            );
            if !trailing {
                text = text.replace(
                    &format!("Alias /assets/ \"{}/\"", shared.display()),
                    &format!("Alias /assets {shared:?}"),
                );
            }
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let source = if trailing {
                source
            } else {
                with_alias_types(&s, source, "directory")?
            };
            let contract = profile(&source, &s, &root, &shared).replace(
                "[sites.files]",
                "proxy_policy='zubio_proxy_paths_v1'\n[sites.files]",
            );
            let contract = if trailing {
                contract
            } else {
                contract.replace("path='/assets/'", "path='/assets'")
            };
            let compiled = migration::compile(source, contract.as_bytes());
            assert_eq!(
                compiled.candidate().is_some(),
                accepted,
                "trailing={trailing} proxy={path}: {:?}",
                compiled.report.issues
            );
            if !accepted && path != "/" {
                assert!(
                    compiled
                        .report
                        .issues
                        .iter()
                        .any(|i| i.code == "E_ALIAS_PROXY_ORDER"),
                    "{:?}",
                    compiled.report.issues
                );
            }
        }
    }
    Ok(())
}

#[test]
fn alias_and_http_websocket_plans_keep_independent_handlers_headers_and_provenance() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let text = apache_source(&root, &shared, &mime).replace(
        "ServerName public.test",
        "ServerName public.test\nHeader always set X-Global retained\nProxyPass /api/ http://127.0.0.1:5880/backend/\nProxyPassReverse /api/ http://127.0.0.1:5880/backend/\nProxyPass /ws ws://127.0.0.1:5881/socket\nProxyPassReverse /ws ws://127.0.0.1:5881/socket",
    );
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let contract = profile(&source, &s, &root, &shared).replace(
        "[sites.files]",
        "proxy_policy='zubio_proxy_paths_v1'\n[sites.files]",
    );
    let compiled = migration::compile(source.clone(), contract.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    assert!(compiled.report.sites[0].inactive_rule_ids.is_empty());
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
    let routes = native["sites"][0]["routes"].as_array().ok_or("no routes")?;
    assert_eq!(routes.len(), 4);
    for (index, kind) in [(0, "static"), (1, "proxy"), (2, "proxy"), (3, "static")] {
        assert_eq!(routes[index]["handler"]["kind"].as_str(), Some(kind));
    }
    assert_eq!(routes[2]["handler"]["websocket"].as_bool(), Some(true));
    assert_eq!(routes[3]["handler"]["root"].as_str(), shared.to_str());
    assert_eq!(
        routes[3]["handler"]["index"][0].as_str(),
        Some("shared.html")
    );
    assert_eq!(routes[3]["handler"]["strip_prefix"].as_bool(), Some(true));
    for r in &source.rules {
        let expected = match r.directive.to_ascii_lowercase().as_str() {
            "alias" => vec!["sites[0].routes[3].handler"],
            "proxypassreverse" => vec!["sites[0].routes[1].handler", "sites[0].routes[2].handler"],
            _ => continue,
        };
        let evaluation = compiled
            .report
            .rules
            .iter()
            .find(|row| row.rule == r.id)
            .ok_or("missing source evaluation")?;
        assert_eq!(evaluation.generated, expected);
        assert!(evaluation.inactive_scopes.is_empty());
    }
    Ok(())
}

#[test]
fn mixed_alias_proxy_conversion_keeps_unqualified_phases_and_permissions_blocking() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let original = apache_source(&root, &shared, &mime).replace(
        "ServerName public.test",
        "ServerName public.test\nProxyPass /api/ http://127.0.0.1:5880/backend/\nProxyPassReverse /api/ http://127.0.0.1:5880/backend/",
    );
    for extra in [
        "ProxyPass /excluded !",
        "ProxyPassReverse /orphan http://127.0.0.1:5882/",
        "ProxyPassMatch ^/other http://127.0.0.1:5882/",
        "<Location /api/>\nRequire all denied\n</Location>",
        "Header always set X-Unknown value env=unresolved",
        "UnknownSourcePolicy value",
        "<Directory /unrelated>\nOptions None\nAllowOverride None\nRequire all denied\n</Directory>",
        "RewriteEngine On",
        "Redirect permanent /old https://public.test/new",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &original.replace(
                "ServerName public.test",
                &format!("ServerName public.test\n{extra}"),
            ),
        )?;
        let contract = profile(&source, &s, &root, &shared).replace(
            "[sites.files]",
            "proxy_policy='zubio_proxy_paths_v1'\n[sites.files]",
        );
        assert!(
            migration::compile(source, contract.as_bytes())
                .candidate()
                .is_none(),
            "{extra}"
        );
    }
    for text in [
        original.clone(),
        original.replace(
            "DirectoryIndex shared.html",
            "AllowOverride All\nDirectoryIndex shared.html",
        ),
        original.replace(
            "DirectoryIndex main.html",
            "Options Indexes\nDirectoryIndex main.html",
        ),
        original.replace(
            "Require all granted\nDirectoryIndex shared.html",
            "Require all denied\nDirectoryIndex shared.html",
        ),
    ] {
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let contract = profile(&source, &s, &root, &shared);
        assert!(
            migration::compile(source.clone(), contract.as_bytes())
                .candidate()
                .is_none(),
            "missing proxy contract"
        );
        let enabled = contract.replace(
            "[sites.files]",
            "proxy_policy='zubio_proxy_paths_v1'\n[sites.files]",
        );
        if text != original {
            assert!(
                migration::compile(source.clone(), enabled.as_bytes())
                    .candidate()
                    .is_none(),
                "destination policy"
            );
        }
        assert!(
            migration::compile(
                source,
                enabled
                    .replace("alias_policy='zubio_alias_directories_v1'\n", "")
                    .as_bytes()
            )
            .candidate()
            .is_none(),
            "missing alias contract"
        );
    }
    Ok(())
}
