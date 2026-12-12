use super::*;

pub(super) fn location(prefix: &str, merging: bool) -> String {
    format!(
        "<Location {prefix}>\n{}Require local\n</Location>\n",
        if merging { "AuthMerging Off\n" } else { "" }
    )
}

#[test]
fn url_local_contract_maps_global_and_vhost_sections_with_exact_provenance() -> Result {
    let s = common::Scratch::new()?;
    for paths in [false, true] {
        let text = location("/global", false) + &apache(&location("/private/", true));
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let scope = scopes(&source)[0];
        let profile = deployment(&source, s.path(), &[(scope, "http://public.test")]);
        let absent = migration::compile(source.clone(), profile.as_bytes());
        assert!(
            !absent.report.candidate_ready
                && absent
                    .report
                    .rules
                    .iter()
                    .all(|r| r.mapped_scopes.is_empty())
        );
        let profile = profile
            + "url_local_policy='zubio_url_local_v1'\n"
            + if paths {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            };
        let c = migration::compile(source.clone(), profile.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        let guards = v["sites"][0]["url_access"].as_array().ok_or("guards")?;
        assert_eq!(guards.len(), 2);
        assert_eq!(guards[0]["prefix"].as_str(), Some("/global"));
        assert_eq!(guards[1]["prefix"].as_str(), Some("/private/"));
        assert!(
            guards
                .iter()
                .all(|g| g["require"].as_str() == Some("local"))
        );
        let mapped: Vec<_> = c
            .report
            .rules
            .iter()
            .filter(|r| !r.mapped_scopes.is_empty())
            .collect();
        assert_eq!(mapped.len(), 5);
        for row in mapped {
            assert_eq!(row.mapped_scopes, [scope]);
            assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
            assert_eq!(row.generated.len(), 1);
            assert!(row.generated[0].starts_with("sites[0].url_access["));
            assert_eq!(
                c.report.source.rules[row.rule - 1].parent,
                source.rules[row.rule - 1].parent
            );
        }
        assert_eq!(c.report.source.source_sha256, source.source_sha256);
    }
    Ok(())
}

#[test]
fn url_local_mapping_is_per_site_and_never_waives_a_shared_rule() -> Result {
    let s = common::Scratch::new()?;
    let text = location("/private", false)
        + &apache("")
        + "<VirtualHost 127.0.0.1:18080>\nServerName other.test\nProxyPass / http://127.0.0.1:5880/ disablereuse=on\n</VirtualHost>\n";
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let ids = scopes(&source);
    let profile = deployment(&source, s.path(), &[(ids[0], "http://public.test")])
        + "url_local_policy='zubio_url_local_v1'\n"
        + &format!(
            "[[sites]]\nscope={}\nmode='native'\npublic_origin='http://other.test'\n",
            ids[1]
        );
    let c = migration::compile(source.clone(), profile.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert!(
        c.report
            .sites
            .iter()
            .find(|s| s.scope == ids[0])
            .ok_or("first")?
            .candidate
    );
    assert!(
        !c.report
            .sites
            .iter()
            .find(|s| s.scope == ids[1])
            .ok_or("second")?
            .candidate
    );
    assert!(c.report.issues.iter().all(|i| i.scope != Some(ids[0])));
    assert!(c.report.issues.iter().any(|i| i.scope == Some(ids[1])));
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|r| r.mapped_scopes == [ids[0]])
            .count(),
        2
    );
    let c = migration::compile(
        source,
        (profile + "url_local_policy='zubio_url_local_v1'\n").as_bytes(),
    );
    assert!(
        c.report.compatible && c.report.sites.iter().all(|s| s.candidate),
        "{:?}",
        c.report.issues
    );
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|r| r.mapped_scopes == ids)
            .count(),
        2
    );
    Ok(())
}

#[test]
fn url_local_rejects_unknown_children_overlaps_providers_and_merge_contexts() -> Result {
    let s = common::Scratch::new()?;
    let good = location("/private", false);
    for fragment in [
        good.replace("Require local", "Require all granted"),
        good.replace("Require local", "Require not local"),
        good.replace("Require local", "Require local\nRequire local"),
        good.replace("Require local", "Require local\nUnknownDirective x"),
        good.replace("Require local", "AuthMerging And\nRequire local"),
        good.replace(
            "Require local",
            "AuthMerging Off\nAuthMerging Off\nRequire local",
        ),
        good.replace(
            "Require local",
            "<RequireAll>\nRequire local\n</RequireAll>",
        ),
        good.replace("Require local", "AuthType Basic\nRequire local"),
        good.replace("/private", "/private*"),
        good.replace("/private", "/private%2f"),
        good.replace("<Location ", "<LocationMatch ")
            .replace("</Location>", "</LocationMatch>"),
        format!("<IfModule missing_module>\n{good}</IfModule>\n"),
        good.clone() + &location("/private/child", true),
        good.clone() + &location("/private", true),
        good.clone() + "AuthMerging Off\n",
        good.clone() + "Require all granted\n",
        good.clone() + "<Limit POST>\nRequire local\n</Limit>\n",
        (0..33)
            .map(|i| location(&format!("/r{i}"), false))
            .collect(),
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(&fragment))?;
        let p = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "url_local_policy='zubio_url_local_v1'\n";
        let c = migration::compile(source, p.as_bytes());
        assert!(!c.report.candidate_ready, "accepted {fragment}");
        assert!(
            c.report.rules.iter().all(|r| r.mapped_scopes.is_empty()),
            "partial mapping {fragment}"
        );
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| matches!(i.code, "E_URL_LOCAL_SCOPE" | "E_URL_LOCAL_CONTRACT")),
            "{:?}",
            c.report.issues
        );
    }
    Ok(())
}

#[test]
fn url_local_contract_excludes_early_redirects_and_changed_proxy_paths() -> Result {
    let s = common::Scratch::new()?;
    for text in [
        apache(&location("/private", false))
            .replace("http://127.0.0.1:5880/", "http://127.0.0.1:5880/base/"),
        apache(&(location("/private", false) + "Redirect /old https://public.test/new\n")),
        apache(
            &(location("/private", false)
                + "RewriteEngine On\nRewriteRule ^ https://public.test/ [R=301,L]\n"),
        ),
        apache(
            &(location("/private", false)
                + "ProxyPass /extra http://127.0.0.1:5881/ disablereuse=on\n"),
        ),
        apache(&location("/private", false))
            .replace("http://127.0.0.1:5880/", "ws://127.0.0.1:5880/"),
    ] {
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let p = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "url_local_policy='zubio_url_local_v1'\nproxy_policy='zubio_proxy_paths_v1'\n";
        let c = migration::compile(source, p.as_bytes());
        assert!(!c.report.candidate_ready);
        assert!(c.report.rules.iter().all(|r| r.mapped_scopes.is_empty()));
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| i.code == "E_URL_LOCAL_CONTRACT"),
            "{:?}",
            c.report.issues
        );
    }
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache(&location("/private", false)),
    )?;
    let p = deployment(
        &source,
        s.path(),
        &[(scopes(&source)[0], "http://public.test")],
    ) + "url_local_policy='unknown'\n";
    let c = migration::compile(source, p.as_bytes());
    assert!(
        !c.report.candidate_ready
            && c.report
                .issues
                .iter()
                .any(|i| i.code == "E_URL_LOCAL_CONTRACT")
    );
    Ok(())
}

#[test]
fn url_local_independent_environment_and_representation_gates_remain_blocking() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "SetEnvIfNoCase Authorization (.+) HTTP_AUTHORIZATION=$1",
        "AddOutputFilter INCLUDES .shtml",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &apache(&(location("/private", false) + extra)),
        )?;
        let p = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "url_local_policy='zubio_url_local_v1'\n";
        let c = migration::compile(source, p.as_bytes());
        assert!(!c.report.candidate_ready);
        assert_eq!(
            c.report
                .rules
                .iter()
                .filter(|r| !r.mapped_scopes.is_empty())
                .count(),
            2
        );
        assert!(
            c.report
                .rules
                .iter()
                .filter(|r| !r.mapped_scopes.is_empty())
                .all(|r| r.generated.is_empty())
        );
    }
    Ok(())
}
