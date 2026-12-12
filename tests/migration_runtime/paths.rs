use super::*;

#[test]
fn literal_proxy_paths_and_reverse_references_require_policy_and_preserve_provenance() -> Result {
    let scratch = common::Scratch::new()?;
    let root = "ProxyPass / http://127.0.0.1:5880/ disablereuse=on";
    let mappings = "ProxyPass /r3m0t3/ws ws://127.0.0.1:5881/ws\nProxyPassReverse /r3m0t3/ws ws://127.0.0.1:5881/ws\nProxyPass /r3m0t3/api/ http://127.0.0.1:5882/api/\nProxyPassReverse /r3m0t3/api/ http://127.0.0.1:5882/api/\nProxyPass / http://127.0.0.1:5880/ disablereuse=on\nProxyPassReverse / http://127.0.0.1:5880/";
    let text = apache("").replace(root, mappings);
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    assert!(
        migration::compile(source.clone(), profile.as_bytes())
            .candidate()
            .is_none()
    );
    let compiled = migration::compile(
        source,
        format!("{profile}proxy_policy='zubio_proxy_paths_v1'\n").as_bytes(),
    );
    assert!(
        compiled.report.candidate_ready && compiled.report.compatible,
        "{compiled:?}"
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    let routes = native["sites"][0]["routes"]
        .as_array()
        .ok_or("missing routes")?;
    assert_eq!(routes.len(), 3);
    assert_eq!(native["upstreams"].as_array().map(Vec::len), Some(3));
    for route in routes {
        assert_eq!(route["prefix_match"].as_str(), Some("segment"));
        assert_eq!(
            route["handler"]["request_target"].as_str(),
            Some("canonical")
        );
        assert_eq!(
            route["handler"]["reverse"].as_array().map(Vec::len),
            Some(3)
        );
    }
    assert_eq!(routes[0]["handler"]["websocket"].as_bool(), Some(true));
    assert_eq!(routes[0]["handler"]["path_prefix"].as_str(), Some("/ws"));
    assert_eq!(routes[1]["handler"]["path_prefix"].as_str(), Some("/api/"));
    for rule in compiled
        .report
        .rules
        .iter()
        .filter(|r| r.code == "S_PROXY_PATH_SUBSET")
    {
        let reverse = compiled.report.source.rules.iter().any(|source| {
            source.id == rule.rule && source.directive.eq_ignore_ascii_case("proxypassreverse")
        });
        assert_eq!(rule.generated.len(), if reverse { 3 } else { 1 });
        assert!(
            rule.generated
                .iter()
                .all(|target| target.ends_with(".handler"))
        );
    }
    for changed in [
        apache("").replace(root, &format!("{root}\nProxyPass /later http://127.0.0.1:5881/later")),
        apache("ProxyPassReverse /orphan http://127.0.0.1:5880/orphan"),
        apache("ProxyPassReverse / http://127.0.0.1:5881/"),
        apache("").replace(root, "ProxyPass / http://backend.invalid/"),
        apache("").replace(root, "ProxyPass / http://198.51.100.1/"),
        apache("").replace(root, "ProxyPass /stats !\nProxyPass / http://127.0.0.1:5880/"),
        apache("").replace(root, "ProxyPass /bad%20path http://127.0.0.1:5880/\nProxyPass / http://127.0.0.1:5880/"),
        apache("").replace(root, "ProxyPass /specific http://127.0.0.1:5880/\nProxyPass / http://127.0.0.1:5880/ disablereuse=on"),
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &changed)?;
        let profile = deployment(&source, scratch.path(), &[(scopes(&source)[0], "http://public.test")]) + "proxy_policy='zubio_proxy_paths_v1'\n";
        assert!(migration::compile(source, profile.as_bytes()).candidate().is_none(), "unqualified path mapping exported");
    }
    Ok(())
}

#[test]
fn proxy_path_order_preserves_disjoint_component_neighbors() -> Result {
    let s = common::Scratch::new()?;
    let original = apache("").replace(
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass /asset http://127.0.0.1:5881/asset\nProxyPass /assets http://127.0.0.1:5882/assets\nProxyPass / http://127.0.0.1:5880/ disablereuse=on",
    );
    let source = inspect(&s, SourceKind::Apache, &original)?;
    let contract = deployment(
        &source,
        s.path(),
        &[(scopes(&source)[0], "http://public.test")],
    ) + "proxy_policy='zubio_proxy_paths_v1'\n";
    let compiled = migration::compile(source, contract.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
    for route in native["sites"][0]["routes"].as_array().ok_or("no routes")? {
        assert_eq!(route["prefix_match"].as_str(), Some("segment"));
    }
    Ok(())
}

#[test]
fn literal_proxy_paths_can_share_a_qualified_static_site_without_ignoring_file_policy() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.html", "fixture")?;
    let mime = scratch.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let text = static_source(
        SourceKind::Apache,
        &root,
        &mime,
        "ProxyPass /api/ http://127.0.0.1:5880/api/\nProxyPassReverse /api/ http://127.0.0.1:5880/api/",
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = file_deployment(&source, scratch.path(), &root).replace(
        "[sites.files]",
        "proxy_policy='zubio_proxy_paths_v1'\n[sites.files]",
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
        Some("static")
    );
    assert_eq!(
        native["sites"][0]["routes"][1]["handler"]["kind"].as_str(),
        Some("proxy")
    );
    assert!(compiled.report.sites[0].inactive_rule_ids.is_empty());
    Ok(())
}

fn reverse_alias_contract(source: &Report, s: &common::Scratch) -> String {
    deployment(
        source,
        s.path(),
        &[(scopes(source)[0], "http://public.test")],
    ) + "proxy_policy='zubio_proxy_paths_v1'\nproxy_reverse_policy='zubio_proxy_reverse_aliases_v1'\n"
}

#[test]
fn reverse_aliases_require_explicit_policy_and_never_create_network_destinations() -> Result {
    let s = common::Scratch::new()?;
    let aliases = [
        "http://127.0.0.2:9/old/",
        "https://response-only.invalid:9443/internal/",
        "ws://response-only.invalid/socket/",
        "wss://198.51.100.1:443/socket/",
    ];
    for alias in aliases {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &apache(&format!(
                "ProxyPassReverse / http://127.0.0.1:5880/\nProxyPassReverse / {alias}"
            )),
        )?;
        let profile = reverse_alias_contract(&source, &s);
        let missing = migration::compile(
            source.clone(),
            profile
                .replace(
                    "proxy_reverse_policy='zubio_proxy_reverse_aliases_v1'\n",
                    "",
                )
                .as_bytes(),
        );
        assert!(missing.candidate().is_none());
        assert!(
            missing
                .report
                .issues
                .iter()
                .any(|r| r.code == "E_PROXY_REVERSE")
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?}",
            compiled.report.issues
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
        assert_eq!(native["upstreams"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            native["upstreams"][0]["endpoint"]["address"].as_str(),
            Some("127.0.0.1:5880")
        );
        let table = native["sites"][0]["routes"][0]["handler"]["reverse"]
            .as_array()
            .ok_or("no reverse table")?;
        assert_eq!(table.len(), 2);
        assert_eq!(table[1]["from"].as_str(), Some(alias));
        assert_eq!(table[1]["to"].as_str(), Some("/"));
        for row in compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_PROXY_PATH_SUBSET")
        {
            assert_eq!(row.generated, ["sites[0].routes[0].handler"]);
        }
    }
    Ok(())
}

#[test]
fn reverse_aliases_preserve_source_order_duplicates_and_the_expanded_table_budget() -> Result {
    let s = common::Scratch::new()?;
    let declarations = [
        "http://response-only.invalid/private/",
        "http://response-only.invalid/private/special/",
        "http://response-only.invalid/private/",
    ];
    let text = apache(
        &declarations
            .iter()
            .map(|url| format!("ProxyPassReverse / {url}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let compiled = migration::compile(
        source.clone(),
        reverse_alias_contract(&source, &s).as_bytes(),
    );
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
    let table = native["sites"][0]["routes"][0]["handler"]["reverse"]
        .as_array()
        .ok_or("no reverse table")?;
    assert_eq!(
        table
            .iter()
            .filter_map(|r| r["from"].as_str())
            .collect::<Vec<_>>(),
        declarations
    );
    assert_eq!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_PROXY_PATH_SUBSET")
            .count(),
        4
    );
    for count in [32, 33] {
        let text = apache(
            &std::iter::repeat_n(
                "ProxyPassReverse / http://response-only.invalid/private/",
                count,
            )
            .collect::<Vec<_>>()
            .join("\n"),
        );
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let compiled = migration::compile(
            source.clone(),
            reverse_alias_contract(&source, &s).as_bytes(),
        );
        assert_eq!(
            compiled.report.candidate_ready,
            count == 32,
            "{:?}",
            compiled.report.issues
        );
        if count == 33 {
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|r| r.code == "E_PROXY_REVERSE")
            );
        }
    }
    Ok(())
}

#[test]
fn reverse_alias_contract_cannot_waive_response_syntax_request_transport_or_other_phases() -> Result
{
    let s = common::Scratch::new()?;
    for source_text in [
        apache(""),
        apache("ProxyPassReverse / http://127.0.0.1:5880/"),
        apache("ProxyPassReverse / http://response-only.invalid/ interpolate"),
        apache("ProxyPassReverse / http://user:secret@response-only.invalid/"),
        apache("ProxyPassReverse / http://response-only.invalid/a?query"),
        apache("ProxyPassReverse / http://response-only.invalid/a#fragment"),
        apache("ProxyPassReverse / ftp://response-only.invalid/a"),
        apache("ProxyPassReverse / http://response-only.invalid/a%20b"),
        apache("ProxyPassReverse /other/ http://response-only.invalid/a/"),
        apache("<Location />\nProxyPassReverse http://response-only.invalid/\n</Location>"),
        apache("<IfDefine UNKNOWN>\nProxyPassReverse / http://response-only.invalid/\n</IfDefine>"),
        apache("ProxyPassReverse / http://response-only.invalid/")
            .replace("ProxyPass / ", "ProxyPass /partial/ "),
        apache(
            "ProxyPassReverse / http://response-only.invalid/\nProxyPass /other/ http://127.0.0.1:5881/",
        ),
        apache(
            "ProxyPassReverse / http://response-only.invalid/\nRedirect /old https://public.test/new",
        ),
        apache("ProxyPassReverse / http://response-only.invalid/").replace(
            "http://127.0.0.1:5880/",
            "http://unapproved-destination.invalid/",
        ),
        apache("ProxyPassReverse / http://response-only.invalid/")
            .replace("http://127.0.0.1:5880/", "http://198.51.100.2/"),
        apache("ProxyPassReverse / http://response-only.invalid/")
            .replace("http://127.0.0.1:5880/", "https://127.0.0.1:5880/"),
        apache("ProxyPassReverse / http://response-only.invalid/")
            .replace("http://127.0.0.1:5880/", "ws://127.0.0.1:5880/"),
    ] {
        let source = inspect(&s, SourceKind::Apache, &source_text)?;
        let compiled = migration::compile(
            source.clone(),
            reverse_alias_contract(&source, &s).as_bytes(),
        );
        assert!(
            compiled.candidate().is_none(),
            "unqualified reverse contract exported: {source_text}"
        );
    }
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache("ProxyPassReverse / http://response-only.invalid/"),
    )?;
    let profile = reverse_alias_contract(&source, &s);
    for changed in [
        profile.replace("zubio_proxy_reverse_aliases_v1", "unknown"),
        profile.replace("proxy_policy='zubio_proxy_paths_v1'\n", ""),
    ] {
        assert!(
            migration::compile(source.clone(), changed.as_bytes())
                .candidate()
                .is_none()
        );
    }
    let profile = fallback_deployment(
        &source,
        s.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:18081'",
    )
    .replace(
        "[sites.fallback]",
        "proxy_reverse_policy='zubio_proxy_reverse_aliases_v1'\n[sites.fallback]",
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|r| r.code == "E_SITE_SELECTION")
    );
    let source = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        migration::compile(
            source.clone(),
            reverse_alias_contract(&source, &s).as_bytes()
        )
        .candidate()
        .is_none()
    );
    Ok(())
}

#[test]
fn https_reverse_metadata_does_not_waive_or_activate_upstream_tls_policy() -> Result {
    let s = common::Scratch::new()?;
    let text = apache(
        "SSLProxyEngine On\nSSLProxyVerify None\nProxyPassReverse / https://response-only.invalid/",
    );
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let compiled = migration::compile(
        source.clone(),
        reverse_alias_contract(&source, &s).as_bytes(),
    );
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    assert_eq!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| r.inactive_reason
                == Some("qualified_apache_http_ws_proxy_does_not_use_upstream_tls"))
            .count(),
        2
    );
    let text = text.replace("http://127.0.0.1:5880/", "https://127.0.0.1:5880/");
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let compiled = migration::compile(
        source.clone(),
        reverse_alias_contract(&source, &s).as_bytes(),
    );
    assert!(compiled.candidate().is_none());
    assert!(
        !compiled.report.rules.iter().any(|r| r.inactive_reason
            == Some("qualified_apache_http_ws_proxy_does_not_use_upstream_tls"))
    );
    Ok(())
}
