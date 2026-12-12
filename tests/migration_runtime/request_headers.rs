use super::*;

fn contract(report: &Report, s: &common::Scratch) -> String {
    deployment(
        report,
        s.path(),
        &[(scopes(report)[0], "http://public.test")],
    ) + "request_header_policy='zubio_proxy_identity_v1'\n"
}

fn fixed_contract(report: &Report, s: &common::Scratch) -> String {
    contract(report, s).replace("zubio_proxy_identity_v1", "zubio_proxy_fixed_host_v1")
}

#[test]
fn fixed_host_contract_preserves_endpoint_and_binds_each_identity_component() -> Result {
    let s = common::Scratch::new()?;
    let text = apache("RequestHeader set Host backend.invalid:8443\nRequestHeader set X-Forwarded-Host public.test\nRequestHeader set X-Forwarded-Proto http\nRequestHeader set X-Forwarded-Port 80")
        .replace("ProxyPreserveHost Off", "ProxyPreserveHost On");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    for paths in [false, true] {
        let p = fixed_contract(&r, &s)
            + if paths {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            };
        for old in ["zubio_proxy_identity_v1", "unknown"] {
            assert!(
                migration::compile(
                    r.clone(),
                    p.replace("zubio_proxy_fixed_host_v1", old).as_bytes()
                )
                .candidate()
                .is_none()
            );
        }
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
        assert_eq!(n["upstreams"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            n["upstreams"][0]["endpoint"]["address"].as_str(),
            Some("127.0.0.1:5880")
        );
        assert_eq!(
            n["upstreams"][0]["authority"].as_str(),
            Some("backend.invalid:8443")
        );
        assert_eq!(
            n["sites"][0]["public_origin"].as_str(),
            Some("http://public.test")
        );
        assert_eq!(
            n["sites"][0]["routes"][0]["handler"]["authority_policy"].as_str(),
            Some("configured")
        );
        assert_eq!(
            n["sites"][0]["routes"][0]["handler"]["forwarded_port_header"].as_bool(),
            Some(true)
        );
        for row in c
            .report
            .rules
            .iter()
            .filter(|row| row.code == "S_PROXY_IDENTITY_COMPONENT")
        {
            assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
            assert!(!row.generated.is_empty());
            assert_eq!(
                row.generated.len(),
                if row
                    .generated
                    .iter()
                    .any(|v| v.ends_with("authority_policy"))
                {
                    2
                } else {
                    1
                }
            );
        }
        assert!(
            c.report
                .policy_differences
                .iter()
                .any(|v| v.contains("zubio_proxy_fixed_host_v1")
                    && v.contains("appended backend-host list"))
        );
        assert_eq!(c.report.source.source_sha256, r.source_sha256);
    }
    Ok(())
}

#[test]
fn fixed_host_contract_merges_main_server_before_vhost_and_keeps_overridden_bindings() -> Result {
    let s = common::Scratch::new()?;
    let text = apache("RequestHeader set Host first.invalid\nRequestHeader set Host final.invalid:8081\nRequestHeader set X-Forwarded-Host first-public.invalid\nRequestHeader set X-Forwarded-Host public.test\nRequestHeader set X-Forwarded-Proto http")
        .replace("ProxyPreserveHost Off", "ProxyPreserveHost On")
        + "RequestHeader set Host global-after-site.invalid\nRequestHeader set X-Forwarded-Host global-after-site.invalid\nRequestHeader set X-Forwarded-Proto https\n";
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(r.clone(), fixed_contract(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
    assert_eq!(
        n["upstreams"][0]["authority"].as_str(),
        Some("final.invalid:8081")
    );
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|r| r.code == "S_PROXY_IDENTITY_COMPONENT" && !r.generated.is_empty())
            .count(),
        8
    );
    assert!(
        c.report
            .rules
            .iter()
            .filter(|r| r.code == "S_PROXY_IDENTITY_COMPONENT")
            .all(|r| r.inactive_scopes.is_empty())
    );
    let only_global = "RequestHeader set Host global.invalid:8082\nRequestHeader set X-Forwarded-Host public.test\n".to_owned() + &apache("").replace("ProxyPreserveHost Off", "ProxyPreserveHost On");
    let r = inspect(&s, SourceKind::Apache, &only_global)?;
    let c = migration::compile(r.clone(), fixed_contract(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
    assert_eq!(
        n["upstreams"][0]["authority"].as_str(),
        Some("global.invalid:8082")
    );
    Ok(())
}

#[test]
fn fixed_host_contract_rejects_incomplete_ambiguous_foreign_and_mixed_policy() -> Result {
    let s = common::Scratch::new()?;
    let base = apache("RequestHeader set Host backend.invalid:8443\nRequestHeader set X-Forwarded-Host public.test\nRequestHeader set X-Forwarded-Proto http")
        .replace("ProxyPreserveHost Off", "ProxyPreserveHost On");
    for text in [
        base.replace("RequestHeader set Host backend.invalid:8443\n", ""),
        base.replace("RequestHeader set X-Forwarded-Host public.test\n", ""),
        base.replace("ProxyPreserveHost On", "ProxyPreserveHost Off"),
        base.replace("ProxyPreserveHost On\n", ""),
        base.replace("backend.invalid:8443", "user@backend.invalid:8443"),
        base.replace("backend.invalid:8443", "backend.invalid/path"),
        base.replace("backend.invalid:8443", "backend.invalid:0"),
        base.replace("backend.invalid:8443", "backend.invalid,other.invalid"),
        base.replace("backend.invalid:8443", "expr=%{HTTP_HOST}"),
        base.replace("backend.invalid:8443", "${UNRESOLVED}"),
        base.replace("X-Forwarded-Host public.test", "X-Forwarded-Host foreign.test"),
        base.replace("X-Forwarded-Host public.test", "X-Forwarded-Host public.test:80"),
        base.replace("X-Forwarded-Host public.test", "X-Forwarded-Host public.test,backend.invalid"),
        base.replace("X-Forwarded-Host public.test", "X-Forwarded-Host public.test early"),
        base.replace("X-Forwarded-Host public.test", "X-Forwarded-Host public.test env=ACTIVE"),
        base.replace("RequestHeader set Host", "RequestHeader setifempty Host"),
        base.replace("ProxyPass / ", "ProxyPass /api/ "),
        base.replace("127.0.0.1:5880/", "127.0.0.1:5880/changed/"),
        base.replace("http://127.0.0.1:5880/", "ws://127.0.0.1:5880/"),
        base.replace("<VirtualHost", "<Location />\nRequestHeader set Host url.invalid\n</Location>\n<VirtualHost"),
        base.replace("</VirtualHost>", "<Directory /unobserved>\nRequestHeader set Host directory.invalid\n</Directory>\n</VirtualHost>"),
        base.replace("</VirtualHost>", "RequestHeader append X-Forwarded-Host other.invalid\n</VirtualHost>"),
        base.replace("</VirtualHost>", "ProxyPass /other/ http://127.0.0.1:5881/\n</VirtualHost>"),
        base.replace("</VirtualHost>", "ProxyPass /excluded !\n</VirtualHost>"),
        base.replace("</VirtualHost>", "ProxyAddHeaders Off\n</VirtualHost>"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = fixed_contract(&r, &s) + "proxy_policy='zubio_proxy_paths_v1'\n";
        let c = migration::compile(r, p.as_bytes());
        assert!(c.candidate().is_none(), "{:?}", c.report.issues);
    }
    let oversized = base.replace(
        "backend.invalid:8443",
        &format!(
            "{}:65535",
            [
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(61)
            ]
            .join(".")
        ),
    );
    let r = inspect(&s, SourceKind::Apache, &oversized)?;
    assert!(
        migration::compile(r.clone(), fixed_contract(&r, &s).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn proxy_identity_contract_maps_literal_headers_without_implicit_source_discard() -> Result {
    let s = common::Scratch::new()?;
    for source_headers in [
        "RequestHeader set X-Forwarded-Proto http",
        "RequestHeader set X-Forwarded-Port 80",
        "RequestHeader set X-Forwarded-Proto http\nRequestHeader set X-Forwarded-Port 80",
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(source_headers))?;
        let profile = contract(&source, &s);
        assert!(
            migration::compile(
                source.clone(),
                profile
                    .replace("request_header_policy='zubio_proxy_identity_v1'\n", "")
                    .as_bytes()
            )
            .candidate()
            .is_none()
        );
        let compiled = migration::compile(source.clone(), profile.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?}",
            compiled.report.issues
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
        assert_eq!(
            native["sites"][0]["routes"][0]["handler"]
                .get("forwarded_port_header")
                .and_then(serde_json::Value::as_bool),
            Some(source_headers.contains("Port"))
        );
        for r in source
            .rules
            .iter()
            .filter(|r| r.directive.eq_ignore_ascii_case("requestheader"))
        {
            let row = compiled
                .report
                .rules
                .iter()
                .find(|row| row.rule == r.id)
                .ok_or("no evaluation")?;
            assert_eq!(row.code, "S_PROXY_IDENTITY_COMPONENT");
            assert!(row.inactive_scopes.is_empty());
            assert_eq!(row.generated.len(), 1);
            assert!(row.generated[0].starts_with("sites[0].routes[0].handler"));
        }
        let path_profile = profile.clone() + "proxy_policy='zubio_proxy_paths_v1'\n";
        let via_paths = migration::compile(source.clone(), path_profile.as_bytes());
        assert!(
            via_paths.report.candidate_ready,
            "{:?}",
            via_paths.report.issues
        );
        let mapped: serde_json::Value =
            crate::parse_candidate(via_paths.candidate().ok_or("no path candidate")?)?;
        assert_eq!(
            mapped["sites"][0]["routes"][0]["handler"]
                .get("forwarded_port_header")
                .and_then(serde_json::Value::as_bool),
            Some(source_headers.contains("Port"))
        );
    }
    Ok(())
}

#[test]
fn proxy_identity_arrays_merge_global_then_vhost_and_preserve_each_occurrence() -> Result {
    let s = common::Scratch::new()?;
    let text = apache(
        "RequestHeader set X-Forwarded-Proto https\nRequestHeader set X-Forwarded-Proto http\nRequestHeader set X-Forwarded-Port 80",
    ) + "RequestHeader set X-Forwarded-Proto https\nRequestHeader set X-Forwarded-Port 443\n";
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    for r in source
        .rules
        .iter()
        .filter(|r| r.directive.eq_ignore_ascii_case("requestheader"))
    {
        assert_eq!(
            compiled
                .report
                .rules
                .iter()
                .find(|row| row.rule == r.id)
                .ok_or("no provenance")?
                .generated
                .len(),
            1
        );
    }
    Ok(())
}

#[test]
fn proxy_identity_contract_rejects_mismatches_arbitrary_edits_and_other_contexts() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "",
        "RequestHeader set X-Forwarded-Proto https",
        "RequestHeader set X-Forwarded-Port 443",
        "RequestHeader set X-Forwarded-Port 0",
        "RequestHeader set X-Forwarded-Port 080",
        "RequestHeader set X-Forwarded-Port +80",
        "RequestHeader set X-Forwarded-Proto HTTP",
        "RequestHeader set X-Forwarded-Port 65536",
        "RequestHeader setifempty X-Forwarded-Proto http",
        "RequestHeader set X-Forwarded-Proto http early",
        "RequestHeader set X-Forwarded-Proto http env=ACTIVE",
        "RequestHeader set X-Forwarded-Proto expr=%{REQUEST_SCHEME}",
        "RequestHeader unset X-Forwarded-Proto",
        "RequestHeader set Host backend.test",
        "RequestHeader set X-Private value",
        "<Location />\nRequestHeader set X-Forwarded-Proto http\n</Location>",
        "<Directory /srv/site>\nRequestHeader set X-Forwarded-Proto http\n</Directory>",
        "<IfDefine UNKNOWN>\nRequestHeader set X-Forwarded-Proto http\n</IfDefine>",
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(extra))?;
        assert!(
            migration::compile(source.clone(), contract(&source, &s).as_bytes())
                .candidate()
                .is_none(),
            "{extra}"
        );
    }
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache("RequestHeader set X-Forwarded-Proto http"),
    )?;
    assert!(
        migration::compile(
            source.clone(),
            contract(&source, &s)
                .replace("zubio_proxy_identity_v1", "unknown")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    let profile = fallback_deployment(
        &source,
        s.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:18081'",
    )
    .replace(
        "[sites.fallback]",
        "request_header_policy='zubio_proxy_identity_v1'\n[sites.fallback]",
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
        migration::compile(source.clone(), contract(&source, &s).as_bytes())
            .candidate()
            .is_none()
    );
    let source = inspect(
        &s,
        SourceKind::Apache,
        &redirect_source(
            SourceKind::Apache,
            "RequestHeader set X-Forwarded-Proto http\nRedirect permanent / https://public.test/",
        ),
    )?;
    assert!(
        migration::compile(source.clone(), contract(&source, &s).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}
