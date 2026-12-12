use super::*;

pub(crate) fn source(marker: &Path) -> String {
    apache(&format!(
        "RewriteEngine On\nRewriteCond {marker:?} -f\nRewriteCond %{{REQUEST_METHOD}} !^(GET|HEAD|OPTIONS)$\nRewriteCond %{{REQUEST_URI}} !^/api/token$\nRewriteCond %{{REQUEST_URI}} !^/api/items/[0-9a-f-]{{36}}/(upload|replace)$\nRewriteRule ^ - [R=503,L]\nErrorDocument 503 \"Temporarily read only\""
    ))
}
pub(crate) fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "proxy_policy='zubio_proxy_paths_v1'\nread_only_policy='zubio_read_only_admission_v1'\n"
}

#[test]
fn read_only_conversion_maps_complete_ordered_source_rules_and_preserves_original_provenance()
-> Result {
    let s = common::Scratch::new()?;
    let controls = common::Scratch::new()?;
    let marker = controls.path().join("readonly");
    let r = inspect(&s, SourceKind::Apache, &source(&marker))?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert_eq!(
        serde_json::to_value(&c.report.source)?,
        serde_json::to_value(&r)?
    );
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        n["sites"][0]["read_only"]["marker"].as_str(),
        marker.to_str()
    );
    let paths = n["sites"][0]["read_only"]["exempt_paths"]
        .as_array()
        .ok_or("paths")?;
    assert_eq!(paths.len(), 3);
    assert!(
        paths
            .iter()
            .any(|v| v.as_str() == Some("/api/items/{hex36}/upload"))
    );
    assert_eq!(
        n["sites"][0]["local_errors"][0]["body"].as_str(),
        Some("Temporarily read only")
    );
    for rule in r.rules.iter().filter(|r| {
        matches!(
            r.directive.as_str(),
            "RewriteEngine" | "RewriteCond" | "RewriteRule" | "ErrorDocument"
        )
    }) {
        let row = c
            .report
            .rules
            .iter()
            .find(|row| row.rule == rule.id)
            .ok_or("provenance")?;
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(!row.generated.is_empty());
        assert!(row.inactive_scopes.is_empty());
    }
    assert!(
        !migration::compile(
            r.clone(),
            profile(&r, &s)
                .replace("read_only_policy='zubio_read_only_admission_v1'\n", "")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}

#[test]
fn read_only_conversion_rejects_broader_methods_expressions_regexes_order_and_custom_errors()
-> Result {
    let s = common::Scratch::new()?;
    let controls = common::Scratch::new()?;
    let base = source(&controls.path().join("readonly"));
    for (old, new) in [
        ("(GET|HEAD|OPTIONS)", "(GET|HEAD|OPTIONS|POST)"),
        ("RewriteEngine On", "RewriteEngine Off"),
        (" -f\n", " -d\n"),
        ("!^/api/token$", "!^/api/.*$"),
        ("!^/api/token$", "!^/api/token$ [NC]"),
        ("!^/api/token$", "!^/api/token.json$"),
        ("[0-9a-f-]{36}", "[0-9a-fA-F-]{36}"),
        ("[R=503,L]", "[R=503]"),
        ("[R=503,L]", "[R=503,L]\nRewriteRule ^ - [F]"),
        ("Temporarily read only", "%{REQUEST_URI}"),
        ("Temporarily read only", "/errors/503.html"),
        ("Temporarily read only", "Default"),
        ("ErrorDocument 503", "ErrorDocument 404"),
        (
            "RewriteEngine On",
            "RewriteOptions Inherit\nRewriteEngine On",
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &base.replace(old, new))?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{old} -> {new}"
        );
    }
    let reordered = base
        .replace("RewriteCond %{REQUEST_METHOD} !^(GET|HEAD|OPTIONS)$\n", "")
        .replace(
            "RewriteRule ^",
            "RewriteCond %{REQUEST_METHOD} !^(GET|HEAD|OPTIONS)$\nRewriteRule ^",
        );
    let r = inspect(&s, SourceKind::Apache, &reordered)?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}

#[test]
fn read_only_conversion_keeps_independent_policy_and_resource_gates_and_composes_with_http_pool()
-> Result {
    let s = common::Scratch::new()?;
    let controls = common::Scratch::new()?;
    let base = source(&controls.path().join("readonly"));
    for extra in [
        "RequestHeader set X-Unknown expr=%{REMOTE_ADDR}",
        "LimitRequestBody 250000000",
        "ErrorDocument 404 /missing.html",
        "ProxyPass /other http://127.0.0.1:5881/",
        "RewriteMap lookup txt:/tmp/unqualified",
    ] {
        let r = inspect(
            &s,
            SourceKind::Apache,
            &base.replace("</VirtualHost>", &format!("{extra}\n</VirtualHost>")),
        )?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{extra}"
        );
    }
    let r = inspect(
        &s,
        SourceKind::Apache,
        &base.replace(
            "disablereuse=on",
            "connectiontimeout=5 timeout=900 flushpackets=on",
        ),
    )?;
    let c = migration::compile(
        r.clone(),
        (profile(&r, &s) + "proxy_pool_policy='zubio_literal_http_pool_v1'\n").as_bytes(),
    );
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        n["upstreams"][0]["pool"]["response_timeout_seconds"].as_i64(),
        Some(900)
    );
    assert!(n["sites"][0].get("read_only").is_some());
    Ok(())
}
