use super::*;

const REWRITE: &str = "RewriteEngine On\nRewriteCond %{HTTP:Upgrade} websocket [NC]\nRewriteCond %{HTTP:Connection} upgrade [NC]\nRewriteRule ^/(.*)$ ws://127.0.0.1:5881/$1 [P,L]";

fn contract(report: &Report, scratch: &common::Scratch) -> String {
    deployment(
        report,
        scratch.path(),
        &[(scopes(report)[0], "http://public.test")],
    ) + "proxy_policy='zubio_proxy_paths_v1'\nwebsocket_policy='zubio_websocket_rewrite_v1'\n"
}

#[test]
fn websocket_rewrite_maps_only_upgrade_destination_and_preserves_provenance() -> Result {
    let scratch = common::Scratch::new()?;
    for pattern in ["^/(.*)$", "^/?(.*)"] {
        let text = apache(&REWRITE.replace("^/(.*)$", pattern));
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = contract(&report, &scratch);
        let compiled = migration::compile(report.clone(), profile.as_bytes());
        assert!(
            compiled.report.candidate_ready && compiled.report.compatible,
            "{compiled:?}"
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
        assert_eq!(native["upstreams"].as_array().map(Vec::len), Some(2));
        let handler = &native["sites"][0]["routes"][0]["handler"];
        assert_eq!(handler["websocket"].as_bool(), Some(true));
        assert_ne!(handler["upstream"], handler["websocket_upstream"]);
        assert_eq!(
            handler["upstream"].as_str(),
            native["upstreams"][0]["name"].as_str()
        );
        assert_eq!(
            handler["websocket_upstream"].as_str(),
            native["upstreams"][1]["name"].as_str()
        );
        for r in report
            .rules
            .iter()
            .filter(|r| r.directive.to_ascii_lowercase().starts_with("rewrite"))
        {
            assert!(compiled.report.rules.iter().any(|row| {
                row.rule == r.id
                    && row
                        .generated
                        .iter()
                        .any(|path| path == "sites[0].routes[0].handler")
            }));
        }
        for missing in [
            "websocket_policy='zubio_websocket_rewrite_v1'\n",
            "proxy_policy='zubio_proxy_paths_v1'\n",
        ] {
            assert!(
                migration::compile(report.clone(), profile.replace(missing, "").as_bytes())
                    .candidate()
                    .is_none()
            );
        }
    }
    Ok(())
}

#[test]
fn websocket_rewrite_uses_separate_http_and_ws_balancers_without_discarding_workers() -> Result {
    let scratch = common::Scratch::new()?;
    let text=apache(&format!("<Proxy balancer://http-group>\nBalancerMember http://127.0.0.1:5880 route=one\nProxySet lbmethod=byrequests\n</Proxy>\n<Proxy balancer://ws-group>\nBalancerMember ws://127.0.0.1:5881 route=two\nProxySet lbmethod=byrequests\n</Proxy>\n{}",REWRITE.replace("ws://127.0.0.1:5881/","balancer://ws-group/")))
        .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on","ProxyPass / balancer://http-group/");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&report, &scratch) + "balancer_policy='zubio_balancer_v1'\n";
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(
        compiled.report.candidate_ready && compiled.report.compatible,
        "{compiled:?}"
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    assert_eq!(native["balancers"].as_array().map(Vec::len), Some(2));
    assert_eq!(native["upstreams"].as_array().map(Vec::len), Some(2));
    let handler = &native["sites"][0]["routes"][0]["handler"];
    assert_eq!(
        handler["upstream"].as_str(),
        native["balancers"][0]["name"].as_str()
    );
    assert_eq!(
        handler["websocket_upstream"].as_str(),
        native["balancers"][1]["name"].as_str()
    );
    let bad = text.replace("BalancerMember ws://", "BalancerMember http://");
    let report = inspect(&scratch, SourceKind::Apache, &bad)?;
    let profile = contract(&report, &scratch) + "balancer_policy='zubio_balancer_v1'\n";
    assert!(
        migration::compile(report, profile.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn websocket_rewrite_rejects_unknown_conditions_contexts_destinations_and_overlap() -> Result {
    let scratch = common::Scratch::new()?;
    for (from, to) in [
        ("RewriteEngine On\n", ""),
        ("RewriteEngine On", "RewriteEngine Off"),
        ("RewriteEngine On", "RewriteEngine On\nRewriteEngine On"),
        (
            "RewriteEngine On",
            "RewriteEngine On\nRewriteOptions Inherit",
        ),
        (
            "RewriteEngine On",
            "RewriteEngine On\nRewriteMap values txt:/etc/values",
        ),
        ("%{HTTP:Connection} upgrade", "%{HTTP:Upgrade} websocket"),
        ("%{HTTP:Connection}", "%{HTTP:X-Forwarded-Proto}"),
        ("websocket [NC]", "websocket [NC,OR]"),
        ("websocket [NC]", "^websocket$ [NC]"),
        ("upgrade [NC]", "upgrade"),
        ("^/(.*)$", "^/chat/(.*)$"),
        ("[P,L]", "[P,L,NE]"),
        ("ws://127.0.0.1:5881/$1", "ws://backend.test/$1"),
        ("ws://127.0.0.1:5881/$1", "ws://127.0.0.1:5881/chat/$1"),
        ("ws://127.0.0.1:5881/$1", "http://127.0.0.1:5881/$1"),
        ("ws://127.0.0.1:5881/$1", "ws://127.0.0.1:5881/$1?extra=1"),
        ("ws://127.0.0.1:5881/$1", "balancer://missing/$1"),
        ("[P,L]", "[P,L]\nRewriteRule .* /index.php [L]"),
        (
            "RewriteEngine On",
            "<Location />\nRewriteEngine On\n</Location>",
        ),
    ] {
        let text = apache(&REWRITE.replace(from, to));
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = contract(&report, &scratch);
        assert!(
            migration::compile(report, profile.as_bytes())
                .candidate()
                .is_none(),
            "accepted unsupported rewrite mutation {from} -> {to}"
        );
    }
    let text = apache(REWRITE).replace(
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
        "ProxyPass /assets/ http://127.0.0.1:5882/assets/\nProxyPass / http://127.0.0.1:5880/",
    );
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    assert!(
        migration::compile(report.clone(), contract(&report, &scratch).as_bytes())
            .candidate()
            .is_none()
    );
    // An explicit policy without source behavior must not be accepted as a bypass.
    let report = inspect(&scratch, SourceKind::Apache, &apache(""))?;
    assert!(
        migration::compile(report.clone(), contract(&report, &scratch).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}
