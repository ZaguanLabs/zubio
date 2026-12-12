use super::*;

#[test]
fn balancer_conversion_keeps_ws_groups_and_refuses_cross_scope_or_unused_workers() -> Result {
    let scratch = common::Scratch::new()?;
    let text = source(
        "BalancerMember ws://127.0.0.1:5880 route=backend1\nBalancerMember ws://127.0.0.1:5881/ route=backend2",
        "ProxySet lbmethod=byrequests",
    );
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(report.clone(), contract(&report, &scratch).as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["websocket"].as_bool(),
        Some(true)
    );
    let definition =
        "<Proxy balancer://cluster>\nBalancerMember http://127.0.0.1:5880/\n</Proxy>\n";
    let good = source("BalancerMember http://127.0.0.1:5880/", "");
    for text in [
        good.replace("ProxyPass / balancer://cluster/","ProxyPass / balancer://unknown/"),
        good.replace("</VirtualHost>",&format!("{definition}</VirtualHost>")),
        format!("{definition}{}",good.replace(definition,"")),
        good.replace("</VirtualHost>","<Proxy balancer://unused>\nBalancerMember http://127.0.0.1:5881/\n</Proxy>\n</VirtualHost>"),
        source("BalancerMember http://127.0.0.1:5880/\nRequire all denied",""),
        source("BalancerMember http://127.0.0.1:5880/\nAuthType Basic\nAuthName private\nAuthUserFile /etc/zubio/fixture.users\nRequire valid-user",""),
    ] {
        let report=inspect(&scratch,SourceKind::Apache,&text)?;
        let compiled=migration::compile(report.clone(),contract(&report,&scratch).as_bytes());
        assert!(compiled.candidate().is_none());
    }
    Ok(())
}

fn source(members: &str, settings: &str) -> String {
    apache(&format!("<Proxy balancer://cluster>\n{members}\n{settings}\n</Proxy>\nProxyPassReverse / balancer://cluster/"))
        .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on", "ProxyPass / balancer://cluster/")
}
fn contract(source: &Report, scratch: &common::Scratch) -> String {
    deployment(
        source,
        scratch.path(),
        &[(scopes(source)[0], "http://public.test")],
    ) + "proxy_policy='zubio_proxy_paths_v1'\nbalancer_policy='zubio_balancer_v1'\n"
}

#[test]
fn balancer_conversion_preserves_members_weights_worker_health_and_reverse_policy() -> Result {
    let scratch = common::Scratch::new()?;
    let source_text = source(
        "BalancerMember http://127.0.0.1:5880 loadfactor=3 route=backend1 hcmethod=GET hcuri=/health hcinterval=30 hcpasses=2 hcfails=3 retry=60 keepalive=On ttl=600 timeout=3600\nBalancerMember http://127.0.0.1:5881/ loadfactor=1 route=backend2 hcmethod=GET hcuri=/health hcinterval=30 hcpasses=2 hcfails=3 retry=60 keepalive=On ttl=600 timeout=3600",
        "ProxySet lbmethod=byrequests\nProxySet failonstatus=500,502,503,504",
    );
    let report = inspect(&scratch, SourceKind::Apache, &source_text)?;
    let profile = contract(&report, &scratch);
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(
        compiled.report.candidate_ready && compiled.report.compatible,
        "{compiled:?}"
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(native["balancers"].as_array().map(Vec::len), Some(1));
    assert_eq!(native["upstreams"].as_array().map(Vec::len), Some(2));
    let group = &native["balancers"][0];
    assert_eq!(group["members"][0]["weight"].as_i64(), Some(3));
    assert_eq!(group["members"][1]["weight"].as_i64(), Some(1));
    assert_eq!(group["retry_seconds"].as_i64(), Some(60));
    assert_eq!(group["failure_statuses"].as_array().map(Vec::len), Some(4));
    assert_eq!(group["health"]["method"].as_str(), Some("GET"));
    assert_eq!(group["health"]["path"].as_str(), Some("/health"));
    assert_eq!(group["health"]["interval_seconds"].as_i64(), Some(30));
    assert_eq!(group["health"]["passes"].as_i64(), Some(2));
    assert_eq!(group["health"]["fails"].as_i64(), Some(3));
    for (index, label) in [(0, "backend1"), (1, "backend2")] {
        let upstream = &native["upstreams"][index];
        assert!(
            upstream["name"]
                .as_str()
                .is_some_and(|name| name.ends_with(label))
        );
        assert_eq!(upstream["pool"]["tcp_keepalive"].as_bool(), Some(true));
        assert_eq!(upstream["pool"]["idle_timeout_seconds"].as_i64(), Some(600));
        assert_eq!(
            upstream["pool"]["response_timeout_seconds"].as_i64(),
            Some(3600)
        );
    }
    let handler = &native["sites"][0]["routes"][0]["handler"];
    assert_eq!(handler["upstream"].as_str(), group["name"].as_str());
    assert_eq!(handler["reverse"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        handler["reverse"][0]["from"].as_str(),
        Some("http://127.0.0.1:5880/")
    );
    assert!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_BALANCER_SUBSET")
            .all(|r| r.generated == ["sites[0].routes[0].handler"])
    );
    for (profile, expected) in [
        (
            profile.replace("balancer_policy='zubio_balancer_v1'\n", ""),
            "E_BALANCER_CONTRACT",
        ),
        (
            profile.replace("proxy_policy='zubio_proxy_paths_v1'\n", ""),
            "E_PROXY_CONTRACT",
        ),
    ] {
        let blocked = migration::compile(
            inspect(&scratch, SourceKind::Apache, &source_text)?,
            profile.as_bytes(),
        );
        assert!(blocked.candidate().is_none());
        assert!(blocked.report.issues.iter().any(|i| i.code == expected));
    }
    Ok(())
}

#[test]
fn balancer_conversion_reuses_one_group_and_keeps_global_reverse_order_on_every_route() -> Result {
    let scratch = common::Scratch::new()?;
    let text=source("BalancerMember http://127.0.0.1:5880/\nBalancerMember http://127.0.0.1:5881/", "ProxySet lbmethod=byrequests")
        .replace("ProxyPass / balancer://cluster/", "ProxyPass /api/ balancer://cluster/\nProxyPassReverse /api/ balancer://cluster/\nProxyPass / balancer://cluster/");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(report.clone(), contract(&report, &scratch).as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(native["balancers"].as_array().map(Vec::len), Some(1));
    assert_eq!(native["upstreams"].as_array().map(Vec::len), Some(2));
    let routes = native["sites"][0]["routes"]
        .as_array()
        .ok_or("missing routes")?;
    assert_eq!(routes.len(), 2);
    for route in routes {
        assert_eq!(
            route["handler"]["reverse"].as_array().map(Vec::len),
            Some(4)
        );
        assert_eq!(route["handler"]["reverse"][0]["to"].as_str(), Some("/api/"));
        assert_eq!(route["handler"]["reverse"][2]["to"].as_str(), Some("/"));
    }
    assert_eq!(
        routes[0]["handler"]["upstream"],
        routes[1]["handler"]["upstream"]
    );
    Ok(())
}

#[test]
fn balancer_conversion_rejects_ambiguous_or_unrepresented_worker_policy() -> Result {
    let scratch = common::Scratch::new()?;
    let good = "BalancerMember http://127.0.0.1:5880/";
    for (members, settings) in [
        ("", "ProxySet lbmethod=byrequests"),
        ("BalancerMember http://backend.invalid/", ""),
        ("BalancerMember http://198.51.100.1/", ""),
        ("BalancerMember https://127.0.0.1:5880/", ""),
        ("BalancerMember http://127.0.0.1:5880/app/", ""),
        ("BalancerMember http://127.0.0.1:5880/ loadfactor=2.5", ""),
        ("BalancerMember http://127.0.0.1:5880/ unknown=On", ""),
        ("BalancerMember http://127.0.0.1:5880/ status=+H", ""),
        (
            "BalancerMember http://127.0.0.1:5880/ hcmethod=GET hcexpr=ok",
            "",
        ),
        ("BalancerMember http://127.0.0.1:5880/ hcmethod=TCP", ""),
        ("BalancerMember http://127.0.0.1:5880/ hcuri=/health", ""),
        (
            "BalancerMember http://127.0.0.1:5880/\nBalancerMember http://127.0.0.1:5880",
            "",
        ),
        (
            "BalancerMember http://127.0.0.1:5880/ retry=1\nBalancerMember http://127.0.0.1:5881/ retry=60",
            "",
        ),
        (
            "BalancerMember http://127.0.0.1:5880/ hcmethod=GET\nBalancerMember http://127.0.0.1:5881/",
            "",
        ),
        (
            "BalancerMember http://127.0.0.1:5880/\nBalancerMember ws://127.0.0.1:5881/",
            "",
        ),
        (good, "ProxySet lbmethod=bytraffic"),
        (good, "ProxySet stickysession=SESSIONID"),
        (good, "ProxySet forcerecovery=On"),
        (good, "ProxySet failonstatus=200"),
        (
            good,
            "ProxySet lbmethod=byrequests\nProxySet lbmethod=byrequests",
        ),
        (good, "ProxySet"),
    ] {
        let text = source(members, settings);
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let compiled = migration::compile(report.clone(), contract(&report, &scratch).as_bytes());
        assert!(compiled.candidate().is_none(), "unqualified group exported");
    }
    // Even an unreferenced declaration can change shared source worker state.
    let text = source(good, "")
        .replace(
            "ProxyPass / balancer://cluster/",
            "ProxyPass / http://127.0.0.1:5880/",
        )
        .replace("ProxyPassReverse / balancer://cluster/", "");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(
        report.clone(),
        deployment(
            &report,
            scratch.path(),
            &[(scopes(&report)[0], "http://public.test")],
        )
        .as_bytes(),
    );
    assert!(compiled.candidate().is_none());
    Ok(())
}
