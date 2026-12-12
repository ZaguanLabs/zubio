use super::*;
fn source(options: &str) -> String {
    apache("").replace("disablereuse=on", options)
}
pub(crate) fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "proxy_policy='zubio_proxy_paths_v1'\nproxy_pool_policy='zubio_literal_http_pool_v1'\n"
}
#[test]
fn literal_http_pool_preserves_finite_timeouts_reuse_and_original_source_provenance() -> Result {
    let s = common::Scratch::new()?;
    for (options, reuse, connect, response) in [
        (
            "connectiontimeout=5 timeout=900 flushpackets=on",
            true,
            5,
            Some(900),
        ),
        (
            "timeout=1 connectiontimeout=86400 disablereuse=on flushpackets=off",
            false,
            86400,
            Some(1),
        ),
        ("flushpackets=on", true, 5, None),
    ] {
        let r = inspect(&s, SourceKind::Apache, &source(options))?;
        let original = serde_json::to_vec(&r)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert_eq!(serde_json::to_vec(&c.report.source)?, original);
        let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        let pool = &n["upstreams"][0]["pool"];
        assert_eq!(pool["reuse"].as_bool(), Some(reuse));
        assert_eq!(pool["connect_timeout_seconds"].as_i64(), Some(connect));
        assert_eq!(
            pool.get("response_timeout_seconds")
                .and_then(serde_json::Value::as_i64),
            response
        );
        let pass = r
            .rules
            .iter()
            .find(|r| r.directive == "ProxyPass")
            .ok_or("pass")?;
        let row = c
            .report
            .rules
            .iter()
            .find(|e| e.rule == pass.id)
            .ok_or("provenance")?;
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(!row.generated.is_empty());
        assert!(
            !migration::compile(
                r.clone(),
                profile(&r, &s)
                    .replace("proxy_pool_policy='zubio_literal_http_pool_v1'\n", "")
                    .as_bytes()
            )
            .report
            .candidate_ready
        );
    }
    Ok(())
}
#[test]
fn literal_http_pool_keeps_sharing_alternate_protocols_units_and_unknown_options_blocking() -> Result
{
    let s = common::Scratch::new()?;
    for options in [
        "timeout=0",
        "timeout=86401",
        "timeout=1ms",
        "timeout=1.5",
        "timeout=1 timeout=2",
        "timeout=5 unknown=on",
        "timeout=5 upgrade=websocket",
        "disablereuse=on",
        "timeout=5 flushpackets=auto",
    ] {
        let r = inspect(&s, SourceKind::Apache, &source(options))?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "accepted {options}"
        );
    }
    let good = source("connectiontimeout=5 timeout=900");
    for text in [
        good.replace("http://127.0.0.1:5880/", "ws://127.0.0.1:5880/"),
        good.replace("ProxyPass / ", "ProxyPass /partial "),
        good.replace("http://127.0.0.1:5880/", "http://127.0.0.1:5880/base/"),
        good.replace(
            "</VirtualHost>",
            "ProxyPass /other http://127.0.0.1:5881/\n</VirtualHost>",
        ),
        good.replace(
            "</VirtualHost>",
            "<Proxy http://127.0.0.1:5880/>\nProxySet timeout=5\n</Proxy>\n</VirtualHost>",
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}
#[test]
fn literal_http_pool_survives_independent_source_no_keepalive_conversion_without_resetting_timeouts()
-> Result {
    let s = common::Scratch::new()?;
    let text =
        "SetEnv proxy-nokeepalive 1\n".to_owned() + &source("connectiontimeout=7 timeout=900");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(
        r.clone(),
        (profile(&r, &s) + "proxy_environment_policy='zubio_proxy_environment_v1'\n").as_bytes(),
    );
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    let p = &n["upstreams"][0]["pool"];
    assert_eq!(p["reuse"].as_bool(), Some(false));
    assert_eq!(p["connect_timeout_seconds"].as_i64(), Some(7));
    assert_eq!(p["response_timeout_seconds"].as_i64(), Some(900));
    Ok(())
}
