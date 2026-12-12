use super::*;

pub(super) const REASON: &str = "qualified_apache_root_proxy_shadows_later_capture_proxy";
pub(super) fn capture(pattern: &str) -> String {
    format!("ProxyPassMatch {pattern} http://127.0.0.1:5999/dead/$1 nocanon\n")
}
fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "proxy_policy='zubio_proxy_paths_v1'\nproxy_shadow_policy='zubio_shadowed_proxy_v1'\n"
}

#[test]
fn shadowed_proxy_is_explicit_source_bound_and_never_creates_a_native_dead_endpoint() -> Result {
    let s = common::Scratch::new()?;
    for pattern in ["/(.*)", "^/(.*)", "^/(.*)$"] {
        let input = apache(&capture(pattern))
            + "<VirtualHost 127.0.0.1:18080>\nServerName other.test\nDocumentRoot /unapproved\n</VirtualHost>\n";
        let r = inspect(&s, SourceKind::Apache, &input)?;
        let p = profile(&r, &s);
        let old = migration::compile(
            r.clone(),
            p.replace("proxy_shadow_policy='zubio_shadowed_proxy_v1'\n", "")
                .as_bytes(),
        );
        assert!(!old.report.candidate_ready);
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert_eq!(c.report.source.source_sha256, r.source_sha256);
        let row = c
            .report
            .rules
            .iter()
            .find(|row| r.rules[row.rule - 1].directive == "ProxyPassMatch")
            .ok_or("capture")?;
        assert_eq!(row.inactive_reason, Some(REASON));
        assert_eq!(row.inactive_scopes, [scopes(&r)[0]]);
        assert!(
            row.generated.is_empty()
                && row.retained_scopes.is_empty()
                && row.mapped_scopes.is_empty()
        );
        let native = c.candidate().ok_or("candidate")?;
        assert!(!native.contains("5999") && !native.contains("$1") && !native.contains("fastcgi"));
        let v: serde_json::Value = crate::parse_candidate(native)?;
        assert_eq!(v["upstreams"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            input
        );
    }
    Ok(())
}

#[test]
fn shadowed_proxy_keeps_earlier_global_unknown_worker_and_competing_routes_blocking() -> Result {
    let s = common::Scratch::new()?;
    for input in [
        apache(&capture("/(.*)"))
            .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on\n", "")
            .replace(
                "ServerName public.test\n",
                &("ServerName public.test\n".to_owned()
                    + &capture("/(.*)")
                    + "ProxyPass / http://127.0.0.1:5880/ disablereuse=on\n"),
            ),
        capture("/(.*)") + &apache(""),
        apache(&capture("^/private/(.*)$")),
        apache(&capture("/(.*)").replace("nocanon", "interpolate")),
        apache(&capture("/(.*)").replace("nocanon", "timeout=99")),
        apache(&capture("/(.*)").replace("$1", "${PRIVATE}")),
        apache(&capture("/(.*)").replace("127.0.0.1:5999", "unresolved.invalid")),
        apache(
            &capture("/(.*)").replace("http://127.0.0.1:5999/dead/", "fcgi://127.0.0.1:5999/dead/"),
        ),
        apache(&(capture("/(.*)") + "ProxyPass /other http://127.0.0.1:9/\n")),
        apache(&(capture("/(.*)") + "RewriteEngine On\n")),
        apache(&(capture("/(.*)") + "Redirect /old https://public.test/\n")),
    ] {
        let r = inspect(&s, SourceKind::Apache, &input)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{input}");
        assert!(
            c.report
                .rules
                .iter()
                .filter(|row| r.rules[row.rule - 1].directive == "ProxyPassMatch")
                .all(|row| row.inactive_scopes.is_empty())
        );
    }
    let r = inspect(&s, SourceKind::Apache, &apache(&capture("/(.*)")))?;
    for p in [
        profile(&r, &s).replace("zubio_shadowed_proxy_v1", "unknown"),
        profile(&r, &s).replace("proxy_policy='zubio_proxy_paths_v1'\n", ""),
        profile(&r, &s)
            + "[sites.files]\nroot='/unopened'\nrepresentation_policy='zubio_static_v1'\n",
    ] {
        assert!(
            !migration::compile(r.clone(), p.as_bytes())
                .report
                .candidate_ready
        );
    }
    let r = inspect(&s, SourceKind::Apache, &apache(""))?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    let r = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}

#[test]
fn shadowed_proxy_retains_other_policy_gates_and_a_strict_capture_budget() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "Header always set X-Capture %{HTTP_AUTHORIZATION}e\n",
        "AddOutputFilter INCLUDES .shtml\n",
        "<Location /private>\nSetHandler server-status\n</Location>\n",
    ] {
        let r = inspect(&s, SourceKind::Apache, &apache(&(capture("/(.*)") + extra)))?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    for count in [32, 33] {
        let input = apache(&capture("/(.*)").repeat(count));
        let r = inspect(&s, SourceKind::Apache, &input)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert_eq!(
            c.report.candidate_ready,
            count == 32,
            "{:?}",
            c.report.issues
        );
    }
    Ok(())
}
