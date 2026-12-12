use super::*;

pub(super) const HEADERS: &str = "ProxyAddHeaders Off\nRequestHeader set X-Forwarded-For expr=%{REMOTE_ADDR}\nRequestHeader set X-Forwarded-Host %{HTTP_HOST}s\nRequestHeader set X-Forwarded-Proto https\n";

fn source(s: &common::Scratch, extra: &str) -> Result<String> {
    let launch = common::process_lock();
    let (cert, key) = tls_material(s, &launch)?;
    Ok(apache(&format!(
        "SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n{HEADERS}{extra}"
    ))
    .replace("ProxyPreserveHost Off", "ProxyPreserveHost On"))
}
fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "https://public.test")])
        + "proxy_policy='zubio_proxy_paths_v1'\nrequest_header_policy='zubio_proxy_derived_identity_v1'\n"
}

#[test]
fn derived_proxy_identity_is_explicit_and_maps_only_trusted_native_metadata() -> Result {
    let s = common::Scratch::new()?;
    let input = source(&s, "")?;
    let r = inspect(&s, SourceKind::Apache, &input)?;
    let p = profile(&r, &s);
    for legacy in [
        "zubio_proxy_identity_v1",
        "zubio_proxy_fixed_host_v1",
        "unknown",
    ] {
        assert!(
            !migration::compile(
                r.clone(),
                p.replace("zubio_proxy_derived_identity_v1", legacy)
                    .as_bytes()
            )
            .report
            .candidate_ready
        );
    }
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        v["sites"][0]["routes"][0]["handler"]["authority_policy"].as_str(),
        Some("validated_request")
    );
    assert!(!c.candidate().ok_or("candidate")?.contains("%{"));
    for row in c.report.rules.iter().filter(|row| {
        matches!(
            r.rules[row.rule - 1].directive.as_str(),
            "RequestHeader" | "ProxyAddHeaders"
        )
    }) {
        assert!(row.inactive_scopes.is_empty());
        assert_eq!(row.generated, ["sites[0].routes[0].handler"]);
        if r.rules[row.rule - 1].code == "E_VARIABLE"
            || r.rules[row.rule - 1].directive == "ProxyAddHeaders"
        {
            assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        }
    }
    assert_eq!(r.source_sha256, c.report.source.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        input
    );
    Ok(())
}

#[test]
fn derived_proxy_identity_rejects_other_expressions_incomplete_modes_and_mixed_routes() -> Result {
    let s = common::Scratch::new()?;
    let base = source(&s, "")?;
    for input in [
        base.replace("expr=%{REMOTE_ADDR}", "expr=%{CONN_REMOTE_ADDR}"),
        base.replace("expr=%{REMOTE_ADDR}", "expr=req('X-Untrusted')"),
        base.replace("%{HTTP_HOST}s", "%{HTTP_HOST}e"),
        base.replace("%{HTTP_HOST}s", "expr=%{HTTP_HOST}"),
        base.replace("ProxyAddHeaders Off\n", ""),
        base.replace("ProxyAddHeaders Off", "ProxyAddHeaders On"),
        base.replace("ProxyPreserveHost On", "ProxyPreserveHost Off"),
        base.replace(
            "RequestHeader set X-Forwarded-For expr=%{REMOTE_ADDR}\n",
            "",
        ),
        base.replace("RequestHeader set X-Forwarded-Host %{HTTP_HOST}s\n", ""),
        base.replace("RequestHeader set X-Forwarded-Proto https\n", ""),
        base.replace(
            "RequestHeader set X-Forwarded-Proto https",
            "RequestHeader set X-Forwarded-Proto http",
        ),
        base.replace("%{HTTP_HOST}s", "%{HTTP_HOST}s early"),
        base.replace("%{HTTP_HOST}s", "%{HTTP_HOST}s env=ACTIVE"),
        base.replace("ProxyPass / ", "ProxyPass /api/ "),
        base.replace("127.0.0.1:5880/", "127.0.0.1:5880/changed/"),
        base.replace(
            "</VirtualHost>",
            "RequestHeader set Host other.invalid\n</VirtualHost>",
        ),
        base.replace(
            "</VirtualHost>",
            "ProxyPass /other http://127.0.0.1:9/\n</VirtualHost>",
        ),
        base.replace("</VirtualHost>", "ProxyAddHeaders Off\n</VirtualHost>"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &input)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{input}"
        );
    }
    Ok(())
}

#[test]
fn derived_proxy_identity_proves_authorization_capture_inactivity_without_waiving_readers() -> Result
{
    let s = common::Scratch::new()?;
    let input = source(&s, crate::proxy_authorization_migration::captures())?;
    let r = inspect(&s, SourceKind::Apache, &input)?;
    let p = profile(&r, &s) + "proxy_authorization_policy='zubio_proxy_authorization_v1'\n";
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let captures: Vec<_> = c
        .report
        .rules
        .iter()
        .filter(|row| r.rules[row.rule - 1].directive == "SetEnvIfNoCase")
        .collect();
    assert_eq!(captures.len(), 2);
    assert!(
        captures
            .iter()
            .all(|row| row.inactive_scopes == [scopes(&r)[0]] && row.generated.is_empty())
    );
    for extra in [
        "Header always set X-Capture %{HTTP_AUTHORIZATION}e\n",
        "RequestHeader set X-Capture %{HTTP_AUTHORIZATION}e\n",
        "SetEnv ACTIVE %{HTTP_AUTHORIZATION}\n",
    ] {
        let input = source(
            &s,
            &(crate::proxy_authorization_migration::captures().to_owned() + extra),
        )?;
        let r = inspect(&s, SourceKind::Apache, &input)?;
        let p = profile(&r, &s) + "proxy_authorization_policy='zubio_proxy_authorization_v1'\n";
        let c = migration::compile(r, p.as_bytes());
        assert!(!c.report.candidate_ready);
    }
    Ok(())
}
