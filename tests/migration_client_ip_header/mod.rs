use super::*;

pub(crate) fn headers() -> &'static str {
    "RequestHeader unset X-Fixture-Client-IP\nRequestHeader set X-Fixture-Client-IP expr=%{REMOTE_ADDR}\nRequestHeader set X-Forwarded-Proto http\nRequestHeader set X-Forwarded-Port 80"
}
pub(crate) fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "proxy_policy='zubio_proxy_paths_v1'\nrequest_header_policy='zubio_proxy_client_ip_header_v1'\n"
}
#[test]
fn client_ip_header_conversion_maps_only_the_complete_ordered_pair_and_preserves_provenance()
-> Result {
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &apache(headers()))?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert_eq!(
        serde_json::to_value(&c.report.source)?,
        serde_json::to_value(&r)?
    );
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        n["sites"][0]["routes"][0]["handler"]["client_ip_header"].as_str(),
        Some("x-fixture-client-ip")
    );
    assert_eq!(
        n["sites"][0]["routes"][0]["handler"]["forwarded_port_header"].as_bool(),
        Some(true)
    );
    for r in r
        .rules
        .iter()
        .filter(|r| r.directive == "RequestHeader")
        .take(2)
    {
        let row = c
            .report
            .rules
            .iter()
            .find(|v| v.rule == r.id)
            .ok_or("row")?;
        assert_eq!(row.mapped_scopes, [scopes(&c.report.source)[0]]);
        assert!(!row.generated.is_empty());
    }
    assert!(
        !migration::compile(
            r.clone(),
            profile(&r, &s)
                .replace("zubio_proxy_client_ip_header_v1", "zubio_proxy_identity_v1")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}
#[test]
fn client_ip_header_conversion_rejects_other_expressions_extra_fields_reserved_names_and_missing_or_reversed_pairs()
-> Result {
    let s = common::Scratch::new()?;
    for headers in [headers().replace("expr=%{REMOTE_ADDR}","expr=%{HTTP:X-Forwarded-For}"),headers().replace("X-Fixture-Client-IP","X-Zubio-Agent-IP"),headers().replace("X-Fixture-Client-IP","Authorization"),headers().replace("RequestHeader unset X-Fixture-Client-IP\n",""),headers().replace("RequestHeader set X-Fixture-Client-IP expr=%{REMOTE_ADDR}\n",""),headers().replace("RequestHeader unset X-Fixture-Client-IP\nRequestHeader set X-Fixture-Client-IP expr=%{REMOTE_ADDR}","RequestHeader set X-Fixture-Client-IP expr=%{REMOTE_ADDR}\nRequestHeader unset X-Fixture-Client-IP"),headers().replace("Proto http","Proto https"),headers().replace("Port 80","Port 443"),headers().to_owned()+"\nRequestHeader set X-Other literal",headers().to_owned()+"\nRequestHeader set X-Fixture-Client-IP expr=%{REMOTE_ADDR}"] {
        let r=inspect(&s,SourceKind::Apache,&apache(&headers))?;assert!(!migration::compile(r.clone(),profile(&r,&s).as_bytes()).report.candidate_ready,"{headers}");
    }
    Ok(())
}
#[test]
fn client_ip_header_conversion_composes_with_read_only_and_proves_only_unconsumed_authorization_captures()
-> Result {
    let s = common::Scratch::new()?;
    let controls = common::Scratch::new()?;
    let base = crate::read_only_migration::source(&controls.path().join("readonly"))
        .replace(
            "Listen ",
            "SetEnvIfNoCase Authorization (.+) HTTP_AUTHORIZATION=$1\nListen ",
        )
        .replace("</VirtualHost>", &format!("{}\n</VirtualHost>", headers()));
    let r = inspect(&s, SourceKind::Apache, &base)?;
    let p = profile(&r, &s)
        + "read_only_policy='zubio_read_only_admission_v1'\nproxy_authorization_policy='zubio_proxy_authorization_v1'\n";
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert!(n["sites"][0].get("read_only").is_some());
    let ssi_source = base.replace("Listen ", "AddOutputFilter INCLUDES .shtml\nListen ");
    let ssi = inspect(&s, SourceKind::Apache, &ssi_source)?;
    let compiled = migration::compile(ssi.clone(),(profile(&ssi,&s)+"read_only_policy='zubio_read_only_admission_v1'\nproxy_authorization_policy='zubio_proxy_authorization_v1'\nssi_metadata_policy='zubio_disabled_ssi_metadata_v1'\n").as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let filter = ssi
        .rules
        .iter()
        .find(|r| r.directive == "AddOutputFilter")
        .ok_or("SSI declaration")?;
    let mapped = compiled
        .report
        .rules
        .iter()
        .find(|r| r.rule == filter.id)
        .ok_or("SSI provenance")?;
    assert_eq!(mapped.mapped_scopes, [scopes(&ssi)[0]]);
    assert!(!mapped.generated.is_empty());
    let reader = base.replace(
        "</VirtualHost>",
        "Header set X-Auth expr=%{reqenv:HTTP_AUTHORIZATION}\n</VirtualHost>",
    );
    let r = inspect(&s, SourceKind::Apache, &reader)?;
    assert!(!migration::compile(r.clone(),(profile(&r,&s)+"read_only_policy='zubio_read_only_admission_v1'\nproxy_authorization_policy='zubio_proxy_authorization_v1'\n").as_bytes()).report.candidate_ready);
    Ok(())
}
