use super::*;

pub(super) const FLAG: &str = "SetEnvIf Request_URI ^/plain unused_route_flag\n";
pub(super) const REWRITE: &str = "RewriteEngine On\nRewriteCond %{THE_REQUEST} \\s(/[^\\s?]*)\nRewriteRule ^ https://public.test%1 [R=301,L,NE]\n";

pub(super) fn source(extra: &str) -> String {
    apache(&format!("{FLAG}{REWRITE}{extra}"))
        .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on\n", "")
}

pub(super) fn profile(r: &Report, s: &common::Scratch, tls: bool) -> String {
    deployment(
        r,
        s.path(),
        &[(
            scopes(r)[0],
            if tls {
                "https://public.test"
            } else {
                "http://public.test"
            },
        )],
    ) + "redirect_policy='zubio_redirect_v1'\nredirect_rewrite_policy='zubio_https_redirect_v1'\nredirect_phase_policy='zubio_early_https_redirect_v2'\n"
}

#[test]
fn early_redirect_batch_unused_flags_are_explicit_bounded_and_source_owned() -> Result {
    let s = common::Scratch::new()?;
    let text = source(crate::early_redirect_migration::late());
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s, false);
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let flag = r
        .rules
        .iter()
        .find(|r| r.directive == "SetEnvIf")
        .ok_or("flag")?;
    let row = c
        .report
        .rules
        .iter()
        .find(|r| r.rule == flag.id)
        .ok_or("provenance")?;
    assert_eq!(row.inactive_scopes, [scopes(&r)[0]]);
    assert_eq!(
        row.inactive_reason,
        Some("qualified_apache_translate_redirect_has_no_environment_flag_consumer")
    );
    assert!(row.mapped_scopes.is_empty() && row.generated.is_empty());
    assert!(
        !c.candidate()
            .ok_or("candidate")?
            .contains("unused_route_flag")
    );
    assert!(
        !migration::compile(
            r,
            p.replace(
                "zubio_early_https_redirect_v2",
                "zubio_early_https_redirect_v1"
            )
            .as_bytes()
        )
        .report
        .candidate_ready
    );
    for count in [32, 33] {
        let flags = (0..count)
            .map(|i| format!("SetEnvIf Request_URI ^/plain unused_flag_{i}\n"))
            .collect::<String>();
        let text = source("").replace(FLAG, &flags);
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert_eq!(
            migration::compile(r.clone(), profile(&r, &s, false).as_bytes())
                .report
                .candidate_ready,
            count == 32
        );
    }
    Ok(())
}

#[test]
fn early_redirect_batch_keeps_readers_unknown_writers_and_competing_handlers_blocking() -> Result {
    let s = common::Scratch::new()?;
    let base = source(crate::early_redirect_migration::late());
    for text in [
        base.replace("unused_route_flag", "unused_route_flag=1"),
        base.replace("Request_URI ^/plain", "User-Agent ^/plain"),
        base.replace("^/plain", "/plain"),
        base.replace("^/plain", "^/plain.*"),
        base.replace("unused_route_flag", "unused-route-flag"),
        base.replace("unused_route_flag", "nokeepalive"),
        source("Header always set X-Flag %{unused_route_flag}e\n"),
        source("RequestHeader set X-Flag value env=unused_route_flag\n"),
        source("CustomLog /unopened/log combined env=!unused_route_flag\n"),
        source("Require env unused_route_flag\n"),
        source("LuaHookTranslateName /unopened/code.lua handler\n"),
        source("ProxyPass /api http://127.0.0.1:5880/\n"),
        source("RewriteRule ^ /index.php [L]\n"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s, false).as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn early_redirect_batch_tls_requires_unconditional_template_and_independent_crypto_proof() -> Result
{
    let s = common::Scratch::new()?;
    let (cert, key) = crate::http_protocol_migration::certificate(&s)?;
    let ssl = format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n");
    let text = source(&(ssl.clone() + crate::early_redirect_migration::late()));
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s, true).replacen(
        "frontend_policy",
        "http_protocol_policy='zubio_http_protocols_v1'\nfrontend_policy",
        1,
    );
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        v["sites"][0]["tls"]["http_protocols"].as_str(),
        Some("http1")
    );
    assert!(
        !migration::compile(
            r,
            p.replace(
                "zubio_early_https_redirect_v2",
                "zubio_early_https_redirect_v1"
            )
            .as_bytes()
        )
        .report
        .candidate_ready
    );
    for text in [text.replace(REWRITE,"RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule (.*) https://%{SERVER_NAME}$1 [R,L]\n"),source(&(ssl+"SSLProtocol all\nSSLCipherSuite UNKNOWN\nSSLHonorCipherOrder On\n"))] {
        let r=inspect(&s,SourceKind::Apache,&text)?;
        assert!(!migration::compile(r.clone(),profile(&r,&s,true).as_bytes()).report.candidate_ready);
    }
    Ok(())
}

#[test]
fn early_redirect_batch_log_flags_require_independently_qualified_journal_replacement() -> Result {
    let s = common::Scratch::new()?;
    for log in [
        "CustomLog /unopened/log combined env=!unused_route_flag\n",
        "CustomLog /unopened/log common env=unused_route_flag\n",
    ] {
        let text = "LogFormat \"%m %>s\" combined\nLogFormat \"%m %>s\" common\n".to_owned()
            + &source(&(crate::early_redirect_migration::late().to_owned() + log));
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = profile(&r, &s, false);
        assert!(
            !migration::compile(r.clone(), p.as_bytes())
                .report
                .candidate_ready
        );
        let p = p.replacen(
            "frontend_policy",
            "logging_policy='zubio_journal_v1'\nfrontend_policy",
            1,
        );
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert!(c.candidate().ok_or("candidate")?.contains("access true"));
        for extra in [
            "Require env unused_route_flag\n",
            "Header always set X-Flag %{unused_route_flag}e\n",
            "CustomLog |/unapproved/logger combined env=!unused_route_flag\n",
        ] {
            let text = text.replace("</VirtualHost>", &format!("{extra}</VirtualHost>"));
            let r = inspect(&s, SourceKind::Apache, &text)?;
            let p = p.replace(
                &format!("source_sha256 = {:?}", c.report.source.source_sha256),
                &format!("source_sha256 = {:?}", r.source_sha256),
            );
            assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
        }
    }
    Ok(())
}
