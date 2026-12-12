use super::*;

pub(super) fn certificate(s: &common::Scratch) -> Result<(PathBuf, PathBuf)> {
    let cert = s.path().join("protocols.pem");
    let key = s.path().join("protocols.key");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=public.test",
            "-addext",
            "subjectAltName=DNS:public.test,DNS:other.test",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(status.success());
    Ok((cert, key))
}

pub(super) fn observed(s: &common::Scratch, text: &str, h2: bool) -> Result<Report> {
    let base = inspect(s, SourceKind::Apache, text)?;
    let modules = if h2 {
        vec!["core_module", "http2_module", "mpm_event_module"]
    } else {
        vec!["core_module"]
    };
    let evidence = serde_json::to_vec(&serde_json::json!({"schema_version":1,
        "source_sha256":base.source_sha256,"server_sha256":"b".repeat(64),
        "observation_sha256":"c".repeat(64),"loaded_modules":modules}))?;
    Ok(discovery::inspect_with_modules(
        Options {
            kind: SourceKind::Apache,
            source: s.path().join("source/server.conf"),
            root: Some(s.path().join("source")),
            snapshot_root: None,
            server_root: None,
            budgets: Budgets::default(),
        },
        &evidence,
    )?)
}

pub(super) fn contract(source: &Report, s: &common::Scratch, tls: bool) -> String {
    let ids = scopes(source);
    let names = ["public.test", "other.test"];
    let origins = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            (
                *id,
                format!("{}://{}", if tls { "https" } else { "http" }, names[i]),
            )
        })
        .collect::<Vec<_>>();
    deployment(
        source,
        s.path(),
        &origins
            .iter()
            .map(|(id, o)| (*id, o.as_str()))
            .collect::<Vec<_>>(),
    )
    .replacen(
        "frontend_policy",
        "http_protocol_policy='zubio_http_protocols_v1'\nfrontend_policy",
        1,
    )
}

fn tls_source(extra: &str, cert: &Path, key: &Path) -> String {
    apache(&format!(
        "SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n{extra}"
    ))
}

fn candidate(c: &migration::Compilation) -> Result<serde_json::Value> {
    assert!(
        c.report.candidate_ready,
        "{:?} {:?}",
        c.report.issues, c.report.native_diagnostics
    );
    crate::parse_candidate(c.candidate().ok_or("candidate")?)
}

#[test]
fn protocol_conversion_is_explicit_and_preserves_http1_defaults_and_provenance() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = certificate(&s)?;
    for declarations in [
        "",
        "Protocols http/1.1",
        "Protocols http/1.1\nProtocolsHonorOrder ON",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &tls_source(declarations, &cert, &key),
        )?;
        let profile = contract(&source, &s, true);
        let c = migration::compile(source.clone(), profile.as_bytes());
        assert_eq!(
            candidate(&c)?["sites"][0]["tls"]["http_protocols"].as_str(),
            Some("http1")
        );
        assert_eq!(c.report.source.source_sha256, source.source_sha256);
        for r in source.rules.iter().filter(|r| {
            r.directive.eq_ignore_ascii_case("protocols")
                || r.directive.eq_ignore_ascii_case("protocolshonororder")
        }) {
            let row = c
                .report
                .rules
                .iter()
                .find(|row| row.rule == r.id)
                .ok_or("binding")?;
            assert_eq!(row.code, "S_HTTP_PROTOCOL_COMPONENT");
            assert_eq!(row.generated, ["sites[0].tls.http_protocols"]);
            assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
        }
        let no_contract = profile.replace("http_protocol_policy='zubio_http_protocols_v1'\n", "");
        let old = migration::compile(source, no_contract.as_bytes());
        if declarations.is_empty() {
            assert!(
                !old.candidate()
                    .ok_or("candidate missing")?
                    .contains("http_protocols")
            );
        } else {
            assert!(old.candidate().is_none());
        }
    }
    let source = inspect(&s, SourceKind::Apache, &apache("Protocols http/1.1"))?;
    let c = migration::compile(source.clone(), contract(&source, &s, false).as_bytes());
    assert!(candidate(&c)?["sites"][0].get("tls").is_none());
    let row = c
        .report
        .rules
        .iter()
        .find(|r| r.code == "S_HTTP_PROTOCOL_COMPONENT")
        .ok_or("plain binding")?;
    assert_eq!(row.generated, ["sites[0]"]);
    Ok(())
}

#[test]
fn protocol_inheritance_replaces_global_lists_and_retains_both_site_bindings() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = certificate(&s)?;
    for (global, first, second, expected) in [
        (
            "Protocols h2 http/1.1\nProtocolsHonorOrder On",
            "Protocols http/1.1",
            "",
            ["http1", "http2_http1"],
        ),
        (
            "Protocols http/1.1",
            "Protocols h2 http/1.1",
            "",
            ["http2_http1", "http1"],
        ),
        ("", "", "Protocols h2 http/1.1", ["http1", "http2_http1"]),
    ] {
        let text = format!(
            "{global}\n{}<VirtualHost 127.0.0.1:18080>\nServerName other.test\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n{second}\n</VirtualHost>",
            tls_source(first, &cert, &key)
        );
        let source = observed(&s, &text, true)?;
        let c = migration::compile(source.clone(), contract(&source, &s, true).as_bytes());
        let v = candidate(&c)?;
        for (i, value) in expected.iter().enumerate() {
            assert_eq!(
                v["sites"][i]["tls"]["http_protocols"].as_str(),
                Some(*value)
            );
        }
        for r in source
            .rules
            .iter()
            .filter(|r| r.parent.is_none() && r.directive.eq_ignore_ascii_case("protocols"))
        {
            assert_eq!(
                c.report
                    .rules
                    .iter()
                    .find(|row| row.rule == r.id)
                    .ok_or("global")?
                    .generated,
                ["sites[0].tls.http_protocols", "sites[1].tls.http_protocols"]
            );
        }
    }
    Ok(())
}

#[test]
fn dual_protocol_requires_loaded_module_observations_and_source_tls() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = certificate(&s)?;
    let text = tls_source("Protocols h2 http/1.1", &cert, &key);
    for source in [
        inspect(&s, SourceKind::Apache, &text)?,
        observed(&s, &text, false)?,
        inspect(
            &s,
            SourceKind::Apache,
            &("LoadModule http2_module /not-opened/mod_http2.so\n".to_owned() + &text),
        )?,
    ] {
        let profile = contract(&source, &s, true);
        let c = migration::compile(source, profile.as_bytes());
        assert!(c.candidate().is_none());
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| i.code == "E_HTTP_PROTOCOL_MODULE")
        );
    }
    let source = observed(&s, &text, true)?;
    let c = migration::compile(source.clone(), contract(&source, &s, true).as_bytes());
    assert_eq!(
        candidate(&c)?["sites"][0]["tls"]["http_protocols"].as_str(),
        Some("http2_http1")
    );
    for modules in [
        vec!["core_module", "http2_module"],
        vec!["core_module", "http2_module", "mpm_prefork_module"],
        vec![
            "core_module",
            "http2_module",
            "mpm_event_module",
            "mpm_worker_module",
        ],
    ] {
        let base = inspect(&s, SourceKind::Apache, &text)?;
        let evidence = serde_json::to_vec(
            &serde_json::json!({"schema_version":1,"source_sha256":base.source_sha256,"server_sha256":"b".repeat(64),"observation_sha256":"c".repeat(64),"loaded_modules":modules}),
        )?;
        let source = discovery::inspect_with_modules(
            Options {
                kind: SourceKind::Apache,
                source: s.path().join("source/server.conf"),
                root: Some(s.path().join("source")),
                snapshot_root: None,
                server_root: None,
                budgets: Budgets::default(),
            },
            &evidence,
        )?;
        let c = migration::compile(source.clone(), contract(&source, &s, true).as_bytes());
        assert!(c.candidate().is_none());
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| i.code == "E_HTTP_PROTOCOL_MPM")
        );
    }
    let source = observed(&s, &apache("Protocols h2 http/1.1"), true)?;
    let c = migration::compile(source.clone(), contract(&source, &s, false).as_bytes());
    assert!(c.candidate().is_none());
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_HTTP_PROTOCOL_TRANSPORT")
    );
    Ok(())
}

#[test]
fn protocol_conversion_keeps_unknown_scope_order_duplicates_and_security_gates() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = certificate(&s)?;
    for declaration in [
        "Protocols h2c http/1.1",
        "Protocols h2 h2c http/1.1",
        "Protocols http/1.1 h2",
        "Protocols h2",
        "Protocols HTTP/1.1",
        "Protocols http/1.1 unknown",
        "Protocols",
        "Protocols ${PROTOCOLS}",
        "ProtocolsHonorOrder Off",
        "ProtocolsHonorOrder unknown",
        "Protocols http/1.1\nProtocols http/1.1",
        "ProtocolsHonorOrder On\nProtocolsHonorOrder On",
        "<Directory /unopened>\nProtocols http/1.1\n</Directory>",
        "<Location />\nProtocols http/1.1\n</Location>",
        "<IfDefine MAYBE>\nProtocols http/1.1\n</IfDefine>",
        "Protocols http/1.1\nSSLProtocol -all +TLSv1.2",
        "Protocols http/1.1\nSSLCipherSuite PROFILE=SYSTEM",
        "Protocols http/1.1\nSSLVerifyClient require",
        "Protocols http/1.1\n<Location />\nRequire valid-user\n</Location>",
    ] {
        let source = observed(&s, &tls_source(declaration, &cert, &key), true)?;
        let c = migration::compile(source.clone(), contract(&source, &s, true).as_bytes());
        assert!(c.candidate().is_none(), "{declaration}");
        assert!(!c.report.issues.is_empty(), "{declaration}");
    }
    for global in [
        "Protocols h2c http/1.1",
        "ProtocolsHonorOrder Off",
        "Protocols http/1.1\nProtocols http/1.1",
    ] {
        let source = observed(
            &s,
            &format!(
                "{global}\n{}",
                tls_source("Protocols http/1.1\nProtocolsHonorOrder On", &cert, &key)
            ),
            true,
        )?;
        assert!(
            migration::compile(source.clone(), contract(&source, &s, true).as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn http_protocol_contract_rejects_unknown_values_nginx_and_apache_fallback() -> Result {
    let s = common::Scratch::new()?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        let text = if kind == SourceKind::Apache {
            apache("")
        } else {
            nginx("")
        };
        let source = inspect(&s, kind, &text)?;
        let p = contract(&source, &s, false);
        for text in [
            p.clone(),
            p.replace("zubio_http_protocols_v1", "unknown"),
            p.replace("mode = 'native'", "mode = 'apache_fallback'"),
        ] {
            let c = migration::compile(source.clone(), text.as_bytes());
            if kind == SourceKind::Apache && text == p {
                assert!(c.report.candidate_ready, "{:?}", c.report.issues);
            } else {
                assert!(
                    c.report
                        .issues
                        .iter()
                        .any(|i| i.code == "E_HTTP_PROTOCOL_CONTRACT"),
                    "{:?}",
                    c.report.issues
                );
            }
        }
    }
    Ok(())
}

#[test]
fn observed_protocol_wrapper_keeps_original_parents_and_does_not_waive_unknown_conditions() -> Result
{
    let s = common::Scratch::new()?;
    let (cert, key) = certificate(&s)?;
    let text = tls_source(
        "<IfDirective Protocols>\nProtocols http/1.1\n</IfDirective>",
        &cert,
        &key,
    );
    let base = inspect(&s, SourceKind::Apache, &text)?;
    let evidence = serde_json::to_vec(
        &serde_json::json!({"schema_version":4,"source_sha256":base.source_sha256,
        "server_sha256":"b".repeat(64),"observation_sha256":"c".repeat(64),"loaded_modules":["core_module"],
        "module_aliases":[],"absent_modules":[],"directive_checks":[{"name":"Protocols","present":true,
            "module_loads":[],"server_sha256":"b".repeat(64),"observation_sha256":"d".repeat(64),"module_inventory_sha256":"e".repeat(64)}]}),
    )?;
    let source = discovery::inspect_with_modules(
        Options {
            kind: SourceKind::Apache,
            source: s.path().join("source/server.conf"),
            root: Some(s.path().join("source")),
            snapshot_root: None,
            server_root: None,
            budgets: Budgets::default(),
        },
        &evidence,
    )?;
    let c = migration::compile(source.clone(), contract(&source, &s, true).as_bytes());
    assert_eq!(
        candidate(&c)?["sites"][0]["tls"]["http_protocols"].as_str(),
        Some("http1")
    );
    let r = source
        .rules
        .iter()
        .find(|r| r.directive.eq_ignore_ascii_case("protocols"))
        .ok_or("protocol")?;
    let parent = r.parent.ok_or("wrapper")?;
    assert_eq!(source.rules[parent - 1].directive, "IfDirective");
    assert_eq!(c.report.source.rules[r.id - 1].parent, Some(parent));
    assert_eq!(
        c.report.rules[r.id - 1].generated,
        ["sites[0].tls.http_protocols"]
    );
    let unproved = inspect(&s, SourceKind::Apache, &text)?;
    assert!(
        migration::compile(unproved.clone(), contract(&unproved, &s, true).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

fn projection_profile(source: &Report, s: &common::Scratch, tls: bool) -> String {
    contract(source, s, tls).replace("zubio_http_protocols_v1", "zubio_tls_http_protocols_v1")
}

fn projection_source(cert: &Path, key: &Path, first: &str, second: &str) -> String {
    format!(
        "{}\n<VirtualHost 127.0.0.1:18080>\nServerName other.test\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n{second}\n</VirtualHost>",
        tls_source(first, cert, key)
    )
}

#[test]
fn tls_protocol_projection_preserves_inert_h2c_and_later_direct_declarations() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = certificate(&s)?;
    for first in ["", "H2Direct Off", "Protocols h2 http/1.1\nH2Direct Off"] {
        let text = projection_source(
            &cert,
            &key,
            first,
            "Protocols h2 http/1.1\nProtocols h2 h2c http/1.1\nH2Direct On",
        );
        let source = observed(&s, &text, true)?;
        let c = migration::compile(
            source.clone(),
            projection_profile(&source, &s, true).as_bytes(),
        );
        assert_eq!(
            candidate(&c)?["sites"][1]["tls"]["http_protocols"].as_str(),
            Some("http2_http1")
        );
        for r in source.rules.iter().filter(|r| {
            r.directive.eq_ignore_ascii_case("h2direct")
                || r.directive.eq_ignore_ascii_case("protocols")
        }) {
            let binding = &c.report.rules[r.id - 1];
            assert_eq!(binding.code, "S_HTTP_PROTOCOL_COMPONENT");
            assert!(!binding.generated.is_empty());
        }
        assert!(
            migration::compile(source.clone(), contract(&source, &s, true).as_bytes())
                .report
                .issues
                .iter()
                .any(|i| i.scope == Some(scopes(&source)[1]))
        );
    }
    Ok(())
}

#[test]
fn tls_protocol_projection_blocks_effective_uncertain_or_unselected_first_vhost_policy() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = certificate(&s)?;
    for first in [
        "H2Direct On",
        "H2Direct Off\nH2Direct Off",
        "<IfDefine MAYBE>\nH2Direct On\n</IfDefine>",
        "<Directory /unopened>\nH2Direct On\n</Directory>",
        "H2Direct Unknown",
    ] {
        let source = observed(
            &s,
            &projection_source(
                &cert,
                &key,
                first,
                "Protocols h2 h2c http/1.1\nH2Direct Off",
            ),
            true,
        )?;
        let profile = projection_profile(&source, &s, true);
        let c = migration::compile(source.clone(), profile.as_bytes());
        assert!(c.candidate().is_none(), "{first}");
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| i.code == "E_HTTP_PROTOCOL_DIRECT"),
            "{first}"
        );
        // Dropping the first site from the selection never drops its connection policy.
        let start = profile.find("[[sites]]").ok_or("site")?;
        let next = profile[start + 1..].find("[[sites]]").ok_or("second")? + start + 1;
        let only_second = format!("{}{}", &profile[..start], &profile[next..]);
        let unselected = migration::compile(source, only_second.as_bytes());
        assert!(
            unselected
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_HTTP_PROTOCOL_DIRECT")
        );
    }
    for second in [
        "Protocols h2 http/1.1\nProtocols http/1.1",
        "Protocols h2 h2c http/1.1\nProtocolsHonorOrder Off",
        "Protocols h2 h2c http/1.1\nH2Direct On\nH2Direct Off",
        "Protocols h2c http/1.1",
        "Protocols h2 http/1.1 h2c",
        "<IfDefine MAYBE>\nProtocols h2 h2c http/1.1\n</IfDefine>",
    ] {
        let source = observed(&s, &projection_source(&cert, &key, "", second), true)?;
        assert!(
            migration::compile(
                source.clone(),
                projection_profile(&source, &s, true).as_bytes()
            )
            .report
            .issues
            .iter()
            .any(|i| i.scope == Some(scopes(&source)[1])),
            "{second}"
        );
    }
    let text = projection_source(&cert, &key, "", "Protocols h2 h2c http/1.1").replacen(
        "<VirtualHost 127.0.0.1:18080>",
        "<VirtualHost *:18080>",
        1,
    );
    let source = observed(&s, &text, true)?;
    assert!(
        migration::compile(
            source.clone(),
            projection_profile(&source, &s, true).as_bytes()
        )
        .report
        .issues
        .iter()
        .any(|i| i.code == "E_HTTP_PROTOCOL_DIRECT")
    );
    let source = observed(&s, &apache("Protocols h2 h2c http/1.1"), true)?;
    assert!(
        migration::compile(
            source.clone(),
            projection_profile(&source, &s, false).as_bytes()
        )
        .candidate()
        .is_none()
    );
    Ok(())
}

#[test]
fn tls_protocol_projection_uses_exact_ip_cohort_before_earlier_default_binding() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = certificate(&s)?;
    let text = format!(
        "Listen 127.0.0.1:18080\nProxyRequests Off\nProxyPreserveHost Off\n<VirtualHost _default_:18080>\nServerName fallback.test\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nH2Direct On\n</VirtualHost>\n<VirtualHost 127.0.0.1:18080>\nServerName public.test\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nProtocols h2 h2c http/1.1\nH2Direct Off\nProxyPass / http://127.0.0.1:5880/ disablereuse=on\n</VirtualHost>"
    );
    let source = observed(&s, &text, true)?;
    let profile = deployment(
        &source,
        s.path(),
        &[(scopes(&source)[1], "https://public.test")],
    )
    .replacen(
        "frontend_policy",
        "http_protocol_policy='zubio_tls_http_protocols_v1'\nfrontend_policy",
        1,
    );
    let c = migration::compile(source, profile.as_bytes());
    assert_eq!(
        candidate(&c)?["sites"][0]["tls"]["http_protocols"].as_str(),
        Some("http2_http1")
    );
    Ok(())
}
