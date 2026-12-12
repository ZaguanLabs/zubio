use super::*;

pub(super) fn declarations(helper: &str, cache: &str, timeout: &str, device: &str) -> String {
    format!(
        "SSLPassPhraseDialog {helper}\nSSLSessionCache {cache}\nSSLSessionCacheTimeout {timeout}\nSSLCryptoDevice {device}\n"
    )
}

fn contract(source: &Report, s: &common::Scratch) -> String {
    deployment(
        source,
        s.path(),
        &[(scopes(source)[0], "http://public.test")],
    )
    .replacen(
        "frontend_policy",
        "tls_lifecycle_policy='zubio_tls_lifecycle_v1'\nfrontend_policy",
        1,
    )
}

#[test]
fn tls_lifecycle_is_explicit_projects_source_ceiling_and_never_emits_helpers() -> Result {
    let s = common::Scratch::new()?;
    let text = declarations(
        "exec:/unopened/helper",
        "shmcb:/unopened/cache(512000)",
        "300",
        "builtin",
    ) + &apache("");
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(source.clone(), contract(&source, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let candidate = c.candidate().ok_or("candidate")?;
    assert!(!candidate.contains("/unopened"));
    let value: serde_json::Value = crate::parse_candidate(candidate)?;
    assert_eq!(
        value["limits"]["tls_sessions"]["bytes"].as_i64(),
        Some(512000)
    );
    assert_eq!(
        value["limits"]["tls_sessions"]["lifetime_seconds"].as_i64(),
        Some(300)
    );
    assert_eq!(
        value["limits"]["tls_sessions"]["entries"].as_i64(),
        Some(256)
    );
    assert_eq!(c.report.source.source_sha256, source.source_sha256);
    let rows: Vec<_> = c
        .report
        .rules
        .iter()
        .filter(|r| r.code == "S_NATIVE_TLS_LIFECYCLE")
        .collect();
    assert_eq!(rows.len(), 4);
    for r in rows {
        assert!(r.inactive_scopes.is_empty() && r.retained_scopes.is_empty());
        if matches!(r.rule, 2 | 3) {
            assert_eq!(r.generated, ["limits.tls_sessions"]);
        }
    }
    let p = contract(&source, &s).replace("tls_lifecycle_policy='zubio_tls_lifecycle_v1'\n", "");
    assert!(
        migration::compile(source, p.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn tls_lifecycle_never_raises_explicit_native_session_limits() -> Result {
    let s = common::Scratch::new()?;
    for (limits, entries, bytes, seconds) in [
        ("entries=2\nbytes=32768\nlifetime_seconds=10", 2, 32768, 10),
        ("entries=0\nbytes=0\nlifetime_seconds=1", 0, 0, 1),
        (
            "entries=256\nbytes=1048576\nlifetime_seconds=600",
            256,
            512000,
            300,
        ),
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &(declarations("builtin", "shmcb:/cache(512000)", "300", "builtin") + &apache("")),
        )?;
        let p = contract(&source, &s) + "\n[limits.tls_sessions]\n" + limits;
        let c = migration::compile(source, p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        for (key, n) in [
            ("entries", entries),
            ("bytes", bytes),
            ("lifetime_seconds", seconds),
        ] {
            assert_eq!(v["limits"]["tls_sessions"][key].as_i64(), Some(n));
        }
    }
    Ok(())
}

#[test]
fn tls_lifecycle_rejects_unknown_ambiguous_scoped_and_other_security_policy() -> Result {
    let s = common::Scratch::new()?;
    let known = declarations("builtin", "shmcb:/cache(512000)", "300", "builtin");
    for (old, new) in [
        ("builtin\nSSLSessionCache", "|/program\nSSLSessionCache"),
        ("builtin\nSSLSessionCache", "exec:relative\nSSLSessionCache"),
        (
            "builtin\nSSLSessionCache",
            "exec:/path/${PROGRAM}\nSSLSessionCache",
        ),
        ("shmcb:/cache(512000)", "dbm:/cache"),
        ("shmcb:/cache(512000)", "shmcb:/cache"),
        ("shmcb:/cache(512000)", "shmcb:relative(512000)"),
        ("shmcb:/cache(512000)", "shmcb:/cache(2047)"),
        ("shmcb:/cache(512000)", "shmcb:/cache(67108865)"),
        ("Timeout 300", "Timeout 0"),
        ("Timeout 300", "Timeout 14"),
        ("Timeout 300", "Timeout 86401"),
        ("Device builtin", "Device pkcs11"),
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &(known.replace(old, new) + &apache("")),
        )?;
        let c = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(c.candidate().is_none(), "{new}");
    }
    for extra in [
        "SSLSessionCacheTimeout 60",
        "<Directory /private>\nSSLSessionCacheTimeout 60\n</Directory>",
        "SSLVerifyClient require",
        "SSLSessionTickets On",
        "SSLFIPS On",
        "SSLProtocol TLSv1.2",
        "SSLOpenSSLConfCmd Options UnsafeLegacyRenegotiation",
    ] {
        let source = inspect(&s, SourceKind::Apache, &(known.clone() + &apache(extra)))?;
        let c = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(c.candidate().is_none(), "{extra}");
    }
    for condition in ["<IfDefine UNKNOWN>\n", "<IfDirective SSLSessionCache>\n"] {
        let end = if condition.contains("IfDefine") {
            "</IfDefine>\n"
        } else {
            "</IfDirective>\n"
        };
        let source = inspect(
            &s,
            SourceKind::Apache,
            &(condition.to_owned() + &known + end + &apache("")),
        )?;
        assert!(
            migration::compile(source.clone(), contract(&source, &s).as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn tls_lifecycle_requires_exact_apache_native_contract() -> Result {
    let s = common::Scratch::new()?;
    let source = inspect(&s, SourceKind::Apache, &apache(""))?;
    for p in [
        contract(&source, &s).replace("zubio_tls_lifecycle_v1", "unknown"),
        contract(&source, &s).replace("mode = 'native'", "mode = 'apache_fallback'"),
    ] {
        assert!(
            migration::compile(source.clone(), p.as_bytes())
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_TLS_LIFECYCLE_CONTRACT")
        );
    }
    let source = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        migration::compile(source.clone(), contract(&source, &s).as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_TLS_LIFECYCLE_CONTRACT")
    );
    Ok(())
}
