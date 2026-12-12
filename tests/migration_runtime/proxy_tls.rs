use super::*;

const TLS_SETTINGS: &str =
    "SSLProxyEngine On\nSSLProxyVerify None\nSSLProxyCheckPeerCN Off\nSSLProxyCheckPeerName Off\n";
const REASON: &str = "qualified_apache_http_ws_proxy_does_not_use_upstream_tls";

#[test]
fn upstream_tls_settings_stay_active_if_any_balancer_member_requires_tls() -> Result {
    let scratch = common::Scratch::new()?;
    for scheme in ["http", "ws", "https", "wss"] {
        let text = apache(&format!("{TLS_SETTINGS}<Proxy balancer://cluster>\nBalancerMember {scheme}://127.0.0.1:5880/\n</Proxy>"))
            .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on", "ProxyPass / balancer://cluster/");
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "proxy_policy='zubio_proxy_paths_v1'\nbalancer_policy='zubio_balancer_v1'\n";
        let compiled = migration::compile(source, profile.as_bytes());
        if matches!(scheme, "http" | "ws") {
            assert!(compiled.report.compatible, "{compiled:?}");
            assert_eq!(
                compiled
                    .report
                    .rules
                    .iter()
                    .filter(|r| r.inactive_reason == Some(REASON))
                    .count(),
                4
            );
        } else {
            assert!(compiled.candidate().is_none());
            assert!(
                !compiled
                    .report
                    .rules
                    .iter()
                    .any(|r| r.inactive_reason == Some(REASON))
            );
        }
    }
    Ok(())
}

#[test]
fn unused_proxy_tls_policy_is_inactive_only_for_the_qualified_plain_backend_site() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "{TLS_SETTINGS}{}<VirtualHost 127.0.0.1:18080>\nServerName other.test\nDocumentRoot /unapproved\n</VirtualHost>\n",
        apache("Header always set X-Policy required")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let ids = scopes(&source);
    let profile = deployment(&source, scratch.path(), &[(ids[0], "http://public.test")]);
    let compiled = migration::compile(source.clone(), profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    let native = compiled.candidate().ok_or("candidate missing")?;
    assert!(!native.contains("SSLProxy") && !native.contains("verify = false"));
    assert!(native.contains("x-policy"));
    let policies: Vec<_> = compiled
        .report
        .rules
        .iter()
        .filter(|r| r.inactive_reason == Some(REASON))
        .collect();
    assert_eq!(policies.len(), 4);
    for row in policies {
        assert_eq!(row.inactive_scopes, [ids[0]]);
        assert!(row.generated.is_empty() && row.retained_scopes.is_empty());
        assert_eq!(row.affected_scopes, ids);
    }
    assert!(
        compiled
            .report
            .sites
            .iter()
            .find(|s| s.scope == ids[1])
            .ok_or("site missing")?
            .inactive_rule_ids
            .is_empty()
    );
    assert_eq!(compiled.report.source.source_sha256, source.source_sha256);
    Ok(())
}

#[test]
fn upstream_tls_policy_cannot_waive_tls_targets_contexts_or_unknown_policy() -> Result {
    let scratch = common::Scratch::new()?;
    for text in [
        apache(TLS_SETTINGS).replace("http://127.0.0.1:5880/", "https://127.0.0.1:5880/"),
        apache(TLS_SETTINGS).replace("ProxyPass / ", "ProxyPass /partial "),
        apache(TLS_SETTINGS).replace("ProxyPass / ", "ProxyPass / !\nProxyPass / "),
        apache("<Location />\nSSLProxyVerify None\n</Location>"),
        apache("SSLProxyVerify optional"),
        apache("SSLProxyCheckPeerName unknown"),
        apache("SSLProxyEngine ${MODE}"),
        apache("SSLProxyCheckPeerCN Off extra"),
        apache("SSLProxyCheckPeerExpire Off"),
        apache("SSLProxyCACertificateFile /unqualified/ca.pem"),
        apache("SSLVerifyClient none"),
        apache(&format!(
            "{TLS_SETTINGS}<Location />\nRequire valid-user\n</Location>"
        )),
        apache(&format!(
            "{TLS_SETTINGS}RewriteEngine On\nRewriteRule ^/(.*)$ https://127.0.0.1:5880/$1 [P,L]"
        )),
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let compiled = migration::compile(
            source.clone(),
            deployment(
                &source,
                scratch.path(),
                &[(scopes(&source)[0], "http://public.test")],
            )
            .as_bytes(),
        );
        assert!(
            compiled.candidate().is_none(),
            "unqualified source accepted: {text}"
        );
    }
    let source = inspect(&scratch, SourceKind::Apache, &apache(TLS_SETTINGS))?;
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:28080'",
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        !compiled
            .report
            .rules
            .iter()
            .any(|r| r.inactive_reason == Some(REASON))
    );
    Ok(())
}

#[test]
fn literal_http_and_websocket_paths_keep_unused_tls_policy_out_of_native_transport() -> Result {
    let scratch = common::Scratch::new()?;
    let text = apache(TLS_SETTINGS).replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on", "ProxyPass /socket/ ws://127.0.0.1:5881/socket/ disablereuse=on\nProxyPass / http://127.0.0.1:5880/ disablereuse=on");
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = deployment(
        &source,
        scratch.path(),
        &[(scopes(&source)[0], "http://public.test")],
    ) + "proxy_policy='zubio_proxy_paths_v1'\n";
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    assert_eq!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| r.inactive_reason == Some(REASON))
            .count(),
        4
    );
    let source = inspect(
        &scratch,
        SourceKind::Apache,
        &text.replace("ws://", "wss://"),
    )?;
    let changed_profile = profile
        .lines()
        .map(|line| {
            if line.starts_with("source_sha256") {
                format!("source_sha256={:?}", source.source_sha256)
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let blocked = migration::compile(source, changed_profile.as_bytes());
    assert!(blocked.candidate().is_none());
    assert!(
        !blocked
            .report
            .rules
            .iter()
            .any(|r| r.inactive_reason == Some(REASON))
    );
    Ok(())
}
