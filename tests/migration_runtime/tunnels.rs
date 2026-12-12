use super::*;

fn contract(report: &Report, scratch: &common::Scratch) -> String {
    deployment(
        report,
        scratch.path(),
        &[(scopes(report)[0], "http://public.test")],
    )
}

#[test]
fn wireguard_source_approval_never_bypasses_actual_native_link_preflight() -> Result {
    let scratch = common::Scratch::new()?;
    let text = apache("").replace("127.0.0.1:5880", "10.77.0.2:5880");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&report, &scratch);
    let unapproved = migration::compile(report.clone(), profile.as_bytes());
    assert!(unapproved.candidate().is_none());
    assert!(
        unapproved
            .report
            .native_diagnostics
            .iter()
            .any(|d| d.code == "E_UPSTREAM_TRANSPORT")
    );
    for mapped in [false, true] {
        let profile = format!(
            "{profile}proxy_tunnels=[{{kind='wireguard',address='10.77.0.2:5880',interface='lo'}}]\n{}",
            if mapped {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            }
        );
        let compiled = migration::compile(report.clone(), profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .native_diagnostics
                .iter()
                .any(|d| d.code == "E_UPSTREAM_TUNNEL"),
            "issues={:?}, diagnostics={:?}",
            compiled.report.issues,
            compiled.report.native_diagnostics
        );
        assert!(
            !compiled
                .report
                .native_diagnostics
                .iter()
                .any(|d| d.code == "E_UPSTREAM_TRANSPORT")
        );
    }
    Ok(())
}

#[test]
fn wireguard_source_approvals_require_exact_complete_direct_endpoint_coverage() -> Result {
    let scratch = common::Scratch::new()?;
    let text=apache("").replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on","ProxyPass /socket ws://10.77.0.3:5881/socket\nProxyPass / http://10.77.0.2:5880/ disablereuse=on");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&report, &scratch) + "proxy_policy='zubio_proxy_paths_v1'\n";
    for approvals in [
        "[{kind='wireguard',address='10.77.0.2:5880',interface='lo'}]",
        "[{kind='wireguard',address='10.77.0.2:5880',interface='lo'},{kind='wireguard',address='10.77.0.2:5880',interface='lo'}]",
        "[{kind='wireguard',address='10.77.0.2:5882',interface='lo'}]",
        "[{kind='wireguard',address='127.0.0.1:5880',interface='lo'}]",
        "[{kind='wireguard',address='198.51.100.1:5880',interface='lo'}]",
    ] {
        let compiled = migration::compile(
            report.clone(),
            format!("{profile}proxy_tunnels={approvals}\n").as_bytes(),
        );
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_PROXY_TUNNEL"),
            "{:?}",
            compiled.report.issues
        );
    }
    let approvals = "[{kind='wireguard',address='10.77.0.2:5880',interface='lo'},{kind='wireguard',address='10.77.0.3:5881',interface='lo'}]";
    let compiled = migration::compile(
        report.clone(),
        format!("{profile}proxy_tunnels={approvals}\n").as_bytes(),
    );
    assert!(compiled.candidate().is_none());
    assert_eq!(
        compiled
            .report
            .native_diagnostics
            .iter()
            .filter(|d| d.code == "E_UPSTREAM_TUNNEL")
            .count(),
        2
    );
    for approvals in [
        "[{kind='plaintext',address='10.77.0.2:5880',interface='lo'}]",
        "[{kind='wireguard',address='10.77.0.0/8',interface='lo'}]",
        "[{kind='wireguard',address='backend.test:5880',interface='lo'}]",
    ] {
        let compiled = migration::compile(
            report.clone(),
            format!("{profile}proxy_tunnels={approvals}\n").as_bytes(),
        );
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_DEPLOYMENT")
        );
    }
    Ok(())
}

#[test]
fn wireguard_source_approval_cannot_change_balanced_or_unused_upstream_transport() -> Result {
    let scratch = common::Scratch::new()?;
    let text=apache("<Proxy balancer://group>\nBalancerMember http://10.77.0.2:5880\nProxySet lbmethod=byrequests\n</Proxy>")
        .replace("http://127.0.0.1:5880/ disablereuse=on","balancer://group/");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&report, &scratch)
        + "proxy_policy='zubio_proxy_paths_v1'\nbalancer_policy='zubio_balancer_v1'\nproxy_tunnels=[{kind='wireguard',address='10.77.0.2:5880',interface='lo'}]\n";
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_PROXY_TUNNEL")
    );
    let report = inspect(&scratch, SourceKind::Apache, &apache(""))?;
    let profile = contract(&report, &scratch)
        + "proxy_tunnels=[{kind='wireguard',address='10.77.0.2:5880',interface='lo'}]\n";
    assert!(
        migration::compile(report, profile.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}
