use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_client_ip_header_reconstructs_native_identity_before_upstream_dispatch() -> Result {
    compare(false)
}
#[test]
#[ignore = "requires reviewed unprivileged Apache headers/proxy modules in private networking"]
fn real_apache_client_ip_header_matches_normal_identity_and_records_stronger_alias_and_hop_protection()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn echoed<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split_once("\r\n\r\n")?
        .0
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}
fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(&s, false)?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let text = apache(crate::client_ip_header_migration::headers())
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace("http://127.0.0.1:5880/", &backend.apache);
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let profile = crate::client_ip_header_migration::profile(&source, &s)
        .replace("127.0.0.1:19090", &candidate.to_string());
    let c = migration::compile(source, profile.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
    drop(original);
    let mut apache = if with_apache {
        let mut p = Process::start(
            source_command(SourceKind::Apache, &text, &s)?,
            &s,
            "client-ip-apache",
            &launch,
        )?;
        p.ready(baseline)?;
        Some(p)
    } else {
        None
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(command, &s, "client-ip-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    let mut checks = 0;
    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
        for mode in ["ordinary", "underscore", "nominated"] {
            let alias = if mode == "underscore" {
                "X_Fixture_Client_IP: alias-spoof\r\n"
            } else {
                ""
            };
            let connection = if mode == "nominated" {
                "close, X-Fixture-Client-IP"
            } else {
                "close"
            };
            let response=request_from(address,"127.0.0.1".parse()?,format!("GET /client-ip-header HTTP/1.1\r\nHost: public.test\r\nX-Fixture-Client-IP: spoof1\r\nX-Fixture-Client-IP: spoof2\r\n{alias}Connection: {connection}\r\n\r\n").as_bytes())?;
            assert!(response.starts_with("HTTP/1.1 200 "));
            assert_eq!(echoed(&response, "x-echo-proto"), Some("http"));
            assert_eq!(echoed(&response, "x-echo-port"), Some("80"));
            if address == candidate || mode != "nominated" {
                assert_eq!(echoed(&response, "x-echo-client-ip"), Some("127.0.0.1"));
            } else {
                assert_eq!(echoed(&response, "x-echo-client-ip"), Some(""));
            }
            assert_eq!(
                echoed(&response, "x-echo-client-underscore"),
                Some(if address == baseline && mode == "underscore" {
                    "1"
                } else {
                    "0"
                })
            );
            checks += 1;
        }
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(apache) = &mut apache {
        assert!(apache.child.try_wait()?.is_none());
    }
    println!(
        "ZUBIO_CLIENT_IP_HEADER_COMPARISON checks={checks} native_alias_and_hop_forgery_protected=true"
    );
    Ok(())
}
