use super::*;
use zubio_migrate::{discovery::SourceKind, migration};
#[test]
fn compiled_literal_http_pool_preserves_responses_and_applies_the_shorter_upstream_timeout()
-> Result {
    compare(false)
}
#[test]
#[ignore = "requires reviewed unprivileged Apache proxy modules and private networking"]
fn real_apache_literal_http_pool_preserves_http_responses_and_documents_timeout_status_difference()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}
fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(&s, false)?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let text = apache("")
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace("http://127.0.0.1:5880/", &backend.apache)
        .replace(
            "disablereuse=on",
            "connectiontimeout=5 timeout=1 flushpackets=on disablereuse=on",
        );
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let profile = crate::http_pool_migration::profile(&source, &s)
        .replace("127.0.0.1:19090", &candidate.to_string());
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
    drop(original);
    let mut apache = if with_apache {
        let mut p = Process::start(
            source_command(SourceKind::Apache, &text, &s)?,
            &s,
            "http-pool-apache",
            &launch,
        )?;
        p.ready(baseline)?;
        Some(p)
    } else {
        None
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command.args(["run", "--config"]).arg(&config);
    drop(target);
    let mut native = Process::start(command, &s, "http-pool-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    for method in ["GET", "HEAD"] {
        let mut reference: Option<String> = None;
        for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
            let bytes=request_from(address,"127.0.0.1".parse()?,format!("{method} /pool?value=1 HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes())?;
            assert!(bytes.starts_with("HTTP/1.1 200 "));
            let body = bytes.split_once("\r\n\r\n").ok_or("response")?.1;
            if method == "HEAD" {
                assert!(body.is_empty());
            } else {
                assert!(body.contains("target=/pool?value=1"));
            }
            if let Some(expected) = reference.as_ref() {
                assert_eq!(body, expected.as_str());
            } else {
                reference = Some(body.to_owned());
            }
        }
    }
    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
        if address == baseline {
            // Wait for the previous delayed request to leave the single-threaded
            // fixture backend before measuring the source server's own timeout.
            let backend_address: SocketAddr = backend
                .apache
                .strip_prefix("http://")
                .and_then(|s| s.strip_suffix('/'))
                .ok_or("backend address")?
                .parse()?;
            let ready = request_from(
                backend_address,
                "127.0.0.1".parse()?,
                b"GET /pool-ready HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
            )?;
            assert!(ready.starts_with("HTTP/1.1 200 "));
        }
        let response = request_from(
            address,
            "127.0.0.1".parse()?,
            b"GET /http-pool-timeout HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
        )?;
        let expected = if address == candidate { 504 } else { 502 };
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected} ")),
            "{response}"
        );
        println!(
            "ZUBIO_HTTP_POOL_TIMEOUT_STATUS {} {}",
            if address == candidate {
                "native"
            } else {
                "apache"
            },
            expected
        );
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(p) = &mut apache {
        assert!(p.child.try_wait()?.is_none());
    }
    Ok(())
}
