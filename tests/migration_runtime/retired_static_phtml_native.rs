use super::*;
use crate::retired_static_phtml_migration::{profile, source};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_retired_static_phtml_never_opens_fpm_or_exposes_future_script_sources() -> Result {
    compare(false, false)
}

#[test]
#[ignore = "requires reviewed Apache proxy_fcgi/static modules and unprivileged private networking"]
fn real_apache_retired_static_phtml_preserves_public_content_and_records_execution_retirement()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true, false)
}

#[test]
fn compiled_retired_static_phtml_none_override_still_denies_future_source_files() -> Result {
    compare(false, true)
}

#[test]
#[ignore = "requires reviewed Apache proxy_fcgi/static modules and unprivileged private networking"]
fn real_apache_retired_static_phtml_none_override_records_source_disclosure_prevention() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true, true)
}

fn compare(with_apache: bool, none_override: bool) -> Result {
    let s = common::Scratch::new()?;
    let trap = super::proxy_php_handlers_native::Trap::start(&s)?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let text = source(&s, trap.path.to_str().ok_or("socket")?)?
        .replace("127.0.0.1:18080", &baseline.to_string());
    let text = if none_override {
        // Only the local PHP/PHTML section clears its inherited handler.
        let (global, local) = text.rsplit_once("<FilesMatch").ok_or("local section")?;
        let local = local.replace(
            &format!("proxy:unix:{}|fcgi://localhost", trap.path.display()),
            "None",
        );
        format!("{global}<FilesMatch{local}")
    } else {
        text
    };
    let captured = inspect(&s, SourceKind::Apache, &text)?;
    let contract = profile(&captured, &s).replace("127.0.0.1:19090", &candidate.to_string());
    let compiled = migration::compile(captured, contract.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
    let mut apache = None;
    if with_apache {
        let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
        cmd.arg("-C").arg(format!(
            "LoadModule proxy_fcgi_module {:?}",
            required("ZUBIO_TEST_APACHE_MODULES")?.join("mod_proxy_fcgi.so")
        ));
        drop(original);
        let mut p = Process::start(cmd, &s, "retired-phtml-apache", &launch)?;
        p.ready(baseline)?;
        apache = Some(p);
    } else {
        drop(original);
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(cmd, &s, "retired-phtml-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    let peer = "127.0.0.1".parse()?;
    let request = |address, path: &str| {
        request_from(
            address,
            peer,
            format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
    };
    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
        let response = request(address, "/")?;
        assert!(
            response.starts_with("HTTP/1.1 200 ")
                && response.contains("ordinary static application")
        );
    }
    assert_eq!(trap.accepted.load(Ordering::SeqCst), 0);
    // Files introduced after retirement must require an explicit PHP mapping.
    for name in [
        "worker.php",
        "worker.phar",
        "worker.phtml",
        "worker.PHP",
        "worker.PHTML",
        "index.php",
        "index.phtml",
    ] {
        s.write(&format!("public/{name}"), "private PHP source sentinel")?;
    }
    for method in ["GET", "HEAD"] {
        for path in [
            "/worker.php",
            "/worker.phar",
            "/worker.phtml",
            "/worker.PHTML",
            "/worker.PHP",
            "/worker%2ephp",
        ] {
            let response=request_from(candidate,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nRange: bytes=0-2\r\nIf-None-Match: *\r\nConnection: close\r\n\r\n").as_bytes())?;
            assert!(response.starts_with("HTTP/1.1 403 "), "{path} {response}");
            assert!(
                response
                    .split_once("\r\n\r\n")
                    .ok_or("response")?
                    .1
                    .is_empty()
            );
        }
    }
    let response = request(candidate, "/")?;
    assert!(
        response.starts_with("HTTP/1.1 200 ") && response.contains("ordinary static application")
    );
    assert_eq!(trap.accepted.load(Ordering::SeqCst), 0);
    if with_apache {
        for path in ["/worker.php", "/worker.phar", "/worker.phtml", "/"] {
            let response = request(baseline, path)?;
            assert!(response.starts_with("HTTP/1.1 200 "));
            if none_override && path != "/worker.phar" {
                assert!(response.contains("private PHP source sentinel"));
                assert!(!response.contains("fcgi-dispatch-positive"));
            } else {
                assert!(response.contains("fcgi-dispatch-positive"));
                assert!(!response.contains("private PHP source sentinel"));
            }
        }
        let expected = if none_override { 1 } else { 4 };
        let deadline = Instant::now() + Duration::from_secs(1);
        while trap.complete.load(Ordering::SeqCst) < expected && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(trap.accepted.load(Ordering::SeqCst), expected);
        assert_eq!(trap.complete.load(Ordering::SeqCst), expected);
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(p) = &mut apache {
        assert!(p.child.try_wait()?.is_none());
    }
    Ok(())
}
