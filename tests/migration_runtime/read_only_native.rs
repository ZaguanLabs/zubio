use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_read_only_admission_rejects_before_upload_and_preserves_exact_exemptions() -> Result {
    compare(false)
}
#[test]
#[ignore = "requires reviewed unprivileged Apache rewrite/proxy modules in private networking"]
fn real_apache_compiled_read_only_admission_matches_marker_methods_paths_and_inline_error() -> Result
{
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let controls = common::Scratch::new()?;
    let marker = controls.path().join("readonly");
    let backend = Backend::start(&s, false)?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let text = crate::read_only_migration::source(&marker)
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace("http://127.0.0.1:5880/", &backend.apache);
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let profile = crate::read_only_migration::profile(&source, &s)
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
        let mut command = source_command(SourceKind::Apache, &text, &s)?;
        let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
        command.arg("-C").arg(format!(
            "LoadModule rewrite_module {}",
            modules.join("mod_rewrite.so").display()
        ));
        let mut process = Process::start(command, &s, "read-only-apache", &launch)?;
        process.ready(baseline)?;
        Some(process)
    } else {
        None
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(command, &s, "read-only-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    let mut checks = 0;
    for active in [false, true] {
        if active {
            fs::write(&marker, "")?;
        }
        for (method, path, exempt) in [
            ("GET", "/write", true),
            ("HEAD", "/write", true),
            ("OPTIONS", "/write", true),
            ("POST", "/write", false),
            ("PUT", "/write", false),
            ("PATCH", "/write", false),
            ("DELETE", "/write", false),
            ("POST", "/api/token?ignored=1", true),
            ("POST", "/api/%74oken", true),
            (
                "POST",
                "/api/items/01234567-89ab-cdef-0123-456789abcdef/upload",
                true,
            ),
            (
                "POST",
                "/api/items/01234567-89ab-cdef-0123-456789abcdef/replace",
                true,
            ),
            (
                "POST",
                "/api/items/01234567-89AB-cdef-0123-456789abcdef/upload",
                false,
            ),
            ("POST", "/api/token-extra", false),
            ("POST", "/api/token/", false),
        ] {
            let expected = if active && !exempt { 503 } else { 200 };
            let before = backend.accepted.load(Ordering::SeqCst);
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())?;
                assert!(
                    response.starts_with(&format!("HTTP/1.1 {expected} ")),
                    "{method} {path}: {response}"
                );
                if expected == 503 {
                    assert_eq!(
                        response.split_once("\r\n\r\n").ok_or("body")?.1,
                        "Temporarily read only"
                    );
                    assert!(
                        response
                            .to_ascii_lowercase()
                            .contains("content-type: text/html; charset=iso-8859-1")
                    );
                }
                checks += 1;
            }
            if expected == 503 {
                assert_eq!(backend.accepted.load(Ordering::SeqCst), before);
            }
        }
    }
    let response=request_from(candidate,"127.0.0.1".parse()?,b"POST /write HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
    assert!(response.starts_with("HTTP/1.1 503 "));
    assert!(!response.contains("100 Continue"));
    fs::remove_file(marker)?;
    let response=request_from(candidate,"127.0.0.1".parse()?,b"POST /write HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    assert!(response.starts_with("HTTP/1.1 200 "));
    assert!(native.child.try_wait()?.is_none());
    if let Some(apache) = &mut apache {
        assert!(apache.child.try_wait()?.is_none());
    }
    println!(
        "ZUBIO_COMPILED_READ_ONLY_COMPARISON method_path_checks={checks} blocked_writes_backend_connections=0"
    );
    Ok(())
}
