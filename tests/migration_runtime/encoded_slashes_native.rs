use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_encoded_slashes_preserve_proxy_wire_paths_and_frontend_denials() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache executable/proxy modules and private unprivileged networking"]
fn real_apache_no_decode_proxy_wire_paths_match_native() -> Result {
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
    let text = apache("AllowEncodedSlashes NoDecode")
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace("http://127.0.0.1:5880/", &backend.apache);
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let p = (deployment(
        &source,
        s.path(),
        &[(crate::scopes(&source)[0], "http://public.test")],
    ) + "encoded_slash_policy='zubio_encoded_slashes_v1'\nproxy_policy='zubio_proxy_paths_v1'\n")
        .replace("127.0.0.1:19090", &candidate.to_string());
    let c = migration::compile(source, p.as_bytes());
    assert!(c.report.compatible, "{:?}", c.report.issues);
    let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
    let mut source_process = None;
    if with_apache {
        let command = source_command(SourceKind::Apache, &text, &s)?;
        drop(original);
        let mut process = Process::start(command, &s, "no-decode-apache", &launch)?;
        process.ready(baseline)?;
        source_process = Some(process);
    } else {
        drop(original);
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(command, &s, "no-decode-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
        for path in ["/repo%2Fpart", "/repo%2fpart?x=%2f", "/a%20b%2Ffile"] {
            let response = request_from(
                address,
                "127.0.0.1".parse()?,
                format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )?;
            assert!(response.starts_with("HTTP/1.1 200 "));
            assert!(response.contains(&format!("target={path}\n")), "{response}");
        }
    }
    let count = backend.accepted.load(Ordering::SeqCst);
    for (path, status) in [
        ("/a%2F.env", 403),
        ("/a%2F.git/config", 403),
        ("/a%2F..%2Fprivate", 400),
        ("/%2561dmin", 400),
        ("/%2Fauthority", 400),
        ("/a%5Cb", 400),
        ("/a%2Fb%00", 400),
    ] {
        let response = request_from(
            candidate,
            "127.0.0.1".parse()?,
            format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        assert!(response.starts_with(&format!("HTTP/1.1 {status} ")));
    }
    assert_eq!(backend.accepted.load(Ordering::SeqCst), count);
    assert_eq!(count, if with_apache { 6 } else { 3 });
    assert!(native.child.try_wait()?.is_none());
    if let Some(source) = &mut source_process {
        assert!(source.child.try_wait()?.is_none());
    }
    Ok(())
}
