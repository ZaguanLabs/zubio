use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_root_denial_rejects_every_content_path_before_continue_and_never_needs_a_document_root()
-> Result {
    compare(false)
}
#[test]
#[ignore = "requires reviewed unprivileged Apache authz/alias/mime/header modules in private networking"]
fn real_apache_root_denial_preserves_status_and_headers_and_never_serves_current_or_future_files()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}
fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/index.html", "private HTML must never be returned")?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let text = format!(
        "DocumentRoot {root:?}\n<Directory {root:?}>\nOptions None\nAllowOverride None\nRequire all granted\n</Directory>\n<Location /local>\nRequire local\n</Location>\n"
    ) + &crate::root_denial_migration::source(
        "Header always set X-Denial-Policy closed",
    )
    .replace("127.0.0.1:18080", &baseline.to_string());
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let profile = crate::root_denial_migration::profile(&source, &s)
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
            "root-denial-apache",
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
    let mut native = Process::start(command, &s, "root-denial-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    // Future deployment files also remain closed without changing native config.
    s.write("public/future.php", "<?php echo 'NEVER EXECUTE OR EXPOSE';")?;
    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
        for method in ["GET", "HEAD", "POST", "OPTIONS", "PUT"] {
            for path in [
                "/",
                "/index.html",
                "/missing",
                "/future.php",
                "/local",
                "/local-suffix",
                "/deep/path?x=1",
            ] {
                let mut socket = std::net::TcpStream::connect(address)?;
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                socket.write_all(format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\nX-Forwarded-For: 127.0.0.1\r\nContent-Length: 100\r\nExpect: 100-continue\r\n\r\n").as_bytes())?;
                let mut response = String::new();
                socket.take(16384).read_to_string(&mut response)?;
                assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
                assert!(!response.contains("100 Continue"));
                assert!(
                    response
                        .to_ascii_lowercase()
                        .contains("x-denial-policy: closed\r\n")
                );
                assert!(
                    !response.contains("NEVER EXECUTE OR EXPOSE")
                        && !response.contains("private HTML must never be returned")
                );
            }
        }
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(p) = &mut apache {
        assert!(p.child.try_wait()?.is_none());
    }
    Ok(())
}
