//! Owned source-server comparison; never toggles a production marker.
use super::*;

struct Apache(Child);
impl Drop for Apache {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires reviewed Apache rewrite/proxy modules in private networking"]
async fn real_apache_read_only_marker_matches_native_methods_paths_and_local_error_body() -> Result
{
    use std::io::{Read, Write};
    use std::{
        fs,
        net::TcpStream,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    assert!(!rustix::process::geteuid().is_root());
    let s = common::Scratch::new()?;
    let controls = common::Scratch::new()?;
    let marker = controls.path().join("readonly");
    let backend = Backend::raw(
        false,
        &s,
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\napplication".to_vec(),
    )?;
    let server = Server::start(&s, &backend.endpoint, "reuse false\nidle_connections 0")?;
    let original = fs::read_to_string(&server.config)?;
    fs::write(
        &server.config,
        original.replace(
            "site \"public.test\" {",
            &format!(
                "site \"public.test\" {{\n    read_only {} {{\n        exempt_paths \"/api/token\" \"/api/items/{{hex36}}/upload\"\n    }}\n    local_error 503 \"text/html; charset=iso-8859-1\" \"Temporarily read only\"",
                zubio::config::quote(&marker.to_string_lossy()),
            ),
        ),
    )?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    let launch = common::process_lock();
    let reservation = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = reservation.local_addr()?;
    let root = s.path();
    let backend_address = backend
        .endpoint
        .lines()
        .find_map(|line| line.strip_prefix("tcp "))
        .ok_or("backend address")?;
    let backend_address = backend_address.trim_matches('"').trim_matches('\'');
    let config = s.write("read-only-apache.conf", &format!(
        "Listen {address}\nServerName public.test\nPidFile {:?}\nErrorLog {:?}\nDefaultRuntimeDir {root:?}\nDocumentRoot {root:?}\n<Directory {root:?}>\nRequire all granted\n</Directory>\nRewriteEngine On\nRewriteCond {marker:?} -f\nRewriteCond %{{REQUEST_METHOD}} !^(GET|HEAD|OPTIONS)$\nRewriteCond %{{REQUEST_URI}} !^/api/token$\nRewriteCond %{{REQUEST_URI}} !^/api/items/[0-9a-f-]{{36}}/upload$\nRewriteRule ^ - [R=503,L]\nErrorDocument 503 \"Temporarily read only\"\nProxyPass / http://{backend_address}/ disablereuse=on\n", root.join("apache.pid"), root.join("apache.error")))?;
    let modules =
        PathBuf::from(std::env::var_os("ZUBIO_TEST_APACHE_MODULES").ok_or("Apache modules")?);
    let mut command =
        Command::new(std::env::var_os("ZUBIO_TEST_HTTPD").ok_or("Apache executable")?);
    command.arg("-X").arg("-d").arg(root).arg("-f").arg(config);
    for (symbol, file) in [
        ("mpm_event_module", "mod_mpm_event.so"),
        ("unixd_module", "mod_unixd.so"),
        ("authz_core_module", "mod_authz_core.so"),
        ("rewrite_module", "mod_rewrite.so"),
        ("proxy_module", "mod_proxy.so"),
        ("proxy_http_module", "mod_proxy_http.so"),
    ] {
        command
            .arg("-C")
            .arg(format!("LoadModule {symbol} {:?}", modules.join(file)));
    }
    let log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join("read-only-apache.stderr"))?;
    drop(reservation);
    let mut apache = Apache(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()?,
    );
    drop(launch);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(apache.0.try_wait()?.is_none(), "owned Apache exited");
        if TcpStream::connect(address).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "owned Apache not ready");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut checks = 0;
    for active in [false, true] {
        if active {
            fs::write(&marker, "")?;
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o000))?;
        }
        for (method, path, exempt) in [
            ("GET", "/write", true),
            ("HEAD", "/write", true),
            ("OPTIONS", "/write", true),
            ("POST", "/write", false),
            ("PUT", "/write", false),
            ("PATCH", "/write", false),
            ("DELETE", "/write", false),
            ("POST", "/api/token", true),
            ("POST", "/api/%74oken?ignored=1", true),
            (
                "POST",
                "/api/items/01234567-89ab-cdef-0123-456789abcdef/upload",
                true,
            ),
            (
                "POST",
                "/api/items/01234567-89AB-cdef-0123-456789abcdef/upload",
                false,
            ),
            ("POST", "/api/token/", false),
            ("POST", "/api/token-extra", false),
        ] {
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let expected = if active && !exempt { 503 } else { 200 };
            let before = backend.accepted.load(Ordering::SeqCst);
            let native = server.raw(request.as_bytes()).await?;
            let source_request = request.clone();
            let source = tokio::task::spawn_blocking(move || -> std::io::Result<String> {
                let mut socket = TcpStream::connect(address)?;
                socket.set_read_timeout(Some(Duration::from_secs(3)))?;
                socket.write_all(source_request.as_bytes())?;
                let mut response = String::new();
                socket.take(32768).read_to_string(&mut response)?;
                Ok(response)
            })
            .await??;
            for response in [&native, &source] {
                assert!(
                    response.starts_with(&format!("HTTP/1.1 {expected} ")),
                    "{method} {path}: {response}"
                );
            }
            if expected == 503 {
                assert_eq!(backend.accepted.load(Ordering::SeqCst), before);
                assert_eq!(
                    native.split_once("\r\n\r\n").ok_or("native body")?.1,
                    "Temporarily read only"
                );
                assert_eq!(
                    source.split_once("\r\n\r\n").ok_or("source body")?.1,
                    "Temporarily read only"
                );
            }
            checks += 2;
        }
    }
    println!(
        "ZUBIO_READ_ONLY_SOURCE_COMPARISON methods_paths_checks={checks} blocked_writes_backend_connections=0"
    );
    Ok(())
}
