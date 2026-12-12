use super::*;

struct Apache(Child);
impl Drop for Apache {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires reviewed unprivileged Apache dir/authz/remoteip modules in private networking"]
fn real_apache_resolved_index_url_guards_match_native_without_directory_bypass() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(
            text,
            "    url_access /index.html local\n    url_access /folder/index.html local\n",
            true,
        )
    })?;
    let launch = common::process_lock();
    let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = reserved.local_addr()?;
    let root = server.scratch.path();
    let docroot = root.join("public");
    let config=server.scratch.write("resolved-index-apache.conf",&format!("Listen {address}\nServerName one.test\nPidFile {:?}\nErrorLog {:?}\nDefaultRuntimeDir {root:?}\nDocumentRoot {docroot:?}\nRemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.0/8\n<Directory {docroot:?}>\nOptions None\nRequire all granted\nDirectoryIndex index.html\n</Directory>\n<Location /index.html>\nRequire local\n</Location>\n<Location /folder/index.html>\nRequire local\n</Location>\n",root.join("apache.pid"),root.join("apache.error")))?;
    let modules =
        PathBuf::from(std::env::var_os("ZUBIO_TEST_APACHE_MODULES").ok_or("Apache modules")?);
    let mut command =
        Command::new(std::env::var_os("ZUBIO_TEST_HTTPD").ok_or("Apache executable")?);
    command.arg("-X").arg("-d").arg(root).arg("-f").arg(config);
    for (symbol, file) in [
        ("mpm_event_module", "mod_mpm_event.so"),
        ("unixd_module", "mod_unixd.so"),
        ("authz_core_module", "mod_authz_core.so"),
        ("authz_host_module", "mod_authz_host.so"),
        ("remoteip_module", "mod_remoteip.so"),
        ("dir_module", "mod_dir.so"),
    ] {
        command
            .arg("-C")
            .arg(format!("LoadModule {symbol} {:?}", modules.join(file)));
    }
    use std::os::unix::fs::OpenOptionsExt;
    let log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join("resolved-index-apache.stderr"))?;
    drop(reserved);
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
        assert!(Instant::now() < deadline, "Apache not ready");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut checks = 0;
    for remote in [false, true] {
        let forwarded = if remote {
            "X-Forwarded-For: 198.51.100.2\r\n"
        } else {
            ""
        };
        for path in ["/index.html", "/folder/index.html", "/", "/folder/"] {
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: one.test\r\n{forwarded}Connection: close\r\n\r\n"
            );
            let expected = if remote { 403 } else { 200 };
            status(&server.raw(request.as_bytes())?, expected);
            let mut socket = TcpStream::connect(address)?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            socket.write_all(request.as_bytes())?;
            let mut response = String::new();
            socket.take(32768).read_to_string(&mut response)?;
            status(&response, expected);
            checks += 2;
        }
    }
    println!(
        "ZUBIO_RESOLVED_INDEX_SOURCE_COMPARISON checks={checks} remote_directory_bypass=false"
    );
    Ok(())
}

#[test]
#[ignore = "requires reviewed Apache authz_host/remoteip modules in private networking"]
fn real_apache_local_url_guards_match_native_effective_identity_and_prefixes() -> Result {
    assert!(
        !rustix::process::geteuid().is_root(),
        "run fixture unprivileged"
    );
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(
            text.replace("    well_known ", "    merge_slashes true\n    well_known "),
            "    url_access /private local\n    url_access /trailing/ local\n",
            true,
        )
    })?;
    for path in [
        "private",
        "private/child",
        "private-other",
        "trailing",
        "trailing/child",
    ] {
        server
            .scratch
            .write(&format!("public/{path}.txt"), "fixture")?;
    }
    // Explicit text files avoid index/redirect handling in the comparison.
    let launch = common::process_lock();
    let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = reserved.local_addr()?;
    let root = server.scratch.path();
    let docroot = root.join("public");
    let config = server.scratch.write("url-local-apache.conf", &format!(
        "Listen {address}\nServerName one.test\nPidFile {:?}\nErrorLog {:?}\nDefaultRuntimeDir {root:?}\nDocumentRoot {docroot:?}\nRemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.0/8\n<Directory {docroot:?}>\nRequire all granted\n</Directory>\n<Location /private>\nRequire local\n</Location>\n<Location /trailing/>\nRequire local\n</Location>\n", root.join("apache.pid"), root.join("apache.error")))?;
    let modules =
        PathBuf::from(std::env::var_os("ZUBIO_TEST_APACHE_MODULES").ok_or("Apache modules")?);
    let mut cmd = Command::new(std::env::var_os("ZUBIO_TEST_HTTPD").ok_or("Apache binary")?);
    cmd.arg("-X").arg("-d").arg(root).arg("-f").arg(config);
    for (symbol, filename) in [
        ("mpm_event_module", "mod_mpm_event.so"),
        ("unixd_module", "mod_unixd.so"),
        ("authz_core_module", "mod_authz_core.so"),
        ("authz_host_module", "mod_authz_host.so"),
        ("remoteip_module", "mod_remoteip.so"),
    ] {
        cmd.arg("-C")
            .arg(format!("LoadModule {symbol} {:?}", modules.join(filename)));
    }
    use std::os::unix::fs::OpenOptionsExt;
    let log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join("url-local-apache.stderr"))?;
    drop(reserved);
    let mut apache = Apache(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()?,
    );
    drop(launch);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            apache.0.try_wait()?.is_none(),
            "owned Apache fixture exited"
        );
        if TcpStream::connect(address).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "owned Apache fixture not ready");
        std::thread::sleep(Duration::from_millis(10));
    }
    for (path, restricted) in [
        ("/private/child.txt", true),
        ("/%70rivate/child.txt", true),
        ("/private//child.txt", true),
        ("/private/child.txt?ignored=1", true),
        ("/private-other.txt", false),
        ("/private.txt", false),
        ("/trailing.txt", false),
        ("/trailing/child.txt", true),
    ] {
        for (header, is_remote) in [
            ("", false),
            ("X-Forwarded-For: 198.51.100.2\r\n", true),
            ("X-Forwarded-For: 127.0.0.2\r\n", false),
            ("Forwarded: for=198.51.100.2\r\n", false),
        ] {
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n{header}\r\n"
            );
            let expected = if restricted && is_remote { 403 } else { 200 };
            status(&server.raw(request.as_bytes())?, expected);
            let mut socket = TcpStream::connect(address)?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            socket.set_write_timeout(Some(Duration::from_secs(3)))?;
            socket.write_all(request.as_bytes())?;
            let mut response = String::new();
            socket.take(16384).read_to_string(&mut response)?;
            status(&response, expected);
        }
    }
    Ok(())
}
