use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_native_web_admin_keeps_authorization_precedence_and_uses_no_application_socket()
-> Result {
    compare(false, false)?;
    compare(false, true)
}

#[test]
#[ignore = "requires inspected Apache SSL/status/balancer modules; isolated unprivileged fixture"]
fn real_apache_web_admin_exclusion_order_documents_native_precedence_and_preserves_ip_denials()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true, false)?;
    compare(true, true)
}

fn compare(with_apache: bool, exclusions_first: bool) -> Result {
    let s = common::Scratch::new()?;
    let base = crate::native_web_admin_migration::source(&s)?;
    let first = Backend::start(&s, false)?;
    let second = Backend::start(&s, false)?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let base = if exclusions_first {
        base.replace("ProxyPass /balancer-manager !\n", "").replace("ProxyPass / balancer://cluster/\n", "ProxyPass /balancer-manager !\nProxyPass /server-status !\nProxyPass / balancer://cluster/\n")
    } else {
        base
    };
    let text = base
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace("http://127.0.0.1:5880/", &first.apache)
        .replace("http://127.0.0.1:5881/", &second.apache);
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = crate::native_web_admin_migration::profile(&r, &s)
        .replace("127.0.0.1:19090", &candidate.to_string());
    let c = migration::compile(r, p.as_bytes());
    assert!(
        c.report.candidate_ready && c.report.compatible,
        "{:?}",
        c.report.issues
    );
    let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
    drop(original);
    let mut apache = if with_apache {
        let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
        let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
        for name in [
            "slotmem_shm",
            "proxy_balancer",
            "lbmethod_byrequests",
            "status",
        ] {
            cmd.arg("-C").arg(format!(
                "LoadModule {name}_module {:?}",
                modules.join(format!("mod_{name}.so"))
            ));
        }
        let mut process = Process::start(cmd, &s, "web-admin-source", &launch)?;
        process.ready(baseline)?;
        Some(process)
    } else {
        None
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(&config);
    drop(target);
    let mut native = Process::start(cmd, &s, "web-admin-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    let roots = fs::read(s.path().join("cert.pem"))?;
    let client = crate::tls_resumption::client(
        &roots,
        &rustls::version::TLS13,
        crate::tls_resumption::Observed::new(),
    )?;
    for path in [
        "/balancer-manager",
        "/server-status",
        "/balancer-manager/child",
        "/server-status-suffix",
    ] {
        for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
            let response = request(address, client.clone(), path)?;
            assert!(response.starts_with("HTTP/1.1 200 "), "{path}: {response}");
            let source_excluded = exclusions_first && path != "/server-status-suffix";
            if address == candidate || source_excluded {
                assert!(
                    response
                        .to_ascii_lowercase()
                        .contains("content-type: text/html"),
                    "local administration handler required for {path}, ordered={exclusions_first}"
                );
            } else {
                assert!(
                    response
                        .to_ascii_lowercase()
                        .contains("content-type: text/plain")
                );
                assert!(
                    response.contains("target="),
                    "late source exclusions must retain their root-proxy control"
                );
            }
        }
    }
    assert_eq!(
        first.accepted.load(Ordering::SeqCst) + second.accepted.load(Ordering::SeqCst),
        if with_apache {
            if exclusions_first { 1 } else { 4 }
        } else {
            0
        }
    );
    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
        for path in ["/balancer-manager", "/server-status"] {
            let response = request_from_peer(address, client.clone(), path, "127.0.0.2".parse()?)?;
            assert!(
                response.starts_with("HTTP/1.1 403 "),
                "untrusted socket peer: {response}"
            );
        }
    }
    let native_text = fs::read_to_string(&config)?;
    let denied = native_text.replace("127.0.0.1/32", "127.0.0.2/32");
    fs::write(&config, denied)?;
    assert_eq!(zubioctl::control(&config, true)?["reloaded"], true);
    for path in ["/balancer-manager", "/server-status"] {
        let response = request(candidate, client.clone(), path)?;
        assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    }
    assert_eq!(
        first.accepted.load(Ordering::SeqCst) + second.accepted.load(Ordering::SeqCst),
        if with_apache {
            if exclusions_first { 1 } else { 4 }
        } else {
            0
        }
    );
    let administration_connections =
        first.accepted.load(Ordering::SeqCst) + second.accepted.load(Ordering::SeqCst);
    if with_apache {
        println!("ZUBIO_APACHE_ADMIN_BASELINE_CONNECTIONS {administration_connections}");
    }
    // Positive control proves ordinary requests still reach the real fixture pool.
    let response = request(candidate, client, "/ordinary")?;
    assert!(response.starts_with("HTTP/1.1 200 ") && response.contains("target=/ordinary"));
    assert_eq!(
        first.accepted.load(Ordering::SeqCst) + second.accepted.load(Ordering::SeqCst),
        administration_connections + 1
    );
    assert!(native.child.try_wait()?.is_none());
    if let Some(process) = &mut apache {
        assert!(process.child.try_wait()?.is_none());
    }
    Ok(())
}

fn request(address: SocketAddr, client: Arc<rustls::ClientConfig>, path: &str) -> Result<String> {
    request_from_peer(address, client, path, "127.0.0.1".parse()?)
}

fn request_from_peer(
    address: SocketAddr,
    client: Arc<rustls::ClientConfig>,
    path: &str,
    peer: std::net::IpAddr,
) -> Result<String> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        None,
    )?;
    socket.bind(&SocketAddr::new(peer, 0).into())?;
    socket.connect_timeout(&address.into(), Duration::from_secs(2))?;
    let socket: std::net::TcpStream = socket.into();
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut stream = rustls::StreamOwned::new(
        rustls::ClientConnection::new(
            client,
            rustls::pki_types::ServerName::try_from("public.test")?,
        )?,
        socket,
    );
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-For: 127.0.0.2\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut bytes = Vec::new();
    stream.take(65536).read_to_end(&mut bytes)?;
    Ok(String::from_utf8(bytes)?)
}
