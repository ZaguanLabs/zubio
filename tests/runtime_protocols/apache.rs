use super::*;

struct Apache(Child);
impl Drop for Apache {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires reviewed Apache SSL/HTTP2 modules; run unprivileged in private networking"]
async fn real_apache_protocol_inheritance_and_alpn_match_native_site_policies() -> Result {
    assert!(
        !rustix::process::geteuid().is_root(),
        "run fixture unprivileged"
    );
    let server = Server::configured_certificate(
        true,
        "",
        "127.0.0.1:0",
        false,
        "subjectAltName=DNS:one.test,DNS:alias.test,DNS:two.test,DNS:client.test,DNS:h1first.test",
        |text| {
            text.replacen(
                "    tls {\n",
                "    tls {\n        http_protocols http1\n",
                1,
            )
        },
    )?;
    let launch = common::process_lock();
    let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = reserved.local_addr()?;
    let root = server.scratch.path();
    let cert = root.join("tls.pem");
    let key = root.join("tls.key");
    let mut text = format!(
        "Listen {address}\nServerName one.test\nPidFile {pid:?}\nErrorLog {error:?}\nDefaultRuntimeDir {root:?}\nSSLSessionCache none\nProtocols h2 http/1.1\nProtocolsHonorOrder On\n",
        pid = root.join("apache.pid"),
        error = root.join("apache.error"),
    );
    for (name, policy) in [
        ("one.test", "ServerAlias alias.test\nProtocols http/1.1"),
        ("two.test", ""), // Inherits the global list and server preference.
        ("client.test", "ProtocolsHonorOrder Off"),
        ("h1first.test", "Protocols http/1.1 h2"),
    ] {
        text.push_str(&format!(
            "<VirtualHost {address}>\nServerName {name}\n{policy}\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nDocumentRoot {:?}\n<Directory {:?}>\nRequire all granted\n</Directory>\n</VirtualHost>\n", root.join("public"), root.join("public")
        ));
    }
    let config = server.scratch.write("protocol-apache.conf", &text)?;
    let modules =
        PathBuf::from(std::env::var_os("ZUBIO_TEST_APACHE_MODULES").ok_or("Apache modules")?);
    let mut cmd = Command::new(std::env::var_os("ZUBIO_TEST_HTTPD").ok_or("Apache binary")?);
    cmd.arg("-X").arg("-d").arg(root).arg("-f").arg(&config);
    for (symbol, filename) in [
        ("mpm_event_module", "mod_mpm_event.so"),
        ("unixd_module", "mod_unixd.so"),
        ("authz_core_module", "mod_authz_core.so"),
        ("ssl_module", "mod_ssl.so"),
        ("http2_module", "mod_http2.so"),
    ] {
        cmd.arg("-C")
            .arg(format!("LoadModule {symbol} {:?}", modules.join(filename)));
    }
    use std::os::unix::fs::OpenOptionsExt;
    let log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join("protocol-apache.stderr"))?;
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
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "owned Apache fixture not ready");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let offers: &[&[&[u8]]] = &[
        &[b"h2", b"http/1.1"],
        &[b"http/1.1", b"h2"],
        &[b"http/1.1"],
        &[b"h2"],
        &[],
        &[b"unrecognized"],
    ];
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for (sni, h1_only) in [
            ("one.test", true),
            ("alias.test", true),
            ("two.test", false),
        ] {
            for offered in offers {
                let mut expected = None;
                for (native, destination) in [(true, server.address), (false, address)] {
                    let result =
                        connect_at(destination, client(&server, version, offered)?, sni).await;
                    let allowed = offered.is_empty()
                        || offered
                            .iter()
                            .any(|p| *p == b"http/1.1" || !h1_only && *p == b"h2");
                    if !allowed {
                        assert!(
                            result.is_err(),
                            "unsupported offer accepted native={native} sni={sni}"
                        );
                        continue;
                    }
                    let tls = result?;
                    let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                    if native {
                        expected = Some(negotiated.clone());
                    } else {
                        assert_eq!(Some(negotiated), expected);
                    }
                    request(
                        tls,
                        sni,
                        if native && sni == "two.test" {
                            308
                        } else {
                            200
                        },
                    )
                    .await?;
                }
            }
        }
        // Positive controls for the two ordering policies that native cannot
        // express: a compiler must not discard either source declaration.
        for (name, offered, expected) in [
            (
                "client.test",
                [b"http/1.1".as_slice(), b"h2".as_slice()],
                b"http/1.1".as_slice(),
            ),
            (
                "client.test",
                [b"h2".as_slice(), b"http/1.1".as_slice()],
                b"h2".as_slice(),
            ),
            (
                "h1first.test",
                [b"h2".as_slice(), b"http/1.1".as_slice()],
                b"http/1.1".as_slice(),
            ),
        ] {
            let tls = connect_at(address, client(&server, version, &offered)?, name).await?;
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(expected));
            request(tls, name, 200).await?;
        }
    }
    Ok(())
}
