//! Owned Apache observations of connection-level TLS prior-knowledge policy.
use super::*;

struct SourceApache(Child);
impl Drop for SourceApache {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires reviewed unprivileged Apache SSL/HTTP2 modules in private networking"]
async fn real_apache_direct_http2_observes_no_alpn_and_explicit_protocol_selection() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    let mut observed = Vec::new();
    for (first_direct, earlier_default) in [(false, false), (true, false), (false, true)] {
        let server = Server::new(true, "")?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reserved.local_addr()?;
        let root = server.scratch.path();
        let cert = root.join("tls.pem");
        let key = root.join("tls.key");
        let mut text = format!(
            "Listen {address}\nServerName one.test\nPidFile {:?}\nErrorLog {:?}\nDefaultRuntimeDir {root:?}\nSSLSessionCache none\nProtocols h2 h2c http/1.1\nProtocolsHonorOrder On\n",
            root.join("direct.pid"),
            root.join("direct.error")
        );
        if earlier_default {
            text.push_str(&format!("<VirtualHost _default_:{}>\nServerName fallback.test\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nH2Direct On\n</VirtualHost>\n", address.port()));
        }
        let hosts = if first_direct {
            [("two.test", true), ("one.test", false)]
        } else {
            [("one.test", false), ("two.test", true)]
        };
        for (name, enabled) in hosts {
            text.push_str(&format!("<VirtualHost {address}>\nServerName {name}\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nH2Direct {}\nDocumentRoot {:?}\n<Directory {:?}>\nRequire all granted\n</Directory>\n</VirtualHost>\n",if enabled {"on"} else {"off"},root.join("public"),root.join("public")));
        }
        let config = server.scratch.write("direct-apache.conf", &text)?;
        let modules =
            PathBuf::from(std::env::var_os("ZUBIO_TEST_APACHE_MODULES").ok_or("Apache modules")?);
        let mut cmd =
            Command::new(std::env::var_os("ZUBIO_TEST_HTTPD").ok_or("Apache executable")?);
        cmd.arg("-X").arg("-d").arg(root).arg("-f").arg(config);
        for (symbol, file) in [
            ("mpm_event_module", "mod_mpm_event.so"),
            ("unixd_module", "mod_unixd.so"),
            ("authz_core_module", "mod_authz_core.so"),
            ("ssl_module", "mod_ssl.so"),
            ("http2_module", "mod_http2.so"),
        ] {
            cmd.arg("-C")
                .arg(format!("LoadModule {symbol} {:?}", modules.join(file)));
        }
        use std::os::unix::fs::OpenOptionsExt;
        let log = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.join("direct-apache.stderr"))?;
        drop(reserved);
        let mut apache = SourceApache(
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
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            for (name, enabled) in [("one.test", false), ("two.test", true)] {
                for (label, offered) in [
                    ("none", Vec::new()),
                    ("http1", vec![b"http/1.1".as_slice()]),
                    ("http2", vec![b"h2".as_slice()]),
                ] {
                    let tls =
                        connect_at(address, client(&server, version, &offered)?, name).await?;
                    let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                    assert_eq!(negotiated.as_deref(), offered.first().copied());
                    let (mut client, connection) = h2::client::handshake(tls).await?;
                    let task = tokio::spawn(connection);
                    let (response, _) = client.send_request(
                        http::Request::builder()
                            .uri(format!("https://{name}/data.txt"))
                            .body(())?,
                        true,
                    )?;
                    let accepted = matches!(tokio::time::timeout(Duration::from_secs(2),response).await,Ok(Ok(response)) if response.status()==200);
                    task.abort();
                    assert_eq!(accepted, first_direct || label == "http2");
                    observed.push(serde_json::json!({"version":format!("{:?}",version.version),"direct":enabled,"first_direct":first_direct,"earlier_default":earlier_default,"offered":label,"h2_accepted":accepted}));
                }
            }
        }
        assert!(apache.0.try_wait()?.is_none());
    }
    println!(
        "ZUBIO_SOURCE_DIRECT_H2_ORACLE {}",
        serde_json::to_string(&observed)?
    );
    Ok(())
}
