use super::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_derived_identity_keeps_trusted_client_and_authority_on_h1_h2() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache SSL/headers/remoteip/proxy modules; unprivileged private networking"]
fn real_apache_derived_identity_matches_native_values_and_documents_spoof_normalization() -> Result
{
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn field<'a>(head: &'a str, key: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.trim())
}

fn client(cert: &std::path::Path, h2: bool) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(cert)? {
        roots.add(cert?)?;
    }
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    Ok(Arc::new(config))
}

fn h1(
    address: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    authority: &str,
    nominated: bool,
) -> Result<String> {
    let raw = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(3))?;
    raw.set_read_timeout(Some(Duration::from_secs(3)))?;
    raw.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut tls = rustls::StreamOwned::new(
        rustls::ClientConnection::new(config, ServerName::try_from("public.test")?)?,
        raw,
    );
    let connection = if nominated {
        "X-Forwarded-Host, X-Forwarded-Proto, close"
    } else {
        "close"
    };
    write!(
        tls,
        "GET /derived-identity HTTP/1.1\r\nHost: {authority}\r\nX-Forwarded-For: 203.0.113.8\r\nX-Forwarded-Host: untrusted.invalid\r\nX-Forwarded-Proto: http\r\nX_Forwarded_Host: alias.invalid\r\nForwarded: for=spoof.invalid\r\nAuthorization: Bearer fixture\r\nConnection: {connection}\r\n\r\n"
    )?;
    let mut response = String::new();
    tls.take(32769).read_to_string(&mut response)?;
    assert!(response.len() <= 32768);
    Ok(response)
}

async fn h2(address: SocketAddr, config: Arc<rustls::ClientConfig>, authority: &str) -> Result {
    let raw = tokio::net::TcpStream::connect(address).await?;
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(ServerName::try_from("public.test")?, raw)
        .await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut sender, connection) = h2::client::handshake(tls).await?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .uri(format!("https://{authority}/derived-identity"))
        .header("x-forwarded-for", "203.0.113.8")
        .header("x-forwarded-host", "untrusted.invalid")
        .header("x-forwarded-proto", "http")
        .header("x_forwarded_host", "alias.invalid")
        .header("forwarded", "for=spoof.invalid")
        .body(())?;
    let (response, _) = sender.send_request(request, true)?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-echo-client"], "203.0.113.8");
    assert_eq!(response.headers()["x-echo-public-host"], authority);
    assert_eq!(response.headers()["x-echo-proto"], "https");
    assert_eq!(response.headers()["x-echo-underscore"], "0");
    assert_eq!(
        response.headers()["x-echo-forwarded"],
        format!("for=203.0.113.8;proto=https;host=\"{authority}\"")
    );
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(data) = tokio::time::timeout(Duration::from_secs(3), body.data()).await? {
        let data = data?;
        assert!(bytes.len() + data.len() <= 32768);
        body.flow_control().release_capacity(data.len())?;
        bytes.extend_from_slice(&data);
    }
    assert_eq!(
        bytes,
        format!("target=/derived-identity\nhost={authority}\n").as_bytes()
    );
    driver.abort();
    Ok(())
}

fn compare(with_apache: bool) -> Result {
    for port in [443, 9443] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(&s, false)?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let (cert, key) = tls_material(&s, &launch)?;
        let origin = if port == 443 {
            "https://public.test".to_owned()
        } else {
            format!("https://public.test:{port}")
        };
        let text=apache(&format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nRemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.1\n{}{}",crate::derived_identity_migration::HEADERS,crate::proxy_authorization_migration::captures()))
            .replace("ProxyPreserveHost Off","ProxyPreserveHost On").replace("127.0.0.1:18080",&baseline.to_string())
            .replace("http://127.0.0.1:5880/",&backend.apache);
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let fingerprint = r.source_sha256.clone();
        let p=(deployment(&r,s.path(),&[(scopes(&r)[0],&origin)])+"proxy_policy='zubio_proxy_paths_v1'\nrequest_header_policy='zubio_proxy_derived_identity_v1'\nclient_ip_policy='zubio_remoteip_v1'\nproxy_authorization_policy='zubio_proxy_authorization_v1'\n")
            .replace("127.0.0.1:19090",&candidate.to_string()).replacen("frontend_policy","frontend_workers=4\nfrontend_policy",1);
        let c = migration::compile(r, p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let native = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
        let mut source = if with_apache {
            let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
            for module in ["remoteip", "setenvif"] {
                cmd.arg("-C").arg(format!(
                    "LoadModule {module}_module {:?}",
                    modules.join(format!("mod_{module}.so"))
                ));
            }
            drop(original);
            let mut p = Process::start(cmd, &s, "derived-identity-apache", &launch)?;
            p.ready(baseline)?;
            Some(p)
        } else {
            drop(original);
            None
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(native);
        drop(target);
        let mut daemon = Process::start(cmd, &s, "derived-identity-native", &launch)?;
        drop(launch);
        daemon.ready(candidate)?;
        let mut requests = 0;
        for authority in [format!("public.test:{port}"), format!("PUBLIC.TEST:{port}")] {
            for nominated in [false, true] {
                for (address, native) in std::iter::once((candidate, true))
                    .chain(with_apache.then_some((baseline, false)))
                {
                    let response = h1(address, client(&cert, false)?, &authority, nominated)?;
                    let (head, body) = response.split_once("\r\n\r\n").ok_or("response")?;
                    assert_eq!(head.split_whitespace().nth(1), Some("200"));
                    assert_eq!(field(head, "x-echo-client"), Some("203.0.113.8"));
                    assert_eq!(
                        field(head, "x-echo-public-host"),
                        Some(if native || !nominated {
                            authority.as_str()
                        } else {
                            ""
                        })
                    );
                    assert_eq!(
                        field(head, "x-echo-proto"),
                        Some(if native || !nominated { "https" } else { "" })
                    );
                    assert_eq!(
                        field(head, "x-echo-underscore"),
                        Some(if native { "0" } else { "1" })
                    );
                    assert_eq!(
                        field(head, "x-echo-forwarded"),
                        Some(if native {
                            format!("for=203.0.113.8;proto=https;host=\"{authority}\"")
                        } else {
                            "for=spoof.invalid".to_owned()
                        })
                        .as_deref()
                    );
                    assert_eq!(
                        body,
                        format!("target=/derived-identity\nhost={authority}\n")
                    );
                    requests += 1;
                }
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(h2(candidate, client(&cert, true)?, &authority))?;
            requests += 1;
        }
        assert_eq!(backend.accepted.load(Ordering::SeqCst), requests);
        let invalid = h1(candidate, client(&cert, false)?, "public.test:1", false)?;
        assert!(invalid.starts_with("HTTP/1.1 400 "));
        assert_eq!(
            backend.accepted.load(Ordering::SeqCst),
            requests,
            "invalid authority reached upstream"
        );
        assert!(daemon.child.try_wait()?.is_none());
        if let Some(p) = &mut source {
            assert!(p.child.try_wait()?.is_none());
        }
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            text
        );
        assert_eq!(
            inspect(&s, SourceKind::Apache, &text)?.source_sha256,
            fingerprint
        );
    }
    Ok(())
}
