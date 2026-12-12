use super::*;
use crate::retired_packages_migration::{profile, source};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_retired_packages_deny_h1_h2_before_body_or_filesystem_work_and_preserve_neighbors()
-> Result {
    compare(false, false)?;
    compare(false, true)
}

#[test]
#[ignore = "requires reviewed Apache static/alias modules and unprivileged private networking"]
fn real_apache_package_routes_are_explicitly_retired_while_application_neighbors_remain() -> Result
{
    assert!(!rustix::process::geteuid().is_root());
    compare(true, false)
}

fn context(cert: &std::path::Path, h2: bool) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_file_iter(cert)? {
        roots.add(item?)?;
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

async fn h2_probe(address: SocketAddr, config: Arc<rustls::ClientConfig>) -> Result {
    let raw = tokio::net::TcpStream::connect(address).await?;
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(ServerName::try_from("public.test")?, raw)
        .await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut sender, connection) = h2::client::handshake(tls).await?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    for (method, path, status, end) in [
        ("GET", "/icons/", 403, true),
        ("HEAD", "/phpMyAdmin/", 403, true),
        ("POST", "/phpmyadmin/setup/", 403, false),
        ("GET", "/icons", 200, true),
        ("GET", "/icons-other.txt", 200, true),
    ] {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://public.test{path}"));
        if !end {
            request = request
                .header("content-length", "100")
                .header("expect", "100-continue");
        }
        let (response, _upload) = sender.send_request(request.body(())?, end)?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status().as_u16(), status, "{path}");
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(data) = tokio::time::timeout(Duration::from_secs(3), body.data()).await? {
            let data = data?;
            assert!(bytes.len() + data.len() <= 32768);
            body.flow_control().release_capacity(data.len())?;
            bytes.extend_from_slice(&data);
        }
        if status == 403 {
            assert!(bytes.is_empty());
        } else {
            assert!(!bytes.is_empty());
        }
    }
    driver.abort();
    Ok(())
}

fn compare(with_apache: bool, tls: bool) -> Result {
    let s = common::Scratch::new()?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let mut text = source(&s, "")?.replace("127.0.0.1:18080", &baseline.to_string());
    let certificate = if tls {
        text = text.replace("ServerAlias alias.test\n", "");
        let (cert, key) = tls_material(&s, &launch)?;
        text=text.replace("ServerName public.test",&format!("ServerName public.test\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}"));
        Some(cert)
    } else {
        None
    };
    let captured = inspect(&s, SourceKind::Apache, &text)?;
    let mut contract = profile(&captured, &s).replace("127.0.0.1:19090", &candidate.to_string());
    if tls {
        contract = contract.replace("http://public.test", "https://public.test");
    }
    let compiled = migration::compile(captured, contract.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        (compiled.report.issues, compiled.report.native_diagnostics)
    );
    let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
    let mut source_process = None;
    if with_apache {
        s.write(
            "package/index.html",
            "package page retired by explicit policy",
        )?;
        let mut command = source_command(SourceKind::Apache, &text, &s)?;
        command.arg("-C").arg(format!(
            "LoadModule alias_module {}",
            required("ZUBIO_TEST_APACHE_MODULES")?
                .join("mod_alias.so")
                .display()
        ));
        drop(original);
        let mut process = Process::start(command, &s, "retired-packages-apache", &launch)?;
        process.ready(baseline)?;
        source_process = Some(process);
    } else {
        drop(original);
        assert!(!s.path().join("package").exists());
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(command, &s, "retired-packages-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    for (path, status, body) in [
        ("/icons/", 403, ""),
        ("/icons/index.html", 403, ""),
        ("/%69cons/", 403, ""),
        ("/phpMyAdmin", 403, ""),
        ("/phpmyadmin/setup/", 403, ""),
        ("/icons", 200, "bare application file"),
        ("/icons-other.txt", 200, "application neighbor"),
        ("/phpMyAdmin-other", 404, ""),
    ] {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n");
        let response = if let Some(cert) = &certificate {
            let raw = std::net::TcpStream::connect_timeout(&candidate, Duration::from_secs(3))?;
            raw.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut stream = rustls::StreamOwned::new(
                rustls::ClientConnection::new(
                    context(cert, false)?,
                    ServerName::try_from("public.test")?,
                )?,
                raw,
            );
            stream.write_all(request.as_bytes())?;
            let mut response = String::new();
            stream.take(32769).read_to_string(&mut response)?;
            assert!(response.len() <= 32768);
            response
        } else {
            request_from(candidate, "127.0.0.1".parse()?, request.as_bytes())?
        };
        let (head, actual) = response.split_once("\r\n\r\n").ok_or("response")?;
        assert_eq!(
            head.split_whitespace().nth(1),
            Some(status.to_string().as_str()),
            "{path}"
        );
        assert_eq!(actual, body, "{path}");
        if with_apache
            && matches!(
                path,
                "/icons/" | "/icons/index.html" | "/%69cons/" | "/icons" | "/icons-other.txt"
            )
        {
            let old = request_from(baseline, "127.0.0.1".parse()?, request.as_bytes())?;
            assert!(old.starts_with("HTTP/1.1 200 "), "{old}");
            if status == 200 {
                assert_eq!(old.split_once("\r\n\r\n").ok_or("source body")?.1, body);
            }
        }
    }
    if let Some(cert) = certificate {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(h2_probe(candidate, context(&cert, true)?))?;
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(source) = &mut source_process {
        assert!(source.child.try_wait()?.is_none());
    }
    Ok(())
}
