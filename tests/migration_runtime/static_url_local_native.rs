use super::*;
use base64::Engine;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::path::Path;
use zubio_migrate::{discovery::SourceKind, migration};

#[tokio::test]
async fn compiled_static_url_local_intersects_auth_and_access_on_h1_h2_before_file_delivery()
-> Result {
    compare(false).await
}
#[tokio::test]
#[ignore = "requires reviewed Apache SSL/auth_basic/authn_file/remoteip/static modules; unprivileged private networking"]
async fn real_apache_static_url_local_records_stricter_auth_intersection_and_early_denials()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true).await
}

fn client(cert: &Path, h2: bool) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(cert)?)?)?;
    let mut c = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    Ok(Arc::new(c))
}

fn h1(
    address: SocketAddr,
    c: Arc<rustls::ClientConfig>,
    method: &str,
    path: &str,
    remote: bool,
    auth: Option<&str>,
) -> Result<(u16, String)> {
    let raw = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(3))?;
    raw.set_read_timeout(Some(Duration::from_secs(3)))?;
    raw.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut tls = rustls::StreamOwned::new(
        rustls::ClientConnection::new(c, ServerName::try_from("public.test")?)?,
        raw,
    );
    write!(
        tls,
        "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n"
    )?;
    if remote {
        write!(tls, "X-Forwarded-For: 203.0.113.9\r\n")?;
    }
    if let Some(auth) = auth {
        write!(tls, "Authorization: {auth}\r\n")?;
    }
    write!(tls, "\r\n")?;
    let mut text = String::new();
    tls.take(32769).read_to_string(&mut text)?;
    assert!(text.len() <= 32768);
    let code = text.split_whitespace().nth(1).ok_or("status")?.parse()?;
    let body = text.split_once("\r\n\r\n").ok_or("head")?.1.to_owned();
    Ok((code, body))
}

async fn h2_request(
    address: SocketAddr,
    c: Arc<rustls::ClientConfig>,
    method: &str,
    path: &str,
    remote: bool,
    auth: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    let raw = tokio::net::TcpStream::connect(address).await?;
    let tls = tokio_rustls::TlsConnector::from(c)
        .connect(ServerName::try_from("public.test")?, raw)
        .await?;
    let (mut sender, connection) = h2::client::handshake(tls).await?;
    let driver = tokio::spawn(connection);
    let mut request = http::Request::builder()
        .method(method)
        .uri(format!("https://public.test{path}"));
    if remote {
        request = request.header("x-forwarded-for", "203.0.113.9");
    }
    if let Some(auth) = auth {
        request = request.header("authorization", auth);
    }
    let (response, _) = sender.send_request(request.body(())?, true)?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    let code = response.status().as_u16();
    let mut input = response.into_body();
    let mut body = Vec::new();
    while let Some(data) = tokio::time::timeout(Duration::from_secs(3), input.data()).await? {
        let data = data?;
        assert!(body.len() + data.len() <= 32768);
        input.flow_control().release_capacity(data.len())?;
        body.extend_from_slice(&data);
    }
    driver.abort();
    Ok((code, body))
}

async fn compare(with_apache: bool) -> Result {
    for basic in [false, true] {
        let s = common::Scratch::new()?;
        let private = common::Scratch::new()?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let (cert, key) = tls_material(&s, &launch)?;
        let root = s.path().join("public");
        let mut text = "RemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.1/32\n"
            .to_owned()
            + &crate::static_url_local_migration::source(&s)?;
        let mapping;
        if basic {
            (text, mapping) =
                crate::static_url_local_migration::basic(&s, &private, text, &cert, &key)?;
        } else {
            mapping = String::new();
            text=text.replace(&format!("<Directory {root:?}>\nAllowOverride None"),&format!("<Directory {root:?}>\nAllowOverride All"))
                .replace("ServerAlias alias.test\n","").replace("</VirtualHost>",&format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n</VirtualHost>"));
            s.write("public/.htaccess", "Require all granted\n")?;
            s.write("public/private/.htaccess", "Require ip 203.0.113.0/24\n")?;
        }
        text = text.replace("127.0.0.1:18080", &baseline.to_string());
        let mut captured = inspect(&s, SourceKind::Apache, &text)?;
        if !basic {
            captured = crate::access_files_migration::snapshots(
                &s,
                captured,
                &root,
                true,
                &[
                    ("", "Require all granted\n"),
                    ("private", "Require ip 203.0.113.0/24\n"),
                ],
            )?;
        }
        let mut profile = crate::static_url_local_migration::profile(&captured, &s)
            .replace("http://public.test", "https://public.test")
            .replace(
                "[sites.files]",
                "client_ip_policy='zubio_remoteip_v1'\n[sites.files]",
            )
            .replace("127.0.0.1:19090", &candidate.to_string());
        if basic {
            profile.push_str(&mapping);
        } else {
            profile.push_str("access_policy='zubio_access_restrictive_v1'\n");
        }
        let compiled = migration::compile(captured, profile.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?} {:?}",
            compiled.report.issues, compiled.report.native_diagnostics
        );
        let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
        let mut apache = None;
        if with_apache {
            let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
            for (module, file) in [
                ("remoteip_module", "mod_remoteip.so"),
                ("auth_basic_module", "mod_auth_basic.so"),
                ("authn_core_module", "mod_authn_core.so"),
                ("authn_file_module", "mod_authn_file.so"),
                ("authz_user_module", "mod_authz_user.so"),
            ] {
                cmd.arg("-C")
                    .arg(format!("LoadModule {module} {:?}", modules.join(file)));
            }
            drop(original);
            let mut p = Process::start(cmd, &s, "static-url-local-apache", &launch)?;
            p.ready(baseline)?;
            apache = Some(p);
        } else {
            drop(original);
        }
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(cmd, &s, "static-url-local-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"fixture:fixture-password")
        );
        let h1_config = client(&cert, false)?;
        let h2_config = client(&cert, true)?;
        for method in ["GET", "HEAD"] {
            for (path, remote, credential, expected, source_expected) in [
                (
                    "/plain.txt",
                    false,
                    None,
                    if basic { 401 } else { 200 },
                    if basic { 401 } else { 200 },
                ),
                ("/plain.txt", false, Some(auth.as_str()), 200, 200),
                (
                    "/private/file.txt",
                    false,
                    None,
                    if basic { 401 } else { 403 },
                    200,
                ),
                (
                    "/private/file.txt",
                    false,
                    Some(auth.as_str()),
                    if basic { 200 } else { 403 },
                    200,
                ),
                ("/private/file.txt", true, None, 403, 403),
                ("/private/file.txt", true, Some("Basic !!!!"), 403, 403),
                ("/private/file.txt", true, Some(auth.as_str()), 403, 403),
                ("/%70rivate/file.txt", true, Some(auth.as_str()), 403, 403),
            ] {
                let (code, body) = h1(
                    candidate,
                    h1_config.clone(),
                    method,
                    path,
                    remote,
                    credential,
                )?;
                assert_eq!(code, expected, "basic={basic} {method} {path}");
                let (h2_code, h2_body) = h2_request(
                    candidate,
                    h2_config.clone(),
                    method,
                    path,
                    remote,
                    credential,
                )
                .await?;
                assert_eq!(h2_code, expected, "h2 basic={basic} {method} {path}");
                if expected != 200 || method == "HEAD" {
                    assert!(body.is_empty() && h2_body.is_empty());
                } else {
                    assert!(!body.is_empty());
                    assert_eq!(body.as_bytes(), h2_body);
                }
                if with_apache {
                    let (code, body) = h1(
                        baseline,
                        h1_config.clone(),
                        method,
                        path,
                        remote,
                        credential,
                    )?;
                    assert_eq!(
                        code, source_expected,
                        "Apache basic={basic} {method} {path}"
                    );
                    if source_expected != 200 {
                        assert!(!body.contains("private URL fixture"));
                    }
                }
            }
        }
        assert!(native.child.try_wait()?.is_none());
        if let Some(p) = &mut apache {
            assert!(p.child.try_wait()?.is_none());
        }
    }
    Ok(())
}
