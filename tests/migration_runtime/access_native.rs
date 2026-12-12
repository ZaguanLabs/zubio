use super::*;
use crate::access_files_migration::{enabled_source, snapshots};
use zubio_migrate::{discovery::SourceKind, migration};

const POLICIES: &[(&str, &str)] = &[
    ("", "Require all granted\n"),
    ("private", "Require ip 127.0.0.1\n"),
    ("private/closed", "Require all denied\n"),
    ("blocked", "Require all denied\n"),
];
const PATHS: &[&str] = &[
    "/plain.txt",
    "/private/",
    "/private/visible.txt",
    "/private/closed/plain.txt",
    "/blocked/plain.txt",
    "/private-name/plain.txt",
];

fn content(s: &common::Scratch) -> Result {
    for name in [
        "index.html",
        "plain.txt",
        "private/index.html",
        "private/visible.txt",
        "private/closed/plain.txt",
        "blocked/plain.txt",
        "private-name/plain.txt",
    ] {
        s.write(&format!("public/{name}"), "owned static payload")?;
    }
    Ok(())
}
fn native_command(config: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(config);
    cmd
}
fn native_config(
    s: &common::Scratch,
    source: zubio_migrate::discovery::Report,
    address: SocketAddr,
    tls: bool,
) -> Result<PathBuf> {
    let root = s.path().join("public");
    let profile = (file_deployment(&source, s.path(), &root)
        + "access_policy='zubio_access_restrictive_v1'\n")
        .replace("127.0.0.1:19090", &address.to_string())
        .replacen(
            "frontend_policy",
            &format!(
                "frontend_workers={}\nfrontend_policy",
                common::frontend_workers()?
            ),
            1,
        );
    let profile = if tls {
        profile.replace("http://public.test", "https://public.test")
    } else {
        profile
    };
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        compiled.report.compatible,
        "{:?} {:?}",
        compiled.report.issues, compiled.report.native_diagnostics
    );
    Ok(s.write(
        "native.toml",
        compiled.candidate().ok_or("missing candidate")?,
    )?)
}

#[test]
fn converted_access_restrictions_enforce_peer_identity_indexes_and_file_replacement() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    content(&s)?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let source = inspect(
        &s,
        SourceKind::Apache,
        &enabled_source(&root, &mime, "All", "None"),
    )?;
    let source = snapshots(&s, source, &root, true, POLICIES)?;
    let launch = common::process_lock();
    let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = reserved.local_addr()?;
    let config = native_config(&s, source, address, false)?;
    drop(reserved);
    let mut native = Process::start(native_command(&config), &s, "native-access", &launch)?;
    drop(launch);
    native.ready(address)?;
    for peer in ["127.0.0.1", "127.0.0.2"] {
        for method in ["GET", "HEAD"] {
            for path in PATHS {
                let denied = path.starts_with("/blocked/")
                    || path.starts_with("/private/closed/")
                    || peer == "127.0.0.2" && path.starts_with("/private/");
                let response=request_from(address,peer.parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-For: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes())?;
                assert!(
                    response.starts_with(if denied {
                        "HTTP/1.1 403 "
                    } else {
                        "HTTP/1.1 200 "
                    }),
                    "{peer} {path}: {:?}",
                    response.lines().next()
                );
                assert_eq!(
                    response.ends_with("owned static payload"),
                    !denied && method == "GET"
                );
            }
        }
    }
    fs::rename(root.join("private"), root.join("retired"))?;
    fs::write(root.join("private"), "replacement private file")?;
    let response = request_from(
        address,
        "127.0.0.2".parse()?,
        b"GET /private HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
    )?;
    assert!(response.starts_with("HTTP/1.1 403 "));
    assert!(!response.contains("replacement private file"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn converted_access_restrictions_apply_to_tls_h2_streams_before_file_delivery() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    content(&s)?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let (cert, key) = {
        let launch = common::process_lock();
        tls_material(&s, &launch)?
    };
    let text=enabled_source(&root,&mime,"AuthConfig","None").replace("ServerAlias alias.test\n","").replace("</VirtualHost>",&format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n</VirtualHost>"));
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let source = snapshots(&s, source, &root, true, POLICIES)?;
    let launch = common::process_lock();
    let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = reserved.local_addr()?;
    let config = native_config(&s, source, address, true)?;
    drop(reserved);
    let mut native = Process::start(native_command(&config), &s, "native-access-h2", &launch)?;
    drop(launch);
    native.ready(address)?;
    for peer in ["127.0.0.1", "127.0.0.2"] {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&fs::read(&cert)?)?)?;
        let mut tls =
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(format!("{peer}:0").parse()?)?;
        let socket = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(
                ServerName::try_from("public.test")?,
                socket.connect(address).await?,
            )
            .await?;
        let (mut client, connection) = h2::client::handshake(socket).await?;
        let driver = tokio::spawn(connection);
        for (path, expected) in [
            ("/private/", if peer == "127.0.0.1" { 200 } else { 403 }),
            ("/blocked/plain.txt", 403),
            ("/plain.txt", 200),
        ] {
            let (response, _) = client.send_request(
                http::Request::builder()
                    .uri(format!("https://public.test{path}"))
                    .header("x-forwarded-for", "127.0.0.1")
                    .body(())?,
                true,
            )?;
            let response = tokio::time::timeout(Duration::from_secs(2), response).await??;
            assert_eq!(response.status(), expected);
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk?;
                body.flow_control().release_capacity(chunk.len())?;
                bytes.extend_from_slice(&chunk);
            }
            assert_eq!(
                bytes,
                if expected == 200 {
                    b"owned static payload".as_slice()
                } else {
                    b"".as_slice()
                }
            );
        }
        driver.abort();
    }
    Ok(())
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and authz/static module directory"]
fn real_apache_access_restrictions_match_native_nested_authorization() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    for (classes, list) in [("All", "None"), ("AuthConfig", "None"), ("None", "Require")] {
        let s = common::Scratch::new()?;
        let root = s.path().join("public");
        content(&s)?;
        let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
        let launch = common::process_lock();
        let baseline = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = baseline.local_addr()?;
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = reserved.local_addr()?;
        let text = enabled_source(&root, &mime, classes, list)
            .replace("127.0.0.1:18080", &address.to_string());
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let source = snapshots(&s, source, &root, true, POLICIES)?;
        let config = native_config(&s, source, candidate, false)?;
        let mut cmd = Command::new(&httpd);
        cmd.args(["-X", "-d"])
            .arg(s.path())
            .arg("-f")
            .arg(s.path().join("source/server.conf"));
        for (module, file) in [
            ("mpm_event_module", "mod_mpm_event.so"),
            ("unixd_module", "mod_unixd.so"),
            ("authz_core_module", "mod_authz_core.so"),
            ("authz_host_module", "mod_authz_host.so"),
            ("headers_module", "mod_headers.so"),
            ("dir_module", "mod_dir.so"),
            ("mime_module", "mod_mime.so"),
        ] {
            cmd.arg("-C").arg(format!(
                "LoadModule {module} {}",
                modules.join(file).display()
            ));
        }
        for directive in [
            "ServerName public.test".to_owned(),
            format!("PidFile {}/apache.pid", s.path().display()),
            format!("ErrorLog {}/apache.error", s.path().display()),
            format!("DefaultRuntimeDir {}", s.path().display()),
        ] {
            cmd.arg("-C").arg(directive);
        }
        drop(baseline);
        let mut apache = Process::start(cmd, &s, "access-apache", &launch)?;
        apache.ready(address)?;
        drop(reserved);
        let mut native = Process::start(native_command(&config), &s, "access-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for peer in ["127.0.0.1", "127.0.0.2"] {
            for method in ["GET", "HEAD"] {
                for path in PATHS {
                    let request = format!(
                        "{method} {path} HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-For: 127.0.0.1\r\nConnection: close\r\n\r\n"
                    );
                    let source = request_from(address, peer.parse()?, request.as_bytes())?;
                    let native = request_from(candidate, peer.parse()?, request.as_bytes())?;
                    assert_eq!(
                        source.split_whitespace().nth(1),
                        native.split_whitespace().nth(1),
                        "{peer} {path}"
                    );
                    if source.starts_with("HTTP/1.1 200 ") {
                        assert_eq!(
                            source.split_once("\r\n\r\n").map(|p| p.1),
                            native.split_once("\r\n\r\n").map(|p| p.1)
                        );
                    }
                }
            }
        }
    }
    Ok(())
}
