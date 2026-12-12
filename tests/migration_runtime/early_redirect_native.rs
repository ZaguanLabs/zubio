use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_early_redirects_never_touch_late_handlers_or_dormant_fpm() -> Result {
    compare(false, 0)
}

#[test]
#[ignore = "requires reviewed Apache alias/mime/include/magic/userdir/remoteip modules; unprivileged private networking"]
fn real_apache_early_redirects_skip_late_policy_while_ordinary_controls_enforce_it() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true, 0)
}

fn field<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split("\r\n\r\n")
        .next()?
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

#[test]
fn compiled_early_https_rewrites_never_touch_late_handlers_or_dormant_fpm() -> Result {
    for template in 1..=3 {
        compare(false, template)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires reviewed Apache rewrite/alias/mime/include/magic/userdir/remoteip modules; unprivileged private networking"]
fn real_apache_early_https_rewrites_skip_late_policy_and_keep_ordinary_controls() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    for template in 1..=3 {
        compare(true, template)?;
    }
    Ok(())
}

#[test]
fn compiled_early_redirect_batch_unused_flags_never_reach_late_handlers() -> Result {
    compare(false, 4)
}

#[test]
fn compiled_early_redirect_batch_tls_keeps_fixed_locations_and_never_dispatches_php() -> Result {
    compare_tls_batch(false)
}

#[test]
#[ignore = "requires reviewed Apache SSL/rewrite/static modules and unprivileged private networking"]
fn real_apache_early_redirect_batch_tls_preserves_fixed_locations_methods_and_versions() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare_tls_batch(true)
}

fn compare_tls_batch(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let trap = super::proxy_php_handlers_native::Trap::start(&s)?;
    let (cert, key) = crate::http_protocol_migration::certificate(&s)?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let php = crate::proxy_php_handlers_migration::section(
        r"\.(php|phar)$",
        trap.path.to_str().ok_or("socket")?,
    );
    let text = crate::early_redirect_batch_migration::source(&format!(
        "SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n{php}"
    ))
    .replace("127.0.0.1:18080", &baseline.to_string());
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = crate::early_redirect_batch_migration::profile(&r, &s, true)
        .replace("127.0.0.1:19090", &candidate.to_string());
    let c = migration::compile(r, p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
    drop(original);
    let mut apache = if with_apache {
        let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
        let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
        for name in ["rewrite", "setenvif", "proxy_fcgi"] {
            cmd.arg("-C").arg(format!(
                "LoadModule {name}_module {:?}",
                modules.join(format!("mod_{name}.so"))
            ));
        }
        let mut p = Process::start(cmd, &s, "early-batch-tls-apache", &launch)?;
        p.ready(baseline)?;
        Some(p)
    } else {
        None
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(cmd, &s, "early-batch-tls-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            for method in ["GET", "HEAD", "POST"] {
                for path in ["/plain?key=value", "/index.php", "/some%20name?key=value"] {
                    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                        let client = crate::tls_resumption::client(&fs::read(&cert)?, version, crate::tls_resumption::Observed::new())?;
                        tokio::time::timeout(Duration::from_secs(3), async {
                            let mut tls = tokio_rustls::TlsConnector::from(client).connect(
                                rustls::pki_types::ServerName::try_from("public.test")?,
                                tokio::net::TcpStream::connect(address).await?,
                            ).await?;
                            tls.write_all(format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nAuthorization: Bearer inert\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                            let mut bytes = Vec::new();
                            tls.take(16384).read_to_end(&mut bytes).await?;
                            let response = String::from_utf8(bytes)?;
                            assert!(response.starts_with("HTTP/1.1 301 "));
                            assert_eq!(field(&response, "location"), Some(format!("https://public.test{path}").as_str()));
                            assert!(!response.contains("fcgi-dispatch-positive"));
                            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
                        }).await??;
                    }
                }
            }
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })?;
    assert_eq!(trap.accepted.load(Ordering::SeqCst), 0);
    assert!(native.child.try_wait()?.is_none());
    if let Some(p) = &mut apache {
        assert!(p.child.try_wait()?.is_none());
    }
    Ok(())
}

#[test]
#[ignore = "requires reviewed Apache rewrite/static modules and unprivileged private networking"]
fn real_apache_early_redirect_batch_unused_flags_preserve_methods_paths_and_authorization() -> Result
{
    assert!(!rustix::process::geteuid().is_root());
    compare(true, 4)
}

fn compare(with_apache: bool, template: u8) -> Result {
    for scoped in [false, true] {
        let s = common::Scratch::new()?;
        let fpm_path = s.path().join("dormant.sock");
        let dormant = std::os::unix::net::UnixListener::bind(&fpm_path)?;
        dormant.set_nonblocking(true)?;
        let root = s.path().join("web");
        s.write("web/plain.txt", "local-file-sentinel")?;
        s.write("web/internal/plain.txt", "local-url-sentinel")?;
        s.write("web/page.shtml", proxy_representation_native::BODY)?;
        s.write("web/local.opaque", proxy_representation_native::BODY)?;
        s.write(
            "web/.htaccess",
            "Header always set X-Access-File consumed\n",
        )?;
        let mime = s.write("source/types", "text/plain txt\ntext/html shtml\n")?;
        let magic = s.write(
            "source/magic",
            "0 string ZUBIOMAGIC application/x-zubio-magic\n",
        )?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let late = crate::early_redirect_migration::late()
            .replace("/unopened/magic", magic.to_str().ok_or("magic")?)
            .replace("/unopened/fpm.sock", fpm_path.to_str().ok_or("socket")?)
            .replace("/unopened/*/public", root.to_str().ok_or("root")?);
        let controls = if scoped { late.clone() } else { String::new() };
        let text = format!(
            "Listen {baseline}\nTypesConfig {mime:?}\nDocumentRoot {root:?}\nRemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.1\nHeader always set X-Active retained\n{}<VirtualHost {baseline}>\nServerName public.test\n{}Redirect permanent / https://public.test/\n</VirtualHost>\n<VirtualHost {baseline}>\nServerName control.test\n{controls}</VirtualHost>\n<VirtualHost {baseline}>\nServerName reader.test\nSetEnvIfNoCase Authorization (.+) HTTP_AUTHORIZATION=$1\nHeader always set X-Capture %{{HTTP_AUTHORIZATION}}e\nRedirect permanent / https://public.test/\n</VirtualHost>\n",
            if scoped { "" } else { &late },
            if scoped { &late } else { "" }
        );
        let redirect = match template {
            0 => "Redirect permanent / https://public.test/".to_owned(),
            1 => "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule (.*) https://%{SERVER_NAME}$1 [R,L]".to_owned(),
            2 => "RewriteEngine On\nRewriteCond %{SERVER_NAME} =public.test\nRewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]".to_owned(),
            _ => format!("RewriteEngine On\nRewriteCond %{{THE_REQUEST}} {}\nRewriteRule ^ https://public.test%1 [R=301,L,NE]", r"\s(/[^\s?]*)"),
        };
        let text = text.replacen("Redirect permanent / https://public.test/", &redirect, 1);
        let text = if template == 4 {
            text.replacen(
                "ServerName public.test\n",
                &format!(
                    "ServerName public.test\n{}",
                    crate::early_redirect_batch_migration::FLAG
                ),
                1,
            )
        } else {
            text
        };
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let sha = r.source_sha256.clone();
        let p=(deployment(&r,s.path(),&[(scopes(&r)[0],"http://public.test")])+"redirect_phase_policy='zubio_early_redirect_v1'\nclient_ip_policy='zubio_remoteip_v1'\n").replace("127.0.0.1:19090",&candidate.to_string()).replacen("frontend_policy","frontend_workers=4\nfrontend_policy",1);
        let p = if template == 0 {
            p
        } else {
            p.replace("zubio_early_redirect_v1", "zubio_early_https_redirect_v1")
                + "redirect_rewrite_policy='zubio_https_redirect_v1'\n"
        };
        let p = if template == 4 {
            p.replace(
                "zubio_early_https_redirect_v1",
                "zubio_early_https_redirect_v2",
            )
        } else {
            p
        };
        let compiled = migration::compile(r, p.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?} {:?}",
            compiled.report.issues, compiled.report.native_diagnostics
        );
        let native = compiled.candidate().ok_or("candidate")?;
        assert!(
            !native.contains("dormant.sock")
                && !native.contains("omit_etag_extensions")
                && !native.contains("url_access")
        );
        let config = s.write("native.toml", native)?;
        let mut source = if with_apache {
            let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
            // The reader control retains a literal Redirect, loading alias.
            if template != 0 {
                cmd.arg("-C").arg(format!(
                    "LoadModule rewrite_module {:?}",
                    modules.join("mod_rewrite.so")
                ));
            }
            for module in [
                "include",
                "mime_magic",
                "userdir",
                "remoteip",
                "setenvif",
                "proxy_fcgi",
            ] {
                cmd.arg("-C").arg(format!(
                    "LoadModule {module}_module {:?}",
                    modules.join(format!("mod_{module}.so"))
                ));
            }
            drop(original);
            let mut process = Process::start(cmd, &s, "early-redirect-apache", &launch)?;
            process.ready(baseline)?;
            Some(process)
        } else {
            drop(original);
            None
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(config);
        drop(target);
        let mut daemon = Process::start(cmd, &s, "early-redirect-native", &launch)?;
        drop(launch);
        daemon.ready(candidate)?;
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            for path in [
                "/plain.txt",
                "/internal/plain.txt",
                "/page.shtml",
                "/index.php",
                "/cgi-tools/run",
                "/folder/",
                "/some%20name?key=value",
            ] {
                let mut locations = Vec::new();
                for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nAuthorization: Bearer inert\r\nX-Forwarded-For: 198.51.100.2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())?;
                    assert!(
                        response.starts_with(if template == 1 {
                            "HTTP/1.1 302 "
                        } else {
                            "HTTP/1.1 301 "
                        }),
                        "{method} {path} native={}",
                        address == candidate
                    );
                    assert_eq!(field(&response, "x-active"), Some("retained"));
                    assert!(field(&response, "x-access-file").is_none());
                    assert!(
                        field(&response, "etag").is_none()
                            && field(&response, "last-modified").is_none()
                    );
                    locations.push(field(&response, "location").ok_or("location")?.to_owned());
                    if address == candidate {
                        assert!(response.ends_with("\r\n\r\n"));
                    }
                }
                assert_eq!(locations[0], format!("https://public.test{path}"));
                if with_apache {
                    if template == 2 && path == "/some%20name?key=value" {
                        // REQUEST_URI is decoded by Apache. NE deliberately
                        // leaves its space literal; the existing native rewrite
                        // contract instead keeps the bounded encoded wire path.
                        assert_eq!(locations[1], "https://public.test/some name?key=value");
                        assert_ne!(locations[0], locations[1]);
                    } else {
                        assert_eq!(locations[0], locations[1]);
                    }
                }
            }
        }
        // Native's accepted frontend contract still blocks protected paths and
        // duplicate credentials before redirect generation or body admission.
        let protected = request_from(
            candidate,
            "127.0.0.1".parse()?,
            b"GET /.env HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
        )?;
        assert!(protected.starts_with("HTTP/1.1 403 "));
        let duplicate=request_from(candidate,"127.0.0.1".parse()?,b"POST /internal/plain.txt HTTP/1.1\r\nHost: public.test\r\nAuthorization: one\r\nAuthorization: two\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
        assert!(duplicate.starts_with("HTTP/1.1 400 ") && !duplicate.contains("100 Continue"));
        if with_apache {
            for (method, path, expected) in [
                ("GET", "/plain.txt", 200),
                ("DELETE", "/plain.txt", 403),
                ("GET", "/internal/plain.txt", 403),
                ("GET", "/page.shtml", 200),
                ("GET", "/local.opaque", 200),
            ] {
                let response=request_from(baseline,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: control.test\r\nX-Forwarded-For: 198.51.100.2\r\nConnection: close\r\n\r\n").as_bytes())?;
                assert_eq!(
                    response.split_whitespace().nth(1),
                    Some(expected.to_string().as_str()),
                    "control {method} {path}"
                );
                assert_eq!(field(&response, "x-access-file"), Some("consumed"));
                if path == "/page.shtml" {
                    assert!(!response.contains("<!--#echo"));
                    assert!(response.contains("/page.shtml"));
                }
                if path == "/local.opaque" {
                    assert_eq!(
                        field(&response, "content-type"),
                        Some("application/x-zubio-magic")
                    );
                }
            }
        }
        if with_apache {
            let response=request_from(baseline,"127.0.0.1".parse()?,b"GET / HTTP/1.1\r\nHost: reader.test\r\nAuthorization: Bearer inert\r\nConnection: close\r\n\r\n")?;
            assert!(response.starts_with("HTTP/1.1 301 "));
            assert_eq!(field(&response, "x-capture"), Some("Bearer inert"));
        }
        assert!(matches!(dormant.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock));
        assert!(daemon.child.try_wait()?.is_none());
        if let Some(p) = &mut source {
            assert!(p.child.try_wait()?.is_none());
        }
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            text
        );
        assert_eq!(inspect(&s, SourceKind::Apache, &text)?.source_sha256, sha);
    }
    Ok(())
}
