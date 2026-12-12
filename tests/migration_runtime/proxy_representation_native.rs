use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

// The reviewed legacy magic matcher copies a 64-byte value before comparing
// its prefix. A shorter fixture never reaches that positive match.
pub(super) const BODY: &str = concat!(
    "ZUBIOMAGIC<!--#echo var=\"DOCUMENT_URI\" -->end\n",
    "0123456789012345678901234567890123456789012345678901234567890123456789\n"
);

#[test]
fn compiled_root_proxy_preserves_unfiltered_payloads_and_metadata() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache MIME magic/include/proxy modules; unprivileged private networking"]
fn real_apache_root_proxy_magic_inactivity_and_ssi_metadata_counterexample() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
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

fn compare(with_apache: bool) -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(&s, unix)?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let root = s.path().join("public");
        s.write("public/local.opaque", BODY)?;
        let mime = s.write("source/types", "text/plain txt\n")?;
        let magic = s.write(
            "source/magic",
            "0 string ZUBIOMAGIC application/x-zubio-magic\n",
        )?;
        let text = format!(
            "TypesConfig {mime:?}\nMIMEMagicFile {magic:?}\nDocumentRoot {root:?}\n<Directory {root:?}>\nOptions Includes\nAllowOverride None\nRequire all granted\n</Directory>\n{}<VirtualHost {baseline}>\nServerName local.test\n</VirtualHost>\n<VirtualHost {baseline}>\nServerName active.test\nAddOutputFilter INCLUDES .shtml\nOptions Includes\nProxyPass / {backend_url}/ disablereuse=on\n</VirtualHost>\n<VirtualHost {baseline}>\nServerName disabled.test\nAddOutputFilter INCLUDES .shtml\nProxyPass / {backend_url}/ disablereuse=on\n</VirtualHost>\n",
            apache("")
                .replace("127.0.0.1:18080", &baseline.to_string())
                .replace("http://127.0.0.1:5880/", &backend.apache),
            backend_url = backend.apache.trim_end_matches('/')
        );
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let fingerprint = source.source_sha256.clone();
        let profile = (deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "proxy_mime_policy='zubio_proxy_mime_v1'\n")
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
        let c = migration::compile(source, profile.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert_eq!(c.report.rules.iter().filter(|r|r.inactive_reason==Some(crate::proxy_representation_migration::REASON)).count(),1);
        let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
        let mut apache_process = None;
        if with_apache {
            let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
            for module in ["include", "mime_magic"] {
                cmd.arg("-C").arg(format!(
                    "LoadModule {module}_module {:?}",
                    modules.join(format!("mod_{module}.so"))
                ));
            }
            drop(original);
            let mut p = Process::start(cmd, &s, "representation-apache", &launch)?;
            p.ready(baseline)?;
            apache_process = Some(p);
        } else {
            drop(original);
        }
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(cmd, &s, "representation-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        let paths = [
            "/representation/typed.shtml",
            "/representation/untyped.opaque",
            "/representation/encoded%2eshtml",
            "/representation/typed.shtml?noise=.other",
            "/representation/file.shtml.txt",
            "/representation/no-suffix",
            "/representation/notmodified.shtml",
            "/representation/empty.shtml",
        ];
        for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
            for method in ["GET", "HEAD"] {
                for path in paths {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes())?;
                    let expected = if path.ends_with("/notmodified.shtml") {
                        304
                    } else if path.ends_with("/empty.shtml") {
                        204
                    } else {
                        200
                    };
                    assert_eq!(
                        response
                            .split_whitespace()
                            .nth(1)
                            .ok_or("status")?
                            .parse::<u16>()?,
                        expected
                    );
                    let body = response.split_once("\r\n\r\n").ok_or("head")?.1;
                    assert_eq!(
                        body,
                        if method == "HEAD" || expected != 200 {
                            ""
                        } else {
                            BODY
                        },
                        "native={} {method} {path}",
                        address == candidate
                    );
                    assert_eq!(field(&response, "etag"), Some("\"representation-proof\""));
                    assert_eq!(
                        field(&response, "last-modified"),
                        Some("Wed, 21 Oct 2015 07:28:00 GMT")
                    );
                    assert_eq!(
                        field(&response, "content-type"),
                        if path.contains("untyped") {
                            None
                        } else {
                            Some("text/html")
                        }
                    );
                    assert_ne!(
                        field(&response, "content-type"),
                        Some("application/x-zubio-magic")
                    );
                    // Native keeps permitted 304 length metadata; Apache's
                    // protocol filter strips it independently of MIME magic.
                    if expected != 204 && (expected != 304 || address == candidate) {
                        assert_eq!(
                            field(&response, "content-length"),
                            Some(BODY.len().to_string().as_str())
                        );
                    } else {
                        assert_eq!(field(&response, "content-length"), None);
                    }
                }
            }
        }
        if with_apache {
            // The same loaded modules, filter and magic database must become
            // active under applicable SSI permission / a real local file.
            let active=request_from(baseline,"127.0.0.1".parse()?,b"GET /representation/typed.shtml HTTP/1.1\r\nHost: active.test\r\nConnection: close\r\n\r\n")?;
            assert!(active.starts_with("HTTP/1.1 200 "));
            assert!(!active.contains("<!--#echo"));
            assert!(active.contains("/representation/typed.shtml"));
            assert_eq!(field(&active, "etag"), None);
            let disabled=request_from(baseline,"127.0.0.1".parse()?,b"GET /representation/typed.shtml HTTP/1.1\r\nHost: disabled.test\r\nConnection: close\r\n\r\n")?;
            assert!(disabled.starts_with("HTTP/1.1 200 "));
            assert_eq!(disabled.split_once("\r\n\r\n").ok_or("head")?.1, BODY);
            assert_eq!(
                field(&disabled, "etag"),
                None,
                "even disabled SSI filtering changes metadata"
            );
            let local = request_from(
                baseline,
                "127.0.0.1".parse()?,
                b"GET /local.opaque HTTP/1.1\r\nHost: local.test\r\nConnection: close\r\n\r\n",
            )?;
            assert!(local.starts_with("HTTP/1.1 200 "));
            assert_eq!(
                field(&local, "content-type"),
                Some("application/x-zubio-magic"),
                "owned magic control: {}",
                fs::read_to_string(s.path().join("apache.error"))?
            );
            assert!(local.contains(BODY));
        }
        assert_eq!(
            backend.accepted.load(Ordering::SeqCst),
            if with_apache { 34 } else { 16 }
        );
        assert!(native.child.try_wait()?.is_none());
        if let Some(p) = &mut apache_process {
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
