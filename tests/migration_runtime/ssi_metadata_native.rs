use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_disabled_ssi_omits_only_matching_final_etags_and_preserves_streams() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache include/mime/proxy modules; unprivileged private networking"]
fn real_apache_disabled_ssi_matches_native_validators_conditions_and_filename_rules() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn fields<'a>(response: &'a str, name: &str) -> Vec<&'a str> {
    response
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .collect()
}

fn compare(with_apache: bool) -> Result {
    for unix in [false, true] {
        for global in [false, true] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(&s, unix)?;
            let launch = common::process_lock();
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let mime = s.write("source/types", "text/plain txt\n")?;
            let filter = crate::ssi_metadata_migration::FILTER;
            let text = format!(
                "TypesConfig {mime:?}\n{}{}<VirtualHost {baseline}>\nServerName etag-control.test\nAddOutputFilter INCLUDES .shtml\n<Location />\nSSIEtag On\n</Location>\nProxyPass / {url} disablereuse=on\n</VirtualHost>\n<VirtualHost {baseline}>\nServerName execution-control.test\nAddOutputFilter INCLUDES .shtml\nOptions Includes\nProxyPass / {url} disablereuse=on\n</VirtualHost>\n",
                if global { filter } else { "" },
                apache(if global { "" } else { filter })
                    .replace("127.0.0.1:18080", &baseline.to_string())
                    .replace("http://127.0.0.1:5880/", &backend.apache),
                url = backend.apache
            );
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let fingerprint = source.source_sha256.clone();
            let profile = (deployment(&source, s.path(), &[(scopes(&source)[0], "http://public.test")])
                + "proxy_mime_policy='zubio_proxy_mime_v1'\nssi_metadata_policy='zubio_disabled_ssi_metadata_v1'\n")
                .replace("127.0.0.1:19090", &candidate.to_string())
                .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
            let compiled = migration::compile(source, profile.as_bytes());
            assert!(
                compiled.report.candidate_ready,
                "{:?} {:?}",
                compiled.report.issues, compiled.report.native_diagnostics
            );
            let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
            let mut source_process = if with_apache {
                let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
                cmd.arg("-C").arg(format!(
                    "LoadModule include_module {:?}",
                    required("ZUBIO_TEST_APACHE_MODULES")?.join("mod_include.so")
                ));
                drop(original);
                let mut p = Process::start(cmd, &s, "ssi-apache", &launch)?;
                p.ready(baseline)?;
                Some(p)
            } else {
                drop(original);
                None
            };
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
            cmd.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(cmd, &s, "ssi-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            let paths = [
                ("/representation/page.shtml", true),
                ("/representation/page.SHTML", true),
                ("/representation/page.shtml.txt", true),
                ("/representation/page..shtml", true),
                ("/representation/page%2eshtml", true),
                ("/representation/page.%73html", true),
                ("/representation/page.shtml?noise=.txt", true),
                ("/representation/page.txt?noise=.shtml", false),
                ("/representation/parent.shtml/page.txt", false),
                ("/representation/page.shtml/extra", false),
                ("/representation/page.shtml/", false),
                ("/representation/page.shtml;other", false),
                ("/representation/page%252eshtml", false),
                ("/representation/empty.shtml", true),
                ("/representation/error.shtml", true),
            ];
            let mut requests = 0;
            for (path, omit) in paths {
                for (method, condition, status) in [
                    (
                        "GET",
                        "",
                        if path.contains("/empty.") {
                            204
                        } else if path.contains("/error.") {
                            500
                        } else {
                            200
                        },
                    ),
                    (
                        "HEAD",
                        "",
                        if path.contains("/empty.") {
                            204
                        } else if path.contains("/error.") {
                            500
                        } else {
                            200
                        },
                    ),
                    ("GET", "If-None-Match: \"representation-proof\"\r\n", 304),
                    ("GET", "If-Match: \"wrong\"\r\n", 412),
                    ("GET", "Range: bytes=0-9\r\n", 206),
                ] {
                    let request = format!(
                        "{method} {path} HTTP/1.1\r\nHost: public.test\r\nX-SSI-Probe: 1\r\n{condition}Connection: close\r\n\r\n"
                    );
                    let mut observed = Vec::new();
                    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline))
                    {
                        let response =
                            request_from(address, "127.0.0.1".parse()?, request.as_bytes())?;
                        requests += 1;
                        assert_eq!(
                            response.split_whitespace().nth(1),
                            Some(status.to_string().as_str()),
                            "{method} {path} native={}",
                            address == candidate
                        );
                        assert_eq!(
                            fields(&response, "etag"),
                            if omit {
                                vec![]
                            } else {
                                vec!["\"representation-proof\""]
                            },
                            "{method} {path} {status} native={}",
                            address == candidate
                        );
                        assert_eq!(
                            fields(&response, "last-modified"),
                            ["Wed, 21 Oct 2015 07:28:00 GMT"]
                        );
                        assert_eq!(
                            fields(&response, "set-cookie"),
                            ["one=1; HttpOnly", "two=2; Secure"]
                        );
                        let body = response.split_once("\r\n\r\n").ok_or("head")?.1;
                        assert_eq!(
                            body,
                            if method == "HEAD" || matches!(status, 204 | 304) {
                                ""
                            } else if status == 206 {
                                &proxy_representation_native::BODY[..10]
                            } else {
                                proxy_representation_native::BODY
                            }
                        );
                        if matches!(status, 204 | 304) && (address == baseline || status == 204) {
                            assert!(fields(&response, "content-length").is_empty());
                        }
                        // Apache strips 304 length metadata at its protocol
                        // filter; native retains the permitted upstream length.
                        observed.push((
                            fields(&response, "last-modified")
                                .into_iter()
                                .map(str::to_owned)
                                .collect::<Vec<_>>(),
                            fields(&response, "cache-control")
                                .into_iter()
                                .map(str::to_owned)
                                .collect::<Vec<_>>(),
                            fields(&response, "content-range")
                                .into_iter()
                                .map(str::to_owned)
                                .collect::<Vec<_>>(),
                            body.to_owned(),
                        ));
                    }
                    if with_apache {
                        assert_eq!(observed[0], observed[1]);
                    }
                }
            }
            if with_apache {
                for (host, etag, raw) in [
                    ("etag-control.test", true, true),
                    ("execution-control.test", false, false),
                ] {
                    let response=request_from(baseline,"127.0.0.1".parse()?,format!("GET /representation/page.shtml HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())?;
                    requests += 1;
                    assert_eq!(!fields(&response, "etag").is_empty(), etag);
                    assert_eq!(response.contains("<!--#echo"), raw);
                }
            }
            assert_eq!(backend.accepted.load(Ordering::SeqCst), requests);
            assert!(native.child.try_wait()?.is_none());
            if let Some(p) = &mut source_process {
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
    }
    Ok(())
}
