#![forbid(unsafe_code)]

use super::*;

fn values<'a>(response: &'a str, key: &str) -> Vec<&'a str> {
    response
        .split_once("\r\n\r\n")
        .map_or(response, |(h, _)| h)
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.trim())
        .collect()
}

#[test]
#[ignore = "requires reviewed Apache/nginx, PHP-FPM and session support; see ADR_PHP_CONVERSION.md"]
fn real_source_php_entries_match_approved_scripts_on_real_fpm() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    let mut paired = 0usize;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        for unix in [false, true] {
            for authorization in [false, true] {
                let scratch = common::Scratch::new()?;
                let root = scratch.path().join("source-public");
                let target_root = scratch.path().join("public");
                let code = include_str!("../fixtures/fpm.php");
                let source_script = scratch.write("source-public/index.php", code)?;
                let target_script = scratch.write("public/index.php", code)?;
                for dir in ["source-public", "public"] {
                    scratch.write(&format!("{dir}/data.txt"), "static route bytes")?;
                }
                let mime =
                    scratch.write("source/mime.types", "text/plain txt\ntext/html html\n")?;
                let mut fpm = RealFpm::start(&scratch, unix)?;
                let endpoint: serde_json::Value = crate::parse_candidate(&fpm.endpoint)?;
                let endpoint = match (kind, unix) {
                    (SourceKind::Apache, false) => format!(
                        "fcgi://{}",
                        endpoint["address"].as_str().ok_or("FPM address missing")?
                    ),
                    (SourceKind::Apache, true) => format!(
                        "unix:{}|fcgi://localhost",
                        endpoint["path"].as_str().ok_or("FPM socket missing")?
                    ),
                    (SourceKind::Nginx, false) => endpoint["address"]
                        .as_str()
                        .ok_or("FPM address missing")?
                        .to_owned(),
                    (SourceKind::Nginx, true) => format!(
                        "unix:{}",
                        endpoint["path"].as_str().ok_or("FPM socket missing")?
                    ),
                };
                let launch = common::process_lock();
                let baseline_port = common::reserve_listener("127.0.0.1:0", &launch)?;
                let baseline = baseline_port.local_addr()?;
                let candidate_port = common::reserve_listener("127.0.0.1:0", &launch)?;
                let candidate = candidate_port.local_addr()?;
                let source = php_source(kind, &root, &mime, &endpoint, authorization, unix, "")?
                    .replace("127.0.0.1:18080", &baseline.to_string());
                let report = inspect(&scratch, kind, &source)?;
                let fingerprint = report.source_sha256.clone();
                let profile = php_deployment(
                    &report,
                    scratch.path(),
                    &target_root,
                    &source_script,
                    &target_script,
                    authorization,
                )
                .replace("127.0.0.1:19090", &candidate.to_string());
                let compiled = migration::compile(report, profile.as_bytes());
                assert!(
                    compiled.report.compatible,
                    "{kind:?} unix={unix} auth={authorization} {compiled:?}"
                );
                let output = scratch.path().join("export");
                compiled.write_output(&output)?;
                let command = source_command(kind, &source, &scratch)?;
                drop(baseline_port);
                let mut original = Process::start(command, &scratch, "source-php", &launch)?;
                original.ready(baseline)?;
                let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
                command
                    .arg("run")
                    .arg("--config")
                    .arg(output.join("zubio.conf"));
                drop(candidate_port);
                let mut native = Process::start(command, &scratch, "native-php", &launch)?;
                drop(launch);
                native.ready(candidate)?;
                let request = |address,
                               method: &str,
                               path: &str,
                               headers: &str,
                               body: &str,
                               chunked: bool|
                 -> Result<String> {
                    let framing = if chunked {
                        "Transfer-Encoding: chunked\r\n".to_owned()
                    } else {
                        format!("Content-Length: {}\r\n", body.len())
                    };
                    let body = if chunked {
                        format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len())
                    } else {
                        body.to_owned()
                    };
                    request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\nProxy: http://hostile.invalid\r\nAuthorization: Bearer fixture-token\r\n{framing}{headers}\r\n{body}").as_bytes())
                };
                for (method, path, body, content_type, chunked) in [
                    (
                        "GET",
                        "/index.php?case=inspect&original=%25",
                        "",
                        "application/octet-stream",
                        false,
                    ),
                    (
                        "GET",
                        "/%69ndex.php?case=inspect&original=%25",
                        "",
                        "application/octet-stream",
                        false,
                    ),
                    (
                        "POST",
                        "/index.php?case=inspect",
                        "name=Jane+Doe&value=%25",
                        "application/x-www-form-urlencoded",
                        false,
                    ),
                    (
                        "POST",
                        "/index.php?case=inspect",
                        "name=Jane+Doe&value=%25",
                        "application/x-www-form-urlencoded",
                        true,
                    ),
                    (
                        "PUT",
                        "/index.php?case=inspect",
                        "opaque upload bytes",
                        "application/octet-stream",
                        false,
                    ),
                ] {
                    let mut responses = Vec::new();
                    for address in [baseline, candidate] {
                        let response = request(
                            address,
                            method,
                            path,
                            &format!("Content-Type: {content_type}\r\n"),
                            body,
                            chunked,
                        )?;
                        assert_eq!(
                            values(&response, "x-php-policy"),
                            ["fixed"],
                            "{kind:?} {unix} {authorization}: {response}"
                        );
                        assert_eq!(values(&response, "set-cookie").len(), 2);
                        let value = json_response(&response)?;
                        assert_eq!(value["method"], method);
                        assert_eq!(value["script"], "/index.php");
                        assert_eq!(value["path_info"], "");
                        assert_eq!(value["remote"], "127.0.0.1");
                        assert_eq!(value["host"], "public.test");
                        assert_eq!(value["raw"], body);
                        assert_eq!(
                            value["authorization"],
                            if authorization {
                                serde_json::json!("Bearer fixture-token")
                            } else {
                                serde_json::Value::Null
                            }
                        );
                        responses.push(value);
                    }
                    for key in [
                        "method",
                        "script",
                        "path_info",
                        "query",
                        "post",
                        "raw",
                        "authorization",
                        "remote",
                        "host",
                    ] {
                        assert_eq!(
                            responses[0][key], responses[1][key],
                            "{kind:?} {unix} {authorization} {key}"
                        );
                    }
                    assert_eq!(responses[1]["https"], "off");
                    assert!(responses[0]["https"].is_null());
                    assert_eq!(responses[1]["http_proxy"], serde_json::Value::Null);
                    assert_eq!(responses[0]["http_proxy"], serde_json::Value::Null);
                    paired += 1;
                }
                for (side, address, script, docroot) in [
                    ("source", baseline, &source_script, &root),
                    ("native", candidate, &target_script, &target_root),
                ] {
                    let mut client = std::net::TcpStream::connect(address)?;
                    let port = client.local_addr()?.port();
                    client.set_read_timeout(Some(Duration::from_secs(5)))?;
                    client.set_write_timeout(Some(Duration::from_secs(5)))?;
                    client.write_all(b"GET /index.php?case=metadata HTTP/1.1\r\nHost: alias.test\r\nProxy: http://hostile.invalid\r\nAuthorization: Bearer fixture-token\r\nX-Forwarded-For: 10.0.0.9\r\nRemote-Port: 9999\r\nConnection: close\r\n\r\n")?;
                    let mut response = String::new();
                    client.read_to_string(&mut response)?;
                    let metadata = json_response(&response)?;
                    assert_eq!(
                        metadata["SCRIPT_FILENAME"],
                        script.to_string_lossy().as_ref(),
                        "{kind:?} {side}: {metadata}"
                    );
                    assert_eq!(
                        metadata["DOCUMENT_ROOT"],
                        docroot.to_string_lossy().as_ref()
                    );
                    assert_eq!(metadata["SCRIPT_NAME"], "/index.php");
                    assert_eq!(metadata["REMOTE_ADDR"], "127.0.0.1");
                    assert_eq!(
                        metadata["REMOTE_PORT"],
                        port.to_string(),
                        "{kind:?} {side}: {metadata}"
                    );
                    assert_eq!(metadata["SERVER_ADDR"], "127.0.0.1");
                    assert_eq!(metadata["SERVER_NAME"], "public.test");
                    assert_eq!(
                        metadata["SERVER_PORT"],
                        if side == "native" || kind == SourceKind::Apache {
                            "80".to_owned()
                        } else {
                            baseline.port().to_string()
                        }
                    );
                    assert_eq!(
                        metadata["HTTP_HOST"],
                        if side == "native" {
                            "public.test"
                        } else {
                            "alias.test"
                        }
                    );
                    assert_eq!(metadata["SERVER_PROTOCOL"], "HTTP/1.1");
                    assert_eq!(
                        metadata["DOCUMENT_URI"],
                        if side == "source" && kind == SourceKind::Apache {
                            serde_json::Value::Null
                        } else {
                            serde_json::json!("/index.php")
                        }
                    );
                }
                paired += 1;
                for address in [baseline, candidate] {
                    let response =
                        request(address, "GET", "/index.php?case=session", "", "", false)?;
                    assert_eq!(json_response(&response)?["visits"], 1);
                    let cookie = values(&response, "set-cookie")
                        .into_iter()
                        .find(|v| v.starts_with("PHPSESSID="))
                        .and_then(|v| v.split(';').next())
                        .ok_or("session cookie missing")?;
                    assert_eq!(
                        json_response(&request(
                            address,
                            "GET",
                            "/index.php?case=session",
                            &format!("Cookie: {cookie}\r\n"),
                            "",
                            false
                        )?)?["visits"],
                        2
                    );
                    let response =
                        request(address, "GET", "/index.php?case=redirect", "", "", false)?;
                    assert!(response.starts_with("HTTP/1.1 303 "));
                    assert_eq!(values(&response, "location"), ["/index.php?case=inspect"]);
                    let response =
                        request(address, "HEAD", "/index.php?case=inspect", "", "", false)?;
                    assert!(response.starts_with("HTTP/1.1 200 "));
                    assert!(response.ends_with("\r\n\r\n"));
                }
                paired += 4;
                let file = "migration upload bytes\n".repeat(2000);
                let multipart = format!(
                    "--migration_fixture_27\r\nContent-Disposition: form-data; name=\"document\"; filename=\"fixture.txt\"\r\nContent-Type: text/plain\r\n\r\n{file}\r\n--migration_fixture_27--\r\n"
                );
                for address in [baseline, candidate] {
                    let response = request(
                        address,
                        "POST",
                        "/index.php?case=upload",
                        "Content-Type: multipart/form-data; boundary=migration_fixture_27\r\n",
                        &multipart,
                        true,
                    )?;
                    let upload = json_response(&response)?;
                    assert_eq!(
                        upload["error"], 0,
                        "kind={kind:?} unix={unix} auth={authorization} address={address} upload={upload}"
                    );
                    assert_eq!(upload["uploaded"], true);
                    assert_eq!(upload["size"], file.len());
                    use sha2::Digest;
                    assert_eq!(
                        upload["sha256"],
                        sha2::Sha256::digest(file.as_bytes())
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    );
                    assert!(
                        request(address, "GET", "/data.txt", "", "", false)?
                            .ends_with("static route bytes")
                    );
                }
                paired += 2;
                assert_eq!(fs::read_dir(scratch.path().join("uploads"))?.count(), 0);
                for path in ["/other.php", "/index.php/path", "/.env"] {
                    let response = request(candidate, "GET", path, "", "", false)?;
                    assert!(
                        response.starts_with("HTTP/1.1 403 ")
                            || response.starts_with("HTTP/1.1 404 ")
                    );
                    assert!(!response.contains("<?php"));
                }
                fs::remove_file(&target_script)?;
                assert!(
                    request(candidate, "GET", "/index.php", "", "", false)?
                        .starts_with("HTTP/1.1 404 ")
                );
                fs::write(&target_script, code)?;
                fpm.stop()?;
                let original = request(baseline, "GET", "/index.php", "", "", false)?;
                let generated = request(candidate, "GET", "/index.php", "", "", false)?;
                assert!(
                    original.starts_with(if kind == SourceKind::Apache {
                        "HTTP/1.1 503 "
                    } else {
                        "HTTP/1.1 502 "
                    }),
                    "{original}"
                );
                assert!(generated.starts_with("HTTP/1.1 502 "), "{generated}");
                assert!(!generated.contains("<?php"));
                paired += 1;
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    let status = zubioctl::control(&output.join("zubio.conf"), false)?;
                    if status["active_requests"] == 0
                        && status["upstream_connections"] == 0
                        && status["spool_uploads_active"] == 0
                        && status["blocking_tasks_active"] == 0
                    {
                        break;
                    }
                    assert!(Instant::now() < deadline, "PHP resources retained");
                    thread::sleep(Duration::from_millis(10));
                }
                assert_eq!(fs::read_to_string(&source_script)?, code);
                assert_eq!(
                    fs::read_to_string(scratch.path().join("source/server.conf"))?,
                    source
                );
                assert_eq!(inspect(&scratch, kind, &source)?.source_sha256, fingerprint);
            }
        }
    }
    assert_eq!(paired, 104);
    Ok(())
}
