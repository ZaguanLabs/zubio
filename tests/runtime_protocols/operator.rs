use super::*;

#[test]
fn offline_route_decisions_agree_with_served_cases_and_diff_never_reloads() -> Result {
    let server = Server::new(false, "")?;
    for (method, target, expected) in [
        ("GET", "/data.txt?token=redact-this", 200),
        ("GET", "/denied", 403),
        ("GET", "/.env", 403),
        ("POST", "/data.txt", 405),
        ("TRACE", "/", 405),
    ] {
        let output = Command::new(common::tool_binary("zubioctl"))
            .args(["explain", "--config"])
            .arg(&server.config)
            .args([
                "--listener",
                "test",
                "--host",
                "one.test",
                "--peer",
                "127.0.0.1",
                "--method",
                method,
                "--target",
                target,
            ])
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!std::str::from_utf8(&output.stdout)?.contains("redact-this"));
        let plan: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        status(&server.request(method, target, "")?, expected);
        if expected == 200 {
            assert_eq!(plan["handler"], "static");
            assert!(plan["local_status"].is_null());
            assert_eq!(
                plan["file_candidate"],
                server
                    .scratch
                    .path()
                    .join("public/data.txt")
                    .to_string_lossy()
                    .as_ref()
            );
        } else {
            assert_eq!(plan["local_status"], expected);
        }
    }
    let candidate = server.scratch.write(
        "new.conf",
        &server
            .text
            .replace("header_timeout_seconds 1", "header_timeout_seconds 3")
            .replace("        deny", "        status 204"),
    )?;
    let cases = server.scratch.write("requests.json", r#"[
        {"listener":"test","host":"alias.test","target":"/denied?token=redact-this","peer":"127.0.0.1"},
        {"listener":"test","host":"one.test","target":"/data.txt","peer":"127.0.0.1"}
    ]"#)?;
    let run = |candidate: &PathBuf| {
        Command::new(common::tool_binary("zubioctl"))
            .args(["diff", "--config"])
            .arg(&server.config)
            .arg("--candidate")
            .arg(candidate)
            .arg("--cases")
            .arg(&cases)
            .output()
    };
    assert!(run(&server.config)?.status.success());
    let output = run(&candidate)?;
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert!(!report.to_string().contains("redact-this"));
    assert_eq!(report["restart_required"], serde_json::json!(["limits"]));
    assert_eq!(report["changes"].as_array().ok_or("changes")?.len(), 1);
    assert_eq!(report["changes"][0]["flags"][0], "previously blocked");
    assert_eq!(report["changes"][0]["after"]["local_status"], 204);
    status(&server.request("GET", "/denied", "")?, 403);
    fs::write(&cases, r#"[{"credentials":"redact-this"}]"#)?;
    let invalid = run(&candidate)?;
    assert!(!invalid.status.success());
    assert!(!std::str::from_utf8(&invalid.stderr)?.contains("redact-this"));
    Ok(())
}

#[test]
fn verify_http2_requires_tls_and_negotiated_h2_and_reads_full_bodies() -> Result {
    let server = Server::new(true, "")?;
    let large = vec![b'x'; 196608];
    fs::write(server.scratch.path().join("public/large.txt"), large)?;
    let cases = server.scratch.write(
        "verify.toml",
        r#"schema_version = 1
[[cases]]
id = "large"
authority = "one.test"
method = "GET"
path = "/large.txt"
expected_status = 200
[[cases]]
id = "head"
authority = "alias.test"
path = "/data.txt"
method = "HEAD"
expected_status = 200
[[cases]]
id = "guard"
authority = "one.test"
method = "GET"
path = "/denied"
expected_status = 403
"#,
    )?;
    let run = |scheme: &str| {
        let url = format!("{scheme}://{}", server.address);
        Command::new(common::tool_binary("zubio-verify"))
            .args([
                "--http2",
                "--baseline",
                &url,
                "--candidate",
                &url,
                "--ca-file",
            ])
            .arg(server.scratch.path().join("tls.pem"))
            .arg("--cases")
            .arg(&cases)
            .output()
    };
    let plain = run("http")?;
    assert_eq!(plain.status.code(), Some(1));
    assert!(std::str::from_utf8(&plain.stdout)?.contains("E_VERIFY_HTTP2_TLS"));
    let output = run("https")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["protocol"], "HTTP/2");
    assert_eq!(report["cases"][0]["candidate"]["body_bytes"], 196608);
    assert_eq!(report["cases"][1]["baseline"]["body_bytes"], 0);
    fs::write(
        &server.config,
        server
            .text
            .replace("tls {", "tls {\n        http_protocols http1"),
    )?;
    assert!(server.reload()?);
    let refused = run("https")?;
    assert_eq!(refused.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout)?;
    assert!(matches!(
        report["cases"][0]["baseline_error"].as_str(),
        Some("E_VERIFY_TLS" | "E_VERIFY_ALPN")
    ));
    Ok(())
}
