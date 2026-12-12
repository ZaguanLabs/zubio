use super::*;
use crate::acme_http01_migration::{PREFIX, profile, source};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_acme_http01_serves_external_tokens_with_no_script_or_redirect_bypass() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("acme-http01");
    fs::create_dir(&root)?;
    let token = "token_abcdefghijklmnopqrstuvwxyz-0123456789";
    let body = "token.external-account-thumbprint";
    s.write(&format!("acme-http01/{token}"), body)?;
    s.write("acme-http01/private.php", "private PHP sentinel")?;
    s.write("acme-http01/.env", "private secret sentinel")?;
    s.write("outside-secret", "outside sentinel")?;
    std::os::unix::fs::symlink(s.path().join("outside-secret"), root.join("link"))?;
    let launch = common::process_lock();
    let bound = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = bound.local_addr()?;
    let r = inspect(&s, SourceKind::Apache, &source(""))?;
    let p = profile(&r, &s).replace("127.0.0.1:19090", &address.to_string());
    let c = migration::compile(r, p.as_bytes());
    assert!(
        c.report.candidate_ready,
        "{:?} {:?}",
        c.report.issues, c.report.native_diagnostics
    );
    let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(&config);
    drop(bound);
    let mut daemon = Process::start(cmd, &s, "acme-http01-native", &launch)?;
    drop(launch);
    daemon.ready(address)?;
    for method in ["GET", "HEAD"] {
        let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {PREFIX}{token} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes())?;
        assert!(
            response.starts_with("HTTP/1.1 200 ")
                && response
                    .to_ascii_lowercase()
                    .contains("cache-control: no-store\r\n")
                && response
                    .to_ascii_lowercase()
                    .contains("x-content-type-options: nosniff\r\n")
        );
        assert_eq!(
            response.split_once("\r\n\r\n").ok_or("response")?.1,
            if method == "GET" { body } else { "" }
        );
        assert!(!response.to_ascii_lowercase().contains("location:"));
    }
    for path in [
        "private.php",
        ".env",
        "link",
        "%2e%2e/outside-secret",
        "%00",
    ] {
        let response = request_from(
            address,
            "127.0.0.1".parse()?,
            format!(
                "GET {PREFIX}{path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )?;
        assert!(
            matches!(response.split_whitespace().nth(1), Some("400" | "403"))
                && response.ends_with("\r\n\r\n")
        );
    }
    let response=request_from(address,"127.0.0.1".parse()?,format!("POST {PREFIX}{token} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").as_bytes())?;
    assert!(response.starts_with("HTTP/1.1 405 ") && !response.contains("100 Continue"));
    let response = request_from(
        address,
        "127.0.0.1".parse()?,
        b"GET /application?key=value HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        response.starts_with("HTTP/1.1 301 ")
            && response.contains("https://public.test/application?key=value")
    );
    fs::remove_file(root.join(token))?;
    let response = request_from(
        address,
        "127.0.0.1".parse()?,
        format!("GET {PREFIX}{token} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )?;
    assert!(response.starts_with("HTTP/1.1 404 "));
    assert!(daemon.child.try_wait()?.is_none());
    Ok(())
}
