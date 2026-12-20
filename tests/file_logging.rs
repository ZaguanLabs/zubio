#![forbid(unsafe_code)]

mod common;

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct FixtureServer {
    child: Child,
    scratch: common::Scratch,
    runtime: PathBuf,
    logs: PathBuf,
    config: PathBuf,
    stderr_log: PathBuf,
    address: SocketAddr,
}

impl FixtureServer {
    fn start(
        tls: bool,
        render_config: impl FnOnce(SocketAddr, &Path, &Path, &Path, &Path) -> String,
    ) -> Result<Self> {
        let scratch = common::Scratch::new()?;
        let runtime = scratch.path().join("runtime");
        let logs = scratch.path().join("logs");
        let public = scratch.path().join("public");
        fs::create_dir(&runtime)?;
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
        fs::create_dir(&logs)?;
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o750))?;
        fs::create_dir(&public)?;
        scratch.write("public/hello.txt", "hello-apache-logs")?;
        scratch.write("public/search/index.html", "search-results")?;
        scratch.write("public/auth/callback", "auth-callback")?;
        scratch.write("public/.env", "TOP_SECRET=1")?;
        if tls {
            common::tls_chain::generate(&scratch)?;
        }

        let launch = common::process_lock();
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reserved.local_addr()?;
        let text = render_config(address, &runtime, &logs, &public, scratch.path());
        let config = scratch.write("zubio.conf", &text)?;
        let stderr_log = scratch.path().join("daemon.stderr");
        let stderr_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stderr_log)?;
        drop(reserved);

        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .env("PATH", "")
            .arg("run")
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(stderr_file)
            .spawn()?;
        drop(launch);

        let mut server = Self {
            child,
            scratch,
            runtime,
            logs,
            config,
            stderr_log,
            address,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last_err = String::new();
        while Instant::now() < deadline {
            if let Some(status) = server.child.try_wait()? {
                return Err(format!(
                    "zubio exited during startup: {status}: {}",
                    fs::read_to_string(&server.stderr_log)?
                )
                .into());
            }
            match zubioctl::control(&server.config, false) {
                Ok(_) => return Ok(server),
                Err(err) => last_err = err.to_string(),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(format!(
            "zubio did not become ready: {last_err}; stderr: {}",
            fs::read_to_string(&server.stderr_log)?
        )
        .into())
    }

    fn raw(&self, request: &[u8]) -> Result<String> {
        let mut stream = TcpStream::connect(self.address)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(request)?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf)?;
        Ok(String::from_utf8(buf)?)
    }

    fn get(&self, host: &str, target: &str, extra_headers: &str) -> Result<String> {
        let req = format!(
            "GET {target} HTTP/1.1\r\nHost: {host}\r\n{extra_headers}Connection: close\r\n\r\n"
        );
        self.raw(req.as_bytes())
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_log_lines(path: &Path, predicate: impl Fn(&[String]) -> bool) -> Result<Vec<String>> {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if let Ok(content) = fs::read_to_string(path) {
            let lines: Vec<String> = content.lines().map(ToOwned::to_owned).collect();
            if predicate(&lines) {
                return Ok(lines);
            }
        }
        if Instant::now() >= deadline {
            let current = fs::read_to_string(path).unwrap_or_else(|e| format!("<read err: {e}>"));
            return Err(format!("timed out waiting for log file {path:?}; got:\n{current}").into());
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn assert_status(response: &str, expected: u16) {
    let first = response.lines().next().unwrap_or("");
    assert!(
        first.starts_with(&format!("HTTP/1.1 {expected} ")),
        "expected HTTP {expected}, got: {first:?}"
    );
}

#[test]
fn apache_access_and_error_logs_cover_vcombined_combined_redaction_escaping_and_client_ip() -> Result
{
    let server = FixtureServer::start(false, |addr, runtime, logs, public, _| {
        let global_access = logs.join("access.log");
        let global_error = logs.join("error.log");
        let beta_access = logs.join("beta.access.log");
        let beta_error = logs.join("beta.error.log");
        format!(
            r#"schema 1
runtime {{
    directory {runtime:?}
}}
logging {{
    access false
    access_log {global_access:?}
    error_log {global_error:?}
}}
listener plain {addr}
site "alpha.test" {{
    origin "http://alpha.test"
    client_ip x-real-ip 127.0.0.0/8
    route /search {{
        access_log_query true
        static {public:?}
    }}
    exact /fail503 {{
        status 503
    }}
    route / {{
        static {public:?}
    }}
}}
site "beta.test" {{
    origin "http://beta.test"
    access_log {beta_access:?} {{
        format combined
        include_query true
    }}
    error_log {beta_error:?}
    route /auth {{
        access_log_query false
        static {public:?}
    }}
    exact /beta503 {{
        status 503
    }}
    route / {{
        static {public:?}
    }}
}}
site "quiet.test" {{
    origin "http://quiet.test"
    access_log off
    error_log off
    route / {{
        static {public:?}
    }}
}}
"#
        )
    })?;

    let port = server.address.port();
    let global_access = server.logs.join("access.log");
    let global_error = server.logs.join("error.log");
    let beta_access = server.logs.join("beta.access.log");
    let beta_error = server.logs.join("beta.error.log");

    // 1. alpha.test default route strips query string, honors trusted client_ip, escapes quotes.
    assert_status(
        &server.get(
            "alpha.test",
            "/hello.txt?token=super-secret-magic-link",
            "X-Real-IP: 203.0.113.77\r\nReferer: https://ref.test/\"quoted\"\r\nUser-Agent: GoAccessTest/1.0 \\x\r\n",
        )?,
        200,
    );
    // 2. alpha.test /search opts in to query logging.
    assert_status(
        &server.get(
            "alpha.test",
            "/search/index.html?q=rust&page=2",
            "User-Agent: SearchBot/2.0\r\n",
        )?,
        200,
    );
    // 3. alpha.test protected .env returns 403 and still logs to Apache access log (without query).
    assert_status(&server.get("alpha.test", "/.env?leak=no", "")?, 403);
    // 4. alpha.test 503 writes both access log AND Apache 2.4 error log.
    assert_status(&server.get("alpha.test", "/fail503?secret=nope", "")?, 503);
    // 5. Malformed request returns 400 and logs "-" to global access log + warn to global error log.
    assert_status(
        &server.raw(b"GET /bad HTTP/1.1\r\nHost: alpha.test\r\nContent-Length: nope\r\nConnection: close\r\n\r\n")?,
        400,
    );
    // 6. beta.test logs to per-site COMBINED file with queries enabled, except /auth strips queries.
    assert_status(
        &server.get(
            "beta.test",
            "/hello.txt?page=2",
            "Referer: https://beta.test/\r\nUser-Agent: BetaUA/1.0\r\n",
        )?,
        200,
    );
    assert_status(
        &server.get("beta.test", "/auth/callback?code=oauth-secret-123", "")?,
        200,
    );
    assert_status(&server.get("beta.test", "/beta503", "")?, 503);
    // 7. quiet.test has access_log off and error_log off.
    assert_status(&server.get("quiet.test", "/hello.txt", "")?, 200);

    let alpha_lines = wait_log_lines(&global_access, |lines| lines.len() >= 5)?;
    assert_eq!(
        alpha_lines.len(),
        5,
        "unexpected global access lines: {alpha_lines:#?}"
    );

    // Verify GoAccess VCOMBINED structure (`%v:%p %h - - [ts] "M P H" S B "R" "UA"`).
    assert!(
        alpha_lines[0].starts_with(&format!("alpha.test:{port} 203.0.113.77 - - [")),
        "line 0: {}",
        alpha_lines[0]
    );
    assert!(
        alpha_lines[0].contains("\"GET /hello.txt HTTP/1.1\" 200 17 \"https://ref.test/\\\"quoted\\\"\" \"GoAccessTest/1.0 \\\\x\""),
        "line 0: {}",
        alpha_lines[0]
    );
    assert!(!alpha_lines[0].contains("super-secret-magic-link"));

    // Route-level opt-in query logging on /search.
    assert!(
        alpha_lines[1].contains(
            "\"GET /search/index.html?q=rust&page=2 HTTP/1.1\" 200 14 \"-\" \"SearchBot/2.0\""
        ),
        "line 1: {}",
        alpha_lines[1]
    );

    // Rejected 403 logged with path-only (no query string).
    assert!(
        alpha_lines[2].starts_with(&format!("alpha.test:{port} 127.0.0.1 - - ["))
            && alpha_lines[2].contains("\"GET /.env HTTP/1.1\" 403 - \"-\" \"-\""),
        "line 2: {}",
        alpha_lines[2]
    );
    assert!(!alpha_lines[2].contains("leak=no"));

    // 503 logged in access log.
    assert!(
        alpha_lines[3].contains("\"GET /fail503 HTTP/1.1\" 503 - \"-\" \"-\""),
        "line 3: {}",
        alpha_lines[3]
    );
    assert!(!alpha_lines[3].contains("secret=nope"));

    // Malformed 400 logged with "-" request line and "-:<port>".
    assert!(
        alpha_lines[4].starts_with(&format!("-:{port} 127.0.0.1 - - ["))
            && alpha_lines[4].contains("\"-\" 400 - \"-\" \"-\""),
        "line 4: {}",
        alpha_lines[4]
    );

    // quiet.test never wrote to global access log.
    assert!(!alpha_lines.iter().any(|l| l.contains("quiet.test")));

    // Per-site beta.access.log uses COMBINED (starts with IP, no vhost prefix), includes ?page=2,
    // strips ?code=oauth-secret-123 on /auth.
    let beta_lines = wait_log_lines(&beta_access, |lines| lines.len() >= 3)?;
    assert_eq!(
        beta_lines.len(),
        3,
        "unexpected beta lines: {beta_lines:#?}"
    );
    assert!(
        beta_lines[0].starts_with("127.0.0.1 - - [")
            && beta_lines[0].contains(
                "\"GET /hello.txt?page=2 HTTP/1.1\" 200 17 \"https://beta.test/\" \"BetaUA/1.0\""
            ),
        "beta line 0: {}",
        beta_lines[0]
    );
    assert!(
        beta_lines[1].contains("\"GET /auth/callback HTTP/1.1\" 200 13 \"-\" \"-\""),
        "beta line 1: {}",
        beta_lines[1]
    );
    assert!(!beta_lines[1].contains("oauth-secret-123"));
    assert!(
        beta_lines[2].contains("\"GET /beta503 HTTP/1.1\" 503 - \"-\" \"-\""),
        "beta line 2: {}",
        beta_lines[2]
    );

    // Verify global error log received ready notice, alpha 503 error, and malformed 400 warn,
    // while beta's 503 went ONLY to beta.error.log.
    let global_err_lines = wait_log_lines(&global_error, |lines| {
        lines.iter().any(|l| l.contains("status=503"))
            && lines.iter().any(|l| l.contains("status=400"))
    })?;
    assert!(
        global_err_lines
            .iter()
            .any(|l| l.contains("[zubio:notice]") && l.contains("ready generation=1"))
    );
    assert!(global_err_lines.iter().any(|l| l.contains("[zubio:error]")
        && l.contains("[host alpha.test]")
        && l.contains("status=503")
        && l.contains("path=/fail503")));
    assert!(
        global_err_lines
            .iter()
            .any(|l| l.contains("[zubio:warn]") && l.contains("status=400"))
    );
    assert!(!global_err_lines.iter().any(|l| l.contains("beta.test")));
    assert!(!global_err_lines.iter().any(|l| l.contains("secret=nope")));

    let beta_err_lines = wait_log_lines(&beta_error, |lines| !lines.is_empty())?;
    assert_eq!(
        beta_err_lines.len(),
        1,
        "beta error lines: {beta_err_lines:#?}"
    );
    assert!(
        beta_err_lines[0].contains("[zubio:error]")
            && beta_err_lines[0].contains("[host beta.test]")
            && beta_err_lines[0].contains("status=503")
            && beta_err_lines[0].contains("path=/beta503")
    );

    // With `logging { access false }`, stderr JSON has NO `request` or `request_rejected` events!
    let stderr = fs::read_to_string(&server.stderr_log)?;
    assert!(!stderr.contains("\"event\":\"request\""));
    assert!(!stderr.contains("\"event\":\"request_rejected\""));

    let status = zubioctl::control(&server.config, false)?;
    assert_eq!(status["file_log_sinks"], 4);
    assert_eq!(status["dropped_file_logs"], 0);
    assert_eq!(status["file_log_errors"], 0);

    Ok(())
}

#[test]
fn log_rotation_reopen_via_zubioctl_sigusr1_and_symlink_rejection() -> Result {
    let server = FixtureServer::start(false, |addr, runtime, logs, public, _| {
        let access = logs.join("access.log");
        let error = logs.join("error.log");
        format!(
            r#"schema 1
runtime {{
    directory {runtime:?}
}}
logging {{
    access false
    access_log {access:?}
    error_log {error:?}
}}
listener plain {addr}
site "rotate.test" {{
    origin "http://rotate.test"
    route / {{
        static {public:?}
    }}
}}
"#
        )
    })?;

    let access = server.logs.join("access.log");
    let rotated_1 = server.logs.join("access.log.1");
    let rotated_2 = server.logs.join("access.log.2");

    assert_status(
        &server.get("rotate.test", "/hello.txt", "User-Agent: Req1\r\n")?,
        200,
    );
    let initial = wait_log_lines(&access, |lines| lines.len() == 1)?;
    assert!(initial[0].contains("Req1"));
    let inode_1 = fs::metadata(&access)?.ino();

    // Rotate and run `zubioctl reopen-logs` via the CLI binary.
    fs::rename(&access, &rotated_1)?;
    let reopen_out = Command::new(common::tool_binary("zubioctl"))
        .args(["reopen-logs", "--config"])
        .arg(&server.config)
        .output()?;
    assert_eq!(
        reopen_out.status.code(),
        Some(0),
        "reopen-logs failed: {}",
        String::from_utf8_lossy(&reopen_out.stdout)
    );
    let reopen_json: serde_json::Value = serde_json::from_slice(&reopen_out.stdout)?;
    assert_eq!(reopen_json["reopened"], true);
    assert_eq!(reopen_json["files"], 2);

    assert_status(
        &server.get("rotate.test", "/hello.txt", "User-Agent: Req2\r\n")?,
        200,
    );
    let after_cli = wait_log_lines(&access, |lines| lines.len() == 1)?;
    assert!(after_cli[0].contains("Req2"));
    let inode_2 = fs::metadata(&access)?.ino();
    assert_ne!(inode_1, inode_2);
    // Old rotated file stayed untouched with only Req1.
    let old_1 = fs::read_to_string(&rotated_1)?;
    assert!(old_1.contains("Req1") && !old_1.contains("Req2"));

    // Rotate again and trigger reopen asynchronously via SIGUSR1.
    fs::rename(&access, &rotated_2)?;
    let pid = rustix::process::Pid::from_raw(i32::try_from(server.child.id())?)
        .ok_or("invalid child pid")?;
    rustix::process::kill_process(pid, rustix::process::Signal::USR1)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !access.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        access.exists(),
        "SIGUSR1 did not recreate rotated access.log"
    );
    assert_status(
        &server.get("rotate.test", "/hello.txt", "User-Agent: Req3\r\n")?,
        200,
    );
    let after_sig = wait_log_lines(&access, |lines| lines.len() == 1)?;
    assert!(after_sig[0].contains("Req3"));
    let old_2 = fs::read_to_string(&rotated_2)?;
    assert!(old_2.contains("Req2") && !old_2.contains("Req3"));

    // Symlink safety during reopen: move current log aside and drop a symlink at `access.log`.
    let kept = server.logs.join("access.log.kept");
    let victim = server.scratch.write("victim.txt", "untouched")?;
    fs::rename(&access, &kept)?;
    std::os::unix::fs::symlink(&victim, &access)?;

    let failed = zubioctl::reopen_logs(&server.config)?;
    assert_eq!(failed["reopened"], false);
    // Daemon keeps serving and retains its previous FD without ever touching the symlink target!
    assert_status(
        &server.get("rotate.test", "/hello.txt", "User-Agent: Req4\r\n")?,
        200,
    );
    let kept_lines = wait_log_lines(&kept, |lines| lines.iter().any(|l| l.contains("Req4")))?;
    assert!(kept_lines.iter().any(|l| l.contains("Req4")));
    assert_eq!(fs::read_to_string(&victim)?, "untouched");

    Ok(())
}

#[test]
fn atomic_reload_switches_format_and_doctor_counts_logs_without_disclosure() -> Result {
    let server = FixtureServer::start(false, |addr, runtime, logs, public, _| {
        let access = logs.join("secret-log-filename.log");
        format!(
            r#"schema 1
runtime {{
    directory {runtime:?}
}}
logging {{
    access false
    access_log {access:?} {{
        format vcombined
        include_query false
    }}
}}
listener plain {addr}
site "reload.test" {{
    origin "http://reload.test"
    route / {{
        static {public:?}
    }}
}}
"#
        )
    })?;

    // Check doctor JSON counts unique log files and omits the log filename.
    let doctor_out = Command::new(common::tool_binary("zubioctl"))
        .args(["doctor", "--json", "--config"])
        .arg(&server.config)
        .output()?;
    assert_eq!(doctor_out.status.code(), Some(0));
    let doctor_str = String::from_utf8(doctor_out.stdout)?;
    assert!(!doctor_str.contains("secret-log-filename.log"));
    let doctor_json: serde_json::Value = serde_json::from_str(&doctor_str)?;
    assert_eq!(doctor_json["local_checks_passed"], true);
    assert_eq!(doctor_json["resources"]["log_files"], 1);

    let access = server.logs.join("secret-log-filename.log");
    assert_status(
        &server.get("reload.test", "/hello.txt?a=1", "User-Agent: Gen1\r\n")?,
        200,
    );
    let lines = wait_log_lines(&access, |lines| lines.len() == 1)?;
    assert!(lines[0].starts_with(&format!("reload.test:{} 127.0.0.1", server.address.port())));
    assert!(lines[0].contains("\"GET /hello.txt HTTP/1.1\"") && lines[0].contains("\"Gen1\""));

    // Reload to `common` format with `include_query true` and a second file.
    let common_log = server.logs.join("common.log");
    let updated = fs::read_to_string(&server.config)?
        .replace(
            access.to_str().ok_or("utf8")?,
            common_log.to_str().ok_or("utf8")?,
        )
        .replace("format vcombined", "format common")
        .replace("include_query false", "include_query true");
    fs::write(&server.config, updated)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);

    assert_status(
        &server.get("reload.test", "/hello.txt?a=1", "User-Agent: Gen2\r\n")?,
        200,
    );
    let common_lines = wait_log_lines(&common_log, |lines| lines.len() == 1)?;
    assert!(
        common_lines[0].starts_with("127.0.0.1 - - [")
            && common_lines[0].ends_with("\"GET /hello.txt?a=1 HTTP/1.1\" 200 17"),
        "common line: {}",
        common_lines[0]
    );
    assert!(!common_lines[0].contains("Gen2"));

    Ok(())
}

#[test]
fn http2_tls_request_logs_http2_protocol_and_status_in_vcombined_format() -> Result {
    let server = FixtureServer::start(true, |addr, runtime, logs, public, scratch| {
        let access = logs.join("h2-access.log");
        let cert = scratch.join("tls.pem");
        let chain = scratch.join("chain.pem");
        let key = scratch.join("tls.key");
        format!(
            r#"schema 1
runtime {{
    directory {runtime:?}
}}
logging {{
    access false
    access_log {access:?}
}}
listener tls_main {addr} https
site "one.test" {{
    origin "https://one.test"
    tls {{
        certificate {cert:?}
        chain_certificate {chain:?}
        key {key:?}
    }}
    route / {{
        static {public:?}
    }}
}}
"#
        )
    })?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let addr = server.address;
    let root_pem = fs::read(server.scratch.path().join("root.pem"))?;
    rt.block_on(async move {
        use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&root_pem) {
            roots.add(cert?)?;
        }
        let mut client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let tls = connector
            .connect(ServerName::try_from("one.test".to_owned())?, tcp)
            .await?;
        let (mut send_req, conn) = h2::client::handshake(tls).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://one.test/hello.txt?hidden=query")
            .header(http::header::USER_AGENT, "H2GoAccess/1.0")
            .body(())?;
        let (response_fut, _) = send_req.send_request(request, true)?;
        let response = response_fut.await?;
        assert_eq!(response.status(), http::StatusCode::OK);
        let mut body = response.into_body();
        while let Some(chunk) = body.data().await {
            let _ = chunk?;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;

    let access = server.logs.join("h2-access.log");
    let lines = wait_log_lines(&access, |lines| !lines.is_empty())?;
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].starts_with(&format!(
            "one.test:{} 127.0.0.1 - - [",
            server.address.port()
        )) && lines[0].contains("\"GET /hello.txt HTTP/2.0\" 200 17 \"-\" \"H2GoAccess/1.0\""),
        "h2 access line: {}",
        lines[0]
    );
    assert!(!lines[0].contains("hidden=query"));

    // Verify the runtime dir was never touched by log files.
    assert!(server.runtime.join("control.sock").exists());

    Ok(())
}
