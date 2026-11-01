#![forbid(unsafe_code)]

mod common;

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Server {
    child: Child,
    scratch: common::Scratch,
    config: PathBuf,
    address: SocketAddr,
    text: String,
    log: PathBuf,
}
impl Server {
    fn new(tls: bool, limits: &str) -> Result<Self> {
        Self::new_bind(tls, limits, "127.0.0.1:0")
    }
    fn new_bind(tls: bool, limits: &str, bind: &str) -> Result<Self> {
        let scratch = common::Scratch::new()?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener(bind, &launch)?;
        let address = reserved.local_addr()?;
        let root = scratch.path().join("public");
        fs::create_dir(&root)?;
        scratch.write("public/index.html", "hello from static")?;
        scratch.write("public/folder/index.html", "directory index")?;
        scratch.write("public/data.txt", "0123456789")?;
        scratch.write("public/index.php", "private PHP source")?;
        scratch.write("public/.env", "private environment")?;
        scratch.write("public/settings.conf", "private settings")?;
        scratch.write("public/.well-known/acme-challenge/token", "challenge")?;
        scratch.write("private.txt", "outside document root")?;
        std::os::unix::fs::symlink(scratch.path().join("private.txt"), root.join("escape.txt"))?;
        let mut tls_config = String::new();
        if tls {
            let status = Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=one.test",
                    "-addext",
                    "subjectAltName=DNS:one.test,DNS:alias.test,DNS:two.test",
                    "-addext",
                    "basicConstraints=critical,CA:FALSE",
                    "-keyout",
                ])
                .arg(scratch.path().join("tls.key"))
                .arg("-out")
                .arg(scratch.path().join("tls.pem"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            assert!(status.success());
            tls_config = format!(
                "[sites.tls]\ncertificate = {:?}\nkey = {:?}\n",
                scratch.path().join("tls.pem"),
                scratch.path().join("tls.key")
            );
        }
        let text = format!(
            r#"schema_version = 1
[runtime]
directory = {directory:?}
[limits]
header_timeout_seconds = 1
progress_timeout_seconds = 2
idle_timeout_seconds = 3
shutdown_timeout_seconds = 2
{limits}
[[listeners]]
name = "test"
address = "{address}"
https = {tls}
[[sites]]
names = ["one.test", "alias.test"]
public_origin = "{scheme}://one.test"
well_known = ["/.well-known/acme-challenge/"]
{tls_config}
[[sites.routes]]
prefix = "/"
[sites.routes.handler]
kind = "static"
root = {root:?}
utf8_text = true
[[sites.routes]]
exact = "/denied"
[sites.routes.handler]
kind = "deny"
[[sites]]
names = ["two.test"]
public_origin = "{scheme}://two.test"
{tls_config}
[[sites.routes]]
prefix = "/"
[sites.routes.handler]
kind = "redirect"
location = "https://two.test/landing"
"#,
            directory = scratch.path(),
            scheme = if tls { "https" } else { "http" }
        );
        let config = scratch.write("zubio.toml", &text)?;
        use std::os::unix::fs::OpenOptionsExt;
        let log = scratch.path().join("startup.stderr");
        let logging = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&log)?;
        drop(reserved);
        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            // The runtime must perform its own preflight without operator tools.
            .env("PATH", "")
            .arg("run")
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(logging)
            .spawn()?;
        drop(launch);
        let mut server = Self {
            child,
            scratch,
            config,
            address,
            text,
            log,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(status) = server.child.try_wait()? {
                return Err(format!(
                    "server exited during startup: {status}: {}",
                    fs::read_to_string(&server.log)?
                )
                .into());
            }
            if zubioctl::control(&server.config, false).is_ok() {
                return Ok(server);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err("server did not become ready".into())
    }
    fn socket(&self) -> Result<TcpStream> {
        let destination = if self.address.is_ipv6() && self.address.ip().is_unspecified() {
            SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), self.address.port())
        } else {
            self.address
        };
        let socket = TcpStream::connect(destination)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        Ok(socket)
    }
    fn raw(&self, request: &[u8]) -> Result<String> {
        let mut socket = self.socket()?;
        socket.write_all(request)?;
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes)?;
        Ok(String::from_utf8(bytes)?)
    }
    fn request(&self, method: &str, path: &str, headers: &str) -> Result<String> {
        self.raw(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n{headers}\r\n"
            )
            .as_bytes(),
        )
    }
    fn reload(&self) -> Result<bool> {
        let output = Command::new(common::tool_binary("zubioctl"))
            .args(["reload", "--config"])
            .arg(&self.config)
            .output()?;
        let result: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let reloaded = result["reloaded"] == true;
        assert_eq!(output.status.code(), Some(if reloaded { 0 } else { 1 }));
        Ok(reloaded)
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn access_logging_reload_preserves_diagnostics_counters_and_redaction() -> Result {
    fn event(value: &serde_json::Value) -> Option<&str> {
        value["fields"]["event"].as_str()
    }
    fn wait_events(
        server: &Server,
        ready: impl Fn(&[serde_json::Value]) -> bool,
    ) -> Result<Vec<serde_json::Value>> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = fs::read_to_string(&server.log)?;
            let values = text
                .split_inclusive('\n')
                .filter(|line| line.ends_with('\n'))
                .map(serde_json::from_str)
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if ready(&values) {
                return Ok(values);
            }
            if Instant::now() >= deadline {
                return Err("owned log queue did not reach the expected event barrier".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let server = Server::new(false, "")?;
    let request = || -> Result {
        status(
            &server.request(
                "GET",
                "/data.txt?token=query-log-secret",
                "Authorization: Bearer header-log-secret\r\nCookie: secret=cookie-log-secret\r\n",
            )?,
            200,
        );
        Ok(())
    };
    let reject = || -> Result {
        status(
            &server.raw(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: wrong\r\nConnection: close\r\n\r\n")?,
            400,
        );
        Ok(())
    };
    let access_count = |events: &[serde_json::Value]| {
        events
            .iter()
            .filter(|value| matches!(event(value), Some("request" | "request_rejected")))
            .count()
    };
    request()?;
    reject()?;
    wait_events(&server, |events| access_count(events) == 2)?;
    let off = server
        .text
        .replacen("[runtime]", "[logging]\naccess=false\n[runtime]", 1);
    let on = off.replace("access=false", "access=true");
    fs::write(&server.config, &off)?;
    assert!(server.reload()?);
    request()?;
    reject()?;
    fs::write(&server.config, &on)?;
    assert!(server.reload()?);
    let events = wait_events(&server, |events| {
        events
            .iter()
            .any(|v| event(v) == Some("reloaded") && v["fields"]["generation"] == 3)
    })?;
    assert_eq!(access_count(&events), 2);
    assert!(events.iter().any(|v| event(v) == Some("ready")));
    assert!(
        events
            .iter()
            .any(|v| event(v) == Some("reloaded") && v["fields"]["generation"] == 2)
    );
    request()?;
    reject()?;
    fs::write(
        &server.config,
        on.replace("access=true", "access='invalid'"),
    )?;
    assert!(server.reload().is_err());
    let mut control =
        std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
    control.set_read_timeout(Some(Duration::from_secs(3)))?;
    control.write_all(b"reload\n")?;
    let mut reply = String::new();
    control.read_to_string(&mut reply)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply)?["reloaded"],
        false
    );
    request()?;
    fs::write(&server.config, on)?;
    assert!(server.reload()?);
    let events = wait_events(&server, |events| {
        events
            .iter()
            .any(|v| event(v) == Some("reloaded") && v["fields"]["generation"] == 4)
    })?;
    assert_eq!(access_count(&events), 5);
    let generations = events
        .iter()
        .filter(|v| event(v) == Some("request"))
        .map(|v| {
            v["fields"]["generation"]
                .as_u64()
                .ok_or("request generation missing")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(generations, [1, 3, 3]);
    let state = zubioctl::control(&server.config, false)?;
    assert_eq!(state["requests"], 4);
    assert_eq!(state["completed"], 4);
    assert_eq!(state["rejected"], 3);
    let log = fs::read_to_string(&server.log)?;
    for forbidden in [
        "query-log-secret",
        "header-log-secret",
        "cookie-log-secret",
        "/data.txt",
    ] {
        assert!(!log.contains(forbidden));
    }
    Ok(())
}

#[test]
fn reset_connections_do_not_stop_listeners_or_prevent_later_requests() -> Result {
    // Leave admission capacity for the recovery request while reset tasks are
    // still releasing their leases; this test targets accept-error resilience.
    let mut server = Server::new(false, "connections=256\nper_peer_connections=256")?;
    for _ in 0..128 {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
        socket.set_linger(Some(Duration::ZERO))?;
        socket.connect_timeout(&server.address.into(), Duration::from_secs(1))?;
        drop(socket);
    }
    assert!(server.child.try_wait()?.is_none());
    assert!(
        server
            .request("GET", "/data.txt", "")?
            .starts_with("HTTP/1.1 200")
    );
    assert_eq!(zubioctl::control(&server.config, false)?["ready"], true);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_body_caps_cover_nonstreaming_handlers_in_both_frontend_protocols() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for tls in [false, true] {
        let server = Server::new(tls, "body_bytes=16")?;
        let text = server
            .text
            .replace("well_known =", "limits={body_bytes=4}\nwell_known =")
            .replace(
                &format!(
                    "public_origin = \"{}://two.test\"",
                    if tls { "https" } else { "http" }
                ),
                &format!(
                    "public_origin = \"{}://two.test\"\nlimits={{body_bytes=12}}",
                    if tls { "https" } else { "http" }
                ),
            );
        fs::write(&server.config, text)?;
        assert!(server.reload()?);
        for known in [false, true] {
            for (host, payload, expected) in [
                ("one.test", "abcdefgh", 413),
                ("alias.test", "abcdefgh", 413),
                ("two.test", "abcdefgh", 308),
                ("one.test", "abcd", 200),
                ("two.test", "abcdefghijklm", 413),
            ] {
                if tls {
                    let mut roots = rustls::RootCertStore::empty();
                    roots.add(CertificateDer::from_pem_slice(&fs::read(
                        server.scratch.path().join("tls.pem"),
                    )?)?)?;
                    let mut config = rustls::ClientConfig::builder_with_provider(
                        std::sync::Arc::new(rustls::crypto::ring::default_provider()),
                    )
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                    config.alpn_protocols = vec![b"h2".to_vec()];
                    let socket = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
                        .connect(
                            ServerName::try_from(host)?,
                            tokio::net::TcpStream::connect(server.address).await?,
                        )
                        .await?;
                    let (mut client, connection) = h2::client::handshake(socket).await?;
                    let task = tokio::spawn(connection);
                    let mut request = http::Request::builder()
                        .method("GET")
                        .uri(format!("https://{host}/data.txt"));
                    if known {
                        request = request.header("content-length", payload.len().to_string());
                    }
                    let (response, mut upload) = client.send_request(request.body(())?, false)?;
                    upload.send_data(bytes::Bytes::copy_from_slice(payload.as_bytes()), true)?;
                    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
                    assert_eq!(response.status(), expected);
                    let mut body = response.into_body();
                    while let Some(data) = body.data().await {
                        let data = data?;
                        body.flow_control().release_capacity(data.len())?;
                    }
                    task.abort();
                } else {
                    let framing = if known {
                        format!("Content-Length: {}\r\n", payload.len())
                    } else {
                        "Transfer-Encoding: chunked\r\n".to_owned()
                    };
                    let body = if known {
                        payload.to_owned()
                    } else {
                        format!("{:x}\r\n{payload}\r\n0\r\n\r\n", payload.len())
                    };
                    let response=server.raw(format!("GET /data.txt HTTP/1.1\r\nHost: {host}\r\n{framing}Connection: close\r\n\r\n{body}").as_bytes())?;
                    status(&response, expected);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn descriptor_exhaustion_recovers_without_listener_exit_or_control_spin() -> Result {
    use rustix::process::{Pid, Resource, Rlimit, getrlimit, prlimit};
    for shutdown in [false, true] {
        let mut server = Server::new(false, "connections=256\nper_peer_connections=256")?;
        assert!(server.child.try_wait()?.is_none());
        let pid = Pid::from_raw(server.child.id().try_into()?).ok_or("invalid child PID")?;
        // Only the owned disposable child is restricted; retain its hard limit so
        // that the original soft limit can be restored without privilege.
        let inherited = getrlimit(Resource::Nofile);
        let original = prlimit(
            Some(pid),
            Resource::Nofile,
            Rlimit {
                current: Some(64),
                maximum: inherited.maximum,
            },
        )?;
        let mut clients = Vec::new();
        for _ in 0..80 {
            clients.push(TcpStream::connect_timeout(
                &server.address,
                Duration::from_millis(200),
            )?);
        }
        let deadline = Instant::now() + Duration::from_millis(750);
        loop {
            let descriptors = fs::read_dir(format!("/proc/{}/fd", server.child.id()))?.count();
            if descriptors >= 64 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "fixture did not reach its descriptor limit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        // Pending local commands force the independent control accept path to see
        // the same real EMFILE condition. Do not block on their responses here.
        let mut controls = Vec::new();
        for _ in 0..4 {
            let mut socket = std::os::unix::net::UnixStream::connect(
                server.scratch.path().join("control.sock"),
            )?;
            socket.write_all(b"status\n")?;
            controls.push(socket);
        }
        let runtime = || -> Result<u64> {
            let text = fs::read_to_string(format!("/proc/{}/schedstat", server.child.id()))?;
            Ok(text
                .split_whitespace()
                .next()
                .ok_or("missing child scheduler runtime")?
                .parse()?)
        };
        let before = runtime()?;
        std::thread::sleep(Duration::from_millis(250));
        let cpu_nanoseconds = runtime()?.saturating_sub(before);
        assert!(
            server.child.try_wait()?.is_none(),
            "resource pressure terminated the server"
        );
        assert!(
            cpu_nanoseconds < 125_000_000,
            "control/listener spun under descriptor pressure: {cpu_nanoseconds} ns"
        );
        if shutdown {
            rustix::process::kill_process(pid, rustix::process::Signal::TERM)?;
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if let Some(status) = server.child.try_wait()? {
                    assert!(
                        status.success(),
                        "resource-pressure shutdown failed: {status}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "accept backoff blocked bounded shutdown"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            continue;
        }
        prlimit(Some(pid), Resource::Nofile, original)?;
        drop(clients);
        drop(controls);
        assert!(
            server
                .request("GET", "/data.txt", "")?
                .starts_with("HTTP/1.1 200")
        );
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(status["ready"], true);
        assert_eq!(status["listeners_under_pressure"], 0);
        assert!(
            status["accept_resource_errors"]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= 20),
            "{status}"
        );
        assert!(
            status["control_accept_errors"]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= 20),
            "{status}"
        );
    }
    Ok(())
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split("\r\n\r\n")
        .next()?
        .split("\r\n")
        .skip(1)
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.eq_ignore_ascii_case(name) {
                Some(value.trim())
            } else {
                None
            }
        })
}
fn status(response: &str, code: u16) {
    assert!(
        response.starts_with(&format!("HTTP/1.1 {code} ")),
        "unexpected response {response:?}"
    );
}
fn body(response: &str) -> &str {
    response.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

#[test]
fn response_headers_cover_selected_errors_order_status_and_atomic_reload() -> Result {
    let server = Server::new(false, "")?;
    let policy = server.text.replacen("well_known = [\"/.well-known/acme-challenge/\"]", "well_known = [\"/.well-known/acme-challenge/\"]\nresponse_headers = [{name='X-Site', operation='set', value='old'}, {name='X-Order', operation='add', value='site'}, {name='X-Success', operation='set', value='yes', statuses=[200]}]", 1).replacen("prefix = \"/\"", "prefix = \"/\"\nresponse_headers = [{name='X-Order', operation='add', value='route'}, {name='X-Route', operation='set', value='root'}]", 1);
    fs::write(&server.config, &policy)?;
    assert!(server.reload()?);
    for (method, path, expected) in [
        ("GET", "/data.txt", 200),
        ("HEAD", "/data.txt", 200),
        ("GET", "/missing", 404),
        ("GET", "/.env", 403),
        ("POST", "/data.txt", 405),
    ] {
        let response = server.request(method, path, "")?;
        status(&response, expected);
        assert_eq!(header(&response, "x-site"), Some("old"));
        assert_eq!(header(&response, "x-route"), Some("root"));
        assert_eq!(
            header(&response, "x-success"),
            (expected == 200).then_some("yes")
        );
        let values = response
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(n, _)| n.eq_ignore_ascii_case("x-order"))
            .map(|(_, v)| v.trim())
            .collect::<Vec<_>>();
        assert_eq!(values, ["site", "route"]);
    }
    let denied = server.request("GET", "/denied", "")?;
    status(&denied, 403);
    assert_eq!(header(&denied, "x-site"), Some("old"));
    assert_eq!(header(&denied, "x-route"), None);
    let unknown =
        server.raw(b"GET / HTTP/1.1\r\nHost: unknown.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(header(&unknown, "x-site"), None);
    fs::write(&server.config, policy.replace("value='old'", "value='new'"))?;
    assert!(server.reload()?);
    assert_eq!(
        header(&server.request("GET", "/", "")?, "x-site"),
        Some("new")
    );
    fs::write(
        &server.config,
        policy.replace("name='X-Site'", "name='Content-Length'"),
    )?;
    let client = server.scratch.write("control-client.toml", &policy)?;
    assert_eq!(zubioctl::control(&client, true)?["reloaded"], false);
    assert_eq!(
        header(&server.request("GET", "/", "")?, "x-site"),
        Some("new")
    );
    fs::write(
        &server.config,
        policy.replace("well_known =", "access = {allow=[]}\nwell_known ="),
    )?;
    assert!(server.reload()?);
    let denied = server.request("GET", "/data.txt", "")?;
    status(&denied, 403);
    assert_eq!(header(&denied, "x-site"), Some("old"));
    assert_eq!(header(&denied, "x-route"), None);
    Ok(())
}

#[test]
fn explicit_redirect_suffix_query_limits_and_reload_preserve_safe_locations() -> Result {
    let server = Server::new(false, "")?;
    let routes = r#"
[[sites.routes]]
prefix = "/old"
response_headers = [{name="x-redirect",operation="set",value="once"}]
[sites.routes.handler]
kind = "redirect"
location = "https://destination.test/new"
status = 307
append_path = true
query = "preserve_if_absent"
[[sites.routes]]
prefix = "/old/special"
[sites.routes.handler]
kind = "redirect"
location = "https://destination.test/special?fixed=1"
append_path = true
query = "preserve_if_absent"
[[sites.routes]]
exact = "/fixed"
[sites.routes.handler]
kind = "redirect"
location = "https://destination.test/fixed?owned=1"
status = 303
[[sites.routes]]
prefix = "/large"
[sites.routes.handler]
kind = "redirect"
location = "https://destination.test/long-prefix"
append_path = true
query = "preserve_if_absent"
"#;
    let text = server
        .text
        .replace(
            "public_origin = \"http://one.test\"",
            "public_origin = \"http://one.test\"\nmerge_slashes = true",
        )
        .replace(
            "[[sites]]\nnames = [\"two.test\"]",
            &format!("{routes}\n[[sites]]\nnames = [\"two.test\"]"),
        );
    fs::write(&server.config, &text)?;
    assert!(server.reload()?);
    for method in ["GET", "HEAD", "POST"] {
        for (path, code, location) in [
            ("/old", 307, "https://destination.test/new"),
            (
                "/%6Fld/space%20name/%25/%23/%3f?q=a%26b&x=2",
                307,
                "https://destination.test/new/space%20name/%25/%23/%3f?q=a%26b&x=2",
            ),
            (
                "/old//special/child?drop=1",
                308,
                "https://destination.test/special?fixed=1/child",
            ),
            (
                "/fixed?drop=1",
                303,
                "https://destination.test/fixed?owned=1",
            ),
        ] {
            let response = server.request(method, path, "")?;
            status(&response, code);
            assert_eq!(header(&response, "location"), Some(location), "{response}");
            assert!(body(&response).is_empty());
        }
    }
    assert_eq!(
        header(&server.request("GET", "/old/x", "")?, "x-redirect"),
        Some("once")
    );
    status(&server.request("GET", "/older", "")?, 404);
    status(&server.request("GET", "/old/.env", "")?, 403);
    status(&server.request("GET", "/old%2fx", "")?, 400);
    assert_eq!(body(&server.request("GET", "/data.txt", "")?), "0123456789");
    let overflow = server.request("GET", &format!("/large/{}", "x".repeat(8165)), "")?;
    status(&overflow, 500);
    assert_eq!(header(&overflow, "location"), None);
    assert!(body(&overflow).is_empty());
    fs::write(
        &server.config,
        text.replace("preserve_if_absent", "unknown"),
    )?;
    let mut control =
        std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
    control.set_read_timeout(Some(Duration::from_secs(5)))?;
    control.write_all(b"reload\n")?;
    let mut reply = String::new();
    control.read_to_string(&mut reply)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply)?["reloaded"],
        false
    );
    assert_eq!(
        header(&server.request("GET", "/old/x?q=1", "")?, "location"),
        Some("https://destination.test/new/x?q=1")
    );
    Ok(())
}

#[test]
fn static_representation_modes_preserve_closed_mime_maps_disabled_etags_and_indexes() -> Result {
    let server = Server::new(false, "")?;
    server
        .scratch
        .write("public/document.html.unknown", "compound content")?;
    server
        .scratch
        .write("public/unknown.bin", "unknown content")?;
    let base=server.text.replacen("utf8_text = true", "utf8_text = false\nrepresentation = {mime_mode='last_extension',default_type='application/x-default',directory_redirect_status=301,etag=false,cache_control=false}\nmime_types = {html='text/html',txt='application/x-fixture-text'}",1);
    fs::write(&server.config, &base)?;
    assert!(server.reload()?);
    let response = server.request("GET", "/data.txt", "")?;
    status(&response, 200);
    assert_eq!(
        header(&response, "content-type"),
        Some("application/x-fixture-text")
    );
    assert_eq!(header(&response, "etag"), None);
    let modified = header(&response, "last-modified")
        .ok_or("missing modification date")?
        .to_owned();
    assert_eq!(header(&response, "cache-control"), None);
    assert_eq!(
        header(
            &server.request("GET", "/document.html.unknown", "")?,
            "content-type"
        ),
        Some("application/x-default")
    );
    let response = server.request("GET", "/folder", "X-Forwarded-Host: hostile.test\r\n")?;
    status(&response, 301);
    assert_eq!(
        header(&response, "location"),
        Some("http://one.test/folder/")
    );
    status(
        &server.request("GET", "/data.txt", "If-None-Match: *\r\n")?,
        304,
    );
    status(&server.request("GET", "/data.txt", "If-Match: *\r\n")?, 200);
    status(
        &server.request("GET", "/data.txt", "If-Match: \"unknown\"\r\n")?,
        412,
    );
    status(
        &server.request("GET", "/data.txt", "If-None-Match: \"unknown\"\r\n")?,
        200,
    );
    status(
        &server.request(
            "GET",
            "/data.txt",
            &format!("If-Modified-Since: {modified}\r\n"),
        )?,
        304,
    );
    let response = server.request("GET", "/data.txt", "Range: bytes=2-5\r\n")?;
    status(&response, 206);
    assert_eq!(body(&response), "2345");
    fs::write(
        &server.config,
        base.replace(
            "mime_mode='last_extension'",
            "mime_mode='apache_extensions'",
        )
        .replacen("root =", "index = []\nroot =", 1),
    )?;
    assert!(server.reload()?);
    assert_eq!(
        header(
            &server.request("GET", "/document.html.unknown", "")?,
            "content-type"
        ),
        Some("text/html")
    );
    assert_eq!(
        header(&server.request("GET", "/unknown.bin", "")?, "content-type"),
        Some("application/x-default")
    );
    status(&server.request("GET", "/", "")?, 403);
    Ok(())
}

#[test]
fn static_files_validators_ranges_and_protected_paths() -> Result {
    let server = Server::new(false, "")?;
    let response = server.request("GET", "/data.txt", "")?;
    status(&response, 200);
    assert_eq!(body(&response), "0123456789");
    assert_eq!(
        header(&response, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    let etag = header(&response, "etag").ok_or("missing ETag")?;
    assert!(etag.starts_with("W/"));
    let modified = header(&response, "last-modified").ok_or("missing modification date")?;
    let response = server.request("HEAD", "/data.txt", "Range: bytes=2-5\r\n")?;
    status(&response, 200);
    assert_eq!(header(&response, "content-length"), Some("10"));
    assert!(body(&response).is_empty());
    let response = server.request("GET", "/data.txt", "Range: bytes=2-5\r\n")?;
    status(&response, 206);
    assert_eq!(body(&response), "2345");
    assert_eq!(header(&response, "content-range"), Some("bytes 2-5/10"));
    status(
        &server.request("GET", "/data.txt", "Range: bytes=10-\r\n")?,
        416,
    );
    for range in ["bytes=2-1", "bytes=0-1,3-4", "bytes=18446744073709551616-"] {
        status(
            &server.request("GET", "/data.txt", &format!("Range: {range}\r\n"))?,
            200,
        );
    }
    status(
        &server.request("GET", "/data.txt", &format!("If-None-Match: {etag}\r\n"))?,
        304,
    );
    status(
        &server.request("GET", "/data.txt", &format!("If-Match: {etag}\r\n"))?,
        412,
    );
    status(
        &server.request(
            "GET",
            "/data.txt",
            &format!("If-Modified-Since: {modified}\r\n"),
        )?,
        304,
    );
    status(
        &server.request(
            "GET",
            "/data.txt",
            &format!("If-None-Match: \"different\"\r\nIf-Modified-Since: {modified}\r\n"),
        )?,
        200,
    );
    status(
        &server.request(
            "GET",
            "/data.txt",
            &format!("If-Range: {etag}\r\nRange: bytes=2-5\r\n"),
        )?,
        200,
    );
    for path in [
        "/.env",
        "/%2eenv",
        "/settings.conf",
        "/index.php",
        "/escape.txt",
        "/denied",
        "/.well-known/private",
    ] {
        status(&server.request("GET", path, "")?, 403);
    }
    for path in [
        "/../private.txt",
        "/a%2fb",
        "/a%5cb",
        "/%00",
        "/%FF",
        "/a//../data.txt",
    ] {
        status(&server.request("GET", path, "")?, 400);
    }
    assert_eq!(
        body(&server.request("GET", "/.well-known/acme-challenge/token", "")?),
        "challenge"
    );
    assert_eq!(body(&server.request("GET", "/", "")?), "hello from static");
    let response = server.request("GET", "/folder?unmodified=%25", "")?;
    status(&response, 308);
    assert_eq!(
        header(&response, "location"),
        Some("http://one.test/folder/?unmodified=%25")
    );
    assert_eq!(
        body(&server.request("GET", "/folder/", "")?),
        "directory index"
    );
    status(
        &server.raw(b"GET / HTTP/1.1\r\nHost: unknown.test\r\nConnection: close\r\n\r\n")?,
        404,
    );
    status(&server.request("POST", "/", "Content-Length: 0\r\n")?, 405);
    fs::write(
        &server.config,
        server.text.replace("utf8_text = true\n", ""),
    )?;
    assert!(server.reload()?);
    assert_eq!(
        header(&server.request("GET", "/data.txt", "")?, "content-type"),
        Some("text/plain")
    );
    fs::write(
        server.scratch.path().join("public/legacy.txt"),
        [0xe5, 0xf8, 0xe6],
    )?;
    let mut socket = server.socket()?;
    socket.write_all(b"GET /legacy.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")?;
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes)?;
    let boundary = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or("missing header end")?
        + 4;
    assert_eq!(&bytes[boundary..], &[0xe5, 0xf8, 0xe6]);
    let path = server.scratch.path().join("public/data.txt");
    let second = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .saturating_sub(120);
    let modified = std::time::UNIX_EPOCH + Duration::from_secs(second);
    fs::File::options()
        .write(true)
        .open(&path)?
        .set_times(fs::FileTimes::new().set_modified(modified + Duration::from_nanos(1)))?;
    let old = server.request("GET", "/data.txt", "")?;
    let date = header(&old, "last-modified").ok_or("missing old validator")?;
    fs::write(&path, "abcdefghij")?;
    fs::File::options()
        .write(true)
        .open(&path)?
        .set_times(fs::FileTimes::new().set_modified(modified + Duration::from_nanos(2)))?;
    let response = server.request(
        "GET",
        "/data.txt",
        &format!("Range: bytes=2-5\r\nIf-Range: {date}\r\n"),
    )?;
    status(&response, 200);
    assert_eq!(
        body(&response),
        "abcdefghij",
        "weak dates must not combine bytes from two versions"
    );
    Ok(())
}

#[test]
fn rejects_ambiguous_framing_and_keeps_only_valid_requests_alive() -> Result {
    let server = Server::new(false, "")?;
    for headers in [
        "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
        "Content-Length: 0\r\nContent-Length: 0\r\n",
        "Content-Length: 0\r\nContent-Length: 5\r\n",
        "Content-Length: +5\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: identity\r\n",
        "Host: two.test\r\n",
    ] {
        let response = server.raw(format!("GET / HTTP/1.1\r\nHost: one.test\r\n{headers}\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n").as_bytes())?;
        status(&response, 400);
        assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
        assert!(!response.contains("hello from static"));
    }
    let response = server.raw(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 3\r\n\r\nabcGET /data.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(response.matches("HTTP/1.1 200 ").count(), 2);
    assert_eq!(response.matches("0123456789").count(), 2);
    let response = server.raw(b"GET / HTTP/1.1\r\nHost: one.test\r\nTransfer-Encoding: chunked\r\n\r\nnot-a-chunk\r\nGET / HTTP/1.1\r\nHost: one.test\r\n\r\n")?;
    status(&response, 400);
    assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
    Ok(())
}

#[test]
fn expectations_limits_slow_headers_and_private_status() -> Result {
    let server = Server::new(false, "body_bytes = 4")?;
    let mut socket = server.socket()?;
    socket.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
    let mut response = [0; 1024];
    let n = socket.read(&mut response)?;
    assert!(std::str::from_utf8(&response[..n])?.starts_with("HTTP/1.1 100 Continue\r\n"));
    socket.write_all(b"body")?;
    let mut response = String::new();
    socket.read_to_string(&mut response)?;
    status(&response, 200);
    let response = server.request("GET", "/", "Content-Length: 5\r\nExpect: 100-continue\r\n")?;
    status(&response, 413);
    assert!(!response.contains("100 Continue"));
    status(&server.request("GET", "/", "Expect: magic\r\n")?, 417);
    status(&server.raw(b"GET / HTTP/1.1\r\nHost: one.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n")?, 413);
    let mut slow = server.socket()?;
    slow.write_all(b"GET / HTTP/1.1\r\nHost:")?;
    let mut response = String::new();
    slow.read_to_string(&mut response)?;
    status(&response, 408);
    let stats = zubioctl::control(&server.config, false)?;
    assert_eq!(stats["ready"], true);
    assert!(stats["requests"].as_u64().unwrap_or_default() >= 2);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(server.scratch.path().join("control.sock"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    Ok(())
}

#[test]
fn reload_publishes_whole_candidates_and_preserves_old_on_failure() -> Result {
    let server = Server::new(false, "")?;
    fs::write(
        &server.config,
        server
            .text
            .replace("kind = \"static\"", "kind = \"mystery\""),
    )?;
    // The CLI refuses to parse invalid input, but the running control channel
    // must also preserve its old generation when requested directly.
    let mut control =
        std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
    control.set_read_timeout(Some(Duration::from_secs(5)))?;
    control.write_all(b"reload\n")?;
    let mut result = String::new();
    control.read_to_string(&mut result)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&result)?["reloaded"],
        false
    );
    status(&server.request("GET", "/data.txt", "")?, 200);
    let replacement = server.scratch.write("new-public/data.txt", "replacement")?;
    let new_root = replacement.parent().ok_or("missing parent")?;
    let new_text = server.text.replace(
        &format!("root = {:?}", server.scratch.path().join("public")),
        &format!("root = {new_root:?}"),
    );
    fs::write(&server.config, &new_text)?;
    assert!(server.reload()?);
    assert_eq!(
        body(&server.request("GET", "/data.txt", "")?),
        "replacement"
    );
    assert_eq!(zubioctl::control(&server.config, false)?["generation"], 2);
    fs::write(
        &server.config,
        server
            .text
            .replace("idle_timeout_seconds = 3", "idle_timeout_seconds = 4"),
    )?;
    assert!(!server.reload()?);
    assert_eq!(
        body(&server.request("GET", "/data.txt", "")?),
        "replacement"
    );
    fs::write(&server.config, &new_text)?;
    for _ in 0..6 {
        assert!(server.reload()?, "completed generations should be released");
    }
    assert_eq!(zubioctl::control(&server.config, false)?["generation"], 8);
    Ok(())
}

#[test]
fn admission_is_bounded_and_shutdown_closes_idle_connections() -> Result {
    let mut server = Server::new(
        false,
        "active_requests = 1\nper_peer_requests = 1\nhttp2_streams_per_connection = 1",
    )?;
    let mut first = server.socket()?;
    first.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
    let mut interim = [0; 1024];
    let count = first.read(&mut interim)?;
    assert!(std::str::from_utf8(&interim[..count])?.starts_with("HTTP/1.1 100 "));
    assert_eq!(
        zubioctl::control(&server.config, false)?["active_requests"],
        1
    );
    status(&server.request("GET", "/data.txt", "")?, 503);
    first.write_all(b"body")?;
    let mut response = String::new();
    first.read_to_string(&mut response)?;
    status(&response, 200);
    let mut idle = server.socket()?;
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&server.child),
        rustix::process::Signal::TERM,
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = server.child.try_wait()? {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "shutdown exceeded its deadline");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut byte = [0];
    match idle.read(&mut byte) {
        Ok(0) | Err(_) => {}
        Ok(_) => return Err("idle connection remained active".into()),
    }
    assert!(!server.scratch.path().join("control.sock").exists());
    Ok(())
}

#[test]
fn configured_target_and_header_limits_are_enforced() -> Result {
    let server = Server::new(false, "request_target_bytes = 16384")?;
    let path = format!("/{}file", "directory/".repeat(900));
    // This exceeds the default 8 KiB target budget, but this configuration
    // permits it. The missing first directory should be an ordinary 404.
    status(&server.request("GET", &path, "")?, 404);
    let path = format!("/{}file", "directory/".repeat(1700));
    status(&server.request("GET", &path, "")?, 414);
    let headers = (0..97)
        .map(|n| format!("X-Test-{n}: value\r\n"))
        .collect::<String>();
    status(&server.request("GET", "/", &headers)?, 431);
    Ok(())
}

#[test]
fn source_guards_use_socket_peers_and_compose_without_fallthrough() -> Result {
    let server = Server::new(false, "")?;
    let site_marker = "well_known = [\"/.well-known/acme-challenge/\"]";
    for (policy, expected) in [
        ("allow = [\"127.0.0.0/8\"]", 200),
        ("allow = []", 403),
        ("allow = [\"10.0.0.0/8\"]", 403),
        ("allow = [\"127.0.0.0/8\"]\ndeny = [\"127.0.0.1/32\"]", 403),
    ] {
        let text = server.text.replace(
            site_marker,
            &format!("{site_marker}\n[sites.access]\n{policy}"),
        );
        fs::write(&server.config, text)?;
        assert!(server.reload()?);
        status(
            &server.request(
                "GET",
                "/data.txt",
                "Forwarded: for=10.0.0.1\r\nX-Forwarded-For: 10.0.0.1\r\nX-Real-IP: 10.0.0.1\r\n",
            )?,
            expected,
        );
    }
    let text = server.text.replacen(
        "[sites.routes.handler]",
        "[sites.routes.access]\nallow = []\n[sites.routes.handler]",
        1,
    );
    fs::write(&server.config, text)?;
    assert!(server.reload()?);
    status(&server.request("GET", "/data.txt", "")?, 403);
    Ok(())
}

#[test]
fn ipv6_listeners_are_explicitly_separate_from_ipv4() -> Result {
    let server = Server::new_bind(false, "", "[::]:0")?;
    status(&server.request("GET", "/data.txt", "")?, 200);
    let ipv4 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, server.address.port()))?;
    drop(ipv4);
    Ok(())
}

#[test]
fn special_files_and_racing_replacements_never_expose_outside_data() -> Result {
    let server = Server::new(false, "")?;
    use rustix::fs::{CWD, FileType, Mode, makedev, mknodat};
    let fifo = server.scratch.path().join("public/pipe");
    mknodat(
        CWD,
        &fifo,
        FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        makedev(0, 0),
    )?;
    let before = Instant::now();
    status(&server.request("GET", "/pipe", "")?, 403);
    assert!(before.elapsed() < Duration::from_secs(2));
    fs::create_dir(server.scratch.path().join("public/empty"))?;
    status(&server.request("GET", "/empty/", "")?, 403);
    let raced = server.scratch.path().join("public/raced.txt");
    fs::write(&raced, "inside document root")?;
    let outside = server.scratch.path().join("private.txt");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::spawn(move || {
        let replacement = raced.with_extension("replacement");
        while !flag.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = fs::remove_file(&replacement);
            if std::os::unix::fs::symlink(&outside, &replacement).is_ok() {
                let _ = fs::rename(&replacement, &raced);
            }
            let _ = fs::remove_file(&replacement);
            let _ = fs::write(&replacement, "inside document root");
            let _ = fs::rename(&replacement, &raced);
        }
    });
    let result = (|| -> Result {
        for _ in 0..100 {
            let response = server.request("GET", "/raced.txt", "")?;
            if body(&response).contains("outside document root") {
                return Err("outside file exposed".into());
            }
            if !response.starts_with("HTTP/1.1 200 ") && !response.starts_with("HTTP/1.1 403 ") {
                return Err("unexpected race response".into());
            }
        }
        Ok(())
    })();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    thread.join().map_err(|_| "replacement worker panicked")?;
    result
}

#[test]
fn slow_readers_release_budgets_without_buffering_whole_files() -> Result {
    let server = Server::new(
        false,
        "connections = 8\nper_peer_connections = 8\nhandshakes = 8\nactive_requests = 4\nper_peer_requests = 4\nhttp2_streams_per_connection = 4\nbuffered_bytes = 4194304",
    )?;
    let file = fs::File::create(server.scratch.path().join("public/large.bin"))?;
    file.set_len(512 * 1024 * 1024)?;
    let proc = PathBuf::from(format!("/proc/{}", server.child.id()));
    let rss = || -> Result<u64> {
        let status = fs::read_to_string(proc.join("status"))?;
        let value = status
            .lines()
            .find(|line| line.starts_with("VmRSS:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .ok_or("missing RSS")?;
        Ok(value.parse::<u64>()? * 1024)
    };
    let before_rss = rss()?;
    let before_fds = fs::read_dir(proc.join("fd"))?.count();
    let mut peak_rss = before_rss;
    for _ in 0..2 {
        let mut sockets = Vec::new();
        for _ in 0..8 {
            let mut socket = server.socket()?;
            socket2::SockRef::from(&socket).set_recv_buffer_size(1024)?;
            let _ = socket.write_all(
                b"GET /large.bin HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n",
            );
            sockets.push(socket);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut observed_active = false;
        loop {
            let status = zubioctl::control(&server.config, false)?;
            let active = status["active_requests"]
                .as_u64()
                .ok_or("missing active counter")?;
            observed_active |= active > 0;
            assert!(active <= 4);
            assert!(status["connections"].as_u64().unwrap_or(u64::MAX) <= 8);
            assert!(
                status["buffer_reserved_bytes"].as_u64().unwrap_or(u64::MAX) <= 4 * 1024 * 1024
            );
            peak_rss = peak_rss.max(rss()?);
            if observed_active && active == 0 && status["connections"] == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "slow readers retained resources past progress deadline"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        drop(sockets);
    }
    // A scenario-specific regression ceiling, not a production RSS budget.
    assert!(
        peak_rss <= before_rss + 64 * 1024 * 1024,
        "large responses were buffered or allocations grew unexpectedly"
    );
    assert!(fs::read_dir(proc.join("fd"))?.count() <= before_fds + 4);
    eprintln!(
        "slow-reader scenario: baseline RSS={before_rss}, peak RSS={peak_rss}; 4 MiB reservation budget; 512 MiB files"
    );
    Ok(())
}

#[test]
fn tls_h1_and_h2_enforce_sni_authority_and_stream_files() -> Result {
    let server = Server::new(true, "")?;
    let text = server.text.replacen("names = [\"one.test\", \"alias.test\"]", "names = [\"one.test\", \"alias.test\"]\nresponse_headers = [{name='X-TLS-Policy', operation='add', value='once'}]", 1)
        .replace("[[sites]]\nnames = [\"two.test\"]", "[[sites.routes]]\nprefix='/moved'\n[sites.routes.handler]\nkind='redirect'\nlocation='https://destination.test/new'\nstatus=308\nappend_path=true\nquery='preserve_if_absent'\n[[sites]]\nnames = [\"two.test\"]");
    fs::write(&server.config, text)?;
    assert!(server.reload()?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let pem = fs::read(server.scratch.path().join("tls.pem"))?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&pem)?)?;
        let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config.clone()));
        let mut socket = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: two.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = String::new();
        socket.read_to_string(&mut response).await?;
        status(&response, 421);
        assert_eq!(header(&response, "x-tls-policy"), None);
        let mut socket = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        socket
            .write_all(b"GET /data.txt HTTP/1.1\r\nHost: alias.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = String::new();
        socket.read_to_string(&mut response).await?;
        assert_eq!(body(&response), "0123456789");
        assert_eq!(header(&response, "x-tls-policy"), Some("once"));
        let unknown = connector
            .connect(
                ServerName::try_from("unknown.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await;
        assert!(unknown.is_err());
        config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        let socket = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut client, connection) = h2::client::handshake(socket).await?;
        let task = tokio::spawn(connection);
        let request = http::Request::builder()
            .uri("https://one.test/data.txt")
            .header("range", "bytes=2-5")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let response = tokio::time::timeout(Duration::from_secs(5), response).await??;
        assert_eq!(response.status(), 206);
        assert_eq!(response.headers()["x-tls-policy"], "once");
        let mut receive = response.into_body();
        let mut bytes = Vec::new();
        while let Some(data) = receive.data().await {
            let data = data?;
            receive.flow_control().release_capacity(data.len())?;
            bytes.extend_from_slice(&data);
        }
        assert_eq!(bytes, b"2345");
        let request = http::Request::builder()
            .method("POST")
            .uri("https://alias.test/moved/space%20name?q=%26")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let response = response.await?;
        assert_eq!(response.status(), 308);
        assert_eq!(
            response.headers()["location"],
            "https://destination.test/new/space%20name?q=%26"
        );
        assert_eq!(response.headers().get_all("x-tls-policy").iter().count(), 1);
        assert!(response.into_body().data().await.is_none());
        let request = http::Request::builder()
            .uri("https://one.test/denied")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let response = response.await?;
        assert_eq!(response.status(), 403);
        assert_eq!(response.headers()["x-tls-policy"], "once");
        let request = http::Request::builder().uri("https://two.test/").body(())?;
        let (response, _) = client.send_request(request, true)?;
        assert_eq!(response.await?.status(), 421);
        let request = http::Request::builder()
            .uri("https://one.test/data.txt")
            .header("expect", "100-continue")
            .header("content-length", "4")
            .body(())?;
        let (mut response, mut send) = client.send_request(request, false)?;
        let interim = tokio::time::timeout(
            Duration::from_secs(5),
            futures_util::future::poll_fn(|cx| response.poll_informational(cx)),
        )
        .await?
        .ok_or("missing HTTP/2 continue")??;
        assert_eq!(interim.status(), 100);
        send.send_data(bytes::Bytes::from_static(b"body"), true)?;
        assert_eq!(response.await?.status(), 200);
        task.abort();
        let status_before = zubioctl::control(&server.config, false)?;
        assert!(status_before["tls_expiry_unix"].is_i64());
        assert_eq!(status_before["tls_expiring_within_30_days"], true);
        let mut abusive = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let mut frames = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        frames.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // SETTINGS
        frames.extend_from_slice(&[0, 0, 13, 1, 1, 0, 0, 0, 1]); // unfinished HEADERS
        frames.extend_from_slice(b"\x82\x87\x84\x01\x08one.test"); // valid pseudo-headers; no END_HEADERS
        for _ in 0..8 {
            frames.extend_from_slice(&[0, 0, 0, 9, 0, 0, 0, 0, 1]);
        }
        abusive.write_all(&frames).await?;
        let mut bytes = Vec::new();
        // The library's continuation budget must disconnect without dispatching.
        let result =
            tokio::time::timeout(Duration::from_secs(5), abusive.read_to_end(&mut bytes)).await?;
        if let Err(error) = result {
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ));
        }
        let status_after = zubioctl::control(&server.config, false)?;
        assert_eq!(status_after["requests"], status_before["requests"]);
        // An invalid certificate candidate cannot replace the active TLS config.
        let certificate = server.scratch.path().join("tls.pem");
        let original = fs::read(&certificate)?;
        fs::write(&certificate, "invalid certificate candidate")?;
        assert!(!server.reload()?);
        let _still_valid = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        fs::write(&certificate, original)?;
        assert!(server.reload()?);
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
