#![forbid(unsafe_code)]

mod common;

use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Daemon {
    address: SocketAddr,
    config: PathBuf,
    child: Child,
}

impl Daemon {
    fn start(
        scratch: &common::Scratch,
        config_body: impl FnOnce(SocketAddr, &str) -> String,
    ) -> Result<Self> {
        let launch = common::process_lock();
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reserved.local_addr()?;
        let runtime_dir = scratch.path().join("run");
        std::fs::create_dir_all(&runtime_dir)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700))?;
        let dir_str = runtime_dir.to_string_lossy().to_string();
        let config = scratch.write("zubio.conf", &config_body(address, &dir_str))?;
        drop(reserved);
        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .args(["run", "--config"])
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        drop(launch);
        let started = Instant::now();
        let mut child = child;
        while started.elapsed() < Duration::from_secs(5) {
            if let Ok(status) = zubioctl::control(&config, false)
                && status["ready"] == true
            {
                return Ok(Self {
                    address,
                    config,
                    child,
                });
            }
            if let Some(exit) = child.try_wait()? {
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
                }
                return Err(format!("zubio daemon exited early ({exit}): {stderr}").into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err("zubio daemon did not become ready".into())
    }

    async fn raw(&self, request: &[u8]) -> Result<String> {
        let mut socket = tokio::net::TcpStream::connect(self.address).await?;
        socket.write_all(request).await?;
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut out)).await??;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_status(
    daemon: &Daemon,
    predicate: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value> {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        if let Ok(status) = zubioctl::control(&daemon.config, false)
            && predicate(&status)
        {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("timed out waiting for expected status".into())
}

#[test]
fn config_validation_accepts_and_rejects_new_directives() -> Result {
    let scratch = common::Scratch::new()?;
    let dir = scratch.path().to_string_lossy();
    let valid = scratch.write(
        "valid.conf",
        &format!(
            r#"schema 1
runtime {{
    directory "{dir}"
}}
limits {{
    per_peer_requests_per_second 500
    http2_streams_per_connection 16
    http2_min_streams_per_connection 4
    http2_max_glitches 64
    http2_max_total_streams 500
}}
listener web 127.0.0.1:18080
upstream a http {{
    authority "app.test"
    tcp 127.0.0.1:18081
    pool {{
        connections 8
        min_connections 2
        full_connections 64
        idle_connections 4
        idle_decay_seconds 5
        reuse true
    }}
}}
upstream b http {{
    authority "app.test"
    tcp 127.0.0.1:18082
}}
upstream php fastcgi {{
    tcp 127.0.0.1:19001
    pool {{
        connections 4
        idle_connections 2
        reuse true
        idle_decay_seconds 10
    }}
}}
balancer cluster {{
    policy least_connections
    slowstart_seconds 15
    preserve_state_on_reload true
    member a weight 4
    member b backup
    health /health {{
        method GET
        interval_seconds 10
        fast_interval_seconds 2
        timeout_seconds 1
        passes 2
        fails 2
        drain_status 404
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{
        proxy cluster {{
            abort_on_close true
            underscore_headers strip
        }}
    }}
    exact /index.php {{
        fastcgi php {{
            script "/srv/app/index.php"
            script_name "/index.php"
            underscore_headers reject
        }}
    }}
}}
"#
        ),
    )?;
    assert!(zubio::config::load(&valid).is_ok());

    // Backup-only balancer must fail closed with E_BALANCER_MEMBER.
    let no_primary = scratch.write(
        "no_primary.conf",
        &format!(
            r#"schema 1
runtime {{
    directory "{dir}"
}}
listener web 127.0.0.1:18080
upstream a http {{
    authority "app.test"
    tcp 127.0.0.1:18081
}}
balancer cluster {{
    member a backup
}}
site "app.test" {{
    origin "http://app.test"
    route / {{
        proxy cluster
    }}
}}
"#
        ),
    )?;
    let diags = zubio::config::load(&no_primary)
        .err()
        .ok_or("expected backup-only balancer rejection")?;
    assert!(
        diags.iter().any(|d| d.code == "E_BALANCER_MEMBER"),
        "expected E_BALANCER_MEMBER, got {diags:?}"
    );

    // fast_interval_seconds smaller than timeout_seconds must fail closed with E_BALANCER_HEALTH.
    let bad_fast = scratch.write(
        "bad_fast.conf",
        &format!(
            r#"schema 1
runtime {{
    directory "{dir}"
}}
listener web 127.0.0.1:18080
upstream a http {{
    authority "app.test"
    tcp 127.0.0.1:18081
}}
balancer cluster {{
    member a
    health /health {{
        interval_seconds 10
        fast_interval_seconds 1
        timeout_seconds 2
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{
        proxy cluster
    }}
}}
"#
        ),
    )?;
    let diags = zubio::config::load(&bad_fast)
        .err()
        .ok_or("expected fast_interval rejection")?;
    assert!(
        diags.iter().any(|d| d.code == "E_BALANCER_HEALTH"),
        "expected E_BALANCER_HEALTH, got {diags:?}"
    );

    // Unpaired min_connections without full_connections must fail with E_POOL.
    let unpaired_min = scratch.write(
        "unpaired_min.conf",
        &format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web 127.0.0.1:18080
upstream a http {{
    authority "app.test"
    tcp 127.0.0.1:18081
    pool {{
        connections 4
        min_connections 1
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{ proxy a }}
}}
"#
        ),
    )?;
    let diags = zubio::config::load(&unpaired_min)
        .err()
        .ok_or("expected unpaired min_connections rejection")?;
    assert!(
        diags.iter().any(|d| d.code == "E_POOL"),
        "expected E_POOL, got {diags:?}"
    );

    // http2_min_streams_per_connection > http2_streams_per_connection fails closed.
    let bad_h2_min = scratch.write(
        "bad_h2_min.conf",
        &format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
limits {{
    http2_streams_per_connection 8
    http2_min_streams_per_connection 16
}}
listener web 127.0.0.1:18080
site "app.test" {{
    origin "http://app.test"
    route / {{ status 200 }}
}}
"#
        ),
    )?;
    let diags = zubio::config::load(&bad_h2_min)
        .err()
        .ok_or("expected http2_min_streams rejection")?;
    assert!(
        diags.iter().any(|d| d.code == "E_HTTP2_LIMIT"),
        "expected E_HTTP2_LIMIT, got {diags:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errors_ring_captures_and_redacts_bad_client_and_upstream_messages() -> Result {
    let scratch = common::Scratch::new()?;
    let bad_backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = bad_backend.local_addr()?;
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = bad_backend.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                // Ambiguous framing: leading-zero Content-Length triggers 502.
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0010\r\nConnection: close\r\n\r\n0123456789")
                    .await;
            });
        }
    });

    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web {addr}
upstream bad http {{
    authority "app.test"
    tcp {backend_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{ proxy bad }}
}}
"#
        )
    })?;

    // 1. Trigger malformed HTTP/1.1 request with sensitive headers.
    let bad_req = daemon
        .raw(b"GET /bad HTTP/1.1\nHost: app.test\nAuthorization: Bearer topsecret\nCookie: s=xyz\n\n")
        .await?;
    assert!(bad_req.starts_with("HTTP/1.1 400 "));

    // 2. Trigger upstream leading-zero Content-Length rejection (502).
    let bad_res = daemon
        .raw(b"GET /upstream HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(bad_res.starts_with("HTTP/1.1 502 "));

    let report = zubioctl::errors(&daemon.config)?;
    let client_errs = report["client_request_errors"]
        .as_array()
        .ok_or("missing client_request_errors")?;
    assert!(!client_errs.is_empty());
    let snippet = client_errs[0]["snippet"].as_str().unwrap_or("");
    assert!(!snippet.contains("topsecret"));
    assert!(!snippet.contains("s=xyz"));
    assert!(snippet.contains("Authorization: [redacted]"));
    assert!(snippet.contains("Cookie: [redacted]"));

    let upstream_errs = report["upstream_response_errors"]
        .as_array()
        .ok_or("missing upstream_response_errors")?;
    assert!(!upstream_errs.is_empty());
    assert_eq!(upstream_errs[0]["status"], 502);
    assert_eq!(upstream_errs[0]["reason"], "ambiguous_response_framing");

    backend_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balancer_backup_drain_status_cli_admin_and_reload_state_preservation() -> Result {
    let scratch = common::Scratch::new()?;
    let primary_drain = Arc::new(AtomicBool::new(false));
    let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let primary_addr = primary_listener.local_addr()?;
    let drain_flag = primary_drain.clone();
    let primary_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = primary_listener.accept().await {
            let drain_flag = drain_flag.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let response = if req.starts_with("GET /health ") {
                    if drain_flag.load(Ordering::Acquire) {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .as_slice()
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .as_slice()
                    }
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nprimary"
                        .as_slice()
                };
                let _ = stream.write_all(response).await;
            });
        }
    });

    let backup_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backup_addr = backup_listener.local_addr()?;
    let backup_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = backup_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbackup",
                    )
                    .await;
            });
        }
    });

    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web {addr}
upstream first http {{
    authority "app.test"
    tcp {primary_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
upstream second http {{
    authority "app.test"
    tcp {backup_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
balancer cluster {{
    policy least_connections
    preserve_state_on_reload true
    slowstart_seconds 1
    member first weight 2
    member second backup
    health /health {{
        method GET
        interval_seconds 1
        fast_interval_seconds 1
        timeout_seconds 1
        passes 1
        fails 1
        drain_status 404
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{ proxy cluster }}
}}
"#
        )
    })?;

    // Primary serves traffic while healthy; backup stays idle.
    let res = daemon
        .raw(b"GET /work HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(res.ends_with("primary"), "expected primary, got {res}");

    // Disable primary by upstream name over control.sock -> backup activates.
    let updated = zubioctl::balancer(&daemon.config, "cluster", "first", false, None)?;
    assert_eq!(updated["updated"], true);
    assert_eq!(updated["member"]["enabled"], false);
    let res = daemon
        .raw(b"GET /work HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(res.ends_with("backup"), "expected backup, got {res}");

    // Reload must preserve disabled state because preserve_state_on_reload is true.
    let reloaded = zubioctl::control(&daemon.config, true)?;
    assert_eq!(reloaded["reloaded"], true);
    let status = zubioctl::control(&daemon.config, false)?;
    assert_eq!(status["balancers"][0]["policy"], "least_connections");
    assert_eq!(status["balancers"][0]["members"][0]["enabled"], false);
    assert_eq!(status["balancers"][0]["members"][1]["backup"], true);

    // Re-enable primary with new runtime weight via control.sock.
    let updated = zubioctl::balancer(&daemon.config, "cluster", "first", true, Some(5))?;
    assert_eq!(updated["member"]["enabled"], true);
    assert_eq!(updated["member"]["weight"], 5);
    let res = daemon
        .raw(b"GET /work HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(res.ends_with("primary"), "expected primary, got {res}");

    // Trigger backend self-drain via 404 on /health -> backup takes over automatically.
    primary_drain.store(true, Ordering::Release);
    let _ = wait_status(&daemon, |s| {
        s["balancers"][0]["members"][0]["draining"] == true
    })
    .await?;
    let res = daemon
        .raw(b"GET /work HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(
        res.ends_with("backup"),
        "expected backup while primary draining, got {res}"
    );

    primary_task.abort();
    backup_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_hints_forward_on_http11_and_suppress_on_http10() -> Result {
    let scratch = common::Scratch::new()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = listener.local_addr()?;
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload; as=style\r\nX-Internal: drop\r\n\r\n",
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(30)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web {addr}
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{ proxy app }}
}}
"#
        )
    })?;

    let h11 = daemon
        .raw(b"GET /page HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(
        h11.starts_with("HTTP/1.1 103 Early Hints\r\n"),
        "expected 103 Early Hints prefix, got {h11}"
    );
    assert!(h11.contains("link: </app.css>; rel=preload; as=style\r\n"));
    assert!(!h11.contains("X-Internal"));
    assert!(h11.contains("HTTP/1.1 200 OK\r\n") && h11.ends_with("ok"));

    // HTTP/1.0 clients must not receive 1xx interim responses.
    let h10 = daemon
        .raw(b"GET /page HTTP/1.0\r\nHost: app.test\r\n\r\n")
        .await?;
    assert!(
        !h10.contains("103 Early Hints"),
        "HTTP/1.0 must not receive 103, got {h10}"
    );
    assert!(h10.starts_with("HTTP/1.0 200 ") && h10.ends_with("ok"));

    backend_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abort_on_close_cancels_slow_http1_upstream_immediately() -> Result {
    let scratch = common::Scratch::new()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = listener.local_addr()?;
    let cancelled = Arc::new(AtomicUsize::new(0));
    let cancelled_clone = cancelled.clone();
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cancelled = cancelled_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                // Wait for upstream cancellation EOF rather than sending a response.
                let mut probe = [0u8; 16];
                if let Ok(Ok(0) | Err(_)) =
                    tokio::time::timeout(Duration::from_secs(5), stream.read(&mut probe)).await
                {
                    cancelled.fetch_add(1, Ordering::AcqRel);
                }
            });
        }
    });

    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web {addr}
upstream slow http {{
    authority "app.test"
    tcp {backend_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{
        proxy slow {{
            abort_on_close true
        }}
    }}
}}
"#
        )
    })?;

    let mut client = tokio::net::TcpStream::connect(daemon.address).await?;
    client
        .write_all(b"GET /slow HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    tokio::time::sleep(Duration::from_millis(80)).await;
    // Cleanly close client socket while upstream is still working.
    client.shutdown().await?;
    drop(client);

    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(2) {
        if cancelled.load(Ordering::Acquire) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        cancelled.load(Ordering::Acquire),
        1,
        "expected upstream to be aborted immediately after client EOF"
    );

    backend_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_idle_connection_recovers_and_swrate_metrics_populate() -> Result {
    let scratch = common::Scratch::new()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = listener.local_addr()?;
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_clone = conn_count.clone();
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let id = conn_clone.fetch_add(1, Ordering::AcqRel);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                // Claim keep-alive, then immediately close after first connection
                // so the pooled idle socket goes stale before the next request.
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                if id == 0 {
                    let _ = stream.shutdown().await;
                    drop(stream);
                } else {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            });
        }
    });

    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web {addr}
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
    pool {{
        connections 4
        idle_connections 2
        reuse true
        idle_timeout_seconds 30
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{ proxy app }}
}}
"#
        )
    })?;

    let first = daemon
        .raw(b"GET /one HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(first.starts_with("HTTP/1.1 200 ") && first.ends_with("ok"));

    // Immediate second request hits either stale-idle recovery or fresh dial
    // without surfacing a spurious 502.
    let second = daemon
        .raw(b"GET /two HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(
        second.starts_with("HTTP/1.1 200 ") && second.ends_with("ok"),
        "expected transparent recovery, got {second}"
    );

    let status = zubioctl::control(&daemon.config, false)?;
    assert_eq!(status["pools"][0]["responses_complete"], 2);
    assert!(status["pools"][0]["avg_connect_us"].as_u64().is_some());
    assert!(status["pools"][0]["avg_ttfb_us"].as_u64().is_some());
    assert!(status["pools"][0]["stale_idle_retries"].as_u64().is_some());

    backend_task.abort();
    Ok(())
}

fn fcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
    let len = u16::try_from(content.len()).unwrap_or(u16::MAX);
    let [hi, lo] = len.to_be_bytes();
    let mut out = Vec::with_capacity(8 + content.len());
    out.extend_from_slice(&[1, kind, 0, 1, hi, lo, 0, 0]);
    out.extend_from_slice(content);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fastcgi_keep_conn_reuses_socket_sequentially_and_evicts_peer_closed_idle() -> Result {
    let scratch = common::Scratch::new()?;
    let script = scratch.write("index.php", "<?php echo 'ok';")?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fcgi_addr = listener.local_addr()?;
    let accepts = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let close_after = Arc::new(AtomicUsize::new(4));
    let accepts_c = accepts.clone();
    let requests_c = requests.clone();
    let close_after_c = close_after.clone();
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let conn_id = accepts_c.fetch_add(1, Ordering::AcqRel) + 1;
            let requests = requests_c.clone();
            let close_after = close_after_c.clone();
            tokio::spawn(async move {
                loop {
                    let mut hdr = [0u8; 8];
                    if stream.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    if hdr[1] != 1 {
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                    let pad = usize::from(hdr[6]);
                    let mut begin = vec![0u8; len + pad];
                    if stream.read_exact(&mut begin).await.is_err() {
                        break;
                    }
                    let keep_conn = (begin.get(2).copied().unwrap_or(0) & 1) != 0;
                    loop {
                        if stream.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                        let pad = usize::from(hdr[6]);
                        let mut skip = vec![0u8; len + pad];
                        if stream.read_exact(&mut skip).await.is_err() {
                            return;
                        }
                        if hdr[1] == 5 && len == 0 {
                            break;
                        }
                    }
                    let seq = requests.fetch_add(1, Ordering::AcqRel) + 1;
                    let body = format!("conn={conn_id} req={seq}");
                    let stdout = format!(
                        "Status: 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let mut wire = fcgi_record(6, stdout.as_bytes());
                    wire.extend(fcgi_record(6, b""));
                    wire.extend(fcgi_record(3, &[0; 8]));
                    if stream.write_all(&wire).await.is_err() {
                        break;
                    }
                    if !keep_conn || seq == close_after.load(Ordering::Acquire) {
                        let _ = stream.shutdown().await;
                        break;
                    }
                }
            });
        }
    });

    let script_str = script.to_string_lossy().to_string();
    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web {addr}
upstream php fastcgi {{
    tcp {fcgi_addr}
    pool {{
        connections 2
        idle_connections 2
        reuse true
        idle_timeout_seconds 30
    }}
}}
site "php.test" {{
    origin "http://php.test"
    exact /index.php {{
        fastcgi php {{
            script "{script_str}"
            script_name "/index.php"
        }}
    }}
}}
"#
        )
    })?;

    for expected_seq in 1..=4 {
        let res = daemon
            .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(
            res.starts_with("HTTP/1.1 200 ") && res.contains(&format!("conn=1 req={expected_seq}")),
            "expected conn=1 req={expected_seq}, got {res}"
        );
    }
    assert_eq!(accepts.load(Ordering::Acquire), 1);
    let status = zubioctl::control(&daemon.config, false)?;
    assert_eq!(status["pools"][0]["connects"], 1);
    assert_eq!(status["pools"][0]["reuses"], 3);

    // Backend closed socket after req=4; give FIN a moment to arrive, then send req=5.
    // Zubio must detect EOF before writing any request bytes and dial conn=2 cleanly.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let res5 = daemon
        .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(
        res5.starts_with("HTTP/1.1 200 ") && res5.contains("conn=2 req=5"),
        "expected clean fresh dial conn=2 req=5, got {res5}"
    );
    assert_eq!(accepts.load(Ordering::Acquire), 2);
    let status = zubioctl::control(&daemon.config, false)?;
    assert_eq!(status["pools"][0]["connects"], 2);
    assert_eq!(status["pools"][0]["reuses"], 3);
    assert_eq!(status["pools"][0]["idle"], 1);

    backend_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_balancer_wait_claims_first_free_member_and_idle_decay_trims_surplus() -> Result {
    let scratch = common::Scratch::new()?;
    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let slow_addr = slow_listener.local_addr()?;
    let slow_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = slow_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(450)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                    )
                    .await;
            });
        }
    });

    let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fast_addr = fast_listener.local_addr()?;
    let fast_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = fast_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(60)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfast",
                    )
                    .await;
            });
        }
    });

    let keepalive_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let keepalive_addr = keepalive_listener.local_addr()?;
    let keepalive_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = keepalive_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            if stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web {addr}
upstream slow http {{
    authority "app.test"
    tcp {slow_addr}
    pool {{
        connections 1
        waiting_requests 4
        reuse false
        idle_connections 0
    }}
}}
upstream fast http {{
    authority "app.test"
    tcp {fast_addr}
    pool {{
        connections 1
        waiting_requests 4
        reuse false
        idle_connections 0
    }}
}}
upstream bursty http {{
    authority "app.test"
    tcp {keepalive_addr}
    pool {{
        connections 4
        idle_connections 4
        reuse true
        idle_timeout_seconds 60
        idle_decay_seconds 1
    }}
}}
balancer cluster {{
    policy round_robin
    member slow weight 1
    member fast weight 1
}}
site "app.test" {{
    origin "http://app.test"
    route /balanced {{ proxy cluster }}
    route /burst {{ proxy bursty }}
}}
"#
        )
    })?;

    // 1. Shared balancer waiting: 3 concurrent requests across two 1-conn members.
    // Req 1 takes `slow` (450ms), Req 2 takes `fast` (60ms); Req 3 waits at the
    // group level and must claim `fast` as soon as it frees (well before 450ms).
    let addr = daemon.address;
    let send_one = |path: &'static str| async move {
        let started = Instant::now();
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        Ok::<(String, Duration), io::Error>((
            String::from_utf8_lossy(&out).into_owned(),
            started.elapsed(),
        ))
    };
    let (r1, r2, r3) = tokio::try_join!(
        send_one("/balanced"),
        send_one("/balanced"),
        send_one("/balanced")
    )?;
    let bodies: Vec<&str> = [&r1.0, &r2.0, &r3.0]
        .iter()
        .map(|res| res.rsplit("\r\n\r\n").next().unwrap_or(""))
        .collect();
    let fast_count = bodies.iter().filter(|&&b| b == "fast").count();
    let slow_count = bodies.iter().filter(|&&b| b == "slow").count();
    assert_eq!(
        (fast_count, slow_count),
        (2, 1),
        "shared balancer queue should route the 3rd request to the first-freed fast member, got {bodies:?}"
    );
    let fast_max = [(&r1.0, r1.1), (&r2.0, r2.1), (&r3.0, r3.1)]
        .into_iter()
        .filter(|(res, _)| res.ends_with("fast"))
        .map(|(_, d)| d)
        .max()
        .unwrap_or_default();
    assert!(
        fast_max < Duration::from_millis(350),
        "both fast requests should finish well before slow's 450ms; got {fast_max:?}"
    );

    // 2. Exponential idle-pool decay: build 4 idle sockets with 60s idle timeout
    // and 1s idle_decay_seconds; verify quiet surplus trims promptly.
    let _ = tokio::try_join!(
        send_one("/burst"),
        send_one("/burst"),
        send_one("/burst"),
        send_one("/burst")
    )?;
    let burst_status = wait_status(&daemon, |s| {
        s["pools"]
            .as_array()
            .is_some_and(|ps| ps.iter().any(|p| p["idle"] == 4))
    })
    .await?;
    assert!(
        burst_status["pools"]
            .as_array()
            .is_some_and(|ps| ps.iter().any(|p| p["idle"] == 4))
    );
    let decayed_status = wait_status(&daemon, |s| {
        s["pools"].as_array().is_some_and(|ps| {
            ps.iter().any(|p| {
                p["idle_decayed"].as_u64().unwrap_or(0) > 0 && p["idle"].as_u64().unwrap_or(4) < 4
            })
        })
    })
    .await?;
    assert!(
        decayed_status["idle_pool_retirements"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    slow_task.abort();
    fast_task.abort();
    keepalive_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dynamic_min_connections_caps_low_load_concurrency() -> Result {
    let scratch = common::Scratch::new()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = listener.local_addr()?;
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let active_c = active.clone();
    let peak_c = peak.clone();
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let active = active_c.clone();
            let peak = peak_c.clone();
            tokio::spawn(async move {
                let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                peak.fetch_max(cur, Ordering::AcqRel);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                active.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });

    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
listener web {addr}
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
    pool {{
        connections 4
        min_connections 1
        full_connections 10
        waiting_requests 4
        reuse false
        idle_connections 0
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route / {{ proxy app }}
}}
"#
        )
    })?;

    let (r1, r2) = tokio::try_join!(
        daemon.raw(b"GET /a HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"),
        daemon.raw(b"GET /b HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"),
    )?;
    assert!(r1.starts_with("HTTP/1.1 200 ") && r2.starts_with("HTTP/1.1 200 "));
    assert_eq!(
        peak.load(Ordering::Acquire),
        1,
        "at low global load (2 < full_connections 10), dynamic limit should hold concurrency at min_connections=1"
    );
    let status = zubioctl::control(&daemon.config, false)?;
    assert!(
        status["pools"][0]["queue"]["completed"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    backend_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_hardening_underscore_headers_leading_zero_cl_and_peer_rate_limit() -> Result {
    let scratch = common::Scratch::new()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = listener.local_addr()?;
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let has_underscore = head.contains("x_evil:");
                let has_clean = head.contains("x-clean:");
                let body = format!("underscore={has_underscore} clean={has_clean}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });

    let daemon = Daemon::start(&scratch, |addr, dir| {
        format!(
            r#"schema 1
runtime {{ directory "{dir}" }}
limits {{
    per_peer_requests_per_second 5
}}
listener web {addr}
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
site "app.test" {{
    origin "http://app.test"
    route /strip {{
        proxy app {{
            underscore_headers strip
        }}
    }}
    route /reject {{
        proxy app {{
            underscore_headers reject
        }}
    }}
    route /ok {{
        status 200
    }}
}}
"#
        )
    })?;

    // 1. underscore_headers strip removes X_Evil while preserving X-Clean.
    let stripped = daemon
        .raw(
            b"GET /strip HTTP/1.1\r\nHost: app.test\r\nX_Evil: bad\r\nX-Clean: yes\r\nConnection: close\r\n\r\n",
        )
        .await?;
    assert!(
        stripped.starts_with("HTTP/1.1 200 ") && stripped.ends_with("underscore=false clean=true"),
        "expected X_Evil stripped, got {stripped}"
    );

    // 2. underscore_headers reject returns 400 when any header name has '_'.
    let rejected = daemon
        .raw(b"GET /reject HTTP/1.1\r\nHost: app.test\r\nX_Evil: bad\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(
        rejected.starts_with("HTTP/1.1 400 "),
        "expected 400 on underscore header, got {rejected}"
    );

    // 3. Frontend leading-zero Content-Length is rejected with 400 and recorded in ErrorRing.
    let bad_cl = daemon
        .raw(
            b"POST /ok HTTP/1.1\r\nHost: app.test\r\nContent-Length: 05\r\nConnection: close\r\n\r\nhello",
        )
        .await?;
    assert!(
        bad_cl.starts_with("HTTP/1.1 400 "),
        "expected 400 on leading-zero Content-Length, got {bad_cl}"
    );
    let report = zubioctl::errors(&daemon.config)?;
    assert!(
        report["client_request_errors"]
            .as_array()
            .is_some_and(|errs| errs.iter().any(|e| e["reason"] == "invalid_content_length")),
        "expected invalid_content_length in error ring, got {report}"
    );

    // 4. Sliding-window per_peer_requests_per_second persists across Connection: close
    // reconnects and recovers after the two-bucket window clears.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let mut ok_count = 0usize;
    let mut limited_count = 0usize;
    for _ in 0..7 {
        let res = daemon
            .raw(b"GET /ok HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
            .await?;
        if res.starts_with("HTTP/1.1 200 ") {
            ok_count += 1;
        } else if res.starts_with("HTTP/1.1 429 ") {
            limited_count += 1;
        }
    }
    assert_eq!(
        ok_count, 5,
        "expected 5 admitted requests under 5 req/s cap"
    );
    assert_eq!(limited_count, 2, "expected 2 rate-limited 429 responses");
    let status = zubioctl::control(&daemon.config, false)?;
    assert_eq!(status["admission_rejections"]["per_peer_request_rate"], 2);

    // Wait past the 1s sliding window decay and confirm requests are admitted again.
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let recovered = daemon
        .raw(b"GET /ok HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(
        recovered.starts_with("HTTP/1.1 200 "),
        "expected rate-limit recovery after 1s window, got {recovered}"
    );

    backend_task.abort();
    Ok(())
}
