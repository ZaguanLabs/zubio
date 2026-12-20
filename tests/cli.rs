#![forbid(unsafe_code)]

mod common;

use std::process::Command;

fn cli() -> Command {
    Command::new(common::tool_binary("zubioctl"))
}

#[test]
fn cli_distinguishes_success_invalid_input_invocation_and_io()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let config = scratch.write("zubio.conf", include_str!("../config/zubio.example.conf"))?;
    assert_eq!(
        cli()
            .args(["check", "--schema-only", "--config"])
            .arg(&config)
            .status()?
            .code(),
        Some(0)
    );
    let missing = scratch.path().join("missing.conf");
    let missing_doctor = cli()
        .args(["doctor", "--json", "--config"])
        .arg(&missing)
        .output()?;
    assert_eq!(missing_doctor.status.code(), Some(3));
    let json: serde_json::Value = serde_json::from_slice(&missing_doctor.stdout)?;
    assert_eq!(json["local_checks_passed"], false);
    assert_eq!(json["diagnostics"][0]["code"], "E_CONFIG_READ");
    assert_eq!(
        cli()
            .args(["check", "--config"])
            .arg(missing)
            .output()?
            .status
            .code(),
        Some(3)
    );
    scratch.write("zubio.conf", "schema 999\n")?;
    let output = cli()
        .args(["check", "--json", "--config"])
        .arg(&config)
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["valid"], false);
    assert_eq!(
        cli()
            .args(["doctor", "--config"])
            .arg(&config)
            .output()?
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        cli()
            .args(["check", "--not-an-option"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        Command::new(env!("CARGO_BIN_EXE_zubio"))
            .arg("run")
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(cli().arg("doctor").output()?.status.code(), Some(2));
    Ok(())
}

#[test]
fn capacity_uses_shared_reservations_without_preflight() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let path = scratch.write(
        "capacity.conf",
        include_str!("../config/zubio.example.conf"),
    )?;
    let run = |args: &[&str]| {
        cli()
            .args(["capacity", "--json", "--config"])
            .arg(&path)
            .args(args)
            .output()
    };
    let proxy = run(&["--clients", "1", "--requests", "1", "--upstreams", "1"])?;
    assert!(proxy.status.success());
    let value: serde_json::Value = serde_json::from_slice(&proxy.stdout)?;
    assert_eq!(value["base_bytes"], 524288);
    assert_eq!(value["capacity"]["idle_client_ceiling"], 341);
    assert_eq!(value["capacity"]["idle_client_limit"], "buffered_bytes");
    assert_eq!(value["capacity"]["single_proxy_client_ceiling"], 128);
    let full = run(&[
        "--clients",
        "128",
        "--requests",
        "128",
        "--upstreams",
        "128",
    ])?;
    assert!(full.status.success());
    let value: serde_json::Value = serde_json::from_slice(&full.stdout)?;
    assert_eq!(value["remaining_bytes"], 0);
    let over = run(&["--clients", "342"])?;
    assert_eq!(over.status.code(), Some(1));
    let value: serde_json::Value = serde_json::from_slice(&over.stdout)?;
    assert_eq!(value["shortfall_bytes"], 131072);
    assert_eq!(value["exceeded"], serde_json::json!(["buffered_bytes"]));
    let max = run(&["--clients", "4294967295", "--upstreams", "4294967295"])?;
    assert_eq!(max.status.code(), Some(1));
    let value: serde_json::Value = serde_json::from_slice(&max.stdout)?;
    assert_eq!(value["base_bytes"], 2 * u64::from(u32::MAX) * 196608);
    assert_eq!(
        value["exceeded"],
        serde_json::json!(["connections", "upstream_connections", "buffered_bytes"])
    );
    let client = ["--clients", "2", "--grown-http2", "1"];
    assert_eq!(run(&client)?.status.code(), Some(1));
    std::fs::write(&path, include_str!("../config/zubio.example.conf").replace(
        "schema 1", "schema 1\nlimits {\n    http2_upload_window_bytes 131072\n    http2_upload_budget_bytes 65536\n}"
    ))?;
    let grown = run(&client)?;
    assert!(grown.status.success());
    let value: serde_json::Value = serde_json::from_slice(&grown.stdout)?;
    assert_eq!(value["total_bytes"], 458752);
    let full = run(&["--clients", "2", "--grown-http2", "2"])?;
    assert_eq!(full.status.code(), Some(1));
    let value: serde_json::Value = serde_json::from_slice(&full.stdout)?;
    assert_eq!(
        value["exceeded"],
        serde_json::json!(["http2_upload_budget_bytes"])
    );
    Ok(())
}

#[test]
fn doctor_is_local_read_only_redacted_and_reports_the_effective_fd_budget()
-> Result<(), Box<dyn std::error::Error>> {
    use std::{fs, io, net::TcpListener, os::unix::net::UnixListener};
    let scratch = common::Scratch::new()?;
    let launch = common::process_lock();
    let frontend = TcpListener::bind("127.0.0.1:0")?;
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let socket = scratch.path().join("private-backend.sock");
    let unix = UnixListener::bind(&socket)?;
    tcp.set_nonblocking(true)?;
    unix.set_nonblocking(true)?;
    fs::create_dir(scratch.path().join("runtime"))?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(
        scratch.path().join("runtime"),
        fs::Permissions::from_mode(0o700),
    )?;
    let index = scratch.write("public/index.html", "unchanged fixture data")?;
    let text = format!(
        r#"schema 1
runtime {{
    directory {:?}
}}
listener private_listener_name {}
upstream private_tcp_name http {{
    authority "private-backend.example.test"
    tcp {}
}}
upstream private_unix_name http {{
    authority "private-backend.example.test"
    unix {:?}
}}
site private-site.example.test {{
    origin "http://private-site.example.test"
    route / {{
        static {:?}
    }}
}}
"#,
        scratch.path().join("runtime"),
        frontend.local_addr()?,
        tcp.local_addr()?,
        socket,
        index.parent().ok_or("missing root")?
    );
    let config = scratch.write("doctor.conf", &text)?;
    let output = cli()
        .args(["doctor", "--json", "--config"])
        .arg(&config)
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["report_version"], 1);
    assert_eq!(json["local_checks_passed"], true);
    assert_eq!(json["service_health_checked"], false);
    assert_eq!(json["upstreams"][0]["transport"], "tcp");
    assert_eq!(
        json["upstreams"][0]["effective_write_access"],
        serde_json::Value::Null
    );
    assert_eq!(json["upstreams"][1]["socket_metadata_present"], true);
    assert_eq!(json["upstreams"][1]["effective_write_access"], true);
    assert!(json["resources"]["runtime_available_bytes"].is_u64());
    assert_eq!(json["resources"]["frontend_workers"], 1);
    assert_eq!(json["resources"]["capacity"]["socket_bytes"], 196608);
    assert_eq!(json["resources"]["capacity"]["request_bytes"], 131072);
    assert_eq!(json["resources"]["worker_queue_capacity"], 32);
    assert_eq!(json["resources"]["thread_planning_estimate"], 22);
    assert_eq!(json["resources"]["static_roots"], 1);
    assert_eq!(json["resources"]["static_fallback_routes"], 0);
    for secret in [
        "private_listener_name",
        "private_tcp_name",
        "private_unix_name",
        "private-backend.example.test",
        "private-site.example.test",
        "private-backend.sock",
    ] {
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
    }
    // The frontend is deliberately occupied; doctor must neither bind nor dial.
    assert_eq!(
        tcp.accept().err().ok_or("doctor dialled TCP")?.kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        unix.accept()
            .err()
            .ok_or("doctor dialled Unix socket")?
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read_dir(scratch.path().join("runtime"))?.count(), 0);
    assert_eq!(fs::read_to_string(&index)?, "unchanged fixture data");
    assert_eq!(fs::read_to_string(&config)?, text);
    let limited = Command::new("sh")
        .args([
            "-c",
            "ulimit -n 64 || exit 77; exec \"$@\"",
            "zubio-doctor-fixture",
        ])
        .arg(common::tool_binary("zubioctl"))
        .args(["doctor", "--json", "--config"])
        .arg(&config)
        .output()?;
    assert_eq!(limited.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&limited.stdout)?;
    assert_eq!(json["resources"]["nofile_soft"], 64);
    assert!(
        json["observations"]
            .as_array()
            .ok_or("missing observations")?
            .iter()
            .any(|o| o["code"] == "W_NOFILE_BUDGET")
    );
    if !rustix::process::geteuid().is_root() {
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o400))?;
        let denied = cli()
            .args(["doctor", "--json", "--config"])
            .arg(&config)
            .output()?;
        assert_eq!(denied.status.code(), Some(1));
        let json: serde_json::Value = serde_json::from_slice(&denied.stdout)?;
        assert!(
            json["diagnostics"]
                .as_array()
                .ok_or("missing diagnostics")?
                .iter()
                .any(|d| d["code"] == "E_SOCKET_ACCESS")
        );
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    }
    drop(launch);
    Ok(())
}

#[test]
fn snapshot_cli_maps_absolute_sources_and_rejects_a_second_root()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let source = scratch.write("etc/nginx/nginx.conf", "include /etc/nginx/site.conf;\n")?;
    scratch.write("etc/nginx/site.conf", "http { server { deny all; } }\n")?;
    let output = Command::new(common::tool_binary("zubio-migrate"))
        .args(["nginx", "--inspect", "--json", "--source"])
        .arg(&source)
        .arg("--snapshot-root")
        .arg(scratch.path())
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["report_version"], 2);
    assert_eq!(report["deployable"], false);
    assert_eq!(report["files"].as_array().ok_or("missing files")?.len(), 2);
    assert_eq!(report["files"][0]["path"], "/etc/nginx/nginx.conf");
    assert!(
        report["rules"]
            .as_array()
            .ok_or("missing rules")?
            .iter()
            .any(|r| r["directive"] == "deny" && r["parent"].is_number())
    );
    let conflict = Command::new(common::tool_binary("zubio-migrate"))
        .args(["nginx", "--inspect", "--source"])
        .arg(source)
        .arg("--snapshot-root")
        .arg(scratch.path())
        .arg("--root")
        .arg(scratch.path())
        .output()?;
    assert_eq!(conflict.status.code(), Some(2));
    Ok(())
}

#[test]
fn migration_requires_inspect_and_never_overwrites_reports_or_source()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let source = scratch.write("nginx.conf", "http { server { deny all; } }\n")?;
    let report = scratch.path().join("report.json");
    assert_eq!(
        Command::new(common::tool_binary("zubio-migrate"))
            .args(["nginx", "--source"])
            .arg(&source)
            .output()?
            .status
            .code(),
        Some(2)
    );
    let output = Command::new(common::tool_binary("zubio-migrate"))
        .args(["nginx", "--inspect", "--json", "--source"])
        .arg(&source)
        .arg("--report")
        .arg(&report)
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["deployable"], false);
    let original = std::fs::read(&report)?;
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&report)?.permissions().mode() & 0o077, 0);
    assert_eq!(
        Command::new(common::tool_binary("zubio-migrate"))
            .args(["nginx", "--inspect", "--source"])
            .arg(&source)
            .arg("--report")
            .arg(&report)
            .output()?
            .status
            .code(),
        Some(3)
    );
    assert_eq!(std::fs::read(report)?, original);
    assert_eq!(
        Command::new(common::tool_binary("zubio-migrate"))
            .args(["nginx", "--inspect", "--source"])
            .arg(&source)
            .arg("--report")
            .arg(&source)
            .output()?
            .status
            .code(),
        Some(3)
    );
    assert_eq!(
        std::fs::read_to_string(source)?,
        "http { server { deny all; } }\n"
    );
    Ok(())
}

#[test]
fn nonregular_configuration_inputs_do_not_block_on_fifos() -> Result<(), Box<dyn std::error::Error>>
{
    let scratch = common::Scratch::new()?;
    let fifo = scratch.path().join("config.fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )?;
    // An internal read call with O_NONBLOCK must reject a FIFO without a writer.
    assert!(zubio::config::load(&fifo).is_err());
    assert!(
        zubio_migrate::discovery::inspect(zubio_migrate::discovery::Options {
            kind: zubio_migrate::discovery::SourceKind::Nginx,
            source: fifo,
            root: Some(scratch.path().into()),
            snapshot_root: None,
            server_root: None,
            budgets: zubio_migrate::discovery::Budgets::default(),
        })
        .is_err()
    );
    Ok(())
}

#[test]
fn runtime_cli_excludes_operator_commands() -> Result<(), Box<dyn std::error::Error>> {
    let binary = env!("CARGO_BIN_EXE_zubio");
    let help = Command::new(binary).arg("--help").output()?;
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout)?;
    for command in ["check", "doctor", "status", "reload", "migrate", "verify"] {
        assert!(
            !help
                .lines()
                .any(|line| line.split_whitespace().next() == Some(command))
        );
        assert_eq!(
            Command::new(binary).arg(command).output()?.status.code(),
            Some(2)
        );
    }
    Ok(())
}

#[test]
fn runtime_cli_preserves_help_version_and_rejects_ambiguous_invocations()
-> Result<(), Box<dyn std::error::Error>> {
    let binary = env!("CARGO_BIN_EXE_zubio");
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["help"],
        vec!["help", "run"],
        vec!["help", "help"],
        vec!["run", "--help"],
        vec!["run", "-h"],
        vec!["run", "--config=unused", "--help"],
        vec!["run", "--help", "unused"],
        vec!["-hV"],
        vec!["run", "-hV"],
    ] {
        let output = Command::new(binary).args(&args).output()?;
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(output.stderr.is_empty(), "{args:?}");
        assert!(String::from_utf8(output.stdout)?.contains("Usage: zubio"));
    }
    for args in [["--version"], ["-V"], ["-Vh"]] {
        let output = Command::new(binary).args(args).output()?;
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        assert_eq!(
            output.stdout,
            concat!("zubio ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
        );
    }
    for args in [
        vec![],
        vec!["run"],
        vec!["run", "--config"],
        vec!["run", "--config="],
        vec!["run", "--config", ""],
        vec!["run", "--config", "--help"],
        vec!["run", "--config", "-bad"],
        vec!["run", "--config=x", "--config=y"],
        vec!["run", "--config=x", "--config", "--help"],
        vec!["run", "--config", "x", "--config", "y"],
        vec!["run", "--config=x", "unexpected"],
        vec!["run", "--config=x", "--", "unexpected"],
        vec!["run", "--", "--config=x"],
        vec!["run", "--version"],
        vec!["run", "--help=unexpected"],
        vec!["help", "run", "unexpected"],
        vec!["help", "--help"],
        vec!["--config=x", "run"],
        vec!["--", "run"],
    ] {
        let output = Command::new(binary).args(&args).output()?;
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(String::from_utf8(output.stderr)?.starts_with("E_CLI:"));
    }
    Ok(())
}

#[test]
fn runtime_cli_preserves_os_paths_and_reaches_native_validation()
-> Result<(), Box<dyn std::error::Error>> {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let scratch = common::Scratch::new()?;
    let filename = OsString::from_vec(b"-config-\xff.conf".to_vec());
    let config = scratch.path().join(&filename);
    std::fs::write(&config, "schema 999\n")?;
    let mut equals = OsString::from("--config=").into_vec();
    equals.extend(config.clone().into_os_string().into_vec());
    let mut relative = OsString::from("--config=").into_vec();
    relative.extend(filename.into_vec());
    for args in [
        vec![OsString::from("--config"), config.into_os_string()],
        vec![OsString::from_vec(equals), OsString::from("--")],
        vec![OsString::from_vec(relative)],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .current_dir(scratch.path())
            .arg("run")
            .args(args)
            .output()?;
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr)?;
        assert!(error.starts_with("E_IO:"));
        assert!(error.contains("configuration rejected"));
        assert!(!error.contains("E_CLI:"));
    }
    Ok(())
}

#[test]
fn runtime_cli_diagnostics_never_echo_untrusted_arguments() -> Result<(), Box<dyn std::error::Error>>
{
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    for args in [
        vec![OsString::from("\x1b[2Jprivate-argument\nforged log")],
        vec![
            OsString::from("run"),
            OsString::from_vec(b"\xff-private".to_vec()),
        ],
        vec![
            OsString::from("run"),
            OsString::from("--config=/private/config"),
            OsString::from("--config=/private/other"),
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .args(args)
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr)?;
        assert!(error.starts_with("E_CLI:"));
        assert!(!error.contains("private"));
        assert!(!error.contains('\x1b'));
    }
    Ok(())
}
