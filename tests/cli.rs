#![forbid(unsafe_code)]

mod common;

use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_zubio"))
}

#[test]
fn cli_distinguishes_success_invalid_input_invocation_and_io()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let config = scratch.write("zubio.toml", include_str!("../config/zubio.example.toml"))?;
    assert_eq!(
        cli()
            .args(["check", "--schema-only", "--config"])
            .arg(&config)
            .status()?
            .code(),
        Some(0)
    );
    let missing = scratch.path().join("missing.toml");
    assert_eq!(
        cli()
            .args(["check", "--config"])
            .arg(missing)
            .output()?
            .status
            .code(),
        Some(3)
    );
    scratch.write("zubio.toml", "schema_version = 999\n")?;
    let output = cli()
        .args(["check", "--json", "--config"])
        .arg(&config)
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["valid"], false);
    assert_eq!(
        cli()
            .args(["check", "--not-an-option"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(cli().arg("run").output()?.status.code(), Some(2));
    Ok(())
}

#[test]
fn snapshot_cli_maps_absolute_sources_and_rejects_a_second_root()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let source = scratch.write("etc/nginx/nginx.conf", "include /etc/nginx/site.conf;\n")?;
    scratch.write("etc/nginx/site.conf", "http { server { deny all; } }\n")?;
    let output = cli()
        .args(["migrate", "nginx", "--inspect", "--json", "--source"])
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
    let conflict = cli()
        .args(["migrate", "nginx", "--inspect", "--source"])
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
        cli()
            .args(["migrate", "nginx", "--source"])
            .arg(&source)
            .output()?
            .status
            .code(),
        Some(2)
    );
    let output = cli()
        .args(["migrate", "nginx", "--inspect", "--json", "--source"])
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
        cli()
            .args(["migrate", "nginx", "--inspect", "--source"])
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
        cli()
            .args(["migrate", "nginx", "--inspect", "--source"])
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
        zubio::discovery::inspect(zubio::discovery::Options {
            kind: zubio::discovery::SourceKind::Nginx,
            source: fifo,
            root: Some(scratch.path().into()),
            snapshot_root: None,
            server_root: None,
            budgets: zubio::discovery::Budgets::default(),
        })
        .is_err()
    );
    Ok(())
}
