#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn standalone_cli_has_help_and_rejects_server_invocation() -> Result<(), Box<dyn std::error::Error>>
{
    let binary = env!("CARGO_BIN_EXE_zubioctl");
    assert!(
        Command::new(binary)
            .arg("--help")
            .output()?
            .status
            .success()
    );
    assert_eq!(
        Command::new(binary).arg("run").output()?.status.code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn errors_and_balancer_subcommands_validate_arguments_and_report_io_failures()
-> Result<(), Box<dyn std::error::Error>> {
    let binary = env!("CARGO_BIN_EXE_zubioctl");

    // Help succeeds for both subcommands.
    assert!(
        Command::new(binary)
            .args(["errors", "--help"])
            .output()?
            .status
            .success()
    );
    assert!(
        Command::new(binary)
            .args(["balancer", "--help"])
            .output()?
            .status
            .success()
    );

    // Missing required flags exit with usage code 2.
    assert_eq!(
        Command::new(binary).arg("errors").output()?.status.code(),
        Some(2)
    );
    assert_eq!(
        Command::new(binary)
            .args([
                "balancer", "--config", "/tmp/x", "--group", "g", "--member", "m"
            ])
            .output()?
            .status
            .code(),
        Some(2)
    );
    // Conflicting --enable and --disable exit with usage code 2.
    assert_eq!(
        Command::new(binary)
            .args([
                "balancer",
                "--config",
                "/tmp/x",
                "--group",
                "g",
                "--member",
                "m",
                "--enable",
                "--disable",
            ])
            .output()?
            .status
            .code(),
        Some(2)
    );

    // Missing configuration files fail cleanly with operational exit code 3.
    let missing = "/nonexistent/zubio-cli-test-missing.conf";
    assert_eq!(
        Command::new(binary)
            .args(["errors", "--config", missing])
            .output()?
            .status
            .code(),
        Some(3)
    );
    assert_eq!(
        Command::new(binary)
            .args([
                "balancer",
                "--config",
                missing,
                "--group",
                "cluster",
                "--member",
                "app",
                "--disable",
                "--weight",
                "5",
            ])
            .output()?
            .status
            .code(),
        Some(3)
    );
    Ok(())
}
