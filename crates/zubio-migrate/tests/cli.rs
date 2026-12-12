#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn alias_type_input_is_explicit_and_apache_only() -> Result<(), Box<dyn std::error::Error>> {
    let binary = env!("CARGO_BIN_EXE_zubio-migrate");
    let help = Command::new(binary).args(["apache", "--help"]).output()?;
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout)?.contains("--apache-alias-targets"));
    let output = Command::new(binary)
        .args([
            "nginx",
            "--source",
            "/must-not-read-source",
            "--apache-alias-targets",
            "/must-not-read-types",
            "--inspect",
            "--json",
        ])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8(output.stderr)?.starts_with("E_ARGUMENT:"));
    Ok(())
}

#[test]
fn standalone_cli_has_help_and_rejects_server_invocation() -> Result<(), Box<dyn std::error::Error>>
{
    let binary = env!("CARGO_BIN_EXE_zubio-migrate");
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
