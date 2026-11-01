#![forbid(unsafe_code)]

use std::process::Command;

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
