#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};
use zubio::{config, diagnostic::Diagnostic};
#[derive(Parser)]
#[command(version, about = "Local Zubio administration and deployment checks")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Query private local readiness and counters.
    Status {
        #[arg(long)]
        config: PathBuf,
    },
    /// Prepare and atomically publish a configuration/certificate generation.
    Reload {
        #[arg(long)]
        config: PathBuf,
    },
    /// Atomically reopen configured access and error log files after rotation.
    ReopenLogs {
        #[arg(long)]
        config: PathBuf,
    },
    /// Validate configuration and preflight local resources; never bind or connect.
    Check {
        #[arg(long)]
        config: PathBuf,
        /// Validate syntax/semantics only, without checking local deployment files.
        #[arg(long)]
        schema_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Diagnose local deployment files, certificates and budgets without connecting.
    Doctor {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct CheckResult {
    valid: bool,
    preflight: bool,
    diagnostics: Vec<Diagnostic>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = execute(cli.command);
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            // I/O errors contain no source contents; escape paths/control characters.
            eprintln!("E_IO: {}", e.to_string().escape_debug());
            ExitCode::from(3)
        }
    }
}

fn execute(command: Command) -> io::Result<u8> {
    match command {
        Command::Doctor { config, json } => {
            let report = zubioctl::doctor::inspect(&config);
            let code = if report.diagnostics.iter().any(|d| d.code == "E_CONFIG_READ") {
                3
            } else if report.local_checks_passed {
                0
            } else {
                1
            };
            if json {
                print_json(&report)?;
            } else {
                let mut stdout = io::stdout().lock();
                write!(stdout, "{report}")?;
            }
            Ok(code)
        }
        Command::Status { config } => {
            print_json(&zubioctl::control(&config, false)?)?;
            Ok(0)
        }
        Command::Reload { config } => {
            let result = zubioctl::control(&config, true)?;
            let ok = result.get("reloaded").and_then(serde_json::Value::as_bool) == Some(true);
            print_json(&result)?;
            Ok(if ok { 0 } else { 1 })
        }
        Command::ReopenLogs { config } => {
            let result = zubioctl::reopen_logs(&config)?;
            let ok = result.get("reopened").and_then(serde_json::Value::as_bool) == Some(true);
            print_json(&result)?;
            Ok(if ok { 0 } else { 1 })
        }
        Command::Check {
            config: path,
            schema_only,
            json,
        } => {
            let result = config::load(&path).and_then(|config| {
                if schema_only {
                    Ok(())
                } else {
                    config.preflight()
                }
            });
            let valid = result.is_ok();
            let diagnostics = result.err().unwrap_or_default();
            let read_failure = diagnostics.iter().any(|d| d.code == "E_CONFIG_READ");
            let output = CheckResult {
                valid,
                preflight: !schema_only,
                diagnostics,
            };
            if json {
                print_json(&output)?;
            } else {
                let mut stdout = io::stdout().lock();
                for diagnostic in &output.diagnostics {
                    writeln!(stdout, "{diagnostic}")?;
                }
                if valid {
                    writeln!(
                        stdout,
                        "configuration valid ({})",
                        if schema_only {
                            "schema only; deployment resources not checked"
                        } else {
                            "local preflight; no listeners bound or upstreams dialed"
                        }
                    )?;
                }
            }
            Ok(if read_failure {
                3
            } else if valid {
                0
            } else {
                1
            })
        }
    }
}

fn print_json(value: &impl Serialize) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, value)?;
    writeln!(stdout)
}
