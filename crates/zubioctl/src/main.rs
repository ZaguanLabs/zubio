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
    /// Explain an unauthenticated synthetic request locally. Outputs JSON.
    Explain {
        #[arg(long)]
        config: PathBuf,
        #[command(flatten)]
        request: zubioctl::explain::Request,
    },
    /// Compare synthetic requests across two configs. Exit 1 for changes.
    Diff {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        /// JSON array of 1..256 synthetic requests, at most 256 KiB.
        #[arg(long)]
        cases: PathBuf,
    },
    /// Estimate global admission against a hypothetical workload, without preflight.
    Capacity {
        #[arg(long)]
        config: PathBuf,
        /// Frontend sockets, including idle clients.
        #[arg(long, default_value_t = 0)]
        clients: u32,
        /// Ordinary active requests, counting each HTTP/2 stream separately.
        #[arg(long, default_value_t = 0)]
        requests: u32,
        /// Upstream sockets, including idle pooled connections.
        #[arg(long, default_value_t = 0)]
        upstreams: u32,
        /// Clients retaining a larger HTTP/2 window, including idle connections.
        #[arg(long, default_value_t = 0)]
        grown_http2: u32,
        #[arg(long)]
        json: bool,
    },
    /// Query private local readiness and counters.
    Status {
        #[arg(long)]
        config: PathBuf,
    },
    /// Explain cumulative admission failures from the private status socket.
    Diagnose {
        #[arg(long)]
        config: PathBuf,
    },
    /// Show recent bounded malformed request and upstream response captures.
    Errors {
        #[arg(long)]
        config: PathBuf,
    },
    /// Enable, disable, or reweight a balancer member on the running daemon.
    Balancer {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        group: String,
        /// Member upstream name or zero-based index.
        #[arg(long)]
        member: String,
        #[arg(long, conflicts_with = "disable", required_unless_present = "disable")]
        enable: bool,
        #[arg(long, conflicts_with = "enable", required_unless_present = "enable")]
        disable: bool,
        #[arg(long)]
        weight: Option<u16>,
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
        Command::Explain { config, request } => {
            let config = zubioctl::explain::load(&config)?;
            let table = zubio::server::selection::Table::new(&config);
            print_json(&request.explain(&table, config.limits())?)?;
            Ok(0)
        }
        Command::Diff {
            config,
            candidate,
            cases,
        } => {
            let report = zubioctl::explain::compare(&config, &candidate, &cases)?;
            print_json(&report)?;
            Ok(u8::from(report.changed()))
        }
        Command::Capacity {
            config: path,
            clients,
            requests,
            upstreams,
            grown_http2,
            json,
        } => {
            let config = match config::load(&path) {
                Ok(config) => config,
                Err(diagnostics) => {
                    let code = if diagnostics.iter().any(|d| d.code == "E_CONFIG_READ") {
                        3
                    } else {
                        1
                    };
                    if json {
                        print_json(&CheckResult {
                            valid: false,
                            preflight: false,
                            diagnostics,
                        })?;
                    } else {
                        for diagnostic in &diagnostics {
                            writeln!(io::stderr().lock(), "{diagnostic}")?;
                        }
                    }
                    return Ok(code);
                }
            };
            let estimate = zubioctl::capacity::Estimate::new(
                config.limits(),
                clients,
                requests,
                upstreams,
                grown_http2,
            );
            if json {
                print_json(&estimate)?;
            } else {
                write!(io::stdout().lock(), "{estimate}")?;
            }
            Ok(u8::from(!estimate.exceeded.is_empty()))
        }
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
        Command::Diagnose { config } => {
            let status = zubioctl::control(&config, false)?;
            zubioctl::capacity::diagnose(&status, io::stdout().lock())?;
            Ok(0)
        }
        Command::Errors { config } => {
            print_json(&zubioctl::errors(&config)?)?;
            Ok(0)
        }
        Command::Balancer {
            config,
            group,
            member,
            enable,
            disable,
            weight,
        } => {
            if enable == disable {
                return Err(io::Error::other(
                    "specify exactly one of --enable or --disable",
                ));
            }
            let result = zubioctl::balancer(&config, &group, &member, enable, weight)?;
            let ok = result.get("updated").and_then(serde_json::Value::as_bool) == Some(true);
            print_json(&result)?;
            Ok(if ok { 0 } else { 1 })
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
