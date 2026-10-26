#![forbid(unsafe_code)]

use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use zubio::{
    config,
    diagnostic::Diagnostic,
    discovery::{self, Budgets, Options, SourceKind},
};

#[derive(Parser)]
#[command(
    version,
    about = "Zubio web server and conservative configuration migration"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compare an explicit read-only corpus using each case's public Host/SNI.
    Verify {
        /// Numeric-IP HTTP(S) connection URL, without a path or credentials.
        #[arg(long)]
        baseline: String,
        /// Numeric-IP HTTP(S) connection URL, without a path or credentials.
        #[arg(long)]
        candidate: String,
        #[arg(long)]
        cases: PathBuf,
        /// Explicit PEM trust roots, required for HTTPS; certificate checks stay enabled.
        #[arg(long)]
        ca_file: Option<PathBuf>,
        /// Save a redacted result to a new 0600 file; never overwrite.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Start the currently implemented handlers after full local preflight.
    Run {
        #[arg(long)]
        config: PathBuf,
    },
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
    /// Inspect source configuration without executing directives or converting sites.
    Migrate {
        #[arg(value_enum)]
        server: Server,
        #[arg(long)]
        source: PathBuf,
        /// Explicit containment root for included files (default: source parent).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Read original absolute paths beneath this physical snapshot directory.
        #[arg(long, conflicts_with = "root")]
        snapshot_root: Option<PathBuf>,
        /// Actual Apache ServerRoot for relative includes when not declared literally.
        #[arg(long)]
        server_root: Option<PathBuf>,
        #[arg(long, required = true)]
        inspect: bool,
        /// Write a redacted JSON report to a new file; never overwrite.
        #[arg(long)]
        report: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Server {
    Apache,
    Nginx,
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
        Command::Verify {
            baseline,
            candidate,
            cases,
            ca_file,
            report,
        } => {
            let result = zubio::verify::run(zubio::verify::Options {
                baseline,
                candidate,
                cases,
                ca_file,
            })?;
            if let Some(path) = report {
                write_report(&path, &result)?;
            }
            print_json(&result)?;
            Ok(if result.passed { 0 } else { 1 })
        }
        Command::Run { config } => {
            zubio::server::run(&config)?;
            Ok(0)
        }
        Command::Status { config } => {
            print_json(&zubio::server::control(&config, false)?)?;
            Ok(0)
        }
        Command::Reload { config } => {
            let result = zubio::server::control(&config, true)?;
            let ok = result.get("reloaded").and_then(serde_json::Value::as_bool) == Some(true);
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
        Command::Migrate {
            server,
            source,
            root,
            snapshot_root,
            server_root,
            inspect: _,
            report,
            json,
        } => {
            if matches!(server, Server::Nginx) && server_root.is_some() {
                writeln!(
                    io::stderr().lock(),
                    "E_ARGUMENT: --server-root is only valid for Apache"
                )?;
                return Ok(2);
            }
            let report_data = discovery::inspect(Options {
                kind: match server {
                    Server::Apache => SourceKind::Apache,
                    Server::Nginx => SourceKind::Nginx,
                },
                source,
                root,
                snapshot_root,
                server_root,
                budgets: Budgets::default(),
            })?;
            if let Some(path) = report {
                write_report(&path, &report_data)?;
            }
            if json {
                print_json(&report_data)?;
            } else {
                let mut stdout = io::stdout().lock();
                writeln!(
                    stdout,
                    "inspection only: {} files, {} rules; native deployment blocked",
                    report_data.files.len(),
                    report_data.rules.len()
                )?;
                for rule in &report_data.rules {
                    writeln!(
                        stdout,
                        "{}:{}:{}: {:?} {} [{}]: {}",
                        rule.location.file.escape_debug(),
                        rule.location.line,
                        rule.location.column,
                        rule.disposition,
                        rule.directive.escape_debug(),
                        rule.code,
                        rule.reason
                    )?;
                }
                for diagnostic in &report_data.diagnostics {
                    writeln!(stdout, "{diagnostic}")?;
                }
                for limitation in &report_data.limitations {
                    writeln!(stdout, "note: {limitation}")?;
                }
            }
            // Conversion and effective-security analysis are intentionally not implemented yet.
            Ok(1)
        }
    }
}

fn print_json(value: &impl Serialize) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, value)?;
    writeln!(stdout)
}

fn write_report(path: &Path, value: &impl Serialize) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()
}
