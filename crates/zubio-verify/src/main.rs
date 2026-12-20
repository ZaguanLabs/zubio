#![forbid(unsafe_code)]
use clap::Parser;
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
#[derive(Parser)]
#[command(version, about = "Bounded Zubio behavioral verification")]
struct Cli {
    /// Numeric-IP HTTP(S) connection URL, without a path or credentials.
    #[arg(long)]
    baseline: String,
    /// Numeric-IP HTTP(S) connection URL, without a path or credentials.
    #[arg(long)]
    candidate: String,
    #[arg(long)]
    cases: PathBuf,
    /// Allow mutations/bodies against disposable test data; manifest must also opt in.
    #[arg(long)]
    disposable: bool,
    /// Explicit PEM trust roots, required for HTTPS; certificate checks stay enabled.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    /// Require HTTPS and negotiated HTTP/2 on both endpoints.
    #[arg(long)]
    http2: bool,
    /// Save a redacted result to a new 0600 file; never overwrite.
    #[arg(long)]
    report: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = execute(cli);
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            // I/O errors contain no source contents; escape paths/control characters.
            eprintln!("E_IO: {}", e.to_string().escape_debug());
            ExitCode::from(3)
        }
    }
}

fn execute(cli: Cli) -> io::Result<u8> {
    let Cli {
        baseline,
        candidate,
        cases,
        disposable,
        ca_file,
        http2,
        report,
    } = cli;

    let run = if http2 {
        zubio_verify::verify::run_http2
    } else {
        zubio_verify::verify::run
    };
    let result = run(zubio_verify::verify::Options {
        disposable,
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
