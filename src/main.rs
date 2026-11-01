#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use std::{io, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(version, about = "Zubio web server")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the currently implemented handlers after full local preflight.
    Run {
        #[arg(long)]
        config: PathBuf,
    },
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
        Command::Run { config } => {
            zubio::server::run(&config)?;
            Ok(0)
        }
    }
}
