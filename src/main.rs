#![forbid(unsafe_code)]

mod cli;

use std::{io, io::Write, process::ExitCode};

fn main() -> ExitCode {
    let command = match cli::parse(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(message) => {
            // Never echo untrusted arguments or executable names into diagnostics.
            eprintln!(
                "E_CLI: {message}\n\nUsage: zubio run --config <CONFIG>\nTry 'zubio --help'."
            );
            return ExitCode::from(2);
        }
    };
    let result = execute(command);
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            // I/O errors contain no source contents; escape paths/control characters.
            eprintln!("E_IO: {}", e.to_string().escape_debug());
            ExitCode::from(3)
        }
    }
}

fn execute(command: cli::Command) -> io::Result<u8> {
    match command {
        cli::Command::Run(config) => {
            zubio::server::run(&config)?;
        }
        cli::Command::Display(text) => io::stdout().lock().write_all(text.as_bytes())?,
    }
    Ok(0)
}
