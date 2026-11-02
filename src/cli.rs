//! The daemon's fixed command grammar; operator CLIs retain their upstream parser.

use std::{ffi::OsString, os::unix::ffi::OsStrExt, path::PathBuf};

const HELP: &str = "Zubio web server\n\nUsage: zubio <COMMAND>\n\nCommands:\n  run   Start the currently implemented handlers after full local preflight\n  help  Print this message or the help of the given subcommand(s)\n\nOptions:\n  -h, --help     Print help\n  -V, --version  Print version\n";
const RUN_HELP: &str = "Start the currently implemented handlers after full local preflight\n\nUsage: zubio run --config <CONFIG>\n\nOptions:\n      --config <CONFIG>\n  -h, --help             Print help\n";
const HELP_HELP: &str =
    "Print this message or the help of the given subcommand(s)\n\nUsage: zubio help [COMMAND]...\n";
const VERSION: &str = concat!("zubio ", env!("CARGO_PKG_VERSION"), "\n");

pub(super) enum Command {
    Run(PathBuf),
    Display(&'static str),
}

// Input remains OS strings throughout: a configuration path need not be UTF-8.
// Short help/version flags stop parsing immediately, including in a short cluster,
// as they did with the previous parser. Help never starts or preflights the server.
pub(super) fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, &'static str> {
    let command = args.next().ok_or("a command is required")?;
    match command.as_bytes() {
        b"--help" => Ok(Command::Display(HELP)),
        b"--version" => Ok(Command::Display(VERSION)),
        arg if arg.starts_with(b"-h") => Ok(Command::Display(HELP)),
        arg if arg.starts_with(b"-V") => Ok(Command::Display(VERSION)),
        b"help" => {
            let topic = args.next();
            let text = match topic.as_ref().map(|s| s.as_bytes()) {
                None => HELP,
                Some(b"run") => RUN_HELP,
                Some(b"help") => HELP_HELP,
                _ => return Err("unknown help command"),
            };
            if args.next().is_some() {
                return Err("unexpected help argument");
            }
            Ok(Command::Display(text))
        }
        b"run" => run(args),
        _ => Err("unknown command or option"),
    }
}

fn run(mut args: impl Iterator<Item = OsString>) -> Result<Command, &'static str> {
    let mut config = None;
    while let Some(arg) = args.next() {
        let bytes = arg.as_bytes();
        if bytes == b"--help" || bytes.starts_with(b"-h") {
            return Ok(Command::Display(RUN_HELP));
        }
        if bytes == b"--" {
            if args.next().is_some() {
                return Err("unexpected positional argument");
            }
            break;
        }
        let value = if bytes == b"--config" {
            if config.is_some() {
                return Err("--config may be supplied only once");
            }
            let value = args.next().ok_or("--config requires a nonempty path")?;
            if value.as_bytes().starts_with(b"-") && value != "-" {
                return Err("use --config=PATH for paths beginning with a dash");
            }
            PathBuf::from(value)
        } else if let Some(value) = bytes.strip_prefix(b"--config=") {
            if config.is_some() {
                return Err("--config may be supplied only once");
            }
            PathBuf::from(std::ffi::OsStr::from_bytes(value))
        } else {
            return Err("unknown run option or positional argument");
        };
        if value.as_os_str().is_empty() {
            return Err("--config requires a nonempty path");
        }
        config = Some(value);
    }
    config.map(Command::Run).ok_or("--config is required")
}
