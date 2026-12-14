#![forbid(unsafe_code)]
use clap::{Parser, ValueEnum};
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zubio_migrate::discovery::{self, Budgets, Options, SourceKind};
#[derive(Parser)]
#[command(version, about = "Conservative Apache/nginx migration")]
struct Cli {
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
    /// Source-bound observed module symbols; never infer absence or execute a server.
    #[arg(long)]
    apache_modules: Option<PathBuf>,
    /// Source-bound snapshots and coverage for Apache access files; never walk live document roots.
    #[arg(long)]
    apache_access_files: Option<PathBuf>,
    /// Source-bound alias target types; imported last, without opening live targets.
    #[arg(long)]
    apache_alias_targets: Option<PathBuf>,
    /// Capture literal directory aliases under an explicit live --root; write new private evidence.
    #[arg(long, requires="inspect", conflicts_with_all=["snapshot_root","apache_alias_targets"])]
    capture_alias_targets: Option<PathBuf>,
    #[arg(long, required_unless_present = "dry_run", conflicts_with = "dry_run")]
    inspect: bool,
    /// Write resolved staging candidates, provenance and reports to a new directory.
    #[arg(long, requires_all = ["output", "deployment"])]
    dry_run: bool,
    #[arg(long, requires = "dry_run")]
    output: Option<PathBuf>,
    /// Snapshot-bound frontend/runtime/site choices; no unresolved-rule bypass.
    #[arg(long, requires = "dry_run")]
    deployment: Option<PathBuf>,
    /// Validate generated Zubio schema offline without local filesystem/TLS/socket preflight.
    #[arg(long, requires = "dry_run")]
    schema_only: bool,
    /// Write a redacted JSON report to a new file; never overwrite.
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Server {
    Apache,
    Nginx,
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
        server,
        source,
        root,
        snapshot_root,
        server_root,
        apache_modules,
        apache_access_files,
        apache_alias_targets,
        capture_alias_targets,
        inspect: _,
        dry_run,
        output,
        deployment,
        schema_only,
        report,
        json,
    } = cli;

    if matches!(server, Server::Nginx)
        && (server_root.is_some()
            || apache_modules.is_some()
            || apache_access_files.is_some()
            || apache_alias_targets.is_some()
            || capture_alias_targets.is_some())
    {
        writeln!(
            io::stderr().lock(),
            "E_ARGUMENT: --server-root/--apache-modules/--apache-access-files/--apache-alias-targets/--capture-alias-targets are only valid for Apache"
        )?;
        return Ok(2);
    }
    if capture_alias_targets.is_some() && root.is_none() {
        writeln!(
            io::stderr().lock(),
            "E_ARGUMENT: --capture-alias-targets requires an explicit live --root"
        )?;
        return Ok(2);
    }
    let options = Options {
        kind: match server {
            Server::Apache => SourceKind::Apache,
            Server::Nginx => SourceKind::Nginx,
        },
        source,
        root,
        snapshot_root,
        server_root,
        budgets: Budgets::default(),
    };
    let budgets = options.budgets.clone();
    let report_data = if let Some(path) = apache_modules {
        discovery::inspect_with_module_file(options, &path)?
    } else {
        discovery::inspect(options)?
    };
    let report_data = if let Some(path) = apache_access_files {
        discovery::inspect_with_access_file(report_data, &path, budgets.clone())?
    } else {
        report_data
    };
    let report_data = if let Some(path) = apache_alias_targets {
        discovery::inspect_with_alias_target_file(report_data, &path, budgets.clone())?
    } else {
        report_data
    };
    if let Some(path) = capture_alias_targets {
        discovery::capture_alias_directories_file(&report_data, &path, budgets)?;
    }
    if dry_run {
        let (Some(deployment), Some(output)) = (deployment, output) else {
            return Ok(2);
        };
        let compiled = if schema_only {
            zubio_migrate::migration::compile_file_schema_only(report_data, &deployment)?
        } else {
            zubio_migrate::migration::compile_file(report_data, &deployment)?
        };
        compiled.write_output(&output)?;
        if let Some(path) = report {
            write_report(&path, &compiled.report)?;
        }
        if json {
            print_json(&compiled.report)?;
        } else {
            let mut stdout = io::stdout().lock();
            writeln!(
                stdout,
                "staging export: {} candidate sites, {} unresolved sites; production qualification required",
                compiled.report.sites.iter().filter(|s| s.candidate).count(),
                compiled
                    .report
                    .sites
                    .iter()
                    .filter(|s| !s.candidate)
                    .count()
            )?;
            for issue in compiled.report.issues.iter().take(128) {
                writeln!(
                    stdout,
                    "{} scope={:?} rule={:?}: {}",
                    issue.code, issue.scope, issue.rule, issue.reason
                )?;
            }
            for diagnostic in &compiled.report.native_diagnostics {
                writeln!(stdout, "{diagnostic}")?;
            }
        }
        return Ok(if compiled.report.compatible { 0 } else { 1 });
    }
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
        if let Some(inventory) = &report_data.access_inventory {
            writeln!(
                stdout,
                "access snapshots: {} roots ({} incomplete), {} files, {} local rules; effective policy remains unqualified",
                inventory.roots.len(),
                inventory.roots.iter().filter(|root| !root.complete).count(),
                inventory.files.len(),
                inventory
                    .files
                    .iter()
                    .map(|file| file.rules.len())
                    .sum::<usize>()
            )?;
            for diagnostic in inventory.files.iter().flat_map(|file| &file.diagnostics) {
                writeln!(stdout, "{diagnostic}")?;
            }
        }
        for limitation in &report_data.limitations {
            writeln!(stdout, "note: {limitation}")?;
        }
    }
    // Inspection does not establish a fully resolved staging candidate.
    Ok(1)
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
