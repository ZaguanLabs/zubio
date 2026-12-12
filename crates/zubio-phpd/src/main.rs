#![forbid(unsafe_code)]

use clap::Parser;
use std::{path::PathBuf, time::Duration};
use tokio_util::sync::CancellationToken;
use zubio_phpd::supervisor::{Config, EntryPoint, TransferConfig, run};

fn entrypoint(value: &str) -> Result<EntryPoint, String> {
    EntryPoint::parse(value, false)
}
fn entrypoint_path_info(value: &str) -> Result<EntryPoint, String> {
    EntryPoint::parse(value, true)
}

#[derive(Parser)]
#[command(
    about = "Experimental PHP companion: authenticated private protocol and isolated native workers",
    version
)]
struct Args {
    #[arg(long)]
    socket: PathBuf,
    #[arg(long)]
    state_directory: Option<PathBuf>,
    #[arg(long)]
    create_state_directory: bool,
    /// Opt into version 3 file-backed transfers; hard maximum 64 MiB per body.
    #[arg(long, requires = "transfer_spool_directory")]
    transfer_limit_bytes: Option<u32>,
    /// Existing private service-owned directory on bounded storage.
    #[arg(long, requires = "transfer_limit_bytes")]
    transfer_spool_directory: Option<PathBuf>,
    /// Aggregate transfer bytes, including the native worker's two temporary files.
    #[arg(long, default_value_t = 256 * 1024 * 1024)]
    transfer_spool_bytes: u32,
    #[arg(long, default_value_t = 32)]
    transfer_spool_files: u32,
    #[arg(long)]
    frontend_uid: Option<u32>,
    #[arg(long)]
    worker: PathBuf,
    /// Trusted extension file; repeat in dependency order (maximum 16).
    #[arg(long = "extension")]
    extensions: Vec<PathBuf>,
    #[arg(long)]
    document_root: PathBuf,
    #[arg(long)]
    script: PathBuf,
    #[arg(long, default_value = "/index.php")]
    script_name: String,
    /// Require the fixed public script prefix and expose its decoded suffix as PATH_INFO.
    #[arg(long)]
    path_info: bool,
    /// Reserve mapped-script slots from --workers: /public.php=relative.php[,slots].
    #[arg(long = "entrypoint", value_parser = entrypoint)]
    entrypoints: Vec<EntryPoint>,
    /// Mapped script with strict PATH_INFO: /public.php=relative.php[,slots].
    #[arg(long = "entrypoint-path-info", value_parser = entrypoint_path_info)]
    path_info_entrypoints: Vec<EntryPoint>,
    #[arg(long, default_value_t = 2)]
    workers: usize,
    /// Prepare one extra PHP process for planned recycling; does not add concurrency.
    #[arg(long)]
    warm_spare: bool,
    #[arg(long, default_value_t = 8)]
    clients: usize,
    #[arg(long, default_value_t = 5)]
    admission_timeout_seconds: u64,
    #[arg(long, default_value_t = 10)]
    execution_timeout_seconds: u64,
    #[arg(long, default_value_t = 5)]
    delivery_timeout_seconds: u64,
    #[arg(long, default_value_t = 100)]
    max_requests: usize,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let transfers = args
        .transfer_limit_bytes
        .zip(args.transfer_spool_directory)
        .map(|(maximum, directory)| TransferConfig {
            maximum,
            directory,
            bytes: args.transfer_spool_bytes,
            files: args.transfer_spool_files,
        });
    let mut entrypoints = args.entrypoints;
    entrypoints.extend(args.path_info_entrypoints);
    let stop = CancellationToken::new();
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let signal_stop = stop.clone();
    tokio::spawn(async move {
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
        signal_stop.cancel();
    });
    run(
        Config {
            socket: args.socket,
            state_directory: args.state_directory,
            create_state_directory: args.create_state_directory,
            transfers,
            frontend_uid: args.frontend_uid,
            worker: args.worker,
            extensions: args.extensions,
            document_root: args.document_root,
            script: args.script,
            script_name: args.script_name,
            path_info: args.path_info,
            entrypoints,
            workers: args.workers,
            warm_spare: args.warm_spare,
            clients: args.clients,
            admission_timeout: Duration::from_secs(args.admission_timeout_seconds),
            execution_timeout: Duration::from_secs(args.execution_timeout_seconds),
            delivery_timeout: Duration::from_secs(args.delivery_timeout_seconds),
            max_requests: args.max_requests,
        },
        stop,
    )
    .await?;
    Ok(())
}
