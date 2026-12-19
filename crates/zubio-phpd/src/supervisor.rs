//! Private socket admission and supervised, reusable, single-request-at-a-time processes.

pub use crate::entrypoints::EntryPoint;
mod transfers;
use crate::protocol::{Request, Response, invalid, read_commit, validate_length};
use std::{
    io,
    mem::MaybeUninit,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{UnixListener, UnixStream},
    process::{Child, Command},
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
pub use transfers::TransferConfig;
use zubio_php_protocol::spool::Reservation;

/// Experimental fixed-application configuration. No listener or script is chosen by clients.
#[derive(Clone, Debug)]
pub struct Config {
    /// Existing private, service-owned directory containing the socket.
    pub socket: PathBuf,
    /// Separate private session/upload directory; defaults to the socket parent for local tests.
    pub state_directory: Option<PathBuf>,
    /// Explicitly create the state leaf directory with mode 0700 if absent; never create parents.
    pub create_state_directory: bool,
    /// Explicit opt-in to version 3 anonymous-file transfers. No automatic negotiation.
    pub transfers: Option<TransferConfig>,
    /// Only this kernel-authenticated UID may submit work. None means this process's UID.
    pub frontend_uid: Option<u32>,
    /// Absolute trusted path to the separately built native SAPI worker.
    pub worker: PathBuf,
    /// Ordered trusted PHP extension files, pinned by the worker before module startup.
    pub extensions: Vec<PathBuf>,
    /// Absolute application root, also checked by the worker using openat2.
    pub document_root: PathBuf,
    /// Relative fixed PHP script inside the root.
    pub script: PathBuf,
    /// Public PHP script name, independent of the requested clean URL.
    pub script_name: String,
    /// Require the fixed public script prefix and decode only its PATH_INFO suffix.
    pub path_info: bool,
    /// Explicit script mappings with slots reserved from the total worker budget.
    pub entrypoints: Vec<EntryPoint>,
    /// Maximum simultaneous application executions (1..=16).
    pub workers: usize,
    /// Opt in to one extra initialized process, never an extra execution slot.
    pub warm_spare: bool,
    /// Maximum accepted clients including upload and response delivery (1..=64).
    pub clients: usize,
    /// Absolute time allowed to receive the complete request and commit frame.
    pub admission_timeout: Duration,
    /// Absolute worker startup/execution/shutdown-hook deadline.
    pub execution_timeout: Duration,
    /// Absolute buffered response delivery deadline.
    pub delivery_timeout: Duration,
    /// Recycle after this many requests (1..=10000); does not implement framework workers.
    pub max_requests: usize,
}

impl Config {
    fn selected_script(&self, index: usize) -> io::Result<(&std::path::Path, &str, bool)> {
        if index == 0 {
            return Ok((&self.script, &self.script_name, self.path_info));
        }
        let entry = self.entrypoints.get(index - 1).ok_or_else(invalid)?;
        Ok((&entry.script, &entry.script_name, entry.path_info))
    }

    fn frontend_uid(&self) -> u32 {
        self.frontend_uid
            .unwrap_or_else(|| rustix::process::geteuid().as_raw())
    }
    fn shared_socket(&self) -> bool {
        self.frontend_uid() != rustix::process::geteuid().as_raw()
    }
    fn state_directory(&self) -> io::Result<&std::path::Path> {
        self.state_directory
            .as_deref()
            .or_else(|| self.socket.parent())
            .ok_or_else(invalid)
    }
    fn validate(&self) -> io::Result<()> {
        if rustix::process::geteuid().is_root() {
            return Err(io::Error::other("PHP companion refuses to run as root"));
        }
        crate::entrypoints::validate_table(&self.entrypoints, &self.script_name, self.workers)?;
        if let Some(transfers) = &self.transfers {
            transfers.validate()?;
            if self.warm_spare {
                return Err(io::Error::other(
                    "spooled PHP transfers do not support a warm spare",
                ));
            }
        }
        if self.extensions.len() > 16 {
            return Err(invalid());
        }
        for path in &self.extensions {
            let metadata = std::fs::symlink_metadata(path)?;
            if !path.is_absolute()
                || path.canonicalize()? != *path
                || !metadata.is_file()
                || metadata.mode() & 0o022 != 0
                || ![0, rustix::process::geteuid().as_raw()].contains(&metadata.uid())
                || path.as_os_str().len() > 4096
            {
                return Err(io::Error::other(
                    "PHP extensions require trusted regular absolute files",
                ));
            }
        }
        let parent = self.socket.parent().ok_or_else(invalid)?;
        let metadata = std::fs::symlink_metadata(parent)?;
        if !self.socket.is_absolute()
            || parent.canonicalize()? != parent
            || !metadata.is_dir()
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || self.frontend_uid() == 0
            || self.frontend_uid() == u32::MAX
            || (if self.shared_socket() {
                metadata.mode() & 0o077 != 0o010
                    || metadata.gid() != rustix::process::getegid().as_raw()
            } else {
                metadata.mode() & 0o077 != 0
            })
            || (self.shared_socket()
                && self
                    .state_directory
                    .as_deref()
                    .is_none_or(|state| state == parent))
            || !self.worker.is_absolute()
            || !self.document_root.is_absolute()
            || self.script.extension().is_none_or(|ext| ext != "php")
            || self
                .script
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
            || self.script.as_os_str().is_empty()
            || !self.script_name.starts_with('/')
            || self.script_name.len() > 8192
            || self.script_name.bytes().any(|b| b.is_ascii_control())
            || (self.path_info
                && (!self.script_name.ends_with(".php")
                    || self.script_name.contains("//")
                    || self
                        .script_name
                        .split('/')
                        .any(|part| matches!(part, "." | ".."))
                    || !self.script_name.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_')
                    })))
            || !(1..=16).contains(&self.workers)
            || !(self.workers..=64).contains(&self.clients)
            || !(1..=10000).contains(&self.max_requests)
            || [
                self.admission_timeout,
                self.execution_timeout,
                self.delivery_timeout,
            ]
            .iter()
            .any(|value| value.is_zero() || *value > Duration::from_secs(300))
        {
            return Err(io::Error::other(
                "invalid or non-private PHP companion configuration",
            ));
        }
        // Preflight fixed script without following symlinks. The worker repeats this for every execution.
        let root = rustix::fs::openat2(
            rustix::fs::CWD,
            &self.document_root,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )?;
        for path in std::iter::once(self.script.as_path())
            .chain(self.entrypoints.iter().map(|entry| entry.script.as_path()))
        {
            let script = rustix::fs::openat2(
                &root,
                path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
                rustix::fs::ResolveFlags::BENEATH
                    | rustix::fs::ResolveFlags::NO_SYMLINKS
                    | rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )?;
            if rustix::fs::FileType::from_raw_mode(rustix::fs::fstat(script)?.st_mode)
                != rustix::fs::FileType::RegularFile
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn prepare_state(&self) -> io::Result<()> {
        let path = self.state_directory()?;
        if !path.is_absolute()
            || path.components().any(|part| {
                !matches!(
                    part,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
        {
            return Err(invalid());
        }
        if self.create_state_directory {
            match std::fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        let state = std::fs::symlink_metadata(path)?;
        if !state.is_dir()
            || path.canonicalize()? != path
            || state.uid() != rustix::process::geteuid().as_raw()
            || state.mode() & 0o077 != 0
        {
            return Err(io::Error::other(
                "PHP state directory must be private and service-owned",
            ));
        }
        Ok(())
    }
}

const MAX_UPLOAD_CLEANUP_DEPTH: usize = 16;

fn open_private_subdir(parent: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    let fd = rustix::fs::openat2(
        parent,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::BENEATH
            | rustix::fs::ResolveFlags::NO_SYMLINKS
            | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )?;
    let st = rustix::fs::fstat(&fd)?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Directory
        || st.st_uid != rustix::process::geteuid().as_raw()
        || st.st_mode & 0o077 != 0
    {
        return Err(io::Error::other(
            "PHP upload directory must be private and service-owned",
        ));
    }
    Ok(fd)
}

fn clear_directory(dir_fd: &OwnedFd, depth: usize) -> io::Result<()> {
    if depth == 0 {
        return Err(io::Error::other(
            "PHP upload cleanup nesting limit exceeded",
        ));
    }
    let mut buf = [MaybeUninit::uninit(); 4096];
    let mut entries = Vec::with_capacity(64);
    loop {
        entries.clear();
        rustix::fs::seek(dir_fd, rustix::fs::SeekFrom::Start(0))?;
        {
            let mut iter = rustix::fs::RawDir::new(dir_fd, &mut buf);
            while let Some(entry) = iter.next() {
                let entry = entry?;
                let name = entry.file_name();
                if name.to_bytes() == b"." || name.to_bytes() == b".." {
                    continue;
                }
                entries.push((name.to_owned(), entry.file_type()));
                if entries.len() >= 256 {
                    break;
                }
            }
        }
        if entries.is_empty() {
            return Ok(());
        }
        for (name, kind) in &entries {
            let is_dir = match *kind {
                rustix::fs::FileType::Directory => true,
                rustix::fs::FileType::Unknown => rustix::fs::statat(
                    dir_fd,
                    name.as_c_str(),
                    rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                )
                .is_ok_and(|st| {
                    rustix::fs::FileType::from_raw_mode(st.st_mode)
                        == rustix::fs::FileType::Directory
                }),
                _ => false,
            };
            if is_dir {
                let child = rustix::fs::openat2(
                    dir_fd,
                    name.as_c_str(),
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                    rustix::fs::ResolveFlags::BENEATH
                        | rustix::fs::ResolveFlags::NO_SYMLINKS
                        | rustix::fs::ResolveFlags::NO_MAGICLINKS,
                )?;
                let _ = rustix::fs::fchmod(&child, rustix::fs::Mode::RWXU);
                clear_directory(&child, depth - 1)?;
                rustix::fs::unlinkat(dir_fd, name.as_c_str(), rustix::fs::AtFlags::REMOVEDIR)?;
            } else {
                rustix::fs::unlinkat(dir_fd, name.as_c_str(), rustix::fs::AtFlags::empty())?;
            }
        }
    }
}

pub(super) fn is_multipart(content_type: &str) -> bool {
    content_type
        .trim_start()
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("multipart/"))
}

struct UploadStorage {
    root_path: PathBuf,
    root_fd: OwnedFd,
    next_slot: AtomicU64,
}

impl UploadStorage {
    fn prepare(state_directory: &Path) -> io::Result<Arc<Self>> {
        let state_fd = rustix::fs::openat2(
            rustix::fs::CWD,
            state_directory,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )?;
        let st = rustix::fs::fstat(&state_fd)?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Directory
            || st.st_uid != rustix::process::geteuid().as_raw()
            || st.st_mode & 0o077 != 0
        {
            return Err(io::Error::other(
                "PHP state directory must be private and service-owned",
            ));
        }
        match rustix::fs::mkdirat(&state_fd, "uploads", rustix::fs::Mode::RWXU) {
            Ok(()) => {}
            Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let root_fd = open_private_subdir(&state_fd, "uploads")?;
        clear_directory(&root_fd, MAX_UPLOAD_CLEANUP_DEPTH)?;
        Ok(Arc::new(Self {
            root_path: state_directory.join("uploads"),
            root_fd,
            next_slot: AtomicU64::new(0),
        }))
    }

    fn allocate(&self) -> io::Result<(String, PathBuf)> {
        let id = self.next_slot.fetch_add(1, Ordering::Relaxed);
        let name = format!("w-{id}");
        rustix::fs::mkdirat(&self.root_fd, &name, rustix::fs::Mode::RWXU)?;
        let _ = open_private_subdir(&self.root_fd, &name)?;
        Ok((name.clone(), self.root_path.join(name)))
    }

    fn clear_slot(&self, name: &str) {
        if let Ok(slot_fd) = open_private_subdir(&self.root_fd, name) {
            let _ = clear_directory(&slot_fd, MAX_UPLOAD_CLEANUP_DEPTH);
        }
    }

    fn remove_slot(&self, name: &str) {
        self.clear_slot(name);
        let _ = rustix::fs::unlinkat(&self.root_fd, name, rustix::fs::AtFlags::REMOVEDIR);
    }
}

struct Worker {
    entrypoint: usize,
    child: Option<Child>,
    requests: usize,
    retry_after: Instant,
    transfer_reservation: Option<Reservation>,
    uploads: Arc<UploadStorage>,
    upload_slot: Option<String>,
}

impl Worker {
    fn new(entrypoint: usize, uploads: Arc<UploadStorage>) -> Self {
        Self {
            entrypoint,
            child: None,
            requests: 0,
            retry_after: Instant::now(),
            transfer_reservation: None,
            uploads,
            upload_slot: None,
        }
    }

    pub(super) fn clear_uploads(&self) {
        if let Some(slot) = &self.upload_slot {
            self.uploads.clear_slot(slot);
        }
    }

    async fn start(&mut self, config: &Config) -> io::Result<()> {
        if self.child.is_none() {
            if Instant::now() < self.retry_after {
                return Err(io::Error::other("worker restart backoff"));
            }
            if let Some(stale) = self.upload_slot.take() {
                self.uploads.remove_slot(&stale);
            }
            let (slot_name, slot_path) = self.uploads.allocate()?;
            self.upload_slot = Some(slot_name);
            let (script, name, path_info) = config.selected_script(self.entrypoint)?;
            let mut command = Command::new(&config.worker);
            command.args([
                config.document_root.as_os_str(),
                script.as_os_str(),
                std::ffi::OsStr::new(name),
                config.state_directory()?.as_os_str(),
            ]);
            command.arg(format!("--upload-tmp-dir={}", slot_path.display()));
            if path_info {
                command.arg("--path-info");
            }
            if let Some(transfers) = &config.transfers {
                command.arg(format!("--spool-body-bytes={}", transfers.maximum));
                command.arg(format!(
                    "--spool-directory={}",
                    transfers.directory.display()
                ));
            }
            command
                .args(&config.extensions)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            command.as_std_mut().process_group(0);
            self.child = Some(command.spawn()?);
            self.requests = 0;
            // Separate worker-pipe ABI: no application bytes before PHP module readiness.
            let mut ready = [0; 8];
            self.child
                .as_mut()
                .and_then(|child| child.stdout.as_mut())
                .ok_or_else(invalid)?
                .read_exact(&mut ready)
                .await?;
            if &ready
                != if config.transfers.is_some() {
                    b"ZPW3RDY\0"
                } else {
                    b"ZPW1RDY\0"
                }
            {
                return Err(io::Error::other(
                    "invalid PHP worker startup acknowledgement",
                ));
            }
        }
        Ok(())
    }

    async fn exchange(&mut self, config: &Config, request: &Request) -> io::Result<Response> {
        self.start(config).await?;
        let child = self.child.as_mut().ok_or_else(invalid)?;
        request
            .write(child.stdin.as_mut().ok_or_else(invalid)?)
            .await?;
        let response = Response::read(child.stdout.as_mut().ok_or_else(invalid)?).await?;
        validate_length(&response, &request.method)?;
        if is_multipart(&request.content_type) {
            self.clear_uploads();
        }
        self.requests += 1;
        Ok(response)
    }

    fn kill_group(&mut self) {
        if let Some(child) = self.child.as_mut()
            && let Some(pid) = child
                .id()
                .and_then(|pid| i32::try_from(pid).ok())
                .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            let _ = child.start_kill();
        }
    }

    async fn stop(&mut self, failed: bool) {
        self.kill_group();
        if let Some(mut child) = self.child.take() {
            // SIGKILL is sent before waiting; retained ownership prevents slot reuse while reaping.
            let _ = child.wait().await;
        }
        if let Some(slot) = self.upload_slot.take() {
            self.uploads.remove_slot(&slot);
        }
        self.transfer_reservation.take();
        self.requests = 0;
        if failed {
            self.retry_after = Instant::now() + Duration::from_millis(250);
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.kill_group();
        if let Some(slot) = self.upload_slot.take() {
            self.uploads.remove_slot(&slot);
        }
    }
}

type Pool = Arc<Mutex<Vec<Worker>>>;
type Spare = Arc<Mutex<mpsc::Receiver<Worker>>>;

async fn maintain_spare(
    config: Arc<Config>,
    uploads: Arc<UploadStorage>,
    sender: mpsc::Sender<Worker>,
    stop: CancellationToken,
) {
    loop {
        // Reserve the single spare position before spawning. It stays charged
        // through startup, failures and physical kill/reap, not just readiness.
        let permit = tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            result = sender.reserve() => match result { Ok(permit) => permit, Err(_) => return },
        };
        let mut worker = Worker::new(0, uploads.clone());
        let ready = tokio::select! {
            biased;
            _ = stop.cancelled() => false,
            result = timeout(config.execution_timeout, worker.start(&config)) => matches!(result, Ok(Ok(()))),
        };
        if ready && !stop.is_cancelled() {
            permit.send(worker);
        } else {
            worker.stop(true).await;
            drop(permit);
            tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_millis(250)) => {},
            }
        }
    }
}

async fn serve_client(
    mut socket: UnixStream,
    config: Arc<Config>,
    pool: Pool,
    spare: Option<Spare>,
    stop: CancellationToken,
) {
    let admission = async {
        let request = Request::read(&mut socket).await?;
        read_commit(&mut socket).await?;
        Ok::<_, io::Error>(request)
    };
    let request = tokio::select! {
        _ = stop.cancelled() => return,
        result = timeout(config.admission_timeout, admission) => match result {
            Ok(Ok(request)) => request,
            _ => { let _ = timeout(config.delivery_timeout, Response::failure(400).write(&mut socket)).await; return; }
        }
    };
    let Some(entrypoint) = crate::entrypoints::select(
        &request.target,
        &config.script_name,
        config.path_info,
        &config.entrypoints,
    ) else {
        let _ = timeout(
            config.delivery_timeout,
            Response::failure(400).write(&mut socket),
        )
        .await;
        return;
    };
    let worker = match pool.lock() {
        Ok(mut pool) => {
            let ready = pool
                .iter()
                .rposition(|worker| worker.entrypoint == entrypoint && worker.child.is_some())
                .or_else(|| {
                    let now = Instant::now();
                    pool.iter().rposition(|worker| {
                        worker.entrypoint == entrypoint && now >= worker.retry_after
                    })
                });
            match ready {
                Some(index) => Ok(pool.swap_remove(index)),
                None if pool.iter().any(|worker| worker.entrypoint == entrypoint) => Err(502),
                None => Err(503),
            }
        }
        Err(_) => Err(503),
    };
    let mut worker = match worker {
        Ok(worker) => worker,
        Err(status) => {
            let _ = timeout(
                config.delivery_timeout,
                Response::failure(status).write(&mut socket),
            )
            .await;
            return;
        }
    };
    let mut extra = [0];
    let result = tokio::select! {
        biased;
        _ = stop.cancelled() => Err(503),
        // EOF, CANCEL or unexpected bytes poison this committed request. Never reuse its worker.
        _ = socket.read(&mut extra) => Err(499),
        result = timeout(config.execution_timeout, worker.exchange(&config, &request)) => match result {
            Ok(Ok(response)) => Ok(response), Ok(Err(_)) => Err(502), Err(_) => Err(504)
        }
    };
    if result.is_err() || worker.requests >= config.max_requests {
        // Apply crash-loop backoff only for worker failures/timeouts (502/504),
        // not remote client aborts (499), so client disconnects cannot lock out the pool.
        let backoff = matches!(result, Err(502 | 504));
        worker.stop(backoff).await;
        // Only successful planned retirement can use a spare. Failure/cancel
        // and no-replay policy remain unchanged. Reap precedes the take,
        // so refilling cannot exceed workers + one physical process.
        if result.is_ok()
            && worker.entrypoint == 0
            && let Some(spare) = spare
            && let Ok(mut receiver) = spare.lock()
            && let Ok(replacement) = receiver.try_recv()
        {
            worker = replacement;
        }
    }
    // A slow reader holds only its own bounded output/client reservation, never a PHP slot.
    if let Ok(mut pool) = pool.lock() {
        pool.push(worker);
    }
    if !stop.is_cancelled() {
        let response = result.unwrap_or_else(Response::failure);
        let _ = tokio::select! {
            _ = stop.cancelled() => Ok(()),
            result = timeout(config.delivery_timeout, response.write(&mut socket)) => result.map(|_| ()).map_err(io::Error::other)
        };
    }
}

/// Run until cancellation, refusing preexisting sockets and shedding excess admission.
/// Caller owns socket cleanup after the process exits; this function never unlinks a path.
pub async fn run(config: Config, stop: CancellationToken) -> io::Result<()> {
    config
        .validate()
        .map_err(|error| io::Error::other(format!("PHP companion preflight failed: {error}")))?;
    config.prepare_state().map_err(|error| {
        io::Error::other(format!("PHP companion private state failed: {error}"))
    })?;
    let uploads = UploadStorage::prepare(config.state_directory()?).map_err(|error| {
        io::Error::other(format!("PHP companion upload storage failed: {error}"))
    })?;
    let transfers = config
        .transfers
        .as_ref()
        .map(transfers::TransferState::new)
        .transpose()?
        .map(Arc::new);
    let listener = UnixListener::bind(&config.socket)
        .map_err(|error| io::Error::other(format!("PHP companion socket bind failed: {error}")))?;
    std::fs::set_permissions(
        &config.socket,
        std::fs::Permissions::from_mode(if config.shared_socket() { 0o660 } else { 0o600 }),
    )?;
    let clients = Arc::new(Semaphore::new(config.clients));
    let reserved = crate::entrypoints::validate_table(
        &config.entrypoints,
        &config.script_name,
        config.workers,
    )?;
    let mut workers = (0..config.workers - reserved)
        .map(|_| Worker::new(0, uploads.clone()))
        .collect::<Vec<_>>();
    for (index, entry) in config.entrypoints.iter().enumerate() {
        workers.extend((0..entry.workers).map(|_| Worker::new(index + 1, uploads.clone())));
    }
    let pool = Arc::new(Mutex::new(workers));
    let config = Arc::new(config);
    let mut tasks = JoinSet::new();
    let spare = if config.warm_spare {
        let (sender, receiver) = mpsc::channel(1);
        tasks.spawn(maintain_spare(
            config.clone(),
            uploads.clone(),
            sender,
            stop.clone(),
        ));
        Some(Arc::new(Mutex::new(receiver)))
    } else {
        None
    };
    let outcome = loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break Ok(()),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if result.is_err() { break Err(io::Error::other("PHP client task failed")); }
            }
            result = listener.accept() => {
                let socket = match result {
                    Ok((socket, _)) => socket,
                    Err(error) => {
                        match classify_accept_error(&error) {
                            AcceptFailure::Transient => continue,
                            AcceptFailure::Resource => {
                                tokio::select! {
                                    _ = stop.cancelled() => break Ok(()),
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                                }
                            }
                            AcceptFailure::Fatal => break Err(error),
                        }
                    }
                };
                // Authenticate before client/worker admission, allocation, reads or request parsing.
                if !matches!(socket.peer_cred(), Ok(credentials) if credentials.uid() == config.frontend_uid()) { drop(socket); continue; }
                let Ok(permit) = clients.clone().try_acquire_owned() else { drop(socket); continue; };
                let config = config.clone(); let pool = pool.clone(); let stop = stop.clone(); let spare = spare.clone(); let transfers = transfers.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Some(transfers) = transfers {
                        transfers::serve(socket, config, pool, transfers, stop).await;
                    } else {
                        serve_client(socket, config, pool, spare, stop).await;
                    }
                });
            }
        }
    };
    stop.cancel();
    while tasks.join_next().await.is_some() {}
    let reserved = spare.and_then(|spare| {
        spare
            .lock()
            .ok()
            .and_then(|mut receiver| receiver.try_recv().ok())
    });
    if let Some(mut worker) = reserved {
        worker.stop(false).await;
    }
    let workers = pool
        .lock()
        .map(|mut pool| std::mem::take(&mut *pool))
        .map_err(|_| io::Error::other("PHP pool poisoned"))?;
    for mut worker in workers {
        worker.stop(false).await;
    }
    outcome
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AcceptFailure {
    Transient,
    Resource,
    Fatal,
}

fn classify_accept_error(error: &io::Error) -> AcceptFailure {
    use rustix::io::Errno;
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) {
        return AcceptFailure::Transient;
    }
    if let Some(code) = error.raw_os_error() {
        let code = Errno::from_raw_os_error(code);
        if matches!(
            code,
            Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM
        ) {
            return AcceptFailure::Resource;
        }
        if matches!(
            code,
            Errno::INTR
                | Errno::AGAIN
                | Errno::CONNABORTED
                | Errno::PROTO
                | Errno::NETDOWN
                | Errno::HOSTDOWN
                | Errno::HOSTUNREACH
                | Errno::OPNOTSUPP
                | Errno::NETUNREACH
        ) {
            return AcceptFailure::Transient;
        }
    }
    AcceptFailure::Fatal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn representation_lengths_are_allowed_only_for_head_and_not_modified() {
        let mut response = Response {
            status: 304,
            headers: b"Content-Length: 123\r\n\r\n".to_vec(),
            body: vec![],
        };
        assert!(response.validate().is_ok());
        assert!(validate_length(&response, "GET").is_ok());
        response.status = 200;
        assert!(validate_length(&response, "HEAD").is_ok());
        assert!(validate_length(&response, "GET").is_err());
        response.status = 204;
        assert!(response.validate().is_err());
    }
}
