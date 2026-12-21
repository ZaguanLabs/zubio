//! Non-blocking, Apache-compatible access and error file log sinks.
//!
//! File logging is strictly opt-in and runs on one bounded, lossy background
//! writer thread (`zubio-log`) so slow disk I/O never stalls HTTP workers.
//! All log files are opened through confined parent descriptors with
//! `O_NOFOLLOW | O_APPEND | O_CLOEXEC` and regular-file verification.

use crate::config::{AccessLogFormat, SiteAccessLog, SiteErrorLog, ValidatedConfig};
use http::{HeaderMap, Method, Version, header};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufWriter, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, oneshot};

const QUEUE_CAPACITY: usize = 4096;
const BUF_WRITER_CAPACITY: usize = 16 * 1024;
const MAX_RETAINED_TABLES: usize = 5;
const MAX_DRAIN_BATCH: usize = 64;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);

const MAX_VHOST_BYTES: usize = 255;
const MAX_TARGET_ESCAPED: usize = 2048;
const MAX_REFERER_ESCAPED: usize = 1024;
const MAX_USER_AGENT_ESCAPED: usize = 512;
const MAX_ERROR_MESSAGE_ESCAPED: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SinkId(u16);

impl SinkId {
    #[inline]
    fn index(self) -> usize {
        usize::from(self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ErrorLevel {
    Notice,
    Warn,
    Error,
}

impl ErrorLevel {
    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Notice => "notice",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AccessSink {
    pub(super) sink: SinkId,
    pub(super) format: AccessLogFormat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SiteLogPlan {
    pub(super) access: Option<AccessSink>,
    pub(super) error: Option<SinkId>,
    pub(super) include_query: bool,
}

/// Immutable per-generation mapping from global/site/route scopes to sink IDs.
pub(super) struct LogRouting {
    table_id: u64,
    paths: Vec<PathBuf>,
    global_access: Option<AccessSink>,
    global_error: Option<SinkId>,
    global_include_query: bool,
    sites: Vec<SiteLogPlan>,
    route_query: Vec<Vec<Option<bool>>>,
}

impl LogRouting {
    #[inline]
    pub(super) fn table_id(&self) -> u64 {
        self.table_id
    }

    #[inline]
    pub(super) fn sink_count(&self) -> usize {
        self.paths.len()
    }

    #[inline]
    pub(super) fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    #[inline]
    pub(super) fn has_file_logs(&self) -> bool {
        !self.paths.is_empty()
    }

    #[inline]
    pub(super) fn global_access(&self) -> Option<AccessSink> {
        self.global_access
    }

    #[inline]
    pub(super) fn global_error(&self) -> Option<SinkId> {
        self.global_error
    }

    #[inline]
    pub(super) fn global_include_query(&self) -> bool {
        self.global_include_query
    }

    #[inline]
    pub(super) fn site_plan(&self, site: usize) -> Option<SiteLogPlan> {
        self.sites.get(site).copied()
    }

    #[inline]
    pub(super) fn include_query(&self, site: usize, route: Option<usize>) -> bool {
        let route_override = route.and_then(|r| {
            self.route_query
                .get(site)
                .and_then(|routes| routes.get(r))
                .copied()
                .flatten()
        });
        route_override.unwrap_or_else(|| {
            self.sites
                .get(site)
                .map_or(self.global_include_query, |plan| plan.include_query)
        })
    }
}

pub(super) struct PreparedLogs {
    pub(super) routing: LogRouting,
    pub(super) files: Vec<File>,
}

/// Prepare and safely open all deduplicated log files for a generation.
#[cold]
#[inline(never)]
pub(super) fn prepare(config: &ValidatedConfig, table_id: u64) -> io::Result<PreparedLogs> {
    let mut canonical_index: BTreeMap<PathBuf, SinkId> = BTreeMap::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut files: Vec<File> = Vec::new();

    let mut open_sink = |path: &Path| -> io::Result<SinkId> {
        let canonical = crate::source::canonical_log_target(path)?;
        if let Some(&id) = canonical_index.get(&canonical) {
            return Ok(id);
        }
        let id = SinkId(
            u16::try_from(paths.len())
                .map_err(|_| io::Error::other("configured log file limit exceeded"))?,
        );
        let file = crate::source::open_log_file(path)?;
        canonical_index.insert(canonical, id);
        paths.push(path.to_path_buf());
        files.push(file);
        Ok(id)
    };

    let logging = config.logging();
    let global_include_query = logging
        .access_log
        .as_ref()
        .and_then(|file| file.include_query)
        .unwrap_or(false);
    let global_access = match &logging.access_log {
        Some(file) => Some(AccessSink {
            sink: open_sink(&file.path)?,
            format: file.format,
        }),
        None => None,
    };
    let global_error = match &logging.error_log {
        Some(path) => Some(open_sink(path)?),
        None => None,
    };

    let site_count = config.sites().count();
    let mut sites = Vec::with_capacity(site_count);
    let mut route_query = Vec::with_capacity(site_count);

    for site in config.sites() {
        let (access, site_file_query) = match &site.access_log {
            None => (global_access, None),
            Some(SiteAccessLog::Off) => (None, None),
            Some(SiteAccessLog::File(file)) => (
                Some(AccessSink {
                    sink: open_sink(&file.path)?,
                    format: file.format,
                }),
                file.include_query,
            ),
        };
        let error = match &site.error_log {
            None => global_error,
            Some(SiteErrorLog::Off) => None,
            Some(SiteErrorLog::File(path)) => Some(open_sink(path)?),
        };
        let include_query = site
            .access_log_query
            .or(site_file_query)
            .unwrap_or(global_include_query);
        sites.push(SiteLogPlan {
            access,
            error,
            include_query,
        });
        route_query.push(
            site.routes
                .iter()
                .map(|route| route.get_ref().access_log_query)
                .collect(),
        );
    }

    Ok(PreparedLogs {
        routing: LogRouting {
            table_id,
            paths,
            global_access,
            global_error,
            global_include_query,
            sites,
            route_query,
        },
        files,
    })
}

/// Reopen all paths for the active table using confined `O_NOFOLLOW` opens.
#[cold]
#[inline(never)]
pub(super) fn reopen_paths(paths: &[PathBuf]) -> io::Result<Vec<File>> {
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        files.push(crate::source::open_log_file(path)?);
    }
    Ok(files)
}

/// Pre-captured, bounded request metadata for Apache access and 5xx error logs.
/// Stored inside `Option<Box<PendingAccess>>` on `RequestLease` so configs
/// without file logging pay zero heap allocation.
pub(super) struct PendingAccess {
    pub(super) table_id: u64,
    pub(super) access: Option<AccessSink>,
    pub(super) error: Option<SinkId>,
    pub(super) vhost: String,
    pub(super) local_port: u16,
    pub(super) client_ip: IpAddr,
    pub(super) client_port: u16,
    pub(super) request_line: Option<RequestLine>,
    pub(super) referer: Option<String>,
    pub(super) user_agent: Option<String>,
}

pub(super) struct RequestLine {
    pub(super) method: Method,
    pub(super) target: String,
    pub(super) version: Version,
}

/// Borrowed request attributes passed into `PendingAccess` capture helpers.
pub(super) struct RequestInfo<'a> {
    pub(super) vhost: Option<&'a str>,
    pub(super) local_port: u16,
    pub(super) client_ip: IpAddr,
    pub(super) client_port: u16,
    pub(super) method: &'a Method,
    pub(super) uri: &'a http::Uri,
    pub(super) version: Version,
    pub(super) headers: &'a HeaderMap,
}

impl PendingAccess {
    pub(super) fn capture_admitted(
        routing: &LogRouting,
        site_index: usize,
        route_index: Option<usize>,
        info: RequestInfo<'_>,
    ) -> Option<Box<Self>> {
        let plan = routing.site_plan(site_index)?;
        if plan.access.is_none() && plan.error.is_none() {
            return None;
        }
        let include_query = routing.include_query(site_index, route_index);
        let needs_headers = matches!(
            plan.access.map(|a| a.format),
            Some(AccessLogFormat::VCombined | AccessLogFormat::Combined)
        );
        let target = capture_target(info.uri, include_query);
        let referer = if needs_headers {
            capture_header(info.headers, &header::REFERER, MAX_REFERER_ESCAPED)
        } else {
            None
        };
        let user_agent = if needs_headers {
            capture_header(info.headers, &header::USER_AGENT, MAX_USER_AGENT_ESCAPED)
        } else {
            None
        };
        Some(Box::new(Self {
            table_id: routing.table_id(),
            access: plan.access,
            error: plan.error,
            vhost: info.vhost.map_or_else(|| "-".to_owned(), sanitize_vhost),
            local_port: info.local_port,
            client_ip: info.client_ip,
            client_port: info.client_port,
            request_line: Some(RequestLine {
                method: info.method.clone(),
                target,
                version: info.version,
            }),
            referer,
            user_agent,
        }))
    }

    pub(super) fn capture_rejected(
        routing: &LogRouting,
        site_index: Option<usize>,
        route_index: Option<usize>,
        info: RequestInfo<'_>,
    ) -> Option<Box<Self>> {
        let (access, error, include_query) = match site_index.and_then(|s| routing.site_plan(s)) {
            Some(plan) => (
                plan.access,
                plan.error,
                site_index.is_some_and(|s| routing.include_query(s, route_index)),
            ),
            None => (
                routing.global_access(),
                routing.global_error(),
                routing.global_include_query(),
            ),
        };
        if access.is_none() && error.is_none() {
            return None;
        }
        let needs_headers = matches!(
            access.map(|a| a.format),
            Some(AccessLogFormat::VCombined | AccessLogFormat::Combined)
        );
        let target = capture_target(info.uri, include_query);
        let referer = if needs_headers {
            capture_header(info.headers, &header::REFERER, MAX_REFERER_ESCAPED)
        } else {
            None
        };
        let user_agent = if needs_headers {
            capture_header(info.headers, &header::USER_AGENT, MAX_USER_AGENT_ESCAPED)
        } else {
            None
        };
        Some(Box::new(Self {
            table_id: routing.table_id(),
            access,
            error,
            vhost: info.vhost.map_or_else(|| "-".to_owned(), sanitize_vhost),
            local_port: info.local_port,
            client_ip: info.client_ip,
            client_port: info.client_port,
            request_line: Some(RequestLine {
                method: info.method.clone(),
                target,
                version: info.version,
            }),
            referer,
            user_agent,
        }))
    }

    pub(super) fn capture_malformed(
        routing: &LogRouting,
        local_port: u16,
        client_ip: IpAddr,
        client_port: u16,
    ) -> Option<Box<Self>> {
        let access = routing.global_access();
        let error = routing.global_error();
        if access.is_none() && error.is_none() {
            return None;
        }
        Some(Box::new(Self {
            table_id: routing.table_id(),
            access,
            error,
            vhost: "-".to_owned(),
            local_port,
            client_ip,
            client_port,
            request_line: None,
            referer: None,
            user_agent: None,
        }))
    }

    pub(super) fn format_access(
        &self,
        status: u16,
        bytes: u64,
        now: SystemTime,
    ) -> Option<(SinkId, Vec<u8>)> {
        let sink = self.access?;
        let line = format_access_line(
            sink.format,
            &self.vhost,
            self.local_port,
            self.client_ip,
            now,
            self.request_line.as_ref(),
            status,
            bytes,
            self.referer.as_deref(),
            self.user_agent.as_deref(),
        );
        Some((sink.sink, line))
    }

    pub(super) fn format_server_error(
        &self,
        level: ErrorLevel,
        status: u16,
        detail: &str,
        now: SystemTime,
    ) -> Option<(SinkId, Vec<u8>)> {
        let sink = self.error?;
        let mut msg = String::with_capacity(96);
        use std::fmt::Write as _;
        let _ = write!(&mut msg, "{detail} status={status}");
        if let Some(req) = &self.request_line {
            // Query opt-in only applies to the access log.
            let path = req
                .target
                .split_once('?')
                .map_or(req.target.as_str(), |(path, _)| path);
            let _ = write!(&mut msg, " method={} path={path}", req.method);
        }
        let vhost = (self.vhost != "-").then_some(self.vhost.as_str());
        let line = format_error_line(
            level,
            Some(SocketAddr::new(self.client_ip, self.client_port)),
            vhost,
            &msg,
            now,
        );
        Some((sink, line))
    }
}

enum LogCommand {
    Write {
        table_id: u64,
        sink: SinkId,
        line: Vec<u8>,
    },
    Install {
        table_id: u64,
        files: Vec<File>,
        retain_ids: Vec<u64>,
        ack: oneshot::Sender<()>,
    },
    Reopen {
        table_id: u64,
        files: Vec<File>,
        retain_ids: Vec<u64>,
        ack: oneshot::Sender<()>,
    },
    Shutdown,
}

/// Process-wide non-blocking hub owning the single optional `zubio-log` thread.
pub(super) struct LogHub {
    sender: OnceLock<mpsc::Sender<LogCommand>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped: Arc<AtomicU64>,
    write_errors: Arc<AtomicU64>,
    stopped: AtomicBool,
}

impl LogHub {
    pub(super) fn new() -> Self {
        Self {
            sender: OnceLock::new(),
            worker: Mutex::new(None),
            dropped: Arc::new(AtomicU64::new(0)),
            write_errors: Arc::new(AtomicU64::new(0)),
            stopped: AtomicBool::new(false),
        }
    }

    fn ensure_started(&self) -> io::Result<&mpsc::Sender<LogCommand>> {
        if let Some(tx) = self.sender.get() {
            return Ok(tx);
        }
        let mut guard = self.worker.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(tx) = self.sender.get() {
            return Ok(tx);
        }
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        let write_errors = Arc::clone(&self.write_errors);
        let handle = std::thread::Builder::new()
            .name("zubio-log".to_owned())
            .spawn(move || writer_loop(rx, write_errors))?;
        *guard = Some(handle);
        let _ = self.sender.set(tx);
        self.sender
            .get()
            .ok_or_else(|| io::Error::other("log writer initialization failed"))
    }

    /// Atomically install a newly prepared generation's log files on the writer thread.
    pub(super) async fn activate(
        &self,
        table_id: u64,
        files: Vec<File>,
        retain_ids: Vec<u64>,
    ) -> io::Result<()> {
        if files.is_empty() && self.sender.get().is_none() {
            return Ok(());
        }
        let tx = self.ensure_started()?.clone();
        let (ack_tx, ack_rx) = oneshot::channel();
        tokio::time::timeout(
            CONTROL_TIMEOUT,
            tx.send(LogCommand::Install {
                table_id,
                files,
                retain_ids,
                ack: ack_tx,
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "log writer activation timed out"))?
        .map_err(|_| io::Error::other("log writer channel closed"))?;
        tokio::time::timeout(CONTROL_TIMEOUT, ack_rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "log writer ack timed out"))?
            .map_err(|_| io::Error::other("log writer dropped activation ack"))
    }

    /// Atomically swap the active generation's file descriptors after log rotation.
    pub(super) async fn reopen(
        &self,
        table_id: u64,
        files: Vec<File>,
        retain_ids: Vec<u64>,
    ) -> io::Result<()> {
        if files.is_empty() && self.sender.get().is_none() {
            return Ok(());
        }
        let tx = self.ensure_started()?.clone();
        let (ack_tx, ack_rx) = oneshot::channel();
        tokio::time::timeout(
            CONTROL_TIMEOUT,
            tx.send(LogCommand::Reopen {
                table_id,
                files,
                retain_ids,
                ack: ack_tx,
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "log reopen timed out"))?
        .map_err(|_| io::Error::other("log writer channel closed"))?;
        tokio::time::timeout(CONTROL_TIMEOUT, ack_rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "log reopen ack timed out"))?
            .map_err(|_| io::Error::other("log writer dropped reopen ack"))
    }

    /// Lock-free, bounded, lossy enqueue of one formatted log line.
    #[inline]
    pub(super) fn emit(&self, table_id: u64, sink: SinkId, line: Vec<u8>) {
        let Some(tx) = self.sender.get() else {
            return;
        };
        if tx
            .try_send(LogCommand::Write {
                table_id,
                sink,
                line,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn emit_error(
        &self,
        table_id: u64,
        sink: SinkId,
        level: ErrorLevel,
        client: Option<SocketAddr>,
        vhost: Option<&str>,
        message: &str,
    ) {
        let line = format_error_line(level, client, vhost, message, SystemTime::now());
        self.emit(table_id, sink, line);
    }

    /// Emit Apache access (and optional 5xx/protocol-error) file log records for one request.
    pub(super) fn emit_request(
        &self,
        pending: &PendingAccess,
        status: u16,
        bytes: u64,
        complete: bool,
        rejected_protocol: Option<&'static str>,
        admission_reason: Option<&'static str>,
    ) {
        let now = SystemTime::now();
        if let Some((sink, line)) = pending.format_access(status, bytes, now) {
            self.emit(pending.table_id, sink, line);
        }
        if status >= 500 {
            let mut detail = match (rejected_protocol, complete) {
                (Some(proto), _) => format!("request rejected protocol={proto}"),
                (None, true) => "request failed".to_owned(),
                (None, false) => "request failed incomplete=true".to_owned(),
            };
            if let Some(reason) = admission_reason {
                detail.push_str(" reason=");
                detail.push_str(reason);
            }
            if let Some((sink, line)) =
                pending.format_server_error(ErrorLevel::Error, status, &detail, now)
            {
                self.emit(pending.table_id, sink, line);
            }
        } else if let Some(proto) = rejected_protocol
            && matches!(status, 400 | 408 | 414 | 431)
        {
            let detail = format!("request rejected protocol={proto}");
            if let Some((sink, line)) =
                pending.format_server_error(ErrorLevel::Warn, status, &detail, now)
            {
                self.emit(pending.table_id, sink, line);
            }
        }
    }

    #[inline]
    pub(super) fn dropped_lines(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    /// Drain queued lines, flush all buffers, and join the writer thread cleanly.
    pub(super) async fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(tx) = self.sender.get() {
            let _ = tokio::time::timeout(CONTROL_TIMEOUT, tx.send(LogCommand::Shutdown)).await;
        }
        let handle = self.worker.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(handle) = handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
    }
}

impl Drop for LogHub {
    fn drop(&mut self) {
        if !self.stopped.swap(true, Ordering::AcqRel)
            && let Some(tx) = self.sender.get()
        {
            let _ = tx.try_send(LogCommand::Shutdown);
        }
        if let Some(handle) = self.worker.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

struct SinkTable {
    id: u64,
    writers: Vec<BufWriter<File>>,
    dirty: Vec<bool>,
}

impl SinkTable {
    fn new(id: u64, files: Vec<File>) -> Self {
        let len = files.len();
        let writers = files
            .into_iter()
            .map(|file| BufWriter::with_capacity(BUF_WRITER_CAPACITY, file))
            .collect();
        Self {
            id,
            writers,
            dirty: vec![false; len],
        }
    }

    fn flush_dirty(&mut self, error_counter: &AtomicU64, in_error_streak: &mut bool) {
        for (writer, dirty) in self.writers.iter_mut().zip(self.dirty.iter_mut()) {
            if *dirty {
                if let Err(err) = writer.flush() {
                    record_write_error(error_counter, in_error_streak, &err);
                } else {
                    *in_error_streak = false;
                }
                *dirty = false;
            }
        }
    }

    fn flush_all(&mut self, error_counter: &AtomicU64, in_error_streak: &mut bool) {
        for (writer, dirty) in self.writers.iter_mut().zip(self.dirty.iter_mut()) {
            if let Err(err) = writer.flush() {
                record_write_error(error_counter, in_error_streak, &err);
            }
            *dirty = false;
        }
    }
}

fn record_write_error(counter: &AtomicU64, in_streak: &mut bool, err: &io::Error) {
    counter.fetch_add(1, Ordering::Relaxed);
    if !*in_streak {
        *in_streak = true;
        tracing::error!(
            target: "zubio",
            event = "file_log_write_error",
            os_error = err.raw_os_error()
        );
    }
}

fn writer_loop(mut rx: mpsc::Receiver<LogCommand>, write_errors: Arc<AtomicU64>) {
    let mut tables: Vec<SinkTable> = Vec::new();
    let mut in_error_streak = false;
    let mut shutting_down = false;

    while let Some(first) = rx.blocking_recv() {
        let handle = |cmd: LogCommand,
                      tables: &mut Vec<SinkTable>,
                      in_error_streak: &mut bool,
                      shutting_down: &mut bool| {
            match cmd {
                LogCommand::Write {
                    table_id,
                    sink,
                    line,
                } => {
                    if let Some(table) = tables.iter_mut().find(|t| t.id == table_id)
                        && let Some(writer) = table.writers.get_mut(sink.index())
                    {
                        if let Err(err) = writer.write_all(&line) {
                            record_write_error(&write_errors, in_error_streak, &err);
                        } else {
                            *in_error_streak = false;
                            if let Some(flag) = table.dirty.get_mut(sink.index()) {
                                *flag = true;
                            }
                        }
                    }
                }
                LogCommand::Install {
                    table_id,
                    files,
                    retain_ids,
                    ack,
                } => {
                    for table in tables.iter_mut() {
                        table.flush_dirty(&write_errors, in_error_streak);
                    }
                    let mut i = 0;
                    while i < tables.len() {
                        if tables[i].id == table_id || !retain_ids.contains(&tables[i].id) {
                            let mut removed = tables.remove(i);
                            removed.flush_all(&write_errors, in_error_streak);
                        } else {
                            i += 1;
                        }
                    }
                    if !files.is_empty() {
                        tables.push(SinkTable::new(table_id, files));
                    }
                    while tables.len() > MAX_RETAINED_TABLES {
                        let mut oldest = tables.remove(0);
                        oldest.flush_all(&write_errors, in_error_streak);
                    }
                    let _ = ack.send(());
                }
                LogCommand::Reopen {
                    table_id,
                    files,
                    retain_ids,
                    ack,
                } => {
                    let mut i = 0;
                    while i < tables.len() {
                        if tables[i].id != table_id && !retain_ids.contains(&tables[i].id) {
                            let mut removed = tables.remove(i);
                            removed.flush_all(&write_errors, in_error_streak);
                        } else {
                            i += 1;
                        }
                    }
                    if let Some(pos) = tables.iter().position(|t| t.id == table_id) {
                        let mut old =
                            std::mem::replace(&mut tables[pos], SinkTable::new(table_id, files));
                        old.flush_all(&write_errors, in_error_streak);
                    } else if !files.is_empty() {
                        tables.push(SinkTable::new(table_id, files));
                    }
                    let _ = ack.send(());
                }
                LogCommand::Shutdown => {
                    *shutting_down = true;
                }
            }
        };

        handle(first, &mut tables, &mut in_error_streak, &mut shutting_down);
        let mut batch = 1usize;
        while batch < MAX_DRAIN_BATCH {
            match rx.try_recv() {
                Ok(cmd) => {
                    handle(cmd, &mut tables, &mut in_error_streak, &mut shutting_down);
                    batch += 1;
                }
                Err(_) => break,
            }
        }
        for table in &mut tables {
            table.flush_dirty(&write_errors, &mut in_error_streak);
        }
        if shutting_down {
            while let Ok(cmd) = rx.try_recv() {
                handle(cmd, &mut tables, &mut in_error_streak, &mut shutting_down);
            }
            break;
        }
    }

    for table in &mut tables {
        table.flush_all(&write_errors, &mut in_error_streak);
    }
}

fn capture_target(uri: &http::Uri, include_query: bool) -> String {
    let raw = if include_query {
        uri.path_and_query()
            .map_or_else(|| uri.path(), http::uri::PathAndQuery::as_str)
    } else {
        uri.path()
    };
    let mut out = String::with_capacity(raw.len().min(MAX_TARGET_ESCAPED));
    escape_apache_bytes(raw.as_bytes(), MAX_TARGET_ESCAPED, &mut out);
    if out.is_empty() {
        out.push('-');
    }
    out
}

fn capture_header(
    headers: &HeaderMap,
    name: &header::HeaderName,
    max_escaped: usize,
) -> Option<String> {
    let raw = headers.get(name)?.as_bytes();
    if raw.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(raw.len().min(max_escaped));
    escape_apache_bytes(raw, max_escaped, &mut out);
    if out.is_empty() { None } else { Some(out) }
}

fn sanitize_vhost(host: &str) -> String {
    if host.is_empty() {
        return "-".to_owned();
    }
    let mut out = String::with_capacity(host.len().min(MAX_VHOST_BYTES));
    for byte in host.bytes().take(MAX_VHOST_BYTES) {
        if byte.is_ascii_graphic() && byte != b'"' && byte != b'\\' {
            out.push(char::from(byte));
        }
    }
    if out.is_empty() { "-".to_owned() } else { out }
}

/// Apache `ap_escape_logitem`-compatible escaping with an exact output byte ceiling
/// so adversarial inputs can never forge lines or amplify memory usage.
pub(crate) fn escape_apache_bytes(input: &[u8], max_escaped: usize, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let start_len = out.len();
    for &b in input {
        let written = out.len().saturating_sub(start_len);
        match b {
            b'"' => {
                if written.saturating_add(2) > max_escaped {
                    break;
                }
                out.push_str("\\\"");
            }
            b'\\' => {
                if written.saturating_add(2) > max_escaped {
                    break;
                }
                out.push_str("\\\\");
            }
            0x08 => {
                if written.saturating_add(2) > max_escaped {
                    break;
                }
                out.push_str("\\b");
            }
            b'\n' => {
                if written.saturating_add(2) > max_escaped {
                    break;
                }
                out.push_str("\\n");
            }
            b'\r' => {
                if written.saturating_add(2) > max_escaped {
                    break;
                }
                out.push_str("\\r");
            }
            b'\t' => {
                if written.saturating_add(2) > max_escaped {
                    break;
                }
                out.push_str("\\t");
            }
            0x0b => {
                if written.saturating_add(2) > max_escaped {
                    break;
                }
                out.push_str("\\v");
            }
            0x20..=0x7e => {
                if written.saturating_add(1) > max_escaped {
                    break;
                }
                out.push(char::from(b));
            }
            other => {
                if written.saturating_add(4) > max_escaped {
                    break;
                }
                out.push_str("\\x");
                out.push(char::from(HEX[usize::from(other >> 4)]));
                out.push(char::from(HEX[usize::from(other & 0x0f)]));
            }
        }
    }
}

fn http_version_str(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

#[allow(clippy::too_many_arguments)]
fn format_access_line(
    format: AccessLogFormat,
    vhost: &str,
    local_port: u16,
    client_ip: IpAddr,
    now: SystemTime,
    request_line: Option<&RequestLine>,
    status: u16,
    bytes: u64,
    referer: Option<&str>,
    user_agent: Option<&str>,
) -> Vec<u8> {
    let ts = cached_clf_timestamp(now);
    let mut line = Vec::with_capacity(256);
    if format == AccessLogFormat::VCombined {
        let _ = write!(&mut line, "{vhost}:{local_port} ");
    }
    let _ = write!(&mut line, "{client_ip} - - ");
    line.extend_from_slice(&ts);
    match request_line {
        Some(req) => {
            let _ = write!(
                &mut line,
                " \"{} {} {}\" ",
                req.method.as_str(),
                req.target,
                http_version_str(req.version)
            );
        }
        None => {
            line.extend_from_slice(b" \"-\" ");
        }
    }
    if bytes == 0 {
        let _ = write!(&mut line, "{status} -");
    } else {
        let _ = write!(&mut line, "{status} {bytes}");
    }
    if matches!(
        format,
        AccessLogFormat::VCombined | AccessLogFormat::Combined
    ) {
        let referer = referer.unwrap_or("-");
        let user_agent = user_agent.unwrap_or("-");
        let _ = write!(&mut line, " \"{referer}\" \"{user_agent}\"");
    }
    line.push(b'\n');
    line
}

pub(super) fn format_error_line(
    level: ErrorLevel,
    client: Option<SocketAddr>,
    vhost: Option<&str>,
    message: &str,
    now: SystemTime,
) -> Vec<u8> {
    let ts = format_error_timestamp(now);
    let pid = std::process::id();
    let mut escaped = String::with_capacity(message.len().min(MAX_ERROR_MESSAGE_ESCAPED));
    escape_apache_bytes(message.as_bytes(), MAX_ERROR_MESSAGE_ESCAPED, &mut escaped);
    let mut line = Vec::with_capacity(128 + escaped.len());
    line.extend_from_slice(&ts);
    let _ = write!(&mut line, " [zubio:{}] [pid {pid}]", level.as_str());
    if let Some(addr) = client {
        let _ = write!(&mut line, " [client {addr}]");
    }
    if let Some(host) = vhost {
        let host = sanitize_vhost(host);
        if host != "-" {
            let _ = write!(&mut line, " [host {host}]");
        }
    }
    let _ = writeln!(&mut line, " {escaped}");
    line
}

const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

const WEEKDAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];

/// Howard Hinnant's proleptic Gregorian civil-from-days algorithm (UTC).
/// Returns `(year, month 1..=12, day 1..=31, weekday 0=Sun..=6=Sat)`.
fn civil_from_unix_days(days_since_epoch: u64) -> (u32, u8, u8, u8) {
    let weekday = ((days_since_epoch + 4) % 7) as u8;
    let z = days_since_epoch.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + u64::from(m <= 2);
    let clamped_year = u32::try_from(year).unwrap_or(9999).min(9999);
    (clamped_year, m as u8, d as u8, weekday)
}

#[inline]
fn push_2(buf: &mut [u8], offset: usize, val: u8) {
    buf[offset] = b'0' + (val / 10) % 10;
    buf[offset + 1] = b'0' + (val % 10);
}

#[inline]
fn push_4(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset] = b'0' + ((val / 1000) % 10) as u8;
    buf[offset + 1] = b'0' + ((val / 100) % 10) as u8;
    buf[offset + 2] = b'0' + ((val / 10) % 10) as u8;
    buf[offset + 3] = b'0' + (val % 10) as u8;
}

#[inline]
fn push_6(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset] = b'0' + ((val / 100_000) % 10) as u8;
    buf[offset + 1] = b'0' + ((val / 10_000) % 10) as u8;
    buf[offset + 2] = b'0' + ((val / 1_000) % 10) as u8;
    buf[offset + 3] = b'0' + ((val / 100) % 10) as u8;
    buf[offset + 4] = b'0' + ((val / 10) % 10) as u8;
    buf[offset + 5] = b'0' + (val % 10) as u8;
}

/// Format `[DD/Mon/YYYY:HH:MM:SS +0000]` (28 bytes) in UTC.
fn format_clf_timestamp_secs(unix_secs: u64) -> [u8; 28] {
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let hour = (rem / 3600) as u8;
    let minute = ((rem % 3600) / 60) as u8;
    let second = (rem % 60) as u8;
    let (year, month, day, _) = civil_from_unix_days(days);
    let mon = MONTHS[usize::from(month.saturating_sub(1).min(11))];
    let mut out = *b"[00/Jan/0000:00:00:00 +0000]";
    push_2(&mut out, 1, day);
    out[4..7].copy_from_slice(mon);
    push_4(&mut out, 8, year);
    push_2(&mut out, 13, hour);
    push_2(&mut out, 16, minute);
    push_2(&mut out, 19, second);
    out
}

fn cached_clf_timestamp(now: SystemTime) -> [u8; 28] {
    static CACHE: OnceLock<Mutex<(u64, [u8; 28])>> = OnceLock::new();
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let cache = CACHE.get_or_init(|| Mutex::new((secs, format_clf_timestamp_secs(secs))));
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    if guard.0 != secs {
        *guard = (secs, format_clf_timestamp_secs(secs));
    }
    guard.1
}

/// Format Apache 2.4 error timestamp `[Day Mon DD HH:MM:SS.uuuuuu YYYY]` (33 bytes) in UTC.
fn format_error_timestamp(now: SystemTime) -> [u8; 33] {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let unix_secs = dur.as_secs();
    let micros = dur.subsec_micros();
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let hour = (rem / 3600) as u8;
    let minute = ((rem % 3600) / 60) as u8;
    let second = (rem % 60) as u8;
    let (year, month, day, weekday) = civil_from_unix_days(days);
    let wday = WEEKDAYS[usize::from(weekday.min(6))];
    let mon = MONTHS[usize::from(month.saturating_sub(1).min(11))];
    let mut out = *b"[Thu Jan 01 00:00:00.000000 1970]";
    out[1..4].copy_from_slice(wday);
    out[5..8].copy_from_slice(mon);
    push_2(&mut out, 9, day);
    push_2(&mut out, 12, hour);
    push_2(&mut out, 15, minute);
    push_2(&mut out, 18, second);
    push_6(&mut out, 21, micros);
    push_4(&mut out, 28, year);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn clf_and_error_timestamps_match_apache_format() {
        // 2026-12-19T13:14:32.540555Z (Saturday) -> unix 1797686072
        let ts = UNIX_EPOCH + Duration::new(1_797_686_072, 540_555_000);
        let clf = format_clf_timestamp_secs(1_797_686_072);
        assert_eq!(&clf, b"[19/Dec/2026:13:14:32 +0000]");
        let err = format_error_timestamp(ts);
        assert_eq!(&err, b"[Sat Dec 19 13:14:32.540555 2026]");
        // Epoch check: 1970-01-01T00:00:00Z (Thursday)
        assert_eq!(
            &format_clf_timestamp_secs(0),
            b"[01/Jan/1970:00:00:00 +0000]"
        );
        assert_eq!(
            &format_error_timestamp(UNIX_EPOCH),
            b"[Thu Jan 01 00:00:00.000000 1970]"
        );
        // Leap day: 2024-02-29T23:59:59Z (Thursday) -> unix 1709251199
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_251_199);
        assert_eq!(
            &format_clf_timestamp_secs(1_709_251_199),
            b"[29/Feb/2024:23:59:59 +0000]"
        );
        assert_eq!(
            &format_error_timestamp(leap),
            b"[Thu Feb 29 23:59:59.000000 2024]"
        );
    }

    #[test]
    fn escape_apache_bytes_neutralizes_log_injection_and_bounds_output() {
        let mut out = String::new();
        escape_apache_bytes(b"foo\"bar\\baz\r\n\t\x00\x1b\xff", 128, &mut out);
        assert_eq!(out, r#"foo\"bar\\baz\r\n\t\x00\x1b\xff"#);

        let mut capped = String::new();
        escape_apache_bytes(b"\x00\x00\x00", 6, &mut capped);
        // Only one full 4-byte \x00 fits inside 6 bytes; never splits an escape sequence.
        assert_eq!(capped, r"\x00");
    }

    #[test]
    fn formats_vcombined_combined_common_and_malformed_lines() {
        let ts = UNIX_EPOCH + Duration::from_secs(1_797_686_072);
        let req = RequestLine {
            method: Method::GET,
            target: "/hello/world".to_owned(),
            version: Version::HTTP_2,
        };
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

        let vcombined = format_access_line(
            AccessLogFormat::VCombined,
            "example.com",
            443,
            ip,
            ts,
            Some(&req),
            200,
            1536,
            Some("https://ref.example/"),
            Some("Mozilla/5.0"),
        );
        assert_eq!(
            String::from_utf8_lossy(&vcombined),
            "example.com:443 203.0.113.42 - - [19/Dec/2026:13:14:32 +0000] \"GET /hello/world HTTP/2.0\" 200 1536 \"https://ref.example/\" \"Mozilla/5.0\"\n"
        );

        let combined = format_access_line(
            AccessLogFormat::Combined,
            "example.com",
            443,
            ip,
            ts,
            Some(&req),
            304,
            0,
            None,
            None,
        );
        assert_eq!(
            String::from_utf8_lossy(&combined),
            "203.0.113.42 - - [19/Dec/2026:13:14:32 +0000] \"GET /hello/world HTTP/2.0\" 304 - \"-\" \"-\"\n"
        );

        let common = format_access_line(
            AccessLogFormat::Common,
            "example.com",
            80,
            ip,
            ts,
            None,
            400,
            0,
            None,
            None,
        );
        assert_eq!(
            String::from_utf8_lossy(&common),
            "203.0.113.42 - - [19/Dec/2026:13:14:32 +0000] \"-\" 400 -\n"
        );
    }

    #[test]
    fn target_strips_query_by_default_and_keeps_when_opted_in() -> Result<(), http::Error> {
        let uri: http::Uri = "/auth/callback?token=super-secret&next=/home".parse()?;
        assert_eq!(capture_target(&uri, false), "/auth/callback");
        assert_eq!(
            capture_target(&uri, true),
            "/auth/callback?token=super-secret&next=/home"
        );
        Ok(())
    }
}
