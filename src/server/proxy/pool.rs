use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use http::StatusCode;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, UnixStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, watch},
    task::AbortHandle,
    time::Instant,
};

use super::Upload;
use crate::config::{Endpoint, Pool as Options, Upstream};
use crate::server::{State, seconds};

pub(in crate::server) struct Pool {
    pub(super) authority: String,
    pub(super) options: Options,
    endpoint: Endpoint,
    capacity: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
    idle: Mutex<Vec<Connection>>,
    ready: Notify,
    connect_attempts: AtomicU64,
    connect_failures: ConnectFailures,
    queue: Queue,
    pub(super) connects: AtomicU64,
    pub(super) exchanges: AtomicU64,
    pub(super) reuses: AtomicU64,
}

#[derive(serde::Serialize)]
pub(in crate::server) struct Snapshot {
    connections: usize,
    idle: usize,
    waiting: usize,
    connects: u64,
    connect_attempts: u64,
    connect_failures: FailureSnapshot,
    reuses: u64,
    responses_complete: u64,
    queue: QueueSnapshot,
}

#[derive(Default)]
struct Queue {
    waits: AtomicU64,
    completed: AtomicU64,
    timed_out: AtomicU64,
    cancelled: AtomicU64,
    rejected: AtomicU64,
    total_wait_ns: AtomicU64,
    max_wait_ns: AtomicU64,
}

#[derive(serde::Serialize)]
struct QueueSnapshot {
    waits: u64,
    completed: u64,
    timed_out: u64,
    cancelled: u64,
    rejected: u64,
    total_wait_ns: u64,
    max_wait_ns: u64,
}

enum QueueOutcome {
    Completed,
    TimedOut,
    Cancelled,
}

struct Queued<'a> {
    queue: &'a Queue,
    started: Instant,
    outcome: QueueOutcome,
}

impl Queue {
    fn snapshot(&self) -> QueueSnapshot {
        QueueSnapshot {
            waits: self.waits.load(Ordering::Relaxed),
            completed: self.completed.load(Ordering::Relaxed),
            timed_out: self.timed_out.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            total_wait_ns: self.total_wait_ns.load(Ordering::Relaxed),
            max_wait_ns: self.max_wait_ns.load(Ordering::Relaxed),
        }
    }
    fn entered(&self) -> Queued<'_> {
        let started = Instant::now();
        self.waits.fetch_add(1, Ordering::Relaxed);
        Queued {
            queue: self,
            started,
            outcome: QueueOutcome::Cancelled,
        }
    }
}

impl Queued<'_> {
    fn finish(mut self, outcome: QueueOutcome) {
        self.outcome = outcome;
    }
}
impl Drop for Queued<'_> {
    fn drop(&mut self) {
        let elapsed = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let _ =
            self.queue
                .total_wait_ns
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |total| {
                    Some(total.saturating_add(elapsed))
                });
        self.queue.max_wait_ns.fetch_max(elapsed, Ordering::Relaxed);
        match self.outcome {
            QueueOutcome::Completed => &self.queue.completed,
            QueueOutcome::TimedOut => &self.queue.timed_out,
            QueueOutcome::Cancelled => &self.queue.cancelled,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct ConnectFailures {
    not_found: AtomicU64,
    permission_denied: AtomicU64,
    refused: AtomicU64,
    backlog: AtomicU64,
    resource: AtomicU64,
    timeout: AtomicU64,
    invalid_path: AtomicU64,
    other: AtomicU64,
}

#[derive(serde::Serialize)]
struct FailureSnapshot {
    not_found: u64,
    permission_denied: u64,
    refused: u64,
    backlog: u64,
    resource: u64,
    timeout: u64,
    invalid_path: u64,
    other: u64,
}

impl ConnectFailures {
    fn snapshot(&self) -> FailureSnapshot {
        FailureSnapshot {
            not_found: self.not_found.load(Ordering::Relaxed),
            permission_denied: self.permission_denied.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            backlog: self.backlog.load(Ordering::Relaxed),
            resource: self.resource.load(Ordering::Relaxed),
            timeout: self.timeout.load(Ordering::Relaxed),
            invalid_path: self.invalid_path.load(Ordering::Relaxed),
            other: self.other.load(Ordering::Relaxed),
        }
    }
    fn record(&self, error: &io::Error) {
        use rustix::io::Errno;
        let counter = match error.raw_os_error().map(Errno::from_raw_os_error) {
            Some(Errno::NOENT) => &self.not_found,
            Some(Errno::ACCESS | Errno::PERM) => &self.permission_denied,
            Some(Errno::CONNREFUSED) => &self.refused,
            Some(Errno::AGAIN) => &self.backlog,
            Some(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM) => &self.resource,
            Some(Errno::TIMEDOUT) => &self.timeout,
            Some(Errno::NOTDIR | Errno::NOTSOCK | Errno::NAMETOOLONG) => &self.invalid_path,
            _ => &self.other,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

struct Resources {
    _global: Option<OwnedSemaphorePermit>,
    _pool: Option<OwnedSemaphorePermit>,
    _buffer: Option<OwnedSemaphorePermit>,
    pool: Weak<Pool>,
}
impl Drop for Resources {
    fn drop(&mut self) {
        drop(self._global.take());
        drop(self._pool.take());
        drop(self._buffer.take());
        if let Some(pool) = self.pool.upgrade() {
            pool.ready.notify_waiters();
        }
    }
}

struct Connection {
    sender: SendRequest<Upload>,
    task: AbortHandle,
    idle_deadline: watch::Sender<Option<Instant>>,
    timed_out: Arc<AtomicBool>,
    created: Instant,
    exchanges: u32,
    returned: Instant,
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Lease {
    connection: Option<Connection>,
    pub(super) pool: Arc<Pool>,
}

impl Pool {
    pub(in crate::server) fn snapshot(&self) -> Snapshot {
        Snapshot {
            connections: self.options.connections as usize - self.capacity.available_permits(),
            idle: self
                .idle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .filter(|connection| !connection.sender.is_closed())
                .count(),
            waiting: self.options.waiting_requests as usize - self.waiters.available_permits(),
            connects: self.connects.load(Ordering::Relaxed),
            connect_attempts: self.connect_attempts.load(Ordering::Relaxed),
            connect_failures: self.connect_failures.snapshot(),
            reuses: self.reuses.load(Ordering::Relaxed),
            responses_complete: self.exchanges.load(Ordering::Relaxed),
            queue: self.queue.snapshot(),
        }
    }
    pub(in crate::server) fn new(upstream: &Upstream) -> Arc<Self> {
        Arc::new(Self {
            authority: upstream.authority.clone().unwrap_or_default(),
            options: upstream.pool.clone(),
            endpoint: upstream.endpoint.clone(),
            capacity: Arc::new(Semaphore::new(upstream.pool.connections as usize)),
            waiters: Arc::new(Semaphore::new(upstream.pool.waiting_requests as usize)),
            idle: Mutex::new(Vec::new()),
            ready: Notify::new(),
            connect_attempts: AtomicU64::new(0),
            connect_failures: ConnectFailures::default(),
            queue: Queue::default(),
            connects: AtomicU64::new(0),
            exchanges: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
        })
    }

    pub(super) async fn acquire(self: &Arc<Self>, state: &Arc<State>) -> Result<Lease, StatusCode> {
        if let Some(connection) = self.take_idle() {
            self.reuses.fetch_add(1, Ordering::Relaxed);
            return Ok(Lease {
                connection: Some(connection),
                pool: self.clone(),
            });
        }
        if let Ok(permit) = self.capacity.clone().try_acquire_owned() {
            return self.connect(state, permit).await;
        }
        let _waiter = self.waiters.clone().try_acquire_owned().map_err(|_| {
            self.queue.rejected.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        })?;
        let queued = self.queue.entered();
        let deadline = Instant::now() + seconds(self.options.wait_timeout_seconds);
        loop {
            let notified = self.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(connection) = self.take_idle() {
                queued.finish(QueueOutcome::Completed);
                self.reuses.fetch_add(1, Ordering::Relaxed);
                return Ok(Lease {
                    connection: Some(connection),
                    pool: self.clone(),
                });
            }
            if let Ok(permit) = self.capacity.clone().try_acquire_owned() {
                queued.finish(QueueOutcome::Completed);
                return self.connect(state, permit).await;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                queued.finish(QueueOutcome::TimedOut);
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
    }

    fn take_idle(&self) -> Option<Connection> {
        let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        idle.retain(|connection| {
            !connection.sender.is_closed()
                && now.duration_since(connection.returned)
                    < seconds(self.options.idle_timeout_seconds)
                && now.duration_since(connection.created) < seconds(self.options.max_age_seconds)
        });
        while let Some(connection) = idle.pop() {
            if connection.idle_deadline.send(None).is_ok() {
                return Some(connection);
            }
        }
        None
    }

    pub(in crate::server) async fn acquire_raw(
        self: &Arc<Self>,
        state: &Arc<State>,
    ) -> Result<Tracked, StatusCode> {
        let permit = match self.capacity.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let _waiter = self.waiters.clone().try_acquire_owned().map_err(|_| {
                    self.queue.rejected.fetch_add(1, Ordering::Relaxed);
                    StatusCode::SERVICE_UNAVAILABLE
                })?;
                let queued = self.queue.entered();
                let permit = match tokio::time::timeout(
                    seconds(self.options.wait_timeout_seconds),
                    self.capacity.clone().acquire_owned(),
                )
                .await
                {
                    Ok(result) => result.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                    Err(_) => {
                        queued.finish(QueueOutcome::TimedOut);
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                };
                queued.finish(QueueOutcome::Completed);
                permit
            }
        };
        let io = self.dial(state, permit).await?;
        self.connects.fetch_add(1, Ordering::Relaxed);
        Ok(io)
    }

    pub(in crate::server) fn complete_raw(&self) {
        self.exchanges.fetch_add(1, Ordering::Relaxed);
    }

    async fn dial(
        self: &Arc<Self>,
        state: &Arc<State>,
        permit: OwnedSemaphorePermit,
    ) -> Result<Tracked, StatusCode> {
        let mut resources = Resources {
            _global: None,
            _pool: Some(permit),
            _buffer: None,
            pool: Arc::downgrade(self),
        };
        resources._global = Some(
            state
                .upstream_connections
                .clone()
                .try_acquire_owned()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        );
        resources._buffer = Some(
            state.buffer(
                state
                    .limits
                    .header_bytes
                    .saturating_mul(2)
                    .saturating_add(state.limits.stream_buffer_bytes.saturating_mul(2)),
            )?,
        );
        let connect = async {
            match &self.endpoint {
                Endpoint::Tcp { address } => {
                    let stream = TcpStream::connect(address).await?;
                    stream.set_nodelay(true)?;
                    Ok(Transport::Tcp(stream))
                }
                Endpoint::Unix { path } => UnixStream::connect(path).await.map(Transport::Unix),
            }
        };
        self.connect_attempts.fetch_add(1, Ordering::Relaxed);
        let transport = match tokio::time::timeout(
            seconds(self.options.connect_timeout_seconds),
            connect,
        )
        .await
        {
            Ok(Ok(transport)) => transport,
            Ok(Err(error)) => {
                self.connect_failures.record(&error);
                return Err(if error.kind() == io::ErrorKind::TimedOut {
                    StatusCode::GATEWAY_TIMEOUT
                } else {
                    StatusCode::BAD_GATEWAY
                });
            }
            Err(_) => {
                self.connect_failures
                    .timeout
                    .fetch_add(1, Ordering::Relaxed);
                return Err(StatusCode::GATEWAY_TIMEOUT);
            }
        };
        let activity = Arc::new(Mutex::new(Instant::now()));
        Ok(Tracked {
            transport,
            activity: activity.clone(),
            _resources: resources,
        })
    }

    async fn connect(
        self: &Arc<Self>,
        state: &Arc<State>,
        permit: OwnedSemaphorePermit,
    ) -> Result<Lease, StatusCode> {
        let io = self.dial(state, permit).await?;
        let activity = io.activity.clone();
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder
            .max_headers(state.limits.header_count as usize)
            .max_header_size(state.limits.header_bytes as usize)
            .max_buf_size((state.limits.header_bytes as usize).max(8192))
            .allow_spaces_after_header_name_in_responses(false)
            .allow_obsolete_multiline_headers_in_responses(false)
            .ignore_invalid_headers_in_responses(false);
        let (sender, connection) = builder
            .handshake::<_, Upload>(TokioIo::new(io))
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let (idle_deadline, receiver) = watch::channel(None);
        let timed_out = Arc::new(AtomicBool::new(false));
        let progress = seconds(state.limits.progress_timeout_seconds);
        let driver_timed_out = timed_out.clone();
        let task = tokio::spawn(async move {
            drive(
                connection.with_upgrades(),
                receiver,
                activity,
                driver_timed_out,
                progress,
            )
            .await;
        })
        .abort_handle();
        self.connects.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        Ok(Lease {
            connection: Some(Connection {
                sender,
                task,
                idle_deadline,
                timed_out,
                created: now,
                returned: now,
                exchanges: 0,
            }),
            pool: self.clone(),
        })
    }
}

impl Lease {
    pub(super) fn sender(&mut self) -> Result<&mut SendRequest<Upload>, StatusCode> {
        self.connection
            .as_mut()
            .map(|connection| &mut connection.sender)
            .ok_or(StatusCode::BAD_GATEWAY)
    }
    pub(super) fn error_status(&self) -> StatusCode {
        if self
            .connection
            .as_ref()
            .is_some_and(|connection| connection.timed_out.load(Ordering::Acquire))
        {
            StatusCode::GATEWAY_TIMEOUT
        } else {
            StatusCode::BAD_GATEWAY
        }
    }
    pub(super) fn finish(mut self, reusable: bool) {
        let Some(mut connection) = self.connection.take() else {
            return;
        };
        self.pool.exchanges.fetch_add(1, Ordering::Relaxed);
        connection.exchanges = connection.exchanges.saturating_add(1);
        let now = Instant::now();
        if reusable
            && self.pool.options.reuse
            && !connection.sender.is_closed()
            && connection.exchanges < self.pool.options.max_requests
            && now.duration_since(connection.created) < seconds(self.pool.options.max_age_seconds)
        {
            let deadline = (now + seconds(self.pool.options.idle_timeout_seconds))
                .min(connection.created + seconds(self.pool.options.max_age_seconds));
            connection.returned = now;
            let mut idle = self.pool.idle.lock().unwrap_or_else(|p| p.into_inner());
            if idle.len() < self.pool.options.idle_connections as usize
                && connection.idle_deadline.send(Some(deadline)).is_ok()
            {
                idle.push(connection);
                self.pool.ready.notify_waiters();
            }
        }
    }
}

async fn drive<F: std::future::Future>(
    connection: F,
    mut idle: watch::Receiver<Option<Instant>>,
    activity: Arc<Mutex<Instant>>,
    timed_out: Arc<AtomicBool>,
    progress: Duration,
) {
    tokio::pin!(connection);
    loop {
        let now = *activity.lock().unwrap_or_else(|p| p.into_inner());
        let deadline = idle.borrow().unwrap_or(now + progress);
        tokio::select! {
            _ = &mut connection => break,
            _ = tokio::time::sleep_until(deadline) => {
                let last = *activity.lock().unwrap_or_else(|p| p.into_inner());
                if idle.borrow().is_some() || last == now { timed_out.store(true, Ordering::Release); break; }
            }
            changed = idle.changed() => { if changed.is_err() { break; } }
        }
    }
}

enum Transport {
    Tcp(TcpStream),
    Unix(UnixStream),
}
pub(in crate::server) struct Tracked {
    // Field order closes the physical socket before releasing reservations.
    // These permits also follow the IO into a WebSocket upgrade.
    transport: Transport,
    activity: Arc<Mutex<Instant>>,
    _resources: Resources,
}

impl Tracked {
    pub(in crate::server) fn activity(&self) -> Arc<Mutex<Instant>> {
        self.activity.clone()
    }
}

impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_read(cx, buffer),
            Transport::Unix(socket) => Pin::new(socket).poll_read(cx, buffer),
        };
        if matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() > before {
            *self.activity.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
        }
        result
    }
}
impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_write(cx, bytes),
            Transport::Unix(socket) => Pin::new(socket).poll_write(cx, bytes),
        };
        if matches!(result, Poll::Ready(Ok(count)) if count > 0) {
            *self.activity.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_flush(cx),
            Transport::Unix(socket) => Pin::new(socket).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_shutdown(cx),
            Transport::Unix(socket) => Pin::new(socket).poll_shutdown(cx),
        }
    }
}
