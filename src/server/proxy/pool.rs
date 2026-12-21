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

use http::{HeaderValue, StatusCode};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, UnixStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    task::AbortHandle,
    time::Instant,
};

use super::Upload;
use crate::config::{Endpoint, Pool as Options, Upstream};
use crate::server::{State, seconds};

pub(in crate::server) struct Pool {
    tunnel: Option<Arc<crate::tunnel::Verified>>,
    tls: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    pub(super) authority: String,
    pub(super) authority_header: HeaderValue,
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
        self.queue
            .total_wait_ns
            .fetch_add(elapsed, Ordering::Relaxed);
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
            pool.ready.notify_one();
        }
    }
}

struct Connection {
    sender: SendRequest<Upload>,
    task: AbortHandle,
    activity: Arc<crate::fastcgi::ActivityClock>,
    idle_deadline: Arc<AtomicU64>,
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
    pub(in crate::server) fn response_timeout(&self, default: u32) -> u32 {
        self.options.response_timeout_seconds.unwrap_or(default)
    }
    pub(super) fn available(&self) -> bool {
        self.capacity.available_permits() != 0
            || self
                .idle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|connection| !connection.sender.is_closed())
    }
    pub(super) fn discard_idle(&self) {
        self.idle.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.ready.notify_waiters();
    }
    pub(in crate::server) fn retire_one_idle(&self) -> bool {
        // Contention means someone is borrowing or returning a socket.
        // Skip that pool and drop the driver handle outside the lock.
        let candidate = {
            let Ok(mut idle) = self.idle.try_lock() else {
                return false;
            };
            if idle.is_empty() {
                return false;
            }
            idle.swap_remove(0)
        };
        let live = !candidate.sender.is_closed();
        drop(candidate);
        live
    }
    pub(super) async fn acquire_now(
        self: &Arc<Self>,
        state: &Arc<State>,
    ) -> Result<Lease, StatusCode> {
        if let Some(connection) = self.take_idle() {
            self.reuses.fetch_add(1, Ordering::Relaxed);
            return Ok(Lease {
                connection: Some(connection),
                pool: self.clone(),
            });
        }
        let permit = self
            .capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        self.connect(state, permit).await
    }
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
    pub(in crate::server) fn new(upstream: &Upstream) -> io::Result<Arc<Self>> {
        let tls = upstream
            .tls
            .as_ref()
            .map(|tls| {
                crate::config::load_upstream_tls(tls, &upstream.protocol)
                    .map_err(|_| io::Error::other("upstream TLS material rejected"))
            })
            .transpose()?;
        let authority = upstream.authority.clone().unwrap_or_default();
        let authority_header =
            HeaderValue::from_str(&authority).unwrap_or_else(|_| HeaderValue::from_static(""));
        Ok(Arc::new(Self {
            tunnel: upstream.tunnel.as_ref().map(|t| t.prepared()).transpose()?,
            tls,
            authority,
            authority_header,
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
        }))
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
        let now = Instant::now();
        let idle_timeout = seconds(self.options.idle_timeout_seconds);
        let max_age = seconds(self.options.max_age_seconds);
        let mut expired = Vec::new();
        let chosen = {
            let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            while let Some(connection) = idle.pop() {
                if !connection.sender.is_closed()
                    && !connection.timed_out.load(Ordering::Acquire)
                    && now.duration_since(connection.returned) < idle_timeout
                    && now.duration_since(connection.created) < max_age
                {
                    connection.idle_deadline.store(0, Ordering::Release);
                    found = Some(connection);
                    break;
                }
                expired.push(connection);
            }
            found
        };
        drop(expired);
        chosen
    }

    pub(in crate::server) fn wait_budget(&self) -> Duration {
        seconds(self.options.wait_timeout_seconds)
    }

    /// FastCGI peer-buffer waits and socket waits share one bounded queue.
    /// Only time spent waiting consumes the per-request queue budget.
    pub(in crate::server) async fn acquire_slot(
        &self,
        slots: &Arc<Semaphore>,
        remaining: &mut Duration,
        deadline: Option<Instant>,
    ) -> Result<OwnedSemaphorePermit, StatusCode> {
        if let Ok(permit) = slots.clone().try_acquire_owned() {
            return Ok(permit);
        }
        let _waiter = self.waiters.try_acquire().map_err(|_| {
            self.queue.rejected.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        })?;
        let queued = self.queue.entered();
        let end = queued.started + *remaining;
        let end = deadline.map_or(end, |limit| limit.min(end));
        if end > queued.started
            && let Ok(Ok(permit)) =
                tokio::time::timeout_at(end, slots.clone().acquire_owned()).await
            && Instant::now() < end
        {
            *remaining = remaining.saturating_sub(queued.started.elapsed());
            queued.finish(QueueOutcome::Completed);
            return Ok(permit);
        }
        queued.finish(QueueOutcome::TimedOut);
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }

    pub(in crate::server) async fn acquire_raw(
        self: &Arc<Self>,
        state: &Arc<State>,
        mut remaining: Duration,
    ) -> Result<Tracked, StatusCode> {
        let permit = self
            .acquire_slot(&self.capacity, &mut remaining, None)
            .await?;
        let io = self.dial(state, permit).await?;
        self.connects.fetch_add(1, Ordering::Relaxed);
        Ok(io)
    }

    pub(in crate::server) fn complete_raw(&self) {
        self.exchanges.fetch_add(1, Ordering::Relaxed);
    }

    #[inline(never)]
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
        let rejected = &state.stats.0.admission_rejections;
        resources._global = Some(
            state
                .upstream_connections
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    rejected
                        .upstream_connections
                        .fetch_add(1, Ordering::Relaxed);
                    StatusCode::SERVICE_UNAVAILABLE
                })?,
        );
        resources._buffer = Some(
            state
                .buffer(state.limits.socket_reservation())
                .inspect_err(|_| {
                    rejected.upstream_buffers.fetch_add(1, Ordering::Relaxed);
                })?,
        );
        let connect = async {
            match &self.endpoint {
                Endpoint::Tcp { address } => {
                    let stream = if let Some(tunnel) = &self.tunnel {
                        let unavailable = || {
                            io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "WireGuard proof admission exhausted",
                            )
                        };
                        let limited = state
                            .tunnel_checks
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| unavailable())?;
                        let blocking = state
                            .blocking
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| unavailable())?;
                        let buffer = state
                            .buffer(crate::tunnel::BUFFER_BYTES)
                            .map_err(|_| unavailable())?;
                        tunnel
                            .connect(*address, [limited, blocking, buffer])
                            .await?
                    } else {
                        TcpStream::connect(address).await?
                    };
                    stream.set_nodelay(true)?;
                    if self.options.tcp_keepalive {
                        socket2::SockRef::from(&stream).set_keepalive(true)?;
                    }
                    if let Some((config, name)) = &self.tls {
                        let connector = tokio_rustls::TlsConnector::from(config.clone());
                        let stream = connector.connect(name.clone(), stream).await?;
                        Ok(Transport::Tls(Box::new(stream)))
                    } else {
                        Ok(Transport::Tcp(stream))
                    }
                }
                Endpoint::Unix { path } => UnixStream::connect(path).await.map(Transport::Unix),
                Endpoint::Host { host, port } => {
                    let Some((config, name)) = &self.tls else {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "host upstream requires verified TLS",
                        ));
                    };
                    let dns_permit = state.blocking.clone().try_acquire_owned().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "blocking pool exhausted for upstream DNS resolution",
                        )
                    })?;
                    let host_owned = host.clone();
                    let port_val = *port;
                    let addrs = tokio::task::spawn_blocking(move || {
                        let _permit = dns_permit;
                        std::net::ToSocketAddrs::to_socket_addrs(&(host_owned.as_str(), port_val))
                            .map(Iterator::collect::<Vec<_>>)
                    })
                    .await
                    .map_err(|_| io::Error::other("upstream DNS task failed"))??;
                    let mut chosen = None;
                    for addr in addrs {
                        if is_public_ip(addr.ip()) {
                            chosen = Some(addr);
                            break;
                        }
                    }
                    let addr = chosen.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "host upstream resolved to no permitted public IP address",
                        )
                    })?;
                    let stream = TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    if self.options.tcp_keepalive {
                        socket2::SockRef::from(&stream).set_keepalive(true)?;
                    }
                    let connector = tokio_rustls::TlsConnector::from(config.clone());
                    let stream = connector.connect(name.clone(), stream).await?;
                    Ok(Transport::Tls(Box::new(stream)))
                }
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
                } else if error.kind() == io::ErrorKind::WouldBlock
                    && (self.tunnel.is_some() || matches!(self.endpoint, Endpoint::Host { .. }))
                {
                    StatusCode::SERVICE_UNAVAILABLE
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
        let activity = Arc::new(crate::fastcgi::ActivityClock::new());
        Ok(Tracked {
            transport,
            activity,
            _resources: resources,
        })
    }

    #[inline(never)]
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
        let idle_deadline = Arc::new(AtomicU64::new(0));
        let timed_out = Arc::new(AtomicBool::new(false));
        let progress = seconds(
            self.options
                .response_timeout_seconds
                .unwrap_or(state.limits.progress_timeout_seconds),
        );
        let idle_timeout = seconds(self.options.idle_timeout_seconds);
        let driver_timed_out = timed_out.clone();
        let driver_idle = idle_deadline.clone();
        let driver_activity = activity.clone();
        let task = tokio::spawn(async move {
            drive(
                connection.with_upgrades(),
                driver_idle,
                driver_activity,
                driver_timed_out,
                progress,
                idle_timeout,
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
                activity,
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
            let deadline_ns = connection.activity.elapsed_ns(deadline).max(1);
            connection.returned = now;
            let mut idle = self.pool.idle.lock().unwrap_or_else(|p| p.into_inner());
            if idle.len() < self.pool.options.idle_connections as usize
                && !connection.timed_out.load(Ordering::Acquire)
            {
                connection
                    .idle_deadline
                    .store(deadline_ns, Ordering::Release);
                idle.push(connection);
                drop(idle);
                self.pool.ready.notify_one();
            }
        }
    }
}

#[inline(never)]
async fn drive<F: std::future::Future>(
    connection: F,
    idle_deadline: Arc<AtomicU64>,
    activity: Arc<crate::fastcgi::ActivityClock>,
    timed_out: Arc<AtomicBool>,
    progress: Duration,
    idle_timeout: Duration,
) {
    tokio::pin!(connection);
    let check_step = progress.min(idle_timeout).max(Duration::from_millis(50));
    loop {
        let idle_ns = idle_deadline.load(Ordering::Acquire);
        let (last_active, active_deadline, wake_at) = if idle_ns != 0 {
            let d = activity.instant_from_ns(idle_ns);
            (d, d, d)
        } else {
            let last = activity.last_instant();
            let active = last + progress;
            let step = Instant::now() + check_step;
            (last, active, active.min(step))
        };
        tokio::select! {
            _ = &mut connection => break,
            _ = tokio::time::sleep_until(wake_at) => {
                let cur_idle = idle_deadline.load(Ordering::Acquire);
                if cur_idle != 0 {
                    if Instant::now() >= activity.instant_from_ns(cur_idle) {
                        timed_out.store(true, Ordering::Release);
                        break;
                    }
                } else if idle_ns == 0
                    && activity.last_instant() == last_active
                    && Instant::now() >= active_deadline
                {
                    timed_out.store(true, Ordering::Release);
                    break;
                }
            }
        }
    }
}

enum Transport {
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Unix(UnixStream),
}
pub(in crate::server) struct Tracked {
    // Field order closes the physical socket before releasing reservations.
    // These permits also follow the IO into a WebSocket upgrade.
    transport: Transport,
    activity: Arc<crate::fastcgi::ActivityClock>,
    _resources: Resources,
}

impl Tracked {
    #[cfg(feature = "experimental-phpd")]
    pub(in crate::server) fn private_peer_uid(&self) -> io::Result<u32> {
        match &self.transport {
            Transport::Unix(socket) => Ok(socket.peer_cred()?.uid()),
            _ => Err(io::Error::other("PHP companion requires Unix transport")),
        }
    }
    pub(in crate::server) fn activity(&self) -> Arc<crate::fastcgi::ActivityClock> {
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
            Transport::Tls(socket) => Pin::new(socket.as_mut()).poll_read(cx, buffer),
            Transport::Unix(socket) => Pin::new(socket).poll_read(cx, buffer),
        };
        if matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() > before {
            self.activity.touch();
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
            Transport::Tls(socket) => Pin::new(socket.as_mut()).poll_write(cx, bytes),
            Transport::Unix(socket) => Pin::new(socket).poll_write(cx, bytes),
        };
        if matches!(result, Poll::Ready(Ok(count)) if count > 0) {
            self.activity.touch();
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_flush(cx),
            Transport::Tls(socket) => Pin::new(socket.as_mut()).poll_flush(cx),
            Transport::Unix(socket) => Pin::new(socket).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_shutdown(cx),
            Transport::Tls(socket) => Pin::new(socket.as_mut()).poll_shutdown(cx),
            Transport::Unix(socket) => Pin::new(socket).poll_shutdown(cx),
        }
    }
}

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                // Reject CGNAT 100.64.0.0/10, 0.0.0.0/8, benchmark 198.18.0.0/15, reserved >=240.0.0.0
                && o[0] != 0
                && !(o[0] == 100 && (64..=127).contains(&o[1]))
                && !(o[0] == 198 && matches!(o[1], 18 | 19))
                && o[0] < 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // Allowlist global unicast 2000::/3 (automatically excludes ::/96,
            // ::1, 64:ff9b::/96 NAT64, 100::/64 discard, fc00::/7 ULA, fe80::/10
            // link-local, fec0::/10 site-local, ff00::/8 multicast) and exclude
            // special-purpose ranges inside 2000::/3 (Teredo, benchmarking,
            // ORCHID/ORCHIDv2, documentation, and 6to4).
            (seg[0] & 0xe000) == 0x2000
                && !(seg[0] == 0x2001 && seg[1] == 0x0000)
                && !(seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000)
                && !(seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010)
                && !(seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020)
                && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
                && seg[0] != 0x2002
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_public_ip;
    use std::net::IpAddr;

    #[test]
    fn ipv6_allowlist_blocks_special_purpose_and_translation_ranges()
    -> Result<(), std::net::AddrParseError> {
        for blocked in [
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:1::1",
            "2001:0::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "fec0::1",
            "100::1",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "fc00::1",
            "fe80::1",
            "::1",
            "::",
            "ff02::1",
            "100.64.0.1",
            "198.18.0.1",
        ] {
            let ip: IpAddr = blocked.parse()?;
            assert!(!is_public_ip(ip), "{blocked} must not be treated as public");
        }
        for allowed in ["2606:4700:4700::1111", "2001:4860:4860::8888", "1.1.1.1"] {
            let ip: IpAddr = allowed.parse()?;
            assert!(is_public_ip(ip), "{allowed} should be public");
        }
        Ok(())
    }
}
