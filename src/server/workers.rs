//! Dedicated frontend LocalSets on one shared Tokio runtime. There is exactly
//! one IO/scheduler pool and one blocking pool, regardless of frontend count.

use serde::Serialize;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    runtime::Runtime,
    sync::{mpsc, oneshot},
    task::JoinSet,
};

use super::{
    ConnectionLease, Generation, SocketIdentity, State, failure, h1, h2, seconds, supervise,
};
use crate::config::Listener;

#[repr(align(128))]
#[derive(Default)]
pub(super) struct Stats {
    queued: AtomicUsize,
    active: AtomicUsize,
    accepted: AtomicU64,
    requests: AtomicU64,
    completed: AtomicU64,
    partial: AtomicU64,
}

#[derive(Serialize)]
pub(super) struct Snapshot {
    id: usize,
    queued: usize,
    active: usize,
    accepted: u64,
}

impl Stats {
    #[inline]
    fn load(&self) -> usize {
        self.active
            .load(Ordering::Relaxed)
            .saturating_add(self.queued.load(Ordering::Relaxed))
    }

    pub(super) fn snapshot(&self, id: usize) -> Snapshot {
        Snapshot {
            id,
            queued: self.queued.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            accepted: self.accepted.load(Ordering::Relaxed),
        }
    }

    #[inline]
    pub(super) fn record_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn record_outcome(&self, complete: bool) {
        if complete {
            self.completed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.partial.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn request_totals(&self) -> (u64, u64, u64) {
        (
            self.requests.load(Ordering::Relaxed),
            self.completed.load(Ordering::Relaxed),
            self.partial.load(Ordering::Relaxed),
        )
    }
}

struct Admission {
    stats: Arc<Stats>,
    active: bool,
}
impl Admission {
    fn queued(stats: Arc<Stats>) -> Self {
        stats.queued.fetch_add(1, Ordering::Relaxed);
        Self {
            stats,
            active: false,
        }
    }
    fn activate(&mut self) {
        self.stats.queued.fetch_sub(1, Ordering::Relaxed);
        self.stats.active.fetch_add(1, Ordering::Relaxed);
        self.stats.accepted.fetch_add(1, Ordering::Relaxed);
        self.active = true;
    }
}
impl Drop for Admission {
    fn drop(&mut self) {
        if self.active {
            self.stats.active.fetch_sub(1, Ordering::Relaxed);
        } else {
            self.stats.queued.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub(super) struct Socket {
    pub socket: TcpStream,
    pub endpoints: SocketIdentity,
    pub listener: usize,
    pub generation: Arc<Generation>,
    pub lease: ConnectionLease,
    pub accepted_at: tokio::time::Instant,
}

struct Handoff {
    socket: Socket,
    admission: Admission,
}

pub(super) struct Dispatcher {
    senders: Vec<mpsc::Sender<Handoff>>,
    next: AtomicUsize,
    stats: Vec<Arc<Stats>>,
}

impl Dispatcher {
    pub(super) fn dispatch(&self, socket: Socket) -> bool {
        let count = self.senders.len();
        if count == 1 {
            if let Ok(permit) = self.senders[0].try_reserve() {
                let admission = Admission::queued(self.stats[0].clone());
                permit.send(Handoff { socket, admission });
                return true;
            }
            super::tcp::abort_close(&socket.socket);
            return false;
        }

        let seq = self.next.fetch_add(1, Ordering::Relaxed);
        let first = seq % count;
        // Prefer the least-loaded worker (`active + queued`) using a full scan
        // for small worker pools and Power-of-Two-Choices for larger pools,
        // falling back to a ring scan if the preferred queue is full.
        let preferred = if count <= 8 {
            let mut best_idx = first;
            let mut best_load = self.stats[first].load();
            for offset in 1..count {
                let idx = (first + offset) % count;
                let load = self.stats[idx].load();
                if load < best_load {
                    best_load = load;
                    best_idx = idx;
                }
            }
            best_idx
        } else {
            let step = (seq / count) % (count - 1) + 1;
            let second = (first + step) % count;
            if self.stats[second].load() < self.stats[first].load() {
                second
            } else {
                first
            }
        };

        if let Ok(permit) = self.senders[preferred].try_reserve() {
            let admission = Admission::queued(self.stats[preferred].clone());
            permit.send(Handoff { socket, admission });
            return true;
        }

        for offset in 0..count {
            let index = (first + offset) % count;
            if index == preferred {
                continue;
            }
            if let Ok(permit) = self.senders[index].try_reserve() {
                let admission = Admission::queued(self.stats[index].clone());
                permit.send(Handoff { socket, admission });
                return true;
            }
        }
        // Dropping the socket also drops its peer, connection and buffer quotas.
        super::tcp::abort_close(&socket.socket);
        false
    }
}

pub(super) struct Workers {
    pub dispatcher: Arc<Dispatcher>,
    threads: Vec<thread::JoinHandle<()>>,
    state: Arc<State>,
}

struct WorkerExit(Arc<State>);
impl Drop for WorkerExit {
    fn drop(&mut self) {
        if !self.0.stop.is_cancelled() {
            self.0.worker_failed.store(true, Ordering::Release);
            self.0.stop.cancel();
        }
    }
}

impl Workers {
    pub(super) async fn start(
        runtime: Arc<Runtime>,
        state: Arc<State>,
        listeners: Vec<Listener>,
        capacity: usize,
    ) -> io::Result<Self> {
        let mut workers = Self {
            dispatcher: Arc::new(Dispatcher {
                senders: vec![],
                next: AtomicUsize::new(0),
                stats: state.workers.clone(),
            }),
            threads: vec![],
            state: state.clone(),
        };
        let mut ready = Vec::new();
        for index in 0..state.workers.len() {
            let (sender, receiver) = mpsc::channel(capacity);
            let (started, waiting) = oneshot::channel();
            let runtime = runtime.clone();
            let state = state.clone();
            let listeners = listeners.clone();
            workers.threads.push(
                thread::Builder::new()
                    .name(format!("zubio-front-{index}"))
                    .spawn(move || {
                        let _exit = WorkerExit(state.clone());
                        tokio::task::LocalSet::new()
                            .block_on(&runtime, serve(index, receiver, listeners, state, started));
                    })?,
            );
            Arc::get_mut(&mut workers.dispatcher)
                .ok_or_else(|| failure("worker dispatcher published too early"))?
                .senders
                .push(sender);
            ready.push(waiting);
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            for waiting in ready {
                waiting
                    .await
                    .map_err(|_| failure("frontend worker failed startup"))?;
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        Ok(workers)
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.state.stop.cancel();
        for worker in self.threads.drain(..) {
            if worker.join().is_err() {
                self.state.worker_failed.store(true, Ordering::Release);
            }
        }
    }
}

async fn serve(
    worker_id: usize,
    mut receiver: mpsc::Receiver<Handoff>,
    listeners: Vec<Listener>,
    state: Arc<State>,
    ready: oneshot::Sender<()>,
) {
    let worker_id = u16::try_from(worker_id).unwrap_or(u16::MAX);
    let configs: Vec<_> = listeners
        .iter()
        .map(|options| {
            actix_http::ServiceConfig::new(
                actix_http::KeepAlive::Timeout(seconds(state.limits.idle_timeout_seconds)),
                seconds(state.limits.header_timeout_seconds),
                seconds(state.limits.progress_timeout_seconds),
                options.https,
                Some(options.address),
            )
        })
        .collect();
    let _ = ready.send(());
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = state.stop.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            socket = receiver.recv() => {
                let Some(mut handoff) = socket else { break; };
                if handoff.socket.generation.retired.is_cancelled() { continue; }
                handoff.admission.activate();
                let state = state.clone();
                let config = configs[handoff.socket.listener].clone();
                let secure = listeners[handoff.socket.listener].https;
                if secure {
                    tasks.spawn_local(serve_tls(worker_id, handoff, state, config));
                } else {
                    tasks.spawn_local(serve_plain(worker_id, handoff, state, config));
                }
            }
        }
    }
    // Drop all queued sockets (and their global reservations) before draining.
    drop(receiver);
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(seconds(state.limits.shutdown_timeout_seconds), drain)
        .await
        .is_err()
    {
        tasks.abort_all();
    }
    while tasks.join_next().await.is_some() {}
}

async fn serve_plain(
    worker_id: u16,
    handoff: Handoff,
    state: Arc<State>,
    config: actix_http::ServiceConfig,
) {
    let _admission = handoff.admission;
    let Socket {
        socket,
        endpoints,
        generation,
        lease,
        accepted_at,
        ..
    } = handoff.socket;
    let peer_slot = lease.peer_slot.clone();
    let _lease = lease;
    if state.stop.is_cancelled() || generation.retired.is_cancelled() {
        return;
    }
    super::tcp::configure_frontend(
        &socket,
        state.limits.progress_timeout_seconds,
        state.limits.stream_buffer_bytes,
    );
    let deadline = accepted_at + seconds(state.limits.header_timeout_seconds);
    if tokio::time::Instant::now() >= deadline {
        return;
    }
    supervise(
        h1::serve(
            h1::FrontendIo::Tcp(socket),
            state.clone(),
            worker_id,
            endpoints,
            peer_slot,
            None,
            generation.clone(),
            config,
            deadline,
        ),
        &state,
        &generation,
    )
    .await;
}

async fn serve_tls(
    worker_id: u16,
    handoff: Handoff,
    state: Arc<State>,
    config: actix_http::ServiceConfig,
) {
    let _admission = handoff.admission;
    let Socket {
        socket,
        endpoints,
        generation,
        lease,
        accepted_at,
        ..
    } = handoff.socket;
    let peer_slot = lease.peer_slot.clone();
    let _lease = lease;
    if state.stop.is_cancelled() || generation.retired.is_cancelled() {
        return;
    }
    super::tcp::configure_frontend(
        &socket,
        state.limits.progress_timeout_seconds,
        state.limits.stream_buffer_bytes,
    );
    let deadline = accepted_at + seconds(state.limits.handshake_timeout_seconds);
    if tokio::time::Instant::now() >= deadline {
        return;
    }
    let Some(peer_handshake) = peer_slot.try_acquire_handshake(state.limits.per_peer_handshakes)
    else {
        state
            .stats
            .0
            .admission_rejections
            .per_peer_handshakes
            .fetch_add(1, Ordering::Relaxed);
        super::tcp::abort_close(&socket);
        return;
    };
    let Ok(handshake) = state.handshakes.clone().try_acquire_owned() else {
        state
            .stats
            .0
            .admission_rejections
            .handshakes
            .fetch_add(1, Ordering::Relaxed);
        super::tcp::abort_close(&socket);
        return;
    };
    let Some(Some(options)) = generation.tls.get(endpoints.listener) else {
        return;
    };
    let result = tokio::select! {
        _ = state.stop.cancelled() => return,
        _ = generation.retired.cancelled() => return,
        result = tokio::time::timeout_at(deadline, Box::pin(options.accept(socket))) => result,
    };
    let Ok(Ok(mut tls)) = result else {
        return;
    };
    drop(handshake);
    drop(peer_handshake);
    tls.get_mut()
        .1
        .set_buffer_limit(Some(state.limits.stream_buffer_bytes as usize));
    let Some(sni) = tls.get_ref().1.server_name().map(str::to_owned) else {
        return;
    };
    let work: std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>>>> =
        if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
            Box::pin(h2::serve(
                tls,
                state.clone(),
                worker_id,
                endpoints,
                peer_slot,
                sni,
                generation.clone(),
            ))
        } else {
            let deadline =
                tokio::time::Instant::now() + seconds(state.limits.header_timeout_seconds);
            Box::pin(h1::serve(
                h1::FrontendIo::Tls(Box::new(tls)),
                state.clone(),
                worker_id,
                endpoints,
                peer_slot,
                Some(sni),
                generation.clone(),
                config,
                deadline,
            ))
        };
    supervise(work, &state, &generation).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use std::io::{Read, Write};

    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    struct Fixture {
        state: Arc<State>,
        _logging: tracing_appender::non_blocking::WorkerGuard,
        _scratch: fixtures::Scratch,
        runtime: tokio::runtime::Runtime,
    }
    impl Fixture {
        fn new(workers: u32) -> Result<Self> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let scratch = fixtures::Scratch::new()?;
            let path = scratch.write(
                "zubio.conf",
                &format!(
                    "schema 1\nruntime {{\n    directory {}\n    frontend_workers {workers}\n}}\nlistener plain 127.0.0.1:19090\nsite test.local {{\n    origin \"http://test.local\"\n    route / {{ deny }}\n}}\n",
                    crate::config::quote(&scratch.path().to_string_lossy())
                ),
            )?;
            let generation = Arc::new(Generation::prepare(&path, 1, None)?);
            let (writer, logging) = tracing_appender::non_blocking(std::io::sink());
            Ok(Self {
                state: State::new(generation, writer.error_counter())?,
                _logging: logging,
                _scratch: scratch,
                runtime,
            })
        }
        fn socket(&self) -> Result<(Socket, std::net::TcpStream)> {
            let _guard = self.runtime.enter();
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let client = std::net::TcpStream::connect(listener.local_addr()?)?;
            client.set_read_timeout(Some(Duration::from_secs(2)))?;
            let (socket, peer) = listener.accept()?;
            socket.set_nonblocking(true)?;
            let local = socket.local_addr()?;
            let socket = TcpStream::from_std(socket)?;
            Ok((
                Socket {
                    socket,
                    endpoints: SocketIdentity {
                        peer,
                        local,
                        listener: 0,
                    },
                    listener: 0,
                    generation: self.state.generation(),
                    lease: self
                        .state
                        .connection(peer.ip())
                        .map_err(|_| failure("test admission rejected"))?,
                    accepted_at: tokio::time::Instant::now(),
                },
                client,
            ))
        }
    }
    fn dispatcher(state: &State) -> (Dispatcher, Vec<mpsc::Receiver<Handoff>>) {
        let (senders, receivers) = state.workers.iter().map(|_| mpsc::channel(1)).unzip();
        (
            Dispatcher {
                senders,
                stats: state.workers.clone(),
                next: AtomicUsize::new(0),
            },
            receivers,
        )
    }

    #[test]
    fn full_or_closed_handoffs_return_real_connection_peer_and_buffer_quotas() -> Result {
        let fixture = Fixture::new(2)?;
        let (dispatcher, mut receivers) = dispatcher(&fixture.state);
        let mut clients = Vec::new();
        for _ in 0..2 {
            let (socket, client) = fixture.socket()?;
            clients.push(client);
            assert!(dispatcher.dispatch(socket));
        }
        assert_eq!(fixture.state.status().connections, 2);
        assert_eq!(fixture.state.workers[0].snapshot(0).queued, 1);
        assert_eq!(fixture.state.workers[1].snapshot(1).queued, 1);
        let reserved = fixture.state.status().buffer_reserved_bytes;
        let (socket, _client) = fixture.socket()?;
        assert!(!dispatcher.dispatch(socket));
        assert_eq!(fixture.state.status().connections, 2);
        assert_eq!(fixture.state.status().buffer_reserved_bytes, reserved);
        // Drop a receiver without polling its queue; channel drop owns cleanup.
        drop(receivers.pop());
        assert_eq!(fixture.state.status().connections, 1);
        let (socket, _client) = fixture.socket()?;
        assert!(!dispatcher.dispatch(socket));
        drop(receivers);
        assert_eq!(fixture.state.status().connections, 0);
        assert_eq!(fixture.state.status().buffer_reserved_bytes, 0);
        assert!(
            fixture
                .state
                .peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
        );
        assert!(
            fixture
                .state
                .workers
                .iter()
                .all(|s| s.snapshot(0).queued == 0)
        );
        let (socket, _client) = fixture.socket()?;
        assert!(!dispatcher.dispatch(socket));
        assert_eq!(fixture.state.status().connections, 0);
        Ok(())
    }

    #[test]
    fn load_aware_dispatch_avoids_busy_worker_when_idle_peer_exists() -> Result {
        let fixture = Fixture::new(2)?;
        let (dispatcher, _receivers) = dispatcher(&fixture.state);
        // Simulate long-lived active connections pinned on worker 0.
        fixture.state.workers[0].active.store(5, Ordering::Relaxed);
        let (socket, _client) = fixture.socket()?;
        assert!(dispatcher.dispatch(socket));
        assert_eq!(fixture.state.workers[0].snapshot(0).queued, 0);
        assert_eq!(fixture.state.workers[1].snapshot(1).queued, 1);
        fixture.state.workers[0].active.store(0, Ordering::Relaxed);
        Ok(())
    }

    #[test]
    fn unexpected_worker_panic_stops_service_and_expected_exit_does_not() -> Result {
        let fixture = Fixture::new(1)?;
        let state = fixture.state.clone();
        assert!(
            thread::spawn(move || {
                let _exit = WorkerExit(state);
                panic!("controlled worker failure");
            })
            .join()
            .is_err()
        );
        assert!(fixture.state.stop.is_cancelled());
        assert!(fixture.state.worker_failed.load(Ordering::Acquire));
        assert!(!fixture.state.status().ready);
        let fixture = Fixture::new(1)?;
        fixture.state.stop.cancel();
        drop(WorkerExit(fixture.state.clone()));
        assert!(!fixture.state.worker_failed.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn queued_retired_or_expired_sockets_never_dispatch_and_release_admission() -> Result {
        for retired in [true, false] {
            let fixture = Fixture::new(1)?;
            let (dispatcher, mut receivers) = dispatcher(&fixture.state);
            let (mut socket, mut client) = fixture.socket()?;
            client.write_all(b"GET / HTTP/1.1\r\nHost: test.local\r\n\r\n")?;
            if retired {
                socket.generation.retired.cancel();
            } else {
                socket.accepted_at -= seconds(fixture.state.limits.header_timeout_seconds + 1);
            }
            assert!(dispatcher.dispatch(socket));
            drop(dispatcher);
            let receiver = receivers.pop().ok_or("missing receiver")?;
            let (ready, _waiting) = oneshot::channel();
            tokio::task::LocalSet::new().block_on(
                &fixture.runtime,
                serve(
                    0,
                    receiver,
                    fixture
                        .state
                        .generation()
                        .config
                        .listeners()
                        .cloned()
                        .collect(),
                    fixture.state.clone(),
                    ready,
                ),
            );
            let mut byte = [0];
            assert!(matches!(client.read(&mut byte), Ok(0) | Err(_)));
            assert_eq!(fixture.state.status().requests, 0);
            assert_eq!(fixture.state.status().connections, 0);
            assert_eq!(fixture.state.status().buffer_reserved_bytes, 0);
            assert_eq!(fixture.state.workers[0].snapshot(0).queued, 0);
            assert_eq!(fixture.state.workers[0].snapshot(0).active, 0);
        }
        Ok(())
    }
}
