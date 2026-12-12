# Configurable frontend workers

The subsequent [opt-in tarpit/canary milestone](TARPITS.md) adds separate synthetic
admission and fresh artifact evidence. The results below retain their worker-only
artifact identity.

2 November 2026. This milestone addresses the single-executor portion of P01 in
the [daemon audit](DAEMON_SECURITY_PERFORMANCE_AUDIT.md), following the
[wire/transport hardening milestone](DAEMON_HARDENING.md). Changes remain local
over `b197bbc34a39f707ba475736df197a3bc222cddf`. No running application,
installed service, firewall, or production cutover setting was changed.

## Architecture and configuration

```toml
[runtime]
directory = "/run/zubio"
frontend_workers = 4       # default 1; allowed 1..64
worker_queue_capacity = 32 # default 32; allowed 1..1024 per worker
blocking_tasks = 16        # one shared pool/quota, not 16 per worker
```

A central acceptor per listener reserves the existing global connection, peer
and buffer quotas, then hands a nonblocking standard TCP socket to a dedicated
frontend thread through bounded Tokio MPSC channels. Round-robin dispatch skips
full workers; if every queue is full or closed, the socket and its reservations
are dropped. Per-worker queues add no connection or byte budget. Each worker
runs a LocalSet with its own thread-confined HTTP/1 codec/date caches and HTTP/2
connection tasks. A connection stays on its assigned worker, including all H2
streams and subsequent keep-alive requests.

All LocalSets run on **one shared multi-thread Tokio runtime**, with N IO/scheduler
threads, N dedicated frontend threads and one blocking pool. This is a deliberate
variation from separate per-worker runtimes: it keeps the blocking-thread ceiling
global and preserves socket/driver lifetime when shared upstream pools are reused
across frontend workers. Tokio's public
[Runtime::block_on](https://docs.rs/tokio/1.54.1/tokio/runtime/struct.Runtime.html#method.block_on)
and [LocalSet::block_on](https://docs.rs/tokio/1.54.1/tokio/task/struct.LocalSet.html#method.block_on)
contracts supply the execution boundary. There is no owned scheduler/waker,
SO_REUSEPORT policy, new dependency, feature or unsafe shim.

Global semaphores, peer accounting, generation locking and shared per-route
upstream pools retain exact admission. No worker-local quota cache, approximate
counter, batched token scheme or duplicated upstream pool was introduced.
`2 * frontend_workers + blocking_tasks + 4 <= 256` is validated against the
supplied unit's task envelope. The four slots cover controller/logger and reserve
headroom; doctor reports the estimate along with worker and queue settings.

The default remains **one worker**, rather than detecting CPU count automatically.
An explicit increase needs qualification for the service's CPU allocation,
traffic mix, memory and latency budgets. One H2 connection cannot use multiple
frontend cores. Central acceptance and shared state remain potential scaling
limits; these measurements do not attribute a precise fraction of the remaining
cost to each component.

## Deadlines, reload, failure and shutdown

Queue time counts toward the initial plaintext header or TLS handshake deadline.
An already expired queued socket closes before parsing or handshaking. Subsequent
keep-alive requests retain the existing separate idle/header policy. Upload,
partial-H2-header and response-progress controls from the preceding milestone
remain in force.

Each handoff pins its generation and its real connection/peer/buffer lease. A
queued retired generation is discarded before dispatch. Active connections use
the existing bounded retirement drain and cannot borrow a new generation's TLS
identity. Runtime worker/queue changes require restart; reload rejects them while
retaining the active generation. Generation preparation and activation remain
transactional and globally coordinated.

Workers signal readiness before the daemon announces ready. Unexpected worker
exit cancels the whole service and returns failure; it cannot quietly leave a
partially functioning worker set. On stop, queued sockets release their leases,
workers drain concurrently, then remaining connection tasks are aborted and
joined. Threads join before the shared runtime shuts down. A blocking syscall
already running still owns its reservations until completion. An external service
stop timeout remains necessary for uninterruptible OS/storage failures.

Private status adds `frontend_workers`, `workers` (id, queued, active, cumulative
accepted), `handoff_rejected` and `worker_failed`. Per-worker snapshots are
observational; global semaphore state controls admission.

## Release artifact and performance evidence

The optimized daemon in all new worker evidence has SHA-256
`ea4fff183a3d6636e9c04fbdbe03825821f07e79d32043ba2990c8d2ef6b9cd0`.
The preceding hardening artifact was preserved separately with SHA-256
`1890b15cbf5cb69bdaa07e5b4ac6301c46aa00fbab83631280ef53d1159307e7`.
All four workspace binaries build locked and offline. This is not an independent
reproducible-release or deployment qualification.

The [long baseline](FRONTEND_BASELINE_TLS_LONG.json) and
[long worker comparison](FRONTEND_WORKERS_TLS_LONG.json) use 16,384 validated
4 KiB static responses per case, full TLS handshakes on fresh connections,
HTTP/1.1 and four independent Python driver processes on this shared
32-logical-CPU Linux host. Access logging is disabled. Each worker setting runs
64 extra warm-up requests. The baseline omits worker settings unsupported by
its parser. Native admission was explicitly sized for the benchmark in both
artifacts: 128 blocking jobs, 128 handshakes, 128 MiB buffer budget and per-peer
connection/request limits of 256. Worker handoff queues use 256 slots in these
throughput runs. These are **benchmark settings**, not default capacity claims.

| Clients | Previous single LocalSet req/s | New 1 worker req/s | 2 workers req/s | 4 workers req/s |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1,411.6 | 1,446.0 | 1,433.9 | 1,335.3 |
| 8 | 5,265.4 | 5,741.5 | 7,509.4 | 8,001.8 |
| 32 | 5,209.9 | 5,545.5 | 9,656.9 | 12,610.4 |
| 128 | 5,524.1 | 5,444.7 | 9,725.8 | 12,993.0 |

At 128 clients, four workers deliver **2.39x** the new one-worker throughput
and 2.35x the preceding artifact. p95 changes from 26.264 to 12.974 ms compared
with the new one-worker case. Each of the four frontend threads accumulated
about 1.03 CPU seconds during that roughly 1.26-second case, demonstrating
parallel execution. Total daemon CPU/wall time is about 3.98 cores for four
workers versus 1.23 for one.

This is not linear fourfold scaling or free CPU savings. Four workers use more
CPU per request in this case, and one-client throughput is about 7.7% below the
new one-worker result. Host contention, Python/OpenSSL client work, connection
handoffs, shared state and IO scheduling remain in the measured system. No
per-component CPU attribution or production capacity certification follows.
The earlier 4,096-request [baseline](FRONTEND_BASELINE_TLS.json) and
[worker run](FRONTEND_WORKERS_TLS.json) show the same general pattern. Both run
lengths checked every response body and request/completion counters, and had no
rejected or partial requests. This is two run lengths on one shared host,
not a statistically controlled multi-host benchmark campaign.

The [keep-alive comparison](FRONTEND_WORKERS_KEEPALIVE.json) separately exercises
static, TCP proxy and Unix proxy handlers at 1, 8, 32 and 128 clients with one
and four workers (1,024 responses per case, 24,960 including warm-ups). Every
body/counter matched, with no rejected or partial responses. It shows no
consistent throughput gain across handlers: at 128 clients, static changes from
10,411.5 to 12,232.3 req/s, TCP proxy from 7,144.8 to 7,123.0, and Unix proxy
from 9,791.4 to 9,302.4. These short cases include Python thread/backend costs;
they do not establish a daemon CPU saturation point. The final 16 idle pooled
upstream sockets and their 3 MiB buffer reservations are expected retained pool
capacity, not outstanding frontend work. Real SSR/PHP workloads remain to be
qualified separately.

## Correctness and resource qualification

The workspace passes **235 Rust tests**, with the same eleven existing external
fixtures ignored. The complete HTTP/TLS runtime, proxy and FastCGI suites were
rerun with their shared fixtures configured for four workers: **74 passing
executions**, with two existing external fixtures ignored in those suites.
Forty-one Python tests, strict workspace/all-target Clippy, formatting, 19 owned
crate roots with the unsafe compiler negative control, and the 157-package
production dependency-boundary check pass. Cargo-audit reports zero known
vulnerabilities and no informational warnings in 173 lockfile packages against
RustSec `263a4d951a0867d4bddc29dddd6d59427c78f9a7`. Cargo-deny passes advisories,
bans, licenses and sources, retaining existing duplicate-version warnings.

New regressions exercise real quota ownership on full/closed handoff queues,
queued retired/expired sockets, worker-failure cancellation, cross-worker request
saturation, restart-only worker settings and lease cleanup/shutdown. The worker
panic test injects failure around the exit guard; it is not a production-process
fault-injection campaign. Existing protocol cases cover pooled TCP/Unix reuse,
slow readers/uploads, malformed framing/FastCGI records, TLS authentication,
reload, H2 flow control and cancellation under the four-worker fixture variant.

Release [one-worker](FRONTEND_WORKERS_PROBES_1.json) and
[four-worker](FRONTEND_WORKERS_PROBES_4.json) wire probes confirm plaintext 421,
progressing-upload expiry near one second, stalled H2 headers with and without
an active response, and return of frontend/upstream/file/buffer reservations.

The [full one-worker envelope](FRONTEND_WORKERS_BUDGET_FULL_1.json) and
[full four-worker envelope](FRONTEND_WORKERS_BUDGET_FULL_4.json) were sampled in
fresh disposable user services with MemoryHigh=768M, MemoryMax=1G, CPUWeight=100,
TasksMax=256 and LimitNOFILE=8192. Both held all 512 MiB of anonymous spool
reservations and all 64 MiB of buffer reservations: 319 frontend connections and
32 active requests. Sampled cgroup peaks, including Python and tmpfs spools,
were 578,519,040 and 577,966,080 bytes (about 551.7 and 551.2 MiB). Memory
high/max/OOM deltas were zero, swap was zero in the completed service logs, and
both services exited successfully within the fixture deadline. The temporary
units were collected after exit.

Initial [one-worker](FRONTEND_WORKERS_BUDGET_1.json) and
[four-worker](FRONTEND_WORKERS_BUDGET_4.json) samples are retained too. The initial
one-worker connection burst hit the bounded handoff twice, leaving one socket's
reservation short of the full buffer budget. The qualifier now retries a bounded
number of connections slowly from another local peer to require the exact full
byte envelope. Queue shedding and byte admission remain distinct limits. These
resource fixtures run inert local backend sockets, not PHP/Node applications;
they do not qualify installed service identities, namespaces, paths or workloads,
and worker counts above four were not resource-qualified here.

## Reproduction and remaining work

Run from the repository root with unused output paths:

```console
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test --workspace --locked --offline -j 2
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 ZUBIO_TEST_FRONTEND_WORKERS=4 cargo test -p zubio --test runtime --test proxy --test fpm --locked --offline -j 2
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target cargo build --workspace --bins --release --locked --offline -j 2
python3 scripts/benchmark_daemon.py --binary /tmp/zubio-daemon-audit-target/release/zubio --output /tmp/zubio-workers-tls.json --workers 1 2 4 --tls --fresh-connections --handlers static --processes 4 --requests 16384 --concurrency 1 8 32 128
python3 scripts/benchmark_daemon.py --binary /tmp/zubio-daemon-audit-target/release/zubio --output /tmp/zubio-workers-keepalive.json --workers 1 4 --processes 4 --requests 1024 --concurrency 1 8 32 128
python3 scripts/probe_daemon_security.py --binary /tmp/zubio-daemon-audit-target/release/zubio --expect-hardened --workers 4 --output /tmp/zubio-workers-probes.json
systemd-run --user --wait --pipe --collect --unit=zubio-workers-qualification -p MemoryAccounting=yes -p MemoryHigh=768M -p MemoryMax=1G -p CPUWeight=100 -p TasksMax=256 -p LimitNOFILE=8192 /usr/bin/python3 "$PWD/scripts/qualify_daemon_budget.py" --binary /tmp/zubio-daemon-audit-target/release/zubio --workers 4 --output /tmp/zubio-workers-budget.json
```

Reports use exclusive creation and mode 0600. Memory qualification requires a
fresh cgroup-v2 user service and tmpfs capacity for the 512 MiB spool workload.
The test-only `ZUBIO_TEST_FRONTEND_WORKERS` override affects integration fixtures;
the daemon has no corresponding environment-derived worker policy.

Independent review of security/concurrency boundaries, profile-specific fuzzing,
stalled-storage soak tests, target-service qualification and release/cutover
checks remain open. Tarpits, canary reputation, bot classification, Markdown
variants and message signatures were not added by this milestone. No security
review can establish that every possible compromise has been eliminated.
