# Controlled actual-build mixed H1/H2 measurement

27 October 2026. **All 1,200 measured requests pass**, with no missed release
slots or unexpected responses, over one 60-second phase per protocol. This is a
controlled measurement of the actual selected Next.js build, not accepted
production capacity, saturation, H2 multiplexing or an Apache comparison.

Application revision: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Reproduced executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Use the [disposable actual-build fixture](MVP_UAT_NEXTJS_ISOLATED.md), unchanged
application inputs and seven checked environment values. No server, importer,
existing test, dependency or security implementation changes.

## Predeclared envelope and oracles

Before running, record four client workers, a combined ten scheduled requests
per second, 150 slots per worker/protocol, and one in-flight request per worker.
Workers have 400 ms periods and 100 ms offsets. Slots more than one period late
would be recorded as missed; none are missed. No client retries or implicit
redirects are used. The test runs at nice 10 and does not change production
services, listeners, permissions, data or traffic.

Each protocol has 100 requests for each of six cases: pinned CSS, article GET,
article HEAD, positive search, Unicode search and empty search. Require exact
status/body/content type; positive/Unicode result objects first match the
pinned 55-entry index, and the empty-query error matches its earlier pinned
body identity. Six direct-origin checks establish the corresponding reference
representations before proxy testing. Only GET/HEAD requests reach disposable
services; no credentials or live integration is involved.

Every curl invocation creates a fresh verified TLS connection. Require fixture
certificate trust, hostname verification, TLS 1.3 and requested H1/H2. The
three-path native allowlist denies other paths. Preflight passes. Warm up with
512 verified requests split across protocols before taking the baseline.

Native hard caps are 16 frontend connections, eight requests/eight upstream
connections, four handshakes and 8 MiB reserved buffers. Each route pool allows
two connections, one idle connection and four waiters, with two-second queue/
connect deadlines. These fixture caps are not production tuning decisions.

## Results

| Measurement | H1 | H2 |
|---|---:|---:|
| Requests / expected 200 / expected 400 | 600 / 500 / 100 | 600 / 500 / 100 |
| Completed requests per second | 9.998 | 9.997 |
| curl total p50 / p95 / p99, ms | 5.000 / 14.282 / 15.824 | 5.069 / 14.499 / 16.005 |
| Maximum curl total, ms | 19.133 | 17.338 |
| Full worker wall p95 / p99, ms | 20.079 / 21.697 | 20.275 / 21.977 |
| Response body bytes | 26,322,800 | 26,322,800 |
| Zubio CPU seconds | 0.67 | 0.75 |
| Next.js CPU seconds | 3.94 | 3.96 |

Percentiles use nearest rank. curl total includes the fresh TLS transfer;
worker wall time also includes process launch and local capture/validation
overhead. CPU deltas cover the measured phase for the named process; client/
SSH/helper CPU is not included. The roughly 10 Hz private-status sampler also
contributes to Zubio's measured work. These measurements do not isolate proxy
time from application time or establish performance superiority.

[Per-case results](MVP_UAT_MIXED_LOAD_RESULTS.csv) retain all 12 protocol/case
groups. [Resource windows](MVP_UAT_MIXED_LOAD_RESOURCES.csv) aggregate 1,193
samples inside twelve nominal ten-second windows. The complete protected trace
has 1,195 samples, including two boundary samples. Sampled active requests peak
at **one**. Four workers are a ceiling,
not evidence of four simultaneous requests or meaningful admission saturation.

## Resources and recovery

Zubio RSS is **11,198,464 bytes after warm-up**, peaks at **11,235,328**, and ends
at **11,186,176**, 12 KiB below baseline. Descriptors start/end at **14**, with
a sampled peak of **15**. Sampled buffer reservation peaks at **917,504 bytes**,
upstream connections at three, and spool reservations/waiters remain zero.
This extends the [bounded RSS investigation](MVP_UAT_NEXTJS_LIFECYCLE.md) with
two minutes of this read-only mix; it does not prove arbitrary-duration behavior.

The backend is a separate process: Next.js RSS grows from **398,127,104** to
**439,099,392 bytes**, peaking at **442,257,408**. Its descriptors start/end at
22 and peak at 23. This application's memory demand and longer-run behavior
remain unqualified; frontend stability does not clear that question or set a
backend memory budget. No application optimization or server change is made.

Native accounting includes warm-up: **1,712 admitted/completed responses, three
connects and 1,709 reuses**, with no partial responses, connect failures, queue
waits, rejections or timeouts. All sampled native counters stay within configured
caps. The final live pools retain three idle connections and **589,824 buffer
bytes**, while active requests/spool/waiters are zero. Shutdown then removes
those retained resources.

## Proposed UAT budgets, pending owner acceptance

These are proposals for repeating **this exact controlled envelope**, selected
after measurement. They are not retrospective release criteria or production
budgets, and no owner acceptance is inferred.

| Proposed guard | Value |
|---|---|
| Demand/window | Ten scheduled requests/s; four-worker ceiling; 60 seconds per protocol; same six-case mix |
| Correctness | Zero unexpected responses and missed slots; exact representations/result objects |
| Latency | curl total p95 ≤ 50 ms and p99 ≤ 100 ms, per protocol and case |
| Zubio process | RSS ≤ 32 MiB; descriptors ≤ 64 |
| Native reservations | 8 MiB buffers; eight upstream connections/eight active requests; no spool use |
| Next.js process | Unassigned: review measured growth and longer workload behavior separately |

Actual production demand, acceptable application/resource/recovery limits and
observation windows still require a decision. Final release qualification also
needs broader workloads, representative comparative staging and lifecycle/load
checks. This finite low-rate experiment does not complete those gates.

## Freshness and cleanup

All 55 selected source/index/configuration records and original process/package/
build metadata match before and after; 354 copied build files and three confined
dependency links also pass source checks. Runtime tool hashes match prior
qualification. Client/sampler workers stop, Zubio exits zero, the disposable app
stops and the staging tree is removed. A fresh query finds no matching tree or
sandbox worker. The namespace has only loopback and read-only application inputs.

Exact envelope/controllers, source/tool identities, all traces, proposed budgets,
cleanup and separate acceptance snapshot are under ignored
`private/mvp-acceptance-c77e42a/nextjs-mixed-load/`. Result SHA-256:
`37c48cd12b1117121099bbdfa4a61fd5fd2a7a8db6da11f0798822dad3237fe0`.
Browser/integration and incremental-delivery gates, independent review and
final production deployment remain open.
