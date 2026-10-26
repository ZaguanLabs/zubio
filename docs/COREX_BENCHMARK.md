# Controlled CoreX transport benchmark

The benchmark in `scripts/benchmark_corex.py` compares Apache → TCP → CoreX,
Zubio → TCP → CoreX and Zubio → Unix → CoreX using one existing, explicitly
supplied CoreX executable and a local synthetic provider. This is an isolated
development experiment. It does not identify the production public API's backend,
measure external inference, establish fidelity capacity or assign release budgets.
The target qualification gates in [BASELINE.md](BASELINE.md) remain required.
An additional [controlled target-host cohort](COREX_TARGET_BENCHMARK.md) now runs
the same harness with one client and is reported separately.

## Recorded development-host result — 26 October 2026

The corrected experiment completes **54 trials**, **90,889 measured requests**,
**432 warmup requests** and **zero response failures/unexpected provider requests**.
All actual connection-policy assertions pass. Across the six workload/mode pairs,
Unix versus TCP median throughput changes range from **−1.4% to +2.8%**, with
overlapping repeated-run ranges. This does not establish a general Unix advantage.
Apache has the highest warm-small median; Zubio has the higher fresh-small median.
TLS setup and the other implementation differences below contribute to that
fresh-mode comparison.

The host is **spurven**, x86_64, AMD Ryzen 9 5950X, 32 logical CPUs and 31.23 GiB
kernel-reported RAM, kernel `6.18.44-1.mga10custom-spurven-zen3`. Load averages
before/after are 5.12/5.86/8.52 and 7.32/6.39/8.37. This is a shared development
host. Fixture executables/runtime paths and evidence output use tmpfs; output is
archived after measurement. No build runs concurrently with the timed experiment.
The two-client trials last 2.000–2.019 seconds each, totalling 108.34 measured
seconds. Three repetitions rotate proxy order; this is a short comparison at
fixed concurrency, not a maximum-capacity or stable-tail study.

The measured binaries are CoreX **0.53.10**, Apache **2.4.68** and Zubio **0.1.0**
at application revision `84859e7af5ac5114c6f7db9d5c0ce636bd09ca5e`, optimized
release profile with the committed Cargo settings and Rust 1.95. Apache 2.4.68
is the inspected fixture executable; it is distinct from the 2.4.69 reference
source. The Zubio executable SHA-256 is
`67267a0b4dc472a60f8dc4f3ab43fef1a3757be6f867de0d634a2fde72f04641`.
All clients negotiate TLS 1.3 / `TLS_AES_256_GCM_SHA384` / HTTP/1.1, verify the
same certificate/name, and report no resumed sessions.

Throughput is the median of three trials, followed by min–max. Each latency is
the median of that trial percentile across three trials, in milliseconds; these
are not percentiles of a pooled distribution or confidence intervals.

| Workload | Mode | Proxy/transport | Requests/s, median (range) | p50 ms | p95 ms | p99 ms |
|---|---|---|---:|---:|---:|---:|
| Small | Warm | Apache/TCP | 3139.2 (2940.2–3171.7) | 0.632 | 0.737 | 0.843 |
| Small | Warm | Zubio/TCP | 3047.1 (2838.0–3149.1) | 0.651 | 0.749 | 0.865 |
| Small | Warm | Zubio/Unix | 3086.2 (2811.1–3098.8) | 0.642 | 0.748 | 0.858 |
| Small | Fresh | Apache/TCP | 1266.6 (1229.7–1273.1) | 1.563 | 1.791 | 1.952 |
| Small | Fresh | Zubio/TCP | 1515.6 (1454.6–1534.0) | 1.301 | 1.537 | 1.665 |
| Small | Fresh | Zubio/Unix | 1557.7 (1501.9–1559.3) | 1.271 | 1.481 | 1.618 |
| Upload | Warm | Apache/TCP | 182.7 (181.7–190.7) | 10.965 | 12.554 | 13.576 |
| Upload | Warm | Zubio/TCP | 185.4 (177.0–186.9) | 10.794 | 12.519 | 13.106 |
| Upload | Warm | Zubio/Unix | 182.8 (178.2–191.8) | 11.003 | 12.490 | 13.344 |
| Upload | Fresh | Apache/TCP | 164.5 (158.8–173.6) | 12.064 | 13.817 | 14.418 |
| Upload | Fresh | Zubio/TCP | 160.9 (160.3–173.9) | 12.449 | 13.954 | 14.795 |
| Upload | Fresh | Zubio/Unix | 162.7 (162.6–172.0) | 12.225 | 13.872 | 15.519 |
| Download | Warm | Apache/TCP | 116.1 (111.2–116.3) | 17.139 | 19.209 | 20.319 |
| Download | Warm | Zubio/TCP | 122.6 (119.6–122.7) | 16.259 | 18.433 | 19.562 |
| Download | Warm | Zubio/Unix | 124.7 (118.9–126.7) | 15.920 | 17.970 | 18.764 |
| Download | Fresh | Apache/TCP | 107.2 (102.9–108.0) | 18.576 | 20.968 | 21.935 |
| Download | Fresh | Zubio/TCP | 116.5 (111.7–117.0) | 17.064 | 19.609 | 20.883 |
| Download | Fresh | Zubio/Unix | 114.9 (109.2–116.8) | 17.340 | 19.682 | 20.346 |

Proxy CPU below is median total user+system **milliseconds per completed request**.
The CoreX column gives the range of scenario medians. The
[54-row numeric export](COREX_BENCHMARK_RESULTS.csv) retains separate user/system
CPU, raw percentiles, counts, durations, sampled memory/descriptors, connection
and queue evidence for each trial. Blank export fields mean unavailable, not zero.

| Workload | Mode | Apache/TCP proxy | Zubio/TCP proxy | Zubio/Unix proxy | CoreX, scenario range |
|---|---|---:|---:|---:|---:|
| Small | Warm | 0.080 | 0.098 | 0.099 | 0.297–0.304 |
| Small | Fresh | 0.549 | 0.336 | 0.318 | 0.381–0.394 |
| Upload | Warm | 1.123 | 1.694 | 1.694 | 9.409–9.754 |
| Upload | Fresh | 1.636 | 1.944 | 1.840 | 9.908–10.123 |
| Download | Warm | 1.435 | 1.000 | 0.980 | 15.817–16.220 |
| Download | Fresh | 1.814 | 1.356 | 1.227 | 16.512–16.578 |

Largest sampled proxy peaks over all workloads/repetitions:

| Proxy/transport | RSS MiB | Open descriptors |
|---|---:|---:|
| Apache/TCP | 12.1 | 12 |
| Zubio/TCP | 9.4 | 15 |
| Zubio/Unix | 9.3 | 15 |

CoreX's largest sampled RSS is 134.7 MiB, with 13 descriptors. Its one persistent
process retains allocator/cache/GC state between trials, so the per-trial memory
values do not isolate proxy-caused application memory changes. Peak client
user+system CPU/wall is **0.549 of one core**; provider/controller peak is **0.474
of one core**. These measurements expose generator utilization, without proving
capacity headroom under a different concurrency or payload. Upload proxy CPU is
higher in Zubio in this sample; CoreX application CPU dominates the large-body
cases. No optimization or production resource budget is inferred from this run.

For Zubio, all **39,766 warm** measured requests reuse existing connections, with
two idle backend connections before/after each trial and **zero new connections**.
All **21,629 fresh** requests open a connection each and record zero reuse. All
native queue outcomes/wait durations are zero at this offered concurrency.
Frontend counts independently confirm the configured warm/fresh behavior.
Apache warm trials each observe two backend source ports. Fresh-mode configured
non-reuse produces one observed port per request in seven trials; in two others,
197 distinct ports serve 207 requests and 2428 serve 2461. Port recycling prevents
an exact accept count from this evidence. Apache queue duration remains unavailable.

Protected evidence is in `private/corex-bench-tools/benchmark26-final/`, with
build inputs in `private/corex-bench-tools/benchmark26-final-inputs.json`. The
report SHA-256 is
`50aeecf904b8e6e3fa4d3d44a7c502ca5ed2d408593fa33145a2892f041683ae`.
The report binds executable/module/checker hashes; snapshots of the exact harness
and provider fixture are retained. A preliminary run is retained separately and
excluded from this table because the default 1,000-request native upstream
lifetime bound its warm-small cases. The final harness sets non-binding lifetime
limits and rejects unexpected connect/reuse observations. It contains no copied
or translated Apache, HAProxy or nginx implementation/sample/test source.

## Repeatable experiment

Run as an ordinary user on Linux, with OpenSSL and Python 3.9 or newer. The
complete harness is qualified on target Python 3.9.25 and local Python 3.13;
CI is configured for Python 3.12. Supply
inspected executables and Apache modules; the script never installs packages,
builds CoreX, changes services, uses production configuration or targets an
existing listener. The output directory must not exist.

```console
python3 scripts/benchmark_corex.py \
  --corex /protected/path/to/inspected-corex \
  --zubio /protected/path/to/release-zubio \
  --httpd /protected/path/to/inspected-httpd \
  --apache-modules /protected/path/to/httpd/modules \
  --output /protected/path/to/new-evidence-directory \
  --clients 2 --samples 20 --duration 2 --repeats 3
```

The harness stages bounded executable copies, verifies SHA-256 identity, creates
a temporary test certificate and launches owned, unprivileged loopback listeners.
Use a release build for measurements. A zero-duration/two-sample run qualifies
the harness but supplies no sustained-load evidence. All processes and temporary
runtime/key/binary/socket paths are removed on ordinary completion/failure;
private reports and fixture logs remain under the chosen 0700 output directory.
Files use 0600. Abruptly killing the controller cannot guarantee cleanup.

One CoreX instance exposes TCP and Unix concurrently throughout the experiment.
Its real chat-completions handler uses only the owned loopback provider, with
disposable client/provider credentials. Database, credits, Redis, external
polling and Realtime are disabled. No production API key is read. CoreX source
is neither modified nor compiled. Its deployed binary may differ from the
current source checkout; see [COREX_QUALIFICATION.md](COREX_QUALIFICATION.md).

Each repeat rotates the proxy order. Each proxy gets a fresh process and pool
for each workload/mode. Independent spawned client processes use checked TLS
1.3, the same test hostname/certificate, ALPN HTTP/1.1, and no resumed sessions.
Four warmup requests per client precede measurement; the first synchronizes in
the provider so concurrent upstream connections can be established. Requests
then continue until both the minimum count and minimum duration have elapsed.
The harness checks every status and exact application answer before recording
success. Failure aborts the experiment and leaves `complete: false`; it does not
silently exclude failed requests or retry them.
Client I/O has a ten-second progress timeout. Warmup, collection and graceful
shutdown also have finite deadlines. The clients and provider enable TCP_NODELAY
so their small writes do not introduce a delayed-ACK/Nagle artifact. Negotiated
TLS parameters are recorded for each client process.

| Workload | Checked input and output |
|---|---|
| Small | Ordinary authenticated chat POST; exact `zubio-bench-ok` answer |
| Upload | 1 MiB of synthetic input; exact SHA-256 answer |
| Download | Small POST; exact 1 MiB synthetic answer |

CoreX transforms the provider's chat response, so dynamic response metadata is
not a byte-for-byte oracle. The application content and finish reason are checked;
response sizes are recorded. This workload measures CoreX JSON/body handling as
well as proxy overhead. It does not model inference computation or billed tokens.

Warm mode keeps frontend connections and permits upstream pooling; fresh mode
closes the frontend after every request and disables backend reuse. Both proxies
have the same configured upstream connection limit, 60-second idle policy,
five-second connection/queue admission settings and 30-second response timeout.
Native upstream lifetime/request caps are explicitly non-binding during each
bounded trial (300 seconds/1,000,000 requests); Apache's frontend request cap is
disabled. Assertions check actual frontend connections and native backend
connect/reuse counts for each mode, plus Apache's warm backend identities.
Apache uses one event-MPM child (`-X`) with one thread per client; Zubio uses its
normal runtime. Their schedulers, TLS libraries, buffer policies and logging
implementations differ. Apache is a comparison of these configured implementations,
not a claim that only the implementation language changed. The Zubio TCP/Unix
pair changes only the upstream transport.

## Evidence and limitations

Each successful trial records completed requests/throughput, zero errors,
nearest-rank p50/p95/p99, all per-request latencies, process user/system CPU,
sampled RSS/FD peaks, before/after descriptors, and each client's CPU/wall time.
Provider/controller CPU is recorded separately. Examine client CPU against its
own wall time; idle machine cores alone cannot establish generator headroom.
Request latency includes reading and validating the complete JSON answer in the
client; it is not a packet-level server latency measurement.
The Python provider can also become the bottleneck. Short runs and small sample
counts do not support stable tail-percentile or capacity claims.

Zubio snapshots record connect/reuse/completion deltas and actual queue wait
outcomes/durations. Queue maximum is a lifetime maximum, not a subtracted delta.
Apache's original fixture access log records its documented `proxy-source-port`
request note, request identifier and status, allowing measured requests per
observed backend source port. Port identities are not kernel accept counters;
port recycling can undercount connections, especially in long fresh-mode runs.
Apache queue timing is unavailable in this experiment and is recorded as null.
There is no syscall tracing, kernel injection or traffic interception.

CPU samples use Linux process accounting and its tick resolution. RSS/FD peaks
are sampled every 20 ms, so brief peaks may be missed. The report binds executable,
harness, fixture and Apache module hashes, tool versions, kernel/architecture,
configuration, workload/mode, repetition, count, duration and raw measurements.
Read the per-trial private configuration/logs alongside the aggregate report.

Streaming delivery and restart recovery have separate functional evidence in
[COREX_QUALIFICATION.md](COREX_QUALIFICATION.md). Sustained streaming/restart
benchmarks, actual target service permissions/cgroups, broader concurrency and
production resource budgets remain open. Unix superiority is not a pass condition.
No local result authorizes a production cutover.
