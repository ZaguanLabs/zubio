# Controlled CoreX comparison on fidelity

On 26 October 2026, the same harness completes **54 trials**, **42,217 measured
requests**, **216 warmups**, and **zero response failures/unexpected provider
requests** on fidelity. Apache/TCP, Zubio/TCP and Zubio/Unix use the same inspected
CoreX 0.53.10 executable, one isolated application instance and the owned provider.
All frontend/native backend connection-policy assertions pass.

Unix versus TCP median throughput changes range from **−1.1% to +5.5%**. Fresh
uploads show a 5.5% difference with non-overlapping observed three-trial ranges;
the other five workload/mode ranges overlap. This is evidence for this short,
one-client fixture. It does not establish a general transport advantage, accepted
production capacity, or the current production Apache configuration's baseline.

## Target and bounds

The authorized SSH run uses a new private directory on `/dev/shm`, owned by the
ordinary SSH user. Each actor inherits **nice 10**. It uses **one client**, at least
20 samples and two seconds per trial, with three repetitions and rotated proxy
order. This cohort is separate from the
[two-client development-host experiment](COREX_BENCHMARK.md); do not attribute
cross-host/concurrency differences to transport.

The host exposes 16 logical CPUs, AMD Ryzen 7 3700X, 62.20 GiB kernel-reported
RAM, kernel `5.14.0-687.42.1.el9_8.x86_64`. Before staging, a one-second sample
observes 0.56% aggregate CPU use and zero I/O wait. Run-start load averages are
0.11/1.92/1.80 and run-end averages 0.97/1.66/1.72. This is a shared host, not a
reserved benchmark allocation. Trials last 2.000–2.020 seconds, totalling 108.29
measured seconds. Short runs do not establish stable tail percentiles or saturation.

The installed target Python **3.9.25** passes both provider wire tests before the
complete run. Target Apache is the installed **2.4.62 (AlmaLinux)** executable
and installed modules, with an original isolated fixture configuration. Zubio
0.1.0 is the same optimized artifact tested locally, SHA-256
`67267a0b4dc472a60f8dc4f3ab43fef1a3757be6f867de0d634a2fde72f04641`;
its application code is revision `84859e7`, and the controller checkout is
`588d46e`. The selected existing CoreX binary is matched by exact size/hash before
staging. No application source is compiled or modified on the target.

All clients negotiate checked TLS 1.3 / `TLS_AES_256_GCM_SHA384` / HTTP/1.1 with
the same temporary certificate/name and no resumed sessions. Small answers,
1 MiB uploads and 1 MiB downloads traverse CoreX's normal authenticated chat
handler. A local synthetic provider supplies exact checked output; database,
credits, Redis, polling and Realtime are disabled in the owned fixture. No real
inference, production API key, application data or production listener is used.
The [harness methodology](COREX_BENCHMARK.md#repeatable-experiment) defines matching
pool limits, non-binding lifetimes, warmup, body checks, counters and timeouts.

## Measured results

Throughput is median (min–max) across three trials. Latency values are medians
of each trial's nearest-rank percentiles, in milliseconds; they are not pooled
percentiles or confidence intervals. Latency includes full response validation.

| Workload | Mode | Proxy/transport | Requests/s, median (range) | p50 ms | p95 ms | p99 ms |
|---|---|---|---:|---:|---:|---:|
| Small | Warm | Apache/TCP | 1403.3 (1401.5–1412.0) | 0.704 | 0.788 | 0.939 |
| Small | Warm | Zubio/TCP | 1420.7 (1416.0–1452.2) | 0.696 | 0.783 | 0.880 |
| Small | Warm | Zubio/Unix | 1425.8 (1402.9–1468.7) | 0.694 | 0.780 | 0.911 |
| Small | Fresh | Apache/TCP | 566.8 (562.1–571.1) | 1.740 | 1.939 | 2.036 |
| Small | Fresh | Zubio/TCP | 656.2 (648.7–676.2) | 1.513 | 1.640 | 2.150 |
| Small | Fresh | Zubio/Unix | 687.2 (675.1–697.9) | 1.476 | 1.567 | 1.748 |
| Upload | Warm | Apache/TCP | 87.2 (86.8–87.9) | 11.335 | 12.679 | 13.826 |
| Upload | Warm | Zubio/TCP | 90.4 (90.0–90.6) | 10.943 | 12.437 | 13.383 |
| Upload | Warm | Zubio/Unix | 91.5 (90.6–92.0) | 10.719 | 12.307 | 12.844 |
| Upload | Fresh | Apache/TCP | 77.9 (77.7–78.2) | 12.712 | 14.080 | 14.828 |
| Upload | Fresh | Zubio/TCP | 81.8 (81.6–82.0) | 12.084 | 13.709 | 14.414 |
| Upload | Fresh | Zubio/Unix | 86.3 (86.1–87.1) | 11.474 | 12.910 | 13.713 |
| Download | Warm | Apache/TCP | 53.9 (53.8–54.6) | 18.560 | 20.027 | 20.273 |
| Download | Warm | Zubio/TCP | 60.0 (58.7–60.4) | 16.639 | 18.198 | 18.698 |
| Download | Warm | Zubio/Unix | 60.1 (57.9–61.5) | 16.510 | 18.088 | 19.555 |
| Download | Fresh | Apache/TCP | 50.5 (49.7–50.8) | 19.731 | 21.854 | 22.742 |
| Download | Fresh | Zubio/TCP | 55.4 (54.6–56.0) | 17.905 | 19.873 | 21.252 |
| Download | Fresh | Zubio/Unix | 54.7 (54.0–56.5) | 18.132 | 20.184 | 20.965 |

Median total user+system CPU milliseconds per completed request:

| Workload | Mode | Apache/TCP proxy | Zubio/TCP proxy | Zubio/Unix proxy | CoreX, scenario range |
|---|---|---:|---:|---:|---:|
| Small | Warm | 0.085 | 0.134 | 0.139 | 0.347–0.352 |
| Small | Fresh | 0.516 | 0.414 | 0.393 | 0.436–0.449 |
| Upload | Warm | 1.437 | 2.431 | 2.649 | 11.080–11.099 |
| Upload | Fresh | 1.975 | 2.866 | 2.717 | 10.983–11.410 |
| Download | Warm | 1.759 | 1.356 | 1.452 | 17.934–18.333 |
| Download | Fresh | 2.200 | 1.622 | 1.593 | 19.459–20.091 |

The [54-row numeric export](COREX_TARGET_BENCHMARK_RESULTS.csv) preserves separate
user/system CPU and all per-trial throughput/latency, sampled RSS/FD, before/after
connections and queue evidence. Blank fields mean unavailable, not zero.

Largest sampled proxy peaks across the cohort are 10.9 MiB/10 descriptors for
Apache and 9.25 MiB/13 descriptors for either Zubio transport. CoreX peaks at
108.46 MiB/10 descriptors. RSS/FD sampling occurs every 20 ms and can miss brief
peaks; the shared application's allocator/cache/GC state persists between trials.
Maximum client CPU/wall is **0.512 of one core**, and provider/controller maximum
is **0.232 of one core**. These are observed generator costs, not proof of capacity
headroom for other concurrency or actual inference workloads.

All **18,992 native warm** requests reuse one connection, with no new connects
and one idle connection before/after each trial. All **9,764 native fresh**
requests open one connection each, with zero reuse. Native queue waits/outcomes
are zero at this offered load. Frontend connection counts independently match
each mode. Apache warm trials observe one backend source port each; every fresh
request has a distinct observed source port within its trial. These are request
port identities, not an instrumented kernel accept count. Apache queue duration
is unavailable. Native counters and Apache identities remain different evidence
types, with the limitations described in the harness documentation.

## Evidence, cleanup and remaining work

Protected evidence is in `private/corex-bench-tools/fidelity-benchmark27/`, with
the bounded SSH archive and controller/compatibility/capability/cleanup reports
alongside it. All **205 evidence files**, 14,965,618 bytes, match their remote
SHA-256/size manifest and expected private modes. The results include exact
harness/provider snapshots, module/executable hashes, original fixture configs
and logs. The report SHA-256 is
`12a4c832bdeaeef1bb9841e8609f1bb1ba187efdb9305081c5bf2a80120d5b72`.

After the archive is verified, a fresh SSH check confirms no owned fixture
children, removes the complete owned temporary directory and observes three
CoreX processes still running. No production service/configuration, socket,
listener, permission, package or system setting is changed. The experiment uses
ordinary local sockets, counters and process observations; no kernel tracing or
fault injection is involved.

This establishes an isolated controlled comparison on the target host, using its
installed Apache and the exact CoreX executable. Actual public-vhost/backend and
service-user/socket permission association remain open. Representative production
mix, sustained streaming/restart/backpressure qualification, accepted load/error/
latency/resource budgets, sandbox/renewal/rollback, independent security review
and application/site qualification are still required before cutover. This run
does not qualify the fixture configuration for production deployment.
