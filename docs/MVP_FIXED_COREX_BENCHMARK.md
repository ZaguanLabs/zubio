# Fixed-candidate controlled CoreX comparison

27 October 2026. **All 54 trials pass: 42,205 measured requests, 216 warmups,
zero response failures and zero unexpected provider requests.** This supplies
the reproduced fixed binary's controlled three-way record; accepted production
capacity remains open.

Application source: `72d2562c914f1d1e72a3ba03de685cfa5f44be85`.
Executable SHA-256:
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
CoreX 0.53.10 SHA-256:
`2129aa3d57d678b14fa39e6373ffd79ca34a329d4da7c01b7b89b3b5672a202e`.
The [candidate record](MVP_FIXED_CANDIDATE.md) pins source/build; CoreX's existing
source-provenance and public-instance-association limits remain.

## Method and host conditions

Repeat the unchanged [methodology](COREX_BENCHMARK.md#repeatable-experiment) on
fidelity: Apache/TCP, Zubio/TCP and Zubio/Unix; one disposable actual CoreX instance
and an owned synthetic provider. Small answers and the documented 1 MiB upload/
download cases run warm/fresh, with three repetitions and rotated proxy order.
Each trial uses one client, at least twenty samples and two measured seconds.
All actors inherit nice 10. Compare matched finite policies and validate every
answer plus actual connection reuse. No real model calls, production credentials,
configuration, database or existing listener/socket are used.

The original controller/harness/fixture and support hashes match. Installed
Apache 2.4.62/eight modules and CoreX match pinned inputs. Every client verifies
the same temporary certificate/name and negotiates TLS 1.3,
TLS_AES_256_GCM_SHA384 and HTTP/1.1, without resumed sessions. This measures
ordinary complete responses; streaming and H2 retain their separate evidence.

Three earlier attempts stop at the unchanged 15% host-CPU preflight before any
benchmark launches. Preserve all three. The last rejection overlaps CI run 1086
from the documentation push; that run and both jobs subsequently complete
successfully. Timing overlap does not prove host CPU causation. Start the
successful separate attempt after that verified state change: its unchanged
preflight records **0.688% aggregate CPU over one second**. No push or local
fixture is started during measurement. The host remains shared, not reserved.

Measured intervals total **108.289 seconds**, ranging from **2.000 to 2.020
seconds**. Different host conditions/artifacts prevent attributing differences
from historical cohorts solely to server changes.

## Measurements

Throughput is median (minimum–maximum) across three trials. Each latency is the
median of their nearest-rank percentiles, including complete answer validation;
these are not pooled percentiles or confidence intervals.

| Workload | Mode | Proxy/transport | Requests/s, median (range) | p50 ms | p95 ms | p99 ms |
|---|---|---|---:|---:|---:|---:|
| Small | Warm | Apache/TCP | 1411.3 (1405.3–1411.7) | 0.700 | 0.785 | 0.957 |
| Small | Warm | Zubio/TCP | 1395.6 (1387.7–1422.9) | 0.708 | 0.811 | 0.970 |
| Small | Warm | Zubio/Unix | 1430.0 (1394.9–1463.0) | 0.697 | 0.778 | 0.870 |
| Small | Fresh | Apache/TCP | 566.6 (557.7–568.4) | 1.719 | 1.935 | 2.276 |
| Small | Fresh | Zubio/TCP | 676.5 (670.0–684.7) | 1.469 | 1.626 | 1.808 |
| Small | Fresh | Zubio/Unix | 696.2 (679.3–712.0) | 1.454 | 1.585 | 1.812 |
| Upload | Warm | Apache/TCP | 87.3 (85.6–88.9) | 11.332 | 12.773 | 13.332 |
| Upload | Warm | Zubio/TCP | 91.5 (90.4–92.0) | 10.796 | 12.133 | 13.021 |
| Upload | Warm | Zubio/Unix | 92.5 (92.3–92.5) | 10.736 | 12.110 | 12.899 |
| Upload | Fresh | Apache/TCP | 78.5 (78.1–79.0) | 12.557 | 14.140 | 15.097 |
| Upload | Fresh | Zubio/TCP | 82.5 (81.2–82.6) | 11.959 | 13.721 | 14.129 |
| Upload | Fresh | Zubio/Unix | 87.3 (86.9–87.5) | 11.316 | 12.669 | 14.055 |
| Download | Warm | Apache/TCP | 54.2 (52.8–55.6) | 18.387 | 20.285 | 21.257 |
| Download | Warm | Zubio/TCP | 58.8 (57.6–62.0) | 16.933 | 18.968 | 19.231 |
| Download | Warm | Zubio/Unix | 59.1 (58.3–61.4) | 16.863 | 18.465 | 19.589 |
| Download | Fresh | Apache/TCP | 50.0 (49.2–51.2) | 20.047 | 21.855 | 22.972 |
| Download | Fresh | Zubio/TCP | 53.4 (52.9–56.5) | 18.791 | 20.602 | 21.157 |
| Download | Fresh | Zubio/Unix | 53.6 (53.5–56.3) | 18.689 | 20.382 | 20.960 |

Observed Unix-versus-TCP median throughput differences range from **+0.38% to
+5.79%**. Upload warm/fresh ranges do not overlap; the other four ranges overlap.
Three short repetitions do not establish general superiority, saturation,
stable tails or a production latency/error/resource budget.

Median proxy user+system CPU milliseconds per completed request:

| Workload | Mode | Apache/TCP | Zubio/TCP | Zubio/Unix |
|---|---|---:|---:|---:|
| Small | Warm | 0.081 | 0.136 | 0.136 |
| Small | Fresh | 0.511 | 0.395 | 0.379 |
| Upload | Warm | 1.429 | 2.486 | 2.595 |
| Upload | Fresh | 1.950 | 2.771 | 2.644 |
| Download | Warm | 1.792 | 1.360 | 1.463 |
| Download | Fresh | 2.200 | 1.593 | 1.667 |

The [54-row export](MVP_FIXED_COREX_BENCHMARK_RESULTS.csv) retains separate
proxy/CoreX user/system CPU, throughput/tails, sizes, sampled RSS/FD, frontend
connections, native pool/queue evidence and Apache backend source-port counts.
Blank fields are unavailable, not zero. Zubio uses more upload proxy CPU than
Apache in these samples; CoreX application work dominates the large-body cases.
No optimization is added to MVP scope from this result.

Largest sampled proxy RSS/FD peaks are Apache 11,517,952 bytes/10 and Zubio
TCP/Unix 9,699,328 bytes/13 each. CoreX reaches 106,508,288 bytes/10 and retains
allocator/cache/GC state across trials. Sampling every 20 ms can miss brief
peaks. Maximum client CPU/wall is 0.524 of one core; provider/controller is 0.227.
These observations do not prove generator headroom at other concurrency.

All **18,816 native warm** measured requests reuse existing connections, with
zero new connects and one idle connection before/after each trial. All **9,917
native fresh** requests connect once each with zero reuse. Frontend counts
independently match both modes. Native queue outcomes/wait durations stay zero.
Apache warm trials observe one backend source port; those request-note identities
are not instrumented kernel accept counts, and Apache queue timing is unavailable.

## Evidence and remaining gates

All **205 transferred evidence files, 14,955,423 payload bytes**, match their
bounded transfer manifest. The report SHA-256 is
`90e253a1666c9d4bd7629dedae6b975bfa92b44467465cf482b61cff6cc4ccaa`.
Raw trial timings, identities, configuration snapshots, environment and logs
remain under ignored `private/mvp-acceptance-72d2562/performance-004/`.
Earlier rejected attempts and CI timing receipts remain separate.

All owned children stop, the temporary runtime empties and the ownership/hash-
verified fixture namespace is removed after evidence verification. A fresh
read-only query confirms no staging tree or matching worker. Production
services/configuration/listeners/socket ownership/data remain untouched. No
implementation, existing test, dependency, importer or security-policy change.

This supplements the unchanged [sealed handoff](MVP_FIXED_CANDIDATE_PACKAGE.md).
Representative mixed demand/concurrency, accepted p95/p99/error/RSS/FD/spool and
recovery budgets, final service/cgroup/socket/certificate arrangements, actual
application acceptance, independent review and authorized cutover/observation
remain open. This controlled comparison does not close those release gates.
