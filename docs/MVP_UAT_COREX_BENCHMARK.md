# Controlled CoreX comparison — reproduced MVP artifact

**Artifact note:** the measured cohort below belongs to `c77e42a`. The
[fixed-executable comparison](MVP_FIXED_COREX_BENCHMARK.md) now passes its own
54 trials; these historical measurements retain their original identity.

27 October 2026. The reproduced `c77e42a` executable passes **54 trials,
42,898 measured requests and 216 warmups**, with zero response failures or
unexpected provider requests on fidelity. This repeats the existing three-way
comparison for the actual MVP artifact; it does not establish production capacity
or accepted workload budgets.

## Scope and identities

Use the unchanged [benchmark methodology](COREX_BENCHMARK.md#repeatable-experiment):
Apache/TCP, Zubio/TCP and Zubio/Unix; one disposable CoreX 0.53.10 instance and
an owned local synthetic provider; small answers, 1 MiB uploads and 1 MiB
downloads; warm and fresh connections; three repetitions with rotated proxy
order. Each trial has one client, at least 20 samples and two measured seconds.
All actors inherit nice 10. Native/Apache connection limits and relevant timing
policies match as described in the methodology. Reuse is checked, not assumed.

Candidate source: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
CoreX SHA-256:
`2129aa3d57d678b14fa39e6373ffd79ca34a329d4da7c01b7b89b3b5672a202e`.
Installed Apache 2.4.62 and eight module hashes match prior target qualification.
Harness and fixture hashes remain respectively
`f0a6be950447dfe2a42a31ea826a4948b444669e44b9b52dd2bd51abf7ff136c`
and `181300d6fce569f0d30e11ec8e82a5104fee6d797020e5e55f86eb9eaa83501e`.
No application source is compiled or modified on the target.

Clients verify the same temporary certificate/public name, TLS 1.3,
TLS_AES_256_GCM_SHA384 and ALPN HTTP/1.1, without resumed sessions. CoreX uses
disposable credentials and the synthetic provider through its normal chat
handler; no real model inference, production key, database or application state
is used. HOME/runtime and every listener/socket belong to the private fixture.
Existing services and configuration are unchanged.

The fresh one-second host preflight sees 0.75% aggregate CPU use. This is a
shared host, not a reserved allocation. The 54 measured intervals total 108.269
seconds, ranging from 2.000 to 2.021 seconds. Different host conditions and
artifact identities prevent attributing changes from the historical
[26 October cohort](COREX_TARGET_BENCHMARK.md) solely to server changes.

## Measurements

Throughput is median (minimum–maximum) across three trials. Each latency is the
median of the three trial nearest-rank percentiles, not a pooled percentile or
confidence interval. Latency includes reading and validating the complete answer.

| Workload | Mode | Proxy/transport | Requests/s, median (range) | p50 ms | p95 ms | p99 ms |
|---|---|---|---:|---:|---:|---:|
| Small | Warm | Apache/TCP | 1459.0 (1431.8–1459.9) | 0.679 | 0.760 | 0.847 |
| Small | Warm | Zubio/TCP | 1420.3 (1403.2–1438.2) | 0.698 | 0.776 | 0.919 |
| Small | Warm | Zubio/Unix | 1452.4 (1450.1–1482.6) | 0.686 | 0.759 | 0.881 |
| Small | Fresh | Apache/TCP | 580.1 (576.7–582.4) | 1.675 | 1.922 | 2.200 |
| Small | Fresh | Zubio/TCP | 673.1 (660.3–708.1) | 1.494 | 1.572 | 1.765 |
| Small | Fresh | Zubio/Unix | 707.6 (706.7–714.0) | 1.411 | 1.521 | 1.659 |
| Upload | Warm | Apache/TCP | 88.1 (86.8–89.4) | 11.240 | 12.573 | 13.326 |
| Upload | Warm | Zubio/TCP | 91.3 (90.9–92.0) | 10.745 | 12.329 | 13.466 |
| Upload | Warm | Zubio/Unix | 92.8 (90.3–94.1) | 10.636 | 11.953 | 12.916 |
| Upload | Fresh | Apache/TCP | 78.4 (76.1–79.4) | 12.515 | 14.580 | 15.899 |
| Upload | Fresh | Zubio/TCP | 81.9 (80.2–83.0) | 12.045 | 13.677 | 14.238 |
| Upload | Fresh | Zubio/Unix | 87.0 (84.1–87.6) | 11.341 | 13.189 | 14.380 |
| Download | Warm | Apache/TCP | 52.5 (52.0–53.2) | 18.910 | 20.779 | 21.765 |
| Download | Warm | Zubio/TCP | 57.4 (56.8–59.3) | 17.354 | 19.441 | 19.979 |
| Download | Warm | Zubio/Unix | 57.3 (57.1–58.6) | 17.283 | 19.335 | 20.534 |
| Download | Fresh | Apache/TCP | 49.0 (48.6–49.4) | 20.417 | 22.282 | 24.170 |
| Download | Fresh | Zubio/TCP | 53.7 (52.4–54.4) | 18.594 | 20.673 | 21.700 |
| Download | Fresh | Zubio/Unix | 53.9 (53.8–53.9) | 18.480 | 20.612 | 21.063 |


Unix versus TCP median throughput differences range from **−0.15% to +6.25%**.
Small/warm and upload/fresh three-trial ranges do not overlap; the other four
case ranges overlap. These observations do not establish general superiority,
stable tails, saturation or an accepted error/latency/resource budget.

Median proxy user+system CPU milliseconds per completed request:

| Workload | Mode | Apache/TCP | Zubio/TCP | Zubio/Unix |
|---|---|---:|---:|---:|
| Small | Warm | 0.080 | 0.139 | 0.138 |
| Small | Fresh | 0.520 | 0.401 | 0.375 |
| Upload | Warm | 1.437 | 2.404 | 2.527 |
| Upload | Fresh | 1.950 | 2.695 | 2.670 |
| Download | Warm | 1.810 | 1.404 | 1.478 |
| Download | Fresh | 2.222 | 1.574 | 1.574 |


The [54-row numeric export](MVP_UAT_COREX_BENCHMARK_RESULTS.csv) retains separate
proxy/CoreX user and system CPU, throughput/tails, response sizes, sampled RSS/FD,
frontend connection counts, native pool/queue evidence and Apache backend source
port observations. Blank fields are unavailable, not zero. Zubio upload proxy CPU
is higher than Apache's in this fixture; CoreX JSON/body processing dominates
the large-body cases. No optimization is inferred from these measurements.

Largest sampled proxy RSS/FD peaks are Apache 10.91 MiB/10, Zubio/TCP
9.38 MiB/13 and Zubio/Unix 9.25 MiB/13. CoreX peaks at 109.05 MiB/10; its
persistent allocator/cache/GC state is shared across trials. Sampling every
20 ms can miss brief peaks. Maximum client CPU/wall is 0.514 of one core and
provider/controller CPU/wall is 0.226; these costs do not prove headroom at other
concurrency levels or with actual inference.

All **19,100 native warm** measured requests reuse an existing connection,
with zero new connects and one idle connection before/after each trial. All
**10,001 native fresh** requests open one connection each with zero reuse.
Frontend counts match both policies. Native queue waits/outcomes/durations are
zero at this offered load. Apache warm cases observe one backend source port
per trial; these are request-note identities, not instrumented kernel accepts.
Apache queue timing remains unavailable. Do not turn these different counters
into stronger equivalent measurements.

## Evidence, cleanup and remaining qualification

The first attempt fails after 17 trials when a nested fixture control-socket path
exceeds Linux's Unix-socket pathname limit. Retain its failed report and 72
verified evidence files; do not include partial results in the successful cohort.
Shorten only the private staging root, add a path-length guard and rerun the
unchanged server/harness/fixture. No protocol, security, expected-answer or
connection-policy assertion is relaxed.

All 205 successful evidence files, 15,170,927 bytes, match their target transfer
manifest. The report SHA-256 is
`99cc19859d5069fd76995e3e6ea00b6aa5957c46b8a4b6e798d957b3b398b9e0`.
Exact source/binary/configuration/module identities, per-request timings, counters
and bounded logs remain under ignored
`private/mvp-acceptance-c77e42a/performance/`. Both runs stop all owned children;
their temporary runtimes empty. After evidence verification, remove only their
ownership/hash-verified namespaces. A fresh SSH check confirms both absent and
no remaining owned children. Production services/listeners/configuration remain
unchanged.

The candidate now has its own bounded three-way performance record. Actual
workload mixes, expected concurrency/rates, accepted latency/error/RSS/FD/spool
limits, sustained streaming/restart load, slow-client/H2-pressure tests and
final service/cgroup allocation remain open. The existing
[operational rehearsals](MVP_OPERATIONS_QUALIFICATION.md) cover bounded failure
and recovery separately. Broader application UAT, security review and approved
public cutover remain required. This record does not expand MVP feature scope.

## Fixed-executable repeat — host preflight

27 October 2026. Prepare the same short-root controller, harness, fixture,
preflight and evidence transfer/cleanup tools for source `72d2562` and reproduced
executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
Verify all tool bytes against the historical evidence manifest. Retain the
54-trial, one-client, two-second, three-repeat methodology and all assertions.

**The original preflight rejects the host before any benchmark service launches:**
one-second aggregate CPU use exceeds its existing 15% gate. Exact CoreX,
Apache/module identities and memory/tmpfs checks pass before that assertion.
The rejected sample's precise CPU value is not emitted by the unchanged probe.
Four subsequent read-only one-second observations record 86.125%, 66.0625%,
95.5625% and 97.4375% aggregate use. No owned benchmark namespace exists.

Preserve the preflight failure, aggregate observations and launch classification
under ignored `private/mvp-acceptance-72d2562/performance/`. Do not relax the gate,
stop unrelated work, relabel old measurements, or claim a new performance result.
That attempt remains unexecuted; a later separate cohort is recorded below.
Production services, configuration, permissions and data remain unchanged.

A later independent preflight passes at 8.412% aggregate CPU, but the separate
attempt's unchanged startup preflight again rejects CPU use above 15% before
launch. Preserve both observations under ignored
`private/mvp-acceptance-72d2562/performance-preflight-002/` and
`performance-002/`. A brief quiet sample is not a successful benchmark or a
reserved host allocation. No test namespace or measured cohort is created by
either rejected attempt; leave the comparison pending rather than retrying
automatically to obtain a pass.

A third rejected startup is also retained under `performance-003/`. Read-only
CI state later establishes that this rejection overlaps run 1086 from the
documentation push, then verifies that run and both jobs complete successfully.
This establishes timing, not CPU causation. The separate
[fourth attempt](MVP_FIXED_COREX_BENCHMARK.md) then passes the unchanged startup
gate at 0.688% CPU and all 54 trials: 42,205 measured requests/216 warmups, zero
response failures/unexpected provider requests. It verifies 205 transferred
evidence files and fresh cleanup. No push occurs during measurement, no gate is
relaxed and no historical failure is discarded. Production capacity remains open.
