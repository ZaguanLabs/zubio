# Performance baseline — measurements pending

No production throughput, latency, CPU, memory or capacity claim has been made.
Record the actual Apache/CoreX deployment and hardware before defining release
thresholds. Keep private data and authentication fixtures outside git.

Required comparable scenarios:

| Scenario | Purpose | Evidence |
|---|---|---|
| Apache → TCP → CoreX | Existing baseline | Pending |
| Zubio → TCP → CoreX | Proxy implementation difference | Pending M3 |
| Zubio → Unix socket → CoreX | Transport difference with proxy held fixed | Pending M3 |

Keep CoreX build/state, client HTTP/TLS, request corpus, payloads, concurrency,
reuse policy and resource limits equivalent. Record differences explicitly.
Measure fresh connections separately from warm pools and verify actual reuse
from accepted connections/requests per connection. Include small responses,
large uploads/downloads, incremental streaming and restart recovery. Repeat runs
and report variability and load-generator headroom.

Collect completed throughput, errors, p50/p95/p99, proxy/CoreX user/system CPU,
RSS, descriptors, active/idle connections, reuse/connect/queue rates and spool
usage where applicable. Record versions/build flags, kernel/hardware, duration,
warm-up and data source for every result. Unix superiority is not a pass gate.

Before production qualification, assign actual thresholds for expected load,
error rate, p95/p99 latency, RSS/FD/spool ceilings, recovery/shutdown deadlines,
restart interruption and observation windows. Each threshold needs an evidence
source and an acceptance decision. Development defaults in CONFIGURATION.md
are not measured production capacity.
