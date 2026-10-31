# Performance baseline — deferred capacity qualification

**31 October 2026:** performance comes after functional acceptance and controlled
test deployment with rollback. This document is a later capacity work plan, not
an MVP feature-completion or ordinary UAT gate. Earlier proposed load/latency
numbers require no answer to begin or finish functional acceptance, and have not
been accepted. Retain existing results; do not run another benchmark solely to
close the MVP. Finite admission/body/spool limits, timeouts, backpressure and
security/resource-abuse checks remain required throughout. See the
[current delivery order](MVP_IMPLEMENTATION_PLAN.md#current-delivery-order).

The actual production Apache/CoreX workloads and acceptance budgets remain to be measured.
Keep private data and authentication fixtures outside git.

The original, isolated three-way harness is documented in
[COREX_BENCHMARK.md](COREX_BENCHMARK.md). It holds one existing CoreX executable
and a synthetic local provider constant while comparing Apache/TCP, Zubio/TCP
and Zubio/Unix. A subsequent [controlled fidelity cohort](COREX_TARGET_BENCHMARK.md)
records the same cases at one client/nice 10 using installed target Apache and
the verified CoreX executable. Both cohorts are separate from the representative
production workload/capacity qualification below.

The [historical reproduced MVP cohort](MVP_UAT_COREX_BENCHMARK.md) records 54
trials/42,898 measured requests. The [fixed-artifact comparison](MVP_FIXED_COREX_BENCHMARK.md)
now separately passes 54 trials/42,205 measured requests/216 warmups and zero
response failures. These controlled cohorts record actual
connection reuse, CPU/RSS/FD and latency/throughput for the one-client fixture.
It does not set expected production load or accepted budgets; representative
mixed/slow/H2 and sustained streaming/restart qualification below remains open.
The separate [bounded pressure run](MVP_UAT_PRESSURE.md) now exercises static
H1/H2 traffic alongside slow clients and finite protocol bursts. Its sampled
resource/latency observations support that explicit fixture only; they do not
set the representative workload or production thresholds requested below.

Authorized [CoreX functional qualification](COREX_QUALIFICATION.md) now proves
live TCP/Unix persistence and one connect/three reuses through temporary Zubio
TLS listeners on fidelity. It does not supply load percentiles or a comparable
three-way benchmark. Public-API routing versus the verified Unix instance still
needs association; do not compare different instances and attribute the result
to transport. All target measurement/budget requirements below remain open.

Read-only host observation at **2026-10-26 06:58:25 UTC**:

| Observation | Value / scope |
|---|---|
| Logical CPUs | 16, OS-reported; not a Zubio allocation |
| MemTotal | 62.20 GiB, kernel-reported usable total |
| MemAvailable | 30.44 GiB at that instant; not a reservation |
| Load average | 0.07 / 0.11 / 0.29, one snapshot |
| Existing Apache/FPM unit LimitNOFILE | 524288 each; not a proposed Zubio limit |
| Existing unit CPUQuota/MemoryMax | Unbounded; not a measured capacity or recommended policy |

CPU model/kernel and complete service properties are protected in
`private/fidelity-inventory/capacity-probe-1792997905270334133.json`. These unit
properties do not identify worker UIDs or the Nextcloud PHP pool. Cgroup/affinity,
service allocation, runtime/spool filesystems, actual workload costs and target
budgets still need evidence. No load generator or application request was used.

Required comparable scenarios; the local controlled result does not complete
target workload qualification:

| Scenario | Purpose | Evidence |
|---|---|---|
| Apache → TCP → CoreX | Existing baseline | Local/target controlled cohorts recorded; production configuration/workload pending |
| Zubio → TCP → CoreX | Proxy implementation difference | Local/target controlled cohorts recorded; representative production load pending |
| Zubio → Unix socket → CoreX | Transport difference with proxy held fixed | Local/target controlled cohorts recorded; representative production load pending |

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

In the final capacity phase, before widening production traffic, assign actual
thresholds for expected load, error rate, p95/p99 latency, RSS/FD/spool ceilings, recovery/shutdown deadlines,
restart interruption and observation windows. Each threshold needs an evidence
source and an acceptance decision. Development defaults in CONFIGURATION.md
are not measured production capacity.
