# Post audit daemon hardening and qualification

2 November 2026. The first hardening milestone implements the corrections for
S03–S06 and the explicit file-work accounting portion of H01 from the
[daemon audit](DAEMON_SECURITY_PERFORMANCE_AUDIT.md). Changes remain local to the
working tree over `b197bbc34a39f707ba475736df197a3bc222cddf`, including the earlier
S01/S02 corrections. Production services and cutover settings were not changed.

## Implemented controls

| Finding | Correction | Regression evidence |
| --- | --- | --- |
| S03 | Shared absolute upload, sustained payload rate and existing idle-progress bounds in HTTP/1 and HTTP/2 | Static drain, proxy and live/buffered FPM expiry; TCP/Unix; H2 connection recovery; bounded rate history and backend-wait accounting |
| S04 | Cumulative incomplete-header deadline at the H2 transport boundary | Fragmented envelopes/payloads, continuation drips, idle and flow-control-blocked active responses, connection/resource cleanup |
| S05 | HTTPS-origin sites reject plaintext requests with 421 before dispatch | Static and redirect handler controls plus the release wire probe; the shared admission path also precedes proxy/FPM dispatch |
| S06 | Explicit verified upstream TLS; remote plaintext TCP rejected | HTTP roots/name/timeout failures, no replay, invalid reload rollback; H2 frontend with authenticated mock FastCGI backend and wrong-name rejection |
| H01 | All static seek/read jobs use the shared blocking semaphore; byte owners retain buffer reservations | Controlled stalled blocking job retains both quotas after cancellation; downstream byte clones retain memory; range/growth/truncation tests |
| H01 service envelope | MemoryHigh 768 MiB, MemoryMax 1 GiB, CPU/memory accounting, CPUWeight 100 | Full default spool and buffer reservation pressure inside a disposable user service with those properties |

Configuration and compatibility rules are in [CONFIGURATION.md](CONFIGURATION.md).
Upload defaults are 300 seconds absolute duration, 1,024 payload bytes/second and
a ten-second rate window. Site and route overrides are explicit. Small completed
bodies need not last a full rate window. Framing bytes and empty frames cannot
renew payload progress. Server queue waits pause rate accounting, while the
absolute lifetime continues. Response streaming and sparse SSE remain supported.

On expiry, frontend and upstream work is cancelled and spools are discarded.
A running blocking syscall still owns its work and memory reservations until
completion. Returning those permits early would permit quota bypass. The
controlled stalled-job regression exercises that ownership through cancellation;
it is not a real NFS/FUSE fault-injection campaign.

HTTPS sites have no inferred plaintext redirect or ACME exception. Deploy a
separately isolated challenge/redirect service when required. Remote private
TCP profiles now require TLS and explicit trust/name configuration; existing
loopback plaintext and protected Unix sockets continue to work. TLS is supported
for HTTP and FastCGI TCP transports. Authentication failure returns 502 and a
TCP/TLS connect timeout returns 504. No request is replayed or downgraded.
The protocol fixtures do not establish native TLS support in PHP-FPM; a
plaintext FPM listener requires an independently configured TLS terminator.

The migration emitter was extended to preserve the nested upload policy when
rendering native limits. Existing assertions remain; the private-address loop
test now specifies TLS for its remote cases, and a new test rejects those same
addresses without TLS. Conversion cannot silently activate an unprotected remote
plaintext profile.

## HTTP2 deadline integration boundary

The pinned `h2` API exposes no partial-header deadline callback. The implementation
uses a constant-memory observer around the transport, retaining one timer and a
nine-byte envelope buffer per connection. It accounts for the client preface,
frame payload lengths and header-block completion flags. `h2` retains all frame,
stream, field and HPACK validation; bytes pass unchanged. The observer also
bounds a partially received frame envelope. It does not time out a healthy
stream simply because no new request arrives.

This is an owned policy boundary, not the preferred upstream timer hook. It needs
independent review, particularly under malformed frames, runtime cancellation,
TLS fragmentation and future h2 upgrades. Existing upstream continuation/reset/
stream limits are unchanged. Tests require timely connection termination and
resource release; they do not prescribe an unsupported GOAWAY error-code promise.

## Release artifact and wire evidence

All three evidence files identify the same optimized daemon:
SHA-256 `1890b15cbf5cb69bdaa07e5b4ac6301c46aa00fbab83631280ef53d1159307e7`.
All four workspace executables were built locked and offline. This artifact is
not an independently reproduced or deployed release.

The [hardened wire probe](DAEMON_HARDENING_PROBES.json) records:

- Plaintext access to an HTTPS-origin site returns 421.
- A progressing body expires with 408 after 1.002 seconds under a one-second
  absolute upload policy, despite payload arriving every 180 ms.
- Incomplete H2 headers never dispatch, both without another request and beside
  an established response exceeding the connection flow-control window.
  Closure is observed at 1.3 seconds, after the probe's deliberate wait beyond
  its one-second header deadline.
- Frontend, upstream, blocking and buffer reservations return to zero.

The script's default mode preserves the original audit observations. Use
`--expect-hardened` for regression assertions against the corrected daemon.
The [original audit outputs](DAEMON_AUDIT_PROBES.json) retain their historical
binary identity and were not overwritten.

## Default service resource envelope

[Resource evidence](DAEMON_HARDENING_BUDGET.json) was collected in a fresh,
temporary systemd user service with MemoryHigh=768M, MemoryMax=1G, CPUWeight=100
and LimitNOFILE=8192. An inert TCP peer withheld FastCGI reads; no PHP process or
production application was run. Thirty-two completed 16 MiB uploads retained all
512 MiB of spool reservations. Additional loopback peers filled the 64 MiB
application buffer reservation budget.

At the sample there were 319 admitted frontend connections and 32 active
requests. One additional connection was rejected at the resource boundary.
The sampled cgroup memory peak was **579,190,784 bytes, about 552.4 MiB**, including the
Python harness and memory-backed anonymous files. Memory high/max/OOM event
deltas and swap use were zero; shutdown completed within the fixture deadline.

The native byte budget is a reservation ceiling, not a whole-process bound.
The cgroup ceiling provides an independent boundary with measured headroom for
this default workload. It must be requalified when changing budgets, route or
TLS inventories, backend behavior, filesystem characteristics or traffic mix.
CPUWeight is a relative scheduling weight; no arbitrary hard CPU quota was set.
This fixture does not qualify the installed service's UID, namespace restrictions,
filesystem paths, certificate renewal or production performance.

## Functional performance observations

The [release benchmark](DAEMON_HARDENING_BENCHMARK.json) completed 9,408 validated
HTTP/1 requests including warm-ups, with zero rejected or partial requests.
Warm 4 KiB bodies, disabled access logging, Python drivers/backends and a shared
32-logical-CPU Linux host match the original benchmark recipe. The budget and
wire fixtures overlapped this run; the numbers are observations, not controlled
before/after estimates or production capacity claims.

| Handler | Clients | Requests per second | p95 ms |
| --- | ---: | ---: | ---: |
| Static | 1 | 9,334.6 | 0.126 |
| Static | 8 | 9,827.7 | 1.811 |
| Static | 32 | 9,723.5 | 7.118 |
| TCP proxy | 1 | 5,842.9 | 0.211 |
| TCP proxy | 8 | 5,500.7 | 2.513 |
| TCP proxy | 32 | 4,161.8 | 20.108 |
| Unix proxy | 1 | 6,688.6 | 0.172 |
| Unix proxy | 8 | 5,457.8 | 2.455 |
| Unix proxy | 32 | 4,793.9 | 11.993 |

## Validation and reproduction

Rust 1.95.0: **229 Rust tests pass**, zero failures; the same eleven existing
external-application fixtures remain ignored. Forty-one Python tests, strict
workspace/all-target Clippy, formatting, runtime dependency-boundary enforcement,
19 owned crate roots and the compiler unsafe negative control pass. All workspace
release binaries build locked and offline. The production normal/build closure
remains 157 packages, with no new dependencies or features.

The fresh cargo-audit scan reports zero known vulnerabilities or informational
warnings in 173 packages against RustSec commit
`263a4d951a0867d4bddc29dddd6d59427c78f9a7`. Cargo-deny passes advisories, bans,
licenses and sources with the existing duplicate-version warnings and no ignores.

Build and run the disposable qualification from the repository root:

```console
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test --workspace --locked --offline -j 2
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target cargo build --workspace --bins --release --locked --offline -j 2
python3 scripts/probe_daemon_security.py --expect-hardened --binary /tmp/zubio-daemon-audit-target/release/zubio --output /tmp/zubio-hardened-probes.json
python3 scripts/benchmark_daemon.py --binary /tmp/zubio-daemon-audit-target/release/zubio --output /tmp/zubio-hardened-benchmark.json
systemd-run --user --wait --pipe --collect --unit=zubio-budget-qualification -p MemoryAccounting=yes -p MemoryHigh=768M -p MemoryMax=1G -p CPUWeight=100 -p LimitNOFILE=8192 /usr/bin/python3 "$PWD/scripts/qualify_daemon_budget.py" --binary /tmp/zubio-daemon-audit-target/release/zubio --output /tmp/zubio-hardened-budget.json
```

Choose unused output paths. The resource fixture requires Linux cgroup v2,
a functioning user systemd manager and tmpfs capacity for the 512 MiB spool
workload. It checks that the expected cgroup limits actually apply. Reports
use exclusive creation and mode 0600; fixtures are local and disposable.

## Remaining gates and next milestone

This first milestone did not add worker sharding. The subsequent
[frontend worker milestone](FRONTEND_WORKERS.md) implements and measures that
part of P01. The later [opt-in tarpit/canary milestone](TARPITS.md) adds bounded
synthetic responses and reputation. Bot classification, Markdown variants, agent
signatures and outbound provenance remain separate work.
FPM response buffering and response-rate policy remain separate route-policy
work; existing streaming behavior was preserved.

The next step is independent review of these security changes, followed by
profile-specific fuzzing, storage-fault/cancellation soak tests and external
application qualification. Then evaluate sharded frontend workers against exact
global quotas, transactional reload and measured performance targets. Existing
public cutover and rollback gates remain in force; this local qualification is
not production deployment approval.
