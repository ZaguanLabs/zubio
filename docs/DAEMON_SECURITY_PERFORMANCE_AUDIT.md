# Zubio daemon security and performance audit

[Resolved-resource URL authorization](ADR_RESOLVED_URL_ACCESS.md) documents R01,
a working-branch bypass found during PHP preparation, its fail-before/pass-after
regressions, and the correction for indexes, Markdown variants and controllers.

The [hardening implementation and qualification](DAEMON_HARDENING.md) updates
S03–S06 and H01 in the current working tree. The [frontend worker implementation
and measurements](FRONTEND_WORKERS.md) address the single-executor portion of P01. The observations and artifact
identities below retain the original audit scope.

A subsequent [buffered FastCGI framing correction](ADR_BUFFERED_FASTCGI_FRAMING.md)
prevents dispatch before validated frontend termination, including counted empty
bodies. Its reproduction and regression evidence supplement this original audit.

[Atomic Linux file resolution](ADR_CONFINED_FILE_RESOLUTION.md) replaces the
component path walk with kernel confinement and adds an actual-UID sandbox check.

2 November 2026. **Two high severity authorization bypasses were reproduced and
fixed locally. Further availability and transport controls are required before
claiming this daemon is ready for unrestricted public exposure.** The working
tree is based on `b197bbc34a39f707ba475736df197a3bc222cddf`.

The review covers the daemon, its production dependency boundary and supplied
service unit. It combines source inspection, adversarial wire requests, existing
regressions, fresh dependency checks and an isolated release benchmark. The
reviewer is Codex, with implementation changes made during review; this does not
satisfy the project's independent release-review requirement. Running systems
have not been upgraded by this audit.

## Findings and disposition

| ID | Severity and evidence | Finding | Disposition |
| --- | --- | --- | --- |
| S01 | High, reproduced disclosure | Alternate path spellings bypass route authorization | Fixed locally, including trailing separators |
| S02 | High, reproduced disclosure | Automatic directory indexes bypass the index file's route | Fixed locally |
| S03 | Medium, wire observation | Progressing uploads can retain admission for a very long time | Open |
| S04 | Medium, wire observation | HTTP/2 partial headers do not obey the configured header deadline | Open |
| S05 | Medium, conditional deployment exposure | HTTPS public origins remain reachable through configured HTTP listeners | Open |
| S06 | Medium, conditional network exposure | TCP upstreams have no transport encryption or cryptographic peer authentication | Requires deployment controls or implementation work |
| P01 | Performance and availability, source evidence | Frontend protocol work shares one executor thread | Open architecture and profiling work |
| H01 | Resource hardening, source evidence | Admission counters do not bound the whole process or every blocking operation | Open qualification and service policy work |

Severity for S01 and S02 assumes that a deployment relies on a route guard to
protect files beneath a broader static root or a proxy namespace. The observed
impact is unauthorized content access. These reproductions do not establish
arbitrary code execution or host compromise.

## Fixed authorization bypasses

### S01 Alternate path spellings selected different policies

[`RequestContext::begin`](../src/server/mod.rs) selected a route using
`Target::route_path`, which decodes unreserved escapes and retains repeated
separators. Static access subsequently used the more decoded `file_path`, and
`Path::components` collapsed separators. Canonical proxy mode also collapses
separators and can emit decoded reserved characters. These interpretations could
select different resources and guards.

The pre-fix regression configured an exact deny route for
`/private/secret.txt`, with a broader static `/` route. The direct URL returned
403, while `/private//secret.txt` returned **200 and the protected file body**.
Escaped reserved characters, spaces and UTF-8 characters create related policy
discrepancies. A final slash also lost its directory meaning during component
iteration, allowing a regular file to be opened through `/file/`.

[`routing::select_target`](../src/routing.rs) now requires the routing spelling
and the once-decoded path with repeated separators collapsed to select the same
route index. A disagreement returns 403 before handler or upstream admission.
For an ordinary unescaped path, the alias check adds no second route lookup or
path allocation. [`ReadRoot::open`](../src/source.rs) now preserves the trailing
separator's directory requirement with `O_DIRECTORY` on the final open.

Regression coverage includes exact denies, prefix access restrictions, repeated
separators, upper/lowercase percent escapes, reserved characters, spaces, UTF-8,
regular-file trailing separators, HTTP/1 and TLS HTTP/2. The proxy regression
exercises TCP and Unix sockets with all three target modes and verifies **zero
backend connections and zero backend requests** for the blocked corpus.

The check deliberately rejects ambiguous aliases even when both routes would
otherwise permit access. It preserves the selected forwarding spelling when
the policies agree. Backend-specific additional decoding or rewriting still
requires application qualification; this check is not a general backend URL
interpreter.

### S02 Directory indexes bypassed file routes

An exact deny route for `/folder/index.html` blocked direct access, but requesting
`/folder/` selected the broader static route and its automatic index. The
pre-fix regression returned **200 and the index body** through the directory URL.

[`StaticFiles::prepare`](../src/static_files.rs) now checks the selected index's
URL against the owning site's routes. It returns 403 unless that URL selects
the directory request's same route. The checks use the once-decoded resource
name without a second percent decode. Both explicit deny handlers and access
lists are exercised, including TLS HTTP/2 and subsequent healthy requests on
the same connection.

This is a conservative change: an index with a separate, otherwise allowed route
also returns 403 through the directory URL. Its direct URL remains governed by
its own route. The [configuration contract](CONFIGURATION.md) records both
compatibility changes. Existing default tests pass without altered assertions
or newly ignored fixtures.

## Remaining security and availability work

### S03 Progressing uploads retain admission

The frontend body readers in [HTTP/1](../src/server/h1.rs) and
[HTTP/2](../src/server/h2.rs) renew their progress deadlines when payload arrives.
There is no absolute upload lifetime or minimum sustained upload rate for every
request. Spooling has a separate absolute lifetime, but static body draining,
ordinary proxy uploads and unbuffered known-length FPM input do not all use it.

The [release probe](DAEMON_AUDIT_PROBES.json) sets a two-second progress timeout,
then sends seven bytes at 450 ms intervals. After **3.151 seconds**, the request
still holds admission; its final byte produces HTTP 200. This confirms renewable
occupancy, rather than a full resource-exhaustion demonstration. Larger declared
bodies can extend occupancy much further. Per-peer and global quotas bound
concurrency, but an attacker can occupy those quotas and the buffer budget.

Add a configurable absolute upload deadline and/or sustained rate policy,
enforced across both HTTP versions and every body-consuming handler. The policy
must release frontend, upstream and spool resources on expiry and preserve
legitimate large uploads and long response streams. Set defaults against actual
upload requirements. Also qualify request/handshake rate limits: current
concurrency limits do not limit cumulative CPU work from many short requests.

### S04 HTTP2 header deadlines are incomplete

[The H2 handshake](../src/server/h2.rs) has a header timeout. Later
`connection.accept()` calls use the idle timeout when no application task exists
and have no equivalent header timer while tasks are active. Partial header
blocks are not yet dispatched to `RequestContext::begin`.

With `header_timeout_seconds = 1` and `idle_timeout_seconds = 3`, the probe sends
a valid HEADERS frame without END_HEADERS, waits **1.5 seconds**, then completes
it with CONTINUATION. The release binary accepts it and emits status 200. An
idle connection is still bounded by the idle timeout; this does not demonstrate
an unbounded idle connection. Active response streams need separate testing.

Implement a partial-header deadline through an appropriate maintained protocol
API, preserving legitimate established streams. Qualify incomplete HEADERS and
CONTINUATION frames both with and without other active streams. Retain the
existing library continuation, header-list, reset and stream limits; they address
different forms of abuse.

### S05 A public origin does not enforce HTTPS

Native sites share the listener set. An HTTPS `public_origin` controls canonical
metadata but does not itself restrict serving to TLS. The probe configures HTTP
and HTTPS listeners and an HTTPS static site, then receives **HTTP 200 over the
plaintext listener**. Configured native proxy and FPM routes need the same
transport-policy review. Apache fallback already has a stricter configuration
check requiring matching listener schemes.

Until per-site listener or transport restrictions exist, keep sensitive profiles
on HTTPS-only listeners. A redirect-only HTTP profile should be separately
constrained. HSTS is useful browser policy, but it does not authenticate or
encrypt arbitrary clients that send a plaintext request. Explicitly test that
sensitive handlers cannot be reached through any plaintext bind.

### S06 Private TCP addresses are not authenticated transports

[`Pool::dial`](../src/server/proxy/pool.rs) uses ordinary TCP or Unix sockets for
HTTP and FastCGI upstreams. Private address validation and fixed destinations
reduce request-controlled SSRF exposure, but do not encrypt requests or prove
the remote peer's identity. A hostile party on an accessible upstream network
could attack application confidentiality or response integrity.

Prefer protected Unix sockets or loopback where practical. For traffic crossing
hosts, establish an explicit authenticated transport boundary or implement
verified upstream TLS where the backend protocol supports it. Qualify backend
listener access and forwarding-header trust separately. No network interception
or production backend testing was performed here.

### P01 Frontend protocol work shares one thread

[`server::run`](../src/server/mod.rs) creates a multithread Tokio runtime, then
executes serving inside one `LocalSet`. Listener, frontend connection and H2
request tasks use `spawn_local`. Consequently, frontend TLS handshakes, HTTP
parsing, routing and response coordination share that local thread. Upstream
HTTP drivers and blocking filesystem work can execute elsewhere. This follows
Tokio's documented [LocalSet semantics](https://docs.rs/tokio/1.54.1/tokio/task/struct.LocalSet.html).

The benchmark daemon had 35–36 threads on a 32-logical-CPU host, but that thread
count does not imply frontend parallelism. Profile TLS handshakes, H2 control
traffic, large header sets and many ready clients before selecting an executor
design. A change to parallel frontend execution must preserve global quotas,
generation retirement and cancellation ownership. The small Python-driven
benchmark below does not establish the frontend's CPU saturation point.

### H01 Resource counters are partial accounting

`buffered_bytes` reserves selected application buffers; it is not a process RSS
ceiling. TLS state, parser structures, task state, allocator overhead, dependency
queues and kernel socket memory have additional costs. Explicit filesystem
opens and spool jobs use a blocking semaphore, while
[`Payload::prepare` and `FileBody`](../src/streaming.rs) use Tokio file operations
whose seeks/reads do not acquire that same explicit semaphore.

Tokio's [blocking-task contract](https://docs.rs/tokio/1.54.1/tokio/task/fn.spawn_blocking.html)
states that work queues after the thread limit and running blocking jobs cannot
be aborted. Therefore, cancellation of an async waiter alone does not prove the
physical operation ended. Spool jobs correctly retain their quota ownership in
the blocking closure. Stalled-filesystem cancellation and reload/shutdown
qualification remain necessary for the other file paths. No unbounded job queue
or memory-exhaustion exploit was reproduced in this review.

The supplied [systemd unit](../deploy/systemd/zubio.service) already runs as a
dedicated user with no ambient capabilities, no new privileges, a strict
filesystem view, a private runtime directory, an FD limit and a task limit.
It does not specify process memory or CPU ceilings. Calibrate `MemoryHigh`,
`MemoryMax` and CPU policy against the intended workload using
[systemd resource controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html).
Evaluate additional kernel, namespace and privilege restrictions against the
actual service profile. Arbitrary limits or an untested syscall filter would
not constitute qualification.

`systemd-analyze verify` could not validate the installed executable paths:
`/usr/local/libexec/zubio` and `zubioctl` are absent on this audit host. The unit
was source-reviewed, not launched or qualified as an installed service.

## Boundaries with useful existing defenses

| Boundary | Reviewed defenses and limits |
| --- | --- |
| Request parsing and framing | Maintained Actix, h2, Hyper and httparse parsers; bounded headers/targets; duplicate or ambiguous framing rejection; upstream framing checked before hop-by-hop removal; rejected HTTP/1 requests close the connection |
| Site and client identity | Explicit host ownership, SNI/site agreement, actual socket-peer IP guards, mapped-address normalization, reconstructed forwarding metadata, CGI name collision checks |
| Static filesystem access | Retained directory descriptors, component NOFOLLOW opens, nonblocking special-file handling, metadata checks, secret/script namespace restrictions, no automatic PHP-source fallback |
| TLS material | Bounded reads, private-key permission checks, temporary PEM zeroization, certificate validity/name/key agreement, failed reload preserves the active generation |
| Backend access | Configured numeric/private TCP or Unix destinations, no client-selected dial target, per-route pools, global upstream admission, bounded waiting and no automatic request replay |
| Streaming and lifecycle | Bounded upload channels, physical transport quota ownership including WebSocket upgrades, response progress deadlines, H2 reset cancellation, finite retired generations and drain deadlines |
| FastCGI uploads | Fixed script mappings, bounded parameters, fresh connections, terminal status validation, stderr counts without content, anonymous 0600 spools with quotas and an absolute spool lifetime |
| Administration and logs | Local control socket beneath a private service-owned directory, socket mode 0600, bounded commands, transactional reload preparation, bounded lossy logging without request bodies or credential values |
| Owned code and dependencies | Unsafe Rust forbidden in 19 owned target roots; compiler negative control; 157 normal/build packages in the runtime closure; operator parsers and CLIs excluded |

These controls have source and regression evidence; they are not proofs that
the dependency internals, kernel, compiler or application backends are sound.
Static roots must contain publishable content: extension and dotfile deny rules
cannot identify every possible secret, archive or hard-linked file. Service
configuration, ancestor directories, TLS material and upstream socket ownership
must have a trusted integrity boundary.

The daemon has no LLM execution or request-driven shell-command facility in the
reviewed production code. An AI agent can exercise the same HTTP interfaces as
another client. Authentication, authorization and tool execution in an upstream
AI application remain that application's security boundary.

## Release benchmark observations

[Raw results](DAEMON_AUDIT_BENCHMARK.json) identify release binary SHA-256
`15c29221883936e6ca0a42881040e9bcf32bf68621650dd5de8464f0a2b9e16b`.
The [security probes](DAEMON_AUDIT_PROBES.json) used the same executable.
It contains the local authorization fixes and is not an independently reproduced
or deployed release artifact.

The benchmark uses Linux x86-64, 32 logical CPUs, HTTP/1.1 keep-alive, warm 4 KiB
responses, default daemon limits and disabled access logging. Each scenario
executes 1,024 validated requests after warm-up. Python clients and disposable
Python TCP/Unix backends share the host with the daemon. Backend listen backlogs
are 128 and frontend resources drain between scenarios. Other audit build
activity overlapped the run, so these are functional performance observations
on a shared host, not isolated capacity measurements.

| Handler | Concurrent clients | Requests per second | p95 latency in ms |
| --- | ---: | ---: | ---: |
| Static | 1 | 10,263.2 | 0.116 |
| Static | 8 | 10,658.8 | 1.535 |
| Static | 32 | 8,572.6 | 5.228 |
| TCP proxy | 1 | 6,110.4 | 0.191 |
| TCP proxy | 8 | 5,419.1 | 2.572 |
| TCP proxy | 32 | 3,960.3 | 24.742 |
| Unix proxy | 1 | 6,443.0 | 0.182 |
| Unix proxy | 8 | 5,743.3 | 2.359 |
| Unix proxy | 32 | 4,753.9 | 11.083 |

All **9,408 requests including warm-ups** completed; rejection and partial
counters were zero. Post-scenario sampled RSS ranged from 7,360 to 10,900 KiB.
After frontend drain, 16 idle upstream sockets retained 3,145,728 bytes of buffer
reservations, consistent with two routes' default eight idle connections each.
This retention is intentional pooling, not demonstrated leakage.

Higher concurrency increased latency and did not consistently increase
throughput. Python scheduling, the backend implementation and shared-host
contention prevent attributing that trend solely to Zubio. TLS/H2 capacity, cold
files, large uploads, realistic slow backends, access logging, route counts near
the supported ceiling and long-duration memory stability need dedicated runs.
No comparison with a prior binary or Apache/nginx capacity is claimed.

## Validation and reproduction

Rust 1.95.0 was used. The final workspace run passed **213 Rust tests**, with
zero failures and the same **11 existing external fixtures ignored**. The
four added tests are in [runtime regressions](../tests/runtime.rs) and
[proxy regressions](../tests/proxy.rs). The existing 41 Python tests pass.
Both new scripts also completed their actual isolated workloads successfully.

Formatting, strict workspace/all-target Clippy, unsafe-code enforcement and its
compiler negative control, runtime dependency-boundary enforcement, and the
locked offline optimized daemon build passed. The workspace tests used two
build jobs, an isolated tmpfs target directory and disabled debug information
after disk-backed parallel linking stalled on the audit host. Test assertions
and runtime resource controls were unchanged.

`cargo-audit 0.22.2` scanned 173 lockfile packages and reported **zero known
vulnerabilities and zero informational warnings**, using RustSec database
commit `263a4d951a0867d4bddc29dddd6d59427c78f9a7`, updated 2 November 2026.
`cargo-deny 0.20.2` passed advisories, bans, licenses and sources, retaining the
configured duplicate-version warnings and no advisory ignores. Cargo-deny was
built offline into a temporary tools directory. The
[RustSec scan](https://rustsec.org/) covers known advisories, not undiscovered
vulnerabilities or a full dependency implementation audit.

Reproduce the checks and disposable observations from the repository root:

```console
cargo fmt --all -- --check
python3 scripts/check_safety.py
python3 scripts/check_runtime_boundary.py
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test --workspace --locked --offline -j 2
python3 -m unittest discover -s scripts/tests
cargo build -p zubio --bin zubio --release --locked --offline -j 2
cargo audit
cargo install --locked --offline --version 0.20.2 --root /tmp/zubio-audit-tools cargo-deny
/tmp/zubio-audit-tools/bin/cargo-deny check
python3 scripts/probe_daemon_security.py --binary target/release/zubio --output /tmp/zubio-security-observations.json
python3 scripts/benchmark_daemon.py --binary target/release/zubio --output /tmp/zubio-daemon-benchmark.json --requests 1024 --concurrency 1 8 32
```

The scripts require Linux, a trusted local executable and unused output names;
the security probe also requires OpenSSL. They create disposable loopback-only
fixtures and protected reports. The probe characterizes the open findings:
successful script execution does **not** mean those behaviors are safe.

## Public deployment requirements

Ship and independently review the authorization corrections; explicitly accept
their stricter handling of ambiguous aliases and separately routed indexes.
Resolve or independently mitigate S03–S06 for each intended listener/upstream
profile. Establish CPU, memory, upload and latency budgets before executor or
service-limit tuning.

Run coverage-guided protocol/path/lifecycle fuzzing and cancellation/reload soak
tests, including stalled storage and hostile H2 traffic, before closing the
remaining resource qualification. This audit ran seeded regressions and bounded
wire probes, not a coverage-guided fuzz campaign or a kernel/dependency exploit
assessment. Enable the existing external application fixtures with reviewed
application inputs for any deployment that depends on those integrations.

Retain the project's independent review, service-identity, certificate-renewal,
application-authentication, rollback and explicit cutover gates. The result of
this audit is **changes required**, with two locally corrected disclosure paths
and the remaining work identified above. It cannot establish that every system
running Zubio is immune to compromise.
