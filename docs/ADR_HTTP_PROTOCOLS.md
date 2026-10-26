# HTTP protocol integration decision

**Status:** implementation decision, 25 October 2026; runtime acceptance remains
subject to wire-level tests and dependency checks, not this document alone.

Zubio requires rejecting HTTP/1 requests carrying both Transfer-Encoding and
Content-Length, independent of order, while preserving persistent connections.
Hyper 1.12.0's server parser removes/skips Content-Length when Transfer-Encoding
is present (`src/proto/h1/role.rs`, request header processing). Its public service
therefore cannot distinguish this request from an ordinary chunked request.
The header-case/order extensions are private and do not provide a supported
application hook for this policy. Disabling keep-alive would not meet the plan.

Use the maintained **actix-http 3.20 HTTP/1 codec** as the sole HTTP/1 parser and
encoder, driven by Tokio I/O. Its request decoder rejects duplicate lengths,
duplicate Host/Transfer-Encoding, missing HTTP/1.1 Host and CL+TE; see
`src/h1/decoder.rs` and the crate's framing regression tests. Disable optional
framework/TLS/compression/WebSocket features; only the codec is needed. No
handwritten second HTTP parser, modified Hyper fork or ported C parser is added.

Use the maintained **h2 0.4.20** server API for HTTP/2, including its validated
pseudo-headers, flow control, framing and reset limits. Its public
`SendResponse::send_informational` API supports the required admission-before-100
policy; Hyper 1.12 does not expose that server-side hook. Hyper 1.12 is used for the upstream HTTP/1 client: its separate response path
retains framing headers, as verified by source inspection and malformed-response
wire tests over both TCP and Unix sockets. No high-level retrying client is used. Tokio,
tokio-rustls and the existing explicit Rustls/ring provider remain the transport
and TLS integration. Both protocols dispatch to the same authority, path, route,
handler, admission, body and logging policies. Header type conversion uses each
library's validated types; it does not parse raw HTTP syntax.

The Actix codec carries thread-local state, so HTTP/1 connections execute inside
a Tokio LocalSet. This is a standard runtime facility, not a custom scheduler or
a thread/process per request. Filesystem operations use a bounded blocking
pool. Worker count/CPU scaling must be measured against the actual workload
before production qualification; a single event loop is not a throughput claim.
The codec's ServiceConfig/date-cache task is shared per listener instead of
creating another timer task for each connection. Validated HTTP/1.1 WebSocket
upgrades transfer the existing frontend and Hyper-upgraded upstream into a bounded
opaque tunnel; no additional HTTP or WebSocket frame parser is introduced.

This changes the initial library selection, not the MVP's behavior or acceptance
criteria. Required framing, keep-alive, TLS/HTTP2, limits, streaming, reload and
shutdown tests remain mandatory. Inspect the exact resolved implementation on
updates; neither the crate name nor an older security fix proves a new release
correct. The [Actix framing advisory](https://github.com/actix/actix-web/security/advisories/GHSA-xhj4-vrgc-hr34)
is relevant historical evidence, not a substitute for testing the selected
release. The initial proposed stack remains appropriate for components whose
safe APIs expose the evidence Zubio needs.

## Listener error recovery

Linux may return an error associated with a pending connection from `accept`
itself. Its documentation distinguishes those network errors from descriptor/
memory exhaustion and invalid listener state. [Linux accept(2)](https://man7.org/linux/man-pages/man2/accept.2.html).

Reviewed the supplied nginx 1.30.5 `src/event/ngx_event_accept.c` for how accept
errors differ from normal request failure and how resource pressure requires a
pause. This informed the boundary, not Zubio's implementation. No source code,
comments, samples or fixtures were copied or translated. Zubio uses retained
Tokio listeners, Rustix error constants and its own small timed backoff shared by
TCP frontend and Unix control accept loops. It introduces no new parser, runtime,
unsafe code, dependency or Cargo feature.

Independent tests classify Linux pending-network/interruption/reset failures,
resource errors and invalid descriptors. They check bounded exponential delay,
pressure accounting, recovery and cancellation. A wire test opens/resets 128 real
TCP connections and then serves a normal request. Reset traffic does not prove
every kernel reports a specific errno; classification tests cover those branches.

The Linux integration fixture lowers only its owned unprivileged Zubio child's
soft RLIMIT_NOFILE to 64 through Rustix's safe prlimit API, retaining its original
hard limit. Eighty held TCP connections and queued private control commands force
real descriptor exhaustion. The fixture observes the child's descriptor count,
measures its main-loop scheduler CPU time over a 250 ms window, and requires
bounded error counts after recovery. One case restores the original limit and
verifies service/status recovery; another signals shutdown while pressure is
still active and requires bounded successful exit. The parent process and host
limits are unchanged. Child teardown contains failed-test cleanup; no production
process or service is altered.

These tests cover this accept boundary. They do not qualify system-wide ENFILE,
kernel memory pressure, arbitrary deployment OS budgets or all packet-loss/reset
patterns on fidelity. Kernel-specific error injection is represented by the unit
classification matrix, while real EMFILE and TCP resets exercise integration.

The previously intermittent FPM startup failure was captured as `EADDRINUSE`.
Subprocess fixtures reserved an automatic ephemeral port and released it before
the child bound it; concurrent automatic allocation could claim it in between.
The shared fixture helper now selects available unprivileged ports outside the
host's observed dynamic range, retains the reservation until the handoff, and
bounds candidate search. It covers Zubio, real FPM and source Apache/nginx child
listeners, including IPv6. Direct in-process backend listeners retain their
original bound descriptors. No sysctl is changed, no product startup retry is
added, and explicit external bind collisions remain visible. [Kernel port allocation documentation](https://docs.kernel.org/networking/ip-sysctl.html#ip-variables).

The port helper alone did not eliminate later EADDRINUSE failures. Concurrent
subprocess launches can inherit a reservation until exec completes, so fixture
launch coordination now protects that descriptor handoff. This updates the
earlier allocation-only explanation. The synchronization contract is in
[ADR_PROCESS_FIXTURES.md](ADR_PROCESS_FIXTURES.md). Startup errors
also identify frontend versus private-control bind failure using bounded listener
identifiers and OS error text, without emitting configured endpoints.
