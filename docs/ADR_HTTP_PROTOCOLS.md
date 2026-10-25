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
