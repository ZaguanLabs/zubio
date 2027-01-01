# Runtime architecture and security boundaries

Use this when changing internals or investigating an invariant. Repository paths
refer to the matching source checkout; installed skills do not bundle Rust code.

## Request path

A listener acceptor acquires global connection/peer/buffer admission and hands a
nonblocking `std::net::TcpStream` plus its leases and generation to a frontend
worker over a bounded Tokio MPSC channel. Dispatch is load-aware (preferring the
least-loaded worker by `active + queued`, full scan for small worker pools and
Power-of-Two-Choices for larger pools) and skips full queues; all-full/closed
queues shed the connection with `SO_LINGER(0)` and release its leases. Accepted
and upstream TCP sockets apply `TCP_NODELAY`, Linux `TCP_QUICKACK`,
`TCP_NOTSENT_LOWAT`, `TCP_USER_TIMEOUT`, and tuned keepalive timers when enabled.
There is **no SO_REUSEPORT** distribution. Queue waiting counts toward the first
TLS handshake/plaintext-header deadline; expired or retired queued work is dropped.

`src/server/workers.rs` gives each dedicated frontend thread a `LocalSet` for
`!Send` codecs/tasks. The workers use one shared multi-thread Tokio runtime,
including its IO driver and bounded blocking pool. There are N frontend threads
and N scheduler/IO threads, not N independent runtimes/blocking pools. A connection
stays on one worker, including all its HTTP/2 streams. Default N is 1, explicitly
configurable; physical/logical CPU count is not an automatic sizing promise.

`src/server/mod.rs` owns global state, immutable generations, admission,
listener/control lifecycle and transactional publication. Semaphores, peer
accounting and upstream pools are global/shared across workers; per-worker
status is observation, not an additional quota or approximate token cache.
Unexpected worker exit fails the service closed. Worker drains run concurrently.

## Protocol and routing

Shared `RequestContext::begin` in `src/server/mod.rs` rejects TRACE and ASCII
case variants before authentication, request-body collection and upstream work.
The same restriction applies to Apache fallback. H1 closes denied uploads; H2
denies the stream while preserving other streams. Authority/site/address checks
retain their existing earlier outcomes. This is an edge wire-method restriction,
not interpretation of application method-override headers.

- `src/server/h1.rs`: HTTP/1 admission/framing, headers, upload handling, responses
  and keep-alive. The reviewed actix-http codec owns wire parsing.
- `src/server/h2.rs`: h2 library handshake/streams, flow control, request/response
  handling, adaptive `SETTINGS_MAX_CONCURRENT_STREAMS` backoff above 75% global
  load when `http2_min_streams_per_connection > 0`, and bounded reservations.
  `src/server/h2/deadline.rs` observes frame progress to time incomplete
  HEADERS/CONTINUATION while other streams are active and tracks frame-level
  abuse glitches (75% graceful `GOAWAY`, 100% `ENHANCE_YOUR_CALM`); the h2
  library remains responsible for protocol/HPACK validity.
- `src/server/upload.rs`: common cumulative upload deadline and sustained-rate
  accounting. Backpressure can pause rate accounting, not the absolute lifetime.
  Every consuming path needs coverage, including static draining and streaming
  proxy/FPM uploads; spooling alone does not solve all low-rate admission holds.
- `src/routing.rs`: site/authority/transport selection, canonical route matching,
  access and hidden-path policy. HTTPS origins cannot reach native handlers over
  plaintext. Unknown hosts do not select an implicit default site.
- `src/server/response_headers.rs`: native response policy and consistent Vary/
  representation metadata across handler, synthetic and conditional outcomes.
- `src/auth.rs`: fresh bounded bcrypt file verification under shared authentication
  and blocking permits, held by physical jobs after cancellation. H1/H2 gate
  before upload/100 Continue/upstream acquisition; invalid file updates fail closed.
- `src/routing/local_access.rs`: bounded site URL-local and unconditional denial guards before route/handler
  selection on H1/H2; uses effective client and accepted socket local IP, rejects
  routing/decoded guard disagreement. The migrator's explicit URL-local contract
  also has explicit static/PHP contracts; resolved indexes/scripts must recheck
  their public URL guards before body admission or upstream dispatch.
- `src/client_ip.rs`: explicit trusted-peer identity resolution for access/upstream
  metadata, separated from physical peer admission. Raw identity aliases are
  stripped in `proxy/headers.rs`; scheme/port cannot be overridden by headers.
  Reserved Zubio attestation/tier headers and common scheme aliases are stripped
  too; their presence never attests a caller or changes transport security.

Reject ambiguous framing rather than forwarding it to a different parser. Keep
CL/TE, leading-zero Content-Length, duplicate authority, chunk/truncation,
encoded control, opt-in `underscore_headers` and Host/SNI rules consistent
across H1/H2 and each upstream path. Partial committed responses must
close/reset on failure; do not append a second response or replay a request.

## Files, buffers and blocking work

`src/source.rs` retains directory capabilities. Linux uses safe rustix openat2
for complete relative paths with BENEATH/NO_MAGICLINKS/NO_SYMLINKS; unsupported
or filtered support fails closed. Root aliases are rejected; canonical paths
inform resource boundaries without choosing the opened serving root. Private
roots retain ancestor ownership checks; regular-file status and routing/decoded
spelling remain checked. Kernel path-limit errors become404 without PHP fallback.
Non-Linux component resolution has no claim of this atomic kernel guarantee.
`src/static_files.rs` implements static
selection, indexes, representation metadata, ranges and conditionals. Guard
implicit indexes and alternate Markdown paths with the **same selected route**,
not just document-root containment. Never replace descriptor resolution with a
canonicalize-then-open sequence or an owned unsafe syscall wrapper.

`src/streaming.rs` owns prepared payloads and bounded file bodies. Physical
filesystem work uses the shared blocking semaphore, held by the actual blocking
job even if its async waiter is cancelled. Queued/cloned response bytes must keep
their reservations until the final owner/transport queue releases them. A byte
reservation ceiling is not an RSS guarantee: allocator, TLS, kernel and tmpfs
costs need separate measurement and cgroup enforcement.

## Upstreams

Frontend `src/server/tls_sessions.rs` supplies one global retained-session pool
across workers and generations, with separate namespaces per distinct TLS
cohort and HTTP protocol policy. SNI selects a prepared protocol configuration
before ALPN via `src/server/tls_frontend.rs`; both handshake stages share the
original accept-time deadline and permit. Fresh reload namespaces invalidate old resumption for new connections;
failed candidates retain active sessions. Entries have hard monotonic expiry,
count/charged-byte quotas, bounded eviction/cleanup and zeroized owned buffers.
Atomic take protects TLS 1.3 consumption. Stateless tickets and early data are
disabled. A fixed maintenance slice wipes expired idle entries; status exposes
only counts/health. Cache storage is separate from transport-buffer reservations
and is not an RSS guarantee. See `docs/ADR_TLS_LIFECYCLE.md`.

`src/server/proxy/balancer.rs` adds optional shared weighted HTTP groups. Named
physical member pools are shared by groups within a generation. Selection prefers
immediately available healthy members; when all healthy members are saturated,
requests wait in a bounded shared group queue and claim the first healthy member
that frees a slot (M/M/k). Selection happens once before request construction
(no replay); status/eligible transport failures update a bounded cooldown and
wake active probes. Active HEAD/GET probes have a separate global concurrency cap while
charging ordinary upstream/socket/buffer quotas, absolute deadlines, bounded
responses and no idle retention. Probe tasks own group/state, not retired
Generation arcs, and stop on retirement/shutdown. Private status details are
truncated explicitly to remain inside the operator's 64 KiB response bound.

`src/server/proxy.rs` and `proxy/{headers,pool,websocket}.rs` implement fixed HTTP
forwarding, header normalization, bounded shared pools and HTTP/1.1 WebSockets.
Transport endpoints are distinct from authority/TLS identity. Remote private TCP
uses explicit verified TLS or verified/pinned WireGuard on Linux; no arbitrary public destination, implicit DNS,
untrusted forwarding identity, connection replay or request retry is allowed.
Response streaming must preserve bounded downstream backpressure and deadlines.
`proxy/path.rs` compiles literal path replacement and ordered response reverse
tables. Reverse URL references are metadata, never transport endpoints or DNS
lookups; they rewrite only Location/Content-Location/URI/Destination through
the existing header bounds, anchored to configured public-origin metadata.
Its optional default charset uses bounded ASCII metadata checks on ordinary
backend responses before commitment, without body conversion or MIME inference.
Optional named MIME tables compile once per generation and are shared by routes.
Lookup uses a bounded mapped filename and a fixed extension buffer; only an
absent backend type is filled, before charset. No request-time file or DNS lookup
or body sniffing/dispatch is involved. Source MIME interpretation stays in the
operator compiler; ordinary runtime config only holds bounded literal maps.

`src/server/names.rs` shares ordered literal/suffix ownership between request
routing and listener-bound TLS resolvers. Lookup follows DNS label suffixes and
chooses the earliest matching site, preserving configured order across wildcard
and literal overlap. Native preflight checks exact wildcard SANs. Resolver keys
share generation-owned Arc material; no default certificate is selected for an
unowned SNI, and Host/H2 authority must resolve to SNI's selected site.

`src/server/fpm.rs` and `fpm/{params,headers,spool,response}.rs` implement fixed PHP entry
mapping, CGI parameter policy, bounded FastCGI records and anonymous request
spooling. Unknown-length input is spooled; `request_buffering = true` also buffers
known lengths before acquiring an upstream connection. FastCGI opens a fresh
connection per request by default; explicit opt-in `pool { reuse true; idle_connections N }`
enables sequential (non-multiplexed, request ID 1) `FCGI_KEEP_CONN` reuse with
non-blocking idle liveness/cleanliness checks before reuse and no request replay. Buffered input also
waits for the frontend's validated stream/trailer completion; exhausting a known
byte count is insufficient. Known-empty inputs validate actual completion
without a spool file/reservation. Optional static_fallback selects existing
resources under the explicit document_root after auth and before body/upstream
work, using normal file capabilities and route/index guards; static responses
never acquire PHP. It does not interpret live access files or source rewrites.
FastCGI streams responses with bounded backpressure by default. Explicit
`response_buffering` reserves a global response slot and bounded memory before
upstream acquisition, spills to anonymous disk storage past its memory threshold,
and validates the full response/terminal record before releasing both upstream
halves and publishing headers. Response storage remains charged through slow
delivery/cancellation. Request and response spools share `spool_bytes`, under
the pinned `runtime.spool_directory` (runtime directory by default); physical
jobs retain their permits after async cancellation. Streaming/SSE routes need
an explicit application choice.

`HTTP_PROXY` is never populated from an incoming Proxy header. Local script
preflight/descriptor checks reject invalid paths and non-files; the FPM process
still receives a script pathname and executes it in its own namespace. This is
not an atomic execute-the-verified-FD guarantee. Application ownership, trusted
ancestors, FPM isolation and aligned document-root paths remain important.

## Optional features and reload

The operator's `crates/zubio-migrate/src/discovery/access_files.rs` loads optional
source-bound access snapshots. Their rules/arguments and syntax diagnostics stay
separate from the main server scope, with shared discovery budgets and a new
fingerprint binding. There is no runtime .htaccess evaluation; captured coverage
and parsing alone do not qualify effective overrides, conditions or native policies.
The separate opt-in restrictive authorization compiler validates flat all/IP
providers, explicit override permissions and complete coverage, then emits only
parent-preserving/tighter static prefix admission. Widening/conditional/mixed
policy remains blocked. Local rule bindings have separate conversion provenance;
the resulting configuration needs recapture/recompile/reload after source changes.

`src/server/tarpit.rs` owns bounded synthetic slots/buffers, finite dripping and
per-site IP reputation with bounded TTL/LRU state. Tarpits retain frontend socket
admission but avoid normal file/upstream work and have separate request quotas.
They consume resources and cannot force a client to wait. Shared-proxy IP
collateral effects must be considered before enabling automatic tagging.

`src/agent.rs` creates bounded public metadata; `src/negotiation.rs` negotiates
explicit Markdown against the actual fallback MIME. Source/alternate selection,
q=0 exclusions, route agreement, ETag separation and Vary consistency matter.
Generated policy does not consult application sessions or fetch any URL. Native
metadata must apply relevant site/route guards even if no ordinary route matches.
Agent identity is not cryptographically verified.

`src/html_to_markdown.rs` tokenizes confined static UTF-8 HTML with html5ever.
It reuses the bounded blocking render job and output reservations. An optional
cache hit still requires an authorized read and exact byte comparison. The
process-wide FIFO keeps up to 16 source/result pairs of at most 128 KiB each.
Treat output as untrusted text. The tokenizer performs no script execution,
network retrieval, CSS layout or full browser tree repair.

`src/markdown_html.rs` separately renders opted-in, already confined static `.md`
files with the pinned CommonMark library. It reserves parser/work/output memory
before blocking work; reservations follow the physical job and output byte owners.
Input/output/depth and wrapper paths are bounded. Rendered HTML is uncached with
no-store and independent raw negotiation; it is not a sanitizer, HTML extractor
or implicit Apache/Discount conversion. Existing route/index guards run first.

`src/server/file_log.rs` implements opt-in Apache-compatible `access_log`
(`vcombined`, `combined`, `common`) and Apache 2.4 `error_log` file sinks. A
single lazily-started `zubio-log` background thread consumes a bounded 4,096-line
lossy channel with buffered micro-batch flushes so disk I/O never blocks HTTP
workers; configs without file logs spawn no writer thread and keep `Option<Box<PendingAccess>>`
at `None` with zero per-request allocation. Files are opened through confined
`ReadRoot` descriptors in `src/source.rs` (`O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`,
regular-file check, non-world-writable parent) and deduplicated by canonical
target. Generations own immutable sink routing tables; reloads install new tables
atomically while retaining active/draining generations, and `reopen-logs` / `SIGUSR1`
reopens paths in a blocking task, swaps FDs, and flushes/closes old descriptors.
All untrusted fields use bounded `ap_escape_logitem` escaping and default to
path-only (`%U`) without query strings.

Each generation holds its routes, TLS, retained roots, policies, file-log routing and pools.
Preparation precedes publication; rejected reload retains the active generation.
Old connections retain their generation until bounded retirement. Runtime,
listeners and global limits cannot change through reload. Do not duplicate global
admission per generation/worker or let cancelled/retired work leak reservations.
