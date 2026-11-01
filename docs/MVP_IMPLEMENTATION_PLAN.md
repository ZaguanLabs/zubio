# Zubio MVP implementation plan

**Date:** 25 October 2026\
**Status:** Feature-complete source; user acceptance is in progress. B1/B2, aborted-upload integrity, B3 and the later [split-cookie defect B4](MVP_UAT_SPLIT_COOKIES.md) are fixed. B4 passes current default 202 Rust/41 Python validation and live Nextcloud login/file workflows. The selected PHP target is now staging Laravel through private Apache fallback; its owner-reported workflow and Nextcloud browser login/file workflows pass. The new private build still needs its own reproducible public-release package. Older `72d2562` packages contain B4; `c77e42a` also contains B3. Compatibility expansion stays frozen.\
**Requirements baseline:** [ZUBIO_PROJECT_SPEC.md](ZUBIO_PROJECT_SPEC.md). Zubio-owned Rust must forbid unsafe code; third-party dependencies may contain unsafe internals under the dependency policy below. This replaces the earlier blanket dependency ban.

**1 November packaging update:** [runtime/operator extraction](BINARY_LAYOUT.md)
provides `zubio`, `zubioctl`, `zubio-migrate` and `zubio-verify` as separate
packages. Serving modules, native schema, control protocol and security policy
stay intact. This does not add an MVP feature or change deployed canaries.

## Current delivery order

31 October 2026. **Implementation is feature-complete. Functional owner acceptance is open;
public deployment is pending separately.** The next work is:

1. Complete [essential functional UAT](MVP_UAT.md#essential-functional-acceptance)
   on the existing private profiles. Record workflow failures against the pinned
   candidate; only a reproducible original-feature defect reopens implementation.
2. Prepare a controlled test deployment with the site's TLS, permissions,
   monitoring, rollback, independent review and explicit public-change approval.
3. Measure performance and capacity, then tune if needed, before widening traffic.
   No latency percentile, throughput target or further comparative benchmark is
   required to start or finish functional UAT.

This supersedes earlier requests to choose load/latency targets before ordinary
MVP acceptance. Existing measurements remain evidence; do not repeat them solely
to close the MVP. Finite admission/body/spool limits, timeouts, backpressure,
malformed-input handling and all security invariants/tests remain mandatory.
M6 includes deployment and later capacity qualification; it is not complete merely
because implementation is complete.

## 1. The result we are building

The completed MVP is a Linux web server that can take over the supported workloads on `fidelity`, with a conservative migration tool and a tested route back to Apache. It must:

1. Serve the inventoried static sites over HTTPS with HTTP/1.1 and HTTP/2, correct caching and file handling, and explicit virtual hosts.
2. Proxy the inventoried Next.js/application services over both private TCP and Unix domain sockets, with streaming, WebSockets, deliberate forwarding headers, and bounded resource use. Validate CoreX as the Unix-socket reference application.
3. Run the custom PHP site through PHP-FPM using explicitly approved script mappings.
4. Keep Nextcloud on Apache behind Zubio, preserving its public URLs, HTTPS awareness, authentication, WebDAV, and uploads.
5. Inspect both Apache and nginx configurations, translate a documented supported subset, and report every unresolved behavior with its source location. A blocked site must remain blocked or use an explicitly configured Apache fallback.
6. Run as a restricted service with validated configuration, atomic configuration/certificate reloads, useful diagnostics, reproducible releases, and documented deployment/rollback procedures.
7. Contain **no unsafe Rust in Zubio-owned code**, and use a deliberately limited, reviewed dependency graph through safe public APIs. Third-party unsafe internals are an explicit trust boundary, not a claim of complete memory safety.

**A static-only demonstration is an intermediate checkpoint. It is not the completed MVP.** Native Nextcloud hosting is outside the MVP.

The [MVP completion audit](MVP_COMPLETION_AUDIT.md) controls remaining work:
functional blockers first, acceptance/release qualification second, broader
compatibility after the MVP. The milestone checklists below combine these
categories and must not be read as a count of missing server features. Complete
automatic conversion of fidelity's Apache configuration is not a feature-
completion gate. Both importers must correctly support their documented subset,
report unsupported behavior and keep unresolved/security-sensitive conversion
blocked. Reviewed handwritten native configurations and explicit whole-site
Apache fallback remain valid UAT paths; neither relabels an unresolved import.
Feature/compatibility expansion remains frozen during acceptance and release
qualification. Reopen implementation only for a reproducible original-feature
defect or an explicitly approved scope change.

### Scope decisions

| Area | Required for the MVP | Deferred or excluded |
|---|---|---|
| Platform | The audited Linux architecture/kernel on `fidelity`; reproducible local staging | General cross-platform support |
| HTTP | HTTP/1.1 and TLS HTTP/2; IPv4/IPv6 listeners; explicit host and method handling | HTTP/3, cleartext HTTP/2, general forward proxy, CONNECT tunnelling |
| Files | GET/HEAD, configured indexes, MIME overrides, cache policy, validators, single byte ranges, protected paths | Directory listings, multipart ranges, dynamic compression, automatic SPA fallback |
| Proxy | Fixed HTTP/1.1 upstreams over approved private TCP endpoints and pathname Unix domain stream sockets; equal pooling, persistence, streaming, SSE and ordinary HTTP/1.1 WebSocket support | Load balancing, response cache, automatic retries, arbitrary upgrades, HTTP/2 extended CONNECT, abstract-namespace/datagram sockets and public HTTP Unix listeners |
| PHP | Existing PHP-FPM; Unix socket and private TCP transport; explicit entry points and configured PATH_INFO | Embedded PHP, CGI execution, arbitrary extension-based script discovery |
| TLS | TLS 1.2/1.3, SNI, ALPN, existing certificate files, reload and expiry diagnostics | Native ACME, TLS passthrough as a substitute for Zubio HTTPS |
| Migration | Both source syntaxes; bounded discovery, provenance, safe subset conversion, reports and comparison | General Apache/nginx emulation; runtime `.htaccess`; arbitrary regular-expression rewrite execution |
| Access policies | Explicit deny rules and straightforward source-address restrictions; preserve existing response security headers | New authentication framework; unsupported auth remains on Apache |
| Operations | TOML, CLI, structured logs, local health/status, systemd unit, rollback | Admin GUI, database, public management API, plugin system |

Unix-socket HTTP upstreams are mandatory; they are separate from FastCGI socket support. Additional alias, internal-rewrite or precompressed-asset semantics beyond the documented subset are post-MVP. Unsupported source rules receive a blocking finding or an explicit whole-site fallback. Optional compression and listing policy from the specification are deliberately settled as disabled for this release.

## 2. Safe application code and reviewed dependencies

### Security objective and ownership boundary

The objective is a secure, maintainable production server for `fidelity`. Eliminating unsafe Rust from every dependency is not an MVP requirement or a prerequisite research experiment. Replacing mature infrastructure solely to remove its unsafe internals would add implementation, verification and maintenance responsibilities that Zubio should avoid.

- Every Zubio-owned crate root, executable, integration test, example, benchmark, build script and fuzz target must use `#![forbid(unsafe_code)]`. Apply a workspace-level forbid as well and verify every package inherits it. Generated Rust and macro expansion within project crates must respect this boundary.
- No project-owned unsafe blocks, unsafe functions/implementations, direct FFI glue or native helper introduced to evade the ban. Do not hide Zubio-owned unsafe code in a local crate or a fork and label it a third-party dependency.
- Maintained third-party crates may contain encapsulated unsafe Rust or native cryptographic/OS code. Zubio must consume their safe public APIs and satisfy documented API requirements. This permission covers runtime, transitive, build, procedural-macro and development dependencies; all remain subject to the review controls below.
- Prefer a comparably capable and maintained safe implementation when it reduces risk without sacrificing important behavior or creating disproportionate work. Unsafe-block counts alone do not determine security, and zero unsafe blocks are not proof of soundness or protocol correctness.

The trusted implementation includes reviewed dependency internals and native components, along with the Rust compiler, Cargo, `std`/`core`/`alloc`, linker, platform runtime and kernel. The guarantee is **no unsafe Rust maintained by Zubio**, not an executable whose implementation contains no unsafe operations. A defect in a dependency's safe abstraction can still compromise application memory safety; the [Rustonomicon](https://doc.rust-lang.org/nomicon/working-with-unsafe.html) explains how sound interfaces depend on correctly maintained internal invariants.

### Dependency selection and maintenance

Restore the specification's proposed stack as the starting point for review: Tokio, Hyper/hyper-util, Rustls with compatible Tokio integration, serde/TOML and tracing. They are candidates, not version approvals or assertions that every release is secure. The locally inspected Tokio/Hyper/bytes internals are no longer a disqualifier. Do not fork them or build a scheduler, HTTP parser, HTTP/2 stack or TLS implementation merely to eliminate unsafe code.

Select Rustls's cryptographic provider deliberately and review its native/transitive dependencies and build requirements. A safe TLS-facing API does not remove the provider from the trust boundary. Prefer supported configurations and disable unnecessary features; do not weaken certificate checks, algorithms or entropy requirements to simplify integration. Review the filesystem library for the actual confinement guarantees needed, rather than replacing it because it uses OS bindings internally.

For each direct dependency and each significant transitive boundary—particularly HTTP parsing, scheduling, TLS/cryptography, filesystem confinement and build-time execution—record:

| Decision | Evidence to retain |
|---|---|
| Need and exposure | Why it is needed, public API used, untrusted input processed and enabled features |
| Maintenance and security response | Upstream ownership/activity, supported releases, security policy, relevant advisories and response history |
| Assurance | Relevant published audits, testing/fuzzing and documented safety boundaries where available; absence of an audit is recorded, not disguised |
| Supply chain | Exact source/version/checksum, license, transitive/native components, build scripts/procedural macros and provenance |
| Ongoing ownership | Where updates/advisories are monitored, tests required for upgrades and the response if maintenance stops |

This is a risk-based dependency review, not a promise to independently prove every upstream unsafe block sound. Popularity or a past audit alone does not establish acceptance. Review dependency changes before merging; use targeted source inspection when evidence is missing or a component crosses a sensitive boundary. Inspect unexpected build scripts, procedural macros, native build inputs or new sources before executing them. Avoid unnecessary direct dependencies, broad default features, untracked forks and build-time downloads.

Include normal, transitive, build and development dependencies in the inventory and advisory checks. Review changes to the resolved graph/features on upgrades rather than repeating an exhaustive audit of unchanged source. A patch update on an established source is not the same decision as adding a new cryptographic backend or proc macro. Revisit the original decision when maintenance, ownership, advisories, native code or the exposed API changes materially.

### Required enforcement and release gate

1. Enforce the compiler's [`unsafe_code` lint](https://doc.rust-lang.org/rustc/lints/listing/allowed-by-default.html#unsafe-code) at forbid level for every Zubio-owned crate/target, including build/test/fuzz roots. Verify that an inert negative fixture introducing project-owned unsafe code fails. Do not apply this ban to upstream dependency crates or misrepresent it as transitive enforcement.
2. Pin the toolchain and commit `Cargo.lock`; record supported features/targets and review dependency graph diffs. Pin non-registry sources to exact revisions and avoid them unless justified. See Cargo's [dependency-resolution documentation](https://doc.rust-lang.org/cargo/reference/resolver.html).
3. Use [RustSec/cargo-audit](https://rustsec.org/) for known advisories and [cargo-deny](https://embarkstudios.github.io/cargo-deny/) for configured advisory, source, license and dependency restrictions. Review maintenance warnings and affected versions/features. A clean scan is evidence about known findings, not proof that code is vulnerability-free.
4. Block release for an applicable unresolved security vulnerability or a missing decision at a significant dependency boundary. Document advisory non-applicability against the exact version/configuration and revisit it on relevant changes; do not suppress findings without a reason. Check advisories in CI and periodically against the deployed lockfile, not only when application code changes.
5. Bind the dependency inventory, review decisions, advisory database revision/time, test results and source/toolchain hashes to the release artifact. Fetch and verify sources separately, then build offline from the recorded source set. Keep build permissions and secrets limited; run tests/fuzzing with appropriate isolation.

**Exit rule:** Unsafe Rust in Zubio-owned code, an applicable unresolved vulnerability, an unreviewed significant trust boundary, or failure of a required security/behavioral test blocks release. Encapsulated unsafe implementation inside a reviewed dependency does not. Fix, update or replace a problematic dependency based on the actual defect and maintenance cost; do not undertake a general unsafe-free rewrite programme.

The initial FastCGI client remains a bounded reuse-or-implement decision because it is an application integration surface in the original specification. Any project-owned implementation must be safe Rust and pass its dedicated protocol/FPM tests. Cryptography, TLS, HTTP parsing, HTTP/2 and the async runtime remain established-library responsibilities.

### Trust boundaries and coding rules

Treat clients, application upstreams, FPM responses and imported configuration text as untrusted inputs. Native configuration, document-root deployment and the local control channel are privileged inputs, but still require validation. Loopback/private addressing does not make an upstream's bytes safe. Document the assets at risk: TLS keys, application credentials, private files, request integrity and service availability.

Use checked length/offset arithmetic, validated indexing, explicit parser states and recoverable errors for external input. No unchecked assumptions, `unwrap`/`expect` on untrusted values, or attacker-triggerable panic as normal error handling. Enable release overflow checks and cap algorithmic work as well as bytes. No shell commands or process execution derived from request data. Avoid shared mutable state and hold no global lock across network/file I/O. Review safe code for authorization, timing, resource and secret-handling errors; the absence of unsafe blocks is only one part of the security argument.

## 3. Architecture and behavioral contracts

### Component boundaries

```text
Native TOML --------------------------------------> validated runtime configuration
                                                        |
Apache / nginx -> source-aware AST -> behavioral IR -----+
                              |                         |
                              +-> findings + provenance |
                                                        v
Listeners -> TLS / HTTP -> admission + authority/path validation
                        -> site policy -> route -> static | proxy | FastCGI
                                                        |
                          bounded streams, cancellation, logs, counters
```

Keep a single application crate initially, with modules for configuration, protocol/transport, policy/routing, handlers, TLS, migration and operations. Split a component into a separate crate only when it needs an independently testable boundary. Avoid public plugin interfaces and generic middleware machinery.

Use Tokio for bounded asynchronous I/O and Rustls for TLS. The verified server integration uses Actix HTTP/1 codec and h2 directly; see [ADR_HTTP_PROTOCOLS.md](ADR_HTTP_PROTOCOLS.md) for the framing/informational-response reasons. Hyper remains an upstream-client candidate, subject to the same review. Keep scheduler and protocol internals behind their safe public APIs. Application code owns admission, timeouts, cancellation and resource accounting. Do not introduce a custom scheduler, raw-waker tricks, custom allocators, lock-free structures or a process/thread per request. Verify wake-up, cancellation and overload behavior through integration tests.

The migration IR represents source behavior and provenance; it is not an Apache runtime inside Zubio. Native configuration is compiled into a smaller executable route table. An IR rule may be discovered and reported even when it cannot be compiled safely.

### Authority, routing and path rules

- Normalize configured ASCII hostnames consistently, require explicit names, and reject duplicate/conflicting ownership. Internationalized names must be supplied as validated ASCII A-labels in this release.
- Parse authority rather than splitting naively on `:`. Handle IPv6 and ports, missing/duplicate Host, and HTTP/2 authority/Host inconsistencies. Reject malformed requests before dispatch. Support origin-form requests and an explicit `OPTIONS *` policy; reject forward-proxy request forms.
- Unknown valid HTTP hosts receive a fixed 404 without site content or a hostname-based redirect. Unknown/missing TLS SNI fails the handshake. A request for a different configured site than the handshake selected receives 421; aliases within that same site are allowed. Check per HTTP/2 stream. This deliberately limits cross-site connection coalescing.
- Redirects use the configured public origin, never an untrusted authority. Preserve query bytes deliberately and escape path data correctly. Explicit redirects choose their status; directory-slash redirects use a documented method-preserving policy.
- Store the raw target, validated route path, and filesystem-relative path as distinct types. Validate percent escapes, control/NUL bytes and separators before policy evaluation. Decode at one documented boundary; never repeatedly decode until a path “looks normal.” Normalize dot segments and reject attempts above root.
- Preserve repeated slashes by default. Reject encoded separators/backslashes for filesystem handlers. A proxy profile may preserve encoded path bytes only when its routing/access rules and upstream interpretation have been verified together. Never silently change a backend's path semantics to make a request pass a local deny rule.
- Site-wide protected-path guards apply before route selection. Routes then match exact paths first, followed by the longest segment-boundary prefix; ties/ambiguous duplicates are configuration errors. `/app` must not accidentally match `/apple`. An explicit `/` route provides the site default; no matching route returns 404.
- The result selects exactly one terminal handler. No error, missing script, denied path or failed upstream may fall through to another handler. Simple internal rewrites, if inventory requires them, have a fixed maximum hop count, retain the original target, and reapply guards after every transformation.

These are native semantics. The importer must prove equivalence against source ordering and inheritance or block the conversion; it must not sort source rules into this order and assume the result is equivalent.

### HTTP and stream safety

- Strictly validate request and response framing at each hop. Reject conflicting lengths, unsupported transfer codings, malformed chunks and length mismatches. Reject HTTP/1 requests carrying both Transfer-Encoding and Content-Length. Verify what the selected protocol layer exposes before application code; a parser that silently erases evidence without an acceptable rejection policy cannot pass the framing tests. Resolve any mismatch through supported configuration, an upstream fix or another reviewed implementation; do not add an ad hoc second HTTP parser.
- Cover HTTP/2 pseudo-header validation, forbidden connection headers, decompressed header limits, flow-control windows, active streams and reset/control-frame work budgets. HTTP/2 multiplexing must not bypass per-client or global admission limits.
- Rebuild outgoing framing from the body actually sent. Preserve headers that cannot be comma-joined, especially multiple Set-Cookie values. Implement HEAD and bodyless-status semantics consistently for every handler.
- Handle `Expect: 100-continue` after authority, route, admission and known-size validation. Reject unsupported expectations with 417. Bound informational responses and trailers; do not forward unchecked trailer fields or framing overrides.
- Remove hop-by-hop headers **and every field named by Connection**, in both directions. Construct trusted forwarding metadata after sanitizing client headers; test `Connection: X-Forwarded-For` explicitly.
- Do not retry requests automatically, including after an ambiguous disconnect. Disable upstream-client implicit replay/retry paths and verify backend request counts under stale-pool and cancellation faults. This avoids duplicating application mutations and replaying an unbuffered body.
- A timeout or backend failure before final headers can become 502/504. Once final headers/body bytes have been committed, terminate/reset the stream and log a partial response. Never append an HTML error page to an application download or SSE stream.
- On early rejection, close HTTP/1 connections with unread bodies unless a bounded, fully validated drain succeeds. Reset the relevant HTTP/2 stream. Cancellation must release permits, close unusable upstreams, and remove temporary files.

### Static and PHP file boundaries

- Open only regular files under an approved root; reject devices, sockets, FIFOs and directory bodies. Disable listings. Reject dotfiles, source/configuration files, credentials, backup artifacts and explicitly protected paths by default. Any necessary `/.well-known` exception must name the allowed subtree/files.
- Prove confinement at file-open time, including symlink replacement races. Canonicalizing a pathname and later opening it is not an adequate proof. Default to rejecting symlinks; inventory any deployment using symlinked releases. Use a reviewed filesystem library's safe API for anchored/constrained opens and verify its guarantees on the target kernel; encapsulated OS bindings in the dependency are permitted. Evaluate explicit OS filesystem isolation if needed; otherwise block native file serving. Do not add a Zubio-owned unsafe syscall wrapper.
- Derive size, timestamps, MIME decisions and validators for the selected/opened representation. Use weak metadata-based ETags initially, without claiming byte identity; weak ETags cannot satisfy strong If-Match/If-Range comparison. Include date-based If-Range behavior. Require atomic replacement of served assets rather than in-place mutation and test truncation/change during a transfer.
- Check conditional requests in protocol order, then evaluate a supported single range. Support bounded, open-ended and suffix forms; valid unsatisfiable ranges return 416 with the correct total length. Ignore malformed or multiple ranges by serving the full representation; do not allocate multipart state. HEAD returns metadata without a body and ignores Range.
- PHP files are never ordinary static assets. Only configured entry points can execute; nonexistent/forbidden scripts fail closed. PATH_INFO must be explicitly enabled and split from a known script mapping, not guessed by walking progressively shorter user paths. Keep script filenames, URL paths and query strings separate.

### Proxy and FastCGI boundaries

- Upstreams are configured typed endpoints, never request-supplied URLs or socket paths. For TCP validate permitted addresses at resolution and connection time; for Unix transport validate the configured path and access policy. Host preservation versus a fixed upstream Host is explicit per route and independent of transport.
- At public ingress discard incoming Forwarded/X-Forwarded-* and other identity fields trusted by the configured backend, such as X-Real-IP; rebuild the required fields from the socket, validated public authority and TLS state. A trusted-proxy profile must define exact source CIDRs and header-chain parsing; keep it disabled until the inventory requires it. Do not use client-provided addresses as concurrency identities.
- Stream proxy request and response bodies with bounded queues and downstream backpressure. Use separate connect, first-header, read/write-progress and idle timers; do not impose an ordinary short total-response timeout on SSE or WebSockets.
- Forward Authorization, cookies, methods and application responses under explicit policy. Preserve public redirects/cookies when already correct. Translate upstream Location/cookie scope only through configured, verified mappings; never rewrite arbitrary strings throughout responses.
- Permit only explicitly configured WebSocket upgrades. Validate a matching 101 before tunnelling and enforce duplex backpressure, idle/shutdown limits and disconnect cleanup. Ordinary HTTP/2 service remains required; extended CONNECT is deferred.
- For FastCGI use one active request per connection initially, without multiplexing or idle connection reuse. Bound concurrent FPM connections to the audited pool capacity. Handle partial reads/writes, request IDs, protocol versions, record lengths, padding, PARAMS termination, STDIN termination, STDOUT/STDERR and END_REQUEST statuses.
- Send approved CGI parameters, including SCRIPT_FILENAME, SCRIPT_NAME, QUERY_STRING, REQUEST_URI, REQUEST_METHOD, SERVER_PROTOCOL, HTTPS, public host/port and REMOTE_ADDR. Set CONTENT_TYPE/CONTENT_LENGTH deliberately. Never turn the client `Proxy` header into HTTP_PROXY; reject ambiguous header-to-environment name collisions. Authorization forwarding to PHP is explicit and testable.
- Stream known-length uploads to FPM while counting actual bytes. Spool unknown-length uploads to controlled private temporary storage first to establish CONTENT_LENGTH. Limit per-upload size, aggregate disk use, spool concurrency and lifetime; use restrictive permissions, cancellation cleanup and startup recovery. No full-body memory buffering.
- Drain FPM output concurrently with upload input to avoid a duplex deadlock. Parse bounded CGI headers across record boundaries. Treat FastCGI records as framing; do not trust a script's Transfer-Encoding or unchecked Content-Length. Validate or remove application length metadata according to a documented HEAD/bodyless-response policy and let the HTTP layer frame transmitted bytes. Bound/redact stderr, and do not treat an empty STDOUT record alone as successful completion.

### First-class HTTP Unix upstreams and CoreX

**Contract:** Unix domain sockets provide the same HTTP reverse-proxy functionality as TCP: persistent connections when the backend permits them, bounded connection pooling, duplex streaming, SSE, WebSocket upgrades, backpressure, timeouts, connection limits, header policies and failure handling. Use a transport adapter below the shared HTTP proxy, not a separate feature-limited Unix handler. Keep the TCP path available for comparison and explicit operator configuration; never silently switch transports on failure.

The MVP supports Linux pathname Unix domain **stream** sockets carrying HTTP/1.1. Do not confuse socket transport with HTTP/2, FastCGI, abstract namespaces or a public Unix HTTP listener; those are separate protocol/scope decisions.

- **Configuration:** Represent the transport kind and either a TCP address or absolute socket path as mutually exclusive fields. Keep HTTP scheme/authority, Host policy and request-path rewriting separate. Reject empty/NUL/overlong paths using the supported OS/API limits. `/run/corex/corex.sock` is illustrative until inventoried. A socket path must never be substituted into a synthetic public hostname or forwarded request URI.
- **Ownership/security:** CoreX owns its listener and runtime directory. Verify service-user/group access, parent-directory trust and socket visibility under systemd isolation. Diagnose an absent socket without pretending the application is healthy. Zubio must not create, bind, unlink, chmod/chown or replace an upstream socket. Preflight metadata is diagnostic, not a race-free identity guarantee; protect the runtime directory from replacement by untrusted users. Continue using the socket/TLS-derived client identity and sanitized forwarding policy, regardless of the upstream transport.
- **Pool identity:** Include transport kind, endpoint, upstream/site HTTP authority and compatible security policy, plus configuration generation. Use a separate client/pool namespace per configured logical upstream where the library's default URI key is insufficient. Never share solely because two routes use the same socket filename or synthetic HTTP URI. Bound active and idle connections separately, as well as waiting requests, idle time, total connection age and requests per connection. Account for all pools in global limits; evict idle entries in bounded work batches.
- **Eligibility:** For HTTP/1.1 allow one in-flight request per upstream connection initially. Return a connection to the pool only after the upload has completed, the response has been fully consumed/validated and the peer permits persistence. Discard errored, timed-out, half-closed, malformed, unread or unexpectedly readable idle connections using supported library APIs. SSE holds its active permit until completion; an upgraded WebSocket is exclusive and never returns to the HTTP pool. Support an explicit reuse-disabled policy for applications with connection-bound state.
- **Connection/lifecycle:** Handle immediate connection success and asynchronous completion through reviewed safe APIs. Distinguish missing path, wrong file type, permission denial, connection refusal, backlog/resource exhaustion and timeout in bounded diagnostics/counters. A saturated Unix listen queue must not produce a busy loop or unbounded reconnect attempts. Apply the existing 502/503/504 admission/connect/timeout policy and no-request-replay rule to both transports.
- **Restart/reload:** Test unlink/rebind or replacement at the same pathname and sockets that close while idle or mid-request. Drop failed connections and open new ones for subsequent requests; do not replay a failed request automatically. Existing connections may still reach an older backend after its pathname is replaced: bound their lifetime and provide pool retirement on reload, with active streams drained to the configured deadline. Never claim that a matching pathname proves a pooled connection reaches the current process.
- **Observability:** Label the configured upstream and transport; record connects, reused connections, active/idle/waiting counts, evictions, wait/connect/header timings and failure categories. Avoid high-cardinality request-derived labels or sensitive filesystem paths in public errors.

**CoreX inventory:** The user reports HTTP-over-Unix-socket support and a current TCP deployment path. Establish the deployed version/build, actual endpoints, HTTP persistence, server idle/request limits, relevant streaming/upgrade routes, ownership and restart procedure. No CoreX source or runtime has been inspected for this plan. Do not assume it accepts multiple requests per connection. Validate sequential reuse with backend connection counters or equivalent instrumentation; verify correct behavior when it sends Connection: close. Original test backends must exercise the full TCP/Unix parity matrix even when CoreX does not expose every optional application interaction.

**Acceptance:** The same parameterized HTTP proxy suite passes over TCP and Unix transports, including reused and fresh connections, pool isolation, body/header policy, SSE, WebSockets, slow upload/download, cancellation, saturation, permission failure and restart recovery. Real CoreX passes its applicable functional/socket/restart cases, and its persistence result is recorded explicitly. If it does not support reuse, correct connection closing is required; that does not remove Zubio's pooling requirement or permit invented reuse/performance claims.

### Resource and lifecycle contracts

Before implementation, define named limits with units, defaults, allowed ranges and ownership. No queue or timeout may be described only as “sane.” Production values come from the inventory and staging measurements.

Validate relationships between limits, not only each scalar: for example, an idle-pool cap must not exceed its total connection cap, and header/parser scratch space must fit its per-request buffer allowance. Reject contradictory configurations with located errors before launch/reload; global permits still enforce limits across otherwise valid per-site pools.

| Budget | Must be bounded and observable | Failure behavior |
|---|---|---|
| Connections | Global accepted sockets, per-peer connections, TLS handshakes, idle keep-alives | Reject/close promptly when admission is exhausted |
| Requests | Global active requests, per-peer activity, HTTP/2 streams and control work | 503 at capacity where a response is possible; bounded protocol rejection otherwise |
| Headers | Target length, field count, total/decompressed bytes, backend/CGI header bytes | 414/431/400 for client input; 502 for backend input as appropriate |
| Bodies | Per-route body bytes, observed chunked bytes, discard budget | 413 before reading when possible; terminate safely on streaming overflow |
| Memory | Per-direction stream buffers, TLS/protocol buffers, total buffered bytes, pending tasks | Backpressure or admission failure; no unbounded allocation from lengths |
| Backend | TCP/Unix active and idle pool sizes, connection age/request count, FPM connections, wait slots and wait duration | Fail with 503/502/504 according to admission/connect/timeout stage |
| Storage | Temporary bytes/files, open files and pending filesystem work | Reject safely; never spill into document roots or consume unbounded disk |
| Time/work | Handshake/header deadlines; body progress/minimum-rate policy; write stalls; parser/rewrite work | Cancel the affected request/stream and release all resources |
| Shutdown/reload | Drain deadline, upgraded sessions, retained config generations | Stop admission; finish within the deadline; explicitly terminate remaining work |
| Logs | Event size, stderr size, queue capacity and retention | Record drop counters; logging congestion cannot exhaust request resources |

Progress budgets must distinguish a slow peer from an intentionally backpressured reader/writer. A byte occasionally arriving must not renew header parsing forever. Per-IP maps also need capacity and eviction policies.

Configuration and certificates are immutable generations. Build/validate a complete candidate, open required resources, verify key/certificate matches and configured names, then publish it atomically. Failure retains the old generation. Existing TLS sessions/requests keep the state they require; new handshakes/requests use the new state under documented keep-alive semantics. Bound retained generations and drain old long-lived streams. Use standard-library synchronization or a reviewed dependency's safe API; avoid custom synchronization internals.

Listener changes and executable upgrades require a validated restart. Do not promise zero downtime or socket activation in this release. Use the runtime's reviewed signal support for graceful stop/reload, with a restricted local control mechanism for status/config-path requests where needed; no public control listener. External certificate renewal invokes the documented reload mechanism. `check` and reload share the same validation path.

## 4. Migration contract

Migration begins during foundations, not after the server is “finished.” Discovery coverage can be broad while conversion stays deliberately narrow.

### Discovery and provenance

Both parsers must handle comments, quoted tokens, source spans, nested contexts, includes and malformed input with bounded file/byte/depth/work limits. Record the original include order, source file hashes and include stack. Detect cycles, unreadable files, missing mandatory includes, unknown variables and indeterminate conditionals. Resolve relative paths according to the source server's rules, not the importer's current directory.

For Apache inspect virtual hosts, global/per-directory/per-location inheritance, module/define conditions, aliases, redirects, proxy/FastCGI handlers, TLS, headers, access restrictions, rewrites and effective AllowOverride/AccessFileName policies. Discover relevant `.htaccess` files under bounded roots, including parent-context dependencies; inability to establish effective restrictions is blocking. Never interpret `.htaccess` at request time.

For nginx inspect http/server/location/upstream contexts, exact/prefix/regex location selection, inheritance, root versus alias, proxy/FastCGI mappings, try_files/rewrites, headers, TLS and access rules. Parsing a directive does not mean its behavior can be translated.

Default to parsing supplied files and explicit environment/module inventories. Treat administrator-supplied `apachectl -S/-M` and `nginx -T` output as supplemental evidence. Do not execute those commands, load source-server modules or execute configuration expressions merely because discovery is requested. Redact sensitive values; preserve necessary source references without copying credentials into reports.

### Initial conversion subset

| Source intent | Initial translation | Block when |
|---|---|---|
| Server names/listeners | Explicit site names and listener assignments | Defaults, wildcard/address precedence or overlapping names cannot be resolved |
| DocumentRoot / simple root | Static route and index list | Alias/inheritance/symlink behavior or file access cannot be preserved |
| Literal redirects | Exact or prefix redirect with explicit query/status policy | Regex substitution, escaping or inherited precedence changes behavior |
| Fixed ProxyPass / proxy_pass | Typed TCP or pathname-Unix upstream plus explicit path/Host/forwarding policy | Socket/authority syntax, exclusions, trailing-slash URI replacement, variables, regex locations or rewrites are unresolved |
| Existing certificate references | References to the same certificate/key paths | Files are inaccessible, names/pairs fail validation, or certificate lifecycle is unknown |
| Explicit PHP entry point | Approved script mapping and FPM endpoint | mod_php assumptions, script discovery, PATH_INFO or required parameters are unresolved |
| Simple deny / CIDR restriction | Native pre-handler guard after equivalence tests | Merged auth expressions or another auth mechanism changes effective access |
| Literal response headers/cache policy | Equivalent scoped configuration | Dynamic/header inheritance semantics, duplicates or conditionals are unresolved |
| All other directives | Located finding, including documented operational no-ops | Any unrepresented behavior could affect the selected site's equivalence or safety |

Apache first-match proxy ordering and nginx location precedence are not interchangeable with native longest-prefix routing. RewriteEngine/RewriteRule, try_files, auth modules, Alias, AddHandler/SetHandler interactions and server-specific defaults require explicit interpretation; they must never be dropped because an adjacent directive is supported.

### Reports and generated output

Each source directive/context receives a disposition, including inherited rules. Reports also describe the resulting **effective site behavior**, so counting supported tokens cannot hide an unknown access policy.

- **Supported:** known equivalent, or an explicitly explained operational/no-op disposition, with source span and mapping evidence.
- **Review required:** uncertainty needing concrete evidence or a manual decision. It blocks that site's deployment until resolved; it is not a warning that `run` ignores.
- **Unsupported/blocking:** no safe equivalent or incomplete discovery. It blocks native generation for the affected scope. An unknown global rule affects every site that might inherit it.

Emit human-readable and versioned JSON reports with finding IDs, severity, site/scope, source/include chain, reason, affected behavior, suggested resolution, and mapping to generated config. Output must be deterministic for identical inputs.

Require an explicit output directory before writing. Do not overwrite existing files by default. Generate runnable configuration only for resolved sites or explicitly requested, fully specified whole-site fallbacks. Keep blocked site proposals outside the runnable file, with machine-readable unresolved state. `check` must reject attempts to activate unresolved generated sites. Never add a blanket `--ignore-unsupported` escape hatch.

A fallback requires an operator-supplied private Apache endpoint, validated Host/HTTPS forwarding policy and loop detection. It replaces the site's complete native routing plan, rather than forwarding only unexpected 404s. It does not relabel unsupported source rules as translated.

### CLI to implement

These are target interfaces. Current implemented flags and limits are recorded in
[CONFIGURATION.md](CONFIGURATION.md), [MIGRATION.md](MIGRATION.md) and
[VERIFICATION.md](VERIFICATION.md); the progress ledger distinguishes implementation
checkpoints from completed qualification gates. Unsupported planned commands fail
instead of being treated as successful no-ops.

| Command | Contract |
|---|---|
| `zubio check --config PATH` | Parse/compile/preflight; report located errors; never bind public listeners or change services |
| `zubio run --config PATH` | Start only a complete validated configuration; support graceful stop |
| `zubio reload --config PATH` | Request atomic reload through the restricted local control channel; report accepted/rejected generation |
| `zubio doctor --config PATH` | Local permission, certificate-expiry, endpoint and budget diagnostics; redact secrets |
| `zubio migrate apache --source PATH --inspect` | Read-only discovery and compatibility report; nginx variant has the same contract |
| `zubio migrate apache --source PATH --dry-run --output DIR` | Explicitly write candidate config, provenance and reports without activating them; nginx equivalent required |
| `zubio migrate apache --source PATH --report PATH` | Explicitly save a redacted JSON report; no source mutation |
| `zubio verify --baseline URL --candidate URL --cases PATH` | Compare an explicit test manifest, including public Host/SNI, with structured differences |

Use consistent exit codes: 0 successful/checks passed; 1 configuration or compatibility/verification failure; 2 invocation error; 3 operational/I/O failure. Include structured issue codes rather than asking automation to parse prose. A readable inspect report containing blockers exits 1.

Verification defaults to an explicitly supplied read-only request corpus. Mutating PHP/WebDAV requests require a disposable fixture environment and an explicit mutating-test mode. Never replay authenticated writes against production by default. Compare status, selected headers, redirect targets, cookies, content type, body bytes/hash for deterministic content, validators, access denials and streaming milestones. Dynamic differences need documented expectations, not a blanket body-ignore option. WebSockets and long-lived streams need dedicated clients. A passing comparison reduces risk; it does not prove complete equivalence.

## 5. Implementation milestones

Work in the order below. M0 establishes dependency decisions and environment evidence. Offline contracts and fixtures can progress while live inventory is unavailable, but production-dependent gates cannot be marked complete using invented values. This document authorizes no live-server changes.

### M0 — Establish dependency decisions, inventory and baseline

**Goal:** Choose a maintainable implementation stack and establish what `fidelity` actually needs.

- [ ] Write the ownership/dependency safety policy and select CI checks for the local unsafe ban, advisories, source/license rules and graph changes. Define the security-update response and periodic deployed-lockfile checks.
- [ ] Review the Tokio/Hyper/Rustls stack, cryptographic provider, configuration/logging crates, filesystem confinement and test tooling. Record selected versions/features, significant transitive/native boundaries, maintenance/security evidence and unresolved integration risks. Prefer supported upstream releases over forks.
- [ ] Resolve unclear API requirements with small integration spikes, especially framing rejection, TLS/provider setup and confined file opens. Record what M2 must demonstrate. Do not require a new runtime or an unsafe-free dependency graph before starting application development.
- [ ] Review Apache, HAProxy and nginx at the locations in section 9; record the invariant/test adopted and why. Keep all implementation and fixtures independent. Use their behavior as evidence, not as permission to add unrelated features or copy defaults.
- [ ] Create an inventory template and collect a protected, read-only configuration snapshot: sites/aliases/listeners, includes/modules/defines, restrictions, rewrites, `.htaccess`, certificate paths/renewal, app endpoints and PHP-FPM availability/version/pools. Record Nextcloud's version and public path, trusted proxies and upload requirements.
- [ ] Inventory CoreX's TCP/Unix endpoints, persistence and connection-state assumptions, service permissions and restart lifecycle. Prepare the three-way transport benchmark and counters needed to distinguish connection setup from reuse.
- [ ] Record CPU/RAM/kernel, service permissions, available file descriptors/disk, connection/request peaks, latency percentiles, throughput and RSS under representative workloads. Select a low-risk static site and explicit regression requests.
- [ ] For the later performance/capacity phase, record expected load, permitted error rate, p95/p99 latency and measured RSS/file-descriptor/spool targets. Keep finite resource limits, recovery/drain deadlines and rollback observation windows in deployment preparation. Choosing performance targets does not block functional UAT or a controlled test deployment. No invented performance-superiority target.

**Deliverables:** `docs/SAFETY_POLICY.md`, `docs/DEPENDENCY_REVIEW.md`, `docs/INVENTORY.md`, `docs/BASELINE.md`, integration-risk notes and selected dependency versions/features. Keep private snapshots, keys and credentials outside git.

Current real-site evidence and historical conversion research are in
[SITE_CANDIDATES.md](SITE_CANDIDATES.md): a verified four-asset static Apache
baseline/blocked native export, a current public Nextcloud status and declared
FPM socket association, plus a selected Next.js process/asset association and
passing read-only runtime comparison. An earlier Next.js candidate retains its
build-origin issue; see [NEXTJS_STAGING.md](NEXTJS_STAGING.md) and
[NEXTJS_READONLY.md](NEXTJS_READONLY.md). Custom-PHP selection and full
application/source/deployment qualification remain open.
No fixture result substitutes for these application/deployment gates.

Checkpoint 35 reconciles positive parsed-file coverage with the installed Apache
syntax-test dump, finds/captures an omitted configuration and refreshes source-
bound module/deployment evidence. The current snapshot inspects 137 files/2,344
rules/125 VirtualHost occurrences; the selected static proposal remains blocked.
This closes that observed capture gap, not M0 or effective-policy qualification.
See [ADR_APACHE_PARSED_COVERAGE.md](ADR_APACHE_PARSED_COVERAGE.md).

**Done when:** The initial stack and significant trust boundaries have documented decisions, with integration risks assigned to explicit tests; each real site has requirements, unknowns and a native/fallback candidate; finite deployment limits and recovery requirements have recorded values. Performance targets belong to the later capacity phase. Offline M1 work can proceed while environment evidence is pending, but applicable public deployment gates cannot.

### M1 — Build foundations and read-only discovery

**Depends on:** M0's initial dependency decisions; inventory may continue alongside offline work.

**Goal:** Establish one configuration compiler, source-aware migration model and enforceable safety checks.

- [ ] Create the minimal Cargo project with pinned toolchain/lockfile, reviewed dependencies and forbid attributes on every Zubio-owned crate root. Make ownership-lint enforcement, dependency/advisory checks, formatting, linting and relevant tests required CI checks; include an inert local-unsafe negative fixture.
- [ ] Implement typed native TOML, a schema version, source spans, strict unknown-key handling, cross-reference/duplicate validation and finite limits. Define mutually exclusive TCP/Unix HTTP endpoints, separate HTTP authority and pool policy, and socket-path validation. Check endpoint permissions, root readability, TLS pairs, writable runtime directories and unsupported features without exposing secrets.
- [ ] Define the AST/IR/finding formats; implement Apache and nginx tokenization, nesting, includes, provenance and bounded discovery. Preserve unknown directives and unresolved context rather than guessing.
- [ ] Implement `check`, read-only `migrate ... --inspect`, report writing and CLI errors. Add small original fixtures for syntax, includes, inheritance, unknown security rules, permissions and cycles.
- [ ] Write `docs/CONFIGURATION.md`, including exact matching/normalization order, default-deny behavior, all limit units/defaults and all CLI examples.

**Done when:** Valid native config compiles deterministically; invalid or incomplete config cannot run; both source formats produce located reports; source snapshots are byte-for-byte unchanged. CI rejects unsafe Rust in every Zubio-owned target and enforces the dependency policy without rejecting reviewed upstream unsafe internals.

### M2 — Implement the bounded HTTP/TLS core and static serving

**Depends on:** M1 and M0's reviewed transport/protocol/TLS/filesystem choices.

**Goal:** A static site works correctly on an isolated staging listener.

- [ ] Integrate Tokio, the reviewed HTTP codecs (see protocol decision) and the reviewed Rustls/provider combination; demonstrate ALPN with HTTP/1.1 and HTTP/2, then implement vhosts, per-stream authority checks, routing guards, admission, cancellation and bounded I/O.
- [ ] Implement GET/HEAD static files, directory indexes/slash redirects, MIME overrides, UTF-8 only for configured text types, cache policy, weak ETag/Last-Modified, preconditions and single ranges.
- [ ] Enforce confined file opens and secret/source protection. Add encoded traversal, symlink race, special-file, missing-index and protected-path cases before allowing native roots.
- [ ] Implement structured access/error events, request IDs, connection/request/buffer counters, readiness, atomic generations and graceful shutdown. Log metadata by default; exclude bodies, credentials, Authorization, Cookie/Set-Cookie, query values and TLS key material. Escape attacker-controlled log fields and bound event size.
- [ ] Prove that configuration/certificate reload succeeds atomically and failure preserves the working generation; test slow requests and HTTP/2 streams across reload/shutdown.

**Done when:** An inventoried static site passes the HTTP/TLS/file matrix in staging, malformed messages never reach a handler, slow clients cannot exceed configured budgets, and failed reloads leave service usable. The tested build passes project-owned unsafe-code enforcement and dependency/advisory checks.

### M3 — Implement reverse proxying and Apache fallback

**Depends on:** M2.

**Goal:** A Next.js app, CoreX over Unix sockets and a whole-site Apache fallback preserve application behavior, with equal TCP/Unix proxy capabilities.

- [ ] Implement TCP and Unix transport adapters below one HTTP proxy, with configured dialing, bounded active/idle connection pools/waiting, compatible pool keys, idle/age/request-count eviction, duplex body streaming, Host/path policies, header sanitization, forwarding metadata and timeout/error mapping.
- [ ] Parameterize the proxy suite over both transports. Add SSE/Next.js incremental-response tests that observe multiple chunks before completion; add HTTP/1.1 WebSocket handshake/tunnel and cancellation tests. Verify connection reuse through backend counters, not just response success.
- [ ] Verify repeated cookies, redirects, request methods/bodies, header/body errors, early backend responses, client disconnects and no automatic retries. Fault-inject before and after response commitment.
- [ ] Validate CoreX over its actual Unix endpoint; record persistence/reuse and connection-state behavior. Test socket permissions/missing path/backlog pressure, stale pooled sockets, backend restart/rebind, pool separation and reload retirement. Run the three-way comparison below; record results without requiring Unix to beat TCP.
- [ ] Define the Nextcloud fallback profile from the actual deployment: private Apache endpoint, Host, public HTTPS metadata, trusted proxy configuration, body/progress limits and loop prevention. Keep Apache's Nextcloud application configuration intact.
- [ ] Exercise Nextcloud through the proxy in staging: login/logout, file operations, discovery, representative DAV methods, large/resumable uploads and sync-client behavior. Mutating tests use disposable data.

**Done when:** TCP and Unix transports pass the same proxy/pooling/streaming/upgrade suite; CoreX passes its applicable Unix/restart cases with persistence behavior recorded and the three-way comparison captured; the selected app and Nextcloud fallback pass their suites; spoofed metadata and dead/slow backends cannot bypass identity or resource controls.

Current partial evidence: checkpoints 28–30 pass an isolated Nextcloud 34.0.2 /
PHP-FPM 8.3.36 corpus on fidelity, now 268 HTTP/1.1 and HTTP/2 cases including authenticated
DAV writes, exact binary transfers, discovery, protected paths, cookie login/
logout/CSRF and a 5 MiB-plus resumable chunk assembly/cancellation sequence. See
[NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md) and its separate case exports.
Actual sync clients, multiplexed application pressure, lifecycle and actual
deployment configuration remain open; this does not complete M3.

Checkpoint 38 adds a real Next.js candidate's source/endpoint/process/service
association and checked public page/asset baseline. Missing corresponding
on-disk assets prevent serving-build qualification. The ordered identity,
disposable workflow and comparison gates are in
[NEXTJS_STAGING.md](NEXTJS_STAGING.md); no selected-app staging pass is claimed.

Checkpoint 39 selects another inventoried Next.js application with matching
filesystem/public assets. Fifty read-only Apache/Zubio comparisons pass across
HTTP/1.1/2, with direct-origin references, cache/range/HEAD/RSC checks, measured
pool reuse and complete owned-fixture cleanup. The application's invalid-range
500 is recorded separately from proxy transparency. Its actual source proposal
retains 224 findings and emits no native configuration. Wider workflows,
incremental timing, converted staging and accepted lifecycle/resource budgets
remain open; see [NEXTJS_READONLY.md](NEXTJS_READONLY.md).

Checkpoint 40 qualifies the optional HTTP/HTTPS Listen label through real
Apache/native TLS comparisons, preserving separate effective TLS and unique
binding checks. Implicit TLS remains blocked rather than downgraded. The same
real-site contracts retain 213 static and 223 Next.js findings; neither emits
a native file. The selected app now needs inherited filesystem applicability
and actual proxy defaults/Host/reuse/reverse mapping qualified before generated
staging. See [ADR_CONVERSION.md](ADR_CONVERSION.md#apache-listen-protocol-labels).

Checkpoint 41 adds native validated request authority over TCP/Unix without
delegating secret-path policy, and qualifies Apache's narrow reverse-proxy/Host/
worker-reuse defaults. All 200 Rust and 41 Python tests pass. The new optimized
binary repeats the 50 paired read-only Next.js comparisons with exact source
guards and complete cleanup; the upstream range error remains explicit.
The unchanged real-site contracts retain 213 static and 221 Next.js findings,
including inherited filesystem applicability and reverse-map policy. No native
file is emitted. See [NEXTJS_READONLY.md](NEXTJS_READONLY.md#validated-authority-repeat-checkpoint-41).

Checkpoint 42 records per-site filesystem inactivity for narrowly qualified
Apache full-root proxies, preserving all source occurrences and other sites'
policy. Real TCP/Unix comparisons prove directory/override bypass and active URL
access controls; source-only probes prove MIME/charset can still decorate proxy
responses. All 203 Rust and 41 Python tests pass. Source replay records 27
inactive occurrences for selected Next.js and retains 218 findings; active
server representation and other unknown policy still block export. No new target
request/change or native real-site file. See
[ADR_PROXY_FILESYSTEM_APPLICABILITY.md](ADR_PROXY_FILESYSTEM_APPLICABILITY.md).

### M4 — Implement PHP-FPM safely

**Depends on:** M2; M3's shared stream/admission behavior where reused.

**Goal:** The custom PHP site's actual entry points work through FPM without script disclosure or unbounded uploads.

- [ ] Review an existing FastCGI client for maintenance and required behavior; if unsuitable, implement a small safe protocol state machine with checked lengths and explicit legal transitions. Cover both Unix socket and private TCP transport and record the reuse-or-implement decision.
- [ ] Implement explicit script mappings/optional PATH_INFO and the documented parameter policy. Confirm FPM exists; a site currently using mod_php requires separately provisioned/tested FPM before migration.
- [ ] Implement known-length streaming, bounded unknown-length spooling, private temp files, concurrent response draining, header limits, stderr handling, END_REQUEST validation and cancellation cleanup.
- [ ] Build an original fake FPM responder for malformed/fragmented records and parameter assertions. Also run real PHP-FPM tests for forms, cookies/sessions, uploads, redirects, missing scripts, backend failure and script-source denial.

**Done when:** The custom PHP site passes a representative disposable test corpus against real FPM, including its required upload sizes; a dead FPM backend never causes source delivery; mismatched lengths/IDs/records and spool exhaustion fail safely and release resources.

### M5 — Complete conversion and behavioral verification

**Depends on:** M1 discovery and M2–M4 handler contracts.

**Goal:** Migration is usable for the supported subset of both source servers.

- [ ] Implement the conversion table in section 4 with effective inheritance/ordering checks, deterministic TOML and source-to-output provenance. Implement whole-site fallback only for explicit endpoints.
- [ ] Ensure unresolved contexts, security restrictions, includes and `.htaccess` dependencies block every affected site. Test that adding an unknown security directive changes a previously successful conversion into a failure.
- [ ] Implement candidate/report output with no overwrite or source mutation; generated config must pass `check`. Clearly isolate blocked proposals from runnable output.
- [ ] Implement manifest-based comparison with status/header/body/stream expectations, protected-path cases, TLS SNI/Host controls and safe mutation handling.
- [ ] Create independent Apache and nginx fixtures plus expected behavior, including HTTP Unix upstream syntax, separate Host/path semantics and connection policies. Compare supported cases against source servers in isolated test environments; use the local reference trees as evidence, not a source of copied fixtures/code. Report any source retry policy that cannot be preserved under Zubio's no-replay policy.
- [ ] Run discovery/conversion on the real protected snapshots and close every review finding for each selected native site. Produce an explicit fallback plan for everything else.

**Done when:** Both importers convert their documented supported fixtures, conservatively reject unsupported semantics and produce actionable reports. The static/app/PHP candidates pass comparison and dedicated security checks. Nextcloud remains explicitly classified as Apache fallback.

Checkpoint 32 corrects source-name ownership across disjoint explicit ports and
shares Apache's unique literal Listen matching between native/fallback plans.
Both HTTP/HTTPS selections pass the independent regression suite; the unchanged
real static proposal remains blocked by its unresolved alias/inherited policy.
See [SITE_CANDIDATES.md](SITE_CANDIDATES.md) and [CONVERSION.md](CONVERSION.md).

Checkpoint 33 adds explicit source-bound positive module-symbol observations,
ordered LoadModule proof, preserved source provenance/effective compilation scope
and active MIME-byte binding. The actual evidence resolves 11 conditions; the
rebound real static proposal still has 245 findings and no runnable output.
Source filename aliases, other conditions/module behavior and actual site
qualification remain open; see [ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md).

Checkpoint 34 separates source hostname analysis from emitted literal routing:
Apache canonical name/port hints preserve public origin; restricted unselected
suffix aliases can prove disjointness; known overlaps affect their involved
scopes. Unknown/conditional identity still blocks all selections, and selected
wildcard sites remain blocked. Analysis has a fixed wildcard comparison budget.
See [ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md) for the exact boundary. This does
not clear actual site, application, resource or release gates.

Checkpoint 36 adds explicitly probed filename-alias identity and exact earliest
LoadModule-path binding. Five actual aliases resolve 34 additional guards, and
all 138 captured config paths are now traversed. The old deployment binding is
rejected; the rebound static proposal remains blocked with 215 findings. Schema-1
fingerprints stay unchanged. No module absence or application-policy waiver is
introduced; see [ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md).

Checkpoint 37 resolves literal address/port name cohorts before wildcard/default
address fallback, with bounded unknown-name fences and global unknown-binding
failure. The source-server TCP/Unix corpus verifies three live loopback addresses
on one port in both reference servers. Port-only Apache VirtualHost syntax is
rejected separately from valid port-only Listen. The unchanged real static
proposal retains 214 findings/no runnable file; source IP consolidation, native
DNS wildcard routing, application/release qualification remain open. See
[ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md#literal-address-cohorts).

### M6 — Qualify the release and perform progressive cutover

**Depends on:** M0–M5 release gates and actual deployment authorization when implementation reaches this stage.

**Goal:** Operate the inventoried supported workloads on `fidelity`, with demonstrated recovery.

**Sequence:** functional acceptance → controlled test deployment and rollback →
performance/capacity qualification before widening traffic. The checklist combines
these stages; its later benchmark items do not block functional MVP acceptance.
Reuse existing evidence for unchanged inputs rather than repeatedly qualifying
the same candidate. Security/resource-abuse checks remain required throughout.

- [ ] Build the release offline from the pinned, reviewed source set; record source/lock/toolchain hashes, dependency/advisory reports, project-owned unsafe-code checks, test results and reproducibility comparison. Resolve release-blocking findings before packaging and record who monitors the deployed dependency set.
- [ ] Ship a non-root systemd service, minimal writable runtime/spool directories, controlled certificate access, bounded OS resources and compatible hardening settings. Document any privileged port capability rather than running the service as root.
- [ ] Keep health/control access private. Readiness means validated listeners/runtime are ready; distinguish backend health without making a public endpoint enumerate sites or expose configuration.
- [ ] Rehearse restart, failed config/certificate reload, expired/replaced certificates, disk-full uploads, dead FPM/app/Apache, and complete rollback. Measure the restart interruption instead of promising zero downtime.
- [ ] Cut over one site at a time: low-risk static, selected app, custom PHP, then remaining supported sites. Introduce the Nextcloud proxy only after its fallback suite passes. Record expected listener changes and keep Apache reachable on validated private endpoints.
- [ ] Observe each step for the pre-recorded window and representative traffic; stop progression on unexplained errors, broken auth/redirects/uploads/streams, violated budgets or failed diagnostics. Restore the previous listener/binary/config/certificate arrangement using the rehearsed runbook.
- [ ] After functional acceptance and controlled test deployment, qualify capacity against the recorded Apache baseline under representative traffic. Use recorded workload targets before widening traffic. Large-transfer, slow-client, HTTP/2-abuse and backend-failure correctness/resource checks remain mandatory independently of benchmark targets; investigate unexplained memory/file-descriptor growth.
- [ ] Retain the completed CoreX three-way comparison, including reuse/CPU evidence. Repeat only for changed relevant inputs or a specific unresolved concern in the later performance phase. Include CoreX's Unix path and restart recovery in the deployment/rollback runbook; do not silently fall back to TCP or change CoreX's socket ownership.

**Deliverables:** release artifact and evidence bundle, `config/zubio.example.toml`, systemd unit, `docs/OPERATIONS.md`, `docs/MIGRATION.md`, and `docs/ROLLBACK.md`. Examples use `.test` names and placeholders rather than invented `fidelity` values.

**Done when:** The release checklist below is complete, selected native sites have passed their observation windows, Nextcloud works through Apache fallback, renewal/reload is verified, and rollback has been demonstrated. Apache may remain installed and active for fallback; its removal is not a success criterion.

## 6. Verification required for release

Tests must assert externally observable behavior and resource bounds. Use original fixtures. Apache's implementation is useful evidence but is not the sole oracle; a documented stricter native policy is an intentional difference, and imported sites must flag that difference.

| Area | Required evidence |
|---|---|
| Safe Rust / supply chain | Forbid enforcement on all Zubio-owned targets/generated code, local negative fixture, reviewed graph/features/native/build boundaries, advisory/source/license checks, offline/reproducible build |
| HTTP/1 | Raw-socket malformed framing/chunks/headers/authority, duplicate lengths/Host, TE+CL, early body rejection, pipelining after body errors, 100-continue |
| HTTP/2 / TLS | ALPN, SNI/site isolation, pseudo-headers, flow control, header expansion, stream/reset floods, certificate replacement and mismatch rejection |
| Paths/files | Mixed-case escapes, single/double encoding, dot segments, encoded separators, non-UTF-8 input policy, symlink races, dotfiles/backups/PHP, special files, atomic asset replacement |
| Static representations | GET/HEAD/bodyless behavior, conditional precedence, weak/strong validator comparison, 304/412, ranges/If-Range/416, MIME/cache headers and large files |
| Proxy | The same suite over TCP/Unix: framing/header/identity policy, multiple Set-Cookie, target/query, streaming/upgrades, pool identity/reuse/limits, stale sockets, permissions/backlog, restart/reload, disconnects and no retry; real CoreX cases |
| FastCGI/PHP | Fragmented/oversized records, padding, IDs, CGI headers, HTTP_PROXY prevention, PATH_INFO, END_REQUEST, duplex progress, real FPM uploads/sessions, private spool cleanup |
| Migration | Both syntaxes, source spans, include cycles/order, unresolved environment, inheritance/location ordering, every-rule disposition, blocking auth, deterministic output, no source changes |
| Operations | Atomic reload/rejection, certificate lifecycle, shutdown deadlines, restart interruption, systemd permissions, bounded/redacted logs, rollback |
| Stress | Recorded p50/p95/p99/RSS/FD/spool data, bounded overload, slow readers/writers, mixed workloads and recovery after backend/client failure |

Use property tests for normalization, routing, length arithmetic, range parsing, importer nesting and FastCGI transitions. Fuzz Zubio's parsers/state machines and exercise HTTP/TLS integration boundaries with malformed input; use established upstream conformance/fuzzing evidence as additional assurance. Zubio-owned harness code must forbid unsafe Rust; reviewed third-party fuzz runtimes and instrumentation may contain unsafe/native internals under the same dependency policy. Keep fuzz tooling isolated from production artifacts unless needed at runtime. Record corpus, seeds, versions, duration and findings. No finite fuzz run proves absence of vulnerabilities.

Changes to security boundaries require independent review before public deployment, including code produced with AI. If review is unavailable, the release remains pending. Safe Rust prevents a class of memory errors under its trust assumptions; it does not replace protocol conformance, authorization review or adversarial testing.

### Required three-way CoreX benchmark

Current evidence: repeated [controlled local](COREX_BENCHMARK.md) and
[fidelity](COREX_TARGET_BENCHMARK.md) cohorts record the existing CoreX executable,
exact workloads, warm/fresh behavior and resource/latency/throughput results.
Representative production configuration/workload/capacity budgets and the
representative streaming/restart-load qualification below remain open. A later
[controlled actual-CoreX cohort](MVP_UAT_COREX_STREAM_RESTART.md) records paired
H1/H2 streaming, interrupted-response failure and same-endpoint restart over
TCP/Unix using an owned provider; it does not qualify production demand or
final service permissions.

| Scenario | Comparison it supports |
|---|---|
| Apache → TCP → CoreX | Current production-path baseline |
| Zubio → TCP → CoreX | Server/proxy difference relative to that baseline |
| Zubio → Unix domain socket → CoreX | Transport difference within the same Zubio build |

Hold CoreX build/state, request corpus/payloads, frontend HTTP/TLS, host/header policies, pool/concurrency limits, reuse mode, timeouts and machine conditions constant where applicable. Record unavoidable differences instead of attributing them to transport. Use read-only or disposable app data, repeated trials and warm-up; record versions, build flags, kernel/hardware, load-generator headroom, run duration and variability. Separate new-connection runs from steady-state runs with reused connections and verify the actual reuse rate. If CoreX cannot expose both endpoints concurrently, use sequential runs with equivalent fixtures/configuration and record that limitation.

Report completed throughput **and errors**, p50/p95/p99 latency, proxy and CoreX user/system CPU, RSS, file descriptors, active/idle connections, upstream accepts/connects, requests per connection, reuse rate and queue waits. Use representative small responses, uploads/downloads and sustained concurrency; measure streaming delivery and backend restart recovery separately from ordinary request latency. The Zubio TCP-versus-Unix pair changes transport only; the Apache comparison may also reflect architecture/configuration differences and must be described accordingly. The report is required; Unix superiority is not an acceptance criterion. HAProxy/nginx may be optional later comparators, not extra MVP benchmark requirements.

## 7. Explicit non-goals and scope controls

- Native Nextcloud/FPM hosting, broad WebDAV server implementation and version-independent Nextcloud profiles.
- Complete Apache/nginx compatibility, a general regex rewrite engine, runtime `.htaccess`, Apache modules or an open-ended extension system.
- Unsafe Rust maintained by Zubio, project-owned FFI/native helpers that bypass the ban, or performance-driven unsafe optimizations in project code.
- An unsafe-free dependency experiment, blanket source audits of every upstream unsafe block, or forks/rewrites created solely to eliminate dependency internals.
- New cryptographic algorithms, custom TLS/HTTP/HTTP2 stacks or an async runtime. Use reviewed established implementations.
- Performance parity/superiority claims or capacity figures before measurement. The selected design must satisfy measured workload budgets without weakening security controls.
- Automated production edits, certificate issuance, live-port swaps, service provisioning or destructive migration verification.
- Zero-downtime binary/listener replacement, clustering, load balancing, edge caching, dynamic compression, HTTP/3 and a management UI.

New features and compatibility generalizations are post-MVP unless the user
explicitly approves a scope change. Reproduced defects in original required
features remain blockers; record the failing case, focused fix and validation.
An unsupported source rule outside the documented subset does not establish a
server defect. Discovery of an unsupported workload can justify explicit Apache
fallback; it cannot justify silent partial native migration.

## 8. Production release qualification checklist

The feature-complete MVP is available for UAT. Production release qualification
requires evidence for all of the following before broad production rollout.
A limited test deployment follows its scoped [activation gates](MVP_FIRST_PUBLIC_SITE.md#minimum-work-before-activation);
performance/capacity targets are evaluated last, before widening traffic. This
list must not be used to reclassify qualification or broader conversion research
as missing MVP functionality:

- [ ] Every Zubio-owned Rust target, including build/test/fuzz/generated code, passes forbid enforcement; no project-owned unsafe or bypass helper is introduced.
- [ ] The exact release graph/features and significant runtime/native/build/test trust boundaries have recorded review decisions; no applicable unresolved security vulnerability remains.
- [ ] Third-party unsafe internals and the toolchain/standard-library/OS trust boundary are documented without claiming the entire executable is unsafe-free; deployed dependency monitoring is assigned.
- [ ] Every real site is inventoried with a verified native configuration or an explicit working fallback; no unknown security behavior is marked supported.
- [ ] Static, Next.js/application, custom PHP-FPM and proxied Nextcloud behavior passes the applicable functional, adversarial and migration checks.
- [ ] HTTP Unix-socket upstreams pass the same TCP feature/resource suite; real CoreX socket/persistence/restart results and the three-way benchmark are recorded, with actual endpoints and service permissions documented.
- [ ] TLS HTTP/1.1/HTTP/2, certificate renewal/reload and authority isolation work under the deployed permissions.
- [ ] Both Apache and nginx importers meet their declared subset and reporting contracts; generated runnable output cannot hide unresolved sites.
- [ ] All resource budgets and measured workload thresholds pass; overload and failures recover within the recorded deadlines.
- [ ] Atomic reload, bounded shutdown, validated restart and production rollback have been rehearsed and documented.
- [ ] Independent security review is complete and selected production sites pass their observation windows.

**Current next action:** complete [essential functional UAT](MVP_UAT.md#essential-functional-acceptance)
on the existing private profiles using the pinned candidate. No performance-target
decision or additional benchmark round is needed for this step. The foundation
and implementation tasks above are historical milestone criteria, not a new work queue. Use the
[completion audit](MVP_COMPLETION_AUDIT.md) for current remaining-work categories.
The [first public-site packet](MVP_FIRST_PUBLIC_SITE.md) supplies a conditional
single-site deployment/inverse proposal; no public switch is applied or approved.

## 9. Reference implementation findings and consequences

The reference roots are `/home/stig/dev/mgarepo/apache/SOURCES/httpd-2.4.69/`, `/home/stig/dev/mgarepo/haproxy/SOURCES/haproxy-3.4.7/`, and `/home/stig/dev/mgarepo/nginx/SOURCES/nginx-1.30.5/`. The entries below are selective source inspection, not security audits or performance rankings. Paths are relative to the named tree; line numbers can change in other distributions. Study the invariants and independently write all Rust behavior and fixtures. Never copy source code, comments, configuration samples or tests, or mechanically translate an implementation. Use the Rust ecosystem for low-level/protocol machinery; do not port C event loops, memory management or system calls into Zubio.

### Apache

| Reference | Observed idea, quirk or fix | Required Zubio consequence |
|---|---|---|
| `server/request.c:180–274`, `ap_process_request_internal`; `server/util.c:489–597`, `ap_normalize_path` | Path processing distinguishes normalization, unreserved decoding and encoded separators; decoding can introduce new structural segments | Keep raw/route/filesystem representations distinct; explicitly test mixed/double encoding and routing/file-policy agreement |
| `server/request.c:533`, `resolve_symlink`, and directory walking | Filesystem policy depends on the resolved resource and directory context, not only a textual root prefix | Prove confinement during open; test symlink replacement and index lookups; no canonicalize-then-open shortcut |
| `server/protocol.c:1487–1529`; `modules/http/http_filters.c:377–418` | Length/coding checks affect connection reuse; Apache removes CL and closes for a TE+CL request | Zubio chooses strict rejection; test the actual parser boundary and ensure ambiguous/unread input cannot become another request |
| `CHANGES`, entry for request-body discard failure (CVE-2022-22720) | Error handling while discarding a body can leave a connection unsafe to reuse | Test malformed body followed by a pipelined request; close/reset on incomplete or failed drain |
| `server/vhost.c:828`, `fix_hostname`; `ap_update_vhost_from_headers_ex` at 1173 | Authority includes address/port syntax and interactions with absolute request targets | Parse authority once, reject proxy-form targets, define unknown hosts; no naive colon splitting |
| `modules/ssl/ssl_engine_kernel.c:104–128`, `ssl_check_vhost_sni_policy`; `ssl_hook_ReadReq` | TLS handshake selection and HTTP Host selection can cross policy boundaries | Bind authority to the selected site; return 421 across sites, including HTTP/2 streams |
| `server/core.c:4893–5016`, `default_handler`; `modules/mappers/mod_dir.c:225–276` | File response metadata, indexes, slash redirects and query escaping are separate concerns | Use the opened representation, validate index files, retain query semantics and prevent PHP source fallback |
| `modules/http/http_protocol.c:547–651`, `ap_meets_conditions`; `modules/http/byterange_filter.c:90–250` | Preconditions have an order; ranges require strict arithmetic, If-Range handling and allocation limits | Independently implement the documented smaller single-range surface with HEAD/304/412/416 tests |
| `modules/proxy/proxy_util.c:4524–4655`, `ap_proxy_clear_connection`/`ap_proxy_create_hdrbrgd`; forwarding code at 4734 | Hop-by-hop removal includes dynamically named fields; framing and trusted metadata are reconstructed | Sanitize first, then generate forwarding fields and framing; test Connection-nominated trusted header removal |
| `modules/proxy/proxy_util.c:1980–2001`, 3307–3341 and 3829–3865 | Unix transport connection details are separate from the HTTP URL/authority; outbound Unix sockets are already implemented | Treat the current CoreX TCP path as a deployment fact to audit, not an Apache incapability; separate Zubio transport/authority fields and test their migration |
| `CHANGES`, X-Forwarded-For hop-by-hop fix (CVE-2022-31813) | A client Connection field could suppress forwarding metadata used for access decisions | Forged/missing metadata is an explicit regression case; identity never depends on an unsanitized header |
| `modules/proxy/mod_proxy_http.c:1260–1343`, 1400–1535 and 1837–1842 | Repeated cookies, unexpected upgrades, informational responses and response framing need separate handling | Preserve Set-Cookie multiplicity, validate upgrades, cap interim responses, distinguish pre/post-commit failure |
| `CHANGES`, 2.4.57 encoded-slash fix and request-target substitution issue (CVE-2023-25690) | Re-encoding or substituting captured user path data can change targets or split requests | Preserve verified path bytes; block arbitrary rewrite substitutions in initial conversion |
| `modules/proxy/mod_proxy_fcgi.c:370–480`, 596–690, 760–995; `server/util_fcgi.c:121–178` | FPM path metadata has legacy compatibility behavior; records/headers fragment, padding matters, and upload/output progress can interleave | Use explicit script mappings and a bounded duplex state machine; validate IDs/lengths/completion; do not reproduce Apache's legacy proxy-prefix conventions |
| `server/util_script.c:200–245` | CGI header-to-environment conversion explicitly excludes the client Proxy header and treats credentials specially | Prevent HTTP_PROXY injection, parameter collisions and unintended credential forwarding |
| `modules/filters/mod_reqtimeout.c:74–103`, `extend_timeout`/`check_time_left` | Progress can extend a stage deadline while a maximum still limits it | Separate TLS/header/body/idle budgets; test trickle clients and backpressure-aware time accounting |
| `server/core.c:3387–3436`, `include_config`; `server/config.c:1910–1965` | Includes have optionality, source-server roots, ordering, expansion and recursion constraints | Preserve include provenance/order and reject unresolved context; bound files/bytes/depth and never evaluate arbitrary code |
| `test/modules/http1/test_007_strict.py`; `test/pytest_suite/tests/t/modules/test_proxy_fcgi.py` | Raw-wire tests and a controllable FastCGI responder expose cases hidden by friendly HTTP clients | Write independent wire-level and fake-backend fixtures; the inspected FCGI test file explicitly skips real FPM tests, so require real FPM coverage separately |

### HAProxy

| Reference | Observed idea, quirk or fix | Required Zubio consequence |
|---|---|---|
| `src/proto_uxst.c:308–414`, `uxst_connect_server` | Outbound Unix connections distinguish immediate success, pending completion, resource/backlog failures and refusal; failed paths close descriptors | Safe-runtime connect handling needs explicit timeout/resource tests, accurate diagnostics, cancellation cleanup and no reconnect spin |
| `src/backend.c:1590–1677`, `be_calculate_conn_hash`; `be_reuse_connection` at 1697 | Reuse depends on compatible target/connection properties, not only the existence of an idle socket | Key pools by typed endpoint, authority/security policy and generation; test two policies at one socket and equal-looking names on different transports |
| `src/server.c:7615–7698`, `srv_cleanup_idle_conns`; `doc/configuration.txt`, `pool-max-conn`/`pool-purge-delay` | Idle retention and cleanup are explicit resource/lifecycle concerns | Set finite active/idle/global limits and lifetimes; bound eviction work. Do not inherit unlimited defaults or reproduce adaptive/thread-sharing machinery without evidence |
| `src/sock_unix.c:249–320`, 353–430, `sock_unix_bind_receiver` | Listener creation owns path length, permissions, replacement and rollback; inherited descriptors have different ownership | CoreX owns its upstream socket: Zubio must not apply listener cleanup/rebind logic to it. Verify runtime-directory permissions and restart contracts |
| `reg-tests/connection/http_reuse_safe.vtc`; `reg-tests/connection/http_reuse_conn_hash.vtc` | Tests expose connection identity, reuse and connection-bound session state | Write original counter-based TCP/Unix reuse/isolation tests and an explicit reuse-disabled profile; status 200 alone cannot prove a correct pool |

`doc/design-thoughts/connection-reuse.txt` is historical design material, not the current behavior contract. Its discussion of connections being “safe” concerns reuse, not Rust memory safety. Consult current source/tests for adopted behavior. HAProxy's reuse modes and retry assumptions are not Zubio's policy: keep one modest bounded pooling policy plus an explicit disable option, and preserve no automatic request replay. HAProxy is an inspiration source, not a new importer or deployment dependency.

### nginx

| Reference | Observed idea, quirk or fix | Required Zubio consequence |
|---|---|---|
| `src/core/ngx_inet.c:709–777`, `ngx_parse_unix_domain_url` | Unix paths have separate parsing, emptiness/length validation and address-family handling | Use typed transport config with OS-aware path validation; keep filesystem endpoint and HTTP request path/authority distinct |
| `src/event/ngx_event_connect.c:161–174`, 209–249, `ngx_event_connect_peer` | Stream I/O is shared while TCP-specific options are disabled for Unix sockets; Linux listen-queue saturation is a distinct failure case | Share HTTP/stream semantics, retain transport-specific connection diagnostics, and test backlog exhaustion rather than treating every EAGAIN as readiness progress |
| `src/http/modules/ngx_http_upstream_keepalive_module.c:205–378`, `ngx_http_upstream_get_keepalive_peer`/`ngx_http_upstream_free_keepalive_peer` | Pool lookup considers endpoint/scope; retention checks failures, age/request limits, upstream persistence and whether the request body was sent | Reuse only completed compatible exchanges; reject early-response/incomplete-upload connections from the pool; test lifetime and request-count eviction |
| Same file, `ngx_http_upstream_keepalive_close_handler` at 396–435 | Idle connections are watched for closure, timeout or unexpected bytes | Verify library-level idle cleanup and stale-connection behavior; never assume an idle descriptor remains usable or replay a request when it fails |
| `src/http/ngx_http_upstream.c:3250–3342`, `ngx_http_upstream_send_response`; `ngx_http_upstream_process_non_buffered_request` at 3922 | Streaming, buffering and upgrades are distinct lifecycle paths; unbuffered processing accounts for both pending output and available buffer capacity | Keep TCP/Unix streaming equally incremental and bounded; prove slow-client backpressure and pre/post-header error handling. Do not enable whole-response buffering, caching or automatic disk spill by inheriting defaults |
| `src/http/ngx_http_upstream.c:4648–4683`, `ngx_http_upstream_next` | Retry decisions depend on request-sent state, method, buffering and elapsed time | Preserve Zubio's simpler no-replay policy; classify migrated retry directives explicitly instead of assuming a transport switch preserves them |
| `src/http/ngx_http_request.c:2003–2067`, `ngx_http_process_request_header` | Framing validation checks Host, length parsing, transfer coding and a simultaneous CL/TE request | Keep strict framing rejection at the actual protocol boundary and raw-wire tests in both proxy transports; do not rely on friendly HTTP clients to preserve malformed cases |
| `src/http/ngx_http_parse.c:1286–1324`, 1537–1608, `ngx_http_parse_complex_uri` | Percent decoding has explicit state, rejects incomplete encodings/NUL and distinguishes structural characters | Independently test path/query separation, encoded delimiters and one-time decoding; do not replace the reviewed HTTP stack with a port of the C parser |
| `src/http/modules/ngx_http_proxy_module.c:3730–3760` | Configuration checks relationships between buffer budgets, not just the range of individual fields | Validate Zubio's pool/buffer budget relationships before launch/reload and test contradictory configurations |
| `src/core/ngx_cycle.c:630–649`, 832–902, `ngx_init_cycle` | Resource preparation precedes configuration commit, with cleanup of candidate resources on failure | Verify atomic publication and cleanup of failed Zubio candidates; retain the old generation and keep `check` free of public listener/service mutation |

Any further reference lesson must be tied to a read source range, an explicit Zubio invariant and a test before it changes the design. Do not expand the MVP to match nginx's buffering/caching, balancing, worker process model or complete directive set.

Additional local dependency evidence: Cargo source cache `index.crates.io-1949cf8c6b5b557f`, `tokio-1.53.3/src/runtime/task/core.rs`, `hyper-1.11.1/src/proto/h1/io.rs:240–249`, and `bytes-1.12.1/src/bytes.rs:115–120`. These examples establish that upstream internals may use unsafe Rust; they neither disqualify those versions under the revised policy nor establish that those versions are currently secure. M0/M1 must review exact selected releases, relevant advisories and enabled features rather than treating this inspection as a version approval.
