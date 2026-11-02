# Implementation progress

## Checkpoint 1 — configuration and read-only discovery foundations

Implemented locally:

- Rust 1.95/edition 2024 project, lockfile, workspace/owned-root unsafe prohibition,
  negative-control check, strict Clippy and release overflow checks.
- Native TOML schema, located/redacted diagnostics, typed TCP/Unix endpoints,
  authority/protocol/host/route/listener validation and finite resource budgets.
- Local file/socket/TLS key/certificate/name preflight without listener binding,
  upstream dialing or service modification.
- Independent Apache/nginx lexical/section parsing, bounded ordered includes,
  source hashes/provenance, rooted reads, intent/disposition reports, unresolved
  rule visibility and explicit deployment blocking.
- CLI `check` and `migrate ... --inspect`, redacted JSON, explicit private
  create-new report output and documented exit codes.
- Local safety/advisory/license/source checks and a pinned Gitea Actions workflow.
  Remote CI results must be checked after pushing; they are not assumed here.

This is the first implementable M1 foundation checkpoint. It does **not** mark
all M0/M1 environment and future integration gates complete. No existing server
source, sample or test implementation was copied or mechanically translated.

M0 remains open: read-only host/configuration inventory is now captured (see
[INVENTORY.md](INVENTORY.md)), but effective per-site policy, permissions, CoreX
behavior, measured baseline and production budgets are still pending. Runtime
directory schema/preflight is implemented; spool/FPM integration is pending.
`.htaccess` and effective policy/site normalization remain migration blockers.
The inspector never claims an unverified site can deploy natively.

## Checkpoint 2 — initial HTTP/TLS static runtime

Implemented locally:

- `run` with standard Tokio/LocalSet, finite connection/request/peer/handshake/
  buffer/blocking-work admission, explicit resource ranges and bounded I/O.
- Maintained Actix HTTP/1 codec and h2 integration, TLS 1.2/1.3/ALPN/SNI, strict
  authority ownership, shared path normalization/protected-path/route policies.
- Confined static GET/HEAD/index/MIME/cache serving, weak ETags, conditional
  precedence, single ranges and fixed-buffer file streaming. No PHP source,
  directory listing, symlink escape or fallthrough handler.
- Private UID-owned runtime directory/control socket, status/counters, bounded
  lossy JSON logs, candidate preparation/atomic reload, failed-candidate retention,
  persistent-connection retirement, finite retained generations and signal drain.
- Certificate chain date validity now checked before activation/reload. Listener,
  runtime and limit changes require restart; proxy/FPM activation is blocked.
- Redacted fidelity evidence index; discovered file count raises the inspector's
  finite read budget to 512 without relaxing its aggregate byte limit.

Verification: 42 tests pass, including seven wire/process integration tests for
CL+TE in both orders, duplicate framing/Host, malformed chunks, valid pipelining,
100-continue on HTTP1/2, declared/chunked size limits, slow headers, admission
exhaustion, private controls, static validators/ranges, path/symlink guards, TLS
alias/cross-site checks, reload failure preservation and graceful shutdown.
Formatting, strict Clippy, compiler unsafe negative control, offline release
build and advisory/license/source checks pass. The 163-dependency lockfile has
no known advisory findings or informational warnings at RustSec revision
`21d909e4c8bd4e14c7aea58bf980c881a0053ab1`; reviewed duplicate-version warnings
remain in cargo-deny (see [DEPENDENCY_REVIEW.md](DEPENDENCY_REVIEW.md)).

This checkpoint **does not complete M2 or qualify production**. Remaining M2
evidence includes HTTP2 continuation/control-frame stress, slow writers, file
mutation/cancellation/RSS behavior, explicit IPv6 bind policy, complete rejected
request telemetry, certificate-expiry diagnostics/renewal rehearsal, access-rule
integration and adversarial/fuzz breadth. Remote CI/runner results are unverified.
TCP/Unix proxy parity, CoreX persistence/benchmarks and Nextcloud fallback remain
M3; FPM M4; safe conversion/verification M5; release/cutover qualification M6.
No existing server source, sample or test implementation was copied.

## Checkpoint 3 — peer guards and adversarial static-runtime checks

- Site/route CIDR guards compose using the observed peer, with explicit empty
  allow denying all and deny taking precedence. Forged forwarding fields do not
  change the peer. Invalid/noncanonical/mapped-family networks fail compilation.
- IPv6 listener sockets explicitly use IPV6_V6ONLY; wildcard IPv6 and separate
  IPv4 binds on the same port are verified.
- Private status exposes reserved buffers, active blocking tasks/handshakes and
  earliest TLS chain expiry/30-day warning; expiry clears readiness. Rejected
  HTTP heads emit bounded, redacted request-ID/status/protocol events.
- Root descriptor preparation now opens every absolute directory component with
  no-follow protection, closing the canonicalize/open ancestor-symlink race.
- Static UTF-8 charset tagging is now opt-in; legacy bytes are sent unchanged.
  MIME/header/index limits are explicit, and uppercase override keys are rejected.
- Tests add FIFO/missing-index protection, 100 racing symlink replacements,
  unfinished HTTP2 continuations without handler dispatch, bad-certificate reload
  preservation, and repeated slow-reader scenarios.
- Active fidelity configuration capture now follows all 135 include-dump paths
  with a logical/resolved manifest; a directory walk alone missed aliases.

48 tests pass. One isolated slow-reader measurement with eight clients requesting
512 MiB sparse files, a 4 MiB reservation budget and a two-second progress
timeout observed RSS rise from 13725696 to 15650816 bytes, with connections and
reservations released and no descriptor growth after repeated cycles. The
scenario-specific test ceiling is baseline RSS +64 MiB; it detects whole-file
buffering, **not** a production memory budget or comparative benchmark.

M2 remains open pending an inventoried static site's staging suite, broader
HTTP2 reset/control floods, active-stream reload/cancellation and certificate
renewal rehearsals, fuzz coverage and production resource evidence. M0/site
normalization, CoreX validation and later mandatory milestones remain open.
No production service changes or workload/capacity claims have been made.

## Checkpoint 4 — shared HTTP proxy and bounded pools

- Fixed HTTP/1 upstream client over private TCP or Unix streams, with identical
  HTTP1/TLS HTTP2 frontend handling, canonical route path/original query policy,
  fixed authority and per-generation/site/route pool isolation.
- Static If-Range now treats metadata dates as weak regardless of age. A
  same-second file-update regression prevents combining ranges from two versions.
- Shared active/idle upstream connection reservations, bounded queue/connect/
  progress timeouts, idle/age/request-count eviction and no automatic replay.
  Physical-IO ownership releases permits on actual closure, including idle expiry.
- Duplex bounded uploads/responses, early upload rejection, SSE/incremental
  delivery, and one shared file/upstream response-body interface.
- Bidirectional hop-header removal, trusted metadata regeneration after
  sanitization, repeated cookies and strict visible upstream framing checks.
- Private pool/connect/reuse/completion counters and a separate global upstream
  socket limit. Body truncation fails the stream; no appended second response.

Nine original proxy integration tests parameterize both transports and verify
HTTP2 uploads, forwarding spoof rejection, actual backend connection reuse,
known/chunked uploads, early rejection, gated incremental delivery, malformed
backend headers/informational limits, truncated bodies, queue saturation/wakeup,
idle expiry, reuse disabling/request limits and preservation of upstream Unix
paths on graceful Zubio shutdown. A shared-body test covers file growth bounds
and truncation. All 58 tests, formatting, safety negative control, strict
Clippy, offline release build and dependency checks pass locally. Remote CI
remains unverified.

This is a regular HTTP/SSE proxy checkpoint, **not M3 completion**. WebSocket
negotiation/tunnels, fuller failure/restart/backlog/cancellation coverage, actual
CoreX source/persistence/three-way measurements and Nextcloud fallback tests
remain mandatory. M0/M2 environment/resource/renewal gates remain open.

## Checkpoint 5 — HTTP/1.1 WebSocket parity and private-key handling

- TCP/Unix proxy routes accept ordinary HTTP/1.1 WebSockets, including TLS
  frontends, using the shared pools and physical-IO admission reservations.
- Validate the version, fixed-size key, backend nonce acceptance and offered
  subprotocol; do not negotiate extensions. Preserve ordinary backend HTTP
  authentication failures. Forward prefetched bytes in both directions and keep
  bounded opaque duplex tunnels separate from subsequent HTTP parsing.
- Independent blocked-write/flush/shutdown deadlines supplement meaningful-I/O
  idle timeouts, generation retirement and graceful shutdown. Opposite-direction
  keepalives cannot keep a blocked writer alive. Cancellation releases upstream
  and request budgets; byte accounting survives cancellation.
- Share the Actix date-cache configuration per listener rather than per accepted
  connection. No custom HTTP/TLS/runtime or WebSocket frame implementation.
- Reject world-accessible/group-writable private-key files; accept controlled
  group-read access. Read PEM into a stable bounded allocation and zeroize the
  temporary buffer on every exit path, without claiming complete key erasure.
- The current protected include-dump snapshot contains 137 files/165669 bytes,
  including the entrypoint and an external configuration path. All previous
  135 hashes match; absolute source operands remain untouched.

Four added WebSocket integration tests parameterize TCP/Unix and cover TLS,
prefetched binary/ping/close traffic, nonce/version/key/subprotocol/extension
failures, backend authentication, idle expiry, abrupt cancellation, reload and
shutdown, and a flooded unread response with continuing client traffic. Existing
TLS-preflight tests now cover private-key modes. All **62 tests**, formatting,
safety enforcement/negative control, strict Clippy, offline release build and
dependency checks pass locally. The graph remains 170 packages; Base64 and
Zeroize were already transitive and now have explicit direct-use review.
Remote CI remains unverified.

This completes the WebSocket implementation checkpoint, **not M3 or the MVP**.
Restart/rebind/backlog/failure breadth, real CoreX persistence and three-way
benchmarks, and Nextcloud disposable-data workflows remain M3 gates. Actual
inventory, production budgets, broader M2 qualification, FPM, conversion and
release/cutover evidence remain mandatory. No production services were changed.

## Checkpoint 6 — backend failure recovery and pool isolation

- Private numeric counters distinguish connection attempts and observed missing,
  denied, refused, backlog, resource, timeout, invalid-path and other failures.
  No endpoint or OS error text is exposed. Kernel errors are not presented as
  proof of endpoint identity; Linux regular-file replacements can report refused.
- Real socket tests stop/rebind TCP and Unix backends, remove/replace a Unix
  path, deny access and saturate a finite Unix listen queue. Sixteen consecutive
  backlog failures perform exactly sixteen attempts and release socket/request/
  waiter reservations. Zubio does not unlink or replace the upstream inode.
- Fault injection stalls headers and bodies: 504 before commitment, incomplete
  original response after commitment, no replay or appended response, and prompt
  reservation release. Closed idle backend sockets release physical reservations.
- Backend accept counts verify separate pools for routes/sites sharing the same
  endpoint and new connections after a generation change.
- Configuration rejects direct frontend/control-socket upstream loops, including
  loopback through a wildcard listener and mapped IPv4 targets. It does not infer
  host interface aliases or indirect backend forwarding behavior.

All **67 tests**, formatting, ownership safety/negative control, strict Clippy,
offline release build and dependency checks pass locally. No dependency changes.
The socket-permission scenario runs as the non-root development user; root test
runs cannot establish that DAC denial. Remote CI remains unverified.

These original fixtures extend M3 implementation evidence. Actual CoreX source/
persistence and restart evidence, three-way benchmarks, the inventoried application
suite and Nextcloud disposable-data/fallback qualification remain mandatory;
M0/M2 and M4–M6 gates remain open. No production service/configuration changes.

## Checkpoint 7 — bounded FastCGI wire layer and client decision

- The [FastCGI decision](ADR_FASTCGI.md) records a checksum-verified client review
  and its unsuitable upload-before-response API. No client dependency was added.
- Independent safe-Rust responder primitives write one counted request, bounded
  unique environment parameters and explicit stream terminators. HTTP_PROXY,
  NUL, duplicate names, excessive parameters and mismatched CONTENT_LENGTH fail
  before BEGIN_REQUEST. Failed/cancelled input cannot resume or emit a successful
  terminator.
- Incremental output validates versions/IDs/types, lengths/padding, legal stream
  transitions and complete END_REQUEST status. Chunks/stderr are bounded, and raw
  stderr is discarded. Empty stdout is not completion. Valid END_REQUEST can
  implicitly finish output, preserving the inspected PHP-FPM behavior.
- Nine tests cover fragmented/large records, reserved bytes, length-prefix
  boundaries, malformed terminal records, truncation, input counts, cumulative
  stderr limits, progress/cancellation and opposing duplex pressure through a
  64-byte stream. Terminal application/protocol statuses remain explicit; the
  upcoming handler must interpret them rather than equating EOF with success.

All **76 tests**, formatting, ownership safety/negative control, strict Clippy,
offline release build and dependency checks pass locally. No graph changes;
remote CI remains unverified.

This is the M4 wire layer, **not an operational FPM handler or M4 completion**.
Runtime activation remains blocked. CGI headers/trusted environment and script
policy, bounded unknown-length private spooling, shared TCP/Unix admission,
response/terminal validation and fake/real FPM suites are next. Local PATH has no
PHP-FPM/PHP/container runtime; isolated real FPM validation must be arranged
without modifying production. Actual CoreX/Nextcloud, M0/M2 and M5/M6 gates
remain open. No production service/configuration changes.

## Checkpoint 8 — TCP/Unix PHP-FPM handler and bounded spooling

- Activate explicit fixed-script FastCGI mappings through the same physical
  TCP/Unix connector/global socket and buffer admission used by HTTP. Fresh
  connections, finite waiters/timeouts, no multiplexing/reuse/retry. Script
  availability/type and approved PATH_INFO are checked without source fallback.
- Trusted CGI metadata, explicit opt-in authorization, HTTP_PROXY prevention,
  header/environment collision rejection before 100-continue, bounded strict
  CGI headers and separate HTTP/body/terminal-status validation. Strip known
  identity/hop fields including underscore aliases before downstream CGI
  normalization; ordinary HTTP proxying shares this protection.
- Counted known-length uploads and duplex response draining. First-header waits
  can follow ongoing physical upload progress; body reads progress independently.
  Preserve repeated cookies, redirects, HEAD/304 metadata and bodyless rules.
  END_REQUEST remains mandatory; late errors terminate without a success trailer
  or appended error response. Stderr becomes one numeric event, never raw text.
- Unknown uploads spool to anonymous 0600 O_TMPFILE files under a pinned private
  directory, with per-file/aggregate/concurrency/lifetime limits. File/data,
  blocking and buffer permits move into filesystem jobs; cancelling their waiter
  cannot release quotas early. Startup requires O_TMPFILE support, and anonymous
  descriptor cleanup needs no named-file recovery sweep. Private status reports
  active spool files and reserved disk bytes.
- Eleven independent adapter tests parameterize TCP/Unix and exercise HTTP1/TLS
  HTTP2, script guards, identity/auth, forms of input, early rejection, opposing
  duplex pressure, slow uploads, exact CGI/terminal failures, stderr redaction,
  real anonymous inode/mode checks, quotas/lifetime/cancellation and raw-pool
  saturation. The configuration suite adds finite-spool-budget rejection cases.
- The additional real-PHP test passes over both transports against an isolated,
  unprivileged, one-worker **PHP-FPM 8.4.26** pool: forms, multipart uploads with
  uploaded-file/hash checks, sessions/cookies, PATH_INFO, authorization, redirects,
  HEAD, PHP source denial, missing scripts and stopped backends. Signed Mageia
  RPMs were extracted privately; no package scripts/install or system service/
  configuration/repository changes. Versions/hashes/invocation: [ADR_FASTCGI.md](ADR_FASTCGI.md).

The default suite passes **88 tests** and explicitly ignores the external-runtime
test; the separate reviewed-FPM invocation passes that test too (**89 executed
tests total**). Formatting, ownership safety/negative control (eight roots),
strict Clippy, offline release build and dependency checks pass locally. Httparse
was already transitive and is now direct; graph remains 170 packages. Remote CI
and its real-FPM gate remain unverified.

This implements the initial M4 handler, **not the custom site's M4 qualification
or the complete MVP**. Its deployed FPM was observed as 8.2.35, a different
version. Actual script mappings/pool namespace/ownership, application/session/
upload corpus and resource budgets remain required. M0/M2, actual CoreX/Nextcloud
M3, safe conversion M5 and release/cutover M6 gates remain open. No production
services were changed and no server/client source or fixtures were copied.

## Checkpoint 9 — source namespaces, occurrence scopes and syntax fidelity

- Add explicit snapshot-root mapping for original absolute Apache/nginx include
  operands and Apache ServerRoot, retaining original bytes and refusing local
  host fallback. Logical aliases retain include order and nginx entrypoint
  prefix; canonical identities enforce containment/cycle checks. Physical
  snapshot directory glob characters are never source patterns.
- Report version 2 records parent/block occurrence IDs, logical/physical/resolved
  paths and content hashes. Repeated includes inherit each caller's distinct
  scope. Private captured arguments prepare effective-policy analysis; JSON and
  Debug output omit values, with regression checks for credentials.
- Independently implement version-sensitive quoting, escapes, continued comments
  and variable recognition after reference-source review. Regex end anchors
  are not Apache variables. Legacy annotated section endings remain explicit
  blocking review findings. Glob matching requires explicit leading dots;
  unmodeled escaped/locale-sensitive patterns block instead of changing dialect.
- Twelve additional discovery/CLI cases and five parser unit tests cover these
  boundaries. The protected real-snapshot rescan reads 136 files and 2324 rule
  occurrences with zero syntax diagnostics; all 137 captured hashes remain
  unchanged. Its 123 VirtualHost occurrences are not an effective site inventory.
  Conditional/variable/unsupported behavior still blocks deployment; exact
  redacted counts and the private evidence index are in [INVENTORY.md](INVENTORY.md).
- Document the namespace/report contract and remaining conversion gates in
  [MIGRATION.md](MIGRATION.md). No native converter, fallback generator or
  behavioral verifier is claimed by this checkpoint.

The default suite passes **105 tests**, with the external-FPM test explicitly
ignored. Running with the reviewed private PHP-FPM 8.4.26 runtime executes all
**106 tests**. Formatting, ownership safety/negative control (eight roots),
strict Clippy, offline release build and dependency checks pass locally. No
dependency changes; graph remains 170 packages. Remote CI remains unverified.

This is prerequisite M5 work. Effective source inheritance/defaults, all relevant
`.htaccess`, deterministic native/fallback output and behavioral comparison
remain open, alongside the recorded M0/M2–M4 live qualification and M6 gates.
No production services changed and no reference implementation or fixture was
copied.

## Checkpoint 10 — explicit bounded behavioral comparison

- Add `verify --baseline URL --candidate URL --cases PATH` with explicit numeric
  connection endpoints and per-case public Host/SNI. Validate the complete strict
  TOML manifest and optional PEM roots before dialing. Only explicit GET/HEAD/
  OPTIONS deterministic cases; no DNS, redirects, cookie jar, auth negotiation,
  decompression, connection reuse or retry.
- Compare expected and actual final statuses, incremental body length/SHA-256,
  optional known fixture hash and a mandatory policy/metadata header set plus
  explicit additions. Preserve duplicate cookie/value order and compare selected
  trailers separately. Matching wrong statuses or pinned-body failures cannot
  pass. No blanket body/header ignore mode.
- Apply finite body/header/trailer/count/informational and whole-request/run
  bounds. Share the existing strict upstream response-framing policy with the
  proxy. Both deadline levels cancel physical IO drivers; continuous body progress
  does not reset the total request deadline and partial runs cannot pass.
- HTTPS uses checked public names, explicit trust roots, provider and HTTP/1 ALPN,
  with resumption/early data disabled. No insecure certificate bypass. Tests
  exercise numeric transport/public SNI, absent/untrusted roots and wrong names.
- Redacted versioned JSON binds tool/manifest/endpoint/trust inputs by hash;
  records case labels, per-endpoint statuses/counts/errors and differing field
  names. Contents, body fingerprints, URLs, queries and credentials stay absent
  from JSON/Debug. Explicit saved reports use new 0600 files without overwrite.
- Eight new independent integration scenarios cover the schema example and
  read-only prevalidation, status/body/cookie/trailer differences, redirects,
  HEAD, malformed framing/headers, truncation, limits, ongoing-progress deadlines,
  physical cancellation, TLS and CLI/file results. The verifier contract and
  remaining dynamic/mutating/streaming work are in [VERIFICATION.md](VERIFICATION.md).
- Full-suite validation exposed an existing restart-fixture synchronization gap:
  physical reservation release alone does not establish idle-sender cleanup.
  Wait for both and request completion before testing a fresh refusal; preserve
  the exact connection-attempt/refusal and no-replay assertions.

The default suite passes **113 tests**, with the external-FPM test explicitly
ignored. The reviewed private PHP-FPM invocation executes all **114 tests**.
Formatting, ownership safety/negative control (nine roots), strict Clippy,
offline release build and dependency checks pass locally. No graph/features
changed; 170 packages, same recorded RustSec revision. Remote CI is unverified.

This is initial M5 verification, not M5 completion. Native conversion/effective
policy and explicit fallback output remain unimplemented. Dynamic assertions,
safe disposable mutations, HTTP2/stream/upgrade comparison and the actual
application corpus remain qualification work. Existing M0/M2–M4 environment and
M6 release/cutover gates remain open. No production workload was probed or changed
by these tests; no upstream implementation or fixture was copied.

## Checkpoint 11 — scoped proxy conversion and real source comparisons

- Add a strict snapshot-bound deployment contract and `migrate --dry-run
  --deployment PATH --output DIR` for the documented fixed-root HTTP proxy subset
  of both source formats. An input fingerprint binds logical bytes and expanded
  occurrence/argument order while omitting values from JSON/Debug. Physical
  relocation of an identical mapped snapshot preserves it.
- Derive affected site scopes and propagate unknown inherited rules. Unknown
  global policy blocks every site; local unknown policy blocks its owning site.
  Unresolved/overlapping source names block the complete selection. Bound sites
  to 1024 and rule/site affiliations to 100000. nginx scalar/header-array
  inheritance and Apache scalar scopes remain explicit; unsupported directives,
  extra routes, variables, conditions and incomplete discovery fail closed.
- Emit deterministic typed TCP/Unix root proxies with distinct authority, reuse
  disabled, explicit public origins and validated TLS references. Native schema
  plus local preflight must pass before any runnable file exists. Blocked sites
  stay outside it. Reports retain source spans/include chains, effective scope
  findings, generated site pointers, policy differences and input/output hashes.
- Anchor fresh exports outside the source boundary through retained no-follow
  directory descriptors: 0700 directory and exclusive 0600 candidate/provenance/
  report artifacts, sync and no overwrite. No CLI source execution, socket bind/
  dial, service change or activation. Partial I/O exports are failures.
- Native proxy targets now explicitly select normalized/original/canonical
  rendering after normalized safety checks, with a final outgoing-target cap.
  nginx URI-less forwarding preserves accepted raw spelling; Apache canonical
  quoting/merged slashes and lowercased/default-port Host are represented.
  Native authority validation also rejects signed/non-digit explicit ports.
- WebSocket upgrades now default to disabled and require `websocket = true` on
  a native route. Ordinary generated HTTP proxies explicitly disable them, so
  conversion cannot silently add a capability absent from nginx source policy.
  Existing TCP/Unix/TLS upgrade fixtures explicitly opt in; disabled routes fail
  before any backend connection.
- Nine compiler/CLI tests plus snapshot-fingerprint and proxy-target/admission
  scenarios cover supported output, schema example, inheritance/unknown auth,
  stale binding, target/credential rejection, TLS material, private output and
  source preservation. The additional external source-server test uses reviewed
  private **Apache 2.4.68/nginx 1.30.4** binaries over both TCP/Unix backends.
  Nine valid cases per pair compare actual Host/target/headers/bodies, encoded
  reserved/UTF-8/percent data, duplicate slashes, HEAD, redirects and cookies.
  An intentional hidden-path policy difference remains a failing comparison;
  backend counts prove no replay/reuse and no hidden-path backend request.

The default suite passes **125 tests** and explicitly ignores two external-runtime
tests. The reviewed PHP-FPM and source-server invocation executes all **127**.
Formatting, ownership safety/negative control (ten roots), strict Clippy, offline
release build and dependency checks pass locally. No graph/features changed;
170 packages, same recorded RustSec revision. Remote CI is still unverified.

The exact subset/contract is in [CONVERSION.md](CONVERSION.md), with reviewed
source/package hashes, fixture invocation and point-version/harness limits in
[ADR_CONVERSION.md](ADR_CONVERSION.md). This does not complete M5: static/PHP/
access/header/redirect conversion, `.htaccess`, explicit Apache fallback output,
source upgrades and full real-site/dynamic/mutating comparison remain required.
The source fixture's plain frontends do not qualify deployed TLS/modules or the
real fidelity apps. M0/M2–M4 live gates and M6 release/cutover remain open.
No source implementation/sample/fixture was copied into Zubio; no production
workload or service was changed.

## Checkpoint 12 — read-only Nextcloud and host evidence

- Inspect 28 literal DocumentRoot/Alias references from the protected snapshot
  over read-only SSH, without running application PHP/occ or making application
  requests. One referenced installed Nextcloud tree reports **34.0.2** with two
  independent code markers. Keep active vhost/opcode-cache/PHP-pool identity
  unresolved; the Composer-name check did not identify a package. All 137 local
  captured configuration hashes remain unchanged. Metadata/hashes stay private.
- Read the matching upstream `stable34` reverse-proxy/requirements sources and
  pin commit `0a4dcc31fc296a1cfa3060448c8d37a52c6ff462` plus retrieved-file hashes.
  Record the actual trust/authority/HTTPS/discovery and disposable application
  qualification inputs in [NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md), without
  copying a server configuration sample or inventing a backend endpoint.
- Capture **16 logical CPUs**, kernel MemTotal **62.20 GiB**, timestamped memory/
  load and existing Apache/FPM systemd limit properties. [BASELINE.md](BASELINE.md)
  distinguishes host observations from workload measurements or target budgets.
  No production load generator, credentials copy, data mutation or service/
  configuration change. Private evidence indices are in [INVENTORY.md](INVENTORY.md).

This documentation/evidence checkpoint changes no Rust or dependency inputs;
checkpoint 11's **127 executed tests** and required local checks remain the code
validation evidence. Relative artifact links and diff formatting are checked.
M0 remains open: active site/runtime mapping, original-client/trust behavior,
CoreX source/persistence, renewal, actual baselines and selected budgets are not
established by these metadata reads. M3/M5 still need a working explicit Apache
fallback and the disposable/dynamic/mutating application corpus; M6 gates stay
open. Installed application files are not treated as proof of live qualification.

Commit/push each successful implementation checkpoint after its required local
checks. Keep live-environment and production acceptance gates pending until
their evidence exists; do not equate a checkpoint commit with a production-ready
MVP.

## Checkpoint 13 — explicit whole-site Apache fallback

- Add native `apache_fallback` as an exclusive whole-site `/` handler, using the
  existing bounded TCP/Unix HTTP proxy pools and streaming path. Require backend
  authority to match public_origin and all listeners to match its scheme.
  Keep direct endpoint/control loop rejection and Unix preflight. Preserve only
  validated, site-owned request authority/aliases and matching effective public
  ports; HTTP2 SNI ownership still applies. Trusted forwarding metadata comes
  from the real socket peer and actual TLS state, after spoof/underscore scrubbing.
- Delegate dotfile/config/key/backup namespace decisions only for explicit
  fallback. General path/framing/admission/access guards remain; ordinary native
  routes retain their protected-path guard. Apache continues to enforce its
  original application policy. This is never a native-404/error fallback and
  introduces no native application file access.
- Extend the snapshot-bound deployment contract with explicit fallback endpoint,
  authority/HTTPS/client-IP/application policies, optional native limits and
  typed pool policy. Default fallback reuse is off; an explicit pool table uses
  native defaults and needs deliberate review. All output still passes native
  validation/preflight. Unknown nginx policy cannot be called retained by Apache.
- Keep original unsupported/conditional application findings visible and record
  `retained_scopes`/per-site `retained_rule_ids` separately from generated site
  pointers. Shared unknown policy still blocks affected native scopes. Missing
  includes, ambiguous identities, critical frontend conditions/macros, unhandled
  SSL and unsupported RemoteIP/PROXY protocol policy remain blockers. Contract
  declarations do not prove backend trust, isolation or source validity.
- Cover schema/contract rejection, scope isolation, typed limits/pools/Unix
  preflight, raw target/alias/default-port preservation, spoof rejection and
  pre-admission failures. TLS/HTTP2 PUT fixtures use both backend transports and
  verify actual HTTPS/client identity. The isolated reviewed Apache test compares
  ten direct/candidate file, Basic-auth, IP-allow/deny, protected-file, header and
  404 cases with disposable data and unchanged source bytes. No actual Nextcloud
  or production application is qualified by these fixtures.
- Reserve the stopped TCP fixture port during refusal/restart testing and expose
  child startup/connection diagnostics. Earlier parallel runs had intermittent
  child startup/connect failures; their exact cause remains unconfirmed. Two
  final full runs pass all **135 tests**, with no ignored tests when all reviewed
  runtime variables are supplied. Twenty additional fallback-only and ten paired
  real-source runs pass. Keep startup reliability as an open release qualification
  item; no retry or ignored-test workaround was added to the product or suite.

Default discovery includes **132 tests plus three explicitly ignored external
runtime tests**. Formatting, ownership safety/negative control (ten roots), strict
Clippy, offline release build and dependency/advisory/source/license checks pass
locally. The graph/features remain unchanged at 170 packages; RustSec revision is
`21d909e4c8bd4e14c7aea58bf980c881a0053ab1` with 1352 advisories. Remote CI remains
unverified. Contract and qualification details are in [CONVERSION.md](CONVERSION.md),
[ADR_CONVERSION.md](ADR_CONVERSION.md) and [NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md).

This implements generic fallback, not M3/M5 completion. Real Nextcloud backend/
trust/runtime mapping and disposable dynamic/DAV/mutation comparisons, CoreX
persistence and three-way measurements, remaining native conversion and M0/M6
inventory/budget/renewal/release/cutover gates remain open. Listener accept-error
resilience also needs dedicated qualification: the current accept task ends on
any accept error, so transient/reset/resource errors need a separately tested
handling policy before release. No production workload/configuration/service was
changed; no upstream implementation, comment, sample or test was copied.

## Checkpoint 14 — accept recovery and subprocess port handoffs

- Replace frontend listener termination on any accept error with an explicit
  Linux error classification: pending network/reset/interruption errors retry,
  descriptor/buffer/memory exhaustion retries with visible pressure, and invalid
  listener state/unknown nonrecoverable failures remain fatal. Apply the same
  bounded wait policy to the private Unix control listener, which previously
  could spin on repeated accept errors.
- Use asynchronous exponential delays starting at 10 ms for transient errors or
  50 ms for resource pressure, capped at one second. Successful accepts reset the
  streak and add no timer delay. Absolute deadlines survive cancelled select
  branches; connection tasks and stop signals remain serviced during waits.
  Report first failure/resource escalation and recovery, with numeric errno and
  bounded identifiers instead of raw error text or every repeated attempt.
- Add private frontend accept/resource and control accept counters. Track
  frontend listeners under resource pressure once per streak; readiness stays
  false until successful acceptance clears that state. This measures listener
  recovery, not backend/application health. Full FD exhaustion can temporarily
  prevent control responses too; no emergency FD or public status route is added.
- Add unit classification/backoff/accounting/cancellation coverage and a real
  128-connection TCP reset/recovery fixture with adequate admission headroom.
  Independently lower only the owned child server's soft NOFILE limit to 64;
  eighty held TCP sockets and queued control commands force real EMFILE. Check
  the child FD count, main-loop CPU use, bounded error counts, recovery after
  restoring its limit, and successful bounded SIGTERM shutdown during pressure.
  Parent/host limits stay unchanged; failure teardown kills/reaps only the child.
- Capture the previously intermittent FPM startup error as **EADDRINUSE**. Avoid
  the automatic allocator's close/rebind race by selecting subprocess fixture
  ports outside the host's observed dynamic range, respecting its unprivileged
  boundary. Retain the reservation until launch, skip already-bound candidates
  within a bounded search, and leave direct in-process listeners unchanged.
  Apply this to Zubio, real FPM and source-server children, including IPv6.
  No sysctl changes or child-startup retry hides failures; explicit external
  collisions can still fail visibly. Keep private startup diagnostics. Earlier
  unclassified failures cannot all be attributed retrospectively to one cause.

Two final complete runs execute all **139 tests**, including the three reviewed
external-runtime tests; default execution is **136 plus three explicit ignores**.
Formatting, ownership safety/negative control (ten roots), strict Clippy, offline
release build and audit/deny advisory/source/license checks pass locally. No
Cargo dependency/features changed: 170 packages, 1352 RustSec advisories at
`21d909e4c8bd4e14c7aea58bf980c881a0053ab1`. Remote CI remains unverified.
The policy, references, fixture prerequisites and limits are recorded in
[CONFIGURATION.md](CONFIGURATION.md), [ADR_HTTP_PROTOCOLS.md](ADR_HTTP_PROTOCOLS.md)
and [SAFETY_POLICY.md](SAFETY_POLICY.md). Reference source informed the boundary;
no implementation, comment, sample or fixture was copied or translated.

This closes the dedicated accept-error handling gap noted in checkpoint 13.
System-wide descriptor/kernel-memory exhaustion and deployed recovery budgets
still need qualification. Actual Nextcloud/CoreX/custom-PHP/static-site suites,
remaining native conversion/effective policy and M0/M6 inventory/budget/renewal/
release/cutover gates stay open. No production workload, service or configuration
was changed. The full MVP remains incomplete.


## Checkpoint 15 — literal source-address conversion and reliable fixture startup

- Convert the documented Apache/nginx literal address-policy subset for native
  fixed-root proxies. Apache requires one explicit root Location, AuthMerging
  Off and one all-granted/all-denied/IP provider. nginx preserves first-match
  order and whole-array inheritance across both address families. Unsupported
  authentication, merging, context and peer-identity changes remain blockers.
- Compile ordered decisions into exact native allow/deny networks. Compare
  allow-only, deny-only and mixed representations, using finite rule, segment
  and combined output budgets. Never weaken or truncate a policy to fit; this
  bounded strategy does not promise globally minimal CIDR output. Generated
  provenance points to real access tables, including unrestricted policies.
- Compare compilation with an independent first-match oracle over overlapping,
  boundary and varied IPv4/IPv6 inputs. Controlled Apache/nginx tests cover 13
  scenarios over both HTTP backend transports: 26 source/candidate pairs and 86
  paired peer cases (172 requests). Denials must admit no backend connection;
  allowed body bytes match and spoofed forwarding headers cannot select a peer.
  Generic denial pages are an explicit frontend-policy difference. The strict
  verifier continues to report body differences rather than ignore them.
- Fix the remaining fixture startup race with a conventional test-only process
  lock. It covers port reservation through subprocess startup, including other
  subprocess launches in that integration-test process. Close-on-exec does not
  prevent a sibling from retaining a reservation before exec. Port selection
  outside the dynamic range remains useful but was insufficient alone. Release
  the lock before request workloads; product connections remain concurrent.
  FPM Unix readiness now requires an actual connection, matching TCP readiness.
  Five additional parallel FPM-suite runs passed after these changes. Keep
  startup diagnostics; external port collisions remain visible failures.
- Remove the extra diagnostic example. No tracing/fault-injection tool is part
  of the project or required to build/test it. Product bind errors now identify
  frontend versus private-control failures without printing configured endpoints.

The final full run executes all **145 tests**, including four reviewed external
runtime tests; default execution is **141 plus four explicit ignores**. Formatting,
ownership safety/negative control (ten roots), strict all-target Clippy, offline
release build and audit/deny advisory/source/license checks pass locally. The
unchanged graph contains 170 packages. The refreshed RustSec database contains
1355 advisories at `115e418ee9a2ff542fee41db641128fa84483383`. Remote CI remains
unverified. See [ADR_SOURCE_ACCESS.md](ADR_SOURCE_ACCESS.md),
[CONVERSION.md](CONVERSION.md) and [ADR_PROCESS_FIXTURES.md](ADR_PROCESS_FIXTURES.md)
for the supported boundaries and evidence.

This extends native conversion; it does not complete M5 or the MVP. Actual
Nextcloud/CoreX/custom-PHP/static-site qualification, CoreX persistence and
three-way benchmarks, remaining native conversion and M0/M6 inventory, budgets,
renewal, release and cutover gates remain open. The source fixtures use isolated
Apache 2.4.68/nginx 1.30.4 binaries, not deployed application/module combinations.
No production workload, service or configuration was changed. No upstream
implementation, comment, sample or test was copied or translated.

## Checkpoint 16 — local doctor and service/runbook artifacts

- Implement `doctor --config PATH [--json]` with report version 1. It uses shared
  local preflight and reports effective UID/GID, configured native limits, actual
  NOFILE, an explicitly estimated FD envelope, runtime filesystem capacity,
  per-route pool maxima, Unix socket ownership/access and chain validity dates.
  Certificate expiry within 30 days and capacity/headroom concerns produce
  actionable warnings. Warnings do not turn exit 0 into deployment approval.
- Keep diagnosis local and read-only: no bind, upstream/control connection,
  temporary-file creation, resource-limit change or service operation. Reports
  use zero-based site/upstream indices and omit endpoints, authorities, hostnames
  and key material; located errors still identify the configuration file.
  `service_health_checked` is always false. Runtime opens/connects remain the
  authority; permission metadata is only a snapshot in the caller's namespace.
- Extend shared preflight to check effective runtime write/search permission and
  Unix socket write access. Catch canonical runtime/TLS paths inside static roots
  before startup, including through configured root aliases. These canonical
  checks were previously confined to generation preparation; direct lexical
  containment was already rejected during schema validation.
- Ship a non-root systemd unit, locked-account sysusers definition, explicit
  optional privileged-port capability drop-in and loopback static staging config.
  The unit includes preflight, private runtime/spool storage, bounded restart and
  OS-resource settings, restricted writes and controlled reload. Its 75-second
  stop window allows the two default 30-second drain/runtime waits plus margin;
  real stop behavior under blocked filesystem/control work remains to qualify.
- Write [OPERATIONS.md](OPERATIONS.md) and [ROLLBACK.md](ROLLBACK.md): installation
  layout, service identity/filesystem view, doctor interpretation, private
  readiness, renewal/reload, required release evidence, isolated rehearsal,
  site-by-site cutover and the inverse switch. Exact production values, sandbox
  access, application state and recovery measurements remain explicit gates.

The complete run passes **146 tests**, including all four reviewed external
runtime tests; default execution is **142 plus four explicit ignores**. New CLI
coverage proves no listener bind, upstream connection or runtime file creation,
redacted output, standard exit codes, denied Unix socket access and a warning
under a child-only NOFILE limit of 64. Existing TLS coverage now checks doctor
expiry warnings and canonical resource-boundary rejection. The staging example
passes schema validation. Systemd 258.7 verifies the base and optional-port unit
with only the binary path relocated into this checkout; sysusers dry-run passes
under an isolated temporary root. No unit/account was installed or activated.
These checks do not prove target-host service operation.

Formatting, strict all-target Clippy, ownership safety/negative control (ten
roots), offline release build and audit/deny gates pass locally. No dependency
or feature changed: 170 packages; RustSec has 1355 advisories at
`115e418ee9a2ff542fee41db641128fa84483383`. Remote CI remains unverified.

This supplies operational implementation artifacts, not M6 completion. Actual
static/app/CoreX/custom-PHP/Nextcloud qualification, remaining native conversion,
CoreX persistence and three-way benchmarks, production inventory/budgets/renewal,
reproducible release comparison, service/rollback rehearsal and authorized
cutover remain open. No production workload, service or configuration changed;
all owned code remains safe Rust. The full MVP remains incomplete.


## Checkpoint 17 — literal response headers and source semantics

- Add typed site/route response-header rules: ordered set, add, prepend and
  remove, with optional explicit final-status selection. Precompile them into
  immutable generations. Keep protocol/framing/negotiation and typed
  representation metadata reserved; reject invalid names, control/edge-space
  values and contradictory operations. Bound combined policies to 32 rules,
  8192 name/value bytes, 2048-byte values and configured header headroom.
- Finalize headers once for HTTP/1.1 and TLS HTTP/2, including selected access/
  handler errors and WebSocket 101. Site denial uses site policy; route denial
  uses both policies. Invalid/unknown identity or SNI disagreement cannot borrow
  another site's fields. Interim responses remain separate. Static, redirect,
  HTTP/fallback and FPM use the shared finalization; failed reload retains the
  previous policy with its generation.
- Check the explicit combined response map before commitment when policy is
  present. Overflow discards the original representation and prepared body,
  releases backend admission and emits empty 500 with the applicable error
  policy. No replay or backend body bytes are permitted. Both frontend protocols
  and backend transports pass this case, with exactly one backend connection.
- Convert global/VirtualHost Apache literal always-set and normal-unset rules
  without flattening its two header tables. A lone always-set prepends its value
  to backend values; pairing a normal unset yields a replacement. Effective
  overrides retain the last always-set value. Other tables/actions/conditional
  or formatted values and unresolved directory contexts remain blockers.
- Convert nginx literal add_header with default/always status behavior and
  inherited on/off/merge modes. Resolve the whole ordered array at each level,
  including local-before-parent merge and inherited mode resets. Empty values
  affect inheritance without emitting a field; nonempty all-space values emit
  an empty field. Normalize source edge spaces as HTTP optional whitespace so
  generated native values remain valid for HTTP/2.
- Emit real response-header arrays and source pointers even when empty. Keep
  fallback header policy at Apache without generating a second native copy.
  Unknown forms and work/output limits block generation. Source report/value
  redaction, private exports and the strict verifier remain unchanged.

The final complete run passes all **152 tests**, including five explicitly enabled
reviewed external-runtime tests; default execution is **147 plus five ignores**.
The final source fixture covers **15 scenarios × two backend transports × 14
statuses**: 30 source/candidate pairs, 420 paired responses and 840 requests.
It checks duplicate policy/cache/cookie values, backend body bytes, empty/space
values, inherited overrides and three-level merge/reset. Source bytes remain
unchanged. Native coverage checks selected errors, protocol/identity separation,
reload retention, FPM, WebSocket policy exactly once, and H1/H2 overflow with no
body disclosure/replay or retained admission. The source test binaries remain
isolated Apache 2.4.68/nginx 1.30.4; deployed modules/apps are not qualified.

Formatting, strict all-target Clippy, ownership safety/negative control (ten
roots), offline release build and audit/deny gates pass locally. No dependency
or feature changed: 170 packages; RustSec has 1355 advisories at
`3d65a7beca3005af293a420e7c1ee3c61e749d09`. Remote CI remains unverified. Exact
contracts, source references and limits are in
[ADR_RESPONSE_HEADERS.md](ADR_RESPONSE_HEADERS.md), [CONVERSION.md](CONVERSION.md)
and [CONFIGURATION.md](CONFIGURATION.md). No upstream implementation, comment,
sample or test was copied or translated; all owned Rust remains safe.

This advances the required header-conversion work, not full M5/MVP completion.
Static/PHP/redirect and broader policy conversion, native .htaccess analysis,
actual application qualification, CoreX persistence/three-way measurements and
M0/M6 production inventory, budgets, renewal, reproducible release, service/
rollback rehearsal and authorized cutover remain open. No production workload,
service or configuration was changed.

## Checkpoint 18 — explicit static conversion and captured MIME assets

- Compile the initial Apache/nginx static subset into one native file route,
  with an explicit target root and `zubio_static_v1` representation contract.
  Preserve supported MIME/index inheritance, canonical 301 directory redirects,
  literal response headers and disabled ETags. Native weak validator identities,
  protected files and known error-header differences remain explicit choices.
- Require proven disabled Apache overrides and restrictive directory policy, or
  nginx no-follow symlink policy. Unsupported contexts, handlers and dynamic
  values block output. Never infer permission to read an imported document root
  or discard static declarations through a proxy-only contract.
- Capture global Apache TypesConfig assets through the existing contained source
  namespace and shared file/byte budgets. Resolve relative paths after config
  discovery, bind assets into source_sha256 and keep contents out of JSON/Debug.
  nginx type values are private too; expanded literal types includes work.
  Bound MIME tables to 4096 mappings per handler and 16384 per selection, with
  existing source-rule/native-output limits. Missing assets never use host paths.
- Add closed MIME modes and explicit static representation options while keeping
  native defaults. Empty indexes disable index lookup; disabled ETags preserve
  wildcard/date precondition handling. No dependency or feature was added.

The final complete run passes all **159 tests**, including six explicitly enabled
external-runtime tests; default execution is **153 plus six ignores**. The new
static source fixture checks four source/candidate pairs: 62 paired response
cases and eight native protected-file requests, **132 requests total**. It checks
successful file/HEAD/MIME/cache/range behavior, canonical escaped redirects,
403/404/416 decisions, conditional validators and disabled index/ETag variants.
Malformed .htaccess stays ignored and unchanged with overrides disabled. Source
bytes/hashes remain unchanged. The isolated binaries remain Apache 2.4.68 and
nginx 1.30.4; these checks do not qualify deployed modules or actual sites.

Formatting, strict all-target Clippy, ownership safety/negative control (ten
roots), offline release build and audit/deny gates pass locally. The unchanged
lockfile has 170 packages; RustSec has 1378 advisories at
`a78282a1414d6c28cc228c4eae3570451affb0dc`, with no findings or informational
warnings. Remote CI remains unverified. Contracts, source references and limits
are in [ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md),
[CONVERSION.md](CONVERSION.md) and [CONFIGURATION.md](CONFIGURATION.md). No
upstream implementation, comment, sample or test was copied or translated; all
owned Rust remains safe.

This advances static conversion, not full M5/MVP completion. PHP/redirect and
broader policy conversion, active .htaccess analysis, actual static/application
qualification, CoreX persistence/three-way benchmarks and M0/M6 production
inventory, budgets, renewal, reproducible release, service/rollback rehearsal
and authorized cutover remain open. No production workload, service or
configuration was changed.

## Checkpoint 19 — literal redirects and effective route composition

- Convert qualified Apache global/VirtualHost literal prefix redirects with
  explicit status, local-before-global inheritance and first-match overlap
  checks. Preserve lowercase escaped suffixes and literal query/fragment
  composition; keep the existing proxy encoder's uppercase escapes.
- Convert nginx server returns and exact/slash-ending prefix locations with
  literal HTTP(S) targets. Preserve constant destinations, status and scoped
  header inheritance. Additional redirect locations can accompany the qualified
  static or TCP/Unix proxy root. Redirects never contact the content upstream.
- Require explicit `zubio_redirect_v1` deployment policy for empty native
  response bodies, generic metadata, namespace guards and finite construction.
  Access-phase ambiguity, Apache ProxyPass interaction, masked ordering, unknown
  security policy and concealed handlers block output. Whole-site redirects
  cannot discard content declarations. Actual verifier differences stay visible.
- Add native suffix/query options, target validation and length checks before
  output assembly. Overflow emits empty 500 without a partial Location. Native
  imported sites merge slashes before route selection under the qualified source
  On/default policy; raw query/original-target forwarding stays separate.
  Emit real per-route handler/header provenance, including inherited fields.
- Bound redirects to 128 and 65536 literal target bytes per site, 4096 associated
  source occurrences and 2048 per compile selection, alongside existing native
  output/association budgets. Source reports classify redirect aliases and slash
  policy explicitly; private targets remain absent from JSON/Debug.
- Correct the fake FPM early-rejection fixture's reset-prone teardown: finish
  output, then drain until Zubio closes. The client still withholds nearly all
  its upload while awaiting the rejection. Add scenario/response diagnostics;
  no production FPM behavior or expected status/admission check was weakened.

Seven new source/candidate pairs cover Apache inherited and partial static
redirects, nginx server/exact/prefix returns and static/TCP/Unix proxy coexistence.
They check **115 paired cases plus 14 native guard requests: 244 requests total**.
GET/HEAD/POST preserve qualified status, exact Location, UTF-8/escaped suffixes,
queries/fragments and scoped headers. Both global/local Directory filters stay
out of early redirects; file filters remain active on content. Source bytes/
fingerprints stay unchanged, and redirected requests make zero backend
connections. Native checks include HTTP/2, failed reload retention, output limits
and protected paths. Compiler tests include the explicit policy, deterministic
private provenance/output and redirect count/byte boundaries.

The final complete run passes all **164 tests**, including seven explicitly
enabled external-runtime tests; default execution is **157 plus seven ignores**.
Formatting, strict all-target Clippy, ownership safety/negative control (ten
roots), offline release build and audit/deny gates pass locally. No dependency
or feature changed: 170 packages; RustSec has 1378 advisories at
`a78282a1414d6c28cc228c4eae3570451affb0dc`, with no findings or informational
warnings. Remote CI remains unverified.

Contracts and observed legacy behavior are in
[ADR_REDIRECT_CONVERSION.md](ADR_REDIRECT_CONVERSION.md),
[CONVERSION.md](CONVERSION.md) and [CONFIGURATION.md](CONFIGURATION.md). The
isolated source binaries remain Apache 2.4.68/nginx 1.30.4, not qualification of
the target's actual modules/sites. No upstream implementation, comment, sample
or test was copied or translated; all owned Rust remains safe.

This advances the planned literal-redirect work, not full M5/MVP completion.
PHP entry-point conversion, wider routing/access/header policy, active .htaccess
analysis, actual static/application qualification, CoreX persistence/three-way
benchmarks and M0/M6 production inventory, budgets, renewal, reproducible release,
service/rollback rehearsal and authorized cutover remain open. No production
workload, service or configuration was changed.

## Checkpoint 20 — approved PHP entries and counted FastCGI input

- Add snapshot-bound PHP entry approvals with explicit public path, logical
  source filename, approved target script and Authorization policy. Compile
  exact anchored-literal Apache ProxyPassMatch and nginx exact-location entries
  alongside the qualified static root, using typed private TCP/Unix endpoints,
  fresh-connection pools and real per-entry handler/access/header provenance.
- Resolve Apache's implicit URI append before comparing the approved filename.
  Require a known backend grant scope, FPM backend type and matching CGIPassAuth;
  never promote a file restriction or unknown auth expression into an implicit
  grant. Require proxy-sendcl for counted unknown-length input. General regexes,
  substitutions, backend scope ambiguity and mod_php/SetHandler remain blockers.
- Resolve nginx parameter arrays as replacements at each level. Qualify only
  exact known CGI symbols/literals in known unconditional scopes; unsupported
  expressions and conditions stay blocked. Check required fields, duplicates,
  explicit HTTP_PROXY suppression, approved script/root/name and Authorization.
  Require counted request buffering and qualified no-replay/streaming settings.
- Reuse the bounded anonymous spool for explicitly buffered known lengths too.
  Preserve nginx's complete-input boundary before FPM contact, without weakening
  quota, cancellation, absolute lifetime or physical-job ownership. Native
  defaults retain known-length streaming and measured unknown-length input.
- Add explicit CGI document_root, independent of the script parent, plus actual
  frontend socket REMOTE_PORT/SERVER_ADDR and normalized DOCUMENT_URI for H1/H2.
  Keep canonical public identity and existing protected-path/header guards.
  Limit approvals to 32 per site/256 per selection, associated source work to
  4096 occurrences and effective parameter arrays to 128 declarations.
- Share the existing real-FPM process and response helpers between runtime and
  conversion tests. Use owned disposable scripts; no upstream source, existing
  server configuration or production workload is modified by qualification.

The new external fixture covers **eight source/candidate pairs**, both formats,
both backend transports and Authorization on/off. Its **104 paired cases plus
32 native file-guard requests total 240 requests**. Forms, encoded entry paths,
larger chunked multipart uploads with hashes, sessions, cookies, redirects, HEAD,
static coexistence, actual connection metadata, missing scripts and stopped pools
are checked explicitly. Source configuration/MIME fingerprints and script bytes
stay unchanged; native request/upstream/spool-upload/blocking counters return to
zero. Canonical Host/public port, missing metadata and generic backend errors
are explicit differences, not suppressed verifier output.

Native tests additionally prove that buffered partial known-length input holds
spool admission without contacting FPM, competing uploads fail when full and
completion/cancellation release reservations. Tests check explicit document roots,
symlink rejection, trusted H1/H2 socket fields, unknown/changed security policy,
script guessing, Authorization mismatches and parameter-array inheritance.

The final complete run passes all **169 tests**, including eight explicitly
enabled external-runtime tests; default execution is **161 plus eight ignores**.
Formatting, strict all-target Clippy, ownership safety/negative control (ten
roots), offline release build and audit/deny gates pass locally. No dependency
or feature changed: 170 packages; RustSec has 1378 advisories at
`a78282a1414d6c28cc228c4eae3570451affb0dc`, with no findings or informational
warnings. Remote CI remains unverified.

Contracts and observed source quirks are in
[ADR_PHP_CONVERSION.md](ADR_PHP_CONVERSION.md),
[ADR_FASTCGI.md](ADR_FASTCGI.md) and [CONFIGURATION.md](CONFIGURATION.md). The
isolated binaries remain Apache 2.4.68/nginx 1.30.4 and PHP-FPM 8.4.26; they do not
qualify fidelity's actual modules, PHP 8.2.35 pool or custom application. No
upstream implementation, comment, sample or test was copied or translated;
all owned Rust remains safe.

This advances explicit PHP conversion, not full M4/M5/MVP completion. PHP root
indexes/front controllers, wider routing/access/header policy, active .htaccess
analysis, actual static/application/Nextcloud qualification, CoreX persistence/
three-way benchmarks and M0/M6 inventory, budgets, renewal, reproducible release,
service/rollback rehearsal and authorized cutover remain open. No production
service or configuration was changed.

## Checkpoint 21 — explicit disposable behavioral comparisons

Extend the manifest verifier to exercise bounded deterministic uploads and
WebDAV mutation sequences against independently provisioned test instances.
The command's `--disposable` flag and root `disposable = true` must agree before
either target is dialed. Default invocations still permit only bodyless
GET/HEAD/OPTIONS. Known application methods are explicit; CONNECT, TRACE and
unknown methods remain unsupported.

Request bodies are exact UTF-8 or canonical standard padded Base64, mutually
exclusive and limited to 64 KiB decoded per case inside the existing 1 MiB
manifest. Framing comes from the exact byte count. All cases, headers, encodings,
methods, target URLs and TLS trust material are validated before network work.
Existing strict status/header/body comparisons, request/run deadlines, physical
IO cancellation, no redirects/retries/cookie jar and report redaction remain
in force. Reports include the requested disposable-mode flag, not body values.

Ordinary local socket fixtures prove independent PUT/GET/PROPFIND/COPY/MOVE/
DELETE sequences, explicit cleanup/absence checks, later cleanup after comparison
mismatches, CLI opt-in, exact binary bytes at the 64 KiB boundary, invalid final
cases with zero connections and body delivery through checked TLS/public SNI.
The executable disposable example passes against those fixtures. A malformed
fixture 204 initially emitted Content-Length; the verifier rejected it and the
fixture was corrected without weakening protocol validation. No tracing,
process-memory access or production endpoint was used.

The complete local run passes all **172 tests**, including eight explicitly
enabled external-runtime tests; default execution is **164 plus eight ignores**.
Formatting, strict all-target Clippy, ownership safety/negative control (ten
roots), offline release build, documentation links and diff checks pass. Audit/deny
pass: unchanged 170-package graph, 1378 RustSec advisories at
`a78282a1414d6c28cc228c4eae3570451affb0dc`, no findings or informational warnings.
Remote CI remains unverified.

The [verification contract](VERIFICATION.md#disposable-uploads-and-webdav-sequences)
documents explicit data/account/header scoping, endpoint isolation, bounded
bodies and interrupted-run cleanup. Different ports do not prove independent
storage; there is no application transaction, automatic cleanup or rollback.
Large/resumable uploads, dynamic authentication and actual application behavior
still need dedicated fixtures.

This advances M5 safe mutation handling, not full M5/MVP completion. Actual
static/application/PHP/Nextcloud qualification, broader source conversion and
active .htaccess analysis, CoreX persistence/three-way benchmarks and M0/M6
inventory, budgets, renewal, reproducible release, service/rollback rehearsal
and authorized cutover remain open. No production service or configuration was
changed. No dependency or feature changed; all owned Rust remains safe.

## Checkpoint 22 — offline release reproducibility and protected evidence

Add an original Python-stdlib release checker that archives one explicit committed
revision and performs two sequential offline release builds with separate source
and empty target directories. It uses at most two Cargo jobs, disables incremental
compilation/compiler wrappers and fixes commit-derived SOURCE_DATE_EPOCH, locale,
timezone and Rust/native source-path identities. No existing target artifacts or
uncommitted files enter the build. Rustup is optional: installed distro Rust/Cargo
must match the exact pinned release, and no compiler/package is installed.

The create-new 0700 evidence directory retains the source archive, checker bytes,
two executable artifacts, compiler logs and JSON report. Non-executable evidence
is 0600; artifacts are 0700. The report binds source/checker/lockfile/toolchain-file
and Rust/Cargo executable hashes plus host/native-tool versions. A build failure,
identity mismatch or incomplete pair cannot pass. Temporary build trees are
removed. Registry sources, Cargo configuration, compiler support libraries,
native tools and the host remain trusted; this is same-host clean-build evidence,
not independent toolchain validation or complete hermeticity.

The final checker builds application commit
`4028969ab412a3814692fb8eec2c2f7d78a4d9c0` twice. Both artifacts are
**10,088,240 bytes**, SHA-256
`cdb4bfc7e064bd76a0c129e408a878f5b8fba72178db1b16be558fcbcb557f04`.
Builds take approximately 111 and 109 seconds. Both artifacts pass `--version`
and the shipped example's schema-only check. The exact checker/archive hashes,
recipe and evidence location are in [REPRODUCIBLE_BUILD.md](REPRODUCIBLE_BUILD.md).
This names the tested application revision explicitly; later commits must be
rebuilt before claiming the same release evidence.

Qualification also checks archive traversal/link/special-file rejection, existing
output preservation, unknown revision rejection without output, archive exclusion
of private/build/Git state, evidence modes, retained checker-byte hashes and
temporary-tree cleanup. The initial assumption that Rustup was available failed
before compilation; the checker was corrected to use the host's verified Mageia
Rust/Cargo packages. A preliminary pair and the final wrapper-disabled recipe
both pass independently; their recipe/artifact identities are kept distinct.

The complete applicable test run passes **172 tests**, including all eight
external-runtime cases; default execution remains **164 plus eight ignores**.
Ownership safety/negative control passes for ten owned roots. Strict all-target
Clippy, both offline release builds, formatting,
documentation-link/diff checks and audit/deny pass. No dependency/feature changes:
170 packages, 1378 RustSec advisories at
`a78282a1414d6c28cc228c4eae3570451affb0dc`, no findings or informational warnings.
Remote CI remains unverified.

This advances the offline reproducibility requirement, not full M6/MVP release
qualification. Actual site/application/PHP/Nextcloud qualification, wider source
conversion and active .htaccess analysis, CoreX persistence/three-way benchmarks,
M0 inventory/budgets, certificate renewal, service/rollback rehearsals, release
notice packaging and authorized cutover remain open. Nothing was installed,
started or changed in production. All Zubio-owned Rust still forbids unsafe code.

## Checkpoint 23 — actual CoreX identity, persistence and proxy qualification

Locate the clean CoreX Go checkout and its existing 0.53.10 release artifact.
A bounded read-only capture verifies that the deployed executable matches that
artifact byte-for-byte (88,826,018 bytes). Retain executable/source hashes and
Go build metadata privately; `vcs.modified = true` explicitly prevents treating
the recorded revision alone as complete source identity. No CoreX source or
configuration was modified, compiled or pushed.

Use the user's explicit API/SSH testing authorization for bounded functional
checks. Public HTTPS health succeeds, missing authentication returns 401 and the
supplied environment key returns 859 models without exposing credentials or
response values. Actual TCP/Unix listener ownership and three sequential requests
on each connection prove persistence and matching response hashes. Public-vhost
association to the verified Unix instance remains unresolved; two other observed
socket paths remain unavailable and are not used as replacement endpoints.

The checkpoint-22 reproducible Zubio artifact runs on fidelity. Two temporary
non-root loopback TLS processes proxy the same actual CoreX instance over TCP
and Unix, preserving four paired health/version/models/auth cases per transport.
Both private pools show one successful connection and three reuses. Fixture
certificate verification stays enabled. Both processes stop gracefully and all
temporary binary/runtime/config/key files are removed. A fresh SSH observation
confirms cleanup and all three original CoreX processes still running. No live
service, listener, socket lifecycle or application configuration was changed.

Add an explicitly ignored, original safe-Rust application fixture using that
exact executable, fresh owned configuration/socket/log paths and a cleared child
environment. Providers, database, Redis, polling, credits and Realtime are disabled;
only a disposable key is supplied. Parameterize direct/proxied behavior over TCP
and Unix, with checked TLS HTTP/1.1 and HTTP/2 sharing each HTTP upstream pool.
Seven proxied requests use one connection/six reuses. Verify authentication,
health/version/models, response completion, 502 while the owned backend is stopped,
separate TCP refusal/Unix-not-found counters and recovery after its restart/rebind.
Graceful shutdown is checked, with bounded process-group cleanup on failure.

Source and runtime evidence correct two fixture assumptions: CoreX simple auth
deliberately makes model listing public, so chat completions exercises missing/
valid credentials; an authenticated empty POST reaches a plain-text 400 parser
response rather than a JSON error. Preserve exact response bytes/JSON semantics,
not an invented common error schema. The first startup attempt hit the existing
fixture deadline; startup diagnostics now include owned stderr, without extending
the deadline. The targeted final test and full parallel suite both pass.

The complete applicable run passes **173 tests**, including all **nine** external
cases; default execution is **164 plus nine ignores**. Ownership safety/negative
control passes for ten crate roots; strict all-target Clippy, offline release build, formatting,
documentation-link/diff checks and audit/deny pass. The Cargo graph/features are
unchanged: 170 packages, 1378 RustSec advisories at
`a78282a1414d6c28cc228c4eae3570451affb0dc`, no findings/informational warnings.
Remote CI remains unverified. The CoreX checkout stays clean and all 137 protected
Apache snapshot files retain their hashes.

Contracts, private evidence indices and repeatable test command are in
[COREX_QUALIFICATION.md](COREX_QUALIFICATION.md). This advances M0/M3/CoreX target
qualification, not full MVP completion. Actual AI streaming/Realtime/disconnect
workloads, the fair three-way benchmark, source/backend/permission association,
production budgets and intended-instance restart qualification remain open, as
do Nextcloud/custom PHP/static application qualification, remaining conversion,
renewal, service/rollback, notice packaging and authorized cutover gates.

## Checkpoint 24 — selected-model CoreX SSE through both live transports

Use the user's explicitly selected `fireworks/deepseek-v4p1-flash-1017` for three
bounded inferences: public HTTPS API and temporary loopback Zubio TLS listeners
on fidelity over the identified TCP/Unix CoreX instance. The same synthetic
prompt requests exactly `zubio-ok`, temperature 0, streaming/usage and a maximum
32 completion tokens. All responses are 200/text-event-stream and deliver the
exact eight-byte answer, stop, usage and terminal DONE. Public/TCP/Unix report
25/26/25 completion tokens. Different reasoning/event metadata is expected for
independent generations; it is not treated as transport performance evidence.

TCP/Unix observe 28/27 separate reads/events, with answer bytes arriving before
DONE in a later read. A health request then succeeds on the same frontend TLS
socket. Each private pool shows one connect, one reuse, two completed responses
and zero active requests. The owned processes stop gracefully and all temporary
binary/config/runtime/key/certificate files are removed. Existing CoreX/public
listener/service configuration stays unchanged. No inference data is replayed
from production; no key, answer/reasoning/event payload or URL/header value is
printed or copied into the checker reports.

Add an original standalone Python-stdlib checker for this explicit application
corpus: numeric target independent of public HTTPS Host/SNI, checked trust,
one inference and persistent health, no redirects/retries/cookies, finite SSE
states, byte/event/output/token assertions and a create-new 0600 report reserved
before any network work. A Linux process timer bounds all network phases at
45 seconds, including continuously progressing streams. Reports bind input
identities and expose bounded structural/timing/usage metadata without values.
No Cargo dependency, feature or runtime implementation changes.

Seven original network-free tests cover every byte split, UTF-8 fragments,
CRLF/comments/multiline data, coalesced-versus-incremental observation, malformed
data/limits, truncation/duplicate/DONE states and input/output rejection before
dialing. Add these tests to the existing Python-enabled CI job and ignore Python
cache artifacts. A separate owned TLS fixture sends valid SSE then 451 progress
heartbeats: the checker rejects it at **45.05 seconds**, creates a failed report,
closes physical IO and opens exactly one connection. It makes no real inference.

The full applicable Rust run passes **173 tests**, all **nine** external cases
enabled; default execution remains **164 plus nine ignores**. All seven Python
tests, ownership safety/negative control (ten roots), strict all-target Clippy,
offline release build, formatting, documentation-link/diff checks and audit/deny pass. Unchanged graph:
170 packages, 1378 RustSec advisories at
`a78282a1414d6c28cc228c4eae3570451affb0dc`, no findings or informational warnings.
The exact live checker hash matches the source file. Remote CI remains unverified.

The repeatable command, bounds, evidence indices, measured stream observations
and limitations are in [COREX_QUALIFICATION.md](COREX_QUALIFICATION.md). This
advances actual CoreX AI/SSE qualification, not full MVP completion. The wider
AI/Realtime/disconnect corpus, fair three-way benchmark and source/backend/
permission association remain open, together with production budgets,
Nextcloud/custom PHP/static qualification, remaining conversion, renewal,
service/rollback, notice packaging and authorized cutover gates. All owned Rust
continues to forbid unsafe code.

## Checkpoint 25 — HTTP/1 disconnect cancellation and measured pool waits

Observe fatal client read errors while HTTP/1 upstream work is pending, for
ordinary HTTP/FastCGI exchanges and WebSocket handshakes. A completed request
body previously stopped read polling, so a reset client could retain a waiting
slot until the queue deadline. Reset observation now drops that pending work.
Clean write-half closure still permits its response. Bounded read-ahead preserves
pipelined bytes without dispatching speculative requests; once its header-byte
budget fills, existing queue/progress deadlines bound further waiting.

Private pool status adds successful, timed-out, cancelled and rejected queue
outcomes, total wait nanoseconds and lifetime maximum wait. Fast paths do not
start a clock. Waiting ends before dialing, dropped acquisitions account for
cancellation, and aggregate duration saturates. The same accounting covers HTTP
and raw/FastCGI acquisitions without changing their admission/retry policies.
[CONFIGURATION.md](CONFIGURATION.md) defines snapshot and duration semantics.

Original TCP/Unix wire tests verify queue completion/rejection, distinct timeout
and reset cancellation for ordinary requests and upgrades, valid half-closed
clients, and a pipelined 32 KiB body exceeding the read-ahead budget with exact
bytes preserved. The full run also exposed an existing restart-fixture bind
failure. That fixture chose an automatic client-range TCP port before reserving
it after shutdown, leaving an allocation gap. Initial backend endpoints now use
the guarded allocator outside that range; refusal/restart errors identify their
phase. The test retains concurrent workloads and does not retry failed binds.
See [ADR_PROCESS_FIXTURES.md](ADR_PROCESS_FIXTURES.md).

The applicable full run passes **175 Rust tests**, including all **nine** external
cases; default execution is **166 plus nine ignores**. The focused proxy run
passes all 25 cases with real CoreX enabled. Ownership safety/negative control
passes for ten crate roots, strict all-target Clippy and formatting/diff/document
link checks pass. The offline optimized release build passes. Advisory/license/source checks pass with the unchanged graph:
170 packages, 1378 RustSec advisories at
`a78282a1414d6c28cc228c4eae3570451affb0dc`, no findings or informational warnings.
Remote CI remains unverified. The build uses one job after parallel linkers
stalled under observed development-host filesystem pressure; no system setting
or unrelated process is changed.

This advances M2/M3 cancellation/resource evidence and supplies queue measurements
for the forthcoming CoreX comparison. The fair target benchmark, production
budgets, actual application/site qualifications, remaining conversion, renewal,
service/rollback, notice packaging and authorized cutover gates remain open.
No production configuration/service changes or upstream source copying occurs.
All owned Rust continues to forbid unsafe code.

## Checkpoint 26 — repeatable controlled CoreX three-way comparison

Add an original Python-stdlib harness that stages inspected existing binaries,
starts one isolated dual-transport CoreX instance and an owned loopback provider,
and compares Apache/TCP, Zubio/TCP and Zubio/Unix. It exercises CoreX's normal
authenticated chat handler with small answers, 1 MiB uploads and 1 MiB downloads.
No CoreX compilation/source changes, real inference, production credentials or
service changes occur. Executables/keys/runtime paths and timed evidence use
private tmpfs paths; verified reports/logs are archived afterward.

Independent spawned client processes verify TLS/name/ALPN, exact application
content and finish reason, with separate warm/fresh modes and synchronized
warmup. The final run holds connection lifetimes non-binding and checks actual
frontend/native backend connect/reuse behavior. A preliminary full run exposed
the native default 1,000-request lifetime binding warm-small cases; it is archived
and excluded from the published comparison. Final assertions reject that policy
mismatch instead of silently treating reconnections as a warm baseline.

The final **54 trials** complete **90,889 measured requests**, **432 warmups** and
**zero response failures/unexpected provider requests**, at two clients and at
least two seconds per trial, three repetitions with rotated proxy order. Native
warm cases reuse existing connections for all 39,766 requests; fresh cases open
21,629 connections for 21,629 requests. Native queue durations/outcomes are zero
at this offered concurrency. Apache warm cases each observe two backend source
ports; two fresh trials demonstrate source-port recycling, so no exact accept
count is inferred from distinct ports. Apache queue timing stays unavailable.

[COREX_BENCHMARK.md](COREX_BENCHMARK.md) records binary/source/report identities,
configuration, methodology, repeated throughput/percentile ranges, CPU/RSS/FD,
client/provider headroom and remaining gates. Its
[54-row numeric export](COREX_BENCHMARK_RESULTS.csv) preserves separate user/system
CPU and per-trial measurements. TCP/Unix throughput median changes range from
−1.4% to +2.8%, with overlapping repeated ranges. No general Unix advantage or
production capacity/resource budget is established. Streaming/restart-load and
fidelity workload qualification remain required.

All **nine Python tests** pass, including the two new original local-provider
tests covering real wire reuse, exact large-body content, rejected credentials,
corpus/quantile bounds and generated Apache path controls. The completed run
checks every measured response, policy assertion and source hash. The CSV and
published table are checked against the protected raw report; private archive
file hashes/modes and child/runtime cleanup are checked. Rust source, Cargo graph
and features are unchanged from checkpoint 25. Its 175 tests, compiler safety
negative control, Clippy, optimized build and dependency checks remain applicable.
Remote CI remains unverified. All owned Rust continues to forbid unsafe code.

This advances M0/M3 benchmark tooling and measured development-host evidence.
Target endpoint/permission association, accepted budgets, remaining application/
conversion/renewal/service/rollback/notice and reviewed cutover gates remain open.

## Checkpoint 27 — controlled three-way comparison on fidelity

Read-only capability checks identify installed Apache 2.4.62/required modules,
Python 3.9.25, current capacity and private executable tmpfs support. Both
original provider wire tests pass on that interpreter. A fresh one-second sample
observes 0.56% aggregate CPU use and zero I/O wait before staging; run-start load
is 0.11/1.92/1.80 on 16 logical CPUs. No package or system setting is changed.

Run the unchanged harness with one client/nice 10 against a new isolated CoreX
instance on the target, using exact hash-matched existing CoreX 0.53.10 and the
same optimized Zubio artifact as checkpoint 26. Installed target Apache supplies
the baseline executable/modules with an original private fixture configuration.
All actors use the owned loopback provider and checked TLS 1.3/HTTP1, not real
inference, production application data/configuration or a production API key.

All **54 trials** complete **42,217 measured requests**, **216 warmups** and
**zero response failures/unexpected provider requests**. Three repetitions
rotate proxy order, with at least two seconds/20 samples per trial. All actual
connection-policy assertions pass: 18,992 native warm requests reuse one existing
connection with no new connects; 9,764 native fresh requests each open one.
Native queue waits/outcomes are zero at this concurrency. Apache warm trials
observe one source port and fresh requests each have a distinct port within
their trial. Port identities remain distinct from instrumented kernel accepts;
Apache queue timing remains unavailable.

[COREX_TARGET_BENCHMARK.md](COREX_TARGET_BENCHMARK.md) and its
[54-row numeric export](COREX_TARGET_BENCHMARK_RESULTS.csv) record repeated
throughput/percentiles, separate user/system CPU, RSS/FD, generator costs,
connections, source identity and limits. Keep this one-client target cohort
separate from the two-client local cohort. TCP/Unix median throughput changes
range from −1.1% to +5.5%; fresh uploads have non-overlapping observed three-trial
ranges, while the other five workload/mode ranges overlap. No general transport
advantage or production capacity/budget is established.

Transfer only owned evidence through a bounded archive, rejecting links/devices/
escaping paths, oversized members and unexpected permissions. All 205 evidence
files/14,965,618 bytes match remote hashes/sizes and private modes. Exact harness/
provider snapshots and controller/capability/compatibility/cleanup reports stay
protected. After verification, a fresh SSH check observes zero owned fixture
children, removes the complete owned temporary directory and sees three CoreX
processes running. No production process, listener, configuration, socket
lifecycle or permission is changed. No syscall tracing/fault injection is used.

The complete target run qualifies the unchanged harness on Python 3.9, so its
documented minimum is updated; CI remains configured for 3.12. Local nine Python
tests and published numeric/table/source/archive checks pass. Rust source,
features, dependency graph and optimized executable are unchanged from the
checkpoint-25 validation of 175 tests, ten owned crate roots/negative control,
strict Clippy, optimized build and dependency checks. Remote CI is unverified.
All owned Rust continues to forbid unsafe code.

This advances M0/M3 controlled target evidence. Representative production
configuration/mix, endpoint/service-user/socket association, sustained streaming/
restart/backpressure, accepted budgets and remaining application/conversion/
renewal/service/rollback/notice/independent-review/cutover gates stay open.

## Checkpoint 28 — disposable Nextcloud and target PHP evidence

Read-only target inventory distinguishes running PHP-FPM 8.2.35/8.3.36 services,
four pool files and socket ACL metadata. Named-user ACLs mean root ownership/
0660 alone does not establish access failure. Existing native effective-access
preflight is already appropriate; no permission workaround or production change
is needed. Actual application-vhost-to-pool association remains open.

Authenticate the official Nextcloud 34.0.2 archive with its publisher signature
in a private pinned keyring; hash-check the identical archive on fidelity.
Its version-file hash matches the previously observed installed code. Original
bounded extraction preserves the vendor's 118 internal license symlinks while
rejecting escaping/special/hardlink members and existing configuration. Four
network-free archive tests cover these boundaries.

Create a fresh offline SQLite instance with generated user/password, private
configuration/data/session/upload directories and the target's installed PHP
8.3.36. Use original private Apache configuration and the unchanged optimized
checkpoint-25 Zubio executable. All actors run unprivileged/nice 10 using only
owned loopback listeners/new sockets. The password enters the CLI shim via stdin,
not OS arguments; no production data/configuration/credentials are copied.

The final controlled run passes **88 cases**: 44 baseline and 44 candidate.
Both Nextcloud paths share the same Apache/FPM application backend; only the
candidate adds Zubio's whole-site fallback before Apache. Checked TLS 1.3/HTTP1
covers status, HTTPS redirects, login GET/CSP/cookie presence, DAV discovery,
protected paths, unauthenticated rejection, authenticated disposable DAV writes,
dot/config/key/backup filenames, exact 2 MiB binary transfer, range and conditional
reads. A separate native FastCGI hostname verifies forms, PATH_INFO, authorization,
httpoxy protection, sessions and unknown-length multipart bytes. See
[NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md) and its
[88-row case export](NEXTCLOUD_FIXTURE_RESULTS.csv) for exact inputs and limits.

Fixture development exposes Apache's conventional PATH_TRANSLATED handling
requiring a different FPM profile from the native adapter's fixed script mapping.
Separate Apache `cgi.fix_pathinfo=1` and native `cgi.fix_pathinfo=0` pools pass
without weakening the PHP-extension guard. Correct an older real-test typo
(`cgi.fix_path_info`) and assert the effective zero value from the running PHP
script. The application's Nextcloud paths both retain the Apache profile.

Archive all attempts privately, including configuration/context/compatibility
failures during fixture development. The successful report is identified in the
fallback document. All **114 payload files/315,197 bytes** match recorded sizes,
hashes and private modes. Final native counters show 44 completed requests,
zero active requests/spool reservations/queue waits/connect failures, 39 complete
Apache responses (one connect/38 reuses) and five native FPM responses. A fresh
SSH check finds zero owned children and removes the entire owned namespace after
evidence verification. Production services/listeners/pools/permissions remain
unchanged; no syscall tracing or kernel fault injection is used.

The corrected fixture passes **175 Rust tests with all nine external-runtime
tests enabled**, ten owned crate-root/unsafe compiler-negative-control checks,
strict Clippy, formatting and the optimized build. All **13 Python tests** pass.
The refreshed audit checks 170 packages against 1,378 advisories at RustSec
revision `3279c99911354c400e1d41e47c7d60e39258b147`, with no findings/warnings;
dependency license/ban/source checks pass. Cargo graph/features and the optimized
executable remain unchanged. Remote CI remains unverified; all owned Rust still
forbids unsafe code.

This advances M0/M3/M4 evidence without completing their deployment gates.
HTTP2 application checks, form login/logout/CSRF/cookie semantics, resumable
uploads/sync clients, alias/identity and broader DAV assertions, lifecycle/
backpressure, actual deployed apps/configuration and the real custom PHP site
remain open, together with budgets, static/Next.js migration, renewal, systemd,
rollback, notices, independent review and separately authorized cutover.

## Checkpoint 29 — Nextcloud sessions, CSRF and resumed chunk uploads

Extend the original disposable checker against the same vendor Nextcloud 34.0.2,
target PHP-FPM 8.3.36, installed Apache 2.4.62 and optimized Zubio identities.
The successful target run passes **134 cases**, 67 per side: the previous 88
plus twelve chunk-upload and eleven session cases per side. No production
application configuration, credentials or user files are loaded or changed.

Browser-style HTTP flows require secure/HttpOnly/SameSite session cookies,
invalid-CSRF login rejection with a subsequent unauthenticated cookie-only API
check, successful form login and authenticated page/user identity. Obtain the
authenticated page's fresh token rather than reuse the pre-login token. DAV
rejects the missing token and succeeds with the authenticated token. Logout
revokes the saved pre-logout cookie set. Public-origin redirect checks are bounded
and preserve Nextcloud's actual 303 semantics; these are not JavaScript UI tests.

The version-matched v2 upload corpus sends the final 53,261-byte chunk first,
then the 5 MiB first chunk on a new verified TLS connection. Intermediate GET
is denied; MOVE assembles 5,296,141 exact bytes with matching SHA-256. The upload
collection disappears. A second upload to the same destination is explicitly
cancelled after its first chunk; its collection disappears and the completed
file remains byte-identical. All disposable application folders are removed.
Only fixture HTTP/response/per-file spool limits increase to 8 MiB (aggregate
spool 16 MiB/two uploads); production defaults are unchanged. Local SQLite/
filesystem behavior does not qualify external storage or real sync clients.

Strengthen DAV assertions to require the exact public href and successful
length/ETag properties. Add three local oracle/process tests: reject wrong
origins/hrefs/lengths, missing/duplicate tokens and weakened cookie flags, and
prove that whole-deadline exceptions terminate/reap the owned console child and
close stdin. Close the TLS wrapper if ALPN validation fails. All **16 Python
tests** pass, including the existing stream/provider/archive suites.

Preserve all three controlled attempts in a private archive: initial fixture
expectations required correcting the redirect status and post-login token
lifecycle. The final exact checker/fixture/probe/helper sources, all 61 payload
files/252,213 bytes, recorded hashes/sizes and private modes verify locally.
See [NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md#sessions-and-resumable-uploads--checkpoint-29)
for report/content identities and the separate
[134-case export](NEXTCLOUD_SESSION_UPLOAD_RESULTS.csv). Native counters show
67 completed requests, 62 complete Apache responses on one connection/61 reuses,
five native FPM responses, zero partial/active requests/spool reservations/queue
waits/connect failures. After graceful cleanup a fresh SSH check confirms zero
owned children/empty runtime and removes the complete temporary namespace.

Rust source/tests, features, Cargo graph and the optimized executable are
unchanged from checkpoint 28; its 175 fully enabled Rust tests, ten owned roots/
compiler negative control, strict Clippy, optimized build and dependency checks
remain applicable. No upstream implementation is copied and all owned Rust
continues to forbid unsafe code. Remote CI remains unverified.

This advances M3's actual-application evidence. HTTP2 with this application,
actual sync clients/production-size upload policy, aliases/spoofed identity,
restart/cancellation/backpressure and actual deployed apps/profile still need
qualification. Static/Next.js/custom-PHP migration, accepted budgets, renewal,
systemd, rollback, notices, independent review and authorized cutover remain open.

## Checkpoint 30 — full disposable application corpus over HTTP/2

Read-only target capability checks find an installed HTTP/2-capable curl and
Apache HTTP/2 module. Extend the original checker with explicit optional
`--curl` input; stage/hash that executable and load the installed module only
into the private Apache baseline. Existing HTTP/1.1 mode remains available.
No package, production listener/configuration, service or socket policy changes.

The same Nextcloud 34.0.2/PHP-FPM 8.3.36/Apache 2.4.62/Zubio artifact passes
**268 cases**, 67 per baseline/candidate/protocol cohort. All four cohorts have
matching paired methods/statuses and the same exact-byte/semantic assertions.
HTTP/2 covers forms, sessions, authorization, unknown-length multipart input,
application status/redirects/discovery/source denial, authenticated DAV/file
names, binary/range/conditional reads, resumed chunk assembly/abort, form login,
cookie-only identity, CSRF rejection/success and logout-cookie revocation.

The original curl adapter uses TLS 1.3/certificate/name verification and explicit
owned loopback dialing while retaining public authority. Require negotiated
HTTP/2 plus one actual connect per case and HTTP/2 response framing; silent
fallback fails. Each case uses a fresh TLS connection, keeping sessions in the
application instead of relying on frontend affinity. No frontend reuse,
multiplexed-load or performance conclusion is inferred. The Apache fallback
backend stays HTTP/1.1 and native PHP uses its separate private Unix FPM pool.

Credentials/cookies/tokens go only through stdin configuration, not OS arguments.
Disable curlrc, inherited environment proxy/CA settings, redirects and retries.
Bound config/headers/request/response memory and process lifetime; pump pipes
without unbounded collection and terminate/reap on every exceptional exit.
Request-body staging uses new private 0600 files, removed after each exchange;
the HTTP/2 unknown-length case explicitly suppresses Content-Length. Preserve
repeated cookies and binary bytes; reject ambiguous lengths/bodyless data.

Three new local tests exercise protocol/connect proof, interim headers, repeated
cookies and binary bytes, malformed/oversized replies, private uploads/config
escaping and an actual overflow child requiring termination/reaping. All
**19 Python tests** pass. The successful report, 268-row export, exact tool and
source identities and remaining limits are documented in
[NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md#http2-application-parity--checkpoint-30)
and [NEXTCLOUD_HTTP2_RESULTS.csv](NEXTCLOUD_HTTP2_RESULTS.csv).

Verify all **23 private payload files/174,652 bytes**, their hashes/modes and all
five checker/fixture/HTTP2-client/shared-support/probe source snapshots. Native
counters show 134 completed requests, 124 complete Apache responses on two
connections/122 reuses, ten native FPM responses, no partial/active requests,
spool reservations, queue waits or connect failures. Graceful teardown and a
fresh independent target check leave zero owned children/empty runtime; remove
the whole owned target namespace after archive verification.

Rust source/tests, Cargo graph/features and optimized executable remain unchanged;
checkpoint 28's 175 fully enabled Rust tests, unsafe compiler negative control,
Clippy/build and dependency checks remain applicable. All owned Rust continues
to forbid unsafe code. Remote CI remains unverified.

This advances M3/M4 functional target evidence. Real sync clients, identity/alias
policy, multiplexed pressure, lifecycle/large-upload/external-storage requirements
and actual deployed application profiles remain open. Static/Next.js/custom PHP,
accepted budgets, renewal/service/rollback/notices/independent review and
separately authorized cutover still gate the MVP.

## Checkpoint 31 — concrete site selection and live source association

Recheck all **137 captured configuration files/165,669 bytes** on fidelity:
every hash and resolved alias target still matches. Capture the declared
67,454-byte MIME asset read-only into the protected logical namespace. The
current inspector still discovers 136 files/2,324 rules/123 VirtualHost
occurrences, with no syntax diagnostics and one captured file outside traversal.
TypesConfig is inside an unresolved IfModule, so the compiler correctly leaves
`mime_files` empty; the separate capture does not resolve or fingerprint it.

Use parent occurrence IDs to build a private, explicitly heuristic navigation
index, then choose an actual small static work item (scope 1198). Its bounded
tree has exactly four flat regular HTML/CSS/JS/SVG files, 45,065 bytes, with no
links/hidden entries or truncated traversal. Preserve public asset bytes/hashes/
times privately. Initial loopback TLS probes select another certificate: this
VirtualHost binds a specific local address. An unverified certificate-only
observation diagnoses that mismatch and sends no HTTP. No insecure application
request or TLS-verification bypass is used.

After independently checking the configured address belongs to fidelity,
checked TLS 1.3/Host/SNI/chain/time/name and exact configured public leaf identity
yield five successful GETs (`/` plus four known public assets), matching captured
filesystem lengths/SHA-256. Extract only public certificates with `openssl x509`;
no private key is copied. This supplies a real **Apache baseline**, not a native
static qualification. The snapshot-bound native dry run emits only a blocked
report/provenance, with 309 applicable findings and no runnable configuration.
Wildcard aliases, unresolved inherited policy and relative Options declarations
remain concrete work; source rules are not deleted or overridden to force a pass.

For the identified Nextcloud root, source scope 1745 has a literal Unix FastCGI
handler matching one captured pool. Checked TLS to its configured local address/
public Host/SNI and matching leaf returns `/status.php`: installed 34.0.2,
maintenance false, no database upgrade needed. This is one public read, with no
production authentication, write, database, `occ` or application-code execution.
Separate bounded metadata checks correlate the listening socket's master with
the current systemd unit/executable, reporting FPM **8.3.36**, with unchanged
pool-file hash. A process metadata PermissionError remains in the initial report;
the separate read-only owner check completes that association. No permission,
socket, process or service setting is changed.

[SITE_CANDIDATES.md](SITE_CANDIDATES.md) records the evidence binding, private
artifact index, actual static proposal, stronger Nextcloud source/runtime
association and unresolved custom-PHP/Node-app selections. It also separates
the six known public reads from all private metadata/config inspection. No
target files are written or actors started in this checkpoint. Reports/captures
remain private; public docs contain only redacted scope/count/hash information.

Verification checks the complete source/asset hashes, successful TLS/public body
oracles, socket/unit/pool association, private modes, blocked export and document
links. Rust/Python code, dependency graph/features and optimized executable are
unchanged from checkpoint 30; prior relevant tests/safety checks remain applicable.
All owned Rust continues to forbid unsafe code. Remote CI remains unverified.

This advances M0/M2/M3/M5 from generic fixtures toward actual site requirements.
Native static conversion/staging, effective routing/access/alias/module policy,
full application profiles, accepted budgets and remaining release/authorized
cutover gates stay open. A verified finite baseline is not a completed migration.

## Checkpoint 32 — source listener ports and host ownership

Correct an actual conversion limitation: globally keying names rejected ordinary
same-host HTTP/HTTPS pairs on distinct source ports. Both importers now use proven
literal source ports for name ownership, independently of public-origin/staging
ports. Keep same-port name/address/default precedence and unresolved identities
blocking. An unselected Apache VirtualHost on a literal other port cannot shadow
the selected one even while dormant; selecting it still requires a unique
unconditional literal Listen match. No wildcard/conditional/name override is introduced.

Share Apache's unconditional literal VirtualHost/Listen matching between native
and fallback plans. Multiple distinct global listens are supported, including a
port-only Listen covering a specific VirtualHost address. Normalize decimal port
spellings before matching, so leading zeros cannot conceal duplicate listeners/
ownership. Selected exports still require one source address/port/TLS cohort;
they cannot combine disjoint source listeners into one output implicitly.

Two new regression tests cover both dialects: select either same-named backend
on disjoint ports, keep a dormant other-port host harmless, reject combined
cohorts, preserve same-port collisions (including canonical aliases/different
addresses), wildcard names, conditional/multi-address/hostname binds, ambiguous/
missing Apache listeners and multiple nginx listens. Extend the existing TLS
test to select either side of an HTTP/HTTPS pair while preserving each side's
TLS references and original key bytes. The supplied Apache vhost manual and
nginx port/address grouping informed the independent invariant only; no source
code/comments/examples/tests were copied.

Final validation passes **177 Rust tests with all nine external-runtime tests
enabled**, ten owned roots plus unsafe compiler negative control, strict Clippy,
formatting and the optimized build. All **19 Python tests** pass. The advisory
audit checks 170 pinned packages against 1,378 advisories at RustSec revision
`3279c99911354c400e1d41e47c7d60e39258b147`, with no findings/warnings.
Reviewed cargo-deny 0.20.2 passes advisories/bans/licenses/sources; its six existing
duplicate-version warnings remain informational under the unchanged policy.
The tool was located explicitly when absent from the shell PATH. Cargo graph/
features and HTTP runtime implementation are unchanged; all owned Rust still
forbids unsafe code. Remote CI remains unverified.

Replay the exact checkpoint-31 private deployment against the unchanged protected
source using the final optimized executable. It removes 54 cross-port host
findings and adds one unresolved-binding finding; the selected static scope
retains **256** applicable issues (20 host, 169 unmapped, 66 conditional, one
site-name) and **no runnable configuration**. The source fingerprint and all
other policy findings remain unchanged. Final binary/report identities and
private artifact locations are in [SITE_CANDIDATES.md](SITE_CANDIDATES.md).
Intermediate build/replay evidence is retained separately and is not relabeled
as the final result.

This advances M5's real-source selection handling. Actual static/wildcard/module/
inheritance qualification, selected application/custom-PHP suites, budgets and
remaining deployment/recovery/review/authorized-cutover gates remain open.
No production request or target-host mutation occurs in this checkpoint.

## Checkpoint 33 — source-bound positive module conditions

Inspection confirms zero `${...}` references/Define declarations in the real
capture; runtime rewrite/log/header expressions cannot be resolved by literal
substitution. Implement an explicit observed-module path instead. New optional
`migrate apache --apache-modules FILE` accepts bounded strict source-bound JSON,
not arbitrary boolean condition decisions. It never invokes Apache/a DSO.

Resolve only an observed positive symbol with an earlier eligible literal global
LoadModule. No absence, source-filename alias, late/local load, static-only or
unknown outer-context assumption. Negating a proved-present symbol can establish
a false branch; skip its children/includes while binding the complete enclosing
file hash. Discovery preserves original parents/include chains. Compilation
uses a separate effective view, retaining active auth/unknown policy mapping
requirements. LoadModule behavior gets no new native-equivalence mapping.

Validate schema/digests/unique symbols and the exact fresh unresolved source
fingerprint; reject diagnostics/stale input before resolution. Both bounded
passes check common source/MIME identities/hashes. Final binding includes exact
evidence bytes, condition/load links and active MIME/include inputs. Reports/
Debug omit raw facts/source/MIME values. The evidence is trusted operator input:
server/observation hashes are audit references, not remote attestation or proof
of observation truth. [ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md) and
[MIGRATION.md](MIGRATION.md#source-bound-observed-apache-modules) define this
boundary, input format and limitations.

Five new tests cover source/asset/hash/provenance binding, stale/oversized/
duplicate/override rejection, no absence/alias/order/context guessing, inactive
includes, CLI redaction/namespace checks and effective policy ownership. Extend
the reviewed real Apache fallback test to obtain its own disposable module
observation and compare guarded behavior plus the existing ten file/auth/client-IP
cases. No production configuration or data is used by that test.

Final validation passes **182 Rust tests with all nine external-runtime tests
enabled**, ten owned roots/unsafe compiler negative control, strict Clippy,
formatting, optimized build and **19 Python tests**. Audit checks 170 pinned
packages against 1,378 advisories at RustSec revision
`3279c99911354c400e1d41e47c7d60e39258b147`, with no findings/warnings.
Cargo-deny passes advisory/ban/license/source checks with the same six expected
duplicate-version warnings. Dependency graph/features are unchanged; all owned
Rust continues to forbid unsafe code. Remote CI remains unverified.

A fresh read-only installed-binary module query reports **94 modules**, with all
137 captured config hashes/alias targets verified before and after. Its source-
bound facts resolve **11 true conditions**, capture/fingerprint the 67,454-byte
MIME asset, and retain 136 config files/2,324 rules with no syntax diagnostics.
No actual target false condition is proved. The ordinary unresolved fingerprint
remains unchanged; evidence-aware inspection has a distinct fingerprint.

The optimized converter rejects the old deployment binding. An explicitly
rebound replay still emits **no runnable file**, retaining **245** applicable
static findings: 20 host, 173 unmapped, 48 conditional, three variable and one
site-name. Active children expose their own unresolved behavior rather than
silently gaining support. [SITE_CANDIDATES.md](SITE_CANDIDATES.md) records exact
binary/evidence/report identities and separate debug/stale/final evidence.
No production HTTP request, persistent service/configuration/permission change
or application-code execution occurs; only the administrative module query is added.

This advances M0/M5 module evidence, active MIME binding and effective-scope
handling. Filename aliases, other conditions/module defaults, inherited/static
and application policy, accepted budgets and remaining release/cutover gates
remain open. These observations do not identify the running master's cached DSO
bytes or qualify the complete production deployment.

## Checkpoint 34 — bounded source hostname ownership

Separate name analysis from literal native/fallback emission. Normalize Apache
site-local canonical name scheme/decimal-port hints, requiring public origin to
preserve explicit hints. Reject malformed authority, schemes and permissive port
garbage. Ownership continues to use the actual VirtualHost port, so changing a
canonical port cannot conceal a same-port conflict.

Analyze literal and restricted Apache `*.DNS` suffix aliases for unselected
scopes. Preserve apex/label boundaries, case folding and multiple-label matching.
Attribute known overlaps to involved scopes; unrelated selected scopes may
proceed. Unknown syntax/bindings, conditional aliases and unsupported identity
contexts remain global blockers. Selected wildcard sites remain blocked for
native and explicit fallback. Legacy section identity can prove separation
without clearing its review/selected-listener gate. Bound wildcard comparisons
at 100,000 and fail the complete selection on exhaustion.

Five new regression tests exercise original canonical/origin, suffix overlap,
scoping/unknown context, legacy review and resource-limit fixtures. Extend the
TLS regression and the reviewed real Apache ten-case fallback comparison with
canonical scheme/port handling. The supplied Apache core/vhost implementation
informs semantics only; nothing is copied. Exact boundary and limitations are
in [ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md).

Final validation passes **187 Rust tests**, all nine external-runtime tests
enabled with zero ignored, ten owned crate roots/unsafe compiler negative
control, strict Clippy, formatting, optimized build and **19 Python tests**.
Audit checks the unchanged 170-package graph against 1,378 advisories at RustSec
revision `3279c99911354c400e1d41e47c7d60e39258b147`, with zero findings/warnings.
Cargo-deny passes with its six existing duplicate-version warnings. All owned
Rust still forbids unsafe code; dependencies/features and HTTP runtime are
unchanged. Remote CI remains unverified.

Verify captured config/MIME bytes and replay the identical private deployment
with the final optimized binary. Source, evidence and inspection hashes stay
unchanged. Applicable findings fall from 245 to **229**: four host-selection,
173 unmapped-rule, 48 conditional, three variable and one site-name. No runnable
configuration is emitted. Preserve the controller's failed preliminary attempts
separately; their local schema/path/exit-code assumptions are corrected before
the final replay. Final binary/report hashes and private evidence locations are
in [SITE_CANDIDATES.md](SITE_CANDIDATES.md).

This advances M5 source identity handling. Actual selected wildcard/static and
application qualification, accepted budgets and release/recovery/cutover gates
remain open. No production request or target-host mutation occurs.

## Checkpoint 35 — reconcile parsed source coverage

Investigating remaining filename-style module guards exposes an inventory gap
before any condition support is widened. Two bounded non-serving installed
Apache syntax-test dumps are identical: 134,373 bytes, 2,158 directive entries,
124 positively named files and 125 VirtualHost occurrences. The previous local
inspection has 123 occurrences. One omitted 1,105-byte configuration file
contains the two extra sites; unchanged hashes for the already captured files
could not detect that omission. No activation time is inferred for the file.

Preserve the earlier snapshot and capture a larger private one: **138 config
files/166,774 bytes**. The original 137 file hashes/alias targets stay unchanged;
the additional file is verified around the second syntax-test query. A fresh
module query verifies all 138 config files before/after; a final separate read
verifies those plus the MIME asset (139 files). The preliminary final-byte check
used a local snapshot identity for a remote MIME alias; retain its failure and
use the original asset receipt for the successful final check.

Verify all 137 old/138 new logical config copies locally, with no symlinks and
unchanged old snapshot bytes. The artifact-mode check corrects one new navigation
index's default permissions; all new snapshot/query directories and files then
verify as 0700/0600. Target permissions are unchanged.

Implement an original bounded positive-file coverage checker with exact path
spellings, location/section validation, fixed input/work limits, argument/path
redaction, no-follow regular-file reads and private create-new output. It detects
the old manifest's missing file and accepts the larger manifest. Missing dump
entries never establish inactive files or false guards; reports always keep
`qualifies_policy` and `deployable` false. The checker never runs Apache or
supplies compiler condition overrides. The reference mod_info implementation
informs format/elision boundaries; no code/comments/examples/tests are copied.
See [ADR_APACHE_PARSED_COVERAGE.md](ADR_APACHE_PARSED_COVERAGE.md).

Five new Python tests cover real failure modes: omitted/aliased files, no lexical
symlink-path equivalence, private/redacted output, malformed/deep/oversized input,
overwrite/symlink/nonregular-file rejection and exit status. The complete Python
suite passes **24 tests** with resource warnings treated as errors. Rust/runtime,
Cargo graph and unsafe policy are unchanged; their last complete validation is
checkpoint 34's 187 Rust tests and safety/dependency checks. No redundant Rust
rebuild or full-suite claim is made for these Python/inventory changes.

Fresh inspection has **137 files/2,344 rules/125 VirtualHost occurrences**, one
captured config outside traversal and no syntax diagnostics. All 125 site
file/line keys and multiplicities match the parsed dump through recorded aliases;
this does not compare arguments or establish effective request policy. Fresh
94-module evidence still resolves 11 true symbol conditions/binds the MIME asset
under a new fingerprint. Map the same source locations/include chains: static
1198 → 1218 and Nextcloud 1745 → 1765. Reject the old deployment binding before
explicit rebinding; the static proposal still has **229 findings and no runnable
file**. [SITE_CANDIDATES.md](SITE_CANDIDATES.md) records new hashes/private evidence.

This closes the observed capture gap and advances M0/M5 evidence coherence.
Filename guards, selected site/application policy, accepted production budgets
and full release/recovery/cutover qualification remain open. No production HTTP
request, persistent service/configuration/permission change or target listener
is introduced; SSH work is read-only configuration capture/diagnostic queries.

## Checkpoint 36 — observed module filename identity

Implement strict schema-2 alias facts while preserving schema-1 source
fingerprints. Each filename alias needs an observed positive symbol, exact
first eligible literal global LoadModule path, matching server identity and
DSO/probe digests. Reject ambiguous/version-confused/unbound input; keep aliases,
symbols and load values out of report/Debug output. Reports expose only counts
and ordinal proof links. Actual source order, unknown outer contexts and active
application/security rules retain their separate gates. There is no absence
inference or arbitrary conditional override.

Build an original isolated identity probe. With reviewed components and no
production config/keys/application data, test both filename and exported symbol
before and after exactly one target LoadModule. Both must transition from
absent to present. Quote literal config paths, run unprivileged in syntax-test
mode without Listen, bound spec/components/output/time, verify component bytes,
reap/refuse remaining owned process groups and remove runtime storage. Output
is private/create-new. Zubio's inspector never invokes a server or loads a DSO.
No reference implementation/comments/examples/tests are copied.

Three new Rust tests cover alias source-order/path/case/schema/provenance,
binding and redaction. Five new Python tests cover both-polarity identity
controls, injection, changed component bytes, namespace cleanup, output/deadline/
descendant cleanup and diagnostic redaction. Extend the existing real Apache
fallback test with its own observed alias proof; the same ten file/auth/client-IP
cases pass. Full validation passes **190 Rust tests with all nine external-runtime
tests enabled and zero ignored**, ten owned roots/unsafe compiler negative
control, strict Clippy, optimized build, formatting and **29 Python tests** with
resource warnings treated as errors. Audit checks 170 pinned packages against
1,378 advisories at RustSec revision
`3279c99911354c400e1d41e47c7d60e39258b147`, with zero findings/warnings.
Cargo-deny passes with the same six duplicate-version warnings. Dependencies/
features and HTTP runtime code are unchanged; owned Rust continues to forbid
unsafe code. Remote CI remains unverified.

On fidelity, the final SSL proof and four additional direct probes all pass.
Candidate names only propose a measurement; no naming convention establishes
identity. All disposable target namespaces are removed. The final full-config
94-module query verifies **146 paths** before/after: 138 configs, MIME asset,
Apache executable, five probed DSOs and one prerequisite DSO. Source bytes,
installed executable and module-list hashes stay unchanged. This does not prove
the running master's cached DSO identity or native-code safety.

Replay the actual snapshot with the final optimized binary. Schema 1 retains
its prior fingerprint. Five alias facts resolve **34 additional conditions**:
45 total, **43 true/two false**. Traverse the formerly untraversed guarded config;
all **138 logical config paths exactly match the manifest**. Discovery has
2,346 rules/125 VirtualHost occurrences, one MIME asset and no diagnostics.
The 125 source site locations/multiplicities still match the parsed dump.
Enclosing file hashes bind the false branches' bytes.

Map occurrences by source span/include chain (static 1218 → 1212, Nextcloud
1765 → 1767). Reject the old deployment fingerprint, then rebind explicitly.
The static proposal falls from 229 to **215 findings**: two host-selection,
176 unmapped-rule, 33 conditional, three variable and one site-name. Newly active
children expose three extra policy findings; they are not silently approved.
No runnable file is emitted. Exact identities, final/intermediate evidence and
remaining work are in [SITE_CANDIDATES.md](SITE_CANDIDATES.md) and
[ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md).

This advances M0/M5 identity/order and complete captured-file traversal. Remaining
identity/absence/conditional policy, selected site/application qualification,
accepted resource budgets and full release/recovery/cutover gates remain open.
No production HTTP request, persistent service/configuration/permission change
or target serving listener is introduced.

## Checkpoint 37 — source destination address precedes names

The remaining global host finding comes from an unnamed `_default_:443` site;
the selected static site binds an exact numeric address. Model destination
address/port cohorts before DNS name ownership. Exact addresses select their
own namespace before wildcard/default fallback. Normalize mapped IPv6, decimal
ports and IPv4 unspecified bind spellings; conservatively share one fallback
cohort across address families. Unknown site-local names/conditional aliases
fence their proven cohort; unknown bindings/global identity remain global.
Aggregate uncertain ownership once per affected site and retain the existing
wildcard comparison budget. Same-cohort name/alias precedence stays blocked.

Recognize Apache `_default_:PORT` as an address wildcard, without inferring its
missing names. Separate valid port-only Listen syntax from invalid port-only
VirtualHost syntax. Correct the independent fixtures that previously used that
invalid VirtualHost shorthand. Keep scoped IPv6, wild/omitted ports, unresolved
hostname/multiple binds and source-context uncertainty blocking. Normalize nginx
IPv4 wildcard bind aliases for duplicate default-server checks. No source
destination cohorts are silently combined into an exported listener.

Five new original regressions cover independent same-name numeric IPv4/IPv6
cohorts, mapped-address conflicts, scoped unknown names versus global unknown
bindings, default-address aliases, strict VirtualHost/default-server validity and
linear fence counts. Extend the existing real Apache/nginx root-proxy comparison
over TCP/Unix with three live loopback addresses on a single reserved port. Put
the other/default sites first. The selected source/native pair reaches only its
own backend; direct reads on the two other addresses reach theirs. All original
body/header/cookie/redirect/path cases and the explicit stricter hidden-path
difference remain checked. The supplied Apache vhost/manual and nginx address
handling inform invariants only; no implementation/comments/examples/tests are
copied. Bound reservation retries and retain the owned process/socket lifecycle.

Full validation passes **195 Rust tests with all nine external-runtime tests
enabled and zero ignored**, ten owned roots/unsafe compiler negative control,
strict Clippy, optimized build, formatting and **29 Python tests** with resource
warnings treated as errors. Audit checks 170 pinned packages against 1,378
advisories at RustSec revision `3279c99911354c400e1d41e47c7d60e39258b147`, with zero
findings/warnings. Cargo-deny passes with its six existing duplicate-version
warnings. Dependencies/features and HTTP runtime code are unchanged; all owned
Rust still forbids unsafe code. Remote CI remains unverified.

Verify all 139 captured config/MIME copies locally and replay the identical
snapshot/module facts/deployment with the final optimized binary. Discovery JSON
is byte-identical, so its fingerprint, scope IDs and existing identity evidence
are unchanged. The selected static proposal drops one unrelated default-host
finding and retains **214**: one same-cohort host overlap, 176 unmapped-rule,
33 conditional, three variable and one site-name. It emits no runnable file;
selected wildcard behavior and application policy remain unresolved. Final
identities are in [SITE_CANDIDATES.md](SITE_CANDIDATES.md), semantic boundaries in
[ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md).

This advances M5 source selection and address-isolation evidence. Real native
site/application qualification, accepted budgets and release/recovery/cutover
gates remain open. No production request, target query, persistent service/
configuration/permission change or target listener is introduced. All added
serving fixtures are local owned loopback instances.

## Checkpoint 38 — Next.js candidate and public baseline

Advance the distinct M0/M3 application gate. Navigation over the unchanged
source finds 49 literal proxy-route occurrences/29 target ports. A bounded
read-only live socket/process observation finds 21 Node runtimes, 16 direct
Node listener owners and 16 processes with installed Next.js metadata across
11 cwd values. These are associations, not effective routing or unique apps.
No process arguments, environment variables or application code are read/run.

Select scope 1306 provisionally: its declared TCP target corresponds to a
Node-owned listener, with installed Next.js 16.4.0 and build metadata. Stable
PID/start/executable/cwd checks and a three-process parent chain associate it
with an active systemd service. Hash the executable as data. All 146 captured
source/component paths remain unchanged before/after the queries.

Capture four public source-only GETs: `/` and three referenced static assets,
all 200, totaling 647,579 bytes over TLS 1.3/HTTP/1.1. Independently confirm the
numeric dial address, retain public Host/SNI, verify certificate/hostname and
pin the extracted public leaf. Supply no credentials/cookies, follow no
redirects and perform no writes. HTML markers suggest Next.js responses but
prove neither running framework version nor incremental delivery.

The three assets cannot be read at corresponding paths under four conventional
build locations in that Node cwd. All twelve reads remain unresolved. Preserve
the initial default-layout failure and subsequent bounded comparisons; do not
invent a match or a cause. Public-response/process/build origin and effective
inherited source policy remain gates before application staging. No production
restart, permission/configuration change, package install or serving fixture
is introduced.

Add an original stdlib metadata reader with cwd-descriptor anchored opens,
bounded relative symlink traversal, total component-work/byte bounds, stable
regular-file reads, process-identity checks and filtered package fields. It
does not execute app scripts or claim a sandbox against privileged directory
reparenting. Five targeted regressions plus the existing suite pass: **34 Python
tests**, ResourceWarning treated as an error. Rust/runtime/dependencies are
unchanged; checkpoint 37's 195-test/full external-runtime validation remains
the latest Rust validation. No new release-binary qualification is implied.

[NEXTJS_STAGING.md](NEXTJS_STAGING.md) records exact identities, limitations and
ordered identity/workflow/disposable comparison gates, including authentication,
navigation, real incremental responses and resource/lifecycle evidence. Update
the candidate/inventory/plan indexes. Private evidence stays ignored with
0700 directories/0600 files. This is a completed inventory/tooling checkpoint;
M0/M3, real source conversion and full release/recovery/cutover remain open.

## Checkpoint 39 — real Next.js read-only proxy comparison

Retain occurrence 1306's unresolved serving-build origin. Three ordinary direct
backend assets match its public responses; a held connection's socket metadata
confirms the actual PID, and its filtered process title reports the same
16.4.0 version as the installed package. No raw arguments are retained. Its
assets remain absent from conventional locations and the 14 known Node cwd
roots checked. No restart or guess changes that result.

Select another inventoried candidate, occurrence 379/installed Next.js 16.3.4.
Four verified public TLS GETs return 200; three assets match files beneath its
process cwd. The service/systemd ancestor, stable process/package/build identity
and a separately held connection's actual owner strengthen the association.
All 146 source/component files stay unchanged. A local disposable user/network
namespace plus bubblewrap loopback capability probe passes; no application is
started inside it or sandbox qualification inferred.

Add `scripts/check_nextjs.py` for the actual application's read-only comparison.
Stage the exact checkpoint-37 binary locally, generate private temporary test
TLS material and start one loopback Zubio plus private Unix SSH forwards to the
existing Apache/Node endpoints. Configure exactly the four captured paths and
deny others. Carry public Host/SNI, verified/pinned TLS and deliberate public
HTTPS metadata; map the captured HSTS literal explicitly into this handwritten
runtime fixture. No application build/start/restart, application credentials,
database command, source-key copy or mutating HTTP request is introduced.

The final run passes **50 paired comparisons**, 25 per client protocol:
**100 Apache/Zubio responses plus 50 direct-origin references**. Check page and
asset bytes, HEAD representation lengths, ETag/date 304s, exact 31-byte 206s and
range metadata, stale If-Range full responses, and one bounded canonical RSC
redirect followed by matching 200 component bytes. Vary field-name tokens agree
despite formatting differences. This is complete-body comparison, not browser
navigation, incremental delivery or multiplexed pressure qualification.

The direct origin and both frontends return **500** for all three unsatisfiable
asset ranges in each protocol. Preserve the exact upstream error; do not relabel
it as the test's expected 416. Record proxy transparency separately from the
unmet application expectation. Earlier attempts exposed literal-header and RSC
canonicalization assumptions in the checker and remain development evidence.
The final protocol/corpus/header oracles are regression tested.

Four native route pools settle at **6 connects, 44 reuses and 50 completed
responses**, zero connect failures/waiters/partial responses or spool use. One
native HTTP/1.1 frontend connection carries its sequence; Apache uses four.
Two unknown-path native GETs return 403 and never reach the origin. Counters
prove reuse, not relative performance or accepted capacity. The SSH Unix carrier
still reaches a TCP backend and does not qualify native Next.js Unix support.

Both owned processes exit successfully and all temporary files/sockets/key are
removed; zero owned children remain. Post-runtime checks retain all 146 hashes/
aliases, selected process/package/build metadata and three filesystem/public
asset matches. No production service/configuration/permission/endpoint changes.

Extend the bounded HTTP/2 client decoder for HEAD representation lengths and
strict decimal length syntax. Seven new targeted tests bring the suite to
**41 Python tests**, ResourceWarning treated as an error. Rust/runtime/
dependencies are unchanged; checkpoint 37 remains the latest full 195-test Rust
validation with all nine external fixtures enabled. The exact tested optimized
binary still has SHA-256
`2a090ad71819830236a4887a6ef265efdcd9692631c2b476a440ebaff827bd44`.

Generate the actual source-bound occurrence-379 native proposal without removing
rules. It retains **224 findings**: 187 unmapped-rule, 33 conditional, three
variable and one source-listener. Listener ownership, actual Host/pooling/
reverse-map behavior, TLS/protocol/path policy and inherited behavior remain
unqualified. **No native configuration is emitted.** A handwritten runtime file
does not close that migration gate.

[NEXTJS_READONLY.md](NEXTJS_READONLY.md) records final identities, the 100-row
redacted result CSV, exact scope and next gates; update the staging/candidate/
inventory/plan indexes. Private evidence and development attempts stay ignored
with 0700 directories/0600 files. This advances M0/M3/M5 without completing
application workflows, converted staging, accepted budgets or full release/
recovery/cutover qualification.

## Checkpoint 40 — qualify literal Listen protocol labels

The selected Next.js source uses valid two-argument Listen syntax with an HTTPS
label. The initial subset accepted only one argument. Qualify optional literal
HTTP/HTTPS labels case-insensitively, retain numeric binding normalization and
share the parser between native/fallback paths. Match address/port declarations
before full argument qualification so a malformed/unknown-protocol duplicate
cannot disappear while another declaration wins. Invalid/hostname/nonzero-scope
binds, conditional/unknown declarations, extra arguments and non-HTTP protocols
remain blocking. No source rule is removed or operator override added.

The label is distinct from SSLEngine/certificate state. Independent fixtures
show explicit SSLEngine On serves TLS with either label. A valid source can also
enable TLS implicitly from protocol/certificate defaults; the new real Apache
fixture probes that source alone and confirms the converter emits no plaintext
or native file for the unresolved case. This preserves the existing conservative
implicit-TLS boundary rather than guessing activation from a suffix.

One new native/fallback regression covers valid labels, numeric port aliases,
unknown/empty/extra labels, bad binds and conflicting/conditional declarations.
Extend the existing three-address real Apache TCP/Unix proxy comparison with
mixed-case explicit HTTP labels. Add one real Apache TLS test for explicit HTTP/
HTTPS labels and the valid-but-blocked implicit activation. Share the owned
certificate helper under the existing subprocess launch lock. Test keys stay
unchanged; fixtures use owned temporary paths and loopback listeners only.
The supplied Apache manual/listener/SSL initialization code inform invariants;
no implementation/comments/examples/tests are copied.

Full validation passes **197 Rust tests with all ten external-runtime fixtures
enabled and zero ignored**, ten owned roots/unsafe compiler negative control,
strict Clippy, optimized build, formatting and **41 Python tests** with resource
warnings treated as errors. Offline locked fetch and diff checks also pass.
Audit checks 170 pinned packages against 1,378 advisories at RustSec revision
`3279c99911354c400e1d41e47c7d60e39258b147`, with zero findings/warnings.
Cargo-deny passes with its six existing duplicate-version warnings. Dependencies/
features and HTTP runtime code are unchanged; owned Rust still forbids unsafe
code. Remote CI remains unverified.

Verify all 138 protected config copies and the MIME asset locally. Replay the
same module facts and unchanged static/Next.js deployment contracts with the
final optimized binary. Inspection is byte-identical to checkpoint 37, retaining
the source fingerprint and occurrence IDs. The static proposal has **213**
findings (175 unmapped, 33 conditional, three variable, one host overlap and one
site-name). The Next.js proposal has **223** (186 unmapped, 33 conditional,
three variable and one static-contract). Listener qualification now passes;
planning encounters inherited filesystem declarations before its actual proxy
requirements. Neither proposal emits a native configuration. Do not discard
those declarations or call the handwritten runtime comparison converted.

Final artifact/report identities are in [SITE_CANDIDATES.md](SITE_CANDIDATES.md),
the protocol/TLS boundary in [ADR_CONVERSION.md](ADR_CONVERSION.md#apache-listen-protocol-labels).
This advances M5 selection/qualification without completing actual native sites,
application workflows, accepted budgets or release/recovery/cutover gates.
No target query, production HTTP request or target configuration/permission/
listener change is introduced. Checkpoint 39's live application comparison
retains its recorded checkpoint-37 binary identity.

## Checkpoint 41 — preserve validated native proxy authority

The actual Node source needs Host preservation and ordinary Apache worker
defaults. Add strict native `authority_policy = "configured"|"validated_request"`
to ordinary HTTP proxy handlers. Configured remains the default. Reuse the
existing fallback authority validator for the new option: site-owned names,
HTTP2 Host agreement and effective public-port checks precede backend Host and
trusted forwarding metadata. Preserve accepted alias spelling/ports while the
configured endpoint stays fixed. Native secret/dotfile/config/backup guards
remain active; only explicit Apache fallback delegates namespace policy.
Observed connection peer/TLS still supply client IP/scheme, with spoofed identity
and hop fields removed. WebSocket requests share this authority path.

Qualify documented absent Off defaults for Apache ProxyRequests/ProxyPreserveHost
after existing inheritance/condition checks. Host On emits validated_request;
Off emits configured. A fixed root ProxyPass without worker parameters, or with
only disablereuse=off, enables bounded native reuse; disablereuse=on disables it.
Native capacities are explicit policy differences, not Apache process/thread
capacity equivalence. Forward proxy activation, duplicate/unresolved scalars,
section overrides, other worker parameters and reverse URL mapping still block.
Review the supplied Apache manual/configuration/request construction code for
invariants only; no upstream implementation/comments/tests/examples are copied.

Original H1/H2 TCP/Unix tests cover aliases, explicit ports, spoofed forwarding,
Host disagreement, unowned names and secret-path rejection. H1 proves one actual
backend connection handles three requests and the WebSocket handshake preserves
Host. Extend the real Apache/generated comparison with Host On, alias requests,
absent ProxyRequests and default reuse. Its close-on-response backend checks
request equivalence; the separate persistent fixture establishes reuse.

Full serial validation passes **200 Rust tests**, all ten external-runtime
fixtures enabled and zero ignored, ten owned roots/unsafe compiler negative
controls, strict Clippy, optimized build and **41 Python tests** with resource
warnings treated as errors. Formatting, locked offline fetch and diff checks
pass. Audit checks 170 packages against 1,378 advisories at RustSec revision
`3279c99911354c400e1d41e47c7d60e39258b147`, zero findings/warnings. Cargo-deny
passes with its six existing duplicate-version warnings. Dependencies/features
are unchanged and all owned Rust still forbids unsafe code. Remote CI remains
unverified.

Repeat the actual selected Next.js read-only experiment with the new optimized
binary and explicit validated_request policy. All **50 paired comparisons**
pass across H1/H2, with 100 frontend responses, 50 direct-origin references and
two denied unknown paths. The upstream invalid-range **500** stays visible:
runtime/header parity pass while the application's expected 416 remains unmet.
Four route pools record six connects, 44 reuses and 50 completed responses with
zero failures/waiters/partial responses/spool use. Both owned children exit and
all temporary files/sockets/key are removed. Before/after checks match all 146
source/component paths, selected process/package/build metadata and three
filesystem/public assets. No production settings, builds, restarts or mutating
HTTP requests are introduced. Exact new identities and the separate response
CSV are in [NEXTJS_READONLY.md](NEXTJS_READONLY.md#validated-authority-repeat-checkpoint-41).

Replay both unchanged real-site contracts after verifying all 138 config copies
and the MIME file. Inspection stays byte-identical to checkpoint 37. Static
retains **213 findings**; selected Next.js now has **221**: 184 unmapped,
33 conditional, three variable and one static-contract. Inherited filesystem
applicability and ProxyPassReverse still block native export. No source rule is
removed or ignored, and neither proposal emits a native file. Record final
artifact/report identities in [SITE_CANDIDATES.md](SITE_CANDIDATES.md).
This advances M3/M5 without completing converted sites, wider application
workflows, accepted budgets or final release/recovery/cutover gates.

## Checkpoint 42 — qualify filesystem applicability per proxy site

The root-proxy planner previously treated every recognized filesystem declaration
as requiring a file-serving contract. Apache's proxy storage phase bypasses the
core directory/file walks, but later representation processing can still affect
HTTP proxy responses. Separate these cases through explicit per-site provenance.

Add site `inactive_rule_ids` and evaluation `inactive_scopes`/`inactive_reason`.
Keep original occurrences, parents, include chains, rule ownership/disposition
and fingerprint. Only the selected native proxy's planning view excludes known
inactive occurrences; they receive no generated native-setting pointers. Shared
rules still affect other sites. Explicit fallback retention remains distinct.
Unknown descendants retain their own findings even when a parent qualifies.

Require the existing literal site/listener and fixed full-root ProxyPass checks,
qualified endpoint/Host/reuse policy, no redirects and no file/PHP/redirect
deployment contract. Qualify literal DocumentRoot and literal absolute Directory
contexts with direct known static/header children, known Options syntax and
AllowOverride All. Variables, unresolved conditions, unknown/nested/wildcard/
regex contexts, unsupported children and unqualified or partial/excluded proxy
mappings remain gated. This phase result is conditional on the qualified proxy
model; other unknown hooks/security/application policy still block output.

Add original real Apache TCP/Unix fixtures with an existing local resource of
different bytes, intentionally invalid `.htaccess`, Directory denies/headers,
an active global header and a literal URL IP restriction. Apache and generated
Zubio return backend bytes and successful missing-file HEAD, omit directory
headers, retain the global header and reject the denied peer before reaching the
backend. Source/access-file bytes remain unchanged. A separate source-only
variant proves server MIME policy supplies a missing Content-Type and
AddDefaultCharset decorates an upstream text/plain response. Its unrepresented
policy blocks native output. Never discard those globals as inactive merely
because the resource is proxied.

Regression coverage preserves a shared global rule's blocking meaning for an
unselected file site and checks source/provenance/report identities. Negative
cases cover unknown/mixed Options, unsupported children, variables, conditions,
regex/wildcard/FilesMatch/Proxy contexts, active server representation, reverse
URL mapping and missing/unqualified root coverage. Replace the older blanket
literal-Directory rejection example with DirectoryMatch; literal inactivity now
has direct source-server evidence rather than an assumed static contract.
Reference request/storage/type phases from supplied Apache source/manual only
for ideas/invariants; no code/comments/examples/tests are copied.

Full serial validation passes **203 Rust tests**, all **eleven external-runtime
fixtures enabled and zero ignored**, ten owned roots/unsafe compiler negative
controls, strict Clippy, optimized build and **41 Python tests** with resource
warnings treated as errors. Formatting, locked offline fetch and diff checks
pass. Audit checks 170 packages against 1,378 advisories at RustSec revision
`3279c99911354c400e1d41e47c7d60e39258b147`, zero findings/warnings; cargo-deny
passes with its six existing duplicate-version warnings. HTTP runtime,
dependencies/features and unsafe-code policy are unchanged. Remote CI remains
unverified.

Verify all 138 protected config copies and the MIME asset, then replay the same
module facts and deployment contracts. Discovery stays byte-identical to
checkpoint 37. Static retains **213 findings**. Selected Next.js records **27
inactive occurrences** (eleven Directory, three Options, four AllowOverride,
eight Require and one directory-local DirectoryIndex), removing three unmapped
findings. **218 remain**: 181 unmapped, 33 conditional, three variable and one
static-contract. Four server-level index declarations, one MIME table and five
AddType occurrences remain outside the inactive subset. Neither proposal emits
a native file. The captured source is not rewritten and no operator waiver is
introduced.

Exact boundaries and next active representation/reverse-map work are in
[ADR_PROXY_FILESYSTEM_APPLICABILITY.md](ADR_PROXY_FILESYSTEM_APPLICABILITY.md);
final binary/report identities are in [SITE_CANDIDATES.md](SITE_CANDIDATES.md).
Private replay/full-validation/manifest evidence remains ignored under
`private/fidelity-inventory/checkpoint42/` with 0700 directories/0600 files.
No target query, production application request or configuration/permission/
listener change is introduced. Checkpoint 41 retains the latest live read-only
application comparison and its exact artifact identity. This advances M5 while
actual converted sites, wider workflows, accepted budgets and final release/
recovery/cutover gates remain open.

## MVP completion audit — freeze compatibility expansion

The user requests an audit against original functional requirements before any
more implementation, separating feature blockers from acceptance/release work
and post-MVP compatibility. Stop the uncommitted proxy MIME/charset prototype;
preserve it unmodified and exclude it from validated MVP claims. No implementation
code or tests are changed during this audit.

[MVP_COMPLETION_AUDIT.md](MVP_COMPLETION_AUDIT.md) compares the original functional
requirements with implementation, assertions and retained evidence. The earliest
specification already requires configurable access logs and appropriate per-site
limits. Source inspection and read-only schema probes against checkpoint 42's
exact optimized binary establish two missing capabilities: native access-log
control and site-specific request-body caps. Global bounded logging and body
admission exist; the independent controls do not. These are the minimum remaining
functional changes before feature-complete UAT, with focused acceptance criteria.

Verify checkpoint 42's source hashes against its committed revision and its
retained ten-step successful validation: 203 Rust tests, eleven enabled external
fixtures, zero ignored and 41 Python tests. Do not describe the frozen working
tree as validated. Private schema-probe receipts and frozen implementation hashes
remain ignored under `private/mvp-completion-audit/` with restrictive permissions.
No target query, production change or new implementation test is performed.

Classify real application suites, accepted load/resource budgets, security/fuzz/
CI/final-artifact checks, certificate/service/recovery rehearsals and progressive
cutover as acceptance/release qualification. Classify more Apache/nginx semantics,
including full fidelity conversion, reverse maps and MIME/charset emulation, as
post-MVP unless an original-feature defect proves a specific change necessary.
The importer must still correctly implement its documented subset and report
unsupported/security behavior as blocking. Keep existing tests and invariants.
The 218 Next.js findings remain visible; they are not an implementation checklist
for feature completeness. Update the plan/README to reflect this scope boundary.

Next delivery path: close the two functional gaps, package a clean checked UAT
candidate without the frozen prototype, and supply reviewed native/fallback
workload profiles and an acceptance checklist. The complete project goal and
production qualification remain open.

## MVP B1 — configurable access logging

Close the audit's first original functional gap with strict optional native
`[logging] access = true|false`, default true. False suppresses only admitted/
rejected request events; counters, IDs, bounded JSON stderr and lifecycle/error
diagnostics remain. Admitted requests retain the policy of their configuration
generation; pre-admission rejects consult the current policy. Logging changes
reload atomically without changing listener/runtime/limit rules. Invalid policy
is rejected by both the CLI and running control channel while the old generation
continues to serve. No new logging sinks, templates or dependencies.

New schema and owned runtime tests verify defaults/typing/unknown fields,
disable/re-enable, lifecycle diagnostics while disabled, unchanged counters,
redaction and failed reload preservation. No existing test is removed or relaxed.
Full serial validation passes **205 Rust tests**, all **eleven external-runtime
fixtures enabled and zero ignored**, **41 Python tests**, ten owned roots/unsafe
compiler negative control, strict Clippy, optimized build, formatting and locked
offline fetch. Audit checks 170 packages against 1,378 advisories at RustSec
revision `3279c99911354c400e1d41e47c7d60e39258b147` with no findings/warnings;
cargo-deny passes with the six existing duplicate-version warnings. Remote CI
and production qualification remain separate open gates.

Work on a clean main worktree, preserving the original checkout's nine prototype
files byte-for-byte on `research/proxy-representation-frozen`. The unvalidated
MIME/charset prototype is excluded from this milestone. Keep the prior optimized
baseline and this tested artifact/validation/manifest privately. New optimized
binary SHA-256:
`12adcbae8a207c8ec92d70ea5c449acd6add9e8d829dcb9f5f83db21a179e0a2`.
No production query/change or additional importer semantics. Update the audit,
plan, README and configuration guide. **B2, per-site request-body caps, remains
the sole evidenced functional gap before the clean UAT candidate.**

## MVP B2 — per-site upload caps and the UAT candidate

Close the remaining audited functional gap with optional native
`limits = { body_bytes = N }` on each site. Omission inherits the global ceiling;
zero, above-global and unknown/ill-typed site policy fails validation. Capture
the selected cap in the request generation, use it for declared-length admission
before 100-continue/backend contact, count streamed H1/H2 bodies and cap FPM
spool reservations by the smaller of the site cap and spool-file ceiling.
Global aggregate quotas, framing, backpressure, timeouts and no-replay rules
remain. Site-cap reloads affect new requests while admitted requests retain
their previous cap; global limit changes still require restart. This adds no
generalized per-site override system or importer compatibility rule.

Tests assert different caps in one process, aliases, exact/oversized lengths,
unknown-length chunks/data, pre-continue rejection, streaming/nonstreaming
handlers, H1/H2, TCP/Unix HTTP and FPM, buffered/streamed known uploads, private
spool reservations/cleanup and an old active upload across a cap reload.

The first full run catches a real upstream-integrity defect: an aborted unknown-
length upload can close its data channel as if a valid terminal frame had been
received. A backend-count assertion observes five requests instead of four;
keep that assertion unchanged. An isolated regression also fails deterministically
before the fix. Give the upload producer an explicit validated-end signal after
body/trailer checks; premature channel closure becomes UnexpectedEof instead of
successful completion. Valid empty/nonempty bodies still complete normally.
This fixes a reproduced original-feature defect without buffering whole bodies
or adding retries. Retain both the failed first run and successful final run.

Final serial validation passes **212 Rust tests**, all **eleven external-runtime
fixtures enabled and zero ignored**, **41 Python tests**, ten owned roots/unsafe
compiler negative control, strict Clippy, optimized build, formatting and locked
offline fetch. Audit checks 170 packages against 1,378 advisories at RustSec
revision `3279c99911354c400e1d41e47c7d60e39258b147`, zero findings/warnings;
cargo-deny passes with the six existing duplicate-version warnings. No existing
test is removed or relaxed; dependencies/features and unsafe-code policy remain.

The [multi-workload UAT template](../config/zubio-uat.example.toml) passes the
new optimized binary's schema check. It supplies native static, Next.js/TCP,
CoreX/Unix, approved PHP-FPM and whole-site Nextcloud/Apache profiles with explicit
illustrative site caps. Actual paths/endpoints/certificates/trust and workload
budgets require review/full preflight. The [UAT guide](MVP_UAT.md) gives setup,
public Host/SNI handling and the four-workload/control checklist, separating
feature completeness from actual acceptance and production qualification.
No source rule is waived or declared compatible; full fidelity conversion stays
post-MVP. No production query/change is introduced.

Optimized UAT binary SHA-256:
`054f436bbe832c832153e33672c00cc3fda1a36257fb4060852c53074e8e2adc`.
Retain exact source/artifact/validation identities and a protected candidate
bundle, excluding the unchanged frozen MIME prototype. The audit's functional
gaps are closed: **feature-complete for user acceptance testing**. Actual workload,
load/security/final-release/operations/rollback/cutover gates remain open. Further
implementation requires a reproduced original-feature defect or explicit scope
change, not a desire for broader Apache compatibility.

## MVP audit recheck — scope and UAT handoff

Recheck committed candidate `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`
against the original requirements and retained evidence without implementation
or test changes. All 136 files in its UAT source archive match the checkout; the
retained executable matches its validated hash. The final validation record
contains 212 passing Rust tests, zero failed/ignored, eleven enabled external-
runtime fixtures and 41 passing Python tests. Existing safety checks and all ten
validation steps passed. These are retained candidate results, not a new test run.

No functional blocker is currently established. The workload template and UAT
checklist are delivered; reviewed actual staging values and full preflight are
the minimum preparation before application testing. Workload acceptance, load
budgets, security review, real CI, operational validation and rollback remain
category 2. Broader Apache/nginx conversion and feature generalizations remain
category 3. Correct older documentation that described conversion research as
required MVP work; preserve unsupported/blocking outcomes and security policy.

Verify the retained two-build reproducibility report for this exact source:
both artifacts are 10,240,280 bytes with SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
This is a separate release recipe/artifact from the ordinary UAT executable;
do not transfer its application/test qualification by implication. No production
service or configuration is changed. Further implementation remains frozen
except for a reproduced original-feature defect or explicit scope change.

## MVP acceptance qualification — pinned candidate application repeats

Use the already reproduced `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`
executable, SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`,
for direct application qualification. No server/importer/test implementation,
dependency, security policy or production configuration changes.

The unchanged Next.js checker passes 50 paired comparisons across H1/H2:
100 Apache/Zubio responses, 50 direct-origin references and two denied unknown
paths. Six unsatisfiable-range cases retain upstream 500 rather than expected
416; runtime parity passes while application expectations remain failed.
Before/after guards match 146 source/component paths, the selected process/
package/build metadata and three public/filesystem asset hashes. Four pools
record six connects, 44 reuses and 50 complete responses; no partial/active
requests, failures, waiters or spool reservations remain. Both owned children
and their temporary namespace are removed. No inference or mutation is issued.

The existing disposable Nextcloud suite passes 268 cases, 134 per frontend
protocol, on fidelity. Confirm the actual versioned PHP/FPM 8.3.36 binaries,
20 extensions, Apache/curl and 17 modules by their prior qualified hashes; an
initial generic-command identity mismatch is retained, not treated as a pass.
Use the same publisher-verified Nextcloud 34.0.2 archive and two independent
temporary application/data instances. Session/CSRF, DAV, binary and resumable
uploads pass. Zubio completes 134 requests, with 124 Apache responses over two
connects/122 reuses and ten FPM responses. All five helper/probe identities and
23 transferred evidence files/175,043 bytes verify. Actors stop, runtime empties
and an ownership/binary-bound cleanup removes the target namespace.

Publish separate redacted candidate result CSVs and update the UAT,
reproducibility and application guides. Exact evidence and explicit failed/
not-tested acceptance statuses remain protected under ignored
`private/mvp-acceptance-c77e42a/`. Historical results remain separate. Actual
application workflows, custom-PHP selection, CoreX real-model SSE on this
artifact, deployed Nextcloud trust/clients, agreed load/resource budgets,
independent security review, remote CI and operational/rollback/cutover gates
remain open. These are category-2 qualification tasks. Compatibility expansion
remains frozen, and no production service/configuration change occurs.

## MVP acceptance qualification — live CoreX streams and actual CI status

Run the existing selected-model checker through the same reproduced `c77e42a`
artifact, SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`,
using two temporary non-root loopback Zubio TLS/H1 processes on fidelity. Fresh
read-only process/descriptor/socket guards establish the same actual CoreX
executable and both endpoints. Six ordinary-user persistent health/version
requests match across TCP/Unix before and after streaming.

Both selected-model inferences pass with incremental exact answers, valid stop/
usage/DONE and 22/24 completion tokens within the requested 32-token cap. Each
checker confirms health on the same frontend TLS connection; each pool records
one connect/one reuse/two completed responses, zero waiters/failures/active
requests/spool use. Both children exit zero and their temporary namespace is
removed. Before/after binary/process-start/socket identities match. Retain
private failed input-preparation attempts separately; qualified guards and all
application assertions pass without weakening a check or retrying inference.
The credential is absent from retained evidence; raw model payloads are not
retained. No CoreX service, socket, permissions or production configuration is
changed. Publish the two redacted candidate result rows and update UAT status.

An existing authenticated `tea` profile permits actual Gitea observation without
exposing its credentials. Candidate run 1039 and documentation run 1041 both
have passing dependency jobs, but their Rust jobs fail at setup-python before
all remaining checks. Python 3.12 is unavailable for that operating system.
Replace the earlier unverified-CI statement with this actual failure; skipped
tests are not passes. Retain private run/job/log evidence and keep CI repair/
execution in category 2. Representative workload budgets, wider application
acceptance, independent review and actual operations/rollback remain open.
No Rust/importer/test/dependency changes are made by this qualification step.

## MVP release qualification — actual CI execution repaired and passed

Use the existing authenticated Gitea CLI to inspect terminal job metadata and
logs. Candidate run 1039 fails at Python setup because the label-selected OS
does not supply a supported Python 3.12 installation. Select a digest-pinned
Ubuntu 24.04 action-compatible image. A root run then correctly fails the
existing unprivileged fixture; select the image's non-root runner variant and
explicit user. The following run reaches Rust tests but its filesystem rejects
FPM's mandatory anonymous-file startup. Supply a job-private 1 GiB tmpfs, with
exec for fixture programs and nosuid/nodev. Preflight non-root/O_TMPFILE support
before checks and bound compilation to two jobs. Preserve all original check
commands, action pins, fixture assertions and startup security requirements.

Workflow revision `c1c1c1f99a71c614f0dd24b51d2f5a985ec69129` now passes
[run 1045](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1045): both
jobs and all 18 steps conclude success. Retained logs prove **201 Rust tests**,
zero failures and **eleven preexisting ignored external-runtime fixtures**;
**41 Python tests**, formatting, ten owned roots/compiler unsafe negative
control, strict Clippy, optimized build and advisory/deny checks pass. Do not
conflate the default remote suite with the separate local **212 Rust/41 Python**
record that deliberately enables all eleven fixtures.

Verify all 92 pinned application inputs outside docs/CI still match the `c77e42a`
UAT archive. No application/test/Cargo implementation or safety policy is
weakened. Record the CI image's index/platform/config digests, its reviewed
source and separate native/build trust boundary. Both jobs use actual runner
execution; local passing commands are no longer a substitute for this gate.
Failed runs remain failed. Raw API/jobs/logs, metadata, hashes and the terminal
success summary stay protected in `private/mvp-acceptance-c77e42a/ci/`.

This closes the observed CI execution gate for the unchanged candidate inputs.
No runner settings, host packages, production services, source rules or socket
permissions are changed. Wider workload acceptance, agreed load/resource
budgets, independent review and final deployment/rollback still remain open.


## MVP acceptance qualification — isolated systemd lifecycle and rollback

The reproduced `c77e42a` executable, SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`,
passes a disposable loopback service rehearsal on fidelity using the shipped
sandbox settings under the existing unprivileged account. All three starts
confirm empty capabilities, no new privileges, read-only resources, inaccessible
home/host temporary markers, writable anonymous runtime files, resource limits
and native check/doctor. The target validates the concrete unit before launch.

Upgrade from the pinned checkpoint-42 binary, valid certificate/config reload,
completion of a 7.5 MB in-flight response, invalid configuration and mismatched
certificate rejection, and complete binary/config/certificate rollback pass.
Restart plus readiness/client checks takes 179.203 ms for upgrade and 161.241 ms
for rollback; the observer records two connection refusals, not zero downtime.
Stop takes 33.346 ms. The unit unloads and all fixture resources are removed;
a fresh target query independently confirms cleanup for all three attempts.
Two initial fixture failures remain failed evidence. No server/test/security
implementation, existing service or production configuration changes.

[The operational record](MVP_OPERATIONS_QUALIFICATION.md) identifies the artifacts,
measurements and private evidence. This closes the bounded lifecycle rehearsal;
final account/access, real renewal integration, expired certificates, sandboxed
backend/storage failure, actual workloads, agreed capacity/security acceptance
and public switch/rollback still require qualification. MVP feature expansion
remains frozen.


## MVP acceptance qualification — expired certificate and backend recovery

Extend the private service rehearsal, keeping the reproduced candidate and
shipped sandbox unchanged. Reject an explicitly dated expired fixture
certificate while preserving the active generation and valid H1/H2 service;
restore valid files on disk. No host-clock change is used.

Twelve H1/H2 observations cover owned TCP and Unix HTTP backends before stop,
while unavailable, and after rebinding. Successful requests reach the backend
exactly once; four unavailable-backend requests return 502 without reaching it.
Each route records six connection attempts, four completed responses and two
classified failures, proving no implicit retry. Active requests, upstream
connections, waiters and spool reservations settle to zero. Inherited lifecycle,
rollback and three sandbox preflights pass; both backend threads stop, the
transient unit unloads and a fresh query verifies removed fixture resources.

Publish [the bounded observations](MVP_UAT_BACKEND_RECOVERY_RESULTS.csv) and
[operational evidence](MVP_OPERATIONS_QUALIFICATION.md), retaining private tools,
input identities, journal and cleanup receipts. This is category-2 release
qualification; no server/test/security implementation or production service
changes. Final account/access, real renewal integration, sandboxed FPM/Apache/
storage failure, actual workloads, capacity/security acceptance and public
cutover remain open.


## MVP acceptance qualification — PHP-FPM and real upload-storage failure

The pinned reproduced `c77e42a` executable passes 32 observations under the
restricted transient service. Actual PHP-FPM 8.3.36 matches its prior qualified
executable hash and serves only the disposable script over TCP/Unix. H1/H2
known/unknown-length uploads verify 65,536 binary bytes, exact CONTENT_LENGTH,
digest and script execution counts. Stopped FPM returns 502 without replay;
rebinding restores service.

Add a private nested 2 MiB tmpfs inside the test service mount namespace, keeping
all shipped sandbox protections. Prove namespace/capacity isolation before
filling it to actual ENOSPC. Eight buffered upload cases return 507 with no
backend connection attempt or PHP execution. Static serving/control remain
available; all reservations drain, deleting the owned filler restores exact
available capacity and eight recovery uploads succeed. No host filesystem is
filled or host mount installed. All 32 observations give exactly 20 PHP calls.

Native/sandbox preflight passes; FPM stops gracefully and the transient unit
unloads. Fresh target inspection confirms all five attempts' trees/units absent
and no recorded FPM session members. Four fixture failures remain failed
evidence; correct their layout/script-name/client handling without changing
server/test/security implementation or expected behavior.

Publish [the 32 rows](MVP_UAT_FPM_STORAGE_RESULTS.csv) and
[the operational record](MVP_OPERATIONS_QUALIFICATION.md); retain exact tools,
identities, counters, journal and cleanup privately. Final service/filesystem
access, actual custom PHP workflows, Apache fallback failure, renewal integration,
capacity/security acceptance and public cutover remain open. MVP scope remains
frozen and production services/configuration are unchanged.


## MVP acceptance qualification — actual Apache fallback failure and recovery

The reproduced `c77e42a` executable passes six H1/H2 observations through its
whole-site Apache fallback handler under the shipped service sandbox. Start an
independent non-root Apache process with its own configuration/content/runtime
and loopback listener, verifying the executable and four module hashes against
prior target qualification. No existing Apache service is changed.

Both protocols serve the exact fixture body, return 502 while the owned Apache
process is stopped, and recover when it restarts on the same endpoint. Four
backend requests, six connection attempts and two refused connections prove no
implicit replay. Reservations, sockets and waiters settle to zero after each
case. Native/sandbox preflight passes; both actors stop gracefully, the transient
unit unloads and a fresh target query confirms removed resources and no recorded
Apache session members.

Publish [the six observations](MVP_UAT_APACHE_RECOVERY_RESULTS.csv) and retain
exact private inputs/tools, counters, journal and cleanup. This closes the
bounded sandboxed fallback failure/recovery check. Final identity/filesystem/
certificate/backend access, real renewal integration, actual application UAT,
accepted capacity/security review and authorized public switch/observation
remain open. Feature/importer scope and existing tests/security remain unchanged.


## MVP acceptance qualification — source/notice packaging and refreshed handoff

Assemble protected handoff supplement 3 around the unchanged reproduced c77e42a
executable. Preserve original source/build identities and historical workflow;
include current a8b36e5 documentation, qualified CI, bounded application and
service/certificate/backend/FPM/storage/Apache evidence, and explicit failed/
untested acceptance statuses. Prior bundles remain unchanged.

Verify all 169 registry source archives against the locked checksums. Retain
320 original legal/attribution files, inline source notices and 26 Rust toolchain
notice files. Two subcrates omit workspace license texts: recover three files
from their exact recorded upstream commits and retain separate source/hash
provenance. Export offline vendor sources; every included upstream byte matches
its archive. Cargo omits only .gitignore/.gitattributes files, preserved in the
original archives. Generated Cargo checksums also verify.

Locked offline metadata resolves the same 170-package graph, all registry inputs
from the supplied vendor directory. This is source-resolution evidence, not a
new build/reproducibility claim. The archive has 8,633 payload files plus its
manifest; every file passes round-trip hash verification. Its size is 58,909,807
bytes and SHA-256 is
`2fc66a1ec6a317d54b2205e9333e3d67c83d7ebd44eda6540f0d32f78728ec2b`.

Publish [the package record](MVP_UAT_PACKAGE.md) and
[component inventory](MVP_UAT_DEPENDENCIES.csv). Exact private assemblers,
provenance, source comparison and resolution/archive receipts remain outside git.
No server/importer/test/dependency/security implementation or production change.
The candidate is ready for UAT, not accepted or production-qualified; remaining
actual workloads, agreed capacity, security review and final deployment gates
remain explicit.


## MVP acceptance qualification — reproduced artifact CoreX comparison

Run the unchanged three-way harness on fidelity with the actual reproduced
c77e42a executable and the same hash-qualified CoreX 0.53.10/Apache/module
inputs. All actors are disposable, ordinary-user, nice 10 and loopback/private
socket only. A synthetic local provider exercises CoreX's real chat handler
without real inference, production credentials/data or service changes.

The complete cohort passes 54 one-client trials, 42,898 measured requests and
216 warmups; every answer and connection-policy assertion passes. All 19,100 native warm
requests reuse existing connections without new connects; 10,001 fresh requests
connect individually with zero reuse. Record throughput/tails, user/system CPU,
RSS/FD and queue evidence. Unix/TCP median throughput differences range from
-0.15% to +6.25% in this short fixture; no general superiority or production
capacity is inferred. Expected offered load and accepted budgets remain open.

The initial attempt stops after 17 trials because the nested fixture control
socket exceeds the OS pathname bound. Retain its failed evidence; shorten only
the private root and add a path-length guard. No server/harness/fixture/security
assertion changes. Transfer and verify all 205 successful evidence files,
15,170,927 bytes; stop all owned children and confirm empty runtimes. After
ownership/hash-bound namespace removal, a fresh target check proves both runs'
resources absent. Production services/listeners/configuration remain unchanged.

Publish [the candidate record](MVP_UAT_COREX_BENCHMARK.md) and
[54-row export](MVP_UAT_COREX_BENCHMARK_RESULTS.csv). Earlier cohorts and the
immutable UAT package retain their original identities. Remaining qualification
covers actual workflows, accepted capacity, mixed/slow/H2 and sustained
stream/restart loads, security review and final deployment/observation gates.
This is category-2 evidence, with MVP feature/importer scope still frozen.


## MVP acceptance qualification — bounded protocol pressure and slow clients

The reproduced c77e42a executable passes eleven cases under the restricted
transient service on fidelity, with explicitly reduced valid admission/buffer/
timeout settings. Slow TLS handshakes, H1 headers/uploads/readers, H2 uploads/
zero windows, 512 PINGs plus 512 SETTINGS, 128 request/reset pairs, excess
streams, invalid continuation and oversized headers leave ordinary traffic
usable and release resources. All 244 ordinary H1/H2 statuses and complete
bodies pass, including baseline/recovery. No production service is changed.

Finite wire/frame/byte/time limits bound the private tester. Fixed trusted
headers are encoded locally by installed hpack 4.1.0, with recorded source and
fixture hashes; the target uses only standard Python. No package installation,
new Cargo dependency or server/importer/test/security implementation change.
All controls keep their expected assertions and shipped sandbox protections.

Record 1,073 process samples: RSS grows 256 KiB from baseline to a 9,830,400-byte
peak; descriptors peak at 15 and return to baseline 12 after every case.
Sampled reservations peak at 532,480 bytes under the 1 MiB configuration ceiling.
Two intentionally stalled large responses are partial; ordinary responses all
complete. Final request/socket/handshake/buffer/spool counts are zero. Every
worker ends, the unit unloads and a fresh target query confirms removed resources.

Publish [the envelope and results](MVP_UAT_PRESSURE.md) and
[eleven-row export](MVP_UAT_PRESSURE_RESULTS.csv), retaining exact private
inputs/tools/journal and cleanup. This is bounded category-2 evidence, not
exhaustive security, accepted capacity or sustained application-stream/restart
qualification. Actual workflows, owner-accepted limits, independent review and
final deployment/cutover remain open; MVP feature scope remains frozen.


## MVP acceptance qualification — actual static assets and native UAT profile

Use the selected site's actual four regular assets (HTML/CSS/JS/SVG, 45,065
bytes) with the reproduced c77e42a executable. Fresh source/public TLS checks
match the earlier content hashes and pinned public certificate at the verified
local address. No production private key is read/copied. Initial freshness
checks stop before application requests because twelve other known Apache
configuration paths drifted; retain failed checks, raw private diffs and the
older snapshot. The selected static file is unchanged. A new known-138-path
observation is explicitly not complete fresh include/module/effective-policy
qualification. Old compiler/module bindings remain historical.

Author an explicit five-URL native content allowlist under public.test, served
from private copies under the shipped sandbox. Preserve literal observed MIME
and file timestamps; choose native no-cache/nosniff/weak validators and deny all
other paths. Forty-four H1/H2 checks pass: exact GET/HEAD bytes/metadata,
conditions, ranges/If-Range/416 and empty denial responses. Source/content checks
remain identical after staging. This does not claim whole-site compatibility,
public hostname/alias/security policy or browser/deployment acceptance.

The first behavior run fails cleanup because a private fixture variable changes
the runtime name. Keep its failed result; stop/unload the unit and remove owned
staging plus its extra empty runtime parent after creation-time/ownership checks.
Correct the variable and add prelaunch/effective runtime-path assertions. The
full rerun passes 44 checks and cleanup; fresh queries prove both units/trees and
that parent absent. No server, existing test, security invariant or importer rule
changes. Existing production services/listeners/configuration are untouched.

Publish [the bounded record](MVP_UAT_STATIC.md) and
[44-row export](MVP_UAT_STATIC_RESULTS.csv). A protected portable staging template,
four-file fixture, exact controller/input evidence and schema/full-preflight
receipts are ready for content UAT. Remaining work is actual policy/workflow,
identity/access/renewal, capacity/security review and authorized cutover, not
complete automatic Apache conversion or further MVP feature expansion.


## MVP acceptance qualification — live CoreX HTTP/2 observations

Add bounded H2 evidence for the reproduced c77e42a executable using the selected
fireworks/deepseek-v4p1-flash-1017 model through actual CoreX TCP/Unix endpoints.
Use temporary non-root loopback frontends, explicit TLS trust/name verification
and three total real inferences requesting at most 32 completion tokens each.
Read-only before/after guards prove unchanged binary/process/listener ownership
and persistent health/version responses. No existing service/socket is changed.

Initial TCP passes exact answer, stop/usage/DONE and observed incremental content,
with 23 completion tokens. Initial Unix reaches the client's done phase but
fails an assertion; its diagnostic lacks the predicate detail, so the cause and
usage remain unclassified. Preserve the failed run. Expand redacted exception
diagnostics and make one targeted Unix follow-up: it passes unchanged assertions
with 27 completion tokens. AST comparison verifies only exception diagnostics
changed; request/parser/success assertions stay identical. Do not clear the
original failed finding or attribute it to the provider or server without proof.

Both client versions pass delayed synthetic SSE over the target H2 stack.
Negative controls reject coalesced timing evidence, wrong protocol/connection/
answer and missing terminal. Event observations use actual stdout-read identities.
Successful probes reuse the frontend H2 connection for health and independently
record one upstream connect, one reuse and two complete responses with no
waiters/failures/active requests/spool reservations. Keys enter only stdin;
raw response/reasoning data is not retained. All owned actors/roots stop and
are removed; fresh cleanup and key-absence checks pass.

Publish [the mixed-result record](MVP_UAT_COREX_HTTP2.md) and
[all three probes](MVP_UAT_COREX_HTTP2_RESULTS.csv). This supplies TCP/Unix success
witnesses, not an all-green probe run, reliability acceptance or a reproduced
server defect. The unclassified failure remains category 2 alongside actual
workflows, accepted budgets/security review and final deployment qualification.
Server/importer/existing test/security implementation remains unchanged.


## MVP acceptance qualification — bounded Unix H2 recurrence investigation

Keep the initial failed Unix H2 record and run at most three additional
Unix-only selected-model probes, stopping on the first failure. All three pass
the unchanged exact-answer, stop/usage/DONE, incremental-content, H2 and
same-connection health assertions. Reported completion tokens are 23, 22 and 26,
each within the requested 32-token bound. The failure does not recur; its
original missing predicate and cause remain unknown. Do not clear the finding,
claim reliability or infer a server defect from these observations.

Expand only failure diagnostics and collect native status before the unchanged
verdict. AST review preserves request/parser/success logic; delayed synthetic
SSE qualifies the diagnostic client before real probes. Each live pool reports
one connect, one reuse, two complete responses, no failures/waiters/active
requests/spool reservations, and one idle connection with 196,608 buffer bytes
before shutdown. Keep those live reservations distinct from process cleanup.

Final read-only identity and persistent-health guards match all three before
checks. Every owned frontend stops, temporary roots are removed and a fresh
query finds zero owned namespaces. Retained files contain no API key and have
private permissions; correct one local harness file's mode before sealing the
supplement. No existing service/socket/configuration or server/importer/test/
security implementation changes. Publish the expanded
[six-probe record](MVP_UAT_COREX_HTTP2.md) and
[CSV](MVP_UAT_COREX_HTTP2_RESULTS.csv), with separate protected evidence and
acceptance snapshot. Feature-complete MVP status remains unchanged; actual
workflows, accepted load limits, independent review and final deployment
qualification remain open.


## MVP acceptance qualification — isolated actual Next.js build and search API

Inspect the selected application's manifests and source without executing it:
54 captured files include 44 selected TypeScript/JavaScript files. Search and
analytics paths are present; empty action/middleware maps do not prove external
effects, authentication or mutations absent. All selected captures and original
process/package/build metadata match after testing. This does not refresh
historical Apache policy or attest every dependency/in-memory instruction.

Prepare a disposable actual-build runtime under installed Bubblewrap. Copy
354 regular build files/17,173,228 bytes, preserve only three qualified relative
dependency links, bind application inputs read-only and supply seven checked
environment values without production credentials/environment files. A separate
network namespace exposes only loopback. No build/install or production service
change occurs. Retain failed copy/environment bootstrap attempts and their
cleanup; the final standalone four-observation bootstrap passes.

Run the reproduced c77e42a MVP in that namespace with a three-path native
allowlist, full preflight and verified TLS 1.3 H1/H2 clients. Four direct and ten
frontend observations pass: exact page/asset bytes, search missing-query error,
empty results and unlisted-path denial. The first proxy run passes response
checks but fails a fixture counter expectation that counted pre-admission
denials as admitted. Preserve it; use the documented eight-admitted-request
scope, retain all ten wire checks and add pool assertions. The final run passes:
three connects, five reuses, eight complete upstream responses, no active/
partial requests/spool/waiters/connect failures. Three idle connections and
589,824 buffer bytes remain before shutdown, distinct from final process cleanup.

Zubio exits zero, the fixture application stops and all owned trees are removed.
Fresh cleanup finds no matching tree or worker. Publish
[the isolated-workload record](MVP_UAT_NEXTJS_ISOLATED.md) and
[14 response rows](MVP_UAT_NEXTJS_ISOLATED_RESULTS.csv). Private evidence retains
failed/final results, source/build/tool identities and the acceptance snapshot.
This advances the actual application's disposable workflow fixture and bounded
API qualification; browser navigation, real search results, controlled external
integrations, incremental delivery, lifecycle/load and final release gates
remain open. No server/importer/existing test/security implementation changes.


## MVP acceptance qualification — actual Next.js search and article protocols

Pin the actual public search index: 55 entries/167,953 bytes. Ordered complete
result-object expectations cover exact titles, mixed case, duplicate-parameter
first-value semantics, encoded Unicode and delimiters, and empty queries.
Expand the isolated actual-build corpus with a search deep link, article
HTML/title/HEAD, bounded same-article RSC canonicalization and denied paths.
Keep a native four-path allowlist and the existing no-egress/read-only fixture.

The initial H1 run passes other response checks but fails a cross-request RSC
body hash. Preserve that failure. Two direct-only repeats independently show
two changing 22-character values at specific Flight positions, with other data
unchanged. Original failed response bodies were not retained, so do not claim
a retrospective byte-level localization. Add a raw byte-forwarding upstream
observer: qualify exact chunked/trailer and HEAD wire bytes locally and on the
target. Preserve its first pre-app control failure; complete the target Python
reader's readinto interface and requalify before the full application run.

The final run passes 12 direct and 26 H1/H2 frontend observations. All 24
admitted responses match their actual same-request upstream status, body length
and full unnormalized hash. Separate cross-request RSC semantics permit only
the two observed key values to vary and require all remaining data to match;
ordinary response bytes and complete search-result objects remain exact.
This does not normalize transported bytes or establish early-delivery timing.
No server/importer/existing test/security implementation changes.

Counters show 24 admitted/completed requests, four connects and 20 reuses;
observer counts independently agree. Two denied paths never reach the observer.
No active/partial requests, spool reservations, waiters or connect failures
remain. Four idle connections and 786,432 reserved buffer bytes are a live-pool
snapshot before shutdown. Zubio exits zero; the disposable app, observer and
all owned namespaces stop and are removed. Fresh cleanup finds no matching
worker/tree; 55 source/index/config records, selected original process/package/
build metadata, 354 build-file hashes and three dependency links remain stable.
Runtime tool hashes match the bootstrap record.

Publish [the search/article record](MVP_UAT_NEXTJS_SEARCH.md) and
[38 final-run response rows](MVP_UAT_NEXTJS_SEARCH_RESULTS.csv), retaining failed
runs/controls and direct-repeat diagnostics privately. Browser hydration,
interaction/navigation, controlled integrations, incremental timing, lifecycle/
mixed-load budgets and independent review/final deployment remain open.
Existing upstream-range and unclassified CoreX findings retain their status.


## MVP acceptance qualification — actual-build backend restart and RSS investigation

Keep Zubio unchanged while stopping/rebinding only disposable copies of the
selected actual Next.js build. An H1 sampling observer and explicit H1/H2 asset/
positive-search checks cover warmed pools, empty 502 responses and exact 200 recovery.
Three immutable cohorts pass 18 restart cycles and 820 expected frontend
observations: 154 intentional 502 and 666 exact 200 responses. Native accounting reconciles
196 connect attempts plus 624 reuses; 42 connects, 154 refused attempts and 666
complete upstream responses. Eighteen queue waits finish without rejection or
timeout. Observed success gaps of 421.043–436.264 ms include deliberate probes,
sampling, application initialization and queueing, not production restart latency.

FDs return to baseline 13 after every cycle, with sampled peaks of 14–15. Live pools
retain two idle connections and 393,216 buffer bytes; active/partial requests, spool
reservations and waiters clear. The initial two-cycle cohort grows RSS by 290,816
bytes. Eight cycles after concurrent conditioning still grow by 401,408 bytes, so
retain these observations rather than claiming memory stability. Review the
pinned source: Rustls 0.23.46's default 256-entry session cache/eviction, two TLS 1.3
tickets and Zubio's 512-line logging queue are bounded-retention candidates.
No TLS/cache/logging configuration or application implementation is changed.

Test that hypothesis with 512 fresh verified TLS asset requests followed by
concurrent conditioning and eight cycles. Warm-up RSS samples at 256–512 requests
are identical; settled restart RSS fluctuates within 96 KiB above baseline and
ends at 10,747,904 bytes, with the last two samples equal. This is finite-envelope
support for warm-up/retention, not complete allocation attribution, sustained
leak absence or accepted production capacity. Stop further repeats at the
predeclared bound; no server fix is justified by the evidence.

Publish [the lifecycle record](MVP_UAT_NEXTJS_LIFECYCLE.md),
[308 individual response observations](MVP_UAT_NEXTJS_LIFECYCLE_RESULTS.csv) and
[18 cycle summaries](MVP_UAT_NEXTJS_LIFECYCLE_CYCLES.csv). The 512 additional warm-up
requests are verified/counted separately. All 55 selected source/index/config
records, original process/package/build metadata, 354 copied build files and
three dependency links remain unchanged. All three Zubio processes exit zero,
all 21 disposable app generations and observers stop, and fresh cleanup proves
no matching namespace/tree/worker. Runtime tool hashes match prior evidence.

No server/importer/existing test/dependency/security implementation changes.
This advances bounded actual-build recovery; final service identity/lifecycle,
browser/integration workflows, incremental timing, sustained mixed load and
accepted budgets, independent review and public deployment remain open.


## MVP acceptance qualification — actual analytics API with an owned provider

Browser setup succeeds but getDefault reports no browser and discovery returns
an empty list. No UI action is attempted; ask for the browser connection while
continuing independent acceptance. Browser hydration/search/navigation remain
untested rather than being relabeled as passed or not applicable.

Run the actual selected Next.js build, unchanged reproduced MVP executable and
an owned analytics provider in the disposable loopback-only network namespace.
Check eleven explicit environment values, including synthetic provider URL,
site ID/token and the captured application public base. Production environment
files, credentials and service sockets are absent; application inputs remain
read-only. A direct-origin baseline must obtain the known provider count first.

All 18 H1/H2 POST cases pass. Check missing page URL, malformed client JSON,
provider array/object counts, empty/malformed provider data, HTTP 500, the
application's five-second timeout fallback and a page value containing Unicode
and delimiters. Require exact response objects, expected status/protocol and
per-case provider-call counts. All 15 calls including the baseline satisfy
exact provider path/content type and all eight form fields, including URL/date/
site ID and synthetic token. Malformed-client/provider fallback responses are
behavior of the actual application. Timeout cases complete in 5,012.605 and
5,011.463 ms; delayed provider clients close and active handlers reach zero.

Native accounting records one connect, 17 reuses and 18 complete admitted
responses; active/partial requests, spool reservations, waiters and failures
are zero. One idle connection and 196,608 buffer bytes remain before shutdown.
Zubio exits zero; the disposable app/provider stop and all owned staging trees
are removed. Fresh cleanup, tool hashes, 55 selected input records, original
process/package/build metadata, 354 build files and three dependency links pass
before/after checks. Production services/listeners/permissions are unchanged.

Publish [the analytics API record](MVP_UAT_NEXTJS_ANALYTICS.md) and
[18 response rows](MVP_UAT_NEXTJS_ANALYTICS_RESULTS.csv), retaining protected
inputs/controllers/provider assertions, unavailable-browser receipt and separate
acceptance snapshot. No server/importer/existing test/dependency/security code
changes. Browser/live-provider and other integration qualification, incremental
delivery, sustained load/budgets, independent review and deployment remain open.


## MVP acceptance qualification — controlled actual-build mixed H1/H2 measurement

Predeclare a four-worker ceiling and ten combined scheduled requests per second,
with one 60-second phase per protocol. Use the selected actual Next.js build
and unchanged reproduced MVP in the disposable loopback-only namespace, nice 10,
read-only application inputs and seven explicit fixture environment values.
The six-case GET/HEAD mix covers CSS, article HTML/HEAD, positive/Unicode search
and the pinned empty-query error. Six direct references and 512 verified TLS
warm-ups precede measurement. Keep the three-path native allowlist and reduced
valid connection/request/upstream/handshake/8 MiB buffer caps.

Both phases pass all 600 slots, with no missed slots, retries or unexpected
status/body/content-type/protocol. All 1,200 measured responses preserve exact
representations and complete result objects; expected 400 responses remain
explicit. Completed rates are 9.998/9.997 requests per second. curl total p95 is
14.282/14.499 ms and p99 is 15.824/16.005 ms; worker wall p95/p99 includes its
extra process/capture overhead. Record CPU deltas and per-case percentiles.
Each transfer creates a fresh verified TLS connection, so this is not frontend
reuse/H2 multiplexing or comparative/saturation evidence. Sampled active
requests peak at one; four workers are only a ceiling.

Record 1,195 roughly 10 Hz samples. Native RSS starts at 11,198,464 bytes, peaks
at 11,235,328 and ends 12 KiB below baseline at 11,186,176; FDs return to 14
with peak 15. Sampled reserved buffers peak at 917,504 bytes, upstream sockets
at three and spool/waiters at zero. Next.js is measured separately: RSS grows
from 398,127,104 to 439,099,392 bytes with peak 442,257,408. Its resource demand
and longer behavior remain unqualified; do not treat frontend stability as
backend acceptance. Native counters reconcile 1,712 admitted/completed responses
including warm-up, three connects and 1,709 reuses, with no partials/failures/
queue waits. Three idle sockets/589,824 buffer bytes remain until shutdown.

Publish [the mixed-load record](MVP_UAT_MIXED_LOAD.md),
[12 protocol/case groups](MVP_UAT_MIXED_LOAD_RESULTS.csv) and
[12 resource windows](MVP_UAT_MIXED_LOAD_RESOURCES.csv); retain full traces,
predeclared envelope and exact tools privately. Propose only repeat-UAT guards
for this envelope: p95 50 ms/p99 100 ms, native RSS 32 MiB/FDs 64, existing
native caps and zero unexpected responses/missed slots. These post-measurement
proposals await owner acceptance; production demand/budgets and backend memory
remain open. No retrospective release threshold is inferred.

All 55 selected source/index/config records, original process/package/build
metadata, copied 354 build files, three dependency links and tool hashes remain
unchanged. Client/sampler workers stop, Zubio exits zero, the app stops and fresh
cleanup finds no matching root/worker. Production is unchanged. No server/
importer/existing test/dependency/security implementation changes. Browser/
integration and timing gates, representative broader load/comparisons,
independent review and final deployment remain open.

## MVP acceptance qualification — controlled actual-CoreX streams and crash/rebind

Use the unchanged reproduced `c77e42a` executable and the identified actual
CoreX v0.53.10 executable in a disposable, unprivileged loopback-only namespace.
Dummy keys and an owned OpenAI-shaped provider require zero real model calls.
Gate terminal output on actual first-content observations from both clients,
then hold another 0.5 seconds. Keep the strict SSE parser and negative controls.

Two direct controls and 88 complete H1/H2 proxy streams over TCP/Unix pass.
Every steady paired snapshot records two active requests/connections. Kill only
the owned CoreX child after first content on one H2 stream per transport: both
streams remain failed/incomplete. Four backend-down probes return empty 502;
CoreX restarts on the same TCP endpoint/Unix path and eight recovery streams
pass without Zubio reconfiguration. The main provider accounts for 92 requests,
maximum two active and zero unexpected. Each native instance reconciles 91
admitted requests, 90 completed, one partial, six connection attempts and 85
reuses; active requests/spool/waiters return to zero. Idle pools remain until
shutdown. Resource observations are bounded snapshots, not capacity evidence.

Investigate curl exit zero on the interrupted streams without changing the
server or weakening strict assertions. A separate smaller raw TLS/H2 cohort
confirms both transports send RST_STREAM code 2 without END_STREAM; both SSE
results remain failed. Retain the original observations and separate cohort
counts. No server defect is indicated. CoreX owns socket replacement; native
socket ownership/permissions are untouched. Shared fixture UID does not qualify
final cross-account service access.

Publish [the streaming/restart report](MVP_UAT_COREX_STREAM_RESTART.md),
[88 complete streams](MVP_UAT_COREX_STREAM_RESTART_RESULTS.csv) and
[eight negative observations](MVP_UAT_COREX_STREAM_RESTART_FAILURES.csv).
Retain exact tools, provider gates, client controls and full results privately.
Original production identities and persistent read-only health behavior match
before/after; all owned generations/workers/roots stop or disappear. Source,
tests, dependencies and security invariants remain unchanged. The initial live
Unix H2 finding, representative production load, final service permissions,
independent review and deployment/rollback observation remain open.

## MVP release preparation — independent security review packet

Prepare [the review scope and procedure](MVP_SECURITY_REVIEW.md) against unchanged
application `c77e42a` and the reproduced executable. Verify every one of the
original archive's 136 files against its Git object. Publish a 93-file non-doc
inventory with byte lengths and SHA-256 hashes; current source/tests/scripts/
configuration/deployment/build inputs match. The single differing historical
CI workflow is explicit, and the repaired qualified workflow is supplied
separately. Keep the frozen MIME prototype excluded.

Map ten existing trust boundaries to source/tests and bounded acceptance
evidence. Retain the initial unclassified live Unix H2 failure, upstream
Next.js range expectation failure and configuration drift without inventing
security diagnoses or clearing them. Identify final profile/capacity/browser/
application gaps and require an attributable independent scope/findings/retest/
decision report. This is review preparation, not an independent review or
approval; no reviewer is assigned or contacted.

Assemble a protected supplement with original source archive, verified
reproduced binary, repaired workflow and current public documentation/results.
Keep source/dependency/notice supplement 3 unchanged and reference its exact
checksum for the third-party handoff. Validate per-file/archive round-trip
hashes and privacy/permissions. No raw deployment evidence or credentials are
included, no tests or security invariants change and no production request or
configuration/service change is required. Public release remains pending.

## MVP security qualification — seeded H1 header and pipeline isolation

Run the unchanged reproduced `c77e42a` executable locally as the existing
unprivileged account with loopback-only TCP listeners, private Unix sockets,
explicit native environment and bounded resource/deadline settings. Predeclare
nine rejection families, 64 seeded variants each and both upstream transports.
Retain exact inputs and application-write cut positions. Unique rejected paths
and trailing valid GET sentinels make accidental backend admission observable.

The first fixture fails full preflight because the default H2 stream limit
exceeds its reduced per-peer request cap. Its two direct TCP controls pass;
no native process starts and cleanup passes. Preserve that attempt. Set only
the fixture stream cap to two, add failure traceback capture and run a separate
attempt with the identical request corpus. No existing test or server changes.

Preserve the passing completed-body observer cohort, then strengthen the
observer to record request starts before header/body parsing. Repeat the same
corpus solely to close that observation gap; the authoritative export/counts
below use this third cohort, not the sum of passing cohorts.

All 1,152 complete malformed sends return exactly one empty400 and EOF; none
reaches either backend, including its sentinel. All 22 positive proxy pipelines
and four direct controls pass, totaling44 proxy/eight direct responses with
exact methods, paths and opaque body lengths/hashes. Recovery controls follow
each family. Each native instance records576 rejections,22 admitted/completed
requests, one upstream connect/21reuses and no partials/failures/waiters.
Active requests/spool clear; live idle sockets/buffer reservations are explicit.

Both native children exit zero; backend threads stop and fresh cleanup finds
neither runtime trees nor matching native processes. Tool/corpus/binary hashes
and the public18-group export validate. Publish [the scoped result](MVP_UAT_HTTP1_FRAMING.md)
as a separate supplement to the immutable review handoff. No production request,
credential, model call, implementation or security-policy change. Plain H1,
finite header cases and application writes do not establish TLS/H2/body-error,
coverage-guided fuzzing, sustained-load or independent-review completion.

## MVP deployment evidence — deployed Nextcloud literal trust settings

Recheck browser discovery: no connected browser, so UI workflows remain pending.
Advance the deployed Nextcloud profile independently through read-only SSH.
The installed root and version-file fingerprint match the earlier observation.
One ordinary-account metadata query finds a regular mode0640 configuration
that is not readable to that account; no permission is changed.

Use a bounded privileged reader with read-only regular-file opens, nonblocking
shared locks and stable metadata checks. Match both installed loader files to
retrieved version-pinned34.0.2 public source hashes. Parse the sole default-
directory configuration as literals without running PHP or application code.
Return only nine-key presence/type/count/boolean summaries: two trusted domains,
HTTPS protocol/CLI URL, no literal trusted_proxies or other listed overrides.
No raw setting, domain, address, path or credential value enters the export.
Two observations and file fingerprints agree; an in-memory guard checks actual
secret fields are absent from the serialized response. Parser controls reject
dynamic expressions, duplicate root keys and extra code without evaluation.

Publish [the scoped trust-file observation](MVP_UAT_NEXTCLOUD_TRUST.md) and
[nine redacted rows](MVP_UAT_NEXTCLOUD_TRUST_RESULTS.csv), preserving protected
inputs, sources, reader controls and receipts. Upstream loader semantics permit
merged configuration, an alternate directory and NC_ environment overrides;
none is assumed absent in the actual request environment. Effective Apache/
FPM identity policy, enabled apps, staging data/clients and a reviewed concrete
fallback proposal still remain. No vulnerability or automatic config edit is
inferred from the current direct-Apache deployment's file settings. No native
implementation/test/dependency/security-policy change, production HTTP/DB/occ
request, application-code execution or service/permission mutation occurs.

## MVP workload preparation — private actual-log demand observation

Revisit the initial live Unix H2 result before another model call. Its saved
failure contains phase/error/wire/read/exit metadata, not the failed stream
predicates or usage. It cannot establish a cause retrospectively; retain the
finding without new inference cost or server changes.

Prepare workload-budget evidence from bounded read-only production-log
inspection. Navigate from selected source declarations, verify all three
selected current source hashes and read only known configuration paths for
recognized literal format definitions. No complete active/effective Apache
inventory is claimed. The selected Next.js stanza has no local CustomLog;
one server-log declaration stays unsupported. One Nextcloud-associated log
segment parses completely for its retained full lines and has recent records.

Aggregate lookback counts/minute peaks/status/method/protocol/response-body
bytes in remote memory. Retain only those aggregates and bounded read metadata;
discard addresses/users/URLs/referrers/agents and never write raw log lines.
Use nice10, at most8MiB/log and16MiB total, a finite source budget and60-second
deadline; reject rotation/truncation and discard partial boundary records.
Reader controls verify strict shapes, quoted escapes, counts and privacy.

Publish [the observation scope](MVP_UAT_DEMAND_OBSERVATION.md); keep actual
production figures and the budget-review draft private. The draft's proposed
future staging rate is explicitly unaccepted and is not run. No complete
traffic coverage, Next.js attribution, latency/concurrency/upload requirement
or capacity acceptance follows. Request the actual custom PHP target/workflow
and expected production demand from the owner while retaining prior findings.
No production request, service/configuration/permission change, implementation,
existing test, dependency or security-invariant change occurs. Remaining
review/application/deployment gates still prevent a production-complete claim.

## MVP application acceptance — actual desktop browser search/navigation

The managed browser still has no connected backend. Check the supported
fallback: installed Chrome156beta and Node24 can drive a new owned headless
profile without installing packages or accessing user profiles. Smoke-test DOM
control and visible sandbox status: namespace/Seccomp enabled. Preserve default
sandboxing and explicit browser environment. Use the copied actual Next.js
build and unchanged reproduced MVP in the existing loopback-only app namespace;
owned Unix bridges/SSH forwards connect direct/native H1 paths to the browser.
Block third-party page requests before dispatch; supply no real credentials.

Preserve two failed attempts. The first direct control verifies a complete
positive search then fails replacing input. Qualify corrected native selection/
focus/range checks with repeated trusted ASCII/Unicode input. The second direct
flow passes nine checks; its proxy flow exposes an omitted public script and
a503 consistent with the eight-slot global budget shared across route pools.
Verify the script as a regular public asset. Retain both failures; no server
defect is established and no original assertion/test is weakened.

The third disposable profile uses that exact asset,24 global upstream slots,
four connections/one idle per pool and16MiB buffers, with bounded status sampling
and resource-status checks. All18 direct/native UI checks pass: root/search,
positive/Unicode/no-result/short queries, repeat input, article click, browser
back and query deep link. Ten browser search bodies match full expected objects
from the pinned55-entry index; no uncaught page exception. Admitted essential
resources succeed and shared resource statuses agree. Retain27 intentional
unselected-path Fetch403s, four upstream manifest404s per flow and18 fenced
page requests. These are not full-site/integration approval.

Native accounting records68 complete responses,17 connects/51 reuses and zero
partials/active/spool/waiters. Nine idle sockets/1,769,472 buffer bytes remain
before shutdown;145 snapshots peak at nine upstream sockets/3,145,728 buffers
and one active request. No saturation or continuous-peak claim. Source55/build354/
three dependency links and the added public asset remain unchanged. Chrome/
native/app/relay/tunnel actors stop; fresh local/remote cleanup covers all three
attempts. Production remains unchanged.

Publish [the scoped browser report](MVP_UAT_NEXTJS_BROWSER.md) and UI/API/resource
exports; preserve screenshots/tools/results privately. Browser TLS/H2, external
effects/auth/forms/cookies/upgrade applicability, incremental timing, accepted
budgets, independent review and final deployment remain open. No server,
existing test, dependency or security-invariant change is made.

## MVP application acceptance — verified HTTPS/H2 desktop workflows

Qualify temporary certificate trust before running the actual app. Four fresh
owned Chrome profiles pass: untrusted CA rejected, matching trusted leaf accepted,
wrong hostname rejected and a new untrusted profile still rejecting the CA.
Only fresh child HOME NSS databases receive the generated public CA; system/user
trust and certificate/sandbox verification stay intact. All four control actors
stop and temporary profiles/private keys disappear.

Run the unchanged actual-build browser corpus against direct plain H1 and native
HTTPS/H2. All 18 UI checks and ten complete search API comparisons pass. Every one
of 88 recorded native responses has secure TLS 1.3/H2 browser metadata; a separate
normally verified handshake checks ALPN and the exact generated leaf. Scripts/
styles and shared resource status checks pass without uncaught page exceptions.
Retain 26 unselected Fetch 403s, four direct/six native manifest 404s and 18 fenced
page requests. Prior failures and integration exclusions remain explicit.

Native counters reconcile 65 complete responses, 17 connects/48 reuses and zero
partial/active/spool/waiters. Nine idle connections/1,769,472 buffer bytes remain
before shutdown; 141 snapshots peak at nine upstream connections/2,490,368 buffer
bytes and one active request. No capacity or continuous-peak claim. Selected
source/build/public-asset guards match; fresh read-only cleanup finds no owned
profiles, generated-key roots, browser processes or remote staging actors/root.

Publish [the HTTPS/H2 report](MVP_UAT_NEXTJS_HTTPS.md) with UI/API/resource and
certificate-control exports. No server, existing test, dependency, security
invariant, production service or trust-store change. This closes the selected
desktop TLS/H2 check; actual certificate deployment/renewal, wider workflows,
accepted demand/budgets, independent review and public acceptance remain open.

## MVP acceptance preparation — selected Next.js workflow applicability

Follow layout/header imports beyond the earlier selected source directories.
The complete src capture includes membership hooks/provider adapters and a
newsletter form, so authentication/forms cannot be dismissed as inapplicable.
Two bounded process/cwd-anchored read-only observations match 70 files/193,126
bytes, including 62 src code files. The original 44 source hashes and fresh
55-record source/manifest/index capture also match. No application execution,
production HTTP request, environment-file read or service change.

Installed TypeScript 5.9.3 parses 67 code files with zero syntax diagnostics.
Review relevant AST/source and selected build-manifest counts: zero registered
node/edge Server Actions, zero use-server directives, two explicit API handlers
with existing bounded search/analytics evidence. No literal native form does
not mean no form: NewsletterForm and membership/comment components are present.
No direct WebSocket/EventSource constructor or owned upgrade endpoint is
identified; indirect external SDK behavior stays unqualified. Client membership
display conditions are not treated as server-side authorization proof.

Publish [the scoped applicability report](MVP_UAT_NEXTJS_APPLICABILITY.md) and
eight observation/status rows. Remove only the need to invent a Server Action
workflow for this pinned build. Keep provider accounts/sessions/subscription/
comments, incremental timing, final policy/capacity/review/deployment gates open.
No server feature, existing test, dependency or security invariant changes.

## MVP blocker B3 — H2 reset while upstream delivery is stalled

An actual Next.js RSC wire-delay fixture passes its twelve TCP/Unix declared/
chunked relay controls and H1 cases, then fails H2 cancellation on the unchanged
c77e42a binary. Preserve that first failure. A second diagnostic reproduces it:
client stream 3 sends CANCEL after the exact 1,024-byte prefix, but forty samples
over four seconds retain one active request/upstream connection and 524,288
buffer bytes. The gate remains closed; no upstream disconnect is observed.

Localize the missing reset polling in the H2 response path. A repository
regression fails before the fix. Race safe SendResponse reset notifications
against representation/body preparation before headers, and SendStream reset
notifications against body-frame waits afterward. Preserve framing, deadlines,
flow control, ownership and partial-response accounting. No unsafe Rust,
dependency, importer expansion or weakened original test.

The regression passes TCP/Unix, stalls before headers and mid-body, cleanup
within one second against a ten-second progress limit, and same-H2-connection
recovery with exact backend counts. Full validation passes 202 ordinary Rust
tests plus all eleven enabled external fixtures, 41 Python tests, compiler unsafe
negative controls, formatting, strict Clippy and optimized build.

The fixed ordinary executable then passes all twelve actual-build H1/H2 cases
over TCP/Unix: eight exact complete RSC bodies and four exact incomplete prefixes,
normal early delivery, cancellation and recovery. H2 streams 1/3/5 share one TLS
session; stream 3 resets CANCEL and stream 5 completes. Twelve relay controls
still pass. Each native transport records six requests/four complete/two partial,
three connects/three reuses, zero active/spool/waiters and one idle connection/
196,608 buffer bytes until shutdown. Source/build guards and fresh cleanup pass.

Publish [B3's closure and limits](MVP_UAT_H2_CANCELLATION.md) with two redacted
exports. Controlled wire timing is not natural Suspense/capacity acceptance.
Mark the older immutable UAT/review packages superseded for release acceptance;
their passes do not qualify the changed executable. Updated candidate evidence,
packaging/reproducibility, owner application/load decisions, independent review
and final deployment remain open. Production stays unchanged.

## Fixed candidate 72d2562 — clean builds, CI and reproduced-artifact repeat

Run the unchanged reviewed checker on committed source 72d2562. Two fresh
offline source/target builds match at 10,346,936 bytes, SHA-256
11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3.
Both version/schema checks pass. All 189 archived regular files match Git blob
identities; all 93 non-documentation inputs match the ordinary-build B3 test
inputs. Preserve the same-host/shared-toolchain limits and separate recipes.

Authenticated read-only CI observation follows the existing run, without
rerunning jobs. Run 1076 succeeds for the exact fix commit: 202 Rust tests,
eleven external fixtures ignored, 41 Python tests, ten owned unsafe-code roots/
negative control, formatting, strict Clippy, optimized build and the dependency
audit/deny job. Retain full logs/metadata privately. The eleven separately
enabled local fixtures remain source-bound evidence, not claimed CI executions.

Run the unchanged actual Next.js RSC corpus against the reproduced executable:
twelve native cases/twelve relay controls pass over H1/H2 and TCP/Unix. Eight
complete bodies match their own upstream emissions; four cancelled prefixes
remain incomplete, release upstreams and allow recovery. H2 streams 1/3/5 share
one TLS session. Source/build guards and fresh owned cleanup pass. No real
credentials, production application request or service mutation.

Publish [the fixed-candidate record](MVP_FIXED_CANDIDATE.md) and its separate
RSC export. Earlier c77e42a packages remain superseded; no old application pass
is relabeled for the new artifact. Updated handoff, wider candidate-specific
qualification, application/load decisions, independent review and final
deployment remain open. No implementation, test, dependency or security-policy
change is made in this checkpoint.

## Fixed candidate handoff — source, dependencies, notices and review

Prepare one current UAT/review handoff for application commit 72d2562 and its
reproduced executable. Preserve the exact 189-file source archive and separately
inspectable 93 non-documentation inputs; generate a new source inventory without
rewriting the historical c77e42a inventory. Keep source and documentation
identities separate, bind the new candidate receipts/acceptance ledger, and
retain historical failures and older-artifact limits.

Reverify the unchanged 169 locked registry archives, preserved legal/attribution
files, upstream supplements/toolchain notices and supplied vendor contents.
Resolve the fixed source's locked dependency graph offline from that vendor
export. This is source-export qualification, not another build. Verify package
member hashes, restrictive modes, exact source/artifact identities and archive
round trip. External delivery receipt/checksum avoids a circular archive hash.

The [updated review handoff](MVP_FIXED_SECURITY_REVIEW.md) retains R01–R10,
adds current B3 source/regression focus and requires an attributable independent
result. No reviewer/approval is invented. Raw deployment/app captures,
screenshots and credential inputs are excluded; no service is installed or
activated. Wider fixed-candidate acceptance, application/load decisions,
independent review and authorized deployment remain open. No implementation,
existing test, dependency version or security policy changes.

## Fixed-candidate application qualification — Nextcloud/PHP repeat

Repeat the original disposable Nextcloud 34.0.2 corpus with the reproduced
72d2562 executable. All five checker/fixture/support/probe hashes match the
original run; no case or assertion changes. The outer supervisor adds only an
early owned-root receipt and total deadline. Reverify the identical publisher-
verified archive and installed PHP/FPM 8.3.36, curl/Apache and selected modules.
Use new private configuration, SQLite/data/session/upload paths and dummy
credentials; no production application configuration or data is loaded.

All 268 observations pass: 134 Apache baseline/134 native, split 134 H1/134 H2.
Session/CSRF/cookie identity and logout revocation pass for all four cohorts.
DAV and exact binary/range/conditional operations pass. All four resumable
cohorts assemble the expected 5,296,141-byte file after a new-connection resume,
and abort/remove uploads without altering the completed file. Native fixed-
script PHP forms/PATH_INFO/httpoxy/session/multipart checks retain their
distinct fix_pathinfo contract. Complete case/method/status/protocol sequence
matches the prior run; dynamic bodies retain their semantic assertions.

Native accounting records 134 complete responses, 12 connects/122 reuses and
zero partial/active/spool/upload/blocking/waiters. One idle connection/196,608
buffer bytes remains until shutdown. Owned actors stop, runtime empties and the
whole temporary tree/archive is removed. Fresh read-only cleanup and before/
after runtime/source checks pass. A late progress observation supplies no
verdict; terminal receipts and the independent cleanup check are authoritative.

Publish [the fixed-artifact report](MVP_FIXED_NEXTCLOUD.md) and 268 redacted rows
as a supplement to the unchanged sealed handoff. Deployed merged/env trust,
apps/storage/clients, production upload sizes and final service/load/review/
deployment gates remain open. No implementation, existing test, dependency,
security policy or production-service change.

## Fixed-candidate operations — isolated service and failure recovery

Bind the existing lifecycle, FPM/storage and Apache controllers to reproduced
source-72d2562 executable 11d8558d. All original controller/probe/helper hashes
and assertions match. Pass 15 lifecycle groups, twelve HTTP-backend observations,
32 FPM/storage cases and six Apache fallback cases. Five sandbox preflights pass.
Reload preserves an admitted 7.5 MB response; invalid/mismatched/expired inputs
retain service. TCP/Unix backends and FPM recover after stop/rebind. A private
2 MiB service-namespace mount reaches ENOSPC: uploads reject before backend
execution, static/control stay healthy and restored capacity recovers uploads.
Explicit whole-site Apache fallback also recovers without replay.

Restore binary/config/certificate between ordinary and reproduced builds of the
same B3-fixed source; this does not establish source-version/schema downgrade
or actual public-listener inverse. Retain an initial runner setup failure and
its cleanup separately; correct staging/probe selection and gate all inputs
before the authoritative batch. A fresh read-only check finds all four owned
units unloaded, trees absent and no matching workers. Production is untouched.

Publish [the fixed operations report](MVP_FIXED_OPERATIONS.md) and 65 redacted
rows. Verify source/unit/fixture identities, exports and unchanged sealed package;
update the private acceptance ledger without clearing unrelated findings. Final
service identity, backend/key access, renewal, accepted workload budgets,
independent review and authorized cutover/observation remain open. No server
implementation, existing test, dependency or security invariant changes.

## Fixed-candidate protocol pressure — unchanged bounded corpus

Repeat the eleven existing slow-client/H1/H2 pressure cases on the reproduced
72d2562 executable. Verify original controller, all three helpers and encoded
header fixture hashes before launch. Preserve the restricted transient service,
owned loopback traffic, reduced limits and safety envelope. All eleven cases
and 244 ordinary health responses pass. Slow requests/readers and zero windows
release resources; reset/control/excess-stream and malformed-header cases retain
ordinary service and recover. No process restart occurs.

Observe 1,073 process samples: RSS grows 384 KiB, descriptors peak at 16 from 12
and return to 12 after each case, buffer reservations peak at 663,552 bytes.
Record the largest ordinary-client time of 72.188 ms; this is no production SLO
or controlled comparison. Final connection/request/handshake/upstream/buffer/
spool/upload/blocking counts are zero. Stop and sandbox preflight pass. A fresh
read-only query finds no owned tree, loaded unit, MainPID or matching workers.

Publish [the fixed-artifact supplement](MVP_UAT_PRESSURE.md#fixed-executable-repeat)
and eleven new rows, preserving historical measurements and sealed package.
Verify exports/source/unit hashes and retain the updated acceptance ledger.
Production remains untouched. No implementation, existing test, dependency or
security policy changes. Actual mixed workloads, accepted budgets, independent
review and final deployment/cutover remain open.

## Fixed-candidate CoreX — controlled streaming, interruption and rebind

Repeat the unchanged actual-CoreX main corpus and separate H2 frame diagnostic
using reproduced source-72d2562 executable 11d8558d. Check controller, both
workers, strict parser/client/fixture hashes before launch. Use the same pinned
CoreX 0.53.10 bytes, unprivileged isolated loopback namespaces, private app state,
dummy keys and owned provider. Source CoreX hashes remain stable; no real
inference or production service/socket/configuration mutation occurs.

Pass 88 complete main proxy streams with causal early-delivery gates, exact
answer/usage/stop/DONE and same-frontend persistent health across TCP/Unix H1/H2.
Kill only the owned CoreX child after prefixes arrive; two interrupted streams
stay failed/incomplete despite curl exit zero. Four down checks yield 502 and
rebind restores eight complete recovery streams. Separate diagnostic has sixteen
positives and confirms both interrupted H2 streams reset with code 2 and no
END_STREAM. Preserve the original 92/20 provider accounting and negative/positive
cohort distinction, rather than inflating the main export.

Main pools retain six attempts/four connects/two refused, 85 reuses and
88 complete upstream responses per instance. Active/spool/waiters settle to
zero; two idle connections/393,216 buffer bytes remain until shutdown. All owned
actors stop, both temporary roots are removed and fresh checks find no workers.
Publish [the fixed-artifact supplement](MVP_UAT_COREX_STREAM_RESTART.md#fixed-executable-repeat)
and new 88-positive/eight-negative exports, verify exact field projections and
unchanged sealed package, and retain the updated private acceptance ledger.

The earlier unclassified live Unix/H2 assertion stays open. Accepted demand,
final socket/service permissions, independent review and authorized deployment
remain qualification gates. No implementation, existing test, dependency or
security invariant changes; no new MVP feature requirement.

## Fixed-candidate framing — backend isolation; performance preflight deferred

Stage the existing three-way CoreX benchmark for the reproduced fixed binary,
verifying the original short-root controller/harness/fixture and support hashes.
The unchanged target preflight rejects CPU use above its 15% gate before any
benchmark launches. Four read-only follow-up samples remain 66–97% busy; there
is no owned benchmark namespace. Preserve the failed preflight and observation
receipts. Defer comparison until a fresh passing preflight; do not weaken the
gate or claim new measurements from the older artifact.

Meanwhile repeat the existing seeded framing campaign locally with only its
binary path/identity changed. The exact 576-case corpus matches. All 1,152
TCP/Unix malformed requests are fully sent and receive exactly one empty 400
and EOF; no rejected request or trailing sentinel starts at either backend.
All 44 proxied/eight direct control responses pass exact opaque-body/pipeline
assertions. Per native instance, retain 576 rejections/22 completions, one
upstream connect/21 reuses and one idle connection/139,264 reserved buffer bytes
before shutdown. Both processes exit zero, all owned threads stop and fresh
cleanup finds no runtime or matching worker.

Publish [the fixed framing supplement](MVP_UAT_HTTP1_FRAMING.md#fixed-executable-repeat)
and eighteen new group rows, alongside the explicit deferred-benchmark record.
Verify source/export/cleanup identities and preserve the sealed package and
all prior findings. No implementation, existing test, dependency, security-policy
or production-service change. Benchmark, accepted load budgets, application/
deployment decisions and independent review remain open.

## Fixed-candidate operator handoff — explicit current executable

Correct the primary UAT preparation instructions, which still displayed the
superseded 054f436b executable and 212-test record after the newer-candidate
notice. Make source 72d2562, reproduced binary 11d8558d and the verified current
package/receipt primary; move the older build's validation into the historical
section. Use explicit bundle-relative executable paths so an older PATH entry
cannot select a different build. Separate 213-test local source validation from
202-test CI plus eleven ignored external fixtures; both have 41 Python tests.
Link the current record from README without perpetuating the older count.

Verify the sealed archive, payload executable/template hashes and the documented
version/schema commands against the fixed bundle. No runtime/service starts;
the immutable package is unchanged. Preserve receipts privately and keep all
later application results as separate supplements.

The target performance preflight briefly passes at 8.412% CPU, but its separate
attempt's startup guard again rejects above 15% before launching any fixture.
Retain both rejected attempts and the passing read-only observation. No benchmark
result or capacity approval is inferred, no threshold is relaxed and no further
automatic retry is made in this checkpoint. Production remains untouched.
Application/load decisions, final service/renewal/cutover and independent review
remain open. No implementation, existing test, dependency or security changes.

## Fixed-candidate static content — pinned profile acceptance

Repeat the existing corrected 44-case static corpus on reproduced source-72d2562
executable 11d8558d. Verify the exact historical controller, helpers and capture
before launch. Use the same four captured assets/timestamps/MIME values and
explicit five-URL allowlist with deny remainder. No fresh production HTTP or
configuration/content baseline is queried; current policy is not inferred.

All TLS H1/H2 GET/HEAD, representation/validator/range and protected/unlisted-path
assertions pass. The complete case/status/size/body-hash sequence matches the
historical result. Native accounting records 32 complete responses/twelve
rejections/zero partials. The original sandbox/check/doctor and runtime-path
guards pass. All request/connection/buffer/spool/upstream resources drain; stop
unloads the owned unit and removes its tree. A fresh read-only check confirms
no tree, loaded unit, MainPID or matching worker.

Publish [the fixed-artifact supplement](MVP_UAT_STATIC.md#fixed-executable-repeat)
and 44 new rows. Verify source/unit/export/cleanup identities, preserve the sealed
package and earlier drift findings, and retain the updated private acceptance
ledger. Current inherited policy, public names/browser behavior, final file/key
access/renewal, accepted load, independent review and authorized cutover remain
open. No implementation, existing test, dependency, importer or security change;
production remains untouched.

## Fixed-candidate Next.js browser — normal TLS/H2 workflow repeat

Discover no connected managed browser, then use the unchanged qualified fresh-
profile Chrome fallback. Match browser build metadata and verify all original
UI/controller/worker/case/certificate/support sources. Adapt only outer-runner
repository/binary paths and current executable identity. Repeat the four fresh
CA/name controls and existing actual Next.js HTTPS/H2 workflows against source
72d2562 executable 11d8558d; no certificate or sandbox bypass.

All eighteen UI assertions and ten complete API-object checks pass. Four
certificate controls pass. Preserve 84 native browser observations, all secure
TLS 1.3/H2, including 24 observed Fetch 403s; native counters separately record
64 completed/26 rejected/zero partials, nineteen connects/45 reuses and no
connect/queue failures. Collection stops before tab closure, so no complete
wire-capture or attribution of the six unmatched native responses is claimed.
Keep four direct/six native manifest 404s and eighteen fenced page requests.

Source 55-record/extra-asset guards, copied 354-file build and three dependency
links match before/after and the earlier capture. All owned app/browser/native/
relay/tunnel actors stop, private keys/trust stores disappear and fresh checks
confirm all five profiles and remote fixture workers are gone. Nine idle upstream connections/
1,769,472 buffers remain only until native shutdown. Correct a projection-only
CSV null/blank mismatch, retaining its failed checker and without rerunning
workloads or changing assertions.

Publish [the fixed browser supplement](MVP_UAT_NEXTJS_HTTPS.md#fixed-executable-repeat)
and separate UI/API/resource/certificate exports. Verify each projected field,
source identities and unchanged sealed package; retain the updated private
ledger. Earlier findings, integrations, accepted budgets, independent review
and final service/renewal/cutover remain open. No implementation, existing test,
dependency, importer or security-policy change; production stays untouched.

## Fixed-candidate three-way comparison — complete controlled cohort

Preserve three rejected host-CPU preflights. Read-only CI state shows the latest
rejection overlaps run 1086 from the preceding documentation push; verify that
run and both jobs complete successfully. Timing does not establish CPU causation.
After that actual state change, the separate fourth attempt passes the unchanged
startup gate at 0.688% CPU. Hold pushes until measurement and cleanup finish.

Run the original 54-trial one-client/two-second/three-repeat Apache-TCP,
Zubio-TCP and Zubio-Unix corpus with the reproduced fixed executable. All
42,205 measured requests and 216 warmups pass with zero response failures or
unexpected provider requests. Native warm/fresh connection and queue assertions
pass; capture per-trial throughput/tails/CPU/RSS/FD and preserve Apache counter
limits. Verify all 205 transferred evidence files/14,955,423 bytes. Owned
children stop, runtime empties, the guarded namespace is removed and a fresh
query finds no root or worker. No real inference or production change occurs.

Publish [the fixed comparison](MVP_FIXED_COREX_BENCHMARK.md) and 54 separate rows;
keep historical cohorts and rejected attempts intact. Verify source/artifact/
export identities and unchanged sealed package. Clarify the 93-file inventory
covers archived inputs outside docs/, including its pinned README; the later
repository README is separate documentation, not a changed package input.

Refresh [the audit's minimum remaining work](MVP_COMPLETION_AUDIT.md#acceptance-and-deployment-follow-up):
feature-complete UAT is delivered; actual profiles/workflows, accepted demand
and budgets, final identity/key/socket/renewal, independent review and authorized
cutover/observation remain. Preserve the older CI1078 stopped-port fixture bind
failure with its missing port-owner evidence; current CI1086 success does not
claim a fixture fix. No implementation, existing test, dependency, importer or
security invariant changes. Controlled benchmark success is not production
capacity or full milestone completion.

## Owner-selected production test scope — private canary preparation

The owner identifies five concrete targets covering pure HTML, Astro HTML,
Next.js, Nextcloud and PHP. Preserve the domain mapping and current source
observations privately. Five bounded credential-free root GETs pass normal
certificate validation/H2: four 200s and Nextcloud's un-followed 302. Capture
bounded headers/bodies outside git. These observations do not qualify full
workflows, authenticated behavior or migration.

Read twelve candidate Apache source files without modification; exact literal
name matching finds one HTTP/HTTPS vhost pair per selected target. All observed
HTTP vhosts contain HTTPS redirects. A dedicated private HTTP backend must be
qualified before Zubio → Apache; ordinary port-80 redirect vhosts cannot simply
be assumed suitable. Effective inherited policy and existing source drift stay
unqualified. The actual PHP target is now known, with workflow/test data pending.

Publish [the private canary sequence](MVP_CANARY_PLAN.md) and five redacted
baseline rows. Prioritize the first static site, then Astro, Next.js, PHP and
Nextcloud; retain Apache for Nextcloud and initial fallback. Prepare the concrete
backend/service/TLS/rollback proposal before existing-service changes. No
persistent canary, listener switch, Apache reload or application mutation occurs
in this checkpoint. No implementation, existing test or security policy changes.
The separate CI fixture investigation is deferred behind canary preparation.

## First-site private canary proposal — validated without activation

Prepare the source-bound first-site Apache backend diff, concrete fixed-binary
Zubio configuration, sandboxed non-root unit, separate fourteen-day test leaf,
checksum-labelled upload set and activation/complete inverse runbook. Keep the
local CA key and production private keys out of the upload. Discover an occupied
non-loopback Apache port and leave it unchanged; select two free loopback ports.

On fidelity, stage only owned temporary files and run systemd unit verification,
full native check/doctor and baseline/candidate Apache syntax validation using
the verified running master's invocation argument. All pass. Preserve the
expected short-lived test-certificate doctor observation. Confirm the selected
source hash and Apache unit identity are unchanged, both proposed ports remain
unbound and the complete temporary tree is removed. SELinux is observed disabled;
no host policy changes. Seal protected payload hashes and preparation receipts.

Update [the canary plan](MVP_CANARY_PLAN.md#prepared-first-site-configuration-and-activation)
with this result and its limits. Existing Apache reload authorization is the
next activation step, not another feature prerequisite. The runbook guards
against input drift and pending unrelated configuration changes; syntax alone
does not prove effective policy or running/disk equivalence. No persistent
installation, service start, Apache reload, public switch, application mutation,
implementation change or test/security-invariant change occurs. Actual serving,
inverse rehearsal and site acceptance remain open.

## First persistent private canary — running on fidelity

The owner approves the Apache reload. Recheck all twelve selected source hashes,
the running Apache binary/master invocation, free target ports and absent new
paths. Capture the complete 141-file native include set. Preserve a failed curl
JSON helper attempt that stops before final installation/reload; remove its
guarded staging tree and use explicit write-out fields on the next attempt.

Install only the prepared new canary files and test leaf, verify the six payload
hashes/final permissions and full native check/doctor/unit/Apache syntax. No
original included config hash changes. Activate the loopback backend with a
graceful Apache reload and start the new sandboxed non-root Zubio unit, disabled
at boot. Verify actual running binary, process security, binds and root body.

The first real wire corpus records public-edge cache/ETag differences and an
HTTP directory redirect from the new backend. Preserve the failure. Identify
Cloudflare on the public path and compare directly to the actual Apache TLS
origin with normal Host/SNI/chain verification. Correct only the new private
vhost's canonical HTTPS scheme/port using Apache's documented TLS-offload
ServerName setting; verify syntax/current hashes before a second graceful reload.
No access rule, original vhost, runtime/importer code or existing test changes.

Thirty direct-origin observations and eight extra validator observations pass
across H1/H2, totaling 72 paired HTTP requests. Three fresh-profile browser trust
controls pass at the real default-port origin through SSH: untrusted rejection,
normal trusted TLS 1.3/H2 to loopback, then fresh untrusted rejection. A private
owner launcher passes its headless check. Preserve corrected helper failures for
DOM-title whitespace and absent curl output on 304; retain exact assertions.

Verify 547 exported files/13,350,007 bytes, remove remote staging/test-key copy
and owned local profiles/tunnels, and query the intentionally persistent service
again. It remains ready/active with zero restarts, no partial responses and zero
active clients/requests/handshakes/reserved stream buffers in the final snapshot.
All 141 original include hashes and Apache master/unit identity remain unchanged;
public edge/origin root health pass. Seal protected current-config/evidence
identities and publish [the actual canary/handoff](MVP_FIRST_PRIVATE_CANARY.md).

This is the first actual private site deployment, not public acceptance. Full
backend inverse rehearsal, other sites, broader policy/workflows, owner acceptance,
budgets, final service/renewal and independent review/public rollout remain open.

## Running private canary — certificate rotation and exact restoration

Revalidate the actual fixed binary/unit/configuration and current private test
certificate. Generate a distinct matching leaf locally using the existing test
CA; never upload the CA key. Stage protected versioned certificate/key paths,
run full check/doctor as the non-root identity, then exercise the installed unit's
reload and the exact original configuration/manifest inverse.

Preserve the failed first qualification: it incorrectly expects another request
on an idle old TLS connection after reload. The pinned HTTP/1.1 implementation
explicitly closes retired identities to prevent reuse for a newly assigned site.
Fresh handshakes already verify original/replacement/original certificates, but
the wrong connection assertion also interrupts the helper's cleanup checks.
Independently verify the exact original files/served certificate, remove its
unused version, and retain the failure/source-backed disposition unchanged.

The corrected rehearsal requires EOF on both retired idle connections and uses
fresh handshakes for new-generation traffic. It passes generations 3/4/5, distinct
normally verified TLS 1.3/H2 fingerprints, complete expected root bodies, same
PID/start identity and zero restarts. Restore exact original TOML/installed
manifest and verify all six installed payload hashes. No runtime or existing
test change, Apache reload, access-policy relaxation or public certificate edit.

Verify 22 exported files/315,112 bytes without private-key payloads. Remove both
remote staging trees, the temporary installed key version and the generated local
test key. Fresh cleanup finds the canary ready at generation 5, zero active
clients/requests/handshakes/partial responses/upstreams/reserved stream buffers;
all 141 original Apache include hashes verify. The previous protected canary
manifest remains unchanged. Publish [the scoped result](MVP_PRIVATE_CANARY_TLS.md)
and clarify persistent-connection retirement in the operator guide. Real renewal
ownership/alerting, final production identity, restart interruption, complete
backend/listener inverse and the remaining acceptance/release gates stay open.

## Actual Astro profile — second persistent private canary

Recheck the selected Astro TLS source and actual build: 104 regular files,
20,452,656 bytes, no symlinks/special files/observed .htaccess files. Its plain
redirect vhost points to a different older root. Read inherited policy without
modification; native filename protection does not express every original suffix
denial, and directory listings/global aliases are not native static equivalents.
Report the gap, retain whole-site Apache fallback and add no runtime/importer
feature or source-MVP blocker for complete fidelity compatibility.

Prepare a separate fixed-binary private unit/backend/test leaf, with both source
names, canonical HTTPS origin and original application/access body. Apache's
already loaded remoteip module accepts regenerated forwarding only from loopback.
Validate schema, both certificate names, all six final installed hashes, native
check/doctor, systemd and full Apache syntax/include context. Continue the selected
private-canary deployment under the existing Apache reload approval; activate the
new loopback backend and new disabled-at-boot non-root unit with one graceful
Apache reload. Preserve all 142 previous include hashes/master identity and the
existing blog's installed files, generation, readiness and actual root body.

Controlled checks verify effective forwarded client identity and removal of
spoofed forwarding input. The actual build corpus passes 312 H1/H2 observations/
622 HTTP requests/86,317,612 checked body bytes, including all source file hashes,
full video/ranges, directory routes/listings, alias Host/SNI, MIME/validators and
inherited filename denials. All 104 build identities remain unchanged afterward.

Three fresh-profile browser trust controls and four observed-link trusted clicks
pass with normal private TLS 1.3/H2. Preserve an initial failed browser helper
that expects the Linux download landing page to remain open; its pinned HTML
immediately refreshes to an external release page. The corrected fourth check
requires that exact handoff and blocks it before external fetch. Media/external
browser resources remain fenced; separate HTTP video checks retain their scope.
Inspect the actual controlled root screenshot. No application/existing test edit.

Wrong-site SNI fails in both directions. Verify all 2,506 exported files/
87,666,413 bytes, remove the remote staging/test-key copy and owned local browser
profiles/tunnels, then confirm both canaries stay ready. Seal protected current
config/results and verify earlier blog/TLS evidence manifests unchanged. Publish
[the Astro handoff](MVP_ASTRO_PRIVATE_CANARY.md). No original vhost/key/public
listener/DNS change, public switch or new implementation feature occurs. Owner
acceptance, the remaining three profiles, final public trust/identity/renewal,
budgets, independent review and complete inverse/rollout remain open.


## Actual Next.js private canary qualification

Continue the approved private deployment work with the fixed reproduced executable
and a new loopback-only third unit/backend. Extract only the selected main TLS
vhost, excluding its authentication sibling. Preserve 143 pre-existing Apache
include hashes, original master identity and both previous canary generations/
installed manifests. Validate native configuration, full-context Apache syntax,
actual unit/sandbox/binary, regenerated forwarding identity and spoof removal.
No runtime, importer, dependency or existing test changes occur.

Resolve the serving retained release from bounded text markers rather than the
working-tree build. Pin actual process/start identity and metadata before/after;
all 58 sampled public assets match release-file bytes. Nine public pages and the
assets pass 142 H1/H2 observations/300 HTTP requests. Four additional requests
establish original 404/candidate 400 for an encoded separator; do not mark that
legacy behavior compatible or weaken frontend guards. Two original page controls
establish shuffled card order; retain exact normalized content/links/assets/forms
and header comparisons rather than asserting cross-request raw HTML hashes.

Three fresh-profile trust controls and four trusted discovery-page clicks pass
with normal TLS 1.3/H2. Component evidence covers small tree prefetches; an extra
full-component replay receives an original 307 and remains unqualified. Preserve
the earlier browser provenance failure and metadata-read caller failure; the
continuations retain strict TLS checks and the existing reader cap. Inspect the
root screenshot and pass the disposable launcher's headless check. Authentication,
business writes, authenticated realtime and full PWA behavior remain unqualified.

Verify 1,305 exported files/22,999,624 bytes; remove both owned staging trees and
the temporary uploaded leaf-key copy. Earlier 703/69/2,617-file evidence manifests
still verify. All three services remain ready, disabled at boot. Publish the
[Next.js handoff](MVP_NEXTJS_PRIVATE_CANARY.md). Owner acceptance, PHP/Nextcloud,
budgets, final identity/trust/renewal, independent review and public switch/full
inverse remain open; the source MVP remains feature-complete for UAT.


## Actual PHP native private canary qualification

28 October 2026. Run the fourth selected private profile with the fixed reproduced
executable: native Zubio → existing PHP-FPM Unix socket. The existing Apache
identity already has the socket ACL; use UID/GID48 without changing that ACL,
FPM configuration, original vhost or public traffic. Exact root/index mappings
execute only the approved public script; a separate static asset route disables
index discovery. Pin 18 application PHP source files and inventory the five-file public
root, including hashes for PHP/static payloads; qualification helpers exclude
database/environment reads.

Native schema/check/doctor, unit verification, actual sandbox/binary/identity and
installed hashes pass. Preserve the first failed HTTP report: the private closed
MIME map was empty. Supply the three observed MIME types in private configuration,
validate/reload and repeat. Keep the helper's mistaken unknown-host 421 assumption;
the corrected single-site check requires 404. No runtime/importer/dependency or
existing test changes occur; source MVP remains feature-complete for UAT.

The passing repeat has 122 HTTP requests, 72 assertion records and 20 paired
negative-path observations over H1/H2. Check anonymous login root/index/query
pages, exact CSRF-only-normalized HTML/security headers, secure cookie/session
reuse, all three source-exact assets, HEAD/ranges/304 responses using each server’s own validators, protected and
private application paths and unknown Host. Native weak ETags differ from Apache
strong values; extra native static nosniff stays enabled, not emulated away.

Three browser trust controls and scoped login/form/asset rendering pass normal
TLS 1.3/H2. Preserve the first failed DOM helper that reads a shadowed form.action;
the separate attempt uses literal attributes. Inspect the root screenshot and
pass the headless owner launcher. No credential/business submissions occur.
Stop/start only the new private unit: frontend/runtime disappear, original site
and earlier canaries remain healthy, and the anonymous session survives restart.
Current generation 1/zero automatic restarts; wrong-site SNI rejects both ways.
All 144 Apache include hashes, original Apache/FPM identities, socket identity/
ACL and earlier three canary manifests/generations remain unchanged.

Verify 990 exported files/1,077,487 bytes, remove the owned remote staging/key copy
and local browser profiles/tunnels, retain the installed leaf, and confirm all
four canaries ready. Prior 703/69/2,617/1,458-file evidence manifests still verify.
Publish [the PHP handoff](MVP_PHP_PRIVATE_CANARY.md). Authenticated application
workflows, owner acceptance, deployed Nextcloud, budgets, final identity/trust/
renewal, independent review and public switch/full inverse remain open.


## Deployed Nextcloud private canary and backend inverse

28 October 2026. All five selected sites now have running private profiles.
The fifth deployment retains whole-site Apache fallback for actual Nextcloud
34.0.2 and the existing PHP83 FPM Unix socket/storage. Preserve the original
vhost/.htaccess/private-data rules, add only loopback backend/TLS-offload metadata
and new bounded Zubio unit, then validate native configuration and unit/sandbox/
binary/installed hashes under existing test UID/GID1000. No runtime/importer/
dependency/existing test changes, original app configuration edit or FPM restart.

The final restored service passes 292 HTTP requests/112 observations across H1/H2:
status/root/login, secure anonymous cookies/session-ID reuse, all 22 referenced
assets (10 match source files/6,165,067 bytes), HEAD/ranges/304 validators,
discovery redirects, private/protected paths, unauthenticated DAV/OCS and public
capabilities. Retain original bytes except validated CSRF/CSP nonce values and
one source-pinned page-load epoch, checked within each measured request window.
An earlier 292-request cohort passes before rehearsal; initial failed helper
reports retain canonical-route, nonce-appearance and HttpOnly-parser assumptions.

Three fresh-profile trust controls and rendered login/asset checks pass normal
TLS 1.3/H2 without credentials, bypass flags or global/profile reuse. Preserve the
initial helper's main-element assumption and intermediate preparation failure;
the separate successful attempt requires actual visible login controls. Inspect
the rendered screenshot and pass the disposable launcher's headless check.

Actual private backend inverse passes: stop new unit, remove verified fragment,
validate/reload Apache, require both new listeners gone and original site/earlier
canaries healthy; restore exact fragment, validate/reload and start same binary/
config/unit. Included files 145 → 144 → 145; all 144 pre-existing hashes, Apache/FPM
masters and FPM socket/ACL stay unchanged. The first combined report remains
failed on a one-second nc_pageLoad change; source establishes time(), and the
corrected full rehearsal plus clock-validated HTTP repeat pass. Current generation 1,
zero automatic restarts; wrong-site SNI rejects both ways and final idle counters
are zero. Complete installed-file/public switch inverse remains unqualified.

Read-only app inventory remains 56 enabled/8 disabled with matching versions.
CLI-selected storage matches the observed literal outside the public root;
mount/path metadata and Apache-account access checks pass. Actual file I/O,
quotas/external storage and authenticated sync/workflows need agreed test data.
Verify 2,514 exported files/80,657,881 bytes, remove owned remote staging/key copy
with exact-manifest cleanup (initial wrong-prefix guard fails before deletion),
and confirm all five services ready. Earlier 703/69/2,617/1,458/1,122-file evidence
manifests verify unchanged. Publish [the Nextcloud handoff](MVP_NEXTCLOUD_PRIVATE_CANARY.md).
Owner acceptance, representative authenticated workflows, budgets, final identity/
trust/renewal, independent review and authorized public switch remain category 2.
The source MVP remains feature-complete for UAT; no new feature/conversion gate.


## Fixed live CoreX and actual public API association

28 October 2026. Verify the current public API balances two TCP members while
the existing Unix socket belongs to a separate third instance. All three owned
listeners/process-start identities and running executable hashes match before/
after. Normal-trust edge/origin health identifies both configured public members;
Apache replaces the supplied client backend marker with its own selected worker.

Predeclare at most three real requests/32 completion tokens each, no retries,
stop on first failure. First qualify the adapted client against the existing
owned synthetic provider with zero real inference. Preserve the SSE parser and
H2 feed/result verdicts, verified by AST comparison; add only fixed-origin
connection selection with normal public CA/name validation and backend metadata.

All three real checks pass: original public TLS origin, fixed Zubio TCP to the
member actually serving that inference and fixed Zubio Unix to the third
instance. Require exact eight-byte answer, stop/usage/DONE, observed incremental
content and health on the same H2 connection. Both native pools connect once,
reuse once and complete both requests without partial/active/spool reservations
or connect failures. Usage reports 126 prompt/74 completion tokens across the
three calls; no raw model answer/reasoning or bearer credential is retained.

No production configuration/service/socket/permission change or new persistent
canary occurs. Temporary frontends stop gracefully; fresh cleanup finds no owned
temporary actors/roots, live guards match and all five canaries retain installed
hashes/readiness/generations. Credential scan passes; seal 36 protected evidence
files and publish [the fixed live report](MVP_FIXED_COREX_LIVE.md). Different
instances/state make this functional qualification, not a transport-only
benchmark. The earlier unclassified live failure still lacks its original
predicate and remains open. Accepted sustained demand, owner workflows, final
identities/renewal, independent review and authorized cutover remain category 2.
No source MVP feature, importer, dependency or existing test changes occur.


## Dedicated private service account, certificate boundary and restart observation

28 October 2026. Replace only the first private canary's SSH test identity with
a newly created locked system account/group zubio, no home/login shell, extra
groups or allowed sudo policy. Preserve its original root-owned selected modes
and grant only dedicated group read access; the unit changes User/Group only.
Native check/doctor, actual process UID/GID/groups/capabilities, sandbox, kernel
8192-FD/core-zero limits and cgroup 256 task limit pass. Private runtime/control remain
0700/0600; key/config/unit/binary writes, unrelated-key reads and unrelated control
connects are denied. No upstream socket access or group membership is granted.

Rehearse dedicated→original→dedicated identity with exact unit/manifest/metadata
inverse and normal H1/H2 root bytes. Preserve a failed metadata helper that loses
SSH traversal after the intended restriction; recovery restores the old service,
and the corrected helper uses privileged metadata reads. Keep the new account
as the intended principal. No Apache/public/backend/app/permission change outside
this unit's selected private files/account, and no source implementation changes.

A root-only test key rejects reload with structured reloaded:false/generation
unchanged while the old leaf remains healthy. Restore group-read, then rotate a
distinct versioned test leaf and restore original config/manifest/leaf in the same
PID, generation 1 → 2 → 3. Keep the first checker's mistaken diagnostic-word assumption;
the corrected oracle requires the actual typed rejection. The local CA key never
uploads; no production key is read/copied. Remove known versioned files after
restoration. A root sudo-list query reports denial with exit 0; retain/correct that
checker assumption without executing a privilege-escalation command.

Observe one private restart: 116.049 ms command, one refusal among seven fresh H1
probes, surrounding successful-probe span 223.931 ms at 100 ms sampling/350 ms timeout.
No certificate/integrity failure. This is not exact continuous downtime or a
production zero-downtime claim. Current generation 1/zero automatic restarts keeps
the original leaf/config. All 145 Apache include hashes/master and the other four
canaries remain unchanged/ready. Final idle reservation/counter values are zero.

Verify 45 exported files/1,225,246 bytes; remove owned staging/uploaded temporary
key, retain original installed test leaf/account. Original 703/69-file local first/
TLS evidence remains unchanged; seal 115 protected current evidence files. Publish
[the dedicated-account handoff](MVP_SERVICE_IDENTITY.md) and update status access.
Production profile/backend/key/public-listener/renewal access, accepted budgets,
owner workflows, independent review and authorized public cutover remain open.
No feature/importer/dependency/existing test or security invariant is relaxed.

## Conditional first public-site deployment packet

28 October 2026. Prepare an unapplied independent first-site service/config,
disabled exact-host Cloudflare destination-port rule and lineage-specific renewal
hook. Keep the fixed executable, dedicated account, whole-site Apache fallback,
shared Apache 80/443 and all five private canaries. Port 8443 is free at inspection;
the actual enabled custom input-filter service owns a default-drop policy with no
8443 allowance. Do not infer missing filtering from inactive conventional service
names or open a universal port as a workaround.

Inspect public certificate/key metadata only: selected single-host leaf valid
23 October 2026–21 January 2027, existing webroot lineage. Certbot 3.1.0 timer is
active/enabled, but the latest renewal service failed; bounded journal marks this
lineage not due, with no selected-lineage failure or successful renewal proof.
Record four existing Apache deploy-hook hashes without replacing them. Installed
storage source preserves renewed key group/mode; actual renewal/access/alerting
qualification remains open. No production key bytes are read/copied, no issuance
or dry-run, public route/listener/firewall change or Apache reload occurs.

As the actual service account, native check/doctor accept symlinks to installed
private test material. Remove the temporary root-owned links/config and confirm
unchanged running generation/config/manifest. Preserve the earlier inspection
attempt that lacked privilege to follow the selected production metadata path;
correct with narrow root readlink/stat, without relaxing access. Final guards
match all 145 Apache include hashes/master and all five fixed-binary canaries,
ready at generation 1 with zero automatic restarts. Packet structural checks pass;
native public-path, Cloudflare and hook execution are explicitly unqualified.

Publish [the conditional packet and ordered inverse](MVP_FIRST_PUBLIC_SITE.md).
Actual Cloudflare state/conflicts/address family, approved ingress and budgets,
real certificate/renewal access, independent review, owner acceptance and explicit
public authorization remain category 2. No source MVP feature, importer,
dependency, existing test or security invariant changes. M6 remains open.

## Disposable Certbot storage, permissions and deploy-hook integration

28 October 2026. Run installed Certbot 3.1.0 storage and hook functions in an
isolated lineage/config/work/log tree using two existing test leaves/keys and
public test CA only. No ACME client/renewal command, production key content read,
actual issuance, Apache reload or public change. Adapt the proposed public hook
by exactly two literals (lineage/unit), verified by AST comparison. Temporary
systemd unit retains dedicated account, existing sandbox/empty capabilities and
private limits; bind only an allocated loopback port to the existing private
static-site Apache backend. Never enable it at boot.

Actual new_lineage/save_successor/update_all_links_to create version 1, then a
distinct version-2 key with preserved root/dedicated-group/0640 without repair.
Execute-only account ACLs allow traversal of restricted parents without listing;
service key writes and unrelated key reads fail. Missing/unrelated/near-match
lineage hooks leave generation 1. Restrict the new key to 0600: direct hook exits
nonzero, old generation/leaf/body stay healthy; installed Certbot deploy-hook
wrapper logs the error and returns normally. Retain this as an operational
requirement to inspect served expiry/identity and hook errors, not just renewal
exit status. Restore 0640, reload to generation 2/new leaf, then use Certbot links
and the same hook to restore generation 3/original leaf in the same PID, zero
automatic restarts. Twelve root requests across four phases pass exact bytes and
normal trust/name checks over H1 TLS 1.2/1.3 and H2. Recorded final activity and
buffer/spool/partial counters are zero.

Preserve three failed setup attempts/sources: incomplete plugin registry, umask-
masked intended fixture directory modes, and preflight before systemd runtime
creation. Each stops before test-unit installation/start and cleans its fixture.
Correct setup, retain existing assertions, and use unit ExecStartPre after managed
runtime creation; repeat account preflight after startup. Update the public
packet's command order to reflect this actual runtime-directory requirement.

Stop/remove transient unit, runtime and owned lineage; fresh query proves unit
not found/inactive/PID zero and no listener. Verify/remove eight staging files,
including uploaded test keys. Production selected renewal config, four existing
hook hashes and root-only key metadata remain unchanged. All 145 Apache includes/
master and five fixed-binary installed canaries remain intact/ready at generation
1, zero automatic restarts. Publish [the scoped report](MVP_CERTBOT_RENEWAL_REHEARSAL.md).
Actual production access/renewal/alerting, Cloudflare state, accepted budgets,
review and public authorization remain open; no source/importer/dependency/test
change or new feature prerequisite. M6 remains open.

## Prepared first-site ingress diff and native inverse validation

28 October 2026. Close the first public packet's unprepared firewall-diff step
without applying public changes. Read the actual root-owned input-filter source
and service ownership. Preserve its default-drop input and independent table;
the existing unit's ExecStop deletes that table, so document that an authorized
change uses one reviewed nft batch rather than stopping/restarting the unit.

Prepare exactly two additions: a named IPv4 interval set with 15 official
Cloudflare prefixes, and a public-interface/selected-destination/TCP-8443 allow
rule. Removing both additions recovers original bytes exactly. The direct text
IP-list download returns HTTP 403 and supplies no accepted data; retrieve the
official unauthenticated public IP-list API successfully with TLS verification,
retain raw response/ETag/time/hashes, validate canonical global IPv4 networks,
uniqueness and non-overlap. Do not fetch credentials or change account settings.

Installed nftables 1.0.9 candidate and exact inverse check pass on fidelity using
--check --file - only. Full stateless kernel ruleset snapshots and persistent
file hashes match before/after, and 8443 remains unbound. No rule application,
service restart, temporary upload, listener or source change. Add the protected
diff/provenance/receipts to [the conditional public packet](MVP_FIRST_PUBLIC_SITE.md).
Shared Cloudflare source ranges do not authenticate the owning zone; retain
TLS/authority policy and actual routing review. Prefix maintenance, effective
ingress/reachability and public switch/inverse remain unqualified until the
authorized window. Actual account state, accepted budgets, production renewal/
watcher, independent review and owner decisions remain category 2. M6 stays open.

## Resumed target-host revalidation and changed Next.js profile

29 October 2026. Inspect current state before reusing earlier guards. Five private
units report ready/generation 1, active/running, disabled at boot, zero automatic
restarts and fixed Zubio hashes. Apache master/executable change; running/disk
hashes agree and current package reports httpd-core-2.4.62-13.el9_8.9.x86_64.
Package verification exits 1 with three configuration differences, not a clean
verification claim. Native syntax/include inspection sees 147 files: 143 prior
hashes match, two existing files change and two staging vhosts are added.
Persistent ingress source is unchanged; 8443 stays unbound. No reload/change.

The selected production Next.js vhost declares four live loopback endpoints; its private backend
still selects one. Mark that complete current profile unqualified, preserving
earlier acceptance scope. No native balancing/conversion feature is required;
retain policy through Apache fallback. Twelve read-only static requests pass
fresh origin/private comparisons, normal TLS 1.2/1.3/H1/H2, exact root bytes,
HEAD, ranges and protected-path checks. Preserve the local wildcard-address
preparation failure before remote requests. This is a smoke repeat, not the full
earlier corpus or other-app acceptance. Publish [the current observation and
limits](MVP_HOST_REVALIDATION.md). Source remains feature-complete; owner inputs,
review, public authorization and current-profile acceptance remain category 2.
No implementation or existing test changes.

## Current four-member Next.js private fallback and exact inverse

29 October 2026. Requalify the changed selected Next.js source through the existing
Apache fallback. First member guard stops before HTTP because a captured process
was replaced; retain the failure. Fresh inspection/baseline in one session holds
all process/release guards: four root contracts match, eight retained-release
assets match on every member, two verified direct-origin root controls match
(38 requests). Do not mistake the unchanged working-tree build marker for the
actual serving release. Requests are unauthenticated GETs; application process
guards remain stable throughout the successful baseline.

Prepare an independently named private Apache balancer retaining the four source
members, weights, by-request and failure-status policy. Preserve loopback/public-
origin/forwarding policy, add selected worker identity only to the private bounded-
metadata log, and update only the owned fragment's installed-manifest line.
Complete native baseline/candidate/inverse syntax checks through an isolated
preview of the current configuration; remove that preview. Guard all 147 inputs,
Apache binary/master and current application epoch.

Use the already approved private reload for forward→exact inverse→forward.
Both balanced phases pass 24 H1/H2 root/asset requests, exact sampled bytes/type,
and private worker logs showing six successes per member. Original single-member
files/manifest and H1/H2 roots pass in the inverse. Three original-origin controls
also pass. Apache master and application epoch remain unchanged; Zubio generation
stays 1, with no Zubio implementation/configuration/unit/certificate change. Preserve the finishing
helper's incorrect single-hostname assumption; correct client name selection
without changing aliases, assertions or the native configuration.

Fresh include membership/hashes match all 147 expected inputs with only the owned
fragment changed. Manifest passes; all five canaries retain fixed binaries,
readiness/generation 1/zero automatic restarts and expected verified root statuses.
Verify/remove owned backup staging; retain current protected operator/inverse
instructions. Publish [the scoped current-profile record](MVP_NEXTJS_BALANCED_PRIVATE_CANARY.md).
Current browser/wider workflows, authenticated writes/failover/replay, accepted
load budgets, independent review and public rollout remain unqualified. No new
MVP feature, native balancing, importer or existing-test change is introduced.

## Current balanced Next.js browser repeat and source-matched assets

29 October 2026. Preserve completed canary evidence across a requested pause/resume;
fresh owned-actor checks show its three Chrome profiles/process groups and tunnel
already gone. Managed browser setup/discovery reports no available instances;
use owned disposable Chrome fixtures. Profile-only test-CA trust passes reject →
trusted load → reject. Actual four clicks reach current public page titles/headings
over verified TLS 1.3/H2 with fresh tree-prefetch responses and no full-document
navigation responses. These 200–204-byte payloads do not clear full-RSC exclusions.

Five original-origin GETs bind current route expectations. Candidate browser
observes 238 completed script/style/font responses, 65 unique paths/1,859,038 decoded
bytes, all exact retained-release matches. Source/member/build/master/manifest
guards pass before/after. Traffic fences/geolocation denial/cache/SW bypass remain;
no authenticated or mutating-method request is allowed. Screenshot is inspected.

Normal-public-trust direct-origin control completes four matching UI flows but
fails its aggregate check on three unavailable script-body captures. Preserve
that failed result and generic diagnostics. Add bounded capture completion before
navigation/stopping and detailed protocol errors, retaining every assertion.
One corrected control passes: 240 completed assets, 70 unique source matches,
including all 65 common candidate paths. Both paths show the same untranslated
artist/venue headings under the fences. Do not fix application content in Zubio
or retrospectively claim the initial capture cause is established.

Final guards retain all 147 inputs, Apache/member/release identity, private
readiness/generation 1 and partial counter zero. Fresh cleanup confirms five owned
Chrome processes/groups/profile homes and the tunnel gone, local port closed.
No source, dependency, unit/configuration, daemon reload or public change occurs.
Publish [the scoped current browser record](MVP_NEXTJS_CURRENT_BROWSER.md).
Owner application acceptance, broader/authenticated integrations, accepted budgets,
independent review and public rollout remain category 2; source MVP scope is fixed.

## Fresh pinned advisory snapshot and current actual CI verification

29 October 2026. Clone official RustSec data into an owned isolated path rather
than refreshing earlier evidence/global database state. Pin clean commit
40f5be6fb12ed93fc591bf4ab23b7d793b3f2239 (28 October). Existing cargo-audit 0.22.2
scans the unchanged 170-package lockfile (169 registry dependencies), 1,381
advisories, zero known vulnerabilities/warnings, exit 0, with no ignore/filter/
severity or stale bypass. Its JSON Git metadata is empty; retain separate actual
Git identity before/after. Project manifest/lock/policy/toolchain hashes match.

Cargo-deny is absent locally; verify its result from actual CI. Existing
authenticated tea read-only API calls verify
actual CI 1115/head 63e6e85: both jobs/all 18 steps successful. Inspect raw/ANSI-
normalized logs: 202 default Rust tests, eleven preexisting external ignores,
41 Python tests, ten owned roots/compiler unsafe negative control, format/Clippy/
release; dependency job installs pinned audit 0.22.2/deny 0.20.2 and reports all
four policy categories OK. Six already-reviewed duplicate families remain warnings.
Repository policy stays unchanged with no advisory ignores. CI database commit is
not captured; equal advisory counts do not identify it. Verify head differences
from fixed source are documentation/README only. Earlier CI 1078 failure remains
failed/unexplained; no fixture fix or new reproduced artifact is claimed.

Publish [the refresh and its limits](MVP_ADVISORY_REFRESH.md), retain protected
logs/database/input/tool identities, and correct the review's current-package link
to the fixed handoff. No source/test/dependency/service/workflow/policy change or
new feature. Independent review, accepted budgets, actual deployed monitoring/
renewal and authorized public rollout remain category 2. M6 is still open.

## Restore the MVP completion boundary and put performance last

31 October 2026. Owner direction corrects the delivery sequence: functional
acceptance first, controlled test deployment with rollback second, performance/
capacity measurement and tuning last before widening traffic. The source MVP
already has no unresolved original-feature blocker. All five private profiles
have deployment evidence; essential owner workflows, including approved PHP and
Nextcloud account/data workflows, are next. Do not add importer rules, features,
benchmark rounds or repeated qualification merely to finish the MVP.

Update existing entrypoints, audit, UAT and deployment/runbooks to use this order.
Earlier proposed load/latency targets are no longer prerequisites for ordinary
UAT or a controlled trial, and no owner agreement to those numbers is claimed.
Finite resource limits, backpressure, timeouts, security invariants, all tests,
unsupported-conversion findings and recorded failures remain intact. Independent
review, TLS/renewal/access, rollback and explicit public-change authorization
remain scoped public activation requirements. Performance capacity qualification
is retained for later traffic expansion. Implementation completion does not mark
M6/public rollout complete.

Documentation only: no runtime, dependency, test, service, routing or firewall
change. No new benchmark or implementation work is started.

## Functional acceptance readiness and owner workflow handoff

31 October 2026. Proceed with ordinary acceptance, keeping performance deferred.
Read-only SSH checks find all five existing private profiles active/ready at
generation 1, disabled at boot, zero automatic restarts, installed manifests
passing and running executable matching the fixed candidate. Seven bounded
TLS-verified HTTP/1.1 GETs pass: each root plus deployed Nextcloud status/login.
Existing detailed functional evidence is reused; no benchmark or corpus repeat.

The initial helper fails before HTTP on unsupported connection context handling
and numeric sudo-user lookup. Preserve it; use explicit connection cleanup and
numeric UID syntax in a separate corrected attempt, which passes. No Zubio
source or service change is needed. Check existing launcher syntax/inputs and
prepare a single protected owner handoff with five commands and disposable-data
workflows. Ask how to complete PHP/Nextcloud authenticated checks: owner browser
execution or dedicated credentials/data supplied through a protected path.
Neither authentication nor mutation is attempted without that input. Readiness
is not owner acceptance. Public deployment remains pending separately.


## B4 — preserve split HTTP/2 request cookies across HTTP/1 proxying

31 October 2026. Owner testing reports a login loop through the private fallback;
login succeeds in the same isolated Brave profile when its local tunnel targets
direct Apache. Restore the private route; do not dismiss the failure as Brave's
host-resolver warning or label authenticated acceptance passed.

A synthetic extension of the existing TLS H2 proxy integration case sends
separate session/passphrase Cookie fields. Before the fix it fails: the HTTP/1
backend receives two fields instead of one. RFC 9113 section 8.2.3 requires `; `
concatenation before entering an HTTP/1/application context. Combine request
cookie bytes in order after hop/identity filtering, without interpreting values,
removing duplicates, changing response Set-Cookie handling or logging secrets.
The strengthened test passes over both TCP and Unix upstreams, including unchanged
upload, Origin, forwarding, response-cookie and response-policy assertions.

Default validation passes: 202 Rust tests, eleven existing external fixtures
remain ignored, 41 Python tests, formatting, strict Clippy and ten owned roots /
compiler unsafe negative control. Release build passes. Preserve the earlier
failed regression. No dependencies, unsafe policy, ignored tests or existing
assertions are weakened. The private build is not a new two-build reproducibility
qualification. Live Nextcloud confirmation and candidate-specific release
handoff remain open; the previous 72d2562 package contains B4.

## B4 live closure, Brave acceptance and replacement staging PHP profile

31 October 2026. Deploy the tested 6034ab7 cookie-fix binary only to private
Nextcloud and the new staging PHP frontend, retaining old binaries/manifests for
inverse. Both start ready at generation 1, disabled at boot; no additional Apache
reload is needed for the binary updates. Owner confirms private login now works.
Through that Brave session, one unique 65-byte file uploads, downloads with an
exact byte hash match, renames across reload, and is deleted from the active
folder. Normal trash semantics remain; no permanent purge/external sync test.

Replace the selected PHP acceptance workload with owner-provided staging Laravel.
Native inspection finds front-controller overrides; retain the full application
policy through one new private Apache backend. Original 147 include hashes and
Apache/FPM masters stay unchanged. Native preview/unit checks precede the
previously approved graceful reload. Intended group traversal is initially
masked by the new helper's umask; preserve that startup failure, repair only the
two newly created root:zubio directories to 0750 and start successfully. Temporary
uploaded key/staging copies are removed. Root/Gigs/assets/denial and login redirect
match the origin over H1/H2. The first route helper's assumed login 200 remains
failed; actual origin 302 and identical same-origin Location establish the correct
contract in a separate comparison. No source/importer expansion or app fix.

Use Brave going forward. Nobox launches regular Brave but cannot find the
validated dedicated desktop entry; remove that unused entry. An owned isolated
profile launches directly with scoped CA/routing, then nobox inspects/operates it.
No personal browser stores are inspected or edited; global trust, hosts file and
public routing stay unchanged. Home and Gigs render in the staging tab; keep both owner tabs and their
owned tunnel available, with protected access/closure instructions. Some staging
links leave for the production sibling and are excluded from staging coverage.

Apply the same validated build to the other three selected frontends. An initial
remaining-profile helper uses the wrong status identity for one unit; its guarded
inverse restores the original binary/manifest. The corrected attempt observes
the actual service user and passes, preserving the failure and permission checks.
All five selected profiles finally pass the expected running hash, manifest,
ready/generation-1/disabled/zero-restart state and normal-TLS root response. The
unselected native PHP unit stays separate historical evidence.

The owner reports the replacement staging workflow works. B4's source/live
acceptance blocker is closed. Current private build identities, retained failures
and limits are in MVP_UAT_SPLIT_COOKIES.md and the existing canary/UAT records.
Required external sync, broader integrations and scoped public release work
remain qualification; performance is still last.


## Separate serving runtime from operator executables

1 November 2026. Implement the owner-approved binary extraction: the root zubio
package keeps all serving modules; three new workspace packages own zubioctl
(control client/check/doctor), zubio-migrate (discovery/conversion) and zubio-verify
(comparison). Retain native validation/preflight in startup and atomic reload.
Share existing native policy and safe descriptor I/O through a narrow library
API rather than duplicating security logic. Preserve schema, control bytes,
reports, exit codes, unsupported conversion blockers and mutation opt-in.

Root normal/build dependencies exclude operator packages, glob and sha2; the
new CI boundary checker enforces that closure and runtime source exclusion.
Root dev dependencies retain cross-package integration coverage. Pin workspace
path versions explicitly; all 169 upstream package/version/source/checksum
entries remain identical. All 213 existing test functions remain and extracted
parser/migration/verifier modules are byte-identical. Update test callers to
actual tool binaries, run serving with empty PATH and exercise reload via the
real administrator executable. Four boundary tests are added.

The first unconstrained linker run is interrupted before tests under local
memory pressure; preserve it and resume with two jobs. Validation passes 206
Rust tests (eleven existing external fixtures ignored), 41 Python tests, format,
strict workspace Clippy and 19 owned roots/compiler unsafe-negative control.
Runtime-only and complete release builds pass. The runtime rejects old operator
subcommands and the administrator validates the example schema. No serving
protocol behavior, dependency policy, test assertion or unsafe restriction is
weakened. No performance benchmark is run.

Update the supplied systemd unit, explicit fixture tool inputs/hashes, current
CLI/service docs and four-artifact reproducibility checker. Repair moved source
links while retaining historical package/result identities. Current canaries
remain on their previously qualified monolithic build; installing the extracted
runtime requires its matched administrator and reviewed unit/hook changes.
Publish the command map and validation scope in BINARY_LAYOUT.md. Protected
build/test and interruption records remain outside Git.

Push implementation milestone b362e69, then run the updated reproducibility
checker against full source identity b362e69a1eb71af1be80d5ee7cd81d5c1afafc4e.
Both fresh offline builds succeed and all four executable sizes/hashes match.
The first artifact set passes four version checks and native example-schema
validation through zubioctl. Record all artifact identities and the shared-host
scope in REPRODUCIBLE_BUILD.md; retain both complete builds and logs privately.
This completes repository extraction validation without redeploying canaries
or extending previous live application acceptance to the new executable set.

## Deploy the extracted runtime/admin pair privately

1 November 2026. On the owner's deployment instruction, use the reproduced
b362e69 runtime/admin pair for all five selected fidelity canaries. Detect the
actual AlmaLinux host, preview only four command-path substitutions per unit,
install a versioned root-owned pair and preserve original units/binaries. Native
preflight/doctor pass as each service identity. Add command-only drop-ins and
extend installed manifests without changing configuration, certificates,
accounts, limits, hardening or Apache. The unselected native PHP unit is unchanged.

Activate the static unit first, pass four H1/H2 root/HEAD observations, restore
the exact old manifest/executable arrangement and pass four observations again.
Then activate the pair on all five selected units. Each actual systemd reload
invokes zubioctl, advances generation 1 to 2 in the same PID and leaves zero
automatic restarts. Later browser/readiness checks retain ready/generation-2/
disabled state, matching running/installed hashes and no current-invocation
warning entries. All five listeners stay on loopback. Apache master/start identity
and all 149 included-file hashes remain unchanged; no Apache reload occurs.

The selected workload run records 104 passing observations and four inconclusive
Next.js RSC exact-byte comparisons across 304 requests. Independent Apache bodies
vary for those four; canonical redirects, component type/root framing/no-error
records and selected headers match. Preserve the raw failed aggregate. Twenty
post-reload root/HEAD observations pass in another 60 requests. Preserve the first
harness's 421/404 and immediate-200/canonical-307 expectation failures; correct
only that harness. Retain a timed-out optional body diagnostic and its guarded
worker cleanup. No application/server code, existing test or security rule changes.

Reopen the owned isolated Brave profile on existing private forwards. Existing
Nextcloud authentication survives refresh to Files; staging Home/Gigs render in
the existing session. Retain protected screenshots without reading credential
stores or changing account data. Fresh login and file mutations are not claimed.
Verify 1,966 exported files/36,422,769 bytes, remove temporary upload/export trees,
keep root-owned inverse inputs and verify the guarded rollback after staging
removal. Leave the owner browser/tunnel available with updated access/closure
instructions. Publish exact identities, projection and limitations in
MVP_BINARY_DEPLOYMENT.md; performance and public cutover remain separate.

## Replace only the daemon's clap parser

2 November 2026. On the owner's instruction, implement the daemon's existing
run/config/help/version grammar with standard-library OS strings. Retain both
config forms, Unix path bytes, duplicate/empty/unknown rejection, help/version
precedence and native startup validation/exit codes. Static invocation errors
omit untrusted argument values and the help executable name is fixed. Operator
tools retain clap and no serving library module changes.

Remove only the root clap dependency edge; all 169 upstream locked identities
remain unchanged. Expand the runtime boundary checker to prohibit clap and its
five exclusive supporting packages, reducing the normal/build closure to 157.
Retain the initial locked-check refusal until the own lockfile edge is regenerated
offline. Keep every existing test and add three CLI integration tests for grammar,
non-UTF-8/dash-leading native-validation paths and argument/control-byte redaction.
A finite 1,885-case comparison against the prior reproduced runtime finds no
exit-code differences. Validation passes 209 Rust tests (eleven existing external
fixtures ignored), 41 Python tests, format, strict Clippy, 19 owned-root unsafe
checks/compiler negative control, dependency boundary and refreshed cargo audit.
Record contracts and limitations in DAEMON_CLI.md; preserve baseline and raw
validation under private/mvp-clap-removal-20261102. Fidelity is not redeployed by
this source change. Release size savings require actual artifact comparison.

Runtime-only and complete workspace release builds pass with two Cargo jobs;
all four version checks and the example schema check through zubioctl pass.
No named clap symbols remain in the optimized runtime. Commit this implementation
before clean offline artifact comparison so the measurement names immutable
source rather than a mutable working tree.

Push implementation e86f25f, then run the unchanged four-artifact checker against
full source e86f25f2c2fed8de3041543729bbd7ba0f956279. Both clean offline builds
match all four executable sizes/hashes; verify all eight retained artifacts.
The first set passes four version checks and native example-schema validation
through zubioctl. Daemon file size falls from 8,372,368 to 7,881,376 bytes:
490,992 bytes/5.86% smaller. Checker/tool identities, native-tool version strings,
Cargo config hashes and recipe match the previous reproduced record; the serving
source at that baseline matches the parent. Record file-size scope, exact hashes
and shared-toolchain limits in DAEMON_CLI.md and REPRODUCIBLE_BUILD.md.
CI run 1207 succeeds on the full source identity in both Rust and dependency
jobs, including cargo deny; retain both job logs and the source-bound result.
No live deployment or new application-acceptance claim accompanies this change.
