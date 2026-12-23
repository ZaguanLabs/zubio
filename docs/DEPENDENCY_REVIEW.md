# Initial dependency review

## v1.1.2 static HTML tokenizer

The server pins html5ever 0.40.1 without optional features. Only the tokenizer
and its buffer, tag and sink interfaces are used. The application supplies a
bounded UTF-8 file and consumes tokens iteratively without building a DOM,
fetching resources or running scripts. The new dependency chain includes
markup5ever and tendril for representation, web_atoms and string_cache for
atom lookup, and generated PHF tables. Treat the tokenizer and its allocation
behavior as part of the server trust boundary. Input limits bound the source,
not the exact CPU cost of malformed tags. Enable conversion for trusted static
sites and keep shared work and output reservations in place. See
[agent serving](AGENT_SERVING.md#on-demand-html-conversion) for cache bounds.

## 9 November explicit PHP production canary

The user approved one direct `zubio-phpd` production canary. This does not establish
a general release or independent native-code review. Fidelity's matched Remi
PHP 8.5.12 embed/development packages were installed through signed, scoped EL9
repositories without changing the existing PHP providers. The C worker was built
against those headers/library with the target GCC 11 fortification level 2;
local level 3 remains the builder default. lib64 prefix discovery and explicit
target fortification are build compatibility fixes, not alternate request policy.
The supervisor is linked for glibc 2.34 with the installed Zig compiler, retaining
Rust's supported fallback for unavailable newer process APIs rather than deploying
a private libc or native syscall shim.

No new Rust dependency or frontend wire field. Ordered deployment-only extension
paths are capped at sixteen, checked for regular-file/owner/mode/absolute-path
policy in Rust and C, then pinned through PHP initialization via descriptors.
Only descriptor numbers enter the INI extension directives. HTTP requests cannot
select extensions, and the native code stays outside the Rust daemon. Target
module/SQLite checks and 43 native probes passed, including invalid extension
paths/counts. Local owned-C ASan/UBSan probes and companion regressions pass too.
The existing request limits, private-state and OS boundaries remain material;
trusted native extensions and their library dependencies still need per-build
review. Actual production acceptance and remaining limits are recorded in
[the canary notes](PRODUCTION_PILOT.md#first-php-companion-canary-9-november).

## 9 November optional warm PHP replacement

No registry package, Rust dependency feature, frontend protocol or daemon-runtime
change. The supervisor uses existing Tokio bounded mpsc `reserve`/`try_recv`
operations to retain one opt-in standby position through process startup and
physical kill/reap. Standby preparation never submits an application request.
Only successful planned retirement can take it, after reaping the old worker;
failure/backoff/no-replay and execution limits remain separate from that position.
The managed process cap is N+1, with N request slots; cgroups still contain
application descendants. The extra position defaults off and needs explicit
per-application memory/task headroom.

The worker-pipe startup contract adds an eight-byte `ZPW1RDY\0` acknowledgement
after PHP module initialization and before application bytes. It is a separate
ABI from frontend ZPH2; old supervisor/worker artifacts must not be mixed. C stays
outside all owned Rust targets. Malformed/stalled readiness and shutdown reaping
have regressions; normal/ASan real PHP, frontend and framing tests pass. Optimized
cold/warm/cold measurements record PSS and the additional process budget explicitly.
Independent native/lifecycle review and real application qualification remain gates.

## 9 November PHP compatibility and comparison

No Rust dependency, feature, PHP source patch or private wire-version change.
The standalone C SAPI registers `getallheaders`/`apache_request_headers` through
PHP's `sapi_module_struct.additional_functions`, using upstream
`sapi_add_request_header` to copy bounded validated request fields into new Zend
arrays. It never consults mutable application `$_SERVER` and does not implement
early completion. This keeps native callbacks in the separate worker executable.
ASan/UBSan framing/lifecycle and real-PHP tests cover the changed worker; the
private sanitizer runtime is used without changing installed packages.

A private FPM build uses the same verified upstream PHP 8.5.11 tarball and
minimal session-enabled NTS profile as the embed fixture. The comparison records
actual INI/extensions/OPcache and refuses differing application output/profiles;
FPM's own `cgi-fcgi` SAPI module is explicitly accounted for. No production
extension, framework, package/advisory qualification or blanket speed claim follows.
It exposed an empty-PATH_INFO/PHP_SELF mismatch in the existing FastCGI adapter,
now corrected with real Unix/TCP regressions while retaining cgi.fix_pathinfo=0.

## 8 November optional PHP companion experiment

`zubio-phpd` adds one owned optional workspace package and no registry package or
version change. It reuses reviewed http/httparse/rustix/clap/tokio/tokio-util;
serde_json is test-only. Its local Tokio dependency additionally enables `process`.
The inspected pinned subprocess API delegates spawn/process groups to standard
library/OS facilities and exposes piped async I/O and explicit kill/wait. The
supervisor clears environment, inherits no custom pre-exec hook, uses bounded
client/worker admission and output, kills the child group before waiting, and
never retries an uncertain request. `kill_on_drop` is a fallback, not a claim
that dropping a child waits for it. No new unsafe Rust or root runtime dependency
on the companion is introduced; runtime boundary enforcement excludes the new
package and its module name explicitly.

The separate owned C SAPI linked to PHP is a significant new **experimental native
boundary**, explicitly documented in [the safety policy](SAFETY_POLICY.md) and
[prototype record](EXPERIMENTAL_PHPD.md). It is not compiled by Cargo, not linked
to any owned Rust target, and not part of the qualified production artifacts.
The APIs/lifecycle were inspected in upstream PHP's
[SAPI declarations](https://github.com/php/php-src/blob/PHP-8.5/main/SAPI.h),
[embed implementation](https://github.com/php/php-src/blob/PHP-8.5/sapi/embed/php_embed.c),
and [request execution](https://github.com/php/php-src/blob/PHP-8.5/main/main.c),
then verified against the signature-verified Mageia source archive's headers and
implementation. All bailouts stay in C; no PHP callback crosses a Rust stack.
The minimal private NTS PHP 8.5.11 fixture is not a qualification of Fidelity's
PHP packages/extensions or PHP's advisory state. No package scripts or host
package changes were used. PHP's upstream license/native dependencies and their
distribution notices need separate packaging/release review; Cargo audit/deny
cover the Rust graph only. No claim of zero-copy, complete compatibility or
performance advantage is established by these tests.

The follow-up protocol version 2 adds no package, registry version or dependency
feature. Explicit frontend identity/authorization, CGI alias collision rules,
commit/cancellation and deadline-bound client I/O reuse the same dependency APIs.
Rust/C independently reject reserved header overrides, including underscore
aliases. Debug output redacts all request/credential data. A client cancellation
closes the socket, and the supervisor retains its slot while killing/reaping PHP.
These are experimental local boundaries; no runtime route or production exposure
is enabled by this change.

The native follow-up extracts the same reviewed protocol/context/client code
into an owned `zubio-php-protocol` library. The main daemon depends on it only
with the explicit `experimental-phpd` feature; no CLI, process-supervisor or C/PHP
code enters that dependency path. No registry package/version or direct dependency
feature changes. Existing shared raw pool/global socket quotas admit the Unix
connection after complete request framing; the adapter reserves a conservative
4 MiB + 128 KiB shared byte budget before collection and transfers its permit
with the response's Bytes owner. Socket peer UID is checked, retries/reuse remain
disabled, generation/shutdown cancellation drops the connection, and the full
counted response plus EOF is validated before headers are published. Default and
experimental dependency graphs are checked separately using the runtime-boundary
script's new explicit switch. This is opt-in local integration, not production
qualification or an OS sandbox.

The next isolation milestone adds no Rust dependency or wire-version change.
Configured kernel UIDs authenticate both directions before payload parsing; shared
socket traversal is separate from owner-only session/upload state. A RootDirectory
profile bounds mounts, network families, CPU/memory/tasks and volatile storage.
The opt-in probe uses only private synthetic data and a transient local systemd
unit; no production account/unit/install is changed. A verified local conflict
between openat2 and RestrictSUIDSGID/DynamicUser is documented; the profile keeps
the atomic file boundary and uses stable identities plus no-new-privileges,
capability removal and nosuid storage. This is target-specific isolation evidence,
not an independent sandbox audit or a generic OS/version compatibility claim.

## 21 November HTTP parser and Rustix security refresh

The current candidate raises `actix-http` from 3.20.3 to 3.21.3 and `rustix`
from 1.1.5 to 1.1.6. A fresh RustSec snapshot reported
[bare LF in chunked trailers](https://rustsec.org/advisories/RUSTSEC-2026-0552.html),
[malformed quoted chunk extensions](https://rustsec.org/advisories/RUSTSEC-2026-0553.html),
[partial follow-up requests bypassing Actix's header timeout](https://rustsec.org/advisories/RUSTSEC-2026-0554.html)
and [zero-length xattr buffers marking unwritten memory initialized](https://rustsec.org/advisories/RUSTSEC-2026-0486.html).
The new chunk-framing regression reproduced two 200 responses and disclosure of
a pipelined resource on 3.20.3. On 3.21.3, malformed trailer LF and control
bytes inside quoted extensions must return one 400 over plaintext and TLS,
including fragmented input, while valid quoted extensions retain ordinary
pipelining. Zubio's outer request loop already applies its own deadline to later
partial requests; explicit keep-alive and pipelined regressions preserve that
behavior independently of Actix's dispatcher fix.

Actix optional features remain empty. Its 3.21.3 source also changes bodiless
response framing and dispatcher output buffering, so the complete runtime and
proxy suites remain required rather than treating this as an isolated decoder
patch. Zubio does not call the affected xattr functions, but 1.1.6 removes the
unsound API from the selected graph and retains the existing fs/process/net
features. The verified crate archive SHA-256 values are respectively
`b90352ea64d82226a82060c41dc5fe3925696076f55998ec1bd44ae54611e593`
and `e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa`.
No advisory ignore is added. On 21 November 2026, this dirty working tree passed
60 Python tests, formatting, the 27-root unsafe-policy check, ordinary and
experimental runtime-boundary checks, strict Clippy, the full default workspace
test suite, the optimized workspace binary build and schema-only validation.
Default-ignored external PHP/Apache fixtures were not enabled and are not claimed
as passes. Cargo-audit 0.22.2 reported no vulnerabilities or warnings across 185
lockfile dependencies using RustSec commit
`55e1c3dfbd834237a05bbbf7b50ba3b5be27b662`; cargo-deny 0.22.0 passed
advisories, bans, licenses and sources with only the reviewed duplicate-version
warnings. The release security probe passed for `zubio` SHA-256
`24e0ad1c6e9a10ab43e3dfe8595c29d6ff3fbb6e7334a197adfa43cdfff305db`,
including stalled H2 headers beside an active response and complete resource
release. This qualifies the checked local candidate, not a deployed service or
the skipped external application fixtures.

## 7 November HTTP decoder security update

The current candidate raises the `actix-http` minimum and lock from 3.20.0 to
3.20.3. A fresh RustSec snapshot exposed three advisories published on 6 November:
[malformed final-chunk request smuggling](https://rustsec.org/advisories/RUSTSEC-2026-0446.html),
[unbounded decoding](https://rustsec.org/advisories/RUSTSEC-2026-0448.html) and
[large-window Brotli allocation](https://rustsec.org/advisories/RUSTSEC-2026-0455.html).
The decoder flaw reproduced against the pre-update daemon: bytes from a pipelined
request body became a further HTTP request. The owned regression requires one 400
and no resource body for malformed framing; a valid chunk terminator must still
allow both ordinary pipelined requests. Plain HTTP and negotiated HTTP/1 over TLS,
empty/nonempty chunks and fragmented terminators are covered.

Actix optional features remain empty. Neither compression advisory's decoder is
enabled; the runtime boundary now explicitly rejects any Actix feature introduced
by workspace feature unification. This also prevents adding an unused protocol or
TLS stack. The patched archive's SHA-256 is
`cd4ef186188fed2d4f8177d712ad623c751c6e84f45b31da694cc53f483f320b`.
Its changes include the chunk decoder fix, optional decompression fixes, charset
allocation changes and documentation/tests; no new build script is selected.
The locked package count remains183. Target, advisory and release checks for this
new graph must be recorded separately from the earlier component receipts.

## 3 November native Markdown renderer addition

The dirty working-tree renderer adds only `pulldown-cmark 0.13.6` and
`pulldown-cmark-escape 0.11.0`, both MIT. Existing package versions remain unchanged.
Registry archives were independently downloaded, bounded and checksum-verified
before building: respectively
`3db2be46835f013dd3f4fa7f5f7402c537787b54ebb6fe2b94bbdd7e2669bb7b`
and `007d8adb5ddab6f8e3f491ac63566a7d5002cc7ed73901f72057943fa71ae1ae`.
Only `html` is enabled, without defaults/getopts/SIMD/serde/test generation. The
selected build-script branch is a no-op. Disabled SIMD contains dependency unsafe
code; the renderer forbids unsafe when SIMD is absent. The runtime boundary check
now enforces this exact feature boundary, including the escaping helper.

Initial source research found 0.13.4, but Cargo's registry exposed newer patches.
It was superseded before any build: upstream
[0.13.5 security fixes](https://github.com/pulldown-cmark/pulldown-cmark/releases/tag/v0.13.5)
and [0.13.6 parsing complexity fix](https://github.com/pulldown-cmark/pulldown-cmark/releases/tag/v0.13.6)
were reviewed before selecting the current patched archive. No old candidate was
deployed. Owned code imposes input/output/depth, work and physical cancellation
bounds; see [the rendering decision](ADR_NATIVE_MARKDOWN_HTML.md). This is a
trusted-content renderer, not an HTML/URL sanitizer or Discount equivalence claim.

The fresh Cargo audit reported zero vulnerabilities and no warnings against
1,403 RustSec advisories, database commit
`6c5fedf8ff03c485ed674d8f941e0180f3f72d70`, updated 3 November 2026. Source and
advisory review do not replace workload, target or release qualification. The
historical fixed package described below does not contain these new artifacts.
Cargo-deny 0.20.2 also passes advisories, bans, licenses and sources with no new
exceptions; existing duplicate-version warnings remain visible in its evidence.

The current MVP candidate's [fixed UAT package](MVP_FIXED_CANDIDATE_PACKAGE.md) supplies the locked
third-party source/notice collection required below: all 169 registry archives
verified against `Cargo.lock`, preserved attribution files and inline notices,
commit-pinned supplementary license texts for two subcrates, and Rust toolchain
notices. The vendor export is byte-checked and passes locked offline resolution.
This changes no dependency, feature or implementation boundary. Production
security/advisory/workload review remains separate from notice packaging.

The [29 October advisory/CI refresh](MVP_ADVISORY_REFRESH.md) now scans the
unchanged fixed graph against an independently pinned fresh RustSec snapshot and
verifies current CI logs. Earlier observations below retain their dated scope;
no blanket soundness or independent release approval follows from these checks.

**Scope:** configuration/discovery and initial static HTTP/TLS runtime, reviewed
25 October 2026. This is not production/cutover approval.
`Cargo.lock` is the exact dependency and checksum inventory; enabled direct
features are in `Cargo.toml`. Initial development/check target is Linux x86-64;
read-only host inventory confirms Linux x86-64 on `fidelity`. Full production
resource/operational qualification remains pending.

| Direct dependency | Selected release | Purpose and trust decision |
|---|---|---|
| clap | 4.6.7 | Established typed CLI; derive/std/help/usage/error-context only; no env-derived options or external command dispatch |
| serde | 1.0.229 | Typed schema and report serialization; derive proc macro and its parser/compiler dependencies execute at build time |
| toml | 1.1.8+spec-1.1.0 | Mature parser with source spans and bounded default nesting; std/parse/serde, no unbounded parser feature or document display |
| serde_json | 1.0.154 | Versioned redacted reports; bounded report data, no unbounded-depth option; includes upstream float-formatting/build dependencies |
| http | 1.5.0 | Authority/URI types, avoiding a custom HTTP authority parser; introduces bytes as an explicit unsafe-internals trust boundary |
| glob | 0.3.4 | Pattern matching only; Zubio controls bounded directory enumeration and forbids recursive globs |
| sha2 | 0.11.1 | Fingerprint source snapshots; default optional features disabled; not a replacement TLS/cryptographic design |
| rustls | 0.23.46 | Stable 0.23 TLS API for certificate/key/name preflight; explicit std/ring/tls12, no default provider selection; 0.24 prerelease deliberately not selected |
| rustix | 1.1.6 | Safe OS file APIs: nonblocking regular-file reads and directory-descriptor-relative discovery opens; std/fs/process/net |

The Rustls cryptographic provider is **ring 0.17.14**, including its native
crypto/compiler inputs. This is deliberate reuse of an established supported
provider with a straightforward Linux build. It is not a FIPS or post-quantum
claim, and not a claim of formal audit coverage for the complete graph. Keep
Rustls's supported algorithms/default security policy when HTTPS is implemented.
Revisit the provider if deployment requirements justify it; do not implement
cryptography inside Zubio.

Significant transitive boundaries include ring/getrandom/libc, rustls-webpki,
rustls-pki-types, rustix/linux-raw-sys, http/bytes, and proc-macro2/quote/syn used
by clap_derive/serde_derive. Upstream source packages include build scripts for
platform detection and ring's bundled native build. Cargo metadata inventories
these targets; they are not Zubio-owned unsafe exceptions. Fetching/metadata and
source/license review precede builds; builds do not need network access after
`cargo fetch --locked`. Offline mode alone is not an OS sandbox for a build
script; release builds should additionally restrict network/permissions.

Evidence used: exact registry metadata/licenses/features, the pinned dependency
graph, targeted source/API inspection, functional/adversarial tests and automated
advisory/source/license checks. This is a scoped maintenance/provenance review,
not an independent line-by-line audit of all upstream unsafe/native code. No
formal external audit of this complete selected graph has been established.

On the initial lockfile, cargo-audit 0.22.2 reported **zero known vulnerabilities
and no informational warnings**, using RustSec commit
`21d909e4c8bd4e14c7aea58bf980c881a0053ab1` (database updated 24 October 2026).
cargo-deny 0.20.2 passed advisories, bans, licenses and sources with no ignores.
These are dated observations, not permanent assurances. CI repeats the checks
on changes and weekly; review the actual deployed lockfile before each release.

`deny.toml` allows the licenses present in the selected graph, denies unknown
registries/git sources, wildcard requirements and yanked versions, and reports
duplicate versions. `Cargo.lock` includes conditional targets; cargo-audit scans
the lockfile while cargo-deny is scoped to the current Linux development target.
Update that target policy when the production architecture is confirmed.

## Runtime additions

The exact new source/checksum inventory remains `Cargo.lock`. No git dependencies
or local unsafe shims are introduced. Crates.io metadata and the selected source
packages identify the upstream repositories below. A current known-advisory scan
is required with the finished lockfile; an absence of a published independent
audit for this complete integration is explicitly recorded. These components
have safe public APIs, but their unsafe/native internals remain trusted.

| Direct component | Selected version | Exposure, features and review decision |
|---|---|---|
| actix-http | 3.21.3 | Sole untrusted HTTP/1 parser/encoder; optional framework TLS/compression/WS features disabled. Targeted decoder/codec/encoder review and raw framing tests. Historical framing advisory linked in the protocol decision; enforce CL+TE, duplicate Host/length and chunk regressions on upgrades. Codec is local-thread state and runs on Tokio LocalSet. |
| h2 | 0.4.20 | HTTP/2 pseudo-headers/HPACK/frames/flow control through its public server API, including informational responses. Inspected content-length underflow/overflow checks, windows, reset/header limits, send capacity and graceful shutdown APIs. Interop tests pass; continuation/control-frame stress remains a release gate. |
| tokio | 1.54.1 | Standard scheduler, sockets, bounded semaphores, signals and file I/O; explicit rt-multi-thread/macros/net/io-util/fs/signal/sync/time. No owned scheduler/waker or unsafe glue. Blocking thread count finite; async file operations may outlive cancellation and require resource qualification. |
| tokio-rustls | 0.26.6 | Safe Tokio TLS transport, defaults disabled, ring/tls12 explicit; no extra crypto provider. Unknown/missing SNI fails, chain validity and site names checked before activation. |
| tokio-util | 0.7.20 | Codec traits and cancellation; defaults disabled, codec/io/rt. Maintains finite connection/drain lifetimes; no unbounded application channels. |
| bytes | 1.12.1 | Shared I/O buffers, established unsafe internals; lengths bounded by application/codec settings and lifetimes held by admission leases. |
| futures-util | 0.3.34 | std only, safe poll_fn for HTTP/2 send capacity. Upstream unification may enable additional features; review resolved features, not only direct settings. |
| headers | 0.4.2 | Typed ETag/conditional/If-Range semantics; tests cover weak/strong comparisons and condition ordering. Transitive SHA-1 is header/WebSocket support, not TLS or integrity authentication. |
| httpdate | 1.0.3 | HTTP date parsing/formatting for conditional metadata. |
| mime_guess | 2.0.5 | Static MIME lookup; explicit overrides and nosniff. Extension classification does not authorize file access. |
| x509-parser | 0.18.1 | Bounded, privileged local certificate DER validity dates; defaults disabled (no new cryptographic verification backend). Rustls continues to validate key/name compatibility. Includes ASN.1 parsers and build-time derive macros; not used on client certificate inputs. |
| tracing | 0.1.44 | std/attributes only; application fields omit untrusted raw values and upstream targets are filtered out. |
| tracing-subscriber | 0.3.23 | std/fmt/json/registry, no environment log filter. JSON request/lifecycle output. |
| tracing-appender | 0.2.5 | Finite lossy queue and a single logging worker; saturation counter exposed. Worker shutdown can drop remaining records; logging is not an audit durability guarantee. |

On this runtime lockfile, cargo-audit 0.22.2 reports zero known vulnerabilities
and no informational warnings across 163 dependencies using the same RustSec
revision above. cargo-deny 0.20.2 passes advisories/bans/licenses/sources with
reviewed duplicate-version warnings, no advisory ignores.

New significant transitives include httparse, http 0.2 (Actix; application/h2 use
http 1), actix-codec/actix-utils/actix-rt, mio/socket2, signal-hook-registry,
crossbeam-channel, ASN.1/DER/oid parsers and their derive/build macros. No new
cryptographic provider or build-time network download is selected. Ring remains
the only selected TLS native cryptographic provider. Dual http/syn/digest/CPU
feature helper versions are reviewed dependency compatibility boundaries, not
ignored advisory findings; cargo-deny reports them as warnings. Avoid importing
optional response compression/framework capabilities to resolve those duplicates.

Actix uses **foldhash 0.2.0** for its header map. Its Zlib license was read and
accepted: preserve the upstream notice in source redistribution, identify altered
sources and never misrepresent origin. `deny.toml` now explicitly permits Zlib.
The map is not a cryptographic primitive; the 96-field/64 KiB header ceilings
bound adversarial collision work. Keep license notices with vendored sources and
produce the binary's complete third-party notice bundle during release packaging.

Additional hardening review: **ipnet 2.12.2** provides CIDR deserialization and
containment through its safe public API (`std`/`serde`, defaults disabled). Its
MIT/Apache source contains no new native/build-time dependency. Review used
[upstream API/features](https://docs.rs/ipnet/2.12.2/ipnet/), bounded parser/serde
and containment source, plus configuration and real-peer guard tests. Its
upstream is `krisprice/ipnet`; no independent full-crate audit was established.
Configured lists are bounded, require canonical networks and reject mapped
IPv6 to avoid ambiguity with normalized peer identities.

**socket2 0.6.5**, already resolved through Tokio, is now direct (defaults
disabled) solely to set IPV6_V6ONLY before bind/listen. Safe public OS socket
methods are the trust boundary; no project-owned syscall/FFI glue. A wildcard
IPv6 listener and simultaneous IPv4 bind test verify family separation.
The resulting 164-package lockfile passes cargo-audit with zero vulnerabilities/
informational warnings and cargo-deny's four categories, with the same reviewed
duplicate warnings and no advisory ignores (RustSec revision above).

HTTP proxy integration adds **Hyper 1.12.0** (`client`/`http1`, defaults
disabled), **hyper-util 0.1.21** (`tokio` only), **http-body 1.1.0** and
**http-body-util 0.1.5**. Hyper's client response path retains all raw framing
fields in the public HeaderMap; targeted `proto/h1/role.rs` client-path review
and TCP/Unix malformed-response tests verify rejection before frontend commit.
This differs from its server request path described in the protocol decision.
Permissive response whitespace/folding/invalid-field settings are explicitly
disabled. The public informational callback enforces a finite count.

Hyper performs framing, HEAD/bodyless handling, chunk parsing and low-level
HTTP/1 exchanges. Zubio uses low-level send_request once and owns the bounded
pool/limits; no high-level retrying client is selected. hyper-util adapts IO only.
http-body's safe polling contract/boxed bodies unify file/upstream streaming;
truncation and cancellation tests exercise error propagation. New small
transitives are want/try-lock; no additional native crypto/build provider is
introduced. Hyper's server/http1 feature is enabled **only for development
fixtures**, not for public ingress. Its request-framing leniency cannot bypass
the Actix ingress policy.

The proxy lockfile resolves 170 packages. cargo-audit 0.22.2 reports no known
vulnerabilities or informational warnings at RustSec revision
`21d909e4c8bd4e14c7aea58bf980c881a0053ab1`; cargo-deny 0.20.2 passes advisory,
ban, license and source checks with the previously reviewed duplicate-version
warnings. These observations apply to this lockfile, not future updates.

WebSocket/key-buffer integration makes two already-resolved crates direct:
**base64 0.22.1** (`std`, defaults disabled) and **zeroize 1.9.1** (`alloc`,
defaults disabled). The graph remains 170 packages. Source/API review checked
Base64's fixed-output decode/error behavior and Zeroizing<Vec<u8>>'s drop and
spare-capacity clearing. The key reader allocates its entire bounded window before
reading secrets, avoiding reallocations that could leave older PEM allocations.
No whole-process/provider-memory erasure guarantee is made. Neither selection
adds a native provider or procedural macro. Existing `headers` typed
SecWebsocketKey/Accept computes the protocol-required nonce response through its
safe API; SHA-1 is used only for that mandated handshake, not authentication or
TLS. Tests cover malformed keys, backend nonce/subprotocol/extension validation,
duplex/prefetched traffic, cancellation and per-direction write stalls. Private-key
preflight tests reject world-readable/group-writable files and accept controlled
group-read permission. These are targeted source/API reviews, not independent
whole-crate audits. Upstream sources are
[base64](https://github.com/marshallpierce/rust-base64) and
[zeroize](https://github.com/RustCrypto/utils/tree/master/zeroize); versioned
[Base64 API](https://docs.rs/base64/0.22.1/base64/) and
[Zeroizing API](https://docs.rs/zeroize/1.9.1/zeroize/struct.Zeroizing.html).

The [FastCGI integration decision](ADR_FASTCGI.md) records the exact inspected
`fastcgi-client 0.12.0` archive/revision and why its complete-write-before-read
API does not satisfy duplex requirements. It was not built or added to the graph.
The initial bounded wire primitives use existing Tokio/Bytes safe APIs; no new
dependency, HTTP/TLS parser, scheduler, FFI shim or copied implementation is added.
Runtime FPM integration now consumes these primitives; actual application and
release qualification remain pending.

**httparse 1.10.1** is now direct, with its existing default std features, for
bounded incremental CGI response headers. It was already in the 170-package
graph through Actix/Hyper. Review checked `parse_headers`, its default strict
HeaderParserConfig (no folding/invalid-field skipping/space-before-colon), bounded
output slots, partial/too-many-header errors and header-type conversion. Its
internal unsafe/SIMD implementation remains an upstream trust boundary; no owned
parser fork or unsafe exception. CGI Status/framing/body/terminal policy stays
in Zubio and is exercised with original fragmented/malformed wire tests. The
[versioned API](https://docs.rs/httparse/1.10.1/httparse/fn.parse_headers.html) and
[upstream](https://github.com/seanmonstar/httparse) are monitoring sources. No new
native component, build macro or graph entry was introduced.

The separately inspected PHP-FPM/session test software is recorded with exact
version, package hashes/signature checks and invocation in [ADR_FASTCGI.md](ADR_FASTCGI.md).
It is not bundled with Zubio or counted as a Cargo dependency/advisory scan result.
Actual deployed FPM monitoring/patching remains part of the environment inventory.

The initial behavioral verifier uses the same Hyper low-level HTTP/1 client and
Tokio/rustls safe interfaces, with no graph/feature changes. Targeted local source
review checked Hyper's explicit `max_header_size` (including complete headers and
trailer size), `max_headers`, strict response parser flags, informational callback
and raw response-framing fields; shared Zubio policy validates the latter before
comparison. `http::Authority::port()` cannot distinguish absent and invalid ports,
so the verifier validates an explicit authority suffix instead of defaulting an
invalid port. Existing integration fixtures cover these findings independently.
Rustls client configuration uses explicit PEM roots/provider, normal WebPKI
certificate/name/time verification, HTTP/1 ALPN, disabled resumption/early data and
no insecure verifier. Tests prove public SNI with numeric physical connection,
missing/untrusted roots and wrong names. Per-request/whole-run cancellation aborts
the IO driver; bodies are hashed incrementally with existing SHA-256. This extends
reviewed use of existing crates, not a new dependency or whole-crate audit.

Conversion/output integration adds no graph entry or feature. Safe rustix mkdirat/
openat with directory descriptors, NOFOLLOW and exclusive creation implement new
0700 export directories/0600 artifacts outside the source boundary; filesystem
checks/sync never activate a service. Existing SHA-256 binds logical source and
deployment inputs. Path quoting is an independent safe-Rust transformation after
the existing once-decoded safety check, not a new HTTP/TLS parser or source fork.
Both rendered target length and source-policy work are bounded. WebSocket routes
now require explicit opt-in; generated ordinary-HTTP routes disable upgrades.

The separately reviewed/signature-verified Apache/nginx test executables and
module/environment boundary are recorded in [ADR_CONVERSION.md](ADR_CONVERSION.md).
They are optional isolated test software, not shipped runtime dependencies and
not covered by the Cargo advisory scan. The source comparison never installs
packages, runs package scripts or touches production services. Its older point
versions do not qualify the supplied reference versions or deployed modules.

Local `doctor` diagnostics use the existing Rustix 1.1.5 safe `getrlimit`,
`statvfs` and `accessat` APIs with effective-credential access checks, plus the
existing bounded PEM/X.509 parsing for certificate-chain dates. There is no new
crate/feature or owned OS glue. Access metadata and capacity are snapshots;
runtime operations still enforce access, and the command never changes limits,
creates spool files or probes upstreams. A child-only low-NOFILE fixture checks
the budget warning without changing parent/host limits.

Static conversion adds no crate or feature. MIME asset capture reuses the
existing contained, bounded ReadRoot and SHA-256 source identity; it never
executes imported data. Native representation switches reuse existing safe
HTTP/header/validator APIs. The compiler owns bounded index/MIME inheritance;
unknown source semantics remain blockers. See
[ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md) for the explicit policy and
independent source-runtime evidence.

Literal redirects add no dependency or feature. Native rendering uses the
existing safe URI/header interfaces and an independently implemented RFC path
encoder shared with proxy construction, with distinct percent-hex casing.
Compiler phase/order and finite output checks remain owned safe-Rust policy;
no source expression or regex engine is executed. The existing isolated Apache
alias module is explicitly enabled only for the owned comparison fixture. See
[ADR_REDIRECT_CONVERSION.md](ADR_REDIRECT_CONVERSION.md).

Approved PHP conversion adds no graph entry or feature. It reuses the existing
safe parser/URI/header/filesystem APIs and FastCGI adapter; known CGI symbols are
matched structurally rather than executing source expressions or a regex engine.
Actual socket metadata uses Tokio's existing safe local/peer address APIs. Explicit
document roots reuse no-follow ReadRoot validation, and known-input buffering
reuses the existing spool/admission ownership rather than another temp-file path.
The isolated comparison enables already reviewed Apache proxy_fcgi/env modules;
external binary provenance remains separate from Cargo advisory results. See
[ADR_PHP_CONVERSION.md](ADR_PHP_CONVERSION.md).

Checkpoint 21 adds no crate, version, feature or native boundary. Disposable
verification bodies use the existing base64 decoder with canonical standard
padding, Bytes and http-body-util Full. Body bytes remain in the bounded manifest
and request memory, without new file reads, subprocesses or application helpers.
The same strict HTTP client, checked TLS path and physical-IO cancellation own
both read-only and explicitly disposable requests. CLI and manifest must agree
before either endpoint is contacted; application/data isolation remains an
operator-provisioned test precondition, not a guarantee inferred from loopback.

Checkpoint 22's optional release checker adds no Cargo dependency or native
runtime boundary. Python, Git archive extraction, the installed Rust/Cargo
executables and native cc/ld/ar are build/evidence tools. The checker uses the
committed source archive, separate target directories and reviewed offline Cargo
cache; no custom Rust/native helper is added. Compiler wrappers are explicitly
disabled, archive links/special files are rejected, and artifact/checker hashes
remain in create-new protected output. This is same-host clean-build evidence,
not independent toolchain validation or full hermeticity. The exact trust and
recipe limits are in [REPRODUCIBLE_BUILD.md](REPRODUCIBLE_BUILD.md).

Checkpoint 23 adds no Cargo dependency, feature or runtime native boundary.
The explicitly enabled CoreX fixture uses a hash-identified existing Go release
artifact matching the deployed executable. Its source/build caveat and observed
transport/authentication behavior are in
[COREX_QUALIFICATION.md](COREX_QUALIFICATION.md). It runs unprivileged with a
cleared environment, owned configuration/log/socket paths, disabled external
integrations and a disposable key. Safe std/rustix APIs own subprocess groups,
TLS and HTTP clients; no application implementation or production configuration
is incorporated into owned code. This external fixture is ignored unless
deliberately enabled and supplies
no production credentials to the child. Live comparisons are separately
authorized evidence, not default test or CI behavior.

Checkpoint 24's optional CoreX stream checker adds no Cargo dependency or runtime
boundary. Python's reviewed standard HTTP/TLS/IP/JSON/signal APIs implement an
explicit numeric TLS dial, name/trust checks, one bounded inference and health
request, finite SSE assertions and a protected report. Linux's timer bounds all
network phases, including continuously progressing streams. Seven network-free
CI tests and an owned TLS deadline fixture complement authorized live-model
checks through both transports. No production key is part of CI, a command
argument, fixture or report. See [COREX_QUALIFICATION.md](COREX_QUALIFICATION.md).

The CI Rust job now explicitly selects
`ghcr.io/catthehacker/ubuntu:runner-24.04` at index digest
`sha256:7cf0c248d11d5fa156acd3738965fe118ad686da273edb4891474b812eecd4c0`.
This closes the observed environment-selection gap: the runner's `ubuntu-latest`
label alone did not supply an OS supported by setup-python. The
[act runner documentation](https://nektosact.com/usage/runners.html) identifies
this maintained image family for action compatibility. Review the
[image source at its recorded revision](https://github.com/catthehacker/docker_images/blob/e2f8efe464c82732f78e967ee709c00b6af53643/linux/ubuntu/Dockerfile)
and installer: Ubuntu 24.04, Node and build tools are CI inputs, not Zubio runtime
dependencies. Registry index, linux/amd64 manifest and config digests verify;
the config records image creation on 15 August 2026. Publisher labels are
metadata, not signature/source attestation or an independent image audit. The
non-root variant shares all six verified base-image layers and adds the
[runner account setup](https://github.com/catthehacker/docker_images/blob/e2f8efe464c82732f78e967ee709c00b6af53643/linux/ubuntu/scripts/runner.sh).
Its image user and job override both select `runner`, with an explicit non-root
guard. The first Ubuntu-image run proved Python setup works but correctly failed
the existing unprivileged-only fixture when run as root; keep that assertion.
The existing action/toolchain pins and all check commands remain. Compilation
uses two jobs. A job-private 1 GiB tmpfs supplies `/tmp`, with anonymous-file
support verified before the checks. The previous container filesystem returned
EOPNOTSUPP at FPM's mandatory anonymous-spool startup probe. Keep that startup
requirement and every failing test unchanged. Tmpfs allows fixture executables,
with nosuid/nodev; it is removed with the job. No host package installation or
runner/service setting change is required. Retain the registry metadata
privately; review/refresh the image pin
with CI updates. Actual
[run 1045](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1045) passes
both jobs, including this preflight, all original check steps and the optimized
build. Its result establishes this CI environment's observed behavior, not
image/toolchain independence or production workload acceptance.

Source/API review plus tests is not proof of soundness. Monitor the upstream
[Actix security advisories](https://github.com/actix/actix-web/security/advisories),
[h2 advisories](https://github.com/hyperium/h2/security/advisories),
[Tokio security policy](https://github.com/tokio-rs/tokio/security/policy),
[Rustls security policy](https://github.com/rustls/rustls/security/policy), RustSec
and the exact lockfile weekly/in CI. A material ownership/maintenance change or
applicable finding reopens the decision. Full fuzz/resource qualification is
pending; passing initial interop tests does not clear that release gate.

Primary documentation:

- [Serde attributes](https://serde.rs/attributes.html)
- [TOML API](https://docs.rs/toml/1.1.8+spec-1.1.0/toml/)
- [Rustls 0.23 providers](https://docs.rs/rustls/0.23.46/rustls/)
- [rustix filesystem APIs](https://docs.rs/rustix/1.1.6/rustix/fs/)
- [RustSec](https://rustsec.org/)
- [cargo-deny](https://embarkstudios.github.io/cargo-deny/)

## Daemon CLI dependency removal, 2 November 2026

The [fixed daemon CLI](DAEMON_CLI.md) replaces only the daemon's clap use with
standard-library OS argument handling. Operator packages keep clap. Root
normal/build metadata excludes clap/clap_builder/clap_derive/clap_lex/anstyle/heck,
reducing that closure by six packages to 157. The boundary checker enforces this;
all upstream locked identities remain unchanged. No protocol, cryptographic,
certificate, MIME, logging or filesystem dependency is replaced. Tests preserve
native startup validation and prove non-UTF-8 paths and invocation rejection.
Smaller local CLI code does not establish reduced remote exploitability.

## Post audit hardening on 2 November 2026

The [hardening milestone](DAEMON_HARDENING.md) changes no locked dependency or
feature. New safe API use includes `Bytes::from_owner` to retain read-buffer
reservations through downstream byte clones, and explicit Tokio blocking jobs
whose closures retain the shared work quota after waiter cancellation. Running
filesystem calls remain uncancellable; the quota follows physical ownership.

Upstream TLS reuses the existing Rustls/ring provider and verified client APIs,
with explicit bounded PEM trust roots, a configured server identity, normal
chain/name/time verification, disabled resumption/early data and a bounded
TCP-plus-handshake lifetime. HTTP and FastCGI share that authenticated transport;
no custom verifier or opportunistic plaintext fallback is introduced.

The pinned `h2` server API has no partial-header deadline hook. A new owned safe
transport observer tracks the 24-byte preface offset and 9-byte frame envelopes
solely to maintain a cumulative deadline over HEADERS/CONTINUATION. It passes
all bytes unchanged and does not parse HPACK, construct headers or replace h2's
validation. This is an additional protocol-boundary policy requiring independent
review. Fragmentation, partial payloads, continuation drips and active-stream
cancellation have targeted regressions; an IO timeout closes the connection
without promising a particular GOAWAY code. The owned-unsafe prohibition and
all upstream framing/reset limits remain in force.

## Frontend worker integration (2 November 2026)

Configurable frontend sharding adds no dependency, feature or owned unsafe code.
Each `!Send` frontend codec stays inside its worker's `LocalSet`. Dedicated
frontend threads drive LocalSets through a single shared multi-thread Tokio
runtime, preserving one IO/scheduler pool and one bounded blocking pool.
Thread-safe generation/pool state is shared through existing Arc, locks and
semaphores. Only nonblocking standard TCP sockets and owned admission leases
cross bounded Tokio MPSC handoffs; accepted sockets are registered from the
receiving worker. No custom scheduler/waker or SO_REUSEPORT policy is added.

The selected Tokio runtime's public `Runtime::block_on` and `LocalSet::block_on`
contracts support this arrangement; see [the integration evidence](FRONTEND_WORKERS.md).
Protocol parsing, TLS, upstream drivers and their trust boundaries remain with
the pinned libraries. Shared runtime use also preserves upstream socket/driver
lifetime when a pooled connection is reused by a different frontend worker.

## Bounded synthetic responses and reputation (2 November 2026)

[Tarpits/canaries](TARPITS.md) add no dependency, feature or owned unsafe boundary.
Synthetic HTTP/1 headers/chunks still use actix-http; H2 headers/data/reset/flow
control still use h2. Tokio Sleep and separate exact semaphores bound active
synthetic work and reservations. Standard-library ordered maps/sets implement a
bounded site/IP TTL/LRU cache, with limited expiry cleanup and generation checks.
There is no custom protocol encoder, timer wheel, fingerprint classifier,
forwarded-header trust or cryptographic identity claim. These owned policy and
cancellation paths require independent review as part of release qualification.

## Static variants and generated agent metadata (2 November 2026)

[Agent serving](AGENT_SERVING.md) adds no crate, feature or owned unsafe code.
The existing mime 0.3.17 parser validates media ranges; a bounded Accept policy
compares q values/specificity against the offered Markdown and real fallback
MIME, with at most 128 list items and sixteen parameters per item. Canonical
semicolon whitespace avoids an observed quoted-UTF-8/additional-parameter shortcut
in the pinned parser; the mixed-case/quoted regression is retained. This is a
representation-selection boundary and requires review on MIME dependency updates.

Markdown file opens and reads retain the existing descriptor-relative and shared
blocking/buffer quotas. Both the original index and alternate file must agree
with native routing; no HTML parser, DOM stripper or dynamic transform/cache is
introduced. Generated metadata is bounded at configuration validation and built
once per generation, with shared immutable byte storage. Existing HTTP encoders,
conditional field types, TLS and streaming paths supply the transport boundary.

## Native bcrypt Basic authentication (3 November 2026)

The native Apache migration work adds `bcrypt 0.19.3` with default features
disabled and only `alloc`/`zeroize`. This supports existing bcrypt htpasswd
records through the maintained library's verification API; Zubio does not own a
password-hash implementation. [Upstream API and compatibility guidance](https://docs.rs/bcrypt/0.19.3/bcrypt/)
require the ordinary verifier for hashes from other implementations. Zubio
separately rejects passwords over 72 bytes and NUL-bearing credentials rather
than silently accepting truncation. No password hash is generated for live users.

New locked packages are bcrypt, blowfish 0.10.0, cipher 0.5.2, byteorder 1.5.0,
inout 0.2.5, base64 0.23.1, getrandom 0.4.3 and target-conditional r-efi 6.0.0.
The selected verification API's alloc feature also enables getrandom; verification
uses the stored salt and does not request entropy. Existing dependency versions
were retained. Reviewed source/API boundaries include bcrypt's safe verification,
HashParts parsing, version handling, constant-time digest comparison and optional
state zeroization, plus its RustCrypto Blowfish/cipher dependencies. This is a
scoped dependency review, not independent formal audit coverage.

Private user files are freshly descriptor-resolved per credential attempt without following path symlinks,
read through stable bounded secret buffers and restricted to root/service
ownership without world access or group write. Files are limited to 64 KiB and
256 unique users; distinct retained files total at most 1 MiB per generation.
Only 2a/2b/2y bcrypt hashes with a uniform file-wide cost of 4..12 are accepted.
Unsupported/malformed/mixed-cost inputs reject preflight/reload; no hash is
printed in diagnostics. Unknown users still run the same-cost verification
without being authenticated. No claim of perfectly constant request timing or
erasure of all provider/HTTP/allocator copies follows.

Hash work acquires both a dedicated global authentication quota (at most two
jobs and no more than half the blocking quota) and the existing global blocking
semaphore before submission, retaining both permits inside the physical job
through async cancellation. Authentication requires at least two blocking tasks
so credential floods cannot consume the complete filesystem quota. There is
no unbounded authentication queue, success cache or upstream attempt before the
gate passes. Basic auth is restricted to HTTPS origins and HTTPS-bound listeners;
protected responses enforce no-store. Advisory scanning passes with 181 lockfile
packages and no reported vulnerability; cargo-deny's advisory/bans/license/source
checks pass without ignores. Additional base64/getrandom version pairs are
reviewed duplicate-version warnings, not advisory exceptions. The Linux runtime
normal/build graph is now 167 packages; operator tools/clap/glob/sha2 remain
excluded. This source work has not qualified or activated a production cutover.

WireGuard transport enables `net` on the existing rustix dependency and `all`
on the existing socket2 dependency, without adding packages or changing versions.
Runtime code uses their safe APIs for route-netlink reads and SO_BINDTOIFINDEX;
there is no new unsafe code or external command execution. The small bounded
NETLINK_ROUTE codec handles link metadata only, validates kernel sender/sequence/
length/type/name/index/state and never requests WireGuard keys or peer dumps.
Potentially blocking RTNL work uses physical quotas and retained reservations;
negative framing, cancellation and actual unprivileged sandbox probes cover the
boundary. Full native-wireguard gates and target receipts remain distinct from
application/production qualification. See ADR_WIREGUARD_TRANSPORT.md.

Linux directory confinement uses the existing safe rustix1.1.6 `openat2` API;
it adds no package, version or feature. Explicit BENEATH/NO_MAGICLINKS/
NO_SYMLINKS flags constrain complete paths, with retained NONBLOCK/CLOEXEC and
type checks. Kernel/policy failures never fall back to component walking on
Linux. Magic-link, rename-race, preflight and actual UID969/capability0/sandbox
checks cover the boundary, including a denied-syscall negative control. The
non-Linux component implementation has no claim of the Linux guarantee.
See ADR_CONFINED_FILE_RESOLUTION.md for scope and deployment requirements.

The Apache proxy-environment conversion adds no dependency, version, feature,
runtime parser or environment inheritance. It reuses native HTTP/1.1 streaming
and existing pool options through the operator-only compiler. On 2026-11-05,
the locked working tree passed fresh cargo-audit (1,403 advisories, database
commit `965bf9ad083b58e6340d65829d85217b18be9290`, no reported vulnerabilities
or warnings) and offline cargo-deny without ignores. The runtime boundary check
passed at 169 packages. These results describe this dependency snapshot, not a
production release qualification.

The response-only reverse-alias compiler and Destination header extension also
add no dependencies, versions or features. Existing URI validation, native
ordered reverse tables and response-header budgets remain the boundary; a
response reference never reaches endpoint/DNS/socket/TLS construction. The
2026-11-05 checks were rerun against this source and lockfile with the same
recorded advisory database and successful runtime-boundary result.

Proxy default charset uses existing HeaderMap/HeaderValue and bounded ASCII
byte comparisons, with no new MIME/encoding parser, transcoder, dependency,
version, feature or unsafe code. Disabled policy allocates no charset label;
enabled labels are limited to 64 bytes and appended metadata must fit the full
header bound. Fresh 2026-11-05 audit/deny and the 169-package runtime boundary
passed again for this source/lockfile, with the recorded advisory database
unchanged and no reported vulnerability or warning.

Shared proxy MIME fallback reuses the existing MIME/header types and bounded
literal config. Each named table compiles once and is shared with Arc; request
lookup uses a 32-byte extension buffer, one canonical percent-decoding pass,
and no body/file/DNS/handler work. Source content identities use the operator's
existing SHA-256 dependency, which remains outside the runtime graph. The 304
HTTP/1 encoder correction also adds no dependency or unsafe code. The recorded
2026-11-05 audit/deny and 169-package runtime boundary were rerun for this source.

Literal alias/index applicability is confined to the operator compiler and
reuses existing bounded source metadata. It adds no filesystem probe, runtime
code, package, version, feature or unsafe code. Inactive target paths never
become native file roots or upstream destinations. Existing unknown-policy and
aggregate configuration gates remain in force.

The fixed-Host migration contract also changes only the operator compiler. It
uses bounded authority validation, existing native upstream authority and
configured forwarding policy, without adding runtime code, fields, DNS work,
packages, versions, features or unsafe code. The supplied literal controls only
the HTTP Host metadata; endpoint and transport protection remain separately
validated. Trusted single-public-host normalization is an explicit contract
difference from Apache's forwarding-list behavior.

Root-proxy DirectoryMatch/autoindex inactivity uses only bounded operator source
metadata and three exact recognized regex spellings. No regex engine, filesystem
lookup, network request, runtime handler/schema or dependency/version/feature/
unsafe addition is introduced. Unknown descendants and active URL/representation
policy remain independently blocking; inactive display data becomes no native
configuration or runtime work.

The literal CGI/local-directory inactivity subset also uses existing bounded
operator metadata and validators. It adds no runtime handler, interpreter,
process launch, filesystem/user lookup, dependency/version/feature or unsafe
code. Source cgid fixture helpers are limited to an owned process group; this
test-only cleanup uses existing safe rustix process APIs. Filters/MIME and URL
authorization remain independent gates, supported by retained positive/negative
source observations rather than an assumed blanket proxy exemption.

The 9 November development DAV/PATH_INFO change adds no package, feature, wire
field, owned unsafe Rust or PHP library linkage to the frontend. New method names
are checked independently in Rust and the isolated C worker. The opt-in suffix
decoder uses fixed-size buffers and never supplies a filename to filesystem
resolution; atomic fixed-script opening, descriptor-pinned extensions and
admission limits remain unchanged. The existing owned-C boundary still requires
independent review before general release. Local owned-C ASan/UBSan probes and
target PHP 8.5.12 package-module tests cover these additions, not arbitrary PHP
extensions or the full Nextcloud application. The live canary artifacts were
not replaced by these development builds.

The subsequent bounded entrypoint mapper and reserved script pools add no
dependency, protocol field or owned unsafe Rust. Every script remains a trusted
fixed file with atomic no-symlink opens; per-script process reservations share
the existing total quota. A restart-backoff correction prevents request traffic
from perpetually postponing a failed worker's recovery. The C SAPI now removes
only a single valid zero Content-Length from an empty 204 application response;
malformed/nonzero/duplicate lengths and body bytes remain rejected. The strict
private protocol has not been relaxed. The changed C boundary passed 92 native
and owned-C ASan/UBSan probes and matching PHP 8.5.12 package-module probes.
An isolated Nextcloud SQLite fixture passed 25 small-request application checks;
this does not qualify production database/Redis behavior, large transfers or
arbitrary extensions. No production binary was replaced.

The 10 November ZPH3 companion transport adds no packages, feature changes or
owned unsafe Rust. It reuses safe rustix anonymous-file APIs and Tokio's existing
blocking jobs. File, byte, blocking-job and buffer reservations remain owned by
physical storage jobs after waiter cancellation; native worker file reservations
remain charged through a completion acknowledgement or kill/reap. The C worker
implements an explicit startup-only mode with bounded 64 KiB copies, checked
body limits, anonymous temporary files and distinct readiness/completion markers.
ZPH2 remains unchanged for the live canaries and rejects ZPH3; there is no
automatic downgrade. Native and ASan/UBSan probes cover both modes and package
module combinations. A private Nextcloud SQLite fixture passed 32 MiB DAV
transfers; this does not qualify the not-yet-integrated HTTP frontend, production
database/Redis behavior or arbitrary application storage. Independent native
boundary review remains a general-release gate.
