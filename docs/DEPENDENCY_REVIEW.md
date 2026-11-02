# Initial dependency review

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
| rustix | 1.1.5 | Safe OS file APIs: nonblocking regular-file reads and directory-descriptor-relative discovery opens; std/fs/process only |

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
| actix-http | 3.20.0 | Sole untrusted HTTP/1 parser/encoder; optional framework TLS/compression/WS features disabled. Targeted decoder/codec/encoder review and raw framing tests. Historical framing advisory linked in the protocol decision; enforce CL+TE, duplicate Host/length and chunk regressions on upgrades. Codec is local-thread state and runs on Tokio LocalSet. |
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
- [rustix filesystem APIs](https://docs.rs/rustix/1.1.5/rustix/fs/)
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
