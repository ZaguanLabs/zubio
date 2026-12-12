# Experimental isolated PHP companion

Status: experimental, with two scoped production canaries on 9 November 2026.
`elvikingo.dev` uses PHP 8.5.12 through a separate Zubio frontend and isolated
companion on Fidelity. The mixed Laravel canary was rolled back after broken
sidebar links and a nonworking PWA Update button were reported. The user then
identified a PHP application bug and explicitly requested another canary test.
`staging.gigginglobal.com` is active again with refreshed configuration; browser
acceptance is pending this retest. Authentication, media and several URL forms
retain FPM. Nextcloud remains on FPM. This is not a general production release. See
the [production record](PRODUCTION_PILOT.md#first-php-companion-canary-9-november)
and its [Laravel/Nextcloud follow-up](PRODUCTION_PILOT.md#laravel-canary-and-nextcloud-assessment-9-november).
`zubio` retains its supported PHP-FPM adapter. An explicit `experimental-phpd`
feature build also accepts opt-in native `phpd` handlers/upstreams; default builds
reject them. There is no migrator output for this experimental backend. The
companion socket speaks protocol version 2, not HTTP or FastCGI.

## Implemented boundary

`crates/zubio-phpd` is an optional workspace package with a safe-Rust supervisor
and private client protocol. Default workspace members remain the four production
packages; explicit `--workspace` builds include the experimental supervisor too.
The shared `crates/zubio-php-protocol` library owns only safe-Rust metadata,
framing and client I/O, with no supervisor or CLI dependency. The separately
built `worker/sapi.c` is owned C linked against upstream PHP embed.
No C ABI, PHP library or new owned unsafe Rust enters the web daemon. Its native
implementation is an explicit experimental boundary, not something the Rust
safety checker proves sound. See [the safety policy](SAFETY_POLICY.md).

Each companion instance has one trusted document root and fixed relative `.php`
entrypoint. Socket/state paths must be absolute, canonical and service-owned.
Local same-UID mode retains a 0700 socket parent and 0600 socket. Explicit
`--frontend-uid` enables distinct identities with a 0710 socket parent owned by
the companion and its primary shared socket group, and a 0660 socket. The
listener authenticates the kernel peer UID before client admission or parsing.
A separate private 0700 `--state-directory` is mandatory in this mode. The socket
is created exclusively by bind and never automatically unlinked. Run unprivileged. Do not reuse a production
runtime directory for experiments, and remove a stale socket only after proving
the owning process has exited.

Default limits are two PHP workers, eight accepted clients, 5 seconds complete
request admission, 10 seconds execution (including worker startup and PHP shutdown
hooks), 5 seconds response delivery, and recycling after 100 completed requests.
There is no wait queue for PHP: all busy means 503. Excess client admission closes
immediately. A failed worker returns 502; execution expiry returns 504. Malformed
or overdue client input returns 400. Failure responses never include PHP errors
or request data. A failed slot backs off for 250 ms before another spawn attempt;
requests hitting that backoff currently receive 502. Requests are never replayed.

Optional `--warm-spare` prepares one extra initialized PHP process for successful
planned recycling. It defaults off; it changes neither the 100-request default
nor the execution/client limits. Budget at most `workers + 1` managed PHP
processes when enabled, plus the supervisor and any application descendants.
The extra process belongs inside the same per-application cgroup/jail and needs
memory/task headroom. The shipped service template leaves it disabled.

Both request and response bodies are fully buffered, each capped at 1 MiB.
Metadata is separately capped at 16 KiB, response headers at 64. Admission is
acquired before receiving/allocating the body; PHP is acquired only after the
complete validated request and explicit commit frame. A buffered response
releases PHP before downstream delivery, keeping its client slot through the
delivery deadline. There is no disk spooling, streaming output, SSE or WebSocket
support. With at most 64 clients, body buffers can account for approximately
128 MiB across input/output plus metadata, copies, runtime/kernel and allocator
overheads; this is not a total RSS guarantee or an OS memory limit.

One request executes at a time in each reusable process. PHP module startup
happens once; PHP request startup/shutdown runs for every request. The supervisor
kills the worker process group on timeout, broken/malformed output, retirement
or shutdown and reaps the child before releasing its slot. Linux parent-death
SIGKILL also protects the direct worker when its supervisor dies. Process groups
do not contain hostile children that create new sessions; cgroup containment is
still required for a production design. A process stuck in uninterruptible
kernel I/O can delay reaping/shutdown despite SIGKILL; its slot stays owned.

The worker clears inherited environment, resets its working directory and umask,
ignores system/current-directory php.ini, and provides explicit server-variable,
POST and cookie callbacks. Fixed root/script opens require Linux openat2 with
NO_SYMLINKS, NO_MAGICLINKS and BENEATH for the relative script. The regular-file
descriptor is passed to PHP for execution. Includes and arbitrary application
filesystem/network operations are **not** sandboxed by those entrypoint checks.
Neither root nor its trusted ancestors should be writable by untrusted tenants.

Worker limits: 128 MiB PHP memory setting, 512 MiB address-space hard limit,
30 seconds cumulative process CPU, 64 descriptors and no core dumps. PHP-level
INI limits can be changed by application code; OS limits remain the hard bounds.
Sessions and upload temporary files use the private state directory (the socket
parent only in legacy local same-UID mode). Application
writes and accumulated sessions still require storage quotas/lifecycle policy.
Separate per-site service identity, filesystem/network sandbox, cgroup memory/CPU
and descendant lifecycle controls are prerequisites for any production use.

## Version 2 protocol

All integers are unsigned, big-endian. Each frame starts with:

| Bytes | Meaning |
| --- | --- |
| 0..4 | ASCII `ZPH2` (version included; version 1 is rejected) |
| 4 | 1=request, 2=response, 3=commit, 4=cancel |
| 5 | flags, must be zero |
| 6..8 | request zero; response final HTTP status 200..599 |
| 8..12 | metadata byte count, at most 16384 |
| 12..16 | body byte count, at most 1048576 |

Request metadata contains thirteen `u32 length + UTF-8 bytes` fields, in order:
method, origin-form target including query, Content-Type, Cookie, Host, scheme,
HTTP version, server name, public server port, client address, peer port, local
address, Authorization. Individual limits are 16, 8192, 255, 4096, 255, 5, 8, 255,
5, 45, 5, 45, 4096 bytes. These are followed by a u32 header count (maximum 32)
and length-prefixed name/value pairs (128/4096 bytes each), within the same total
16 KiB metadata ceiling. Names use lowercase ASCII letters/digits/hyphen/underscore.
Controls, NUL, encoded target controls and ambiguous targets are rejected. Methods
are GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS and the explicit DAV set
PROPFIND/PROPPATCH/MKCOL/COPY/MOVE/LOCK/UNLOCK/REPORT/MKCALENDAR/ACL/SEARCH in
the development revision described below. TRACE, CONNECT, unknown and lowercase
verbs remain rejected. IPs, ports, scheme and protocol are
validated, independently in Rust and the native worker. No script pathname,
PHP_VALUE, PHP_ADMIN_VALUE or arbitrary environment name is accepted from wire.

`Request::from_http` accepts an explicitly supplied `FrontendContext` and already
validated authority/body from the frontend. It never derives TLS/peer identity
from caller headers. It rejects duplicate Host/Content-Type/Authorization and
Content-Length, contradictory/mismatched body framing and CGI environment name
collisions. Duplicate application headers other than Cookie are currently
rejected; Cookie uses `; ` joining. Authorization forwarding requires a boolean
opt-in, and PHP receives HTTP_AUTHORIZATION/PHP_AUTH_* only for that opt-in. This
passes credentials to the application; it does not authenticate them. Debug
formatting excludes credentials, cookies, targets, headers and body contents.

Proxy, Forwarded, X-Real-IP, X-Forwarded-*, hop-by-hop and Connection-nominated
headers are filtered before serialization. Reserved-field rejection also applies
to direct wire inputs. Both parsers apply it after the same hyphen/underscore
folding used for CGI names: `x_forwarded_proto` cannot override synthesized
HTTP_X_FORWARDED_PROTO. HTTP_PROXY is never created. The worker synthesizes
X-Forwarded-For/Proto/Host/Port from typed context. SERVER_PROTOCOL, HTTPS,
REQUEST_SCHEME, SERVER_NAME/PORT/ADDR and REMOTE_ADDR/PORT are registered explicitly.
These identities remain assertions by an authorized local client, not independent
attestation. The default local socket still uses one UID. Explicitly configured frontend and
companion kernel UIDs support separated identities; the next isolation section
describes its qualified local policy and remaining application/host gates.

After sending one request frame, the client sends a commit frame: exactly the
16-byte header with kind=3 and all remaining fields zero. No write-half shutdown
is used for commitment. Incomplete/invalid commits reject before PHP acquisition.
Keep the write half open while awaiting a response. Explicit CANCEL (kind=4,
otherwise zero), EOF, socket read failure or any unexpected post-commit byte
cancels execution immediately. Cancellation kills/reaps the worker before returning
its slot and applies the bounded restart backoff; an observable cancellation
response uses private status 499. It cannot undo application writes that already
happened. A client disappearing during a buffered response does not kill a worker
already released for another request.

The response has a complete CRLF header block (including final blank line) followed
by its counted body. Names/values, terminal block length, status, Content-Length
agreement and bodyless/HEAD rules are checked before publication. Hop-by-hop
headers are rejected; Set-Cookie duplicates are retained. Supervisor/worker pipes
first use worker-pipe ABI 1: exactly eight bytes `ZPW1RDY\0`, emitted after PHP
module initialization. Only then may the supervisor send application bytes.
Missing, partial, stalled or invalid readiness fails under the startup/execution
deadline and kills/reaps that worker. There is no legacy fallback: deploy matching
supervisor/worker hashes. The frontend socket remains ZPH2 and never accepts this
acknowledgement. After readiness, pipes use sequential ZPH2 request/response frames
with one outstanding request and no commit/control frames. All uncertain partial
operations discard the worker.

`client::execute` provides the local frontend exchange: one cumulative deadline
covers connect, write, commit, response and final EOF. It checks the companion's
Unix peer UID, validates response method/framing and rejects trailing output.
Cancellation, timeout or dropping the exchange closes its socket so the supervisor
can stop PHP. It never retries/replays. The client is in the protocol-only library; feature-gated native handlers use
its admitted-transport API with existing global/pool quotas and peer-UID checks.
PATH_INFO, multipart streaming/spooling, companion configuration reload and
broader application metadata compatibility remain future work.

The worker provides `getallheaders()` and its `apache_request_headers()` alias.
They return a new array copied from validated typed fields/application headers,
using PHP's own CGI header-name conversion. The snapshot includes synthesized
trusted forwarding context and counted Content-Length; it is not the original
unfiltered network header block. Modifying `$_SERVER` or an earlier returned
array cannot replace that snapshot. Proxy/hop-by-hop headers remain absent and
Authorization follows the explicit forwarding opt-in. Empty optional typed
fields are omitted. `fastcgi_finish_request()` and `fpm_get_status()` are absent;
no early-completion or FPM-management compatibility is claimed.

## Build and local validation

Use a matching trusted embed-enabled PHP 8.5 build. FPM or Apache module files
are not substitutes. The builder and external suite explicitly require PHP 8.5.
No PHP installation is fetched by
Cargo or the build helper.

```console
cargo build -p zubio-phpd --locked --offline -j 2
python3 scripts/build_phpd_worker.py --php-config /private/php85/bin/php-config --output /private/new-php-worker
cargo test -p zubio-phpd --locked --offline -j 2
ZUBIO_TEST_PHP_WORKER=/private/new-php-worker cargo test -p zubio-phpd --locked --offline -j 2 --test php85 -- --ignored
```

Run the supervisor in a disposable private directory containing a fixture script:

```console
target/debug/zubio-phpd --socket /private/fixture/php.sock \
  --worker /private/new-php-worker --document-root /private/fixture \
  --script index.php --script-name /index.php --workers 2 --clients 8
```

Only the private protocol client/test corpus can use that socket. No public HTTP
listener or live upstream is contacted. `--help` describes the actual CLI.

The first real qualification used NTS PHP **8.5.11**, built privately from the
upstream tarball inside the signature/digest-verified official Mageia 10 source
RPM. No source patches, PHP fork, package script execution or system package
installation was used. Source RPM SHA-256:
`146c74b97e5eeb54db2afae6be6c6c274b08f008cc1928f9ef66eb163d8f07dd`;
tarball SHA-256:
`d8daf3119dd8a490e59ce8874dcfa92f9f4dd86f6fb78f293f5cf40783e81946`.
Configure: `--enable-embed=shared --disable-all --disable-cgi --disable-cli
--without-pear --enable-session --disable-zend-signals`, with an explicit private
prefix. This is a minimal test build, not Fidelity's extension set or a security
patch/advisory qualification of that PHP release.

Default Rust cases cover fragmented and malformed frames, bounded allocation,
control-byte injection, header/body framing, worker reuse/recycling, crashes,
output corruption, saturation, admission/execution/delivery and shutdown. The
explicit real-PHP cases cover form/query/cookies, raw binary input, reused
process request/global/environment/cwd reset, multipart uploads and cleanup,
sessions, repeated cookies, status/redirect/HEAD/204/304, execution timeout, excessive
output, fatal-error redaction/recovery, and script replacement with a symlink.
They are ignored unless explicitly enabled with an identified worker artifact;
default CI does not compile or qualify the C SAPI.

`build_phpd_worker.py --sanitize` instruments owned C with ASan/UBSan and disables
the address-space limit only in that test artifact, because ASan requires a large
virtual reservation. It must never be deployed as the bounded worker. PHP itself
is not instrumented by this option. Capture native diagnostics and verify clean
process exit as well as responses when checking sanitizer results.

```console
python3 scripts/probe_phpd_worker.py --worker /private/new-php-worker --output /private/new-native-probes.json
```

Twenty direct native framing/lifecycle cases passed on the normal worker and
again on the ASan/UBSan worker, including twenty sequential requests followed by
clean module shutdown. Native diagnostics are captured: successful runs require
no diagnostics, malformed cases permit only the worker's bounded source-line
failure message. This detects sanitizer failures that a supervisor's deliberately
discarded stderr could otherwise hide. PHP's own native implementation remains
uninstrumented in this scoped check.

The initial version 1 scoped Rust run passed 12 default cases plus all four explicitly
enabled real-PHP cases (also passed against the instrumented worker). Strict
companion Clippy, 25-root Rust safety/negative-control checks, the runtime
dependency boundary and its four Python regressions passed. The optimized
companion CLI served two fixture requests through one reused PHP 8.5 worker,
confirmed no-new-privileges and OS resource limits, then reaped it on SIGTERM.
Private create-new receipts are under ignored `private/phpd-tools/`; the
optimized binary is `target/release/zubio-phpd`. These are dirty-tree local
results, not an independent audit, full workspace release run or deployment.

## Version 2 qualification

The follow-up local run passed 18 default Rust cases and all five explicitly
enabled PHP 8.5.11 cases, repeated against the instrumented worker. It exercises
typed TLS/HTTP2/server/peer metadata, Basic credentials with explicit forwarding,
credential removal on the next request in the same process, CGI alias protection,
body framing and debug redaction. Explicit cancel, complete disconnect, write-half
close and unexpected post-commit bytes kill/reap an active five-second worker
within the one-second observation bound. A shorter cumulative client deadline
also closes the socket, reaps PHP and allows a fresh healthy request.

Thirty-eight direct native probes passed on normal and ASan/UBSan workers with
captured diagnostics, including clean shutdown after repeated authenticated
requests with application headers, legacy-version rejection, invalid context,
reserved CGI aliases, header collisions/counts and the original framing corpus.
Strict companion Clippy, all-target Rust safety/negative control (25 roots),
runtime dependency boundary and its four Python regressions passed. The
optimized CLI served version 2 requests, reused PHP, confirmed OS limits and
reaped it on SIGTERM. Private receipts retain previous failed/initial artifacts;
the current version 2 receipt is `private/phpd-tools/PROTOTYPE-RECEIPT-v2.json`.

Match the supervisor/client and native worker's protocol versions. Version 1
requests are rejected without a fallback, and an old worker fails at its first
exchange rather than being declared compatible by startup alone. This was a local experimental milestone. The next section describes opt-in
native configuration/routing; production deployment and an FPM comparison remain
unqualified.

## Experimental native routing

Build all operators with the same explicit daemon feature so their schema agrees:

```console
cargo build --workspace --bins --features zubio/experimental-phpd --locked --offline -j 2
cargo run -p zubioctl --features zubio/experimental-phpd --locked --offline -- check --config config/zubio-phpd.experimental.toml --schema-only --json
```

The [complete local example](../config/zubio-phpd.experimental.toml) binds only
loopback and references a separately provisioned companion Unix socket. Provision
both private runtime directories for the test identity before activation; schema
validation does not start PHP or prove service readiness. Configure the companion's
fixed script/root independently. No request selects a script pathname, and native
migration never automatically emits this experimental handler.

`kind="phpd"` uses only `upstream` and optional `authorization=false`. The named
upstream must have `protocol="phpd"`, a Unix endpoint, no TLS/tunnel/authority and
`reuse=false`, `idle_connections=0`. The effective site body cap must be at most
1 MiB. The shared byte budget must cover a 4 MiB + 128 KiB request/response
reservation plus ordinary frontend buffers. Unsupported options fail validation;
configuration does not silently fall back to FPM, HTTP proxying or static PHP.
Default builds reject the handler/protocol completely. Preserve the feature list
with binary hashes; matching version strings alone do not establish compatibility.

The native adapter collects and validates all frontend body/trailer termination
before acquiring an existing raw pool/global socket permit. It inherits normal
request, peer, upload rate/deadline, TLS/site, authentication, protected-path and
response-header policies. Typed identity comes from the accepted frontend and
configured origin. Complete input/output buffers are bounded at 1 MiB each, and
the shared byte reservation follows the response's Bytes owner through delivery.
There is no filesystem spool or incremental/SSE output. The existing upstream
response timeout bounds acquisition plus the full exchange. The socket is closed
and its quotas released before the buffered downstream response is sent.

HTTP/2 stream reset, HTTP/1 TCP reset, generation retirement and shutdown discard
the exchange/socket, causing the companion to kill/reap PHP. A graceful HTTP/1
write-half close is a valid client waiting for a response and is preserved; that
transport cannot prove the caller has abandoned reads. Absolute execution limits
bound the remaining work. Buffered responses cannot undo completed application
writes. No request is retried.

Local validation passed five native fixture cases and one explicitly enabled real
PHP 8.5 case covering HTTP/1 forms/sessions, TLS HTTP/2 binary multipart uploads,
metadata/authorization and active-worker reaping on HTTP/2 reset. It also covers
unfinished END_STREAM with Content-Length zero, incomplete upload isolation,
quota saturation/recovery, malformed output, repeated cookies, protected paths,
TCP-reset cancellation, execution timeout and ordinary HTTP half-close behavior.
The real case also passed with the ASan/UBSan worker. The existing FastCGI target
passed 49 default cases; its six external-FPM cases remain separately ignored.

```console
cargo test -p zubio --features experimental-phpd --test phpd --locked --offline -j 2
ZUBIO_TEST_PHP_WORKER=/private/new-php-worker cargo test -p zubio --features experimental-phpd --test phpd --locked --offline -j 2 -- --ignored
python3 scripts/check_runtime_boundary.py --experimental-phpd
```

The identified local optimized daemon/operator/companion artifacts are preserved
under `private/phpd-tools/native-v3-release/`. Both native fixture and real PHP
cases also passed against that optimized daemon/companion pair, selected through
the fixture-only `ZUBIO_TEST_PHPD_FRONTEND` path (the companion is selected from
the same artifact directory). They are local builds with a separate native worker
and its PHP library requirements, not a qualified portable release package.
The current source/feature/artifact receipt is
`private/phpd-tools/PROTOTYPE-RECEIPT-v3.json`; target-directory binaries can be
replaced by subsequent Cargo builds and must not be identified by version alone.

The local example uses same-UID access for disposable tests. The following
section provides the separate-identity service profile; it must be provisioned
and requalified for each production application and host.
At that local milestone, no Fidelity service or routing had changed.

## Separate identities and service isolation

The native handler accepts optional `peer_uid=<companion UID>`; omission preserves
local same-UID fixtures. Zero and the invalid all-ones UID fail validation. The
frontend checks SO_PEERCRED before sending any request. The standalone client also
has `execute_with_uid` for explicit deployment policy. These IDs never come from
HTTP headers. The companion's `--frontend-uid=<actual Zubio UID>` rejects every
other kernel UID before reading, allocating body buffers or acquiring PHP.

Use one distinct, stable, non-login user per application and a dedicated socket
group, such as `zubio-php-sockets`. Never reuse that UID for host jobs or
processes outside its jail: same-UID access through procfs can otherwise undermine
filesystem isolation. The probe refuses test UIDs with existing processes. Give the frontend supplementary membership in
that socket group; never put PHP users in the frontend's TLS/control-resource
group. Socket directory mode 0710 permits group traversal without enumeration;
socket mode 0660 permits connection. Other PHP users sharing that group can reach
the socket but fail the UID check. Private state remains 0700, outside the shared
socket directory. `--create-state-directory` creates only its requested leaf,
with mode 0700, and validates owner/mode/canonical path before binding; it never
creates parents or replaces an existing directory/symlink.

[The service template](../deploy/systemd/zubio-phpd@.service) requires a provisioned
stable account `zubio-phpd-APP`, an empty root-owned jail at
`/var/lib/zubio-phpd-jails/APP`, project code at `/srv/zubio-phpd/APP`, trusted
installed supervisor/worker/PHP library, and root-managed environment file
`/etc/zubio/phpd/APP.conf`. These are deployment inputs, not created by Cargo or
this experiment. The environment file must set `ZUBIO_FRONTEND_UID`; it may
explicitly override the document-root/script defaults. Match `peer_uid` in native
config to the actual companion account UID.

The jail mounts system binaries/libraries and only that application's code
read-only. The host's TLS/control/config directories are not mounted. Only its
socket directory and a bounded `nosuid,nodev,noexec` tmpfs are writable. Default
state is private `/tmp/zubio-state`. Sessions/uploads are volatile across service
restarts; persistent application/session storage needs separately bounded,
explicit mounts or providers and application acceptance. No database socket,
outbound network access or arbitrary host write path is granted implicitly.
AF_UNIX-only socket creation plus a private network namespace deny TCP/UDP.

The template bounds memory at 384 MiB (high threshold 256 MiB, swap disabled),
CPU at one core, tasks at 32, descriptors at 256 and core dumps at zero. PHP
workers further reduce their own descriptor/address-space/CPU limits. These
conservative per-app defaults require workload qualification. `KillMode=control-group`
cleans descendants on unit stop/restart. Request cancellation kills its worker
process group; hostile descendants that start a new session can survive until
service teardown while remaining inside the app's cgroup/jail. This is not a
per-request descendant cgroup implementation.

**openat2 compatibility:** local probes established that
`RestrictSUIDSGID=yes` returns ENOSYS for required openat2 calls. DynamicUser forces
that restriction on the tested systemd 258 host, even with an explicit override.
The template therefore requires a stable dedicated UID and `RestrictSUIDSGID=no`;
it retains NoNewPrivileges, an empty capability set, read-only executable/code
mounts, restricted namespaces and nosuid writable storage. Do not enable these
incompatible options or add a weaker pathname fallback. Recheck the target kernel,
seccomp policy and systemd build before deployment.

The private local isolation probe ran native Zubio as UID1000 and jailed PHP as
a distinct existing test UID65534 (borrowed only for this fixture, not a production
identity). It created no persistent account or installed unit and altered no
per-UID limits. A third UID with socket-group access connected but was rejected
before PHP; request counters proved it executed no application code. Real PHP
confirmed its UID, private state, no capabilities/no-new-privileges, failure to
read a deliberately world-readable host marker outside the jail, and failure to
write a host-writable file through the read-only application bind. A child process
confirmed TCP socket creation fails with EAFNOSUPPORT, independently of PHP's
higher-level error reporting. The network namespace differed from the frontend.

Filling an 8 MiB fixture tmpfs stopped at 8,384,512 bytes and was cleaned without
consuming unbounded host storage. Actual cgroup files confirmed memory.max,
swap and task limits and one-core CPU quota. The test used a transient systemd
unit, then stopped it and removed its private fixture. Root operations are limited
to that nonce unit, credential dropping and fixture cleanup. The production
profile uses 64 MiB tmpfs; the probe uses 8 MiB to exercise exhaustion cheaply.
This qualifies those local isolation boundaries, not real application compatibility,
Fidelity's OS/build, or a complete security audit.

```console
python3 scripts/build_phpd_worker.py --php-config /private/php85/bin/php-config --output /private/new-jail-worker --runtime-library-directory /php/lib
python3 scripts/probe_phpd_isolation.py --daemon target/debug/zubio --supervisor target/debug/zubio-phpd --worker /private/new-jail-worker --php-library /private/php85/lib/libphp.so --output /private/new-isolation.json
```

The probe requires an unprivileged caller, passwordless sudo for its bounded local
service operations and an existing test UID (default65534, override explicitly).
It is opt-in and not part of ordinary tests/CI. The worker's runtime library path
must match its jail: the probe mounts the inspected library at `/php/lib`.
Ordinary installed workers should use their trusted installed PHP prefix instead.

## Same-source PHP-FPM comparison

`scripts/compare_php_backends.py` provisions unprivileged disposable local
frontends and backends. It never contacts Fidelity, installs packages or changes
an existing service. It requires inspected daemon, supervisor, worker, PHP library
and FPM executables; it verifies the selected library is actually mapped in live
PHP workers. Evidence is create-new mode0600, with private failed fixture logs
retained. Successful fixtures stop their process groups before removal.

The shared original synthetic application at
`tests/fixtures/php_backends/index.php` exercises query/form/JSON parsing, binary
multipart uploads, session persistence, independent Set-Cookie fields, redirects,
HEAD/204, header APIs, Authorization and Proxy filtering, PHP exceptions/recovery,
and request INI/environment/cwd/global/constant/header reset. This is an application
corpus, not a Laravel/WordPress/other framework qualification. Header-API tests
also mutate `$_SERVER` to verify the request snapshot is independent.

The comparison first requires equal PHP/Zend versions, extensions, relevant INI
and OPcache settings, and all compared application output. Only FPM's registered
`cgi-fcgi` SAPI module is excluded from the extension equality check; API capability
differences remain visible. A mismatch prevents timing. All configured PHP workers
are exercised concurrently before measurement. Negative controls reject bad
statuses, wrong/truncated bodies, profile changes and altered application output.

Both sides use Unix sockets, one frontend worker, equal PHP worker counts,
100-request recycling, no frontend wait queue/reuse, 1 MiB request/response
ceilings and complete buffering. This compares the actual different architectures,
including the companion supervisor/pipes/admission and existing FastCGI adapter;
it does not isolate framing CPU alone. OPcache is enabled in the inspected PHP
8.5.11 builds, with JIT disabled. FPM's inherited shared cache and the companion's
independent per-process caches remain an architectural difference. PHP code is
bootstrapped per request on both sides; persistent application mode is absent.

The runner alternates backend order across rounds, validates every response,
and reports throughput, p50/p95/p99 and frontend/backend-tree/client CPU. CPU
includes reaped child time at Linux tick resolution. RSS/FDs are sampled before
and after; summed RSS double-counts shared pages and is not a peak/PSS/cgroup
measurement. The benchmark uses same-UID local fixtures, not the isolated service
profile. TLS/H2, real framework/extensions, databases, long-duration growth and
production-target behavior require separate qualification.

```console
python3 scripts/compare_php_backends.py --daemon /private/release/zubio --supervisor /private/release/zubio-phpd --worker /private/php-worker85 --php-library /private/php85/lib/libphp.so --fpm /private/php85-fpm/sapi/fpm/php-fpm --output /private/new-php-comparison.json --requests 1024 --rounds 3 --workers 2 --concurrency 1 2
```

The first comparison exposed an existing FastCGI compatibility bug: emitting
`PATH_INFO=""` makes FPM with `cgi.fix_pathinfo=0` set `PHP_SELF` to an empty
string. The native adapter now omits absent extra-path information, preserving
the fixed `/index.php` PHP_SELF for ordinary and clean front-controller routes.
Real FPM regressions cover Unix/TCP and path-info enabled/disabled/controller
mappings; nonempty PATH_INFO behavior and atomic script checks remain enforced.

### Local results, 9 November 2026

The optimized v5 daemon/companion pair passed the corpus and three benchmark
runs: 100-request recycling, a 1,000-request control, then a repeat at 100.
Each run uses three rounds, 2,048 validated responses per sample and concurrency
1/2, totaling 147,456 timed successful responses across both backends. There
were no rejected, partial or mismatched responses. The following values are
medians of the three samples per cell; the 100-request rows use the final repeat.

| Recycle interval | Script | Concurrency | Companion req/s | FPM req/s | Companion p99 ms | FPM p99 ms |
| --- | --- | --- | --- | --- | --- | --- |
| 100 | Trivial | 1 | 4,689 | 4,659 | 1.072 | 0.354 |
| 100 | Trivial | 2 | 8,190 | 8,481 | 2.652 | 0.504 |
| 100 | Compute | 1 | 3,433 | 3,446 | 3.024 | 0.416 |
| 100 | Compute | 2 | 6,293 | 6,441 | 1.020 | 0.570 |
| 1,000 | Trivial | 1 | 5,986 | 5,070 | 0.219 | 0.284 |
| 1,000 | Trivial | 2 | 11,248 | 9,332 | 0.253 | 0.308 |
| 1,000 | Compute | 1 | 4,049 | 3,821 | 0.320 | 0.342 |
| 1,000 | Compute | 2 | 7,635 | 6,891 | 0.353 | 0.416 |

At the conservative 100-request default, throughput is similar and the companion
has higher tail latency. Raising the interval on both sides reduced the
companion's tails and improved its throughput relative to FPM in this fixture.
The bracketing default runs reproduced the tail penalty. This supports worker
startup/recycling as the next optimization target; it is not a direct trace of
individual spawn latency or proof that FastCGI framing dominates a real app.
The default remains 100. Increasing worker lifetime needs longer memory/state
and extension qualification; these short tests cannot justify changing that
production policy. Timing, host load and process churn still limit comparisons.

Private evidence:
`private/phpd-tools/comparison-v5-optimized-final.json`,
`comparison-v5-recycle1000-final.json`, and `comparison-v5-recycle100-repeat.json`.
The same-source FPM configure/build inputs and logs are retained under
`private/phpd-tools/php85-source-rpm/fpm-compare-v1/`; this is a private build,
not an installed package. The actual artifact/source receipt is
`private/phpd-tools/PROTOTYPE-RECEIPT-v5.json`, with optimized artifacts in
`private/phpd-tools/native-v5-release/`.

Validation also passed 56 FastCGI cases (all seven external FPM cases enabled),
20 default companion cases plus five real PHP cases, six native frontend cases
including real TLS/H2 against the optimized pair, and 38 native framing probes
each with normal and ASan/UBSan workers. The native/companion real-PHP suites
also passed with ASan/UBSan. Strict workspace Clippy, Rust formatting/safety
checks, both runtime dependency graphs and the comparison's negative controls
passed. The v5 optimized pair and new worker also repeated the separate-UID
jailed service probe successfully; all transient services were removed. This is
scoped local evidence, not the full workspace/release/advisory acceptance gate.
No Fidelity binary, PHP package, service or routing was changed.

## Opt-in warm replacement, 9 November 2026

The supervisor now supports `--warm-spare`, with one process shared by the whole
application pool. A bounded channel reserves that position before spawning and
retains it through startup, failure and kill/reap. Module initialization is
acknowledged over worker-pipe ABI 1; warming executes no PHP application request
and does not consume/reset the request-count allowance. The socket protocol,
HTTP frontend and FastCGI adapter are unchanged by this milestone.

At successful planned retirement, the old worker is killed and reaped **before**
the prepared process is taken. Refilling can then begin in the background without
exceeding `workers + 1` managed PHP processes. The original execution slot remains
the admission bound. If no spare is ready, the slot retains its normal cold-start
behavior. Cancellation/failure never consumes a spare to bypass restart backoff,
and no uncertain application request is replayed. Startup failures back off for
250ms; readiness and application execution retain their existing absolute limits.
Service cancellation stops/reaps queued, initializing and active managed workers.
The existing descendant/cgroup and uninterruptible-I/O limitations still apply.

This changes the worker-pipe startup contract. Newly built C workers emit
`ZPW1RDY\0`; the new supervisor requires it, even with warm replacement disabled.
Old worker/supervisor artifacts must not be mixed. The private frontend still
uses ZPH2 with the same validated metadata/commit/response framing.

The same-source optimized benchmark ran cold, warm, then cold again, all at the
unchanged 100-request interval, two execution slots and concurrency 1/2. Each
configuration validated 49,152 timed responses over three rounds, totaling
147,456 with no rejections/partials/mismatches. Values below are medians per
workload/concurrency. FPM values come from the warm comparison run; it still
uses two processes, while the companion has two execution processes plus one
standby. This is a different memory/process budget at equal execution capacity.

| Script | Concurrency | Cold p99 ms, first/repeat | Warm p99 ms | Warm companion req/s | FPM req/s |
| --- | --- | --- | --- | --- | --- |
| Trivial | 1 | 2.800 / 3.169 | 0.591 | 5,771 | 4,875 |
| Trivial | 2 | 2.341 / 1.055 | 0.683 | 10,150 | 8,889 |
| Compute | 1 | 3.075 / 3.124 | 0.732 | 3,929 | 3,587 |
| Compute | 2 | 1.245 / 0.993 | 0.781 | 7,179 | 6,431 |

The extra standby reduced the observed recycle tail and improved throughput.
FPM retained lower p99 in three of four cells. Sampled proportional backend PSS
was approximately 17 MiB cold and 21–22 MiB warm: about 4.3–4.7 MiB extra in this
minimal fixture. FPM's shared-cache backend used about 9.5 MiB proportional PSS.
These before/after samples are not peak/cgroup or production memory guarantees.
The runner retains RSS, optional readable PSS, CPU, process counts and identities;
the application/extension/OPcache and client/host limitations above still apply.

Both modes also passed the isolated service probe with different frontend/PHP
UIDs, rejected unauthorized peers, read-only application, hidden host marker,
denied TCP/UDP, bounded temporary storage and unchanged cgroup limits. The warm
fixture's sampled `memory.peak` was 23,994,368 bytes versus 16,928,768 cold;
these short probes exercise one active application worker plus a standby and a
synthetic child/socket/tmpfs test, not maximum application capacity. Actual
memory/task caps remained 384 MiB/32. Both transient units were removed.

Regression evidence covers initialized PID handoff without executing a warm-up
application request, unchanged request-count limits and execution slots, incomplete
uploads, invalid/EOF/stalled/partial readiness before any application bytes,
startup backoff, cancellation/backoff preservation and reaping during initialization.
Real PHP also verifies repeated replacement state reset and symlink refusal in
both modes. There are 23 default companion cases and six explicitly enabled real
PHP cases, also passed with ASan/UBSan. The six native frontend cases pass against
the optimized pair and ASan worker; the external case now exercises HTTP/1 and
TLS/H2 with warm replacement both disabled and enabled, including stream reset.
All 38 native probes pass with normal and ASan/UBSan workers, now validating the
readiness prefix before request/response framing. Strict workspace Clippy,
formatting, safety and runtime dependency boundaries pass. No dependency changed.

Private artifacts are under `private/phpd-tools/native-v6-release/`, with receipt
`private/phpd-tools/PROTOTYPE-RECEIPT-v6.json`. Benchmark evidence is
`comparison-v6-cold-first.json`, `comparison-v6-warm.json` and
`comparison-v6-cold-repeat.json` under `private/phpd-tools/`; separate service
evidence is `isolation-v6-cold.json` / `isolation-v6-warm.json`.
Production activation still requires actual application/extension, long-duration,
target-host and independent boundary qualification. Fidelity was unchanged.

## Trusted extension loading and the first target profile

The supervisor accepts up to sixteen `--extension /absolute/module.so` arguments
in dependency order. Paths are local deployment configuration, never frontend
metadata. Preflight rejects relative/symlink/nonregular files, group/other-writable
files and files not owned by root or the supervisor identity. The C worker repeats
the owner/mode/regular-file checks using an atomic NO_SYMLINKS/NO_MAGICLINKS open.
It pins each descriptor through PHP module initialization, loading through its
`/proc/self/fd/N` name, then closes those descriptors before acknowledging readiness.
No caller pathname is interpolated into PHP INI. System/current-directory INI and
untrusted PHP_VALUE/PHP_ADMIN_VALUE remain disabled; hardening defaults stay in
place. Operators must verify required modules/drivers on the actual build before
application activation. Metadata admission is not a compatibility test of a DSO.

Fidelity is AlmaLinux 9 with Remi PHP 8.5.12, not the local Mageia 8.5.11 fixture.
The builder now recognizes `lib64/libphp.so` as well as `lib/libphp.so`. Explicit
`--fortify-level 2` supports its GCC 11/libc profile; the default remains level 3.
Stack protection, format checks, warnings-as-errors, RELRO/NOW and worker limits
remain enabled. Its companion was linked for glibc 2.34 with the installed Zig
compiler; this avoids newer optional glibc process symbols in a host-linked build.
The runtime uses stock PHP packages, not a PHP source fork or copied host libc.
The target worker passed 43 framing/lifecycle/extension-admission probes and an
actual PDO/SQLite, mbstring and ctype capability check. Local regression/sanitizer
coverage also includes the added admission cases.

The live canary leaves warm replacement disabled, retains the 100-request limit,
two execution slots and 1 MiB request/response body ceilings. A dedicated PHP UID,
read-only application mount and only its writable data/session/socket mounts stay
separate from frontend TLS/control access. A private SQLite-copy rehearsal
preceded real-data activation. The existing data filesystem has ACLs disabled;
an existing Apache data group is granted only inside the jailed service, with
no global user membership or database permission/ownership changes. The original
setgid directory and SQLite permissions preserve coexistence with FPM aliases.

Session/upload state remains on bounded private tmpfs; restarting the companion
can require users to sign in again. Data is backed up consistently through SQLite,
not by copying a live WAL database file alone. Rollback restores Apache routing
and preserves application writes. The canary has its own tested hourly TLS-copy
and confirmed reload job. The live record distinguishes public HTTP/1.1, native
HTTP/2, automated checks and still-pending authenticated user workflows.

## Development DAV methods and fixed-script PATH_INFO: 9 November 2026

The next development revision adds the explicit WebDAV/CalDAV method set listed
in the protocol section. The Rust frontend/client/supervisor validator and the
C worker must be built from the matching revision; upgrading only the companion
does not update the frontend's method validator. TRACE, CONNECT, unknown verbs,
framing checks, metadata limits and body/resource ceilings are unchanged. The
new artifacts have not replaced either live canary's binaries.

The companion's opt-in `--path-info` flag requires a literal configured public
script prefix, for example:

```console
target/debug/zubio-phpd --socket /private/fixture/php.sock \
  --worker /private/new-php-worker --document-root /private/fixture \
  --script remote.php --script-name /remote.php --path-info --workers 2 --clients 8
```

For `/remote.php/dav/files/example/a%20b?depth=1`, the fixed script still opens
through the retained root directory FD. `SCRIPT_NAME` stays `/remote.php` and
`SCRIPT_FILENAME` stays the configured file. Only the suffix becomes decoded
`PATH_INFO=/dav/files/example/a b`; `PHP_SELF` combines the fixed public name and
that suffix. Query bytes do not enter either field. No `PATH_TRANSLATED` or
request-selected script path is created. Fixed-size buffers remain bounded by
the 8192-byte target ceiling. URI text remains application input and must be
escaped appropriately when an application renders it.

Both the supervisor and native worker validate the opt-in public script name.
The supervisor rejects invalid prefixes/suffixes with 400 before acquiring or
initializing PHP, preserving an existing reusable worker. The worker independently
rejects mismatched script prefixes, malformed percent escapes,
control bytes, backslashes, encoded slashes, dot traversal and repeated path
separators. A bare script request resets PATH_INFO to empty after a preceding
suffix request. Without the flag, existing clean-URL behavior and PHP_SELF remain
unchanged and PATH_INFO is absent. The option is trusted startup configuration,
not a wire flag. It can coexist with up to sixteen descriptor-pinned extensions;
an older worker rejects the new option before readiness.

Qualification includes 25 default companion tests, seven explicitly enabled
real-PHP tests, and 86 native cases on the local PHP 8.5.11 worker, its owned-C
ASan/UBSan build and Fidelity's PHP 8.5.12 worker. The target run additionally
loaded thirteen explicitly selected package modules, checking that PHP actually
loaded each module before executing the fixtures. Native cases cover the
8192-byte boundary, UTF-8 and literal-percent filenames, query/state reset,
wrong-script attempts, invalid flags/names and malformed targets. A real-PHP
supervisor test verifies XML bodies, Depth/Destination headers, early rejection
and preservation of the same PHP process. The native frontend fixture also sends PROPFIND through
HTTP/1 and HTTP/2 to real PHP, alongside its existing upload/session/cancellation
checks with warm replacement disabled and enabled.

An optimized glibc 2.34 companion build also ran with the target PHP 8.5.12
worker in a disposable same-UID fixture on Fidelity. Eight checks passed,
including rejection before worker initialization, fixed-script DAV metadata,
in-memory PDO/SQLite execution, preservation of the existing worker after invalid
paths and clean shutdown. This fixture used no application databases, credentials
or public listeners. Source/artifact hashes and retained failed/successful
qualification receipts are recorded in
`private/phpd-tools/PROTOTYPE-RECEIPT-v8.json`; target staging is
`/home/stig/fidelity-phpd-pathinfo-20261109-v1`.

These are protocol/CGI tests, not a Nextcloud application qualification.
Nextcloud still needs an explicit bounded mapping for its multiple entrypoints,
large request/response spooling or streaming and isolated Redis/APCu/application
testing. The frontend's protected-resource policy also needs qualification for
authenticated DAV user filenames such as `.gitignore` or `backup.sql`; its
current universal URL guard rejects those names. Do not disable hidden-file or
source protection globally to accommodate DAV. Nextcloud's public route remains
on its existing FPM backend.

## Bounded entrypoint pools and private Nextcloud qualification: 9 November 2026

The development companion now accepts repeated `--entrypoint
/status.php=status.php[,slots]` and `--entrypoint-path-info
/remote.php=remote.php[,slots]` options. Each public name maps to a trusted fixed
relative PHP file under the common document root. The longest literal matching
script prefix wins; only PATH_INFO mappings accept suffixes. Missing, directory
and symlink targets fail startup, and the worker repeats atomic no-symlink file
opening on every execution. With a mapping table enabled, unlisted PHP-looking
URLs and encoded script aliases are rejected before acquiring a PHP slot.
The default script retains clean-URL handling. A PHP-looking filename inside an
allowed PATH_INFO suffix remains application data and never selects a script.

Mappings reserve slots **within** the existing `--workers` total, rather than
multiplying that total. At least one slot remains for the default script; there
are at most fifteen mappings and sixteen total execution slots. Each process
stays assigned to one script for its lifetime. A saturated mapping receives 503
even if another mapping has an idle slot. The optional single warm spare serves
only default-script retirement, so physical processes remain bounded by the
total plus one. Repeated requests during restart backoff no longer postpone
recovery by continually resetting the retry deadline.

For example, this reserves one status slot, two DAV slots, one public slot and
one remaining default index slot (additional required socket/worker/root options
are omitted):

```console
zubio-phpd --workers 5 --clients 8 --script index.php \
  --entrypoint /status.php=status.php \
  --entrypoint-path-info /remote.php=remote.php,2 \
  --entrypoint-path-info /public.php=public.php
```

The isolated Fidelity fixture ran the installed Nextcloud 34.0.2 application
code read-only with a fresh SQLite database, disposable administrator and private
data/configuration directories, using PHP 8.5.12 and sixteen explicit package
extensions. Separate mount, network and IPC namespaces excluded production
credentials, production data and database sockets. The serving unit had no
provisioning-password mount. Its private UID-authenticated Unix socket had no
public HTTP listener. The fixture was stopped after qualification.

All 25 application checks passed: installed status, login rendering, unauthorized
DAV denial, authenticated OPTIONS/PROPFIND, collection creation, 128 KiB upload
and verified download, ranges, HEAD, special filenames, COPY, MOVE, listing,
DELETE, deleted-file denial and unlisted-script rejection. An initial DELETE
failure was retained: Nextcloud had completed the deletion but emitted
`Content-Length: 0` on its 204 response, which the strict protocol rejected.
The SAPI now omits a single zero-valued length on 204, rejecting duplicate,
nonzero and malformed values; the private protocol still rejects Content-Length
on 204 and nonempty bodyless responses. Setup also required mounting the trusted
Remi libzip directory read-only so ZIP loaded its matching library inside the
sandbox; no host packages were changed.

Qualification passed 30 enabled companion tests, eight explicitly enabled
real-PHP tests, seven frontend tests including real PHP over H1/H2, and 92 native
worker probes for local PHP 8.5.11, its owned-C ASan/UBSan build, and target PHP
8.5.12 with and without all sixteen fixture extensions. Strict scoped Clippy,
formatting, owned-Rust safety and experimental runtime-boundary checks passed.
Source/artifact identities and retained failures are recorded in
`private/phpd-tools/PROTOTYPE-RECEIPT-v9.json`; target fixture evidence remains
under `/var/lib/zubio-phpd-qualification/nextcloud-20261109-v1`.

These application checks reached the companion directly, **not the native
frontend's protected-filename admission**. Request/response buffering still has
a hard 1 MiB limit. Large transfers, a narrow DAV filename policy, production
MariaDB/Redis locking, background jobs and desktop-client workflows remain
unqualified. Neither live canary binaries nor the public Nextcloud route were
changed. These results do not establish general production readiness.

## File-backed companion transport: 10 November 2026

The development companion now has an explicit **ZPH3** mode for counted,
anonymous-file request/response bodies. This is implemented in the Rust
supervisor and isolated C SAPI, **not yet in the native HTTP frontend adapter**.
The existing frontend and production canaries retain ZPH2 and its 1 MiB limit.
Do not point them at a ZPH3 companion: the versions intentionally reject one
another without negotiation or fallback.

Enable the private mode with additional companion options such as:

```console
zubio-phpd --socket /private/run/php.sock --worker /private/bin/php-worker \
  --document-root /app --script index.php --state-directory /private/php-state \
  --transfer-limit-bytes 67108864 \
  --transfer-spool-directory /private/transfer-spool \
  --transfer-spool-bytes 536870912 --transfer-spool-files 32
```

The spool directory must already exist, be service-owned and private, and permit
`openat2` and `O_TMPFILE`. Startup refuses symlinks, unsupported filesystems and
invalid budgets before binding the socket. No named-file fallback is provided.
The development per-body maximum is configurable above 1 MiB and up to 64 MiB;
this is an initial qualification ceiling, not a claim of unrestricted Nextcloud
file-size support. Aggregate bytes must reserve at least four maximum-sized
files and cannot exceed 2 GiB; file slots are bounded separately. Warm-spare mode
is currently incompatible and rejected before startup. Existing defaults stay
on ZPH2.

Request admission receives the whole counted body and exact commit marker into
an anonymous file before taking a PHP slot. Each chunk uses at most 64 KiB of
transport buffer. Response bytes are buffered to anonymous files and validated
before downstream delivery. Aggregate reservations include both native worker
transport files, as well as Rust spool files. A distinct worker readiness marker
prevents an older binary receiving application bytes. The supervisor retains
native disk reservations until it receives a completion acknowledgement sent
after PHP request shutdown and physical file closure, or kills and reaps a failed
worker. Missing/wrong acknowledgements poison the worker. Slow readers hold
their own file/client reservations while the PHP execution slot is available
again. Storage saturation sheds work without killing a healthy idle worker.

Blocking filesystem jobs own their file, buffer and quota reservations even if
their asynchronous waiter is cancelled. Separate byte, file, blocking-job and
buffer quotas bound transport storage and work; cumulative admission, execution
and delivery deadlines bound their lifetimes. Application-created uploads,
sessions, caches and data still need their own filesystem/cgroup policy. Disk
page cache and tmpfs consumption count toward cgroup memory; these are bounded
transport buffers, not a claim of constant total application memory.

The private Fidelity Nextcloud 34.0.2 / PHP 8.5.12 fixture passed all 25 DAV checks
with a **32 MiB** payload, including digest-verified download, ranges, HEAD,
COPY/MOVE and DELETE. It used the same isolated SQLite account/data fixture,
sixteen explicit package extensions, a separate private disk spool and no public
HTTP listener. No named transport files or idle anonymous transport descriptors
remained after the corpus. The fixture was stopped afterward; live binaries and
public routing were unchanged.

Tests cover oversized/truncated frames, strict lengths and bodyless responses,
wrong protocol versions, storage exhaustion, anonymous-file cleanup, retained
quotas under simulated stalled blocking work, required completion markers,
recovery after worker failure, partial uploads, slow response readers and live
request cancellation. Native probes exercise repeated binary transfers, exact
4 MiB boundaries, generated responses, overflow and invalid startup policy,
including PATH_INFO together with the sixteen-extension ceiling. Owned C runs
also pass ASan/UBSan. The corresponding receipt is
`private/phpd-tools/PROTOTYPE-RECEIPT-v10.json`.

Remaining work starts with connecting this transport to the HTTP frontend using
its shared spool/blocking quotas and HTTP/1 and HTTP/2 admission/cancellation
rules. The frontend protected-DAV-filename policy, larger-file/client workflows,
production MariaDB/Redis locking and background jobs remain unqualified. This
development transport is not enabled in the installed canaries and does not
make the public Nextcloud site ready for cutover.

## Next acceptance gates

Before expansion or a general production release: independent C/protocol/lifecycle review,
broader fuzz/race coverage and frontend metadata/application qualification, production-target and per-application
sandbox/cgroup/storage controls, extension/build/package compatibility,
OPcache sharing/worker memory strategy, graceful retirement and observability.
Extend the synthetic FPM comparison to actual applications and production
PHP/extension/OPcache profiles, including RSS growth, crash recovery and
state-isolation checks. Local microbenchmarks do not establish a production
performance advantage. Persistent framework/worker mode remains separate opt-in work;
ordinary PHP request shutdown is not proof of complete extension/process state
isolation.
