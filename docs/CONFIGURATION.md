# Native configuration and operator commands

The [binary layout](BINARY_LAYOUT.md) separates runtime and operator commands.
`zubio run` serves traffic; `zubioctl` provides check/doctor/status/reload,
`zubio-migrate` handles source configurations and `zubio-verify` runs comparisons.
The daemon's [fixed command grammar](DAEMON_CLI.md) uses standard-library OS
arguments; the operator tools retain clap. Run accepts `--config PATH` or
`--config=PATH`, with the same native startup validation and exit-code behavior.

**Current implementation:** configuration/discovery, HTTP/TLS static serving
and fixed TCP/Unix HTTP proxying with pooling, streaming, SSE and HTTP/1.1
WebSockets. `run`, private
`status`, `reload` and local `doctor` diagnostics are available. Fixed-script FastCGI/PHP-FPM over both
transports is implemented with bounded streaming/spooling. Real application
qualification remains open. Read-only deterministic `verify` is implemented;
initial snapshot-bound conversion of static files, literal redirects, approved PHP
entries and fixed-root HTTP proxies is available for both
source formats, including the literal address/response-header subsets, plus
explicit whole-site Apache fallback. The remaining conversion/application corpus
stays open.
The evolving pre-release schema is version 1; unknown features/keys fail closed.

Build and try the repository example:

```console
cargo build --workspace --bins --locked
cargo run -p zubioctl --locked -- check --config config/zubio.example.toml --schema-only
cargo run -p zubioctl --locked -- check --config /absolute/path/zubio.toml
cargo run -p zubioctl --locked -- check --config /absolute/path/zubio.toml --json
cargo run -p zubioctl --locked -- doctor --config /absolute/path/zubio.toml --json
cargo run -p zubio-migrate --locked -- apache --source /snapshot/httpd/conf/httpd.conf --root /snapshot/httpd --server-root /snapshot/httpd --inspect
cargo run -p zubio-migrate --locked -- nginx --source /snapshot/nginx/nginx.conf --root /snapshot/nginx --inspect --json --report /protected/new-report.json
```

The check, doctor and inspect commands do not bind listeners, connect to upstreams, execute server
commands, load modules, modify source files or activate configurations. Report
writing requires an explicit path and never overwrites an existing file. New
reports are private (0600 before umask). A filesystem/write failure can leave an
incomplete new report; treat a nonzero I/O result as failure and discard it.

Exit codes: 0 valid local checks/native configuration; 1 invalid configuration or incomplete/
blocking compatibility inspection; 2 invalid invocation; 3 operational/read/
write failure. Every migration inspection returns 1 because inspection alone
cannot establish a runnable candidate or deployment equivalence.
JSON includes `deployable: false` and explicit limitations. An emitted report is
not an activation approval. One of `--inspect` or `--dry-run` is required;
unsupported flags fail. Explicit `--dry-run --deployment
PATH --output DIR` compiles the documented proxy subset into a new private staging
directory, without activation. See [CONVERSION.md](CONVERSION.md) for the contract,
source fingerprint, strict policy differences, scope blockers and output gates.

`zubio-verify --baseline URL --candidate URL --cases PATH [--ca-file PATH] [--report PATH] [--disposable]`
actively connects only to the explicit numeric-IP HTTP(S) targets. Its manifest
sets public Host/SNI, expected statuses and deterministic comparisons. It defaults
to read-only requests. Bounded bodies/mutations require both `--disposable` and
the manifest's `disposable = true`, with isolated disposable application data. The full
schema, limits, redaction and exit-code contracts are in
[VERIFICATION.md](VERIFICATION.md). It never changes or activates configuration.

## Native schema

The [example](../config/zubio.example.toml) has two HTTP upstreams, one using a
Unix socket and one using TCP, plus explicit proxy routes. Its `.test` names,
ports and `/run/corex/corex.sock` path are placeholders. Schema-only checking
needs no deployment resources. Ordinary preflight checks Unix endpoint file
types and effective-user write access, private writable runtime access,
static-root access, PHP-script regular-file access and TLS material. Canonical
runtime/TLS paths inside static roots fail preflight, including through configured
root aliases. These are diagnostic snapshots; actual runtime operations still
decide access and enforce confinement. Preflight does not dial upstreams, prove
socket identity, bind a port or validate CA trust. TLS preflight
now rejects expired/not-yet-valid chain certificates. Request-time file
confinement belongs to the runtime, not the check command.

`zubioctl doctor --config PATH [--json]` adds effective UID/GID, certificate expiry warnings
(30 days), configured admission/spool budgets, NOFILE planning headroom, runtime
filesystem capacity and Unix-socket metadata. It uses the same preflight as
`check` and startup. Report version 1 keeps endpoint paths/authorities/key data
out of output, uses configuration indices and always says
`service_health_checked: false`. Warnings do not change a successful exit code;
resolve relevant warnings before release. It creates no files or connections.
The full interpretation, service artifact and renewal workflow are in
[OPERATIONS.md](OPERATIONS.md).

Top-level fields are `schema_version = 1`, `runtime`, `logging`, `listeners`, `limits`, `upstreams`
and `sites`. At least one listener/site is required. Maximums: 32 listeners,
1024 sites/upstreams/routes per site, 100 names per site. Native documents must
be UTF-8 regular files at most 1 MiB; reads remain bounded if a file grows.
Diagnostics include source file, line/column and issue code, without excerpts.
Semantic locations currently identify the affected table; omitted/defaulted
global limit errors can point to the document start.

- `runtime`: required absolute `directory`, which must already exist as a real
  directory owned by the service UID with no group/other permissions and full
  owner access (0700 required); `blocking_tasks` defaults to 16, range 1..128.
  Keep it outside
  every document root. Checking never creates it.
- Listeners: unique `name`, IP `address` with nonzero port, optional `https`
  (false). Duplicate or same-family wildcard-overlapping binds fail. IPv6 listeners explicitly set IPV6_V6ONLY. Use separate IPv4 listeners;
  the same numeric port can serve both families without a dual-stack bind race.
- Upstreams: unique `name`, required `protocol` (`http` or `fastcgi`), `endpoint`,
  optional HTTP `authority` and `pool`. An HTTP authority is required even for a
  Unix endpoint; it is validated independently of the transport and is not a
  socket path. FastCGI forbids an HTTP authority.
- Endpoints: tagged `transport = "tcp"` with IP `address`, **or**
  `transport = "unix"` with absolute `path`. Mixing fields fails. TCP is limited
  to loopback/private IPv4, IPv6 loopback/ULA or equivalent IPv4-mapped addresses,
  with nonzero ports. DNS names/public/link-local destinations are not supported
  in this foundation schema. Unix paths forbid NUL/dot components and exceed no
  more than 107 encoded bytes (Linux pathname socket limit excluding terminator).
  Direct loops to a configured listener (including loopback behind a same-family
  wildcard) and the runtime control socket are rejected. This cannot detect every
  host address alias or a backend that forwards traffic back to Zubio; inventory
  and fallback deployment checks must establish those paths separately.
- Sites: nonempty unique ASCII DNS `names`, `public_origin`, optional `tls`,
  optional `well_known` explicit prefixes under `/.well-known/`, and explicit
  `routes`. The exception does not expose other hidden children. Wildcards/trailing dots/duplicate host ownership fail;
  names normalize to lowercase. No Unicode/IDNA conversion is performed.
- Site `merge_slashes` (default false) collapses repeated separators after target
  safety validation and before routing/decoded file selection. It leaves raw URI
  query/original-target forwarding intact. Converted native sites enable it for
  the qualified source On/default policy; explicit Apache fallback keeps it off.
- `public_origin`: http(s) origin with a hostname owned by this site, optional
  valid nonzero port, no userinfo/query/path beyond `/`. HTTPS requires TLS
  material; every site requires it if any configured listener enables HTTPS.
- Optional `limits = { body_bytes = N }` selects a positive per-site request-body
  cap in bytes, no greater than global `[limits].body_bytes`. Omission inherits
  that global ceiling; unknown site-limit fields are errors. The selected cap
  applies to declared lengths before 100-continue/backend admission and to
  counted H1/H2 uploads for every handler. FPM spool reservation is the smaller
  of this cap and `spool_file_bytes`; global aggregate quotas still apply.
  Site-cap changes reload atomically, while admitted requests retain their
  generation's cap. Global limit changes continue to require restart. These
  caps do not limit ordinary streamed response bodies or add general per-site
  timeout/concurrency overrides.
- `tls`: distinct absolute `certificate` and `key` paths. Preflight parses bounded
  PEM inputs using Rustls/ring and X.509 validity parsing, checks key/certificate agreement and site DNS
  coverage. Private-key files must have no world permissions or group-write
  permission; 0600 and controlled group-readable 0640 are accepted. The bounded
  PEM read uses one allocation, rejects observed file changes and zeroizes the
  temporary buffer on every exit path. This does not promise erasure of all
  provider/process-memory copies. Diagnostics emit no key bytes or parser excerpts.
- Routes: exactly one `exact` or `prefix` plus nested `handler`. Paths must start
  with `/` and contain no controls, percent escapes, query/fragment, backslash or
  dot segments; they are canonical configuration patterns, not raw request URLs.
  Same-type duplicate patterns fail. Runtime precedence remains exact, then
  longest segment-boundary prefix, then explicit `/`; no match returns 404.
- Handler variants: `kind = "proxy"` plus HTTP `upstream`; `static` plus absolute
  `root` and plain nonhidden `index` filenames (default `index.html`; empty disables indexes);
  `fastcgi` plus FPM `upstream`, absolute `.php` `script`, URL `script_name` and
  optional `path_info` (false); `deny`; `redirect` plus `location` and allowed
  status (301/302/303/307/308, default 308). No handler fallback on error is implied.
  `apache_fallback` plus HTTP `upstream` is an explicit whole-site delegate: one
  `/` prefix route, backend authority matching public_origin and all listeners
  matching its scheme. It preserves validated request authority/aliases and the
  original accepted target. Only this handler delegates secret/dotfile/config/
  backup namespace policy to Apache; it opens no application files itself.
  Ordinary target/framing/access/admission checks remain. Backend trust and
  original application security must be independently qualified; see
  [fallback contract](CONVERSION.md#explicit-whole-site-apache-fallback).
  Proxy `request_target` is `normalized` by default, or explicitly `original`
  (accepted raw path) / `canonical` (quote the once-decoded path using RFC path
  characters, uppercase escapes and merged slashes). All modes use normalized
  safety/routing checks first and preserve query bytes. Rendered targets must fit
  the configured target limit. Source conversion selects the qualified form;
  manual changes require backend/path qualification.
  Proxy and Apache fallback WebSockets require `websocket = true` on the route; the default is false.
  A disabled route rejects a WebSocket upgrade before upstream admission.
  Generated ordinary-HTTP proxy mappings explicitly keep upgrades disabled until
  their source policy and application behavior are qualified.
  Static also accepts `mime_types` extension-to-type mappings (max 4096),
  `cache_control` (default `no-cache`) and `utf8_text` (default false; opt in only for roots known to contain UTF-8
  text/JavaScript). File bytes are never transcoded. MIME overrides retain their
  exact configured charset. Extension keys are lowercase; values are at most
  1024 bytes. Index lists are capped at 16. TLS material and runtime directories must
  stay outside static roots, including after canonical resolution.
  Optional `representation` selects `mime_mode` (`guess` default, `last_extension`
  closed map, or `apache_extensions` rightmost recognized suffix), literal
  `default_type` (default application/octet-stream), `directory_redirect_status`
  (301 or default 308), `etag` (default true; native weak metadata validators) and
  `cache_control` (default true, controlling emission of the configured cache
  field). Disabling ETags preserves wildcard/date preconditions and conservative
  If-Range fallback. MIME values/defaults are complete literal types; file bytes
  are never transcoded. Static conversion selects its explicit representation
  profile; see [ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md).
  Redirects prohibit controls/userinfo/network-path targets and require an
  absolute path or http(s) URL, at most 8192 bytes, without literal spaces.
  `append_path = true` requires a plain prefix matcher and an absolute URL with
  explicit path; it appends the unmatched canonical path using lowercase percent
  escapes. Default false preserves a constant target. `query` is `discard`
  (default) or `preserve_if_absent`: append raw request query bytes only when
  the complete target has no literal question mark, including inside a fragment.
  Append suffixes before that query decision, after the complete target literal;
  targets with fixed queries/fragments retain Apache's literal composition.
  Rendered targets must fit request_target_bytes and header_bytes minus 512;
  overflow returns empty 500 without Location. See
  [ADR_REDIRECT_CONVERSION.md](ADR_REDIRECT_CONVERSION.md).

  FastCGI also accepts `authorization` (default false), controlling whether
  Authorization becomes HTTP_AUTHORIZATION. Only the configured `script_name`
  matches; with `path_info = true`, a slash-delimited suffix can become PATH_INFO.
  An unrelated URL never selects another script. The ordinary path/source and
  site/route guards still apply. No extension discovery or script-source fallback.
  Optional `document_root` selects a normal absolute no-follow directory for CGI
  metadata; it defaults to the script parent and does not choose the script.
  `request_buffering` defaults false. True counts/spools even known lengths before
  contacting FPM, using the same finite storage/lifetime/concurrency limits.

Site and route tables can each contain an `access` table with optional `allow`
and default-empty `deny` CIDR arrays (at most 256 entries each). Deny matches
take precedence. Omitted `allow` imposes no additional restriction; an explicitly
empty `allow = []` denies all. Both site and selected route guards must pass,
before 100-continue or handler work. Networks must have zero host bits; mapped
IPv6 CIDRs are rejected. IPv4/IPv6 families remain explicit. Guards use the
normalized socket peer, never Forwarded/X-Forwarded-For/X-Real-IP. A future
trusted-proxy profile must not silently change this identity boundary.

## Response-header policies

Sites and routes also accept ordered `response_headers` arrays. A rule has
`name`, `operation = "set"|"add"|"prepend"|"remove"`, a required literal `value`
except for remove, and optional explicit `statuses` (101 or 200–599, at most 32
unique entries). Omitted statuses select every final response. Site rules run
before the selected route's rules; their combined policy is at most 32 rules
and 8192 name/value bytes with four bytes of field overhead per rule. Names are
at most 64 bytes, values 2048; values forbid controls/edge ASCII spaces. Empty
values are supported. Reserve eight fields/512 bytes inside configured header
budgets for ordinary response metadata. Protocol/framing/negotiation and typed
representation metadata names are reserved. Policy is applied after identity/
route selection to final responses and selected errors; unknown hosts and SNI
disagreement receive no site's policy. Overflow discards an uncommitted response
and body and emits empty 500 with the applicable error policy, without replay.
The exact operations, boundaries and source equivalents are documented in
[ADR_RESPONSE_HEADERS.md](ADR_RESPONSE_HEADERS.md).

## Development resource defaults

All fields are strict; counts/timeouts must be positive except explicitly noted
pool capacities. These are initial development defaults, not production tuning.
Integer storage bounds are u32 except byte budgets explicitly marked u64 below. The
runtime uses fail-fast admission; production memory/load qualification remains
a separate M0/M6 gate.

| `[limits]` field | Default | Unit |
|---|---:|---|
| connections | 1024 | accepted sockets |
| active_requests | 512 | requests across protocols |
| upstream_connections | 256 | active + idle upstream sockets, shared by all pools |
| per_peer_connections | 32 | sockets per observed peer |
| per_peer_requests | 32 | active requests per observed peer |
| handshakes | 32 | concurrent TLS handshakes |
| http2_streams_per_connection | 16 | concurrent HTTP/2 streams |
| header_bytes | 32768 | bytes |
| header_count | 96 | fields |
| request_target_bytes | 8192 | bytes |
| body_bytes | 16777216 | bytes, u64 |
| stream_buffer_bytes | 65536 | bytes |
| buffered_bytes | 67108864 | aggregate bytes, u64 |
| spool_file_bytes | 16777216 | per spooled upload, further capped by body_bytes |
| spool_bytes | 536870912 | aggregate reserved disk bytes, u64 |
| spool_uploads | 32 | concurrent spool files, including explicitly buffered known lengths |
| spool_timeout_seconds | 60 | absolute spool lifetime through collection/replay |
| handshake_timeout_seconds | 10 | seconds |
| header_timeout_seconds | 10 | seconds |
| progress_timeout_seconds | 30 | seconds |
| idle_timeout_seconds | 30 | seconds |
| shutdown_timeout_seconds | 30 | seconds |

Validation requires peer connections ≤ global connections, target bytes ≤ header
bytes ≤ per-stream buffer bytes ≤ global buffered bytes. Peer requests/handshakes/HTTP2 streams must fit their containing count limits.
Header bytes are restricted to 1024..65536, header count to 96, stream buffers to
16384..1048576 and connection/request counts to 100000. The aggregate buffer
budget is a conservative reservation for payload/protocol buffers, not a bound
on total RSS, allocator overhead or every TLS/library allocation.

| `[upstreams.pool]` field | Default | Unit/policy |
|---|---:|---|
| connections | 32 | active plus idle sockets; ≤ front/upstream connection budgets |
| idle_connections | 8 | 0 allowed; ≤ pool connections |
| waiting_requests | 32 | 0 allowed; ≤ global active requests |
| wait_timeout_seconds | 5 | seconds |
| connect_timeout_seconds | 5 | seconds |
| idle_timeout_seconds | 15 | seconds |
| max_age_seconds | 300 | seconds |
| max_requests | 1000 | completed requests per connection |
| reuse | true | false requires zero idle connections |

FastCGI requires `reuse = false` and `idle_connections = 0` for its
single-request-per-connection implementation. Spool files are limited to
1 byte..1 GiB each, with a containing aggregate budget up to 1 TiB and
1..100000 concurrent files. Effective per-file size is min(body_bytes,
spool_file_bytes); full-size disk reservations are conservative admission limits.
HTTP pooling over TCP/Unix is implemented as described below; CoreX and full
M3 acceptance remain pending.

## Read-only discovery model

Both source parsers recognize quoted tokens, comments, nested sections/blocks,
source spans and literal includes. Apache directive names are case-insensitive;
nginx names are case-sensitive. Unknown directive arguments are retained only
inside the in-memory AST and never serialized. Intent categories identify
names/static/proxy/FastCGI/TLS/access/rewrite/headers/context/operations; they do
not establish native equivalence or evaluate source expressions.

`--root` defines the include containment boundary (default: entrypoint parent).
Includes are canonicalized for semantics and read component by component beneath
an opened root descriptor, rejecting substituted symlinks during opens. Static
directory enumeration/glob discovery assumes a controlled snapshot; concurrent
source mutations can make discovery incomplete and must not be used as migration
evidence. Keep the snapshot read-only to unrelated users. Report any observed
file-content change as blocking.

Relative Apache includes need an explicit `--server-root` or a literal global
ServerRoot within the containment root. No compiled-in server root is guessed.
Relative nginx includes use the entrypoint directory as configuration prefix,
including when encountered in another included file. This tool accepts a
supplied snapshot entrypoint; custom original `-p`/`-c` arrangements must be
represented correctly in the snapshot and separately reviewed.

For snapshots preserving the original absolute namespace, use `--snapshot-root`
instead of `--root`. Absolute source includes and Apache ServerRoot are then
mapped below that physical snapshot, with no host-filesystem fallback. `--source`
remains physical and `--server-root` logical; the two root flags conflict.
See [MIGRATION.md](MIGRATION.md) for working commands and report version 2.

Globs match individual path components in sorted order. Recursive `**`, dot
components, unresolved variables, macro/conditional evaluation and includes in
unknown contexts are blocking. Include cycles use canonical identity. Missing
mandatory includes block; Apache IncludeOptional and nginx unmatched glob
includes may match nothing. Missing literal nginx includes still block. An
unreadable directory/file is not an optional success.

| Budget | Fixed initial value |
|---|---:|
| bytes per source file | 1 MiB |
| total bytes, including repeated includes | 8 MiB |
| file reads, including repeats | 512 |
| include depth | 16 |
| effective context depth | 32 |
| tokens per source file | 20000 |
| bytes per token | 8192 |
| reported directives | 10000 |
| enumerated directory entries, aggregate | 4096 |
| diagnostic entries | 128 |

Each discovered directive/section has an occurrence ID, owning block `parent`,
`block` flag, location, include chain, context,
intent, disposition, issue code and reason. File records carry SHA-256 and byte
length. Supported include discovery does not imply the included behavior is
supported. Recognized behavior requires review; unknown/conditional/variable
behavior blocks. Effective inheritance, site normalization, `.htaccess` walking,
module inventories, conversion and equivalence verification remain later gates.
All reports state these limitations and forbid native deployment.
Version 2 file metadata separates logical path, optional physical snapshot path
and canonical physical identity. Logical include order and sibling scope IDs
survive aliases/repeated includes. Captured argument values are excluded from
both JSON and Debug output. Apache section annotations get an explicit review
finding; they are not silently converted into general inline-comment support.

## Initial runtime

See [ADR_HTTP_PROTOCOLS.md](ADR_HTTP_PROTOCOLS.md) for the maintained codecs.
The example uses placeholder endpoints that must be replaced with actual local
resources. Prepare the private runtime directory as the service user, then:

```console
zubioctl check --config /absolute/path/zubio.toml
zubio run --config /absolute/path/zubio.toml
zubioctl status --config /absolute/path/zubio.toml
zubioctl reload --config /absolute/path/zubio.toml
```

`run` binds all listeners before accepting work. Static GET/HEAD uses anchored
directory descriptors and no-follow component opens; symlinks, special files,
script source and protected paths are denied. It streams files with fixed-size
buffers, weak metadata ETags, conditional requests and single byte ranges.
Malformed/multiple ranges return the full representation; unsatisfiable valid
ranges return 416. HEAD ignores Range. Metadata ETags are weak, and filesystem
dates have no same-second mutation history: If-Range with either receives a full
200. Timestamp age alone is not strong origin evidence; see
[RFC 9110 §8.8.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.2.2). Directory redirects use the configured
public origin and preserve query bytes. There is no directory listing.

Private status reports the earliest chain expiry timestamp and whether it is
within 30 days; readiness becomes false after that expiry. This does not renew a
certificate or clear the required renewal/reload rehearsal.

TLS accepts explicit SNI only, with TLS 1.2/1.3 and ALPN h2/http1.1. Each request
checks authority ownership; cross-site requests return 421, while aliases within
the handshake-selected site work. Reload retires existing persistent connections
and sends HTTP/2 GOAWAY, permitting active work to finish within the shutdown
deadline. It does not reuse an old TLS identity for newly assigned site names.

The runtime directory contains `control.sock` mode 0600. No public status endpoint
is registered. The server never removes a pre-existing control path, even if it
appears stale; an operator must investigate it before removal. Cleanup removes
only the inode created by this process. The control channel and SIGHUP prepare
all candidate roots/keys/routes before publishing a generation. A failed
candidate leaves the current generation active. Listener, resource-limit and
runtime changes require restart. At most four retained generations are allowed;
retired connections have a finite drain deadline. SIGTERM/SIGINT stop accepting
work and drain until that deadline. Restart is not zero downtime.

Frontend and private-control accept loops distinguish pending connection errors
from resource exhaustion and invalid listener state. Recoverable errors use an
asynchronous exponential delay: 10 ms initially for network/interruption errors,
50 ms for descriptor/buffer/memory pressure, capped at one second until a
successful accept resets it. Waiting stays inside the main cancellation/select
loop; it does not block existing connection tasks or shutdown signals. Normal
successful accepts add no timer delay. Invalid descriptors/listener state or
unknown nonrecoverable failures stop the service with a metadata-only event.

Private status adds `accept_errors` and `accept_resource_errors` for frontends,
`control_accept_errors` for the control listener, and `listeners_under_pressure`
for frontend listeners with a resource failure since their last successful
accept. Readiness is false while that count is nonzero and clears only after
successful acceptance (or listener teardown). The control listener has its own
bounded backoff. Under complete descriptor exhaustion the control socket may
also be temporarily unavailable; it does not have a reserved emergency FD.
SIGTERM/SIGINT remain the shutdown path under that condition. A successful
network accept clears pressure before ordinary request admission, not after a
backend/application health check.

Events report the listener identifier, failure class and numeric errno, with
one initial error/escalation event and a recovery count for each failure streak.
Repeated errors in the same streak increment counters without logging every
attempt. These accept retries do not replay HTTP or backend requests. Existing
connection/request/memory limits and deployment OS-budget qualification remain
separate. See [listener integration evidence](ADR_HTTP_PROTOCOLS.md#listener-error-recovery).

JSON logs use a lossy bounded 512-line queue so slow log consumers do not block
HTTP tasks. Status reports dropped-log counts, admitted requests, shared rejection counts,
active handshakes/blocking tasks, upstream socket reservations and reserved
buffer bytes. Up to 128 current-generation pools report numeric site/route IDs,
connections/idle/waiting counts, connects/reuses and completed response counts;
`pools_total` exposes truncation without disclosing endpoints. Rejected HTTP heads
produce bounded events with an ID/status/protocol and no raw field values. Request logs include numeric
request/generation/site IDs, status, elapsed time, completion and body bytes
submitted to the protocol; that byte count is not proof of client receipt. Raw
URLs, queries, headers, bodies, TLS keys and upstream debug logs are omitted.

Optional native access-log control:

```toml
[logging]
access = true
```

`access` defaults to true and accepts only a boolean. False suppresses `request`
and `request_rejected` events while preserving counters and structured diagnostic/
lifecycle events. Output remains bounded JSON on stderr, suitable for journald;
there are no configurable field templates or extra log sinks. An admitted request
retains the policy of its configuration generation until completion, including
streams that span a reload. Rejections before admission use the current policy.
Logging changes can reload atomically; an invalid logging table leaves the active
configuration and its logging policy unchanged.

This is an implementation checkpoint, not production qualification. HTTP/2
broader control-frame/reset floods, active-stream reload/cancellation tests,
continued resource qualification, fuzzing and live certificate-renewal
rehearsals still require evidence. Proxy/FPM workloads and real CoreX parity are
mandatory later milestones, not optional extensions.

## HTTP proxy checkpoint

HTTP/1.1 upstreams use one reviewed Hyper client over typed private TCP or Unix
stream transports. The frontend supports HTTP/1.1 and TLS HTTP/2.

An ordinary proxy handler's `authority_policy` defaults to `configured`: backend
Host comes from `upstreams.authority`, while trusted forwarding authority comes
from the site's `public_origin`. With `validated_request`, both use the incoming
authority after hostname ownership, Host/HTTP2 agreement and public-port checks.
This preserves an owned alias's spelling and explicit permitted port. An absent
port means the public origin scheme's default; the effective request port must
equal the declared public origin's port. Forwarded scheme and client IP still come from
the connection. Client forwarding/identity fields are discarded and rebuilt.
Unknown policy values fail configuration validation.

Both policies keep the configured TCP/Unix endpoint, route-specific pool and
native secret/dotfile guards. Host preservation cannot choose another endpoint
or delegate namespace policy. WebSocket requests use the same authority policy.
Explicit Apache fallback retains its separate whole-site contract.

The default upstream target is the validated route path (dot segments resolved
and unreserved escapes normalized), plus the original query bytes. Encoded
separators/backslashes are rejected at ingress; repeated slashes remain intact.
This canonical path policy is deliberate. Signed/raw-path-dependent applications
need explicit equivalence evidence; no raw-path compatibility profile is inferred.

Each generation/site/route owns a separate pool, even when endpoint/authority
match. Capacity includes active and idle sockets, with a separate shared
`upstream_connections` budget. Waiting slots and wait/connect/progress deadlines
are finite. Idle/age/request-count limits expire connections; failed/incomplete
exchanges do not return to the idle pool. Reservations are attached to the
physical IO, so closure releases them despite retained idle bookkeeping entries.
Disabling reuse or exhausting max_requests forces a new connection. No automatic
request replay occurs after the single send attempt, including idempotent methods.
A stale/restarted backend can fail an in-flight request; recovery is not a promise
of uninterrupted traffic or a reason to retry it.

Private pool status includes `connect_attempts`, successful `connects`, and
numeric `connect_failures` categories: `not_found`, `permission_denied`, `refused`,
`backlog` (Linux EAGAIN), `resource`, `timeout`, `invalid_path` and `other`.
Counters reflect observed kernel errors, not endpoint identity: Linux can report
ECONNREFUSED for both stale Unix sockets and regular-file replacements. The
preflight file-type check remains separate. No endpoint paths, raw OS errors or
request values appear in these counters. Failed attempts release reservations;
a saturated Unix listen queue returns 502 without retry/spin. Deadline expiry
returns 504. Subsequent requests can recover after a backend rebind.

The private `queue` object records `waits`, `completed`, `timed_out`, `cancelled`
and `rejected` acquisitions, plus `total_wait_ns` and `max_wait_ns`. Only requests
that enter a waiting slot contribute duration; immediate idle/capacity hits and
rejected admission do not. Completion ends the wait before connection setup, so
these durations exclude dialing and response latency. Dropping a pending
acquisition records cancellation. Total duration saturates at the u64 limit.
Counters are per pool/generation and snapshots are approximate during concurrent
updates; settled outcomes account for settled waits. The maximum is a lifetime
maximum, not a value to subtract across two snapshots.

HTTP/1 observes fatal read errors while awaiting upstream work, including an
upgrade handshake. Read-ahead preserves pipelined bytes up to the configured
header-byte budget. A clean write-half close still permits its response. Once
read-ahead fills, reset observation pauses and existing queue/progress deadlines
bound the pending work; this is deliberately finite buffering, not unlimited
speculative request ingestion.

Framing is inspected before headers are removed. CL+TE, duplicate lengths,
unsupported codings and malformed backend fields return 502 before frontend
commitment. Pool/global-capacity exhaustion returns 503; configured backend
connect/read timeouts return 504. Backend informational responses are bounded to
eight and cannot carry framing overrides. Trailers are discarded and the Trailer
declaration is removed; applications requiring trailer semantics are not qualified.
204 cannot carry framing fields; 205 must have an empty validated body. Errors
after frontend commitment close/reset the stream without appending error HTML.

Both directions remove Connection-nominated fields and standard hop-by-hop
headers. Request forwarding/identity fields are stripped, then Forwarded and
X-Forwarded-For/Proto/Host are constructed from the observed peer, actual TLS
state and configured public origin. Upstream Host is fixed. Backend Authorization/
Cookie and repeated Set-Cookie fields otherwise retain their end-to-end semantics.
Split request Cookie fields join in order with `; ` before HTTP/1 forwarding, as
required by [RFC 9113 §8.2.3](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.3).
Response Set-Cookie fields remain separate.
Incoming metadata never determines peer admission or source guards. Unknown
backend-specific identity requirements still need inventory/profile review.

Request and response bodies stream through bounded buffers with backpressure.
The response can arrive while an upload is in progress; an early rejection closes
an incomplete frontend HTTP/1 exchange and prevents unsafe upstream reuse. SSE
first-chunk delivery is tested before the fixture backend is allowed to complete.
HTTP2 uses the same proxy/stream/pool policy. Unknown-size uploads become chunked
HTTP/1.1 upstream requests, not whole-body memory collection.

Ordinary HTTP/1.1 WebSocket upgrades use the same TCP/Unix pools and admission
budgets. Zubio validates GET, HTTP/1.1, Connection/Upgrade, version 13, a canonical
Base64 key decoding to 16 bytes, the backend nonce acceptance and any selected
subprotocol (at most 16 offers). Request bodies and Expect are rejected. Extension
offers are stripped; backend-negotiated extensions are rejected. Compression is
not negotiated. Backend HTTP authentication failures retain their normal status
and end-to-end headers. HTTP/2 extended CONNECT and arbitrary upgrades are excluded.

After a validated 101, bytes stream in both directions with finite buffers and
backpressure, including bytes prefetched with either handshake. The tunnel never
returns to HTTP parsing. Physical upstream reservations and the frontend request
lease last until closure. Meaningful-I/O idle timeout, an independent blocked-write
deadline in each direction, generation retirement and shutdown bound its lifetime.
Opposite-direction keepalives cannot extend a blocked writer's deadline. Zubio
relays frames opaquely; the application remains responsible for frame semantics.

Local tests cover restart/rebind over both transports, closed-idle eviction,
missing/stale/replaced/denied Unix endpoints, saturated listen queues, stalled
headers/bodies, and actual accepted-connection isolation across routes, sites
and generations. These are not CoreX/Nextcloud qualification. Actual CoreX
persistence/restart/benchmarks, remaining fault/cancellation breadth and Nextcloud
disposable-data workflows remain required M3 work.

## PHP-FPM adapter

The [FPM example](../config/zubio-fpm.example.toml) is a complete development
configuration with explicit placeholder paths/names and a Unix endpoint. Replace
the entire endpoint table for private TCP; never mix its fields. Inspect it with
`zubioctl check --config config/zubio-fpm.example.toml --schema-only`; use ordinary
preflight after replacing all deployment placeholders.

Fixed mappings open only a named regular `.php` file below a prepared directory
whose components reject symlinks. Recheck availability/type before forwarding;
missing/replaced scripts fail without any static fallback. FPM executes the fixed
SCRIPT_FILENAME pathname independently, so deployment must give both processes
the intended namespace and protect script/ancestor paths from untrusted writes.
The local descriptor check is not a claim that FPM executes that same descriptor
across an external pathname replacement.

Each exchange uses one fresh TCP/Unix connection, ID 1, responder role, no
multiplexing/reuse/retry, with the shared pool/global socket, waiter, buffer and
connect limits. Duplex request/output handling prevents write-before-read
deadlocks. Meaningful physical I/O keeps the first-header wait alive while input
is being sent; an absolute header deadline starts after input finishes. After
headers, response reads must progress independently of upload traffic.

Known-length input streams with exact byte counting by default. With handler
`request_buffering = true`, it uses the same spool before contacting FPM.
Unknown-length HTTP1/H2
input is collected first into an anonymous 0600 O_TMPFILE beneath a pinned private
runtime-directory descriptor; only then is its measured CONTENT_LENGTH sent.
The filesystem must support O_TMPFILE: `run` probes it when preparing an FPM
generation; read-only `check` does not create probe files. Collection and replay
have an absolute spool lifetime. Full per-file disk and concurrency reservations
precede collection. Each blocking filesystem job owns its file/data and blocking/
buffer reservations until it actually finishes, including after waiter
cancellation. Anonymous files leave no named upload files after process death;
no startup scan deletes unrelated runtime files. Per-file size/aggregate admission
limits return 413/503, lifetime expiry 408, and storage I/O failure 507. Private
status exposes spool_reserved_bytes and spool_uploads_active.

CGI parameters use the fixed script, explicit SCRIPT_NAME/PATH_INFO, canonical
request path plus original query, actual method/protocol/TLS, configured public
host/port and observed REMOTE_ADDR. DOCUMENT_ROOT uses the explicit handler value
or script parent;
DOCUMENT_URI is the normalized route path, and REMOTE_PORT/SERVER_ADDR come from
the accepted frontend socket for both protocols. Client headers cannot supply
these fields. Header identity sanitization is shared with
HTTP proxying. HTTP_PROXY is never emitted. Distinct header names collapsing into
the same uppercase/underscore environment name fail before 100-continue; repeated
Cookie fields join with `; `, other eligible repeats with `, `. Ambiguous singular
Content-Type/forwarded Authorization/Host fail. Authorization requires the explicit
handler option. Parameters are unique, NUL-free and bounded to 128 pairs/64 KiB.

Identity/hop-header stripping also covers underscore aliases before rebuilding
trusted metadata, including for an HTTP upstream that later invokes CGI. For
example X_Authenticated_User and Transfer_Encoding cannot reappear as trusted
CGI variables after a downstream dash-to-underscore conversion.

CGI headers can span records and use the maintained strict header parser. Reject
invalid/duplicate Status, informational status, framing ambiguity, Transfer-Encoding,
oversized headers and malformed fields. Location without Status becomes a browser
302 redirect; CGI internal redirects are not emulated. Preserve repeated cookies
and normal application headers after removing hop-by-hop fields. Ordinary response
Content-Length is checked against output but removed from the HTTP head so final
framing cannot hide an unvalidated terminal record. HEAD/304 may retain valid
length metadata; HEAD output can be discarded within a bounded drain, while
204/205/304 output is rejected. Bodyless responses require terminal validation
before publication. An empty stdout record alone never completes an exchange;
require a complete matching END_REQUEST with successful application/protocol
status. Errors after publication close/reset the stream without a final success
chunk or appended error response. Stderr is cumulatively capped at 64 KiB,
discarded, and logged once as request ID plus byte count; no diagnostic text.

Independent TCP/Unix fixtures cover these contracts. An explicit unprivileged
real-FPM test additionally covers forms, multipart uploads, sessions/cookies,
PATH_INFO, authorization, redirects, HEAD, missing scripts, source denial and a
stopped backend. See [the decision/evidence](ADR_FASTCGI.md) for its invocation
and version. It is excluded from the default test command until a reviewed FPM
binary/session support is supplied. This validates the adapter against an isolated
fixture, not the custom PHP site's deployed version, mappings or required uploads.
