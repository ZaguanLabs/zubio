# Native configuration

This describes the checked source snapshot. Probe the actual target parser with
`check --schema-only` before relying on a field. Version 1 is an evolving
pre-release schema, not a cross-revision compatibility guarantee. Config files
are UTF-8 regular files at most 1 MiB; unknown fields fail closed.

## Starting points

Optional site `default_charset "UTF-8"` supplies metadata for ordinary
text/plain or text/html responses lacking charset=, across static, PHP and HTTP
handlers. Labels use the same bounded ASCII grammar as proxy defaults. It never
transcodes bytes or replaces a supplied charset; handler defaults take precedence.
It skips informational/204/304 metadata and rejects ambiguous Content-Type fields
before commitment. Omission keeps it disabled. See `docs/ADR_SITE_CHARSET.md`.

Frontend TLS resumption uses one global `tls_sessions { ... }` block inside `limits` across
workers/cohorts/generations: defaults `entries 256`, `bytes 1048576`,
`lifetime_seconds 300`. Limits are 0..4096 entries, at most 64 MiB charged storage
(at least 2048 bytes when enabled), and 1..86400 seconds. Zero entries disables
resumption. These limits require restart. Server deadlines override rustls's
advertised ticket lifetime; expired tickets cause full handshakes. Successful
reloads invalidate sessions for new connections. Stateless tickets, early data
and half-RTT application data remain disabled. Native keys must be unencrypted;
there is no passphrase program/prompt. See `docs/ADR_TLS_LIFECYCLE.md`.

Per-site `tls { ... }` accepts `http_protocols http1` to restrict TLS ALPN
to HTTP/1.1. Default `http2_http1` prefers HTTP/2 then HTTP/1.1. Clients
without ALPN use HTTP/1; incompatible nonempty offers fail. SNI selects the
policy before negotiation. Changes can reload and invalidate cached sessions.
Plaintext remains HTTP/1 only. Apache conversion requires the separate top-level
`http_protocol_policy='zubio_http_protocols_v1'` deployment choice, qualified
inheritance/ordering and observed module evidence for HTTP/2.
See `docs/ADR_TLS_HTTP_PROTOCOLS.md`.

Nested `crypto { ... }` inside `tls { ... }` optionally sets `versions tls12_tls13` (default), `tls12`
or `tls13`, an ordered `cipher_suites <suite>...` directive, and
`prefer_server_ciphers false` (default). Explicit lists contain at most nine
unique native AEAD suite names, cover every enabled version and exclude disabled
versions. Bare/omitted `cipher_suites` uses provider defaults. TLS 1.0/1.1 and legacy cipher
algorithms remain unavailable. SNI selects the complete policy before negotiation;
different policies have separate session namespaces under the shared quotas.
Read `docs/ADR_TLS_CRYPTO_POLICY.md` for names and qualification boundaries.

These complete templates are packaged with the skill and can be copied to a
new staging file. Names, ports, certificate paths and application resources are
illustrative; schema success is not resource preflight or activation permission.

| Workload | Template |
| --- | --- |
| Private HTTP static site | [static-http.conf](../assets/static-http.conf) |
| HTTPS HTTP/Next.js-style proxy with explicit WebSockets | [proxy-https.conf](../assets/proxy-https.conf) |
| PHP/Laravel-style fixed front controller plus static assets | [php-fpm.conf](../assets/php-fpm.conf) |
| Explicit static Markdown, generated policy and canary | [agent-static.conf](../assets/agent-static.conf) |

Do not concatenate complete templates. Add `upstream`, `listener`, and `site`
blocks in the intended `.conf` scope. Replace the complete endpoint/handler when
changing its kind: a `proxy` must not retain `static` fields, nor a `unix`
endpoint retain `tcp`. Blocks are strictly lexically scoped by `{ ... }` and
unknown or misplaced directives fail strict validation.

## Native `.conf` syntax and schema

Native configuration uses Zubio's strict, typed brace-block `.conf` syntax
(`zubio.conf`, parsed by `src/config/syntax.rs` and `src/config/parser.rs`, with
no TOML dependency in `zubio` or `zubioctl`):

- Directives are newline-separated statements: `keyword [arg...] [{ ... }]` (no `=` or `;`).
- `#` starts a line comment outside double-quoted strings.
- Bare tokens cover identifiers, numbers, booleans (`true`/`false`), paths without spaces, IPv4/IPv6 socket addresses (`[::1]:8080`), CIDRs, and simple values. Double-quote strings (`"..."`) when values contain spaces, escapes (`\"`, `\\`, `\n`, `\r`, `\t`, `\uXXXX`, `\u{...}`), or reserved punctuation (`# { } " ' ; , =`).
- Single-line blocks are allowed (e.g. `route / { deny }`).
- Unknown directives, duplicate single-valued directives, wrong argument counts, or misplaced blocks fail closed with `E_SYNTAX` (located by line/column).

Top level: `schema 1`, required `runtime { ... }`, at least one `listener`
and `site` block; optional `logging { ... }`, `limits { ... }`, `mime_table`,
`upstream`, `balancer`.

| Directive / block | Essential syntax and semantics |
| --- | --- |
| `schema 1` | Required schema version 1 |
| `runtime { ... }` | Required absolute private `directory`; optional `spool_directory`, `blocking_tasks`, `frontend_workers`, `worker_queue_capacity` |
| `logging { ... }` | Optional `access true\|false` (default `true`, stderr JSON), `access_log "<path>" [{ format vcombined\|combined\|common; include_query true\|false }]`, `error_log "<path>"` |
| `listener <name> <addr> [https]` | Unique name, numeric IP:port, optional trailing `https` flag |
| `limits { ... }` | Optional global admission/buffer/spool/timer bounds plus nested `tls_sessions`, `tarpit`, `upload` blocks |
| `per_peer_requests_per_second` in global limits | Defaults to `0` (disabled, `0..=1000000`). Enforces a lock-free two-bucket sliding-window request rate cap per transport peer (surviving `Connection: close` reconnects under a bounded table), returning `429 Too Many Requests` and incrementing `admission_rejections.per_peer_request_rate`. Requires restart |
| `http2_min_streams_per_connection`, `http2_max_glitches`, `http2_max_total_streams` in global limits | `http2_min_streams_per_connection` defaults to `0` (disabled, `0..=http2_streams_per_connection`); above 75% global request or buffer usage, newly handshaked H2 connections quadratically scale down advertised `SETTINGS_MAX_CONCURRENT_STREAMS` toward this floor. `http2_max_glitches` defaults to `32` (`0..=10000`, `0` disables); sends graceful `GOAWAY` at 75% and `ENHANCE_YOUR_CALM` at 100% on frame-abuse floods. `http2_max_total_streams` defaults to `0` (unlimited, `0..=1000000`) for periodic graceful H2 connection rotation. Requires restart |
| `http2_upload_window_bytes`, `http2_upload_budget_bytes` in global limits | Both default to zero. Optional receive growth after streaming progress charges the extra bytes once per connection against both the shared upload allowance and buffered_bytes until close. Requires restart |
| `idle_pool_pressure true` in global limits | Disabled by default. Retires idle HTTP upstreams below 10% free sockets or buffer bytes, aiming for 20% free. Allow for extra connection setup and occasional rejections before recovery |
| `limits { active_requests N }` inside a site | Optional positive cap shared across aliases, workers and reloads. Changing the cap or moving or renaming a capped site requires restart. A full site returns 503 |
| `asset_manifest "/private/v32/manifest.json"` inside a static handler | Optional offline gzip and Brotli variants. Build with `scripts/build_asset_manifest.py` on the deployment filesystem. Keep each release read-only, outside other releases, with the private pack outside every web root. Check before activation and retain the prior release through drain |
| `mime_table <name> { <ext> <type> ... }` | Optional shared proxy missing-type fallback table |
| `upstream <name> <http\|fastcgi> { ... }` | Unique name, protocol, `tcp <addr>` or `unix "<path>"`, optional `pool { ... }`, TCP `tls { ... }`, or `tunnel wireguard "<iface>"`; HTTP requires `authority` |
| `balancer <name> { ... }` | Optional weighted HTTP member group (`member <upstream> [weight <u16>]`, `failure_statuses`, `retry_seconds`, `health`) |
| `site <name>... { ... }` | Unique ASCII DNS names, required `origin "<url>"`, optional `listeners`, `limits`, `tls`, `access`, `url_access`, `header`, `basic_auth`, `read_only`, `local_error`, `client_ip`, `agent_policy`, `access_log`, `access_log_query`, `error_log`, and routes |
| `route [literal] <prefix> { ... }` / `exact <path> { ... }` | Exactly one handler (`static`, `proxy`, `apache_fallback`, `fastcgi`, `redirect`, `deny`, `server_status`, `balancer_manager`, `tarpit`), optional `hosts`, `access`, `upload`, `header`, `access_log_query` |

Keep `runtime.directory` short: its full `control.sock` pathname must fit the
platform's Unix-socket byte limit (107 pathname bytes on Linux). Schema validation
rejects an overlong name before startup, including names whose UTF-8 byte length
exceeds their character count. Checking never creates the directory; provision
its service ownership and 0700 mode separately.

Sites may explicitly include `*.example.test` names, with a suffix of at least
two labels and at most 128 wildcard names across the configuration. Literal and
suffix matches choose the earliest configured site on the accepting listener.
Stars may span labels, require a nonempty prefix and exclude the suffix apex.
There is no default-host routing or automatic IDNA conversion. TLS preflight
requires the exact wildcard SAN; a representative-only certificate fails.
Standard TLS certificates cover one label even when routing matches several.
Optional site `listeners local-http` restricts request and TLS SNI ownership
to 1..32 distinct configured listener names (space-separated). Omission means all listeners; an
explicit empty `listeners` directive is invalid. DNS names may repeat across sites only when
their selected listener sets are disjoint. Bind an HTTP redirect site and HTTPS
application site separately when they share a hostname; overlapping ownership
is rejected. TLS SNI cannot select an unbound site's key on another listener.
`origin` is an HTTP(S) origin whose hostname belongs to the site; optional
nonzero port, no credentials/query/fragment or application path. It supplies
canonical metadata, not listener creation. Every site selected by an HTTPS
listener needs TLS material. IPv6 listeners are V6ONLY; use an explicit IPv4 listener too
where required. Overlapping binds and direct configured upstream loops fail.

Optional route `hosts alias.example` limits a route to at most 64 unique
literal names explicitly listed on that site. Wildcards, ports, trailing dots,
unowned names and duplicate names are rejected. Matching uses the normalized
request name after listener/site/SNI ownership checks; forwarded headers cannot
select a route. Matching host-filtered routes take precedence over unrestricted
routes, including a more specific unrestricted path. Within either class,
exact routes precede the longest segment-boundary prefix, then `/`. Duplicate
paths require disjoint host filters; one unrestricted fallback is allowed.
A selected route never falls through because its access policy or handler fails.
Whole-site Apache fallback cannot have a host filter.

Prefix
`/assets` matches `/assets` and `/assets/a.css`, not `/assets-other`. Matchers
are canonical paths, without percent escapes, queries, backslashes or dot
segments. No ordinary match gives 404. Generated policy endpoints have the
explicit opt-in exception described below.

`merge_slashes` defaults false. Native request-target validation occurs before
merging/forwarding. The route selected by the routing spelling must agree with
the once-decoded filesystem spelling; disagreement is 403. Automatic index
selection must use the directory request's same route. A trailing slash requires
a real directory. These rules are deliberate guards, not rewrite bugs.

Site and route `access { allow <cidr>...; deny <cidr>... }` blocks have optional
`allow` and default-empty `deny` directives listing canonical CIDRs. Deny wins;
omitted `allow` permits other peers, while a bare `allow` with zero arguments
denies everyone. The observed socket peer is used unless site `client_ip`
explicitly validates a trusted proxy's identity header. Untrusted forwarding
headers never change access identity. An inaccessible selected route does not fall
through to a broader route. IPv4-mapped IPv6 CIDR rules are unsupported; use the
canonical family. Native hidden/config/backup/script-source guards remain active
except for the narrowly synthetic or explicit Apache-delegation cases.

Site `url_access /internal local` adds a guard before route
selection and all handlers on H1/H2. Default is none. Local means the effective
client is in IPv4 127/8, is IPv6 ::1, or equals the accepted socket's actual local
IP (IPv4-mapped IPv6 normalized; IPv6 self-address scope IDs must agree). The
existing explicit trusted `client_ip` policy
applies; Host, DNS and untrusted headers do not establish locality. Segment
prefixes distinguish `/internal`, its children and `/internal-other`; a trailing
slash excludes the bare prefix. Routing/decoded guard disagreement returns 403.
Use at most 32 distinct canonical unreserved ASCII path selectors per site, 4096 overall,
1024 bytes each, without repeated slashes/dot segments. All matching guards and
existing access/auth rules must pass. Reload is transactional. This native feature
does not make Apache Location/Require conversion supported automatically.

`url_access <prefix> all_denied [{ match_kind ...; case_insensitive true }]` denies
matching local and remote clients. Denials support `match_kind prefix` (default
segment boundary), `exact` (whole path), `literal` (byte prefix), or
`hidden_segments` (any dot-prefixed segment, prefix must be `/`). Optional ASCII
`case_insensitive true` is allowed on denials except hidden segments.
Local rules retain their case-sensitive default matcher. Identical rules are invalid;
different selectors may share a prefix. Denials apply to selected indexes/scripts too.

## Handlers

### Static

Inside `representation { ... }`, `deny_cgi_sources true` prevents static disclosure of
regular files with `cgi` in any case-insensitive dot extension, including indexes
and Markdown alternates. It defaults true and executes no CGI. Explicit `false`
is reserved for intentional public source downloads. Preserve it when
preserving disabled source CGI handlers; `.cgi.txt` must be denied too. Ordinary
files below a directory named `public.cgi` remain eligible. Explicit PHP static
fallbacks support the same guard; PHP source protection is always enforced.

Syntax: `static "<root>" [{ ... }]` with absolute root path and optional block
directives: `strip_prefix true|false`, `index <file>...` (default `index.html`;
bare `index` with no arguments disables indexes), `mime_types { "<ext>" "<type>" ... }`,
`cache_control "<value>"` (default `"no-cache"`), `utf8_text true|false` (default
`false`), and `representation { ... }`.

Roots and their ancestors reject symlinks. Requests use retained directory
handles, non-following component opens and regular-file checks. No directory
listing or raw PHP/config/secret serving is implied. Runtime/TLS material must
be outside document roots. `utf8_text` labels known UTF-8 text/JS; it does not
transcode file contents.

Static MIME keys are 1..32 UTF-8 bytes: Unicode alphanumeric characters or
`-`, `_`, `.`, `+`, without ASCII uppercase. Lookup folds ASCII case only;
Unicode case stays byte-exact and dotted keys do not enable compound suffixes.
MIME values retain their header validation and configured charset.

Static resolution appends the complete decoded URL path beneath `root`; matching
a route prefix does **not** strip it. For example, `/assets/site.css` with root
`/srv/php-app/public` reads `/srv/php-app/public/assets/site.css`, not
`/srv/php-app/public/site.css`. Choose the root accordingly.

Explicit static `strip_prefix true` changes that mapping for a non-root
literal ASCII prefix route. Prefix `/assets` with root `/srv/shared` then reads
`/assets/site.css` from `/srv/shared/site.css`. Exact routes cannot enable it.
Prefix `/assets/` requires the trailing slash to match; prefix `/assets` also
matches the bare mount and generates a directory redirect when appropriate.
Index and Markdown checks retain the full public URL and all existing route,
protected-file and descriptor confinement checks. This is native configuration;
the Apache migrator still blocks unqualified Alias/ScriptAlias declarations.

Representation defaults: `mime_mode guess`, `default_type "application/octet-stream"`,
`directory_redirect_status 308`, `etag true`, `cache_control true`,
`markdown_variants false`. Other MIME modes are
`last_extension` and `apache_extensions`. Use authoritative conversion policy
before changing MIME/index semantics for a migrated application. HEAD, validators,
ranges and bounded file streaming apply; weak validators do not make strong
If-Range promises. Linux file-backed handlers require permitted openat2 support (kernel 5.6
or a suitable backport); static/script preflight checks confined roots. Map root
aliases to approved real paths instead of permitting symlinks or disabling the
syscall policy. Kernel path-limit failures are 404 without PHP fallback.
Directory redirects use the configured canonical origin by
default. Opt-in `directory_redirect_authority validated_name` inside `representation { ... }`
uses the normalized name already matched to this site, retaining the configured
scheme and port. Forwarded headers and client ports never control the destination.
Location size is bounded; overflow returns 500 without a partial Location.

### HTTP proxy and WebSockets

Optional top-level `balancer <name> { ... }` blocks have a unique upstream-namespace name,
optional `policy round_robin|least_connections` (default `round_robin`),
optional `slowstart_seconds <u32>` (default `0`, ramps recovering member weight linearly from 1 to configured weight),
optional `preserve_state_on_reload true|false` (default `false`, retains live admin/health overrides across reloads when configured weights are unchanged),
repeated `member <upstream> [weight <u16>] [backup]` directives (e.g. `member physical_a weight 3`, at least one non-backup primary required),
optional `failure_statuses 502 503`, `retry_seconds 60` (default 60), and `health`.
Only 1..32 unique physical HTTP members per group qualify; weights 1..1000,
32 groups/256 member references total. Groups cannot nest or contain FPM.
`proxy <name>` can target a balancer group. Member selection is shared across
workers; when every healthy member is saturated, requests wait in a bounded
shared group queue and claim the first healthy member that frees a slot (M/M/k).
Each request still selects one member once and is never replayed. Configured error statuses
and eligible transport errors quarantine a member until retry; all failed gives
503. Client upload cancellation alone does not poison health.

Optional `health /health { method GET; interval_seconds 30; fast_interval_seconds 5; timeout_seconds 3; passes 2; fails 3; drain_status 404 }`
(one directive per line) uses `HEAD` by default. Checks accept 200..399,
follow no redirects, bound bodies to 16 KiB and use an absolute probe timeout.
Optional `fast_interval_seconds` speeds up probes during passive failures or
transitions; optional `drain_status` (400..599) marks a member as gracefully
draining without recording a hard failure. Initial probes stagger across members
and passive errors wake probes immediately.
At most two run, capped at half global upstream capacity; local quota pressure
skips a sample. They close sockets and stop on retirement/shutdown. Initial
members are eligible until failure thresholds are reached; active recovery and
passive retry cooldown are separate. Readiness is not application qualification.
Source conversion needs explicit path and balancer contracts; see
[migration-verification.md](migration-verification.md) for the bounded subset.

Syntax: `proxy <upstream> [{ ... }]`. Optional `authority_policy` is
`configured` (default) or `validated_request`; `request_target` is `normalized`
(default), `original`, or `canonical`; optional `abort_on_close true` (default
`false`) cancels in-flight HTTP/1.1 upstream work immediately on clean client
EOF; optional `underscore_headers allow|strip|reject` (default `allow`) strips
or rejects (`400`) client request headers containing `_` before forwarding.
Validated upstream `103 Early Hints` (`Link` headers only, bounded) are
forwarded to HTTP/1.1 and HTTP/2 clients before final response commitment and
suppressed for HTTP/1.0. These are forwarding choices after common
safety/routing checks, not authorization bypasses.

Site `preserve_encoded_slashes true` is restricted to one unchanged canonical
root HTTP proxy to a physical upstream. `%2F`/`%2f` keep their wire spelling,
while decoded-resource authorization and protected-path guards still apply.
Mixed/static/PHP/group/upgrade/agent namespaces cannot enable it. Nested percent
spellings, traversal, backslashes, controls and decoded leading authority forms
remain rejected; this deliberately excludes some Apache NoDecode URL spellings.
Default behavior continues to reject encoded slashes. See
`docs/ADR_ENCODED_SLASH_PROXY.md` and qualify actual application URLs.

When `websocket true` is set inside `proxy`, optional `websocket_upstream ws-pool` names a distinct
HTTP upstream or group used only after valid WebSocket negotiation. Ordinary
HTTP continues to use the primary upstream; malformed upgrades acquire neither pool.
The alternate retains global admission, health and transactional reload policy.
Private status marks its entries `websocket_only=true`; doctor includes its
capacity. HTTP/2 extended CONNECT remains unsupported.

Optional proxy-handler `forwarded_port_header true` emits X-Forwarded-Port from
the configured public origin's port, or its scheme default (80/443). It defaults
to false. Client forwarding fields, underscore aliases, Host ports, internal
listener/upstream ports and Connection nominations cannot choose that value.
This is configured origin metadata; qualify the application's proxy trust.

Optional proxy-handler `omit_etag_extensions shtml` removes ETag for matching
mapped canonical filename extensions, including intermediate extensions, after
response-header policy. It excludes queries and leaves bodies, Last-Modified and
upstream conditional statuses unchanged. Default empty; at most eight unique
lowercase plain ASCII extensions of 1–32 bytes; requires
`request_target canonical`. It affects ordinary HTTP responses and preserves
WebSocket informational handshake metadata and opaque frames. It adds no SSI parsing or
execution. See `docs/ADR_PROXY_SSI_METADATA.md` before using it for compatibility.

Optional proxy-handler `default_charset "UTF-8"` adds bounded metadata using
Apache's case-insensitive text/plain/text/html and charset-presence substring
checks. It is disabled by default, never transcodes body bytes, keeps existing
charset declarations and leaves a missing Content-Type missing. The label is
1..64 ASCII letters/digits/dot/underscore/hyphen with an initial letter/digit.
Enabled policy rejects duplicate/non-ASCII types and oversized resulting headers
with 502. It applies before later response-header policy, skips upgrades and
204/304, and does not affect synthetic/static/FPM/fallback responses. Qualify the
actual encoding and response metadata; see `docs/ADR_PROXY_CHARSET.md`.

For optional missing-type fallback, define top-level `mime_table <name> { "<ext>" "<media_type>" ... }`,
then select it inside a `proxy` block with
`mime_table <name>`. Tables are shared within a generation: at most 32 used
names, 4096 entries each and 16384 overall. Extensions are 1..32 bytes of
alphanumeric UTF-8 plus dot/plus/underscore/hyphen with ASCII letters lowercased;
canonical request targets are required. Types are plain media types without
parameters/wildcards, at most 256 ASCII bytes. The last recognized mapped-file
extension supplies only an absent backend type, before charset processing and
within header limits. No file access, sniffing, handler dispatch or body conversion
occurs. Missing matches leave the type absent. Changes reload transactionally;
see `docs/ADR_PROXY_MIME_FALLBACK.md` for status/phase limits.

Optional `path_prefix "/backend/"` replaces an explicit ASCII prefix and requires
canonical request targets. Default `route <prefix>` matches segment boundaries;
proxy prefix routes may explicitly choose `route literal <prefix> { ... }`. Resulting
upstream paths must also pass canonical/hidden-resource guards. Optional repeated
`reverse "http://127.0.0.1:3000/backend/" "/app/"` directives rewrite only
matching absolute Location/Content-Location/URI/Destination fields to the configured public
origin. It preserves query/fragment/repeated fields under budgets, with at most
32 mappings. Source conversion requires `proxy_policy='zubio_proxy_paths_v1'`;
first-match ordering, worker sharing and mixed static/auth phases must qualify.

Upstream Host is configured by default. Zubio strips untrusted forwarding/identity
metadata and reconstructs Forwarded/X-Forwarded-* from validated client IP,
actual TLS and canonical
origin. End-to-end cookies/auth headers retain their supported semantics; repeated
Set-Cookie fields stay separate. Do not replace this with arbitrary client
X-Forwarded-* trust.

Bounded streaming/backpressure supports ordinary HTTP, SSR and SSE. Applications
must keep within idle/progress policy; there is no automatic Node/Next.js launch,
app build, general rewrite engine, app-session verification, compression promise, generic
retry or outbound arbitrary-host proxying.

WebSockets need `websocket true` explicitly. This supports validated HTTP/1.1
upgrades over TCP/Unix, with bounded tunnels/idle/write deadlines. HTTP/2 extended
CONNECT, WebSocket compression and arbitrary upgrade protocols are unsupported.
Do not disable general progress timers to make a stalled stream persist.

### Fixed PHP-FPM

Syntax: `fastcgi <upstream> { ... }` with absolute regular `.php` `script`,
URL `script_name`, optional absolute `document_root`; booleans `path_info`,
`authorization`, `request_buffering` default false.
Optional `response_buffering { memory_bytes 65536; max_bytes 16777216; timeout_seconds 60 }`
(one directive per line, or bare `response_buffering` for defaults) collects and
validates the entire response, releases PHP,
then delivers stored bytes with measured Content-Length. Omission keeps
streaming; buffering delays flush/SSE and requires application qualification.
Memory is 1 byte..8 MiB; the containing maximum must fit shared `spool_bytes`.
The absolute 1..3600-second deadline covers upstream acquisition through response
preparation. Larger output spills to private anonymous storage and conservatively
reserves the full response ceiling. `fpm_buffered_responses` inside `limits` defaults to 32,
range 0..100000, and bounds memory/disk responses including downstream delivery;
0 is incompatible with routes enabling buffering. Exhaustion 503, malformed or
oversized output 502, storage 507, expiry 504 occur before success publication.
Request and response spools compete for the same budget. Large uploads/downloads
need explicit route/body/storage limits, tested against actual workload.

Optional `spool_directory` inside `runtime` separates disk spools from the control socket
directory; omission uses `runtime.directory`. Provision an existing service-owned
0700 real directory outside all document roots, with O_TMPFILE support and
explicit service sandbox write access. Startup pins/probes it; read-only preflight
does not create files. It requires restart to change. tmpfs spools charge cgroup
memory. Per-upload `spool_file_bytes` inside `limits` permits up to 2 GiB (default 16 MiB),
also capped by the effective body limit; response maxima are independent.

`front_controller` also defaults false. `front_controller true` routes all accepted URLs selected
by that route to the one configured script, with original canonical URI/query,
fixed SCRIPT_NAME/SCRIPT_FILENAME and empty PATH_INFO. It requires a .php
`script_name` and `path_info false`.

This is fixed script mapping, not arbitrary extension execution or Apache/nginx
`try_files`/rewrite compatibility. A Laravel-style root front controller can be
explicitly combined with static asset routes, as in the template. Multiple PHP
entrypoints still need separate approved mappings. There is no automatic
filesystem fallback by default or .htaccess interpretation. Without
`front_controller true`, only `script_name`/opted-in PATH_INFO suffixes match.
PATH_INFO is opt-in; incoming
Authorization is opt-in. No static-source fallback occurs after FPM failure.

Opt-in `static_fallback { index "index.php" "index.html" }` inside the `fastcgi`
block serves existing assets under its explicit `document_root`, then dispatches
missing paths to the fixed controller. It requires `front_controller true`,
`request_buffering true`, and `script` equal to `document_root` joined with `script_name`. `index`
is required (bare `index` with no arguments is valid), limited to 16 plain names, and may name only that
controller as a script. Optional `mime_types`, `cache_control`, `utf8_text`, and `representation`
use the ordinary bounded static policies. Existing scripts other than the
controller, protected/special files, symlink/permission errors and conflicting
index routes never acquire PHP. Not-a-directory errors return 404 without
fallback; directories without a usable index remain denied. Explicit routes
take precedence. Authentication/file selection precede body/100-continue/upstream
work; controller bodies finish collection and validated frontend termination
before PHP acquisition. Known-empty bodies wait for actual stream termination
without a spool reservation. Static assets remain
available when PHP is stopped. This is an explicit native serving policy; it
does not import source rewrites, Directory rules or access files automatically.

Opt-in `approved_scripts "/index.php" "/admin/ajax.php"` permits multiple
explicit executable URL paths under the static fallback root. It requires both
request and response buffering, a whole-root prefix, no encoded separator
preservation, and includes the fixed `script_name`. Each route accepts
at most 4096 distinct canonical ASCII PHP/PHAR/PHTML names, at most 16384 across the
configuration. There is no automatic script discovery. Unapproved existing
scripts remain forbidden; adding application scripts requires an explicit config
update and reload. The PHP-FPM pool must independently permit any chosen suffix.

With this list, `front_controller false` executes only approved direct scripts or
approved configured directory indexes; missing clean paths return 404. `true` also
retains the configured fixed-controller fallback for missing clean URLs. Index
order and explicit route ownership are preserved. SCRIPT_NAME/FILENAME identify
the selected approved file; REQUEST_URI/query retain the request. PATH_INFO
stays empty by default. Explicit `path_info true` with `front_controller false`
allows a slash-delimited suffix after an approved regular script; only the script
name enters SCRIPT_FILENAME. The full requested URL and the resolved script both
retain access checks. Protected suffixes (such as hidden files), encoded
separators and controls remain rejected. A directory index has empty PATH_INFO. Confined regular-file checks run before upload and again after its
completion, before acquiring PHP. PHP-FPM opens SCRIPT_FILENAME itself, so the
application tree and its ancestors must remain administrator controlled; this
check is not a descriptor handoff to PHP or a PHP sandbox. Use separate pool
identities and appropriate filesystem isolation for mutually untrusted apps.

FastCGI `authority_policy` defaults to `configured`, which uses the public origin
for HTTP_HOST/reconstructed forwarding authority. `validated_request` preserves
only the matched authority/allowed public port, and rejects unexpected ports
before body/upstream acquisition. `server_name_policy` independently defaults to
`configured`; `validated_name` uses the normalized matched DNS name for
SERVER_NAME. SERVER_PORT remains the configured public port; HTTPS/scheme remain
physical connection metadata. Forwarded headers cannot select these identities.
They never select scripts, roots, sockets or arbitrary CGI environment templates.

FastCGI `env { APP_DATA_ROOT "/srv/app-data" }` sends literal application CGI
parameters, independent of request headers and process environment. Limits: 16 entries,
64-byte ASCII names (letters/digits/underscore, first not a digit), 2048-byte control-free
values and 4096 combined name/value bytes. CGI/HTTP identity, PHP interpreter, shell and
loader namespaces are reserved. Invalid reloads preserve the active generation. Debug
output redacts values; keep configuration files private when values contain secrets.

FastCGI pools default to `reuse false` and `idle_connections 0` (fresh
connection per request). Operators may explicitly opt into sequential
(non-multiplexed, request ID 1) `FCGI_KEEP_CONN` reuse by setting `reuse true`
and `idle_connections 1..=connections` inside the FastCGI upstream's `pool`
block. A connection is recycled only after clean writer completion, clean
`END_REQUEST` (`application_status=0`, `ProtocolStatus::Complete`), exact body
length match, and a non-blocking liveness/cleanliness check; stale or closed
idle sockets are discarded before writing any request bytes, with no replay.
Optional `underscore_headers allow|strip|reject` (default `allow`) and
`abort_on_close true` are also supported inside `fastcgi` blocks.
Known-length bodies stream by default; `request_buffering true` spools them
before an upstream connection. Unknown lengths spool first. The runtime filesystem
must support anonymous O_TMPFILE; startup probes it, read-only check does not.
Spool/file jobs retain reservations until physical completion through cancellation.
Responses stream with bounded buffering unless `response_buffering` is enabled.

Script descriptor checks and FPM's later SCRIPT_FILENAME pathname execution are
different boundaries. Give both processes the intended namespace and protect
script/ancestor paths from untrusted writes. Httpoxy/control/path guards do not
replace application permission, session or filesystem isolation.

### Redirect / deny / Apache fallback

`deny` gives native forbidden handling. `redirect [<status>] "<location>" [{ ... }]`
redirects (status defaults to 308, allowed 301/302/303/307/308). Optional block
directives `status`, `append_path true|false`, and
`query discard|preserve_if_absent` require the qualified prefix/target
shape. Location must be a valid bounded local path or HTTP(S) URL.

`authority_policy validated_name` inside `redirect` can replace only the target DNS name with the
matched request name. Its HTTP(S) base needs an explicit literal site owner.
Configured scheme/port/path/query/fragment remain; client Host ports and forwarded
headers are ignored. Default `configured` preserves the fixed target. Ordinary
Host/SNI ownership and output limits remain mandatory.

`apache_fallback <upstream> [{ websocket true|false }]` names an HTTP upstream. It requires one whole-site
`route /` block, matching backend/public authority and listeners matching
its public scheme. It delegates the application namespace, including supported
secret/dotfile policy, to private Apache while preserving common frontend,
access and admission checks. It is explicit, never an automatic response to
unknown source rules. Native path/asset overlays, canary routes and agent-policy
opt-ins cannot be added to that exclusive site. Keep existing Apache/application
security and backend access qualified.

## Upstreams and TLS

Endpoint forms are exclusive:

```conf
# Inside an `upstream` block:
unix "/run/application/app.sock"
```

```conf
# Inside an `upstream` block:
tcp 127.0.0.1:3000
```

Paths are absolute, without dot components, at most 107 encoded bytes for Unix
sockets. Establish owner/group/parent trust and actual service-user access.
Neither the runtime directory's control socket nor a frontend self-loop is a
valid backend.

TCP accepts approved numeric loopback/private addresses, not public/DNS/link-local
destinations. **Non-loopback TCP requires verified TLS or explicit verified
WireGuard interface pinning**. TLS configuration:

```conf
# Inside an `upstream` block:
tls {
    ca_certificate "/etc/zubio/backend-ca.pem"
    server_name "application.internal.example.test"
}
```

The backend must actually speak TLS. Plain PHP-FPM needs an independently
configured TLS terminator for this transport. Trust input is bounded regular PEM,
without group/other write access. Chain/name/time checks remain enabled; no
plaintext fallback, early data, resumption or request replay. TCP connect and TLS
handshake share the connect timeout. Unix endpoints cannot have this TLS block.

Linux can explicitly use `tunnel wireguard "wg0"` inside an upstream block
instead. Only non-loopback private TCP targets qualify; require at least two
blocking tasks and no more than 16 tunnel upstream declarations. Actual service-
user preflight verifies WireGuard type, UP state, exact name/index and socket
binding permission without contacting the application. Each new connection
rechecks and pins the interface index. Missing/changed/non-WireGuard interfaces
fail closed, with no unbound fallback. Schema-only validation is insufficient.
The unit needs `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` while
retaining empty capabilities and its other restrictions. Interface/peer/AllowedIPs
configuration and readiness are external. Proof jobs use at most two/half the
physical blocking quota and 16 KiB of global buffer reservations each, retained
through cancellation until the job completes. Private status reports
`tunnel_checks_active`; doctor reports check capacity/reservation planning.
This is transport preflight, not application health or agent attestation.

HTTP pool defaults: connections 32, idle_connections 8, waiting_requests 32,
wait_timeout_seconds 5, connect_timeout_seconds 5, idle_timeout_seconds 15,
max_age_seconds 300, max_requests 1000, reuse true. Optional paired
`min_connections` (`1..=connections`) and `full_connections` (`1..=limits.active_requests`)
scale effective pool concurrency linearly from `min_connections` to `connections`
as global active requests rise toward `full_connections` (and balancer
`slowstart_seconds` also scales effective concurrency proportionally during
recovery). Optional `idle_decay_seconds` (`1..=3600`, requires `reuse true` and
`idle_connections > 0`) periodically trims half of surplus idle sockets on quiet
pools using an exponentially decaying demand estimate (`idle_decayed` in pool
status). Route pools also share global upstream/buffer quotas. FastCGI defaults
to `reuse false` and `idle_connections 0` unless explicitly opted in.

Pool `tcp_keepalive` defaults `false`; enable only for TCP, using existing OS
timings. HTTP-only `response_timeout_seconds` optionally overrides upstream
header/body progress waits (1..86400); absence preserves global timers. Group
frontend body waits accommodate member policy while each member's socket timer
still applies. Client upload deadlines, downstream writes and H2 flow-control
waits retain their separate limits. This does not disable slow-client admission.

Frontend `tls { ... }` inside a `site` block has `certificate` and `key` absolute distinct PEM paths,
plus optional `chain_certificate` for separate intermediates, `http_protocols http1|http2_http1`,
and `crypto { versions ...; cipher_suites ...; prefer_server_ciphers ... }`. Combined certificate
PEM is bounded to 1 MiB; exact duplicate certificates are omitted. All material
must stay outside static roots. Checks include key agreement, owned DNS names
and validity dates for every certificate; they do not build or verify the issuer
chain. Qualify a root-trusting client handshake. Doctor includes intermediate
expiry. Private keys
must have no world permissions/group write; 0600 or controlled root-owned 0640
can work. The service must read the full chain/key under its actual sandbox.
HTTPS public origins reject all plaintext requests with 421 before handlers,
including ACME; use a separately isolated challenge/redirect arrangement as needed.

## Admission and timers

Optional site `client_ip cf-connecting-ip <cidr>...`
requires 1..256 explicit canonical nonzero CIDRs. Use the actual maintained proxy
ranges, never a documentation example or trust-all default. Other allowed header
names are `x-real-ip` and `x-forwarded-for`; only XFF accepts a chain (16 IPs,
1024 bytes, right-to-left trust). Trusted malformed/duplicate input fails 400;
untrusted senders cannot replace identity. Intranet clients are not accepted
through this policy. Access checks and upstream metadata use validated identity;
physical peer quotas/reputation, socket scheme and port remain physical. Raw
identity fields/underscore aliases are stripped. Policy changes reload. No
internal proxy, DNS trust or PROXY protocol support is implied.

Current global defaults (numbers are source defaults, not capacity targets):

| Quantity | Default |
| --- | ---: |
| connections / active_requests / upstream_connections | 1024 / 512 / 256 |
| per_peer_connections / per_peer_requests / handshakes | 32 / 32 / 32 |
| http2_streams_per_connection | 16 |
| header_bytes / header_count / request_target_bytes | 32768 / 96 / 8192 |
| body_bytes / stream_buffer_bytes / buffered_bytes | 16 MiB / 64 KiB / 64 MiB |
| spool_file_bytes / spool_bytes / spool_uploads | 16 MiB / 512 MiB / 32 |
| spool_timeout_seconds | 60 |
| handshake / header timeout seconds | 10 / 10 |
| progress / idle / shutdown timeout seconds | 30 / 30 / 30 |

Upload policy is a nested `upload { ... }` block inside `limits`: `max_duration_seconds 300`,
`min_rate_bytes_per_second 1024`, `rate_window_seconds 10`. Bounds are
1..86400 seconds absolute, positive rate, 1..60 second window. Site
`limits { upload { ... } }` and route `upload { ... }` override individual
fields. Server backpressure pauses measured-rate time, not absolute lifetime.
Site `limits { body_bytes N }` can only reduce the global request-body cap.
Optional `http1_keepalive_requests N` in the same site `limits` block accepts
1..1000000. It closes an HTTP/1 connection after completing its last allowed
response and does not forward excess pipelined requests. Omission preserves
existing behavior; HTTP/2 stream admission uses separate limits.
These are upload bounds, not a response lifetime/size or general per-site
concurrency/timeout schema.

Global limits require restart. Keep containing budgets consistent: peer/handshake
limits cannot exceed containing admission, header bytes fit stream capacity,
target bytes fit headers, spool aggregate contains per-file ceilings, and pool
settings fit applicable global budgets. Use validation for exact accepted ranges;
do not independently raise numbers until a rejected example parses.

Runtime defaults: blocking_tasks 16 (1..128), frontend_workers 1 (1..64),
worker_queue_capacity 32 (1..1024). Require `2 * frontend_workers + blocking_tasks
+ 4 <= 256`. Dedicated LocalSets share one Tokio IO/blocking runtime and exact
quotas; workers are not permission to multiply pool/FD/memory envelopes. Worker
changes require restart. Measure actual CPU, memory, FD, latency and cancellation
behavior for the selected host; there is no automatic linear scaling guarantee.

## Native Markdown HTML

Static routes and an explicit PHP static fallback can opt into
`markdown_html` (bare or `{ ... }`) inside `representation` to render selected
`.md` files. Set the handler's `index "index.md"` separately when appropriate.
The default is off. For example, within the existing handler:

```conf
# Inside a `static` handler's `representation` block:
markdown_html {
    header "header.html"
    footer "footer.html"
    max_input_bytes 131072
    max_output_bytes 2097152
    raw_html false
}
```

Wrappers are optional, normal relative HTML files within the same confined root,
at most 64 KiB each. Preflight and per-request reads reject symlinks/special files;
edits are visible without reload. Source/index/alternate route agreement still
applies. Render trusted site content: this is CommonMark with tables,
strikethrough and smart punctuation, not an HTML/URL sanitizer or Discount clone.
Raw HTML events are escaped unless explicitly enabled; authored wrappers are HTML.

Higher-quality `Accept: text/markdown`, or exact case-insensitive `?raw`, serves
raw Markdown with static ranges/validators. Quality matching compares HTML's
actual `charset=utf-8` parameter; equal quality retains HTML.
HTML uses no-store, Vary: Accept and no
ETag/Last-Modified; ranges are ignored and HEAD has the computed length. Work and
output reserve shared memory; cancelled work keeps physical permits and stalled
responses keep their output reservation. Size/depth/quota rejection is 503;
invalid UTF-8/runtime template failure is 500. Input/output maxima are 1/8 MiB;
buffer admission must also fit work space and frontend headroom. See
`docs/ADR_NATIVE_MARKDOWN_HTML.md` for exact accounting and source-conversion gates.
Enabling the native option does not qualify Apache Markdown declarations.
For migration, use the separate explicit source contract described in
`docs/ADR_MARKDOWN_CONVERSION.md`; preserve its known Discount differences and
the remaining application and source-policy gates.

## Static Markdown for clients

On v1.1.2+, merge the options below into the existing static handler or
FastCGI `static_fallback` representation. Preserve its MIME, index, caching,
access and wrapper settings. Each switch defaults to false.

```conf
representation {
    markdown_variants true
    html_to_markdown true
    format_query true
}
```

With these options, `?fmt=md` prefers a permitted authored sibling, then
converts UTF-8 static `.html` and `.htm` served as text/html, including indexes.
`?fmt=html` selects normal HTML. Both override Accept. Use one literal fmt
field, e.g. `?lang=en&fmt=md`. Duplicates return 400. Unknown values fall
through to Accept. Direct .md rendering uses the separate `markdown_html`
setting and still accepts exact `?raw`. No PHP output or upstream response
is converted. Check the installed server and operator versions before reload.

Without a format override, explicitly prefer text/markdown over the actual
fallback MIME. Equal quality retains existing HTML. A wildcard or User-Agent
alone does not select Markdown. The Accept parser allows 128 list items and
sixteen parameters per item. Malformed ranges return 400.

```sh
curl -i 'https://docs.example.test/docs/?fmt=md'
curl -i -H 'Accept: text/markdown' 'https://docs.example.test/docs/'
curl -i -H 'Accept: text/markdown' 'https://docs.example.test/docs/?fmt=html'
```

Check the body, Content-Type and Vary: Accept. Look for an alternate Link
on eligible HTML when both conversion and query selection are enabled.
Authored siblings retain static validators and ranges. Generated Markdown
uses no-store, ignores ranges and computes the HEAD length. A 503 can mean
buffer pressure, list depth above 64 or a size limit. Inside representation,
`conversion_input_bytes` defaults to 131072 (maximum 1048576) and
`conversion_output_bytes` to 2097152 (maximum 8388608). Check the shared
memory budget before increasing either. Invalid UTF-8 can return 500.

For `/docs/page.html` or `/docs/page.htm`, the alternate is `/docs/page.md`.
For `/docs/` with configured `index.html`, it is `/docs/index.md`. Populate actual
UTF-8 Markdown; a listed policy path does not create a file. Both source/index and
alternate must satisfy path safety and select the same route. Test with
`Accept: text/markdown` and again with normal HTML preference, checking body,
Content-Type, Vary and validators. With `markdown_html` disabled, direct `.md`
requests remain ordinary static requests; sibling negotiation is specific to
HTML/HTM candidates.

## Optional agent/defense features

`agent_policy { ... }` inside a `site` block requires `title` (nonblank, at most 128 UTF-8 bytes).
Optional `description` is single-line up to 1024 bytes; `markdown_paths` and
`documentation_paths` total at most 64 canonical local paths of at most 512 ASCII
bytes. Optional `requests_per_minute` / `token_budget` are 1..1,000,000 and
**advisory**. Generated output is at most 16 KiB/site and 1 MiB/generation.
It serves `/llms.txt` and `/.well-known/llms.txt` from memory, using configured
origin and no-store/nosniff. Native site/matching route guards apply; without a
matching route, site policy governs the two endpoints. It intentionally publishes
configured metadata without consulting app-session authorization or contacting
proxy/FPM. It never fetches listed paths or writes files. Disabling the block
restores ordinary routing. Do not publish sensitive internal links.

`tarpit { concurrency 0 }` inside `limits` disables tarpits by default. Enabling requires
concurrency at most 64 and one quarter of global frontend connections; per_peer
1..64 and no greater than concurrency; buffered_bytes at most 16 MiB and enough
for a reservation. Defaults for remaining fields: per_peer 1, buffered_bytes
4 MiB, max_duration_seconds 60 (1..600), drip_interval_seconds 10 (1..60 and below
progress timeout), reputation_entries 1024 (0..8192), reputation_ttl_seconds 300
(1..3600). All these global settings require restart.

Explicit `tarpit` routes may use `tarpit tag_peer` (or `tarpit { tag_peer true }`) only with reputation
capacity. Tags are observed IPs scoped to a site, TTL from canary hits, bounded
LRU; lookups do not extend TTL. Shared proxy/NAT identities can affect legitimate
users. Only define intentionally unused canary paths. Bodyless requests get a
finite 403 comment drip; HEAD/body-bearing requests get immediate empty denial,
no 100 Continue/drain. Saturation is 429. Synthetic slots/buffers are separate;
frontend sockets remain globally charged. Reload/stop cancels them. It cannot
force a scanner to wait or prove cost asymmetry.

## Response policy

Repeated `header <set|add|prepend> <name> <value> [statuses <code...>]` and
`header remove <name> [statuses <code...>]` directives on sites/routes define
ordered response-header rules. Rules default to all supported statuses. Site
rules precede route rules. Counts, values and aggregate header budgets are
bounded. Framing, Content-Type/encoding, Location, validators and protocol-control
headers cannot be arbitrarily set by this facility. Markdown Vary and synthetic
no-store protections remain mandatory. Check the source/schema for the actual
allowed field set rather than copying Apache Header directives literally. Access logging to stderr/journald defaults enabled through `logging { access true }`,
using a finite lossy queue with dropped-log telemetry.

## Apache-compatible access and error file logs

Global `logging { ... }` optionally accepts `access_log` and `error_log` file
sinks written on one lazily-started non-blocking background thread (`zubio-log`,
4,096-line bounded lossy queue):

```conf
logging {
    access false
    access_log "/var/log/zubio/access.log" {
        format vcombined
        include_query false
    }
    error_log "/var/log/zubio/error.log"
}
```

- **Formats:**
  - `vcombined` (default for global `access_log`): `%v:%p %h %l %u %t "%m %U[?%q] %H" %>s %b "%{Referer}i" "%{User-Agent}i"` — works directly with `goaccess --log-format=VCOMBINED` and Apache `vhost_combined`.
  - `combined` (default for per-site `access_log`): `%h %l %u %t "%m %U[?%q] %H" %>s %b "%{Referer}i" "%{User-Agent}i"` (`goaccess --log-format=COMBINED`).
  - `common`: `%h %l %u %t "%m %U[?%q] %H" %>s %b` (`goaccess --log-format=COMMON`).
  - `error_log`: Apache 2.4 format `[Day Mon DD HH:MM:SS.uuuuuu YYYY] [zubio:<notice|warn|error>] [pid ...] [client ...] [host ...] <msg>` for daemon lifecycle/accept errors, `fpm_stderr`, 5xx request failures, and malformed/timeout protocol rejections (`400`/`408`/`414`/`431`).
- **Per-site and per-route overrides:**
  - Sites can set `access_log "<path>" [{ format ...; include_query ... }]`, `access_log off`, `access_log_query true|false`, `error_log "<path>"`, or `error_log off`.
  - Routes (`route` / `exact`) can set `access_log_query true|false`.
  - Query strings are stripped by default (`%U` path-only). Resolution order is `route.access_log_query` → site setting → global `access_log.include_query` → `false`. Setting both `access_log { include_query ... }` and `access_log_query` on the same site, or `access_log off` with `access_log_query`, is rejected.
- **Privacy, safety and boundaries:**
  - Timestamps are UTC; `%h` uses the resolved trusted `client_ip`; `%l` and `%u` are always `-`. Untrusted strings are escaped with Apache `ap_escape_logitem` rules and length-capped.
  - Both admitted and early-rejected (`400`/`403`/`404`/`405`/`421`/etc.) requests are recorded across HTTP/1.x and HTTP/2.
  - Paths must be normal absolute file paths in confined non-world-writable directories opened with `O_NOFOLLOW | O_APPEND | O_CREAT | O_CLOEXEC | O_NONBLOCK` (mode `0640`) and verified as regular files. Log files must stay outside runtime, spool, static, and FastCGI document roots and must not collide with TLS/auth/read-only files or mix `access_log` and `error_log` (or different formats) in one file. Maximum 256 deduplicated log files per configuration.
  - `check` and `doctor` validate log targets read-only without creating files; logging changes reload atomically.

## Optional native Basic authentication

`basic_auth { realm "Private site"; user_file "/etc/zubio/auth/site.htpasswd" }`
(one directive per line inside `site`) enables a site-wide gate, including generated
metadata. It requires an HTTPS origin and exclusively HTTPS listener bindings;
keep the HTTP redirect as a separate site. Realm is nonblank printable ASCII,
at most 128 bytes, without quotes/backslashes. This is not an application session
or agent-attestation mechanism.

Files contain username:bcrypt-hash records. Only 2a/2b/2y with a uniform cost of
4..12 is supported: 64 KiB/256 unique users per file and 1 MiB across distinct files
at generation preflight. Preflight rejects malformed/unsupported/mixed-cost hashes, symlink paths and
untrusted namespace/file permissions. Ancestors must be root/service-owned
without group/other write; root-owned sticky ancestors allow isolated fixtures. Use root or the
service owner and controlled 0600/0640 access; keep files outside runtime and
document roots. Never dump hashes/credentials into logs or reports. Existing
passwords are verified, not regenerated. Credential checks reread the current bounded file inside the physical job, so
file updates/revocations affect subsequent checks without reload. Invalid or
missing files fail closed with 503. Realm/path changes need reload; refusal
retains the prior policy, while current file errors still require repair.

The gate precedes uploads, 100 Continue and backend/upgrade acquisition. Missing
or invalid credentials yield 401 with a Basic challenge; exhausted shared blocking
capacity yields 503. Hash work has a separate global cap of two jobs or half the blocking quota,
whichever is smaller; at least two blocking tasks are required to preserve
filesystem capacity. Both permits remain charged after async cancellation. Passwords
over 72 bytes or containing NUL are rejected. Protected responses enforce no-store.
No success cache or automatic CGI/user-identity export is provided. Validate
actual application behavior and conversion mapping before activation.


### Native operational web routes

Explicit `server_status` and `balancer_manager <balancer>...` handlers inside
routes provide self-contained native HTML, with JSON at `?auto`/`?format=json`. Both require an
explicit site/route IP allowlist without unrestricted networks; manager routes
also require HTTPS and 1..8 balancers exclusively routed by that site. Existing
site authentication/trusted-client-IP policies still apply. There is no automatic
public admin endpoint. Use `exact` route matchers for ordinary native setup.

The manager enables/disables configured members and changes weights1..1000;
it cannot add destinations, edit config or run commands. Disabling stops new
selections and lets in-flight requests finish. Health checks/cooldowns remain
active. Changes are transient: reload/restart restores configured weights and
enabled members, and replaces page tokens. Permanent changes belong in config.

Mutation requires POST, `Content-Length: 0`, matching same-origin HTTPS authority,
and the manager page's `X-Zubio-Admin-Token`. Its query contains exactly `group`,
`member`, `enabled=0|1` and `weight`. Use the built-in form or the exact documented
protocol; GET never mutates. No CORS or cross-origin embedding is enabled. Tokens
and underscore aliases are stripped from proxy/FastCGI forwarding.

Status shows site-scoped balancer data plus daemon-wide aggregate counts, without
request URLs, secrets, backend addresses or paths. Pages use existing admission,
progress and buffer quotas, no upstream connections or filesystem/process work.
Rendering reserves192KiB per active response and caps output at128KiB; exhausted
or oversized views return503. See `docs/ADR_NATIVE_WEB_ADMINISTRATION.md` for the
full contract. Confirm the installed artifact supports these fields before use;
older builds reject them.
