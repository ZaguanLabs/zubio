# Native configuration and operator commands

The [binary layout](BINARY_LAYOUT.md) separates runtime and operator commands.
`zubio run` serves traffic. `zubioctl` provides local checks and private controls,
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
cargo run -p zubioctl --locked -- check --config config/zubio.example.conf --schema-only
cargo run -p zubioctl --locked -- capacity --config config/zubio.example.conf --clients 128 --requests 32 --upstreams 32
cargo run -p zubioctl --locked -- check --config /absolute/path/zubio.conf
cargo run -p zubioctl --locked -- check --config /absolute/path/zubio.conf --json
cargo run -p zubioctl --locked -- doctor --config /absolute/path/zubio.conf --json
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

`zubio-verify --baseline URL --candidate URL --cases PATH [--ca-file PATH] [--report PATH] [--disposable] [--http2]`
actively connects only to the explicit numeric-IP HTTP(S) targets. Its manifest
sets public Host/SNI, expected statuses and deterministic comparisons. It defaults
to read-only requests. Bounded bodies/mutations require both `--disposable` and
the manifest's `disposable = true`, with isolated disposable application data. The full
schema, limits, redaction and exit-code contracts are in
[VERIFICATION.md](VERIFICATION.md). It never changes or activates configuration.

## Native schema

The [example](../config/zubio.example.conf) has two HTTP upstreams, one using a
Unix socket and one using TCP, plus explicit proxy routes. Its `.test` names,
ports and `/run/corex/corex.sock` path are placeholders. Schema-only checking
needs no deployment resources. Ordinary preflight checks Unix endpoint file
types and effective-user write access, private writable runtime access,
static-root access, PHP-script regular-file access and TLS material. Canonical
runtime/TLS paths inside static roots fail preflight, including through configured
root aliases. These are diagnostic snapshots; actual runtime operations still
decide access and enforce confinement. Preflight does not dial upstreams, prove
socket identity, bind a port or authenticate a live upstream peer. TLS preflight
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

Native configuration uses Zubio's strict brace-block `.conf` syntax (no TOML,
no `=` or `;` separators, `#` comments, double-quoted strings when values contain
spaces or reserved characters). Top-level directives are `schema 1`, `runtime`,
`logging`, `listener`, `limits`, `mime_table`, `upstream`, `balancer`, and `site`.
At least one listener/site is required. Maximums: 32 listeners,
1024 sites/upstreams/routes per site, 100 names per site. Native documents must
be UTF-8 regular files at most 1 MiB; reads remain bounded if a file grows.
Diagnostics include source file, line/column and issue code, without excerpts.
Semantic locations currently identify the affected table; omitted/defaulted
global limit errors can point to the document start.

- `runtime`: required absolute `directory`, which must already exist as a real
  directory owned by the service UID with no group/other permissions and full
  owner access (0700 required). Keep it outside every document root; checking
  never creates it. The resulting `directory/control.sock` pathname must fit the
  platform's Unix-socket byte limit, including its terminator (107 pathname bytes
  on Linux). Schema validation checks this before resource checks or binding;
  UTF-8 bytes, not characters, determine the limit. Prefer short runtime paths
  such as `/run/zubio`. `blocking_tasks` defaults to 16, range 1..128.
  Optional `spool_directory` selects a separate existing service-owned 0700
  directory for anonymous request/response spools; omission uses `directory`.
  Keep both outside document roots. The selected spool filesystem must support
  O_TMPFILE and the service sandbox must permit writes there. Use disk storage
  with qualified capacity/budgets for large bodies; tmpfs charges cgroup memory.
  `frontend_workers` defaults to 1, range 1..64; `worker_queue_capacity` defaults
  to 32, range 1..1024 accepted sockets per worker. Workers use separate frontend
  threads/LocalSets on a shared Tokio runtime and blocking pool. Exact connection,
  peer, request, handshake, buffer, spool and upstream budgets remain global.
  Require `2 * frontend_workers + blocking_tasks + 4 <= 256` for the supplied
  task envelope. All runtime settings require restart. Start with one worker;
  qualify explicit increases against CPU/latency/memory budgets. See
  [worker architecture and measurements](FRONTEND_WORKERS.md).
- Listeners: unique `name`, IP `address` with nonzero port, optional `https`
  (false). Duplicate or same-family wildcard-overlapping binds fail. IPv6 listeners explicitly set IPV6_V6ONLY. Use separate IPv4 listeners;
  the same numeric port can serve both families without a dual-stack bind race.
- Upstreams: unique `name`, required `protocol` (`http` or `fastcgi`), `endpoint`,
  optional HTTP `authority` and `pool`. An HTTP authority is required even for a
  Unix endpoint; it is validated independently of the transport and is not a
  socket path. FastCGI forbids an HTTP authority.
  Pool `tcp_keepalive` defaults false and is valid only on TCP endpoints; enabling
  it uses the existing operating-system keepalive timing without changing system
  settings. HTTP pools optionally accept `response_timeout_seconds` (1..86400).
  Omitted preserves global header/progress behavior. An override controls upstream
  response-header/body progress waits, including frontend waits for upstream body
  frames. Each selected member's own transport timer still applies in a group;
  the frontend accommodates the largest configured member wait. Client upload
  admission and downstream write/HTTP2 flow-control deadlines keep their original
  bounds. These options reload with upstream policy and cannot be used to extend
  FastCGI response timers in this release.
  Optional `tls = {ca_certificate = "/etc/zubio/backend-ca.pem", server_name = "backend.example.test"}`
  enables verified TLS for either HTTP or FastCGI TCP endpoints. The CA input is
  a bounded regular PEM file with no group/other write permission; the same
  checked descriptor is read. Normal Rustls chain/name/time verification applies,
  with no early data or resumption. HTTP offers `http/1.1` ALPN; FastCGI offers
  no HTTP ALPN. TCP connect and TLS handshake share `connect_timeout_seconds`.
  TLS cannot be configured for a Unix socket. Preflight loads trust material
  without dialing; peer authentication occurs at connection time and failure
  produces 502, or 504 for timeout, with no plaintext fallback or request replay.
  The backend endpoint must speak TLS: an ordinary plaintext PHP-FPM socket
  needs a separately configured TLS terminator for this transport.
  Linux deployments may instead explicitly set
  `tunnel = {kind = "wireguard", interface = "wg0"}` on a numeric non-loopback
  private TCP upstream. Real kernel WireGuard type/up/index/name and unconnected
  socket-binding checks must pass as the service UID. New connections recheck
  the pinned interface; there is no unbound fallback. This needs at least two
  blocking tasks, permits at most 16 tunnel upstream declarations, and uses a
  separate bounded check quota with globally charged buffers through cancellation.
  The service sandbox must explicitly permit AF_NETLINK while retaining empty
  capabilities. Schema-only checks cannot establish those kernel/permission facts.
  See [the transport contract](ADR_WIREGUARD_TRANSPORT.md) before deployment.
- Endpoints: tagged `transport = "tcp"` with IP `address`, **or**
  `transport = "unix"` with absolute `path`. Mixing fields fails. TCP is limited
  to loopback/private IPv4, IPv6 loopback/ULA or equivalent IPv4-mapped addresses,
  with nonzero ports. DNS names/public/link-local destinations are not supported
  in this foundation schema. **Non-loopback TCP requires verified TLS or explicit
  verified WireGuard interface pinning**, including private IPv4/ULA/mapped destinations. Existing remote
  plaintext profiles must change transport before activation; loopback plaintext
  and protected Unix sockets remain supported. Unix paths forbid NUL/dot components and exceed no
  more than 107 encoded bytes (Linux pathname socket limit excluding terminator).
  Direct loops to a configured listener (including loopback behind a same-family
  wildcard) and the runtime control socket are rejected. This cannot detect every
  host address alias or a backend that forwards traffic back to Zubio; inventory
  and fallback deployment checks must establish those paths separately.
- Optional `[[balancers]]` share the upstream name namespace. Each group names
  1..32 unique physical HTTP upstreams through `members=[{upstream="app_a",
  weight=3},{upstream="app_b",weight=1}]`; weights are 1..1000 and at most 256
  member references qualify overall. Groups cannot nest or contain FastCGI.
  Proxy handlers reference the group by their existing `upstream` field.
  Shared smooth weighted request selection prefers healthy members with available
  pool capacity; otherwise existing bounded member queues apply. A request selects
  once and is never replayed. Optional `failure_statuses=[500,502,503,504]` contains
  at most 16 unique 400..599 codes. A matching status or eligible transport failure
  quarantines that member for `retry_seconds` (default 60, 1..3600). All unavailable
  members yield 503; there is no forced retry of failed members. Client cancellation
  or incomplete-upload errors do not by themselves quarantine a healthy backend.
  Member pools are shared by group membership within a generation; all socket,
  queue and buffer quotas remain global. An explicitly delegated Apache fallback
  cannot reference a group.
  Optional `health={path="/health",method="GET",interval_seconds=30,
  timeout_seconds=3,passes=2,fails=3}` enables active checks; default method is HEAD.
  Only HEAD/GET, canonical local paths, intervals 1..3600s, absolute probe deadlines
  1..30s within the interval, and thresholds 1..10 qualify. Health requires at least
  two global upstream slots and three allowed header fields. At most two probes
  run concurrently, further capped at half the global upstream slots; queued
  internal check tasks are bounded by configured membership. Local quota pressure
  skips a sample. Response bodies are capped at 16 KiB, informational responses at
  eight, and redirects are not followed. Checks accept 200..399, close their
  sockets and retain no idle capacity. Members initially accept traffic and leave
  after the failure threshold, returning after the pass threshold; active recovery
  does not clear a separate passive retry cooldown. Retiring generations/shutdown
  cancel probes. Checks have no frontend request or application-session identity.
  Readiness/doctor are still local observations, not proof of application health.
  Group state/pools reset on transactional configuration reload. Source conversion
  requires the explicit bounded [balancer contract](ADR_BALANCER_CONVERSION.md).
- Proxy handlers may set `websocket_upstream` to a distinct named HTTP upstream
  or group when `websocket=true`. Only a successfully validated WebSocket opening
  selects it. Ordinary HTTP uses `upstream`; malformed openings acquire neither
  destination. Alternate pools/groups retain global quotas, health and reload
  isolation; status identifies them with `websocket_only=true`, and doctor
  includes their pool capacity. HTTP/2 extended CONNECT remains unsupported.
- Sites: nonempty ASCII DNS `names`, `public_origin`, optional `tls`,
  optional `well_known` explicit prefixes under `/.well-known/`, and explicit
  `routes`. The exception does not expose other hidden children. Names may
  explicitly include `*.example.test` DNS suffix patterns, with at least two
  suffix labels and at most 128 wildcard names across the configuration. The
  earliest matching site wins on the accepting listener, including literal vs
  wildcard overlap. Stars span labels, require a nonempty prefix and exclude the
  suffix apex. Trailing dots and duplicate literal/pattern ownership on a listener fail;
  names normalize to lowercase. No Unicode/IDNA conversion is performed.
  Host and SNI use the same ownership lookup. TLS preflight requires the exact
  wildcard SAN; representative-only certificates fail. Standard TLS wildcard
  certificates cover one label even when routing can match several. Unknown SNI
  receives no default certificate. See [ordered source names](ADR_SOURCE_NAMES.md).
  An HTTPS `public_origin` now rejects every plaintext request with 421 before
  static, proxy, FPM or redirect handler admission. This includes ACME paths;
  no automatic HTTP redirect/challenge exception is inferred. Use a separately
  isolated HTTP challenge/redirect service if required. SNI/host checks remain
  mandatory for TLS requests.
- Site `listeners = ["listener-name"]` optionally restricts both request routing
  and TLS SNI ownership to distinct named configured listeners. Omission retains
  the existing all-listeners behavior. An explicit list must contain 1..32
  distinct known names; an empty list does not mean all listeners. The same DNS
  name may belong to separate sites only on disjoint listener sets. This permits
  an HTTP redirect site and a separate HTTPS application site without exposing
  HTTPS content on plaintext. A TLS listener offers only its bound sites' keys;
  SNI/Host agreement is checked within that listener. Equivalent TLS listener
  cohorts share their resolver/config instead of duplicating retained keys.
- Site `merge_slashes` (default false) collapses repeated separators after target
  safety validation and before routing/decoded file selection. It leaves raw URI
  query/original-target forwarding intact. Converted native sites enable it for
  the qualified source On/default policy; explicit Apache fallback keeps it off.
- `public_origin`: http(s) origin with a hostname owned by this site, optional
  valid nonzero port, no userinfo/query/path beyond `/`. HTTPS requires TLS
  material; every site selected by an HTTPS listener requires it. An explicitly
  HTTP-bound site does not need a key merely because another listener uses TLS.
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
- `tls`: distinct absolute `certificate` and `key` paths, plus optional absolute
  `chain_certificate` for a separate PEM intermediate chain. Optional
  `http_protocols = "http1"` restricts this site's TLS ALPN to HTTP/1.1;
  default `"http2_http1"` prefers HTTP/2 then HTTP/1.1 regardless of client
  ordering. Clients without ALPN use HTTP/1; incompatible nonempty offers fail.
  Cleartext HTTP/2 is unsupported. See [protocol selection](ADR_TLS_HTTP_PROTOCOLS.md).
  The primary file
  starts with the leaf; additional certificates are appended in supplied order,
  omitting exact duplicates already present. Combined certificate PEM input is
  limited to 1 MiB. Every material path, including the separate chain, must stay
  outside every static document root. Preflight checks certificate validity dates,
  key/certificate agreement and site DNS coverage using Rustls/ring and X.509
  parsing. It does not verify issuer signatures or build/reorder the chain;
  qualify a handshake with clients that trust the intended root. Doctor reports
  the earliest expiry across both files. Private-key files must have no world permissions or group-write
  permission; 0600 and controlled group-readable 0640 are accepted. The bounded
  PEM read uses one allocation, rejects observed file changes and zeroizes the
  temporary buffer on every exit path. This does not promise erasure of all
  provider/process-memory copies. Diagnostics emit no key bytes or parser excerpts.
  Keys must be unencrypted; no passphrase helper/prompt is invoked. Frontend
  resumption is bounded by `[limits.tls_sessions]` (defaults: 256 global entries,
  1048576 charged bytes, 300 seconds), with fresh namespaces on successful reload.
  Zero entries disables resumption. Stateless tickets and early data are disabled.
  See [TLS lifecycle](ADR_TLS_LIFECYCLE.md) for ranges, cleanup and memory scope.
- Optional site `client_ip = { header = "cf-connecting-ip", trusted_proxies =
  ["203.0.113.0/24"] }` permits only the listed socket peers to supply client
  identity. The example network is for documentation, not a Cloudflare allowlist.
  Networks must be canonical, unique, explicit nonzero CIDRs (1..256); there is
  no DNS lookup or implicit trust-all default. Supported header names are
  `cf-connecting-ip`, `x-real-ip` and `x-forwarded-for`. The first two accept one
  IP, while XFF traverses up to 16 addresses right to left, stopping identity
  replacement at an untrusted hop. Trusted header input is limited to 1024 bytes;
  duplicates, malformed addresses and excessive chains return 400. Untrusted
  senders' identity headers have no effect. IPv4-mapped addresses normalize to
  IPv4. Intranet IPv4, unspecified/multicast/reserved IPv4 and IPv6 outside
  2000::/3 cannot replace identity; this feature does not implement Apache
  `RemoteIPInternalProxy`. Site/route access and forwarded/FastCGI client metadata
  use the resolved identity. Connection/request admission and tarpit reputation
  retain the physical peer. Transport scheme and remote port still come from
  the socket. Raw forwarding/Cloudflare identity fields, including underscore
  aliases, are stripped before upstream headers are reconstructed. Trust range
  changes require a validated transactional reload; maintain ranges externally.
- Routes: exactly one `exact` or `prefix` plus nested `handler`. Paths must start
  with `/` and contain no controls, percent escapes, query/fragment, backslash or
  dot segments; they are canonical configuration patterns, not raw request URLs.
  Optional `hosts = ["alias.example"]` contains at most 64 unique literal DNS
  names explicitly listed among this site's names. Wildcard filters, ports,
  trailing dots and unowned names fail validation. Matching uses the normalized
  request name after listener/site/SNI ownership checks, ignoring forwarding
  headers. Matching host-filtered routes precede unrestricted routes, including
  a more specific unrestricted path. Within each class, precedence is exact, then
  longest matching prefix, then explicit `/`; no match returns 404. Same-type
  duplicate paths need disjoint host filters; one unrestricted fallback is
  allowed. A selected handler/access failure never tries a fallback route.
  Whole-site Apache fallback cannot use a host filter. Prefixes use
  segment boundaries by default. An explicit proxy prefix route can choose
  `prefix_match = "literal"` for byte-prefix behavior; other handlers and exact
  routes cannot choose that mode.
  A request's routing spelling and its once-decoded path with repeated separators
  collapsed must select the same route. A disagreement returns 403 before handler
  or upstream admission, including when either spelling has no matching route.
  This prevents escaped characters and extra slashes from bypassing a route guard;
  it can also reject aliases of an otherwise allowed route. Forwarded target modes
  retain their existing spelling when both selections agree. Automatic static
  indexes must select the directory request's same route using the same matched
  name; an index with a separate
  route returns 403 through the directory URL. Trailing separators require an
  actual directory and cannot turn a regular file into an alternate URL.
- Handler variants: `kind = "proxy"` plus HTTP `upstream`; `static` plus absolute
  `root` and plain nonhidden `index` filenames (default `index.html`; empty disables indexes);
  `fastcgi` plus FPM `upstream`, absolute `.php` `script`, URL `script_name` and
  optional `path_info` (false); `deny`; `redirect` plus `location` and allowed
  status (301/302/303/307/308, default 308). No handler fallback on error is implied.
  `apache_fallback` plus HTTP `upstream` is an explicit whole-site delegate: one
  `/` prefix route, backend authority matching public_origin and all selected listeners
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
  Optional proxy `path_prefix = "/backend/"` replaces the matched route prefix;
  it requires an explicit ASCII unreserved prefix route and canonical targets.
  The resulting path is checked again for canonical and protected-resource policy
  before upstream dispatch. Optional `reverse = [{from = "http://127.0.0.1:3000/backend/",
  to = "/app/"}]` rewrites matching absolute Location, Content-Location, URI and Destination
  response references to the configured public origin plus the replacement path.
  At most 32 literal reverse mappings qualify; queries/fragments and repeated
  values are preserved under header budgets. Bodies, cookies and other response
  fields are not rewritten. See [proxy path semantics](ADR_PROXY_PATH_CONVERSION.md).
  Proxy and Apache fallback WebSockets require `websocket = true` on the route; the default is false.
  A disabled route rejects a WebSocket upgrade before upstream admission.
  Generated ordinary-HTTP proxy mappings explicitly keep upgrades disabled until
  their source policy and application behavior are qualified.
  Static also accepts `mime_types` extension-to-type mappings (max 4096),
  `cache_control` (default `no-cache`) and `utf8_text` (default false; opt in only for roots known to contain UTF-8
  text/JavaScript). File bytes are never transcoded. MIME overrides retain their
  exact configured charset. Extension keys are 1..32 UTF-8 bytes containing
  Unicode alphanumeric characters or `-`, `_`, `.`, `+`, with ASCII uppercase
  forbidden. Lookup folds ASCII case only; Unicode case remains byte-exact.
  Dotted keys are literal and do not enable compound-suffix matching. Values are at most
  1024 bytes. Index lists are capped at 16. TLS material and runtime directories must
  stay outside static roots, including after canonical resolution.
  Static `strip_prefix = true` maps a non-root literal ASCII prefix route to its
  root directory: prefix `/assets` and root `/srv/shared` serve
  `/assets/site.css` from `/srv/shared/site.css`. The default is false and keeps
  the complete URL path beneath root. Exact routes cannot strip a prefix. Index
  and Markdown policy checks use the full public URL, including the mount;
  directory redirects retain it. Roots remain directory capabilities with the
  same symlink, protected-resource and secret-root checks. This field does not
  automatically convert source Alias/ScriptAlias rules or enable CGI.
  Linux file resolution requires permitted `openat2` support (kernel 5.6 or a
  suitable backport). Complete relative paths use BENEATH/NO_MAGICLINKS/
  NO_SYMLINKS confinement under retained roots; unavailable or filtered support
  fails closed. Root aliases must be mapped to approved real paths. Kernel path
  lookup limits can produce404 even within the configured HTTP target budget;
  these failures never dispatch PHP. See
  [ADR_CONFINED_FILE_RESOLUTION.md](ADR_CONFINED_FILE_RESOLUTION.md).
  `representation.deny_cgi_sources = true` optionally denies selected regular
  files containing a case-insensitive `.cgi` extension anywhere in the basename,
  including compound names, directory indexes and Markdown alternates, before
  payload reads. It defaults true (explicit false allows intentional source
  downloads), applies to static PHP fallback too, and adds
  no interpreter. See [disabled CGI source denial](ADR_DISABLED_STATIC_CGI.md).
  Optional `representation` selects `mime_mode` (`guess` default, `last_extension`
  closed map, or `apache_extensions` rightmost recognized suffix), literal
  `default_type` (default application/octet-stream), `directory_redirect_status`
  (301 or default 308), `directory_redirect_authority` (`configured` default or
  `validated_name`), `etag` (default true; native weak metadata validators) and
  `cache_control` (default true, controlling emission of the configured cache
  field). Disabling ETags preserves wildcard/date preconditions and conservative
  If-Range fallback. MIME values/defaults are complete literal types; ordinary file
  bytes are never transcoded. Optional `representation.markdown_html` explicitly
  renders selected `.md` files with bounded CommonMark parsing and relative HTML
  wrappers. Its HTML output uses no-store and ignores ranges, while higher-quality
  `Accept: text/markdown` or exact `?raw` retains raw static serving. See
  [native Markdown HTML](ADR_NATIVE_MARKDOWN_HTML.md) for limits, ownership and
  source-compatibility boundaries. Static conversion selects its explicit representation
  profile; see [ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md).
  Directory redirects retain the configured origin scheme and port. The opt-in
  `validated_name` policy substitutes only the normalized DNS name already matched
  to this site/listener, including an owned alias or wildcard name. Client ports
  and forwarding headers never select the redirect destination. Both policies
  preserve the validated path/query and bound Location by the request-target and
  response-header budgets; overflow returns 500 without a partial Location.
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

  Redirect `authority_policy` defaults to `configured`. Explicit `validated_name`
  replaces only the target DNS name with the already matched request name,
  retaining the configured scheme, numeric port, path, query and fragment.
  The absolute HTTP(S) base must name an explicit literal owner in `sites.names`.
  Client Host ports and forwarding headers are never reflected. Wildcard/alias
  selection and SNI/H2 ownership checks still apply; unmatched names cannot select
  the redirect. Expansion remains subject to the same target/header ceilings.

  FastCGI also accepts `authorization` (default false), controlling whether
  Authorization becomes HTTP_AUTHORIZATION. Only the configured `script_name`
  matches; with `path_info = true`, a slash-delimited suffix can become PATH_INFO.
  An unrelated URL never selects another script. The ordinary path/source and
  site/route guards still apply. No extension discovery or script-source fallback.
  Explicit `front_controller = true` sends every accepted URL selected by that
  route to its one configured script, retaining the canonical request URI/query
  and fixed SCRIPT_NAME/SCRIPT_FILENAME with empty PATH_INFO. It requires a .php
  script_name and path_info=false. Omission retains fixed entrypoint matching.
  Static assets use explicit static routes or the opt-in existing-file policy
  below. Arbitrary PHP discovery and .htaccess interpretation remain unsupported.
  A removed or inaccessible controller still fails before contacting FPM.
  Optional `static_fallback = { index = ["index.php", "index.html"] }` first
  selects existing resources under the explicit `document_root`. It requires
  `front_controller=true`, `request_buffering=true`, and a script path equal to
  that root joined with `script_name`. `index` is required (an empty list is
  allowed); only the configured controller may be a script index. The table
  also accepts static `mime_types`, `cache_control`, `utf8_text` and
  `representation`, with the ordinary defaults and bounds.
  Existing regular assets use the native static handler, including ranges,
  validators, Markdown opt-in and directory redirects, with zero PHP acquisition.
  A missing path or the exact configured controller dispatches to PHP. Other
  existing scripts, protected files, special files, symlinks, permission errors
  and conflicting index routes never fall through to PHP. Not-a-directory errors
  return 404 without fallback. Existing directories without a usable index remain
  denied; uploads to ordinary static files return 405. Explicit native routes
  still take precedence. Authentication and file selection run before body/
  100-continue/upstream work, with bounded selection time and blocking permits
  retained by physical work through cancellation. See
  [ADR_STATIC_FASTCGI_FALLBACK.md](ADR_STATIC_FASTCGI_FALLBACK.md).
  Optional `document_root` selects a normal absolute no-follow directory for CGI
  metadata; it defaults to the script parent and does not choose the script.
  FastCGI `authority_policy` defaults to `configured`: HTTP_HOST and reconstructed
  forwarding authority use the configured public origin. Explicit
  `validated_request` preserves the already matched request authority, including
  aliases and a permitted public port. Unexpected ports are rejected before
  body/upstream acquisition; forwarding headers cannot supply the authority.
  Independent `server_name_policy` defaults to `configured`; `validated_name`
  uses the normalized DNS name already matched to the listener/site for
  SERVER_NAME. SERVER_PORT still comes from the configured public origin, and
  HTTPS/scheme from the actual connection. These policies never choose a script,
  document root, upstream socket or environment-variable template.
  `request_buffering` defaults false. True collects even known lengths before
  contacting FPM, using finite storage/lifetime/concurrency limits and waiting
  for validated frontend termination/trailers. Known-empty inputs wait for that
  termination without allocating a disk spool; zero Content-Length alone does
  not permit early PHP acquisition on an unfinished HTTP/2 stream.

Site and route tables can each contain an `access` table with optional `allow`
and default-empty `deny` CIDR arrays (at most 256 entries each). Deny matches
take precedence. Omitted `allow` imposes no additional restriction; an explicitly
empty `allow = []` denies all. Both site and selected route guards must pass,
before 100-continue or handler work. Networks must have zero host bits; mapped
IPv6 CIDRs are rejected. IPv4/IPv6 families remain explicit. Guards use the
normalized socket peer unless an explicit site `client_ip` policy validates the
configured identity header against its trusted physical peer. Forwarded headers
alone grant no trust. Connection/request admission quotas still use physical peers.

More than one `Authorization` field is rejected with 400 on H1/H2 before site,
authentication, body/100-continue or handler work, including Apache fallback.
This mandatory guard counts occurrences; a single Digest value containing commas
remains valid. Application authentication grammar is still the application's
responsibility. See [Authorization admission](ADR_PROXY_AUTHORIZATION_ENVIRONMENT.md).

Sites may additionally restrict literal URL prefixes to local clients:

```conf
# Inside a `site` block:
url_access /internal local
```

`url_access` defaults to empty. `local` allows an effective client IP in IPv4
127/8, IPv6 ::1, or equal to the accepted socket's actual local IP. IPv4-mapped
IPv6 is normalized; IPv6 self-address equality also requires the same scope ID.
This uses the same explicit trusted `client_ip` policy as
CIDR access; it never trusts Host, DNS or arbitrary forwarding headers. Matching
uses exact paths or segment prefixes: `/internal` covers `/internal/a` but not
`/internal-other`; `/internal/` does not cover bare `/internal`.

At most 32 distinct rules per site and 4096 per configuration are allowed. Prefixes
are at most 1024 bytes and contain only unreserved ASCII characters and `/`, without
repeated slashes or dot segments. `require = "all_denied"` rejects matching requests,
including local clients. Denial rules additionally support `match_kind = "exact"`
(whole path), `"literal"` (byte prefix), or `"hidden_segments"` (any path segment
starting with a dot; requires prefix `/`). The default `"prefix"` uses the segment
boundaries described above. Optional `case_insensitive = true` performs ASCII case
folding for denial rules except hidden segments. Local guards retain the default
case-sensitive segment matcher. Distinct selectors may share a prefix; identical
rules are rejected. All matching guards must pass. Routing and decoded resource paths must
agree on every guard, otherwise 403; `merge_slashes` explicitly normalizes both.
Guards precede route selection, redirects, generated agent metadata, authentication,
100-continue and upstream/file dispatch on HTTP/1 and HTTP/2. Rejected guards do
not inherit selected-route response headers. Site/route CIDR access still applies.
Changes reload transactionally. This is native policy, not automatic conversion
of Apache authorization merging; see [ADR_URL_LOCAL_ACCESS.md](ADR_URL_LOCAL_ACCESS.md).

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

## Explain and compare routes

Use a synthetic request to inspect a listener and route before deployment.
These two commands read native configuration and print JSON. They never open a
service connection, load deployment credentials, replay traffic or reload the server.

```console
zubioctl explain --config config/zubio.example.conf --listener local-http --host corex.example.test --peer 192.0.2.1 --target /
zubioctl diff --config /etc/zubio/current.conf --candidate /etc/zubio/next.conf --cases requests.json
```

The bounded `requests.json` file accepts 1 through 256 requests and at most
256 KiB. Each row describes an unauthenticated, bodyless request. Supply the
physical peer IP and the public Host, including an explicit public port if
needed. Use an origin-form target. The default method is GET. The model
assumes a matching TLS name on HTTPS listeners and no forwarding headers.

```json
[
  {"listener":"local-http","host":"corex.example.test","peer":"192.0.2.1","target":"/"},
  {"listener":"local-http","host":"app.example.test","peer":"192.0.2.1","method":"HEAD","target":"/private/"}
]
```

Look at `blocked_by` first. The selected handler describes the configuration
even when access is blocked. A null `local_status` leaves the response open.
`runtime_checks` lists unresolved work. A static path or fixed script is a
candidate. Existence, directory indexes, rewrites, resolved access, read-only
markers, actual cache headers and upstream behavior require runtime checks.
The byte fields give unit charges for planning. Reusing an idle pool member
does not add another socket reservation.

`diff` compares these decisions, identifies cases by position starting at 1
and reports listener, runtime and global limit changes that require restart.
Exit 0 means no observed changes in these fields, 1 indicates changes,
2 indicates invalid invocation and 3 indicates unreadable or rejected inputs.
No difference on a finite sample establishes equivalence. In particular,
changing an endpoint behind an unchanged upstream name, changing a redirect
query or editing an untested branch can escape detection. Follow up with
`check` and [behavioral verification](VERIFICATION.md). Treat the output
as private because it can contain configured paths, names and policies.
Use synthetic paths and queries without secrets.

## Development resource defaults

### Planning and diagnosing admission

`zubioctl capacity --config PATH [--clients N] [--requests N] [--upstreams N] [--grown-http2 N] [--json]`
reads and validates the configuration without checking deployment resources
or contacting a service. Counts default to zero. Count every frontend socket,
every ordinary active request (including each active HTTP/2 stream) and every
upstream socket, including idle pool members. Use `--grown-http2` for the
subset of clients with expanded upload windows, including idle clients.
The command checks global counts, the buffer ceiling and the growth budget.
It exits 1 if any are exceeded or the config is
invalid, 2 for invocation errors and 3 for read errors. An exact fit leaves
no spare capacity for additional buffers.

The base charge for either socket is twice the header limit plus twice the
stream buffer. Each ordinary request adds two stream buffers. With defaults,
128 client sockets, 32 active requests and 32 upstream sockets reserve 34 MiB.
The three separate ceilings reported by `capacity` and `doctor` assume idle
clients alone, one request per client, or one request and one upstream per
client. The output names one limiting resource per ceiling. Those ceilings
assume base windows and omit constraints such as peer limits, worker queues, pool
limits and extra storage. A byte reservation is an admission charge. Use host
measurements to size resident memory, kernel buffers and tmpfs spooling.

`zubioctl diagnose --config PATH` summarizes the running daemon's private
`status` counters. Compare successive readings during an incident. The
`admission_rejections` object records the first failed connection, peer,
handshake, request, upstream socket, base buffer or
[FastCGI storage admission](#fastcgi-peer-limits-and-queueing) check. Worker
handoff failures retain their separate counter. These counts are cumulative
since process start, including across reloads. They do not measure unique clients
or all HTTP errors. In particular, pool waits, application errors and handshake
failures after admission are separate. A daemon without these counters requires
a matching upgrade for `diagnose` to work.

### Optional HTTP/2 upload window growth

The default window remains `stream_buffer_bytes`. To allow larger uploads
to make progress across longer round trips, set both global limits and
restart. For example, with the default 64 KiB stream buffer, this permits up
to 64 connections to hold 64 KiB each from a shared 4 MiB allowance.

```conf
limits {
    http2_upload_window_bytes 131072
    http2_upload_budget_bytes 4194304
}
```

After an unfinished streaming upload passes one initial window of data
through body checks and into the bounded upload channel, Zubio can raise
both the stream and connection receive windows. The connection window
caps the aggregate credit across all streams. Zubio first reserves the
difference from **both** the upload allowance and `buffered_bytes`. If
either is full or the peer has yet to acknowledge the initial settings,
the connection keeps its original windows. Growth gets one attempt per
connection. HTTP/1, the HTTP/2 send buffer and body size limits are unchanged.

Credit already advertised to the client cannot be withdrawn immediately.
The reservation stays through stream resets and idle reuse until connection
teardown. In private status, `http2_upload_reserved_bytes` is included in
`buffer_reserved_bytes`. The cumulative `http2_upload_growth_skipped` counter
records unsuccessful growth attempts. These do not reject requests.
Leave headroom for other sites, particularly with many long-lived connections.
See [RFC 9113 §5.2.3](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.2.3).

### Isolating busy sites

Both controls are optional. A site may specify `limits { active_requests 24 }`
to cap ordinary active requests shared by its aliases and workers. Every active
HTTP/2 stream counts separately. Long responses and upgrades retain their
charge until the request lease ends. The cap must be positive and no larger
than global `active_requests`. A full site returns 503 and increments
`admission_rejections.site_requests`. The control does not reserve a guaranteed
share for other sites or cover handshake admission, idle sockets or the
separate tarpit budget.

Site counters survive compatible reloads. Changing a capped site's position,
names, listener bindings or limit, adding a cap or removing it requires a
restart. `zubioctl diff` reports these changes.

Enable `idle_pool_pressure true` in global `limits` to reclaim idle HTTP
backend sockets when either free upstream slots or free buffer bytes falls
below 10%. One process-wide task checks every 25 ms and aims to restore
20% headroom. It rotates through up to 16 pools and retires up to four idle
sockets per tick. Busy pool locks are skipped. The socket driver releases
its permits on teardown, so the first request can still encounter a full
budget. Active exchanges are never interrupted by this cleanup.

Watch `idle_pool_retirements`, pool connects and reuses in private status.
Repeated retirement can increase connection setup work, especially for TLS.
Leave this off when the existing retention policy provides enough headroom.

### Limits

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
| idle_pool_pressure | false | opt-in bounded retirement under socket or shared buffer pressure |
| per_peer_connections | 32 | sockets per observed peer |
| per_peer_requests | 32 | active requests per observed peer |
| handshakes | 128 | concurrent TLS handshakes |
| per_peer_handshakes | 4 | concurrent TLS handshakes per observed peer, capped by handshakes and per_peer_connections when omitted |
| http2_streams_per_connection | 16 | concurrent HTTP/2 streams |
| http2_upload_window_bytes | 0 | optional receive target in bytes, 64 KiB through 1 MiB and greater than stream_buffer_bytes |
| http2_upload_budget_bytes | 0 | shared extra credit (u64), at least one increase and at most buffered_bytes. Zero for both fields disables growth |
| header_bytes | 32768 | bytes |
| header_count | 96 | fields |
| request_target_bytes | 8192 | bytes |
| body_bytes | 16777216 | bytes, u64 |
| stream_buffer_bytes | 65536 | bytes |
| buffered_bytes | 67108864 | aggregate bytes, u64 |
| spool_file_bytes | 16777216 | per spooled upload, further capped by body_bytes |
| spool_bytes | 536870912 | aggregate reserved disk bytes, u64 |
| spool_uploads | 32 | concurrent spool files, including explicitly buffered known lengths |
| fpm_buffered_responses | 32 | concurrent buffered FastCGI responses, memory or disk; 0 disables admission |
| spool_timeout_seconds | 60 | absolute spool lifetime through collection/replay |
| handshake_timeout_seconds | 10 | seconds |
| header_timeout_seconds | 10 | seconds |
| progress_timeout_seconds | 30 | seconds |
| idle_timeout_seconds | 30 | seconds |
| shutdown_timeout_seconds | 30 | seconds |

Upload policy is inherited from `[limits.upload]` through
`[sites.limits.upload]` to `[sites.routes.upload]`. Each override may specify only
the fields it changes:

| Upload field | Default | Valid range |
| --- | ---: | --- |
| max_duration_seconds | 300 | 1..86400 seconds |
| min_rate_bytes_per_second | 1024 | positive u32 |
| rate_window_seconds | 10 | 1..60 seconds |

The absolute clock starts when body consumption begins and ends only after
validated body completion. The rate is evaluated once per second after the
initial window, using payload bytes in the preceding complete seconds. Encoded
framing, empty DATA frames and connection-level activity do not count. Bounded
history uses 61 counters per request. Server/backend channel waits pause rate
accounting but never extend the absolute wall-clock deadline. The existing
progress timeout also applies. All frontend body readers share this policy,
including static draining, proxy streaming and buffered/live FPM input. Spool
lifetime limits continue to apply separately. Expiry closes HTTP/1 or terminates
the affected HTTP/2 request, cancels physical upstream work and discards spools;
running blocking jobs retain their reservations until they actually finish.
Response-stream lifetime and sparse SSE semantics are unchanged.

HTTP/2 also enforces `header_timeout_seconds` across incomplete HEADERS and
CONTINUATION sequences, independent of other active streams. A constant-memory
transport observer tracks only frame envelopes; `h2` remains authoritative for
protocol and HPACK validation. A stalled partial frame envelope is also bounded.
The connection closes on expiry, releasing all of its streams. Byte drips and
repeated continuation frames cannot renew this deadline.

Validation requires peer connections ≤ global connections, target bytes ≤ header
bytes ≤ per-stream buffer bytes ≤ global buffered bytes. Peer requests/handshakes/HTTP2 streams must fit their containing count limits.
Header bytes are restricted to 1024..65536, header count to 96, stream buffers to
16384..1048576 and connection/request counts to 100000. The aggregate buffer
budget is a conservative reservation for payload/protocol buffers, not a bound
on total RSS, allocator overhead or every TLS/library allocation.
Static seek/read jobs share the runtime blocking quota. Their permits survive
waiter cancellation; read-buffer reservations follow the actual bytes, including
clones retained by HTTP/2 queues. The supplied systemd profile adds independent
process/cgroup limits; see [resource qualification](DAEMON_HARDENING.md).

| `[upstreams.pool]` field | Default | Unit/policy |
|---|---:|---|
| connections | 32 | active plus idle sockets; ≤ front/upstream connection budgets |
| idle_connections | 8 | 0 allowed; ≤ pool connections |
| waiting_requests | 32 | Maximum simultaneous waiters per pool, including FastCGI peer waits. Zero disables waiting. |
| wait_timeout_seconds | 5 | Seconds of queue time per request, shared by FastCGI peer and socket waits |
| connect_timeout_seconds | 5 | seconds |
| idle_timeout_seconds | 15 | seconds |
| max_age_seconds | 300 | seconds |
| max_requests | 1000 | completed requests per connection |
| reuse | true | false requires zero idle connections |

FastCGI requires `reuse = false` and `idle_connections = 0` for its
single-request-per-connection implementation. Spool files are limited to
1 byte..2 GiB each, with a containing aggregate budget up to 1 TiB and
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

## Precompressed static releases

Keep a read-only public release and a separate, private directory for its
manifest and encoded files. Choose a new directory for every build. The
offline Python 3 builder accepts explicit relative paths under the public
root. It generates gzip, optionally Brotli with the Python `brotli` module,
and verifies that each decoded body equals the original. No compression
library runs inside the server.

```console
python3 scripts/build_asset_manifest.py --root /srv/www/v32 --output /srv/packs/v32 --brotli app.js style.css
```

```conf
route /assets/ {
    static "/srv/www/v32" {
        strip_prefix true
        asset_manifest "/srv/packs/v32/manifest.json"
        cache_control "public, max-age=3600"
    }
}
```

The public root, input directories and files must have all write bits
cleared before building. Use trusted local paths without symlinks. Build
as the account that will read the pack. The private directory and files
default to modes 0500 and 0400. Use root or service ownership, keep the
private tree outside all web roots and keep each release unchanged from
build through final drain. File identity includes device, inode, length,
modification time and change time. Copying, touching or changing permissions
afterward can invalidate the manifest. Build on the deployment filesystem.
A failed build may leave a partial directory. Only publish a successful
release after `zubioctl check`.

The manifest is trusted release metadata. The daemon checks file identities
on preflight and generation preparation, then checks opened files on each
lookup. A stale release fails preparation. A changed listed source or selected
variant fails the request with 503. These checks rely on read-only deployments,
including during transmission. Keep old directories until prior generations
drain. A build accepts 1–2048 files of 1 byte to 16 MiB each. Each manifest
is bounded to 1 MiB, with up to 4 MiB of manifest input across all routes
in one generation. Decoded indexes use additional memory and coexist during
reload. Routes without the directive do no manifest or variant I/O.

Absent or empty Accept-Encoding selects identity. Supported codings use
quality weights with Brotli preferred over gzip at equal weights. An
explicit exclusion overrides a wildcard. An unacceptable selection returns
406. Negotiation preserves the original type, adds Vary for Accept-Encoding
and evaluates validators and byte ranges on the selected bytes. Listed
representations use distinct strong tags when ETags are enabled. Unlisted
files keep their ordinary weak tags.

For versioned URLs only, the builder's `--immutable` flag requires every
filename to include the full lowercase SHA-256 of the original as a
dot-separated component. The server appends `immutable` only when that
fingerprint is also in the requested filename and the configured cache
policy has a positive `max-age` without `no-cache` or `no-store`. Access
restrictions still enforce private response protections.

## Optional static Markdown and agent policy

Static negotiation is disabled by default. Enable
`markdown_variants true` in a static handler's `representation` block.
An explicitly acceptable `text/markdown` offer can select a `.md` sibling for
an `.html`/`.htm` URL, or the matching configured HTML directory index. Default
`index.html` maps to `index.md`. No User-Agent classification is used. Weighted
Accept values, wildcards and MIME parameters are compared with the configured
fallback MIME; equal quality retains the normal representation. A Markdown
file can be selected when the corresponding HTML file is absent. Missing Markdown
falls back to the normal handler result unless `html_to_markdown true` enables
conversion of static UTF-8 HTML. Enable `format_query true` for `?fmt=md` and
`?fmt=html` overrides. Both options default to false. See
[on-demand HTML conversion](AGENT_SERVING.md#on-demand-html-conversion) for
`conversion_input_bytes`, `conversion_output_bytes`, caching and examples.

Both the original implicit index URL and Markdown URL must select the same
native route. A denied/differently routed Markdown sibling is not probed and
cannot supply alternate content. Symlinks/special files fail closed under the
same descriptor-relative open checks. `Vary: Accept` is retained across normal,
conditional, redirect and error responses and response-header rules. Markdown
variants have distinct weak ETags, UTF-8 Markdown content type, and the existing
HEAD/range/conditional behavior. Direct `.md` URLs retain ordinary static policy.

Optional `[sites.agent_policy]` generates `/llms.txt` and
`/.well-known/llms.txt` in memory. Fields are required `title`; optional
`description` (empty default), `markdown_paths`/`documentation_paths` (empty
defaults), `requests_per_minute` and `token_budget`. Text is bounded and escaped;
links use explicit canonical local paths and the configured public origin.
Crawl/token budgets are advisory metadata, with no implicit rate enforcement.

The feature publishes configured metadata after site and any matching route
access/deny/tarpit policy. With no matching route, site policy governs the two
explicit generated endpoints. They are served without invoking the underlying
static/proxy/FPM handler; generated metadata does not inherit application-session
authentication. Unrelated protected paths remain blocked. Whole-site Apache
fallback rejects this opt-in. Route/site changes reload transactionally; disabling
the block restores ordinary routing. No files are created and links are not
fetched. Generated output is at most 16 KiB per site and 1 MiB per generation.

See [AGENT_SERVING.md](AGENT_SERVING.md) for examples, complete bounds, limitations
and artifact-specific validation.

## Optional tarpits and canaries

Tarpits are disabled by default (`limits.tarpit.concurrency = 0`). Enable a
bounded separate pool with `[limits.tarpit]`, then explicitly configure native
`handler = {kind = "tarpit", tag_peer = true}` routes for unused canary paths.
Omit `tag_peer` for a tarpit with no reputation side effect. No canary routes
are installed automatically. This uses observed socket IPs, with per-site TTL/LRU
reputation; forwarding and User-Agent headers cannot set identity. Shared NAT or
proxy identities require deliberate policy selection.

Tarpits have separate slot/peer/buffer admission and a hard lifetime; they consume
no ordinary request/upstream/spool/file-work quota. Their frontend connections
remain globally accounted for. Bodyless requests receive a finite 403 body drip;
HEAD/body-bearing requests receive an immediate empty denial, with no body drain
or 100 Continue. Saturation returns 429. Successful reload/stop cancels active
tarpits. Global tarpit policy changes require restart. Existing access, transport,
framing and path guards remain ahead of admission.

See [TARPITS.md](TARPITS.md) for complete bounds, examples, trust limitations,
operator counters and release/resource evidence. Doctor exposes the per-stream
reservation when enabled; private status separates tarpit and ordinary usage.

## Initial runtime

See [ADR_HTTP_PROTOCOLS.md](ADR_HTTP_PROTOCOLS.md) for the maintained codecs.
The example uses placeholder endpoints that must be replaced with actual local
resources. Prepare the private runtime directory as the service user, then:

```console
zubioctl check --config /absolute/path/zubio.conf
zubio run --config /absolute/path/zubio.conf
zubioctl status --config /absolute/path/zubio.conf
zubioctl reload --config /absolute/path/zubio.conf
```

`run` binds all listeners before accepting work. Static GET/HEAD uses anchored
directory descriptors and no-follow component opens; symlinks, special files,
script source and protected paths are denied. It streams files with fixed-size
buffers, weak metadata ETags, conditional requests and single byte ranges.
Protected suffixes include `.save`, `.sql.gz`, `.log` and `.env`, even on
non-dot filenames such as `application.env`; these guards also precede native
proxy/FastCGI dispatch. Existing public URLs using those suffixes require review.
Malformed/multiple ranges return the full representation; unsatisfiable valid
ranges return 416. HEAD ignores Range. Metadata ETags are weak, and filesystem
dates have no same-second mutation history: If-Range with either receives a full
200. Timestamp age alone is not strong origin evidence; see
[RFC 9110 §8.8.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.2.2). Directory redirects use the configured
public origin and preserve query bytes. There is no directory listing.

Private status reports the earliest chain expiry timestamp and whether it is
within 30 days; readiness becomes false after that expiry. This does not renew a
certificate or clear the required renewal/reload rehearsal.

TLS accepts explicit SNI only, with TLS 1.2/1.3 and per-site ALPN selection
(`h2`/`http/1.1` by default, or HTTP/1.1 only). Each request
checks authority ownership; cross-site requests return 421, while aliases within
the handshake-selected site work. Reload retires existing persistent connections
and sends HTTP/2 GOAWAY, permitting active work to finish within the shutdown
deadline. It does not reuse an old TLS identity for newly assigned site names.

Status also reports `frontend_workers`, `workers` (per-worker `id`, `queued`,
`active`, cumulative `accepted`), `handoff_rejected` and `worker_failed`.
Worker counts are observational snapshots; global semaphore counters determine
admission. A full handoff closes the already admitted socket and returns its
reservations. Queue time counts toward initial header/TLS deadlines. An
unexpected worker exit cancels the whole service and exits unsuccessfully.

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

Optional native logging controls:

```conf
logging {
    # Structured redacted JSON request events on stderr/journald (default: true).
    access true

    # Optional Apache-compatible file access log (default format: vcombined).
    access_log "/var/log/zubio/access.log" {
        format vcombined
        include_query false
    }

    # Optional Apache 2.4-style file error log.
    error_log "/var/log/zubio/error.log"
}
```

`access` defaults to `true` and controls whether `request` and `request_rejected`
events are emitted to the bounded JSON stderr/journald stream (`false` suppresses
per-request stderr events while preserving counters and lifecycle/error diagnostics).

`access_log` and `error_log` are optional, strictly opt-in file sinks written on a
single dedicated non-blocking background thread (`zubio-log`, 4,096-line bounded
lossy queue) so slow disk I/O never stalls request workers. When neither is
configured, no log writer thread or log file descriptors are created.

Supported `access_log` formats:

- `vcombined` (default on global `logging.access_log`):
  `%v:%p %h %l %u %t "%m %U[?%q] %H" %>s %b "%{Referer}i" "%{User-Agent}i"` —
  compatible with Apache `vhost_combined` and `goaccess --log-format=VCOMBINED`.
- `combined` (default on per-site `access_log`):
  `%h %l %u %t "%m %U[?%q] %H" %>s %b "%{Referer}i" "%{User-Agent}i"` —
  compatible with Apache `combined` and `goaccess --log-format=COMBINED`.
- `common`:
  `%h %l %u %t "%m %U[?%q] %H" %>s %b` —
  compatible with Apache `common` and `goaccess --log-format=COMMON`.

Timestamps are UTC (`[DD/Mon/YYYY:HH:MM:SS +0000]` for access logs;
`[Day Mon DD HH:MM:SS.uuuuuu YYYY]` for Apache 2.4 error logs). Client IP (`%h`)
uses Zubio's already-resolved trusted `client_ip` policy (or the socket peer on
pre-site rejections). `%l` and `%u` are always `-` (credentials/user identities
are never written). All untrusted strings are escaped with Apache
`ap_escape_logitem` rules (`\"`, `\\`, `\r`, `\n`, `\t`, `\xHH`) and length-capped
to prevent log injection and memory amplification.

Error logs omit query strings even when access logs include them.
Access logs strip query strings by default (`include_query false`,
emitting `%U` path-only) so magic links, OAuth codes and auth tokens do not hit
disk inadvertently. Query logging can be opted in or overridden per scope:

```conf
site "blog.example.test" {
    origin "https://blog.example.test"
    # Optional per-site file override (or `access_log off` / `error_log off`):
    access_log "/var/log/zubio/blog.access.log" {
        format combined
        include_query true
    }
    error_log "/var/log/zubio/blog.error.log"

    # Override query logging for a specific route (e.g. redact auth callbacks):
    route "/auth/" {
        access_log_query false
        proxy app
    }
    route "/" {
        proxy app
    }
}
```

A site inheriting the global `access_log` can also set standalone
`access_log_query true|false` without changing the log file path. Resolution order
is `route.access_log_query` → site setting → global `access_log.include_query` → `false`.

**Security and validation rules:**
- Log paths must be normal absolute file paths (no `.`/`..`, trailing slash, or symlinks).
- Every log file is opened beneath its confined parent directory using
  `O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` (mode `0640`)
  and verified as a regular file (`S_IFREG`). Parent directories must not be world-writable.
- Log files must lie outside `runtime.directory`, `spool_directory`, every static
  document root and every FastCGI `document_root`, and must not collide with TLS
  material, `basic_auth.user_file` or `read_only` markers.
- `access_log` and `error_log` may not share the same file; multiple sites may share
  one `access_log` file only when using the same `format` (deduplicated to one FD,
  maximum 256 unique log files per configuration).
- `zubioctl check` and `zubioctl doctor` verify log targets read-only without creating files.

An admitted request retains the logging policy of its configuration generation
until completion, including streams that span a reload. Logging changes reload
atomically; an invalid logging configuration leaves the active generation unchanged.
`zubioctl status` reports `dropped_file_logs`, `file_log_errors` and `file_log_sinks`.

This is an implementation checkpoint, not production qualification. HTTP/2
broader control-frame/reset floods, active-stream reload/cancellation tests,
continued resource qualification, fuzzing and live certificate-renewal
rehearsals still require evidence. Proxy/FPM workloads and real CoreX parity are
mandatory later milestones, not optional extensions.

## HTTP proxy checkpoint

HTTP/1.1 upstreams use one reviewed Hyper client over typed private TCP or Unix
stream transports. The frontend supports HTTP/1.1 and TLS HTTP/2.

Every forwarded HTTP request, including Apache fallback and WebSocket handshakes,
gets one additional Via entry naming the received version and the pseudonym
`gateway`. Zubio appends it after request filtering and counts it against the
outgoing header limits. Via carries no trusted client identity.

For HTTP proxy and Apache fallback routes, a bodyless GET or HEAD that
arrives without Content-Length or Transfer-Encoding now reaches the upstream
without either field. Earlier versions added `Content-Length: 0`. Check any
upstream rules that depend on the presence of that field. Explicit zero
lengths and known-length bodies retain their lengths. Zubio still rejects
unknown-length GET and HEAD uploads with 400 before contacting the backend.
WebSocket handshakes retain their separate framing rules.

On HTTP proxy and Apache fallback routes, OPTIONS with Max-Forwards zero
receives an empty local 204 after access and authentication checks and before
100 Continue or any backend acquisition. A positive decimal count is decremented
and capped at 4294967295. The generated hop count survives client header removal.
Malformed or duplicate counts receive 400. Without the field, ordinary OPTIONS
requests pass through with application CORS policy unchanged. TRACE stays
disabled. See the [HTTP regression index](HTTP_COMPLIANCE.md).

An ordinary proxy handler's `authority_policy` defaults to `configured`: backend
Host comes from `upstreams.authority`, while trusted forwarding authority comes
from the site's `public_origin`. With `validated_request`, both use the incoming
authority after hostname ownership, Host/HTTP2 agreement and public-port checks.
This preserves an owned alias's spelling and explicit permitted port. An absent
port means the public origin scheme's default; the effective request port must
equal the declared public origin's port. Forwarded scheme and client IP still come from
the connection. Client forwarding/identity fields are discarded and rebuilt.
Unknown policy values fail configuration validation.

Ordinary proxy handlers can additionally opt into `forwarded_port_header = true`.
This emits one X-Forwarded-Port from the site's configured public-origin port,
or its scheme default (80/443), after stripping client forwarding aliases and
hop nominations. It never uses a client Host port, the internal listener port or
the upstream port. The default is false; existing configurations retain their
behavior. This is origin metadata and does not authenticate a client or agent.

Optional proxy-handler `default_charset = "UTF-8"` appends bounded charset
metadata using Apache's case-insensitive text/plain/text/html and charset-presence
substring checks. It defaults to disabled, preserves existing declarations and
body bytes, and does not infer a missing MIME type. Labels are 1..64 ASCII bytes,
starting with a letter/digit and otherwise limited to letters/digits/dot/underscore/
hyphen. Enabled policy rejects duplicate or non-ASCII Content-Type values with
502 and enforces the complete header-byte ceiling. It applies to ordinary backend
responses, before later response-header policy, with no transform for upgrades,
204/304 or synthetic responses. It is not transcoding. See
[charset semantics and migration limits](ADR_PROXY_CHARSET.md).

These proxy policies keep the configured TCP/Unix endpoint, route-specific pool and
native secret/dotfile guards. Host preservation cannot choose another endpoint
or delegate namespace policy. WebSocket requests use the same authority policy.

Optional root-level `[[proxy_mime_tables]]` entries contain a unique `name` and
`types` extension map; proxy handlers select one with `mime_table = "NAME"`.
At most 32 used tables, 4096 mappings each and 16384 overall qualify. Extensions
are 1..32 bytes of alphanumeric UTF-8 plus dot/plus/underscore/hyphen, with ASCII
letters normalized to lowercase. Canonical request targets are required. Values are plain media
types without parameters/wildcards, at most 256 ASCII bytes. A generation shares
each compiled table across referring routes. The last recognized extension of
the mapped filename supplies only a missing backend Content-Type, before charset
policy, within existing header bounds. Queries/directories/unrecognized suffixes
do not invent a default. There is no sniffing, filesystem access, handler selection
or body conversion. Bodyless/upgrade/synthetic/non-proxy paths stay outside this
transform; table edits reload transactionally. See
[proxy MIME fallback](ADR_PROXY_MIME_FALLBACK.md).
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

The [FPM example](../config/zubio-fpm.example.conf) is a complete development
configuration with explicit placeholder paths/names and a Unix endpoint. Replace
the endpoint line for private TCP (`tcp 127.0.0.1:9000`). Inspect it with
`zubioctl check --config config/zubio-fpm.example.conf --schema-only`; use ordinary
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

### FastCGI peer limits and queueing

A single dashboard load can start many concurrent HTTP/2 streams. Zubio
limits spooled uploads and buffered responses separately for each connecting
IPv4 address or IPv6 /64. All connections, workers and sites share these peer
limits. A trusted forwarding header does not change the peer used for quotas.

| Global setting | Example value | Concurrent slots per peer |
|---|---:|---:|
| `spool_uploads` | 32 | 4 |
| `fpm_buffered_responses` | 128 | 8 |

For each global count above four, divide by eight, round down and clamp to
2–8 slots. At four or fewer the global check alone applies, including zero
when buffered responses are disabled. An empty, validated body skips upload
storage. A buffered response can hold a slot until the client reads it,
even after the PHP socket closes.

When a peer reaches its share, additional requests can wait in arrival order
for that peer's resource. Upload, response and socket waits share the pool's
`waiting_requests` capacity and one `wait_timeout_seconds` budget per request.
Only time queued consumes that budget. Spool and response deadlines still
apply. Setting `waiting_requests 0` restores immediate rejection on contention.

A peer wait holds no PHP socket. Upload waiters reserve no spool space.
Response waiters retain any upload already collected, but reserve no response
storage until admitted. Cancellation removes a waiter. A full queue or a
peer wait timeout returns 503. Global slot, memory and disk checks still
fail immediately. No request is retried.

Use `zubioctl diagnose --config PATH` to see the running limits and nonzero
rejection counts. In `status`, the top-level `per_peer_spool_uploads` and
`per_peer_fpm_buffered_responses` are limits. The same names under
`admission_rejections` count refusals. The global checks have separate
`spool_uploads`, `fpm_buffered_responses`, `spool_bytes` and `fpm_buffers`
counters. The last counts response memory and workspace reservations.
The error log records the counter name as `reason`. Compare pool `waiting`
and `queue` snapshots for completed waits, timeouts, cancellations and
queue overflow. A request can wait at multiple stages, so queue totals count
waits, and admission counters count refusals.

### FastCGI buffering

Known-length input streams with exact byte counting by default. With handler
`request_buffering = true`, it uses the same spool before contacting FPM.
Unknown-length HTTP1/H2
input is collected first into an anonymous 0600 O_TMPFILE beneath a pinned private
spool-directory descriptor (runtime directory by default); only then is its measured CONTENT_LENGTH sent.
The filesystem must support O_TMPFILE: `run` probes it when preparing an FPM
generation; read-only `check` does not create probe files. Collection and replay
have an absolute spool lifetime. Full per-file disk and concurrency reservations
precede collection. Each blocking filesystem job owns its file/data and blocking/
buffer reservations until it actually finishes, including after waiter
cancellation. Anonymous files leave no named upload files after process death;
no startup scan deletes unrelated runtime files. Per-file size/aggregate admission
limits return 413/503, lifetime expiry 408, and storage I/O failure 507. Private
status exposes spool_reserved_bytes and spool_uploads_active.

Optional handler `response_buffering = { memory_bytes = 65536,
max_bytes = 16777216, timeout_seconds = 60 }` collects and validates the complete
response before publication, releasing the PHP connection before downstream
delivery. Omission preserves streaming. Memory is bounded to the configured
threshold (1 byte..8 MiB); larger output spills to the selected anonymous spool.
The full response ceiling is reserved from shared `spool_bytes` on spill, and
`fpm_buffered_responses` bounds simultaneous stored responses. The maximum must
contain the memory threshold and fit the shared spool budget. The absolute
1..3600-second deadline includes upstream acquisition, headers and collection.
Oversize/malformed output returns 502, exhaustion 503, storage failure 507 and
expiry 504 before any success headers. Buffered responses carry their measured
Content-Length; cookies and HEAD/bodyless metadata retain their existing rules.
Status adds `fpm_buffered_responses_active`. This policy delays first-byte delivery
and is unsuitable for routes requiring incremental flush/SSE. Select ceilings and
streaming behavior explicitly for each migrated application. See
[the design and remaining boundaries](ADR_FASTCGI_RESPONSE_BUFFERING.md).

CGI parameters use the fixed script, explicit SCRIPT_NAME/PATH_INFO, canonical
request path plus original query, actual method/protocol/TLS, configured public
host/port and observed REMOTE_ADDR. DOCUMENT_ROOT uses the explicit handler value
or script parent;
DOCUMENT_URI is the normalized route path, and REMOTE_PORT/SERVER_ADDR come from
the accepted frontend socket for both protocols. Client headers cannot supply
these fields. PATH_INFO is emitted only for a nonempty configured suffix. Omitting
it otherwise keeps PHP-FPM's PHP_SELF equal to the fixed SCRIPT_NAME with
`cgi.fix_pathinfo=0`; sending an empty PATH_INFO makes PHP_SELF empty in that SAPI.
This does not enable PHP's filesystem path guessing. Header identity sanitization is shared with
HTTP proxying. HTTP_PROXY is never emitted. Distinct header names collapsing into
the same uppercase/underscore environment name fail before 100-continue; repeated
Cookie fields join with `; `, other eligible repeats with `, `. Ambiguous singular
Content-Type/forwarded Authorization/Host fail. Authorization requires the explicit
handler option. Parameters are unique, NUL-free and bounded to 128 pairs/64 KiB.

Optional handler `environment = { APP_DATA_ROOT = "/srv/app-data" }` supplies
literal application variables as FastCGI parameters. It never changes Zubio's or
PHP-FPM's process environment. Client headers cannot replace these values. Names
use ASCII letters, digits and underscores, cannot start with a digit, and are
limited to 64 bytes. Up to 16 entries, 2048 bytes per value and 4096 combined
name/value bytes are allowed. Control characters, CGI identity names, HTTP header
namespaces, PHP interpreter settings and loader/shell controls are reserved.
Invalid changes fail configuration validation and leave an active generation
unchanged. Debug output reports only the entry count; values are erased when the
configuration container is dropped. Keep configuration files private if application
values contain secrets.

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

## Optional native Basic authentication

`[sites.basic_auth]` requires a `realm` and absolute `user_file` pathname. It is
opt-in and protects every route and generated agent-policy response in that
native site. The site must have an HTTPS origin and exclusively HTTPS listener
bindings; use a separate HTTP redirect site where needed. Realm text must be
nonblank printable ASCII, at most 128 bytes, without quotes or backslashes.

User files use `username:bcrypt-hash` lines and are checked through a pinned
private directory capability. Only bcrypt 2a/2b/2y at a uniform file-wide cost of 4..12 is
supported. Mixed/unsupported hashes, duplicate users, invalid names, empty files,
more than 256 users, or files over 64 KiB fail preflight. Preflight permits at most 1 MiB across distinct declared files per generation. Files and their ancestors cannot be symlink aliases. The namespace must be
root/service-owned without group/other write (root-owned sticky ancestors are
allowed for isolated fixtures); files need root/service ownership, no world
access and no group write. Keep them outside runtime storage and all document roots. Each credential check rereads and validates the current bounded file under the
physical work quota, so file updates/revocations affect subsequent checks without
reload. Bad replacements fail closed with 503. Realm/path changes require reload;
refusal retains the prior policy, not permission to use a bad credential file.

```conf
# Inside the selected `site` block:
listeners secure
basic_auth {
    realm "Private site"
    user_file "/etc/zubio/auth/site.htpasswd"
}
```

The gate runs before body reads, 100 Continue, WebSocket upgrades and upstream
acquisition. Missing/invalid/duplicate credentials return an empty 401 with a
Basic challenge. Passwords over 72 bytes and NUL-bearing credentials are rejected
rather than silently truncated. Unknown users perform the same bounded-cost hash
work. Verification also has a global cap of two jobs, reduced to half the blocking
quota when that is smaller. Authentication requires at least two blocking tasks,
so hashing cannot consume all storage capacity. Each job takes both permits
before submission and retains them through physical completion after async
cancellation; exhausted capacity
returns 503 without an unbounded queue. Protected responses enforce no-store.
There is no authentication-success cache or implicit application session/agent
identity. Current support is a site-wide access gate; application-specific user
identity/CGI behavior and source conversion still need their explicit mapping.

File-controlled write admission and bounded local 503 pages are opt-in per site. See [read-only admission](ADR_READ_ONLY_ADMISSION.md) for marker ownership, exact path templates, cancellation accounting and upstream error-body isolation. These do not enable arbitrary Apache rewrite conversion.

An application-specific client address field can be reconstructed with proxy `client_ip_header`; see [application client IP headers](ADR_APPLICATION_CLIENT_IP_HEADER.md) for bounded names, trusted identity, alias removal and explicit migration proof.

Approved multi-script PHP handlers may opt into `path_info=true` only with
`front_controller=false`. A complete approved script name followed by `/` selects
that script; the suffix becomes PATH_INFO and never part of SCRIPT_FILENAME.
Existing URL access checks apply to both the requested URL and selected script.
Protected suffixes, controls, encoded separators, unapproved scripts, symlinks and
nonregular files remain rejected. Directory-index selection keeps PATH_INFO empty.
The default remains exact script selection; this does not import Apache rules or
qualify an application migration. See [approved PHP dispatch](ADR_APPROVED_PHP_SCRIPTS.md).

The Apache migration policy `http_protocol_policy = 'zubio_tls_http_protocols_v1'` can project the finite TLS-only `h2 h2c http/1.1` list and identical TLS projections of repeated protocol declarations. It proves that the complete first-vhost listener cohort disables direct mode, including unselected sites. See [TLS HTTP protocol projection](ADR_TLS_HTTP_PROTOCOL_PROJECTION.md) for prerequisites and blocking cases. Native plaintext h2c and TLS prior knowledge remain unsupported.

## Experimental PHP companion

An explicit `experimental-phpd` feature build accepts a native `phpd` handler and
Unix upstream through the isolated companion. Default builds reject both. This
is a local experiment, with 1 MiB bodies, complete buffering, opt-in credentials
and no automatic migration or production sandbox qualification. See the
[contract, matching operator build and tests](EXPERIMENTAL_PHPD.md#experimental-native-routing)
and [complete loopback example](../config/zubio-phpd.experimental.conf).
