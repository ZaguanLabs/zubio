# Native configuration and discovery CLI

**Current implementation:** configuration/discovery foundations. The schema is
version 1 and remains deliberately small. There is no `run`, reload, conversion
or verification command yet. Handler declarations are validated models, not a
claim that the HTTP handlers exist. Unknown features/keys fail closed.

Build and try the repository example:

```console
cargo build --locked
cargo run --locked -- check --config config/zubio.example.toml --schema-only
cargo run --locked -- check --config /absolute/path/zubio.toml
cargo run --locked -- check --config /absolute/path/zubio.toml --json
cargo run --locked -- migrate apache --source /snapshot/httpd/conf/httpd.conf --root /snapshot/httpd --server-root /snapshot/httpd --inspect
cargo run --locked -- migrate nginx --source /snapshot/nginx/nginx.conf --root /snapshot/nginx --inspect --json --report /protected/new-report.json
```

These commands do not bind listeners, connect to upstreams, execute server
commands, load modules, modify source files or activate configurations. Report
writing requires an explicit path and never overwrites an existing file. New
reports are private (0600 before umask). A filesystem/write failure can leave an
incomplete new report; treat a nonzero I/O result as failure and discard it.

Exit codes: 0 valid native configuration; 1 invalid configuration or incomplete/
blocking compatibility inspection; 2 invalid invocation; 3 operational/read/
write failure. Every current migration inspection returns 1 because conversion,
effective access-policy analysis and deployment equivalence are not implemented.
JSON includes `deployable: false` and explicit limitations. An emitted report is
not an activation approval. `--inspect` is mandatory; unsupported future flags
are rejected rather than ignored.

## Native schema

The [example](../config/zubio.example.toml) has two HTTP upstreams, one using a
Unix socket and one using TCP, plus explicit proxy routes. Its `.test` names,
ports and `/run/corex/corex.sock` path are placeholders. Schema-only checking
needs no deployment resources. Ordinary preflight checks Unix endpoint file
types, static-root access, PHP-script regular-file access and TLS material. It
does not dial to establish readiness, prove socket identity/ACLs, bind a port,
validate certificate expiry/trust, or implement request-time file confinement.
Those remain runtime/integration gates.

Top-level fields are `schema_version = 1`, `listeners`, `limits`, `upstreams`
and `sites`. At least one listener/site is required. Maximums: 32 listeners,
1024 sites/upstreams/routes per site, 100 names per site. Native documents must
be UTF-8 regular files at most 1 MiB; reads remain bounded if a file grows.
Diagnostics include source file, line/column and issue code, without excerpts.
Semantic locations currently identify the affected table; omitted/defaulted
global limit errors can point to the document start.

- Listeners: unique `name`, IP `address` with nonzero port, optional `https`
  (false). Duplicate or same-family wildcard-overlapping binds fail. Cross-family
  IPv6 dual-stack behavior still needs explicit runtime policy/tests in M2.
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
- Sites: nonempty unique ASCII DNS `names`, `public_origin`, optional `tls`,
  explicit `routes`. Wildcards/trailing dots/duplicate host ownership fail;
  names normalize to lowercase. No Unicode/IDNA conversion is performed.
- `public_origin`: http(s) origin with a hostname owned by this site, optional
  valid nonzero port, no userinfo/query/path beyond `/`. HTTPS requires TLS
  material; every site requires it if any configured listener enables HTTPS.
- `tls`: distinct absolute `certificate` and `key` paths. Preflight parses bounded
  PEM inputs using Rustls/ring, checks key/certificate agreement and site DNS
  coverage. It emits no key bytes or parser excerpts.
- Routes: exactly one `exact` or `prefix` plus nested `handler`. Paths must start
  with `/` and contain no controls, percent escapes, query/fragment, backslash or
  dot segments; they are canonical configuration patterns, not raw request URLs.
  Same-type duplicate patterns fail. Runtime precedence remains exact, then
  longest segment-boundary prefix, then explicit `/`; no match returns 404.
- Handler variants: `kind = "proxy"` plus HTTP `upstream`; `static` plus absolute
  `root` and nonempty plain nonhidden `index` filenames (default `index.html`);
  `fastcgi` plus FPM `upstream`, absolute `.php` `script`, URL `script_name` and
  optional `path_info` (false); `deny`; `redirect` plus `location` and allowed
  status (301/302/303/307/308, default 308). No handler fallback on error is implied.
  Redirects prohibit controls/userinfo/network-path targets and require an
  absolute path or http(s) URL. Future request-dependent redirect construction
  must separately preserve escaping/public-origin policy.

## Development resource defaults

All fields are strict; counts/timeouts must be positive except explicitly noted
pool capacities. These are initial development defaults, not production tuning.
Integer storage bounds are u32 except the two u64 byte budgets below; M2 must
verify actual allocation/admission behavior under these declared budgets.

| `[limits]` field | Default | Unit |
|---|---:|---|
| connections | 1024 | accepted sockets |
| active_requests | 512 | requests across protocols |
| per_peer_connections | 32 | sockets per observed peer |
| header_bytes | 32768 | bytes |
| header_count | 100 | fields |
| request_target_bytes | 8192 | bytes |
| body_bytes | 16777216 | bytes, u64 |
| stream_buffer_bytes | 65536 | bytes |
| buffered_bytes | 67108864 | aggregate bytes, u64 |
| handshake_timeout_seconds | 10 | seconds |
| header_timeout_seconds | 10 | seconds |
| progress_timeout_seconds | 30 | seconds |
| idle_timeout_seconds | 30 | seconds |
| shutdown_timeout_seconds | 30 | seconds |

Validation requires peer connections ≤ global connections, target bytes ≤ header
bytes ≤ per-stream buffer bytes ≤ global buffered bytes. A successful validation
does not mean those limits are enforced by a runtime that has not been built.

| `[upstreams.pool]` field | Default | Unit/policy |
|---|---:|---|
| connections | 32 | active plus idle sockets; ≤ global connections |
| idle_connections | 8 | 0 allowed; ≤ pool connections |
| waiting_requests | 32 | 0 allowed; ≤ global active requests |
| wait_timeout_seconds | 5 | seconds |
| connect_timeout_seconds | 5 | seconds |
| idle_timeout_seconds | 15 | seconds |
| max_age_seconds | 300 | seconds |
| max_requests | 1000 | completed requests per connection |
| reuse | true | false requires zero idle connections |

FastCGI requires `reuse = false` and `idle_connections = 0` for the planned
single-request-per-connection implementation. HTTP pooling over TCP/Unix remains
mandatory M3 work; these fields do not implement pooling yet.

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
| file reads, including repeats | 128 |
| include depth | 16 |
| effective context depth | 32 |
| tokens per source file | 20000 |
| bytes per token | 8192 |
| reported directives | 10000 |
| enumerated directory entries, aggregate | 4096 |
| diagnostic entries | 128 |

Each discovered directive/section has an ID, location, include chain, context,
intent, disposition, issue code and reason. File records carry SHA-256 and byte
length. Supported include discovery does not imply the included behavior is
supported. Recognized behavior requires review; unknown/conditional/variable
behavior blocks. Effective inheritance, site normalization, `.htaccess` walking,
module inventories, conversion and equivalence verification remain later gates.
All reports state these limitations and forbid native deployment.
