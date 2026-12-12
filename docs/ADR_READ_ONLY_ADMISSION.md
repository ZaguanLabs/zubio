# File-controlled write admission and local 503 pages

A site may opt into `read_only={marker="/var/lib/zubio-controls/site.readonly",exempt_paths=["/api/token","/api/items/{hex36}/upload"]}`. Omission adds no marker lookup. GET, HEAD and OPTIONS bypass this guard; ordinary routing still decides their response. Other methods are checked after authentication and before body admission, 100 Continue, file selection or upstream dispatch. Existing protocol, transport, access, source-protection and size validation remain mandatory.

The marker parent and its ancestors are opened without symlink traversal. They must be administrator/service owned and deny group/other writes; a shared sticky ancestor is accepted only when the pinned child namespace remains trusted. The immediate parent itself cannot be a shared writable directory. It must exist and stay stable for the generation: replacing or relocating that directory requires a configuration reload. A marker may be created/deleted without reload. The daemon never creates it or reads its contents. Linux metadata-only O_PATH lookup recognizes unreadable regular files without opening devices or blocking on FIFOs. A regular file closes writes; absence permits them. Symlinks, nonregular markers, unsafe parent permission changes, metadata errors, exhausted blocking quota and lookup deadlines close writes with 503. Initial/reload preflight rejects unsafe resources transactionally. This intentionally fails closed more broadly than Apache's `-f` condition.

Exemptions are exact decoded, normalized request paths, excluding the query. They accept at most 32 unique canonical templates per site, 1024 bytes and 32 segments each. Only a whole segment `{hex36}` is variable: exactly 36 lowercase hexadecimal digits or hyphens, matching the reviewed source character class rather than asserting UUID syntax. There is no general regex, wildcard, prefix match, identity heuristic or request-controlled marker path. Encoded separators retain the independent site's separator policy. No extra exemptions are inferred.

Metadata jobs acquire the shared blocking semaphore without waiting. The permit stays inside the blocking closure after cancellation, timeout, shutdown or generation retirement; a cancelled waiter cannot make stalled storage work disappear from accounting. The request's existing progress deadline bounds its wait, with explicit stop/retirement cancellation. There is no marker polling task or stale absence cache. As with any flag checked at request admission, enabling the marker does not revoke work admitted before the check.

Optional `local_errors=[{status=503,content_type="text/plain; charset=utf-8",body="Temporarily read only"}]` defines one immutable local page per site. Supported content types are explicit text/plain or text/html UTF-8, plus ASCII-only text/html with ISO-8859-1 metadata for reviewed Apache inline errors. Each body is 1..16384 UTF-8 bytes, with 1 MiB total per generation. Bodies are prepared once and shared through Bytes. HEAD carries the same Content-Length without body bytes. Mandatory no-store/nosniff is enforced after configured response-header edits. Header budgets still apply.

Only locally generated errors use these pages. Upstream/FastCGI representations carry a separate origin flag and their own 503 bodies are never replaced. Both admitted and pre-admission H1/H2 local errors use the site policy. H2 pre-admission errors queue at most one shared 16 KiB data frame, subject to the configured H2 stream/send bounds and connection idle handling; no rejected-body reader, upstream or filesystem job is created. Normal response preparation applies policies before extracting the payload so a local body cannot be lost after headers announce its length.

This native primitive does not automatically qualify arbitrary Apache maintenance rewrites. Conversion still requires a separate, complete source proof, including rule order, exact method and path exceptions, marker ownership, local ErrorDocument behavior, other request/response policies and resource limits.

Tests exercise H1/H2 unfinished uploads, one-byte H2 flow control, pre-admission overload and HEAD framing, no upstream connections for blocked writes, unchanged application 503 bodies, marker/permission changes, symlinks/nonregular markers, transactional reload and simulated stalled-storage cancellation. The ignored source fixture uses an owned private Apache instance and marker; it never toggles a production maintenance flag.

Apache documents REQUEST_URI as already percent-decoded: [mod_rewrite variables](https://httpd.apache.org/docs/2.4/mod/mod_rewrite.html).

## Explicit Apache conversion

`read_only_policy='zubio_read_only_admission_v1'` additionally requires native
`zubio_proxy_paths_v1` and one unchanged private numeric root HTTP mapping.
The proof consumes one complete ordered vhost sequence: RewriteEngine On,
a literal marker `-f`, the exact GET/HEAD/OPTIONS method exception, one or more
negative anchored REQUEST_URI exceptions, and `RewriteRule ^ - [R=503,L]`.
Only literal path segments, whole `[0-9a-f-]{36}` segments and bounded finite
whole-segment alternatives are recognized. Unescaped regex metacharacters,
flags, extra/reordered rewrites, variables, expressions and broader methods
remain blocking. One site-owned bounded ASCII inline ErrorDocument 503 is
required; URLs, local error routes, default pages and other custom statuses
are independently gated. Source expressions are never evaluated.

Converted source occurrences remain active mapped policy, with generated paths
to read_only or local_errors. They are excluded only from the later ordinary
handler planning view. The original public source report and fingerprint remain
unchanged. Other headers, body/header limits, forwarding identity, TLS, module
observations, authentication and filesystem ownership still need their existing
proofs. The optional literal HTTP pool contract composes without resetting its
timeouts. Existing profiles receive no automatic maintenance conversion.

The core was checked through 804 passing Rust tests and 54 passing Python tests,
plus all-target Clippy, formatting, safety and runtime boundaries. Eleven exact
private fidelity tests passed under UID 969 with zero capabilities, including
52 owned Apache method/path checks; application proxy and both FastCGI buffering
modes preserved their own 503 bodies. These are development/component results,
not a public cutover or optimized release claim. The generated-config source
comparison is qualified separately.
