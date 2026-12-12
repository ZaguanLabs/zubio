# Explicit literal proxy path conversion

Selected Apache sites can opt into `proxy_policy = "zubio_proxy_paths_v1"` in
the deployment contract. Legacy root mappings keep their existing strict subset.
The path contract maps up to 32 site-local literal `ProxyPass` rules to explicit
native proxy routes and pairs `ProxyPassReverse` rules with the exact same public
prefix and backend URL. HTTP and WS numeric targets qualify; source exclusions,
DNS destinations, arbitrary worker options, unresolved contexts
and HTTPS/WSS upstream policy remain blockers in this subset. Native endpoint
validation still requires verified transport for non-loopback TCP destinations.
One fixed root HTTP proxy can separately select
`proxy_reverse_policy = "zubio_proxy_reverse_aliases_v1"` for response-only
URL aliases that differ from the connection target; see
[ADR_PROXY_REVERSE_ALIASES.md](ADR_PROXY_REVERSE_ALIASES.md). Such aliases never
become endpoints or grant network access; without that contract, exact pairing
is still required.
Selected sites can additionally choose `balancer_policy = "zubio_balancer_v1"`
for the bounded group mapping described in [ADR_BALANCER_CONVERSION.md](ADR_BALANCER_CONVERSION.md).

Apache's first matching proxy prefix and native longest-prefix selection agree
only when each earlier overlapping source prefix is more specific. An earlier
broad rule shadowing a later rule is rejected. Conflicting reuse options on shared
source workers are also rejected. The explicit contract chooses bounded native
pools per route under global quotas instead of Apache process-derived shared
worker capacity. Only absent/off/on `disablereuse` qualifies so far. No ambiguous
request is replayed to another route or target.

Generated routes use `prefix_match = "segment"`, canonical request targets and
`handler.path_prefix` replacement. Apache's literal (non-regex) ProxyPass uses
component boundaries: `/ws` matches `/ws` and `/ws/chat`, but not `/ws-more`.
This follows the `alias_match` check in
[Apache 2.4.62 mod_proxy](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy.c#L515)
and is covered by owned Apache HTTP/WebSocket comparisons. Earlier importer
output incorrectly selected byte-prefix matching; regenerate and qualify those
candidates. Explicit native `prefix_match = "literal"` remains an independent
configuration option, restricted to proxy prefix routes. The
public routing and once-decoded filesystem spellings must still agree on a route.
After prefix replacement, the upstream path must already be canonical and pass
the hidden/config/script-source guard. Replacements that create dot segments or
hidden resources are rejected before contacting the backend. Queries retain their
accepted bytes and are appended after path mapping.

WS targets enable the native WebSocket negotiation and bounded opaque tunnel.
The native route also retains ordinary HTTP handling; qualify application behavior
for both upgrade and non-upgrade requests. Conversion does not attest that every
source-version-specific WSTunnel response is identical. HTTP targets do not enable
upgrades implicitly. Frontend HTTP/2 WebSocket extended CONNECT remains unsupported.

Reverse mappings rewrite only `Location`, `Content-Location`, `URI` and `Destination` fields whose
absolute scheme, authority and literal path prefix match. Schemes/authorities
compare without ASCII case; explicit/default port spellings are not consolidated.
Unmatched references and other response fields remain unchanged. Queries,
fragments and repeated values are preserved. The replacement is anchored to the
configured public origin, not a backend-supplied host or unvalidated request Host.
Output still passes response-header budgets. No HTML body, cookie domain/path or
Link rewriting is implied.

Apache's ordered reverse table applies across the whole virtual host. Every
emitted proxy route therefore carries the complete source-ordered table, with
balancer references expanded in member order. This is independent of which
request mapping selected the backend; provenance retains every contributing
reverse rule on every proxy handler. Reverse clauses without a qualified matching
request mapping remain blocked. Native path matching is case-sensitive, including
response paths; qualify that explicit difference against the application corpus.

A qualified static root can serve the remaining namespace when all mapped
proxies are partial. A root proxy and a static-root contract cannot both own `/`.
Pure proxy sites need a root mapping; partial mappings cannot discard unconverted
file policy. Directory authentication cannot be promoted to a whole-site gate
across a mixed static/proxy site. Overlapping redirect/PHP and proxy phases are
rejected until their source order is qualified. Supported source rules retain
per-route provenance; source-server/application comparison remains mandatory.
Explicit directory aliases can share the site with component-disjoint qualified
proxy routes; see [ADR_STATIC_ALIAS_CONVERSION.md](ADR_STATIC_ALIAS_CONVERSION.md).
