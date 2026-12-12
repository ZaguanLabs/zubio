# Shared proxy MIME fallback

Native proxy routes can opt into a named, immutable MIME table:

```toml
[[proxy_mime_tables]]
name = "application_types"
[proxy_mime_tables.types]
html = "text/html"
txt = "text/plain"

# Inside a proxy route's handler:
# mime_table = "application_types"
```

Tables hold metadata only. They do not open files, sniff bodies, execute scripts,
select handlers, resolve DNS or change endpoint/path authorization. Omission
preserves existing behavior. There are at most 32 uniquely named, used tables,
4096 mappings per table and 16384 mappings overall. Extensions are bounded
alphanumeric UTF-8 plus dot/plus/underscore/hyphen, 1..32 bytes, with ASCII letters
normalized to lowercase. Values are plain, non-wildcard
media types without parameters, at most 256 ASCII bytes. Existing configuration
size and route limits still apply; invalid, duplicate, unknown or unused table
references fail validation.

The generation compiles each named table once and shares it through Arc across
routes. Lookup uses a fixed stack buffer and the last recognized extension of
the final mapped upstream filename, ignoring ASCII case and unrecognized suffixes.
Canonical request targets are required. Encoded UTF-8 extension bytes decode
once into the fixed buffer; a literal percent is not decoded a second time.
Dotted table keys are retained and charged but cannot match a dot-delimited
extension token, preserving those inert entries from real MIME tables.
Directories, the base name, query strings and empty suffixes do not supply a
type. The selected fallback is retained from the bounded mapped URI before
dispatch. An existing backend Content-Type always wins, including an empty or
repeated field; charset policy can independently reject ambiguous metadata.
No matching extension means no invented default type.

On an ordinary backend response lacking Content-Type, the bounded type is
inserted before optional default charset processing. The complete resulting
header byte count must fit the existing ceiling; failure drops the uncommitted
payload/socket without replay. HTTP/1 and HTTP/2 share this path. Body bytes,
Content-Encoding, cookies and other metadata remain unchanged. No fallback is
applied to synthetic/static/FastCGI/fallback responses, successful upgrades or
204/304 responses. Reload replaces the immutable table transactionally.

Apache import requires `proxy_mime_policy = "zubio_proxy_mime_v1"`, one fixed
root HTTP proxy with an unchanged root target, and an explicit captured global
TypesConfig file. The subset accepts bounded literal unquoted table lines with
whole-line comments, ASCII case-insensitive extensions and last duplicate wins. Plain
server/vhost AddType overlays apply in original occurrence order, main server
before vhost; values are lowercased as Apache does, and one optional extension
dot is accepted. A supplied table does not imply any uncaptured default table.

The compiler gives identical effective tables deterministic content identities,
emits each once and charges unique entries once against the aggregate MIME
budget, including existing static mapping charges. Every TypesConfig/AddType
occurrence binds to the handler's table reference. The captured MIME bytes still
participate in the source fingerprint. Bypassed literal Directory policy keeps
its independently proved inactivity; server response policy is not discarded.

Missing, unknown or unused contracts, nginx/fallback, partial/multiple/balanced/
WS/upgrade mappings, changed upstream root and mixed static/PHP/redirect phases
stay outside this subset. Params, continuation/inline-comment/escaped table
syntax, narrower contexts, competing TypesConfig, RemoveType, ForceType,
encoding/language/charset extensions, filters and handlers retain blocking gates.
AddDefaultCharset needs its separate contract. Normal URI/protected-resource,
TLS, authorization, module and application checks still apply.

An owned fidelity probe confirmed last-recognized-extension behavior, vhost
AddType precedence, last duplicate table entry, backend Content-Type precedence,
encoded dots, one decoding pass, query isolation, directory basenames and trailing
slashes. These observations and synthetic comparisons do not qualify production
application metadata, security or resource capacity.

The expanded fixture also exposed an independent HTTP/1 transport bug: a valid
304 response with nonzero Content-Length metadata initialized a sized body
encoder, then failed at EOF and skipped TLS close_notify. The frontend now gives
the codec a bodyless encoder for 204/304 while preserving permitted 304 metadata.
Plain/TLS regressions over TCP/Unix upstreams verify normal shutdown without a
body, independently of MIME fallback.

Regression coverage includes schema/reference/table/aggregate limits, explicit
compiler contracts, original bindings, 20 sites sharing one 1024-entry table,
rejected filters/data/phases, reload changes and HTTP/1/TLS HTTP/2 delivery on
TCP/Unix. Real Apache comparisons cover filename/override/backend precedence,
single decoding, Unicode/inert dotted keys, charset interaction, GET/HEAD and
200/404/204/304. No synthetic test establishes real application equivalence.

Primary references: Apache 2.4.62
[mod_mime table loading, overrides and extension scan](https://github.com/apache/httpd/blob/2.4.62/modules/http/mod_mime.c)
and [proxy backend Content-Type handling](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy_http.c).
