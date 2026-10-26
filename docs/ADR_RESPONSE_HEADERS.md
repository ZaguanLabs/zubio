# Literal response headers and source conversion

Status: implemented; checkpoint validation is recorded in PROGRESS.md. Real
site/application and complete migration qualification remain open.

## Native policy

Sites and routes may carry an ordered `response_headers` array. Each rule has a
literal `name`, an `operation` and, except for removal, a literal `value`:

```toml
response_headers = [
  { name = "Referrer-Policy", operation = "set", value = "same-origin" },
  { name = "X-Example", operation = "add", value = "literal", statuses = [200, 304] },
  { name = "X-Obsolete", operation = "remove" },
]
```

`set` replaces all existing values for that name; `add` appends another field;
`prepend` inserts a field before the existing values of that name; `remove`
removes all its values and forbids a `value` argument. Names are case-insensitive.
Other fields, including repeated Set-Cookie fields, remain independent. Site
rules run first, then the selected route's rules, in configuration order. Omitted
`statuses` means every final status; an explicit nonempty unique list selects up
to 32 statuses in 200–599 or 101. Policy is not applied to interim responses.
WebSocket 101 headers are finalized once before entering the byte tunnel.

Policy is attached only after validated Host/site and TLS SNI agreement. A site
access denial receives site rules; a selected route denial/protected path or
handler error receives site plus route rules. Unknown hosts, SNI disagreement
and failures before identity/route validation do not borrow another site's
policy. There is no promise to add site headers to unidentifiable malformed
messages. The same finalization is used for HTTP/1.1 and TLS HTTP/2, static,
redirect, proxy/fallback and FastCGI responses, including selected generic errors.
Rules are compiled into immutable generations; failed reload retains the old
policy with the old configuration.

Combined site/route policy is at most 32 rules and 8192 explicit name/value bytes
(including four bytes of field overhead). Names are at most 64 bytes and values
2048 bytes. Reserve eight fields and 512 bytes in native header budgets for
ordinary response metadata. Controls and edge ASCII spaces in native values are
rejected; empty values are allowed. HTTP/2 forbids edge SP/HTAB, so a policy must
be valid on both frontend protocols. [RFC 9113 field validity](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1).

Protocol-owned names cannot be configured: hop-by-hop/proxy-auth/framing and
WebSocket negotiation fields, Content-Type/Encoding/Range, ETag/Last-Modified/
Accept-Ranges, Location, Date, Server and Allow. Use the appropriate handler's
typed metadata configuration. Literal Cache-Control, Expires and ordinary
security headers are supported; there is no expression or request interpolation.

With policy present, the final explicit response-header map must fit native
`header_count`/`header_bytes`. Protocol-generated framing/date fields are separate.
Overflow before commitment discards the backend representation/body, releases its
admission, emits a generic empty 500 and reapplies only policy selected for 500.
There is no replay. Configured policy budgets leave room for that generic error.
Body preparation errors similarly finalize the resulting error status. Header
values do not enter metadata logs or source reports.

## Apache table semantics

The fixed HTTP proxy converter accepts global/VirtualHost unconditional literal
`Header always set NAME VALUE`, `Header unset NAME` and `Header onsuccess unset
NAME`. Global declarations precede the selected VirtualHost declarations.
Apache's `always` and `onsuccess` tables are distinct; treating them as one
status-filtered map would change backend collisions. Its output overlays the
always table ahead of ordinary HTTP backend fields. For each name, retain the
last literal always-set value, independently of any normal-table unset:

| Effective source operations | Native operation |
|---|---|
| always set only | prepend the selected literal, retaining backend values |
| normal unset only | remove backend values |
| normal unset plus always set | set one selected literal, replacing backend values |

This includes the usual normal-unset/always-set pattern. It does not reinterpret
plain `Header set` as a 2xx-only operation. Other actions/tables, early/env/status
conditions, percent formats, expressions and directory/location/.htaccess
contexts remain blockers in the proxy-only subset. The explicit static contract
also resolves its two known Directory scopes, with native error-policy
differences recorded in [ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md).
CGI/FastCGI source tables are outside this fixed HTTP
proxy subset. [Apache response-header tables](https://httpd.apache.org/docs/2.4/mod/mod_headers.html#header).

## nginx arrays, statuses and empty values

Accept literal `add_header NAME VALUE [always]` at known HTTP/server/root-location
levels. Without `always`, emit on 200, 201, 204, 206, 301, 302, 303, 304, 307 and
308; otherwise emit on every final status. Appending preserves backend fields.
Resolve inherited `add_header_inherit on|off|merge` at each level: on replaces the
parent array when a child declares any headers, off discards parent headers, and
merge puts local fields before inherited fields. The mode itself inherits.
Repeated mode declarations at one level block.

An empty nginx value emits no field but still participates in array inheritance.
Do not remove that declaration before deciding whether its array replaces a
parent. A nonempty all-space value does emit an empty field; source edge spaces
are normalized as HTTP optional whitespace before generating protocol-valid
native values. Apache literal values receive the same edge-space normalization.
Variables, special protocol-owned headers, conditional/regex locations, trailers
and calculated `expires` behavior remain blockers.
[nginx header directives](https://nginx.org/en/docs/http/ngx_http_headers_module.html).

## Bounds, provenance and evidence

Bound Apache inputs to 256 header declarations; nginx to 768 associated
declarations/mode rules and 256 intermediate selected declarations. The final
32-rule/value/header budgets still apply through native validation. Unsupported
or oversized policies block output, never truncate it. Source rule pointers
refer to `sites[i].routes[0].response_headers`, including real empty arrays.
Apache fallback retains these source headers at Apache and adds no generated
native copy.

Reviewed the supplied Apache 2.4.69 metadata/proxy/output-filter code and nginx
1.30.5 headers filter for the invariants above. No implementation, comment,
sample or test was copied or translated. The independent reviewed-runtime
fixture uses Apache 2.4.68/nginx 1.30.4, covering 15 scenarios over both backend
transports and 14 statuses: 30 source/candidate pairs, 420 paired responses and
840 requests. It compares statuses, duplicate policy/cache/cookie values and
deterministic backend bodies. It covers empty/space-only values, three-level
merge/reset, override ordering and backend collisions.

Native tests additionally cover selected access/handler errors, HTTP/2 authority
isolation, atomic policy reload, FPM, WebSockets and H1/H2 overflow without body
disclosure/replay or retained admission. Generic frontend denial-page differences
remain part of `zubio_strict_v1`; the strict verifier is unchanged. These fixtures
do not qualify actual deployed modules, source versions or application policies.
