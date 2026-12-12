# Disabled Apache SSI metadata on an unchanged root HTTP proxy

The optional native proxy field `omit_etag_extensions = ['shtml']` removes ETag
after response-header policy for matching mapped canonical URL filenames. The
default is empty. It requires canonical request targets and accepts at most eight unique lowercase ASCII extensions of 1–32
bytes (letters, digits, underscore and hyphen). Matching is case insensitive
over every dot-separated extension of the last filename, excluding the query;
it does not read files, buffer bodies or interpret SSI. Last-Modified,
conditional headers, upstream response status and body bytes remain upstream
responsibilities. Other response/header/admission limits continue to apply.

The per-selection Apache migration contract
`ssi_metadata_policy = 'zubio_disabled_ssi_metadata_v1'` qualifies exactly one
ordinary global/vhost `AddOutputFilter INCLUDES .shtml` (also accepting `shtml`)
on an unchanged whole-root HTTP proxy. It translates that active source rule to
the native field with `mapped_scopes` provenance, rather than declaring the
filter inactive. Shared rules retain their unresolved owners. A partial handler
plan does not imply a complete candidate or permit a partial cohort cutover.

Qualification rejects enabled/uncertain Includes permissions, other filters,
SSI controls, XBitHack, cache/handler/error-document policy, changed paths,
rewrites, redirects, balancing and upgrades. Unknown rules and other independent
environment, authorization, transport and application gates remain blocking.
Native response-header configuration already forbids setting ETag; this change
does not relax that restriction or add an SSI execution engine.

Apache's INCLUDES setup marks the request `no-etag` by default. With Includes
permission disabled, its body filter removes itself before body parsing or
Last-Modified/Content-Length changes, while the HTTP header filter still removes
ETag. The no-local-copy flag does not make mod_proxy_http synthesize local
conditional responses. Relevant primary sources for the reviewed 2.4.62 target:

- [mod_include setup and filter](https://github.com/apache/httpd/blob/2.4.62/modules/filters/mod_include.c)
- [HTTP final header filtering](https://github.com/apache/httpd/blob/2.4.62/modules/http/http_filters.c)
- [MIME filename extension iteration](https://github.com/apache/httpd/blob/2.4.62/modules/http/mod_mime.c)
- [HTTP proxy response handling](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy_http.c)

Regression fixtures cover compiler ownership/negative cases; native H1/H2 and
transactional reload/rollback; and an optional real Apache comparison over
owned TCP/Unix upstreams and global/vhost declarations. The latter includes
encoded/multiple extensions, queries, GET/HEAD, conditional and range responses,
204/304/412/500, raw SSI-bearing bodies, cookies and controls that enable SSI
execution or ETag retention. Apache independently strips 304 Content-Length
metadata where native preserves a permitted upstream length; this known
protocol-filter difference is not attributed to SSI or hidden by comparison.
Only an actual recorded run qualifies an artifact; ignored external fixtures
and source reasoning alone are not passing results.

The separate `zubio_web_admin_ssi_metadata_v1` contract permits the same disabled
filter metadata only inside a complete explicit native web-administration and
balanced proxy namespace. It retains the independent Includes/filter/cache/error
checks. Native routes may support WebSocket upgrades: omission affects ordinary
HTTP responses only, preserving informational handshake headers and opaque
WebSocket frames. Regression tests exercise both TCP and Unix upgrade targets.
