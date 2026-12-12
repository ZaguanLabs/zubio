# Explicit proxy default charset

Native proxy handlers may set `default_charset = "UTF-8"`. Omission disables
the transformation and preserves existing configurations. The label is bounded
to 1..64 ASCII bytes: an initial letter/digit followed by letters, digits, dot,
underscore or hyphen. This is a metadata label, not a transcoder or a claim
that the body actually uses that encoding.

On an ordinary backend response with exactly one ASCII Content-Type, the
policy follows Apache 2.4.62's case-insensitive substring checks. It appends
`; charset=LABEL` when the value contains `text/plain` or `text/html` and does
not already contain `charset=`. Those are intentionally substring checks,
including inside another parameter, rather than a new MIME parser. Existing
charset declarations and unrelated types remain unchanged. A missing type stays
missing. Duplicate or non-ASCII Content-Type values fail with 502 when the
policy is enabled; appended metadata must fit the complete header-byte ceiling.
The upstream payload/connection is dropped without replay on failure.

The transform runs after ordinary proxy header sanitation/reverse mapping and
before later native response-header policy and commitment. It shares the HTTP/1
and HTTP/2 path, needs no buffering and preserves response-body bytes. It does
not affect FastCGI, static, Apache fallback, synthetic errors or successful
WebSocket upgrades. It does not transform 204/304 metadata; existing native
protocol policy still applies and is not a reproduction of Apache's suppression
of Content-Type on those statuses. Route changes reload transactionally.

Apache conversion requires
`proxy_charset_policy = "zubio_proxy_charset_v1"` and one fixed root HTTP proxy,
through the legacy or single-direct-root path planner. It accepts complete
literal main-server/vhost AddDefaultCharset declarations. The last declaration
in a vhost replaces the main-server value; the last within each scope wins.
`On` maps to `iso-8859-1`, `Off` disables the native transform, and another
qualified label retains its spelling. Each original occurrence, including
overridden values, binds to the effective handler/charset field.

Missing/unknown/unused, nginx and fallback contracts, mixed file/PHP/upgrade/
redirect phases and URL/conditional/malformed charset settings stay blocked.
Known charset settings in independently proven literal filesystem directories
are inactive for a full-root proxy because it bypasses that walk. Server/vhost
settings remain active. Other filesystem and authorization declarations retain
their own gates.

Filename-based MIME policy is independent and needs its own
[bounded conversion](ADR_PROXY_MIME_FALLBACK.md); without it the policy remains blocking. An owned target
Apache probe demonstrated that TypesConfig supplies a type from the proxy URL
when the backend omits Content-Type; backend-provided types take precedence.
Neither a root proxy nor charset conversion proves TypesConfig, AddType,
filters, forced types or other representation settings inactive. No extension
guessing or charset conversion may bypass those source gates. Qualify the
application's actual response metadata, status codes and encoding separately.

Regression coverage checks both compiler root planners, effective inheritance,
all original bindings, missing/invalid policies, bypassed literal directory
scope and continued MIME/representation rejection. Native fixtures check
default-off behavior, reload enable/change/disable, duplicate-type rejection
without replay, exact header ceilings and TCP/Unix HTTP/1/TLS HTTP/2 delivery.
An opt-in real Apache comparison checks GET/HEAD over HTTP and verified HTTPS,
six inheritance configurations and eight response type cases, including existing
charset, unrelated/parameterized types, substring presence and absent types.
These owned fixtures do not establish actual application encoding or capacity.

Primary reference: Apache 2.4.62
[ap_make_content_type](https://github.com/apache/httpd/blob/2.4.62/server/protocol.c),
[proxy Content-Type handling](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy_http.c)
and [mod_mime](https://github.com/apache/httpd/blob/2.4.62/modules/http/mod_mime.c).
