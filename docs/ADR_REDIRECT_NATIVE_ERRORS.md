# Explicit native errors for redirect-only Apache sites

The per-site migration option
`error_response_policy='zubio_redirect_errors_v1'` adopts Zubio's existing bounded
native error responses instead of Apache custom 403/404 ErrorDocument routes.
It requires both `redirect_policy='zubio_redirect_v1'` and
`redirect_phase_policy='zubio_early_redirect_v1'`, plus a complete literal root
redirect proof. It composes with the separately qualified shadowed-redirect
policy. Defaults and earlier profiles are unchanged; the serving binary gains
no new error-page interpreter, internal dispatch, file access or schema field.

This is an intentional policy replacement, not equivalence or inactivity.
Apache custom errors can still run for frontend failures even when ordinary
requests always redirect. Native status, body and Location can differ. The
original directives retain their IDs/parents/source identity and receive
`mapped_scopes` only for qualified owners. When a candidate is emitted, their
generated pointer identifies the owning native `sites[N]` container, whose
built-in errors apply. No fictitious error-page field or custom route is emitted.

The finite subset is 1–4 ordinary global/vhost ErrorDocument declarations for
statuses 403/404 and canonical local URI paths of at most 1024 bytes. A status
may occur once per level; global and vhost occurrences remain recorded together.
Other statuses (including authentication/availability errors), default/message/
external/relative targets, query/fragment/encoded/dot-segment paths, duplicate or
narrower contexts and unresolved conditions remain blocked. Explicit files/PHP,
proxy, partial/rewrite/mixed routes, unknown authorization/handlers, transport
and shared-name ownership retain their gates. The compiler never opens an error
target or assumes it is a harmless static file.

On the reviewed Apache 2.4.62 fixture, encoded slashes and NUL paths produced
404. A local ErrorDocument attempt changed the error body while retaining 404,
because its internal redirect encountered the site's 301 redirect recursively.
The same malformed native requests retain 400 with an empty body. Ordinary
requests preserve the literal 301 Location. Native protected paths remain 403,
duplicate credentials remain 400, and no custom error URI is dispatched. These
observations qualify the recorded fixture, not all possible Apache modules.

Primary references:

- [Apache ErrorDocument semantics](https://httpd.apache.org/docs/2.4/mod/core.html#errordocument)
- [Apache 2.4.62 error and internal-redirect handling](https://github.com/apache/httpd/blob/2.4.62/modules/http/http_request.c)

Regression fixtures cover explicit opt-in, active per-site provenance, inherited
occurrences, shadow-policy composition, unsupported targets/statuses/contexts,
ordinary redirect behavior and malformed/protected/duplicate-header denials.
Optional real Apache controls distinguish custom and default 404 bodies across
GET/HEAD/POST without following redirects or contacting application upstreams.
Source files and fingerprints remain unchanged. A valid partial export remains
separate from full-source compatibility and production release qualification.
