# Native TRACE rejection

Zubio rejects TRACE with 405 in shared request admission before authentication,
request-body collection, tarpit admission, filesystem selection or upstream
acquisition. It covers HTTP/1 and HTTP/2, native proxy/FastCGI, synthetic handlers
and Apache fallback. ASCII case variants are also rejected so another component
cannot reinterpret their spelling. Ordinary method and application authorization
policies remain independent.

The HTTP/1 denial closes the connection without waiting for a declared or chunked
body or sending 100 Continue. HTTP/2 denies only the stream; a later ordinary
request can use the same connection. Denials do not echo request fields or body
bytes. Normal authority, site and site-address admission still precede this
method check, so unknown names and denied peers retain their earlier responses.

This fixes a migration policy gap: the previous common admission rejected CONNECT
but allowed TRACE to reach proxy and PHP routes, while static routes already
rejected it. It is not evidence of a system compromise or a claim that enabling
TRACE alone creates one.

The Apache importer recognizes only literal `TraceEnable Off` at effective
global or direct virtual-host scope. It records `S_NATIVE_METHOD_POLICY`, using
the mandatory native behavior rather than a newly emitted switch. On, extended,
unknown operands, invalid contexts and unresolved conditions remain blocking.
TRACE declarations cannot be marked retained by Apache fallback because the
native frontend owns this decision. Native case-insensitive rejection, generic
error bodies and method-discovery metadata may differ from source responses.

Apache documents that Off affects both its core server and mod_proxy and returns
405; see [TraceEnable](https://httpd.apache.org/docs/2.4/mod/core.html#traceenable).
This edge method restriction does not interpret application-specific method
override headers, authorize other methods or prove application behavior.

Regression coverage includes withheld uploads, Expect, chunking, mixed-case
methods, secret-free denials, zero upstream/spool/auth work and healthy following
requests over HTTP/1 and HTTP/2, plus source settings and fallback qualification.
