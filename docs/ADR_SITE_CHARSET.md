# Uniform site response charset defaults

Native site `default_charset = "UTF-8"` applies a bounded metadata-only default
to ordinary static, FastCGI and HTTP proxy responses. Omission disables it. The
label follows the same 1..64 ASCII grammar as the existing proxy handler field.
It does not transcode payloads or replace an existing charset declaration.
Informational responses, 204 and 304 retain their existing metadata behavior.

The shared response boundary uses the already qualified Apache-compatible
case-insensitive substring checks for text/plain, text/html and charset=.
Missing types remain missing; unrelated types remain unchanged. Duplicate or
non-ASCII Content-Type fields fail before commitment when the default is enabled.
An upstream failure returns bounded 502 without replay; invalid generated static
metadata returns bounded 500. Header growth shares the final byte/count ceilings.
Bodies, cookies, resource leases and backpressure remain governed by their
ordinary handlers. Existing proxy-handler defaults run first and therefore take
precedence by supplying an explicit response charset.

Apache selections may choose `site_charset_policy='zubio_uniform_charset_v1'`.
The converter requires an explicit effective ordinary global/vhost
AddDefaultCharset. One occurrence per scope is accepted; a vhost value replaces
the global value. Known literal physical-directory values must exactly match
the effective default. Off maps to absence of the native default, On to
iso-8859-1, and other bounded labels retain their spelling.

This uniform proof owns only the recognized charset declarations. They stay
actively mapped to the real emitted site field, or site container for disabled
policy. Original IDs, parents and source identity remain intact. Those declarations
can leave content planning only after this complete proof; all MIME, handler,
filesystem, authentication, filter, include and error-document gates remain.
Already independently inactive directory declarations retain their original
inactivity rather than becoming active mappings.

URL, regex, nested/conditional, repeated, nonliteral and nonuniform directory
settings remain unsupported. Upgrade conversion, explicit WS destinations and
simultaneous legacy proxy-charset conversion require separate qualification.
Apache fallback and nginx cannot use this contract. Omitting it preserves prior
report/configuration behavior. This is not per-directory transcoding or a claim
that application bytes match their declared encoding.

Tests cover strict native labels, static and FastCGI HTTP/1/HTTP/2, unmodified
UTF-8 body bytes under different labels, cookies, reload rollback, ambiguous
upstream metadata rejection without replay, source inheritance and per-owner
provenance. An opt-in real Apache static fixture compares GET/HEAD with MIME
tables and uniform directory declarations. Existing legacy proxy charset tests
continue to cover header boundaries and presence checks through the same helper.

Primary references: [Apache AddDefaultCharset](https://httpd.apache.org/docs/2.4/mod/core.html#adddefaultcharset)
and [Apache ap_make_content_type](https://github.com/apache/httpd/blob/2.4.62/server/protocol.c).
