# Disabled SSI and unused authorization captures on static roots

`[sites.files] ssi_policy='zubio_disabled_static_ssi_v1'` adopts ordinary native
static metadata for one exact global/vhost `AddOutputFilter INCLUDES .shtml`
declaration. Complete `zubio_directory_tree_nofollow_v2` planning must prove
Includes disabled at the unchanged root, with qualified override/authorization
policy and no active handlers or aliases. Unknown SSI, filter, cache, XBitHack,
error-handler and narrower-context controls remain blocking. PHP and other
handlers require their independent complete conversion or retirement.

Bytes remain unparsed. The explicit difference is caching/preconditions:
Apache's disabled filter can suppress ETags and bypass local preconditions,
while native static serving retains its ordinary configured/weak ETags,
conditional responses and conservative range policy. Thus a matching wildcard
If-None-Match can yield native 304 where Apache returns 200; a failing If-Match
can yield native 412 where Apache returns 200. This is an explicit adoption of
the existing static representation contract, not an inactive-filter claim and
not an SSI interpreter. No runtime code, dependency or feature is added. See
Apache's [include implementation](https://raw.githubusercontent.com/apache/httpd/2.4.62/modules/filters/mod_include.c)
and [conditional handling](https://raw.githubusercontent.com/apache/httpd/2.4.62/modules/http/http_protocol.c).

`authorization_policy='zubio_static_authorization_capture_v1'` separately proves
1..32 exact ordinary global/vhost SetEnvIfNoCase Authorization captures into
HTTP_AUTHORIZATION unused. It requires the complete unchanged static tree and
`zubio_disabled_static_content_v1`. Unknown directives prevent this proof;
known converted policy, including independently qualified global transport
policy, remains subject to the existing conservative operand and environment-reader
veto. Basic realm expressions and references are checked before physical auth
rows leave that scan. Complete Basic authentication consumes the HTTP
field directly and stays active, HTTPS-only and independently budgeted. The
proof evaluates effective directory Options before excluding them from the
reader scan; ancestor flags cannot be assumed disabled without that evaluation.

The compiler never creates an application environment or forwards the capture.
Source/provenance stays intact, and shared global declarations remain gated for
other owners. Mixed handlers, active SSI and unknown consumers cannot inherit
this proof. Omitting either policy preserves the previous migration gates.

Tests cover opt-in/provenance, shared owners, Basic/TLS preservation, unknown
consumers, environment references, regex changes, malformed/narrower filters
and enabled parsing. A real-Apache fixture compares unparsed bytes, validators,
conditions and ranges, and includes an active parser/capture positive control.
That comparator is a development dependency only.
