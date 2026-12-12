# Finite Apache request-body admission

A native Apache selection may explicitly set
`body_policy = "zubio_body_limit_v1"` at site scope. This maps an effective,
positive literal server/vhost `LimitRequestBody` into `sites.limits.body_bytes`.
It uses the existing native admission guard across H1/H2 body consumers; no
second body parser, allocation pool or unbounded upload mode is introduced.

```toml
[[sites]]
scope = 4
mode = "native"
public_origin = "http://public.example.test"
body_policy = "zubio_body_limit_v1"
```

The source must contain an explicit limit. The importer does not infer a
version-dependent Apache default. Direct main-server declarations inherit into
the selected vhost; a vhost value replaces the main-server value, including a
wider positive value. The last literal declaration within each scope wins;
every original occurrence retains its binding. Unknown conditions,
nondecimal/malformed values and directory/file/URL-context body declarations
remain blocked. Only nonnegative decimal values within signed 64-bit range are
recognized. An effective zero means unlimited and remains rejected; a zero
ancestor overridden by a positive vhost value can qualify. Unknown/unused
contracts, nginx and fallback selections also fail closed.

The converter never clamps or raises an upload budget. The selected positive
limit must fit the explicitly configured native global `limits.body_bytes`, or
its default, before a candidate can pass native validation. A 10 GiB source limit
therefore cannot qualify under the 16 MiB native default. Raising that global
number is an independent operator choice requiring storage, transfer deadlines,
spool, upstream and application qualification. In particular, the separate
FastCGI buffering ceilings do not grow with a body limit. A parsed large integer
is not evidence that a large upload is deployable.

This contract deliberately chooses early site-wide native admission: a known
oversize Content-Length can receive 413 before handler contact, and streamed
bodies are counted as data arrives. Streamed proxy requests may already have
contacted an upstream before overflow is discovered. Rejection timing, generic
error formatting and metadata can differ from Apache. Early redirect phases
cannot be combined with this conversion until their ordering is qualified.
Other access, handler, transport and resource rules retain their own gates.

Every participating original scalar declaration retains its occurrence and
site-specific provenance at `sites[N].limits.body_bytes`, including overridden
ancestors. No contract means no generated body-limit pointer: recognizing the
syntax alone cannot discard the source policy. An unselected or differently
configured site does not borrow another site's bound.

Regression coverage includes explicit selection, inheritance/replacement across
multiple sites, overridden unlimited ancestors, positive global budget checks,
unsupported contexts and redirect phases. The owned Apache comparison exercises
GET/HEAD with Content-Length and chunked bodies below, at and above the limit.
This does not qualify a production application corpus or large-upload capacity.

Primary reference: [Apache LimitRequestBody](https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestbody).
