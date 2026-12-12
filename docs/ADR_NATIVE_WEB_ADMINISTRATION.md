# Native status and balancer administration

Status: native implementation and focused regression checks; target release and
source-migration qualification remain required. Existing deployments do not gain
these routes automatically.

`server_status` and `balancer_manager` are explicit native route handlers. They
require a site or route IP allowlist without unrestricted networks. An empty
allowlist denies everyone. Existing listener/SNI/authority, trusted client-IP,
site/route access and optional site Basic authentication still apply. Manager
routes additionally require an HTTPS public origin and 1..8 named balancers
exclusively used by that site. They cannot manage physical upstreams directly,
unrouted groups or a group shared with another site.

```toml
[[sites.routes]]
exact = "/server-status"
access = { allow = ["127.0.0.1/32", "192.0.2.10/32"] }
handler = { kind = "server_status" }

[[sites.routes]]
exact = "/balancer-manager"
access = { allow = ["127.0.0.1/32", "192.0.2.10/32"] }
handler = { kind = "balancer_manager", balancers = ["application"] }
```

The balancer must already exist and be selected by a proxy route of this site.
Exact matchers are suitable for ordinary native configuration. Explicit literal
prefix matching is also supported for qualified source Location semantics;
static file handlers still cannot enable literal prefix matching.

## Views and state changes

GET/HEAD produce self-contained HTML. `?auto` or `?format=json` returns bounded
native JSON, not Apache's scoreboard format. There are no external fonts,
icons, scripts, server binaries or package configuration dependencies. Pages show
only this site's routed balancers and member indices, health, enabled state,
weights and bounded counters. Aggregate connection/request/worker counts are
daemon-wide. They do not expose request URLs, headers, credentials, upstream
addresses or filesystem/configuration paths.

The manager can enable/disable configured members and change weights 1..1000.
Disabling stops new selections; requests already selected finish normally.
Health checks and passive cooldowns continue to apply; enabling a member does
not force it healthy. No arbitrary destination, member creation, shell command,
configuration editor or remote reload operation is provided.

Changes affect the shared scheduler of this generation, across frontend workers.
They do not rewrite configuration. Reload/restart restores configured weights,
enables members and replaces page tokens. Permanent changes belong in reviewed
configuration and the normal transactional reload workflow.

The HTML form uses a fixed CSP-authorized script. A mutation is POST with exactly
four query fields: `group`, zero-based `member`, `enabled=0|1` and `weight`.
It requires `Content-Length: 0`, no transfer coding/Expect, exactly one matching
Origin and one `X-Zubio-Admin-Token` header from the authorized manager page.
Origin must match the validated request authority and HTTPS port, including
accepted site aliases; a different site's origin is rejected. Cross-site fetch
metadata is rejected. GET cannot change state. Unknown/duplicate fields,
noncanonical numbers and out-of-scope groups/members fail closed. A valid change
returns 204. The script sends an explicit empty body; clients must not send form
fields in the body. Normal body framing is validated before any mutation.

Each manager route has a 256-bit random token, scoped to its immutable generation.
Tokens are generated with the existing TLS provider, retained with zeroizing
storage, and invalidated by reload. The token header and its underscore alias are
stripped from all proxy/FastCGI forwarding, including after a route changes.

## Availability and response boundaries

These handlers perform no filesystem, subprocess or upstream operation. Ordinary
frontend/request admission, body deadlines, downstream progress, cancellation and
shutdown policy apply. Snapshot work is bounded by existing balancer/member
configuration limits. Rendering reserves 192 KiB from the shared buffer quota before
snapshot/output work; output is capped at 128 KiB. The reservation follows response
bytes until delivery or cancellation. Oversized pages or exhausted quota fail
with a bounded 503; JSON offers a more compact view for large groups.

Final response policy enforces no-store, nosniff, no-referrer, same-origin resource
policy, frame denial and a restrictive CSP with the exact fixed script hash.
Configured response-header policies cannot override these guards or enable CORS
for the operational page. Errors carry the same route guards after authentication.

Tests cover schema restrictions, same-site ownership, IP denial despite forged
forwarding headers, CSRF/Origin/token/query/method rejection before 100 Continue,
alias origins, actual member selection, all-disabled 503, re-enabling, weight
updates, configuration immutability, token/state retirement on reload, private
header stripping, HTTP/2 framing rejection and stalled-response quota release.

This is a native operational interface, not an Apache HTML/API compatibility
layer. Preserving source routes also requires explicit migration policy and
proof of their original access, ordering, balancer and transport configuration.
No selected source site becomes migration-ready solely from these handlers.

## Explicit source migration

`web_admin_policy = 'zubio_native_web_admin_v1'` requires Apache, HTTPS,
`zubio_proxy_paths_v1`, `zubio_balancer_v1`, one whole-root HTTP balancer and
optionally a balanced WebSocket upgrade. Every declared group must be referenced.
It accepts only the two ordinary vhost-local reserved Location prefixes, matching
SetHandler, literal nonempty Require-ip policy, and default/explicit AuthMerging
Off. Other URL sections, nested policy, merged authorization, unknown headers or
handlers, file/PHP namespaces and competing redirects remain blocking.

This is an intentional native replacement. Source ProxyPass exclusions placed
after a catch-all do not prevent proxy translation. Even correctly ordered
segment exclusions differ from literal Location prefix matching at suffixes.
The explicit contract restores the declared administration handlers at the full
literal prefixes, including descendants and suffix spellings, before application
proxying. Source IP restrictions remain effective. Owned Apache comparison
fixtures cover both source orderings, suffix behavior and IP denials; native
administration requests open no application socket.

Independent `zubio_web_admin_url_local_v1` retains complete, disjoint global
Require-local URL guards. It does not retire application authorization.
`balancer_metadata_policy = 'zubio_private_balancer_metadata_v1'` explicitly
replaces narrowly recognized worker-name diagnostic headers with site-wide
removal, including copies supplied by upstreams and error responses. Worker
URLs belong in the protected native view rather than public response headers;
the native view itself exposes member indices rather than backend addresses.

`proxy_transport_policy = 'zubio_web_admin_transport_v1'` requires complete,
unique ordinary vhost-local KeepAlive On, finite MaxKeepAliveRequests,
KeepAliveTimeout, Timeout and ProxyTimeout declarations. It retains the HTTP/1
request cap through `sites.limits.http1_keepalive_requests` and inherits
ProxyTimeout into each balanced worker's response-progress timeout unless that
worker has an explicit timeout. Configured native frontend header/progress/idle
timers must be at most 60 seconds and no longer than their source counterparts.
Absolute upload, sliding-rate, admission and shutdown bounds remain independent.
HTTP/2 stream admission does not use this HTTP/1 connection request cap. The
source frontend timer replacement is recorded as a policy difference.

For source sites that explicitly select TLS1.3 only and have no cipher/order
declarations, independent `tls_security_policy = 'zubio_tls13_defaults_v1'`
records replacement of unspecified Apache/OpenSSL cipher defaults with the
native provider's fixed three TLS1.3 AEAD suites and server preference. It does
not accept TLS1.2/mixed protocol sets, explicit cipher/order settings, system
crypto expressions, client authentication or unknown TLS controls. This differs
from `zubio_modern_tls_v1`, which requires complete explicit source settings.
Unsigned Apache SSLProtocol operands reset the preceding set, so
`TLSv1.2 TLSv1.3` selects TLS1.3 only. Source reference:
[Apache 2.4.62 protocol parser](https://github.com/apache/httpd/blob/2.4.62/modules/ssl/ssl_engine_config.c).

`site_charset_policy = 'zubio_web_admin_charset_v1'` permits complete uniform
charset defaults in this closed namespace, preserving existing charsets without
body transcoding. `proxy_mime_policy = 'zubio_web_admin_mime_v1'` retains captured
global TypesConfig and literal AddType fallback for missing ordinary upstream
Content-Type. It does not read files, sniff bytes or select execution handlers.
These policies use ordinary response paths; informational WebSocket handshakes
and opaque frames remain unchanged. Unknown, nonuniform, conditional and URL
metadata policy still requires independent conversion.

`proxy_environment_policy='zubio_web_admin_environment_v1'` applies the existing
complete literal transport-flag validation in this closed namespace. Presence of
proxy-nokeepalive or proxy-initial-not-pooled disables reuse and idle retention
for all balanced ordinary/upgrade members while preserving their timeouts and
quotas. Chunked aliases retain native bounded streaming precedence over sendcl.
HTTP/1.0 forcing, sendcl without a chunked alias, application environment and
unknown/conditional environment consumers remain blocking.
