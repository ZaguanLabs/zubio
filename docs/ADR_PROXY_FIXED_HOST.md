# Literal upstream Host and trusted public forwarding identity

## Decision

Apache selections may explicitly choose
`request_header_policy='zubio_proxy_fixed_host_v1'` for one unchanged fixed root
HTTP proxy. This extends the literal identity model with a complete pair of
late server/vhost `RequestHeader set Host AUTHORITY` and
`RequestHeader set X-Forwarded-Host PUBLIC_AUTHORITY` declarations, effective
`ProxyPreserveHost On`, and optional scheme/port sets from the existing identity
subset. The older `zubio_proxy_identity_v1` continues to reject Host edits.

The upstream Host authority is a validated literal of at most 255 bytes. It can
be a DNS name or numeric authority, with an optional valid nonzero port; it never
becomes a connection destination. Userinfo, paths, lists, whitespace/control
bytes, variables and expressions do not qualify. The final public forwarding
host must exactly match the selected `public_origin` authority, including its
explicit-port spelling. Scheme and port sets must independently match that
origin and the qualified source transport. Both Host fields are mandatory even
when other identity fields are present; unused or unknown contracts fail.

Main-server edits precede vhost edits regardless of textual placement. Within
each scope the last set per field wins; all original occurrences retain bindings,
including overridden sets. The legacy root planner and one unchanged direct HTTP
root under `zubio_proxy_paths_v1` qualify. URI replacement, additional routes,
balanced/upgrade/WS mappings, static/PHP/redirect phases, narrower contexts,
unresolved conditionals and arbitrary edits retain their gates.

## Native representation and security boundary

The compiler changes only existing native configuration: the literal Host
becomes `upstreams.authority` and the handler uses `authority_policy='configured'`.
This gives the upstream its fixed Host while native forwarding metadata uses the
configured public origin. The TCP/Unix endpoint, upstream scheme, reverse URL
table, transport protection, pool and admission budgets retain their independent
meaning. A different Host string grants no endpoint, DNS, TLS or WireGuard access.
No runtime schema, request-header replay engine, new dependency or per-request
work is introduced by this conversion.

Host rows bind to the route's upstream reference and authority policy. Public
forwarding-host rows bind to `sites[N].public_origin` and the same authority
policy. Scheme/port rows retain their original native pointers. Source rule IDs,
fingerprint, scope and include provenance remain intact.

## Explicit compatibility differences

This contract selects **one reconstructed public X-Forwarded-Host**. It is not
byte-for-byte reproduction of Apache's forwarding metadata. The migration report
records this policy difference explicitly, before application qualification.

An owned 256-request observation on fidelity's Apache found that with its normal
proxy header insertion enabled, a literal public X-Forwarded-Host set is followed
by the rewritten Host: `public.test:8080, backend.invalid:82`. A client Connection
nomination can remove the configured public field and scheme/port edits before
the proxy adds its own value. Supplied underscore forwarding aliases can also
survive. These are observed target behaviors, not requirements for Zubio.

Native reconstruction already removes spoofable aliases and hop nominations
before producing the fixed Host, one public X-Forwarded-Host and trusted scheme/
client metadata. An optional source port set enables the existing
`forwarded_port_header`. Native `Forwarded` also retains its single public host.
Clients cannot select the fixed Host or suppress these computed fields. Other
headers and cookies retain normal bounded forwarding policy.

Applications that use the last element of Apache's host list, trust underscore
aliases, or depend on suppressed forwarding fields need explicit application
changes/qualification. A source-compatible config cannot be declared production
ready from this compiler contract alone. Explicit ProxyAddHeaders or other
unconverted policy remains separately blocking; it is not silently discarded.

## Verification

The source-only observation covers TCP/Unix upstreams, ProxyPreserveHost On/Off,
ProxyAddHeaders On/Off, main-server directives before/after the vhost, primary/
alias authorities, GET/HEAD, spoofed fields and hop nominations. It runs as
UID969/GID968 with no capabilities in a private network, using disposable Apache
and backend processes. Public services and installed binary identities are
checked unchanged.

Compiler regressions cover mandatory opt-in/pairing, inheritance, exact origin,
overridden-rule provenance, fixed authority with unchanged endpoint, old-contract
rejection, invalid and oversized values, expressions/conditions/URL/directory
contexts and mixed/excluded/replaced/WS mappings. Runtime fixtures exercise the
compiled config over HTTP/1 and verified TLS, TCP/Unix upstreams, configured
default/non-default public ports and aliases, then native HTTP/2. Source
comparisons assert the fixed upstream Host and body equality while explicitly
checking the documented forwarding differences rather than hiding them.

Primary references: Apache's
[RequestHeader processing](https://httpd.apache.org/docs/2.4/mod/mod_headers.html#requestheader),
[ProxyPreserveHost](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html#proxypreservehost)
and [proxy request construction](https://github.com/apache/httpd/blob/2.4.x/modules/proxy/proxy_util.c).
Installed-build behavior is established by the owned observations; current
upstream code alone does not attest an older target or a vendor backport.
