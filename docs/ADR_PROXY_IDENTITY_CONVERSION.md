# Literal Apache proxy forwarding identity

Native Apache selections may opt into
`request_header_policy = "zubio_proxy_identity_v1"`. The first subset requires
one fixed root HTTP proxy and complete, unconditional main-server/vhost
`RequestHeader set X-Forwarded-Proto http|https` and/or
`RequestHeader set X-Forwarded-Port PORT` declarations. Port literals must be
canonical decimal in 1..65535; header/action names are case-insensitive and a
trailing header-name colon is accepted.

Literal upstream Host/X-Forwarded-Host pairs have a separate, stricter opt-in in
[ADR_PROXY_FIXED_HOST.md](ADR_PROXY_FIXED_HOST.md). It preserves a fixed upstream
authority through existing native configuration and explicitly selects trusted
public forwarding normalization. The original scheme/port contract below
continues to reject Host rewrites.

The root may use the legacy planner or one direct root HTTP mapping under
`zubio_proxy_paths_v1`. Non-root, multiple-route, balanced and WS mappings are
not newly qualified by this contract.

Main-server edits precede vhost edits regardless of source-file placement.
Within each scope, original occurrence order applies and the last set for each
field wins. Every occurrence retains its binding, including overridden values.
The final scheme/port must match the qualified source transport and selected
public origin. The importer refuses to reproduce a literal identity mismatch.

Native proxying already discards client forwarding fields and underscore aliases,
then reconstructs trusted scheme/host/client identity. A matching source scheme
set binds to that mandatory handler behavior. A matching source port set emits
the optional native proxy-handler `forwarded_port_header = true`.

```toml
[sites.routes.handler]
kind = "proxy"
upstream = "application"
forwarded_port_header = true
```

This flag defaults to false, retaining existing configurations' behavior. When
enabled, the shared HTTP/1 and HTTP/2 proxy request builder emits exactly one
`X-Forwarded-Port` from the site's configured `public_origin` port, or its scheme
default (80/443). It does not use a client Host port, a supplied forwarding header,
the internal listener port or the upstream port. Reconstruction follows client
alias and hop-header removal, so a Connection nomination cannot suppress or
forge the computed field. This is configured origin metadata, not client
authentication or agent attestation.

No contract means source request edits remain blocking. Unknown/unused policies,
nginx/fallback selections, non-root/multiple/balanced/WS proxies, static/PHP/redirect phases and
directory/URL contexts remain outside this subset. Expressions, setifempty,
early/env/conditional edits, unset/append and other header fields also remain
blocked. Recognizing some literal rows cannot discard another edit in the same
selection. Other source, resource, TLS and authorization gates remain independent.

Native mandatory sanitization can remove more spoofable aliases than Apache.
This contract does not provide arbitrary request-header rewriting or preserve
an application dependency on client-supplied forwarding metadata. Qualify the
actual upstream application's proxy trust and canonical URL behavior separately.

Regression checks cover explicit selection, inheritance/order, conflicting
origins, malformed and unqualified edits and precise original-rule provenance.
Native TCP/Unix checks exercise HTTP/1 and TLS HTTP/2, default-off behavior,
reload enable/disable, default/non-default origin ports, client spoofing and hop
nominations. An owned Apache comparison checks GET/HEAD over HTTP and verified
HTTPS, including non-default public ports and forged inputs. These fixtures do
not establish production application or resource qualification.

Primary reference: [Apache RequestHeader](https://httpd.apache.org/docs/2.4/mod/mod_headers.html#requestheader).
