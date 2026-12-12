# Inactive upstream TLS settings on qualified HTTP/WS proxy routes

Apache's [SSLProxyEngine and related verification settings](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslproxyengine)
control TLS connections to proxy backends. They do not turn a literal `http://`
or `ws://` backend into an encrypted transport. These settings are distinct from
the site's frontend `SSLEngine`, certificates and client-certificate policy.

The converter can record four narrowly recognized source forms as inactive for
a selected native whole-root HTTP proxy:

- `SSLProxyEngine On` or `Off`;
- `SSLProxyVerify None`;
- `SSLProxyCheckPeerCN Off`;
- `SSLProxyCheckPeerName Off`.

Only effective global or direct virtual-host occurrences qualify. Existing
whole-root proxy qualification must succeed: known listener/name scope, supported
root mapping and every literal HTTP/WS target, member and Upgrade destination,
qualified Host/reuse/options, no unrepresented partial namespace and no separate
file/PHP deployment. Unknown source hooks, rewrites, auth and every other active
directive still block a candidate. A recognized parent never discards children.

The current endpoint planners reject HTTPS/WSS source targets. They must continue
doing so at this boundary: future encrypted-backend conversion must establish
transport applicability independently before reusing any inactive result.
The converter does not translate `Verify None` into a native verification bypass.
Native non-loopback transport still requires its own verified TLS or explicit
qualified WireGuard policy and service-identity preflight.

Each source occurrence retains its ID, source disposition, fingerprint and
affected scopes. Only the qualified site's `inactive_rule_ids` and the matching
evaluation's `inactive_scopes` are extended, with reason
`qualified_apache_http_ws_proxy_does_not_use_upstream_tls`. No native setting is
generated for it. Another selected or unselected site does not inherit that
inactivity. These fields remain separate from policy retained in Apache fallback.

Frontend TLS, proxy CA files, client verification, unexpected values/arguments,
conditional/directory/location settings, HTTPS/WSS targets, partial/excluded
routes and failed proxy plans retain their existing checks. A standalone
redirect is outside this narrow qualification even though it also opens no
backend. This is source applicability analysis, not backend health or encryption
attestation.

Compiler regressions cover whole-root HTTP and mixed HTTP/WS paths, unchanged
response headers, per-site global provenance, an unselected file site, absent
native verification bypass, HTTPS/WSS rejection, partial/excluded mappings,
unknown policy/contexts, independent auth/rewrite findings and fallback isolation.
Live source-server and application comparisons remain separate qualification.
