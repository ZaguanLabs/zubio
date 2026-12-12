# Literal host redirects before application dispatch

Selected Apache native sites may explicitly choose
`redirect_rewrite_policy='zubio_host_redirect_v1'`, together with
`redirect_policy='zubio_redirect_v1'`. This accepts exactly one local group:

```apache
RewriteEngine On
RewriteCond %{HTTP_HOST} ^www\.example\.test(?::443)?$ [NC]
RewriteCond %{THE_REQUEST} "\s(/[^\s?]*)"
RewriteRule ^ https://example.test%1 [R=301,L,NE]
```

The host expression must be an anchored, escaped literal site name, with the
optional standard port matching the source site's literal SSL activation.
Plaintext uses `(?::80)?$`. The name must appear explicitly among the site's
names; a wildcard owner cannot stand in for this proof. Arbitrary expressions,
header substitutions, flags and inheritance are rejected. No regex interpreter
runs in the daemon.

The target is a literal HTTPS origin without path, query, fragment or userinfo.
Status 308 is also accepted. One unconditional THE_REQUEST/capture redirect may
follow the host group as a final whole-site fallback. No additional rewrite
groups or literal Redirect directives can share this template. Unknown policy
and active filesystem/PHP/authentication semantics retain their ordinary gates.

The named redirect becomes a native root route with `hosts=["www.example.test"]`.
A final unconditional redirect keeps its separate target and unrestricted root
route. Alternatively, a complete qualified proxy mapping remains active for
other names. Named routes precede unrestricted application routes, including
more specific proxy prefixes. The compiler removes only the fully proved
rewrite identities from the proxy rewrite planner and records them on the
redirect handler and host selector. It never marks application mappings inactive
or suppresses an unknown rewrite. The existing proxy/balancer/WebSocket contracts
remain necessary wherever applicable; extra Upgrade rewrites are unsupported in
this template.

This ordering follows Apache's server-context rewrite translation hook, which
registers before proxy translation. See the hook registration in
[mod_rewrite.c](https://raw.githubusercontent.com/apache/httpd/2.4.x/modules/mappers/mod_rewrite.c)
and [mod_proxy.c](https://raw.githubusercontent.com/apache/httpd/2.4.x/modules/proxy/mod_proxy.c).
This does not qualify arbitrary directory rewrites, custom-module hooks or
authentication phases.

The explicit native policy uses the already validated, normalized request DNS
name. It ignores client Host ports and forwarding headers, and accepts the
normal trailing-dot normalization. Thus an unexpected client Host port or
trailing dot can select the named native redirect where the source's raw-header
regex would choose its fallback. The target stays a fixed configured origin;
client input cannot choose a destination authority. Canonical path encoding,
namespace guards, bounded empty responses and query preservation follow the
existing redirect contract. This is a chosen native policy, not byte equivalence
with raw THE_REQUEST substitutions. Verify public aliases, paths, queries and
application traffic before deployment.

Regression coverage includes separate fallback targets, complete group order,
source provenance, malformed/foreign hosts and ports, missing contracts, extra
rules, active proxy mappings and actual native upstream acquisition counts.
Native host-selector tests additionally cover H1/H2, SNI/site isolation, reload,
decoded paths, directory indexes and Markdown siblings.
