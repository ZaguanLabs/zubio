# Shadowed whole-path proxy captures

Apache-only `proxy_shadow_policy='zubio_shadowed_proxy_v1'` requires explicit
`proxy_policy='zubio_proxy_paths_v1'` and one ordinary unchanged root HTTP
ProxyPass. It proves 1..32 later same-vhost ProxyPassMatch declarations cannot
win the ordered proxy alias walk. No native regex route or dead endpoint is
created, opened or preflighted.

The finite accepted patterns are `/(.*)`, `^/(.*)` and `^/(.*)$`. Each target
must be a literal private numeric HTTP base ending in `/$1`, optionally followed
by `nocanon`. Other captures, expressions, interpolation, worker parameters,
global/earlier matches, balancing, upgrades, files/PHP deployments, redirects,
rewrites and competing routes stay blocked. URL-local policy needs its separate
complete contract before its routing declarations can leave this proof's view.

The winner must independently pass the ordinary HTTP path compiler. Only proven
capture IDs become inactive for that selected owner; original parents and source
identity remain unchanged. This can establish the existing root proxy's separate
filesystem inactivity facts, but it does not discard unknown handlers, response
policy, active environment consumers, TLS or network-trust requirements.
Omitting the policy retains earlier behavior and reports.

Apache 2.4.62 [mod_proxy.c](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy.c)
appends ordinary and regex server mappings to the same alias array and returns
at the first match in `proxy_trans`. Server inheritance places global entries
before vhost entries; this contract therefore excludes all global captures and
requires one vhost winner before every supported capture. Optional `nocanon`
does not create an earlier encoded-mapping phase. Mapping/interpolation/worker
options are excluded because they can change phase applicability or startup
worker behavior even when a route looks shadowed.

Regression fixtures cover explicit activation, source provenance, absent native
dead targets, unknown options, reversed order, global scope, competing handlers,
unknown environment consumers and the 32-rule ceiling. An opt-in unprivileged
real-Apache comparison counts both owned backends and verifies that a reversed
control dispatches the capture, while the qualified order never contacts it.
