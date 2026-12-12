# Explicit root WebSocket rewrite conversion

Select `websocket_policy = "zubio_websocket_rewrite_v1"` together with
`proxy_policy = "zubio_proxy_paths_v1"`. A group destination also needs
`balancer_policy = "zubio_balancer_v1"`. The contract accepts strict native
WebSocket negotiation and canonical request-target handling, rather than
emulating arbitrary mod_rewrite behavior.

The supported source consists of one virtual-host-local `RewriteEngine On`,
two conditions testing `%{HTTP:Upgrade} websocket [NC]` and
`%{HTTP:Connection} upgrade [NC]`, and one root proxy rule. The conditions may
exchange order, but must both precede the sole rule. Supported patterns are
`^/(.*)$` and `^/?(.*)`, flags `[P,L]` or `[L,P]`, and a literal numeric WS root
or local WS balancer root followed by `$1`. No inherited, extra, directory,
partial-path, map, expression or other rewrite directives qualify.

Exactly one ordinary HTTP root mapping must preserve the root path. The emitter
retains that ordinary destination and adds `handler.websocket_upstream`, naming
a separate HTTP transport pool or WS-member group. Every source rewrite and
worker rule retains handler provenance. Unused or contradictory groups block.

Only valid native HTTP/1.1 GET openings with supported version, key, Connection
and Upgrade tokens acquire the alternate socket. Regex substring matches in
Apache are replaced by validated token/key negotiation; malformed attempts are
rejected before either destination is acquired. Ordinary HTTP stays on its
ordinary destination. The same canonical/protected path policy, query handling,
vhost-wide reverse table, header budgets, auth gate, global admission and finite
tunnel deadlines apply. HTTP/2 extended CONNECT remains unsupported.

Qualify upgrade rejection, ordinary application behavior and live bidirectional
traffic against the selected source. Converter tests cover the two root patterns,
direct/group selection, provenance, missing contracts and unsupported mutations.
Runtime tests exercise TCP/Unix destinations, direct/groups, malformed openings,
HTTP separation, quota release and reload removal. These tests do not establish
full equivalence with every Apache rewrite or WSTunnel version.
