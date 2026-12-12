# Explicit Apache balancer conversion

A selected native Apache site must choose both
`proxy_policy = "zubio_proxy_paths_v1"` and
`balancer_policy = "zubio_balancer_v1"`. This accepts a bounded native policy;
it does not assert complete mod_proxy_balancer equivalence.

Only literal site-local `balancer://NAME[/]` groups with numeric HTTP or WS root
members qualify. Groups cannot inherit, nest or mix transport schemes. Each has
1..32 distinct members and only `BalancerMember`/`ProxySet` children. Every group
must contribute to a qualified route; unused worker state is not discarded.
Unqualified auth/context rules, DNS, HTTPS/WSS, sticky sessions, draining,
expressions, templates and unknown parameters remain blocking.

The mapper accepts `lbmethod=byrequests`, bounded unique `failonstatus` error
codes and explicit `forcerecovery=Off`. Absent force recovery selects the same
conservative native behavior: when all members are unavailable, return 503
instead of Apache's default forced recovery. A request is selected once and is
never replayed after a send attempt. Decimal integer load factors 1..100 map to
smooth weighted selection. Member `route` labels contribute to stable native
names; they do not implement session affinity.

Members may specify a common retry interval, TCP keepalive, idle `ttl`, connection
timeout and response timeout. TTL is an unused-idle lifetime, not a maximum
connection age. OS keepalive timings remain OS policy. Native per-member bounded
pools are shared by named groups within one generation, under global admission.
Apache process-derived capacities and scheduler histories are not copied.

Uniform GET/GET11 or HEAD/HEAD11 health policy maps the path, interval and
pass/fail thresholds (source defaults 1/1). Native probes use HTTP/1.1 even for
Apache's HTTP/1.0 GET/HEAD modes. They accept 200..399, follow no redirects,
limit bodies to 16 KiB and use an absolute timeout of min(interval, 3 seconds).
At most two run, additionally capped at half global upstream capacity; resource
pressure skips a sample. Initial eligibility, passive cooldown and active health
are separate; no request retry or forced recovery bypasses them. Qualify these
deliberate resource and protocol differences against actual backends.

The emitter preserves group/member/settings provenance and expands reverse
references into the vhost-wide ordered member URL table. Regression tests cover
weights, health/pool settings, shared groups, reverse ordering, missing contracts,
unknown options, malformed memberships and unsupported contexts. Runtime tests
separately cover weighted selection, no POST replay, cooldown, active health,
retirement, malformed/slow probes, TLS/H2 and WebSockets.

Source semantics: [mod_proxy](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html),
[mod_proxy_hcheck](https://httpd.apache.org/docs/2.4/mod/mod_proxy_hcheck.html)
and Apache's
[ordered reverse mapper](https://github.com/apache/httpd/blob/2.4.x/modules/proxy/proxy_util.c).
