# Literal worker settings on a single HTTP root proxy

`proxy_pool_policy='zubio_literal_http_pool_v1'` is an Apache migration opt-in
requiring `proxy_policy='zubio_proxy_paths_v1'`, exactly one root-to-root private
numeric HTTP ProxyPass, and no explicit worker definitions, file/PHP deployment,
balancing or upgrades. It accepts bounded whole-second connectiontimeout and
timeout (1..86400), disablereuse on/off, and HTTP-inactive flushpackets on/off.
Duplicate/unknown options, fractional/unit values, alternate protocols, multiple
mappings and worker sharing remain blocking. The extra policy requires an actual
timeout or flush declaration; existing simple reuse mapping keeps its old contract.

Validated connection/response-progress settings attach to the emitted native
pool. Independently qualified no-keepalive transport flags can disable reuse
without resetting these timeouts. Frontend upload deadlines, minimum rates,
downstream writes, admission and shutdown bounds remain separate. No additional
buffering, output parsing or flush transformation is introduced.

Apache documents flushpackets as effective only for AJP/FastCGI, so recognizing
its on/off setting on this closed HTTP namespace has no source HTTP effect:
[Apache mod_proxy worker parameters](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html).

The public original source report, its occurrences and fingerprint remain intact.
Only a private planning copy projects the proven ProxyPass into the existing
literal mapping shape; the proven pool is attached before output. Site-specific
active provenance claims the original rule without authorizing unrelated
rewrites, request headers, error documents, budgets or application behavior.
Old deployments do not gain this conversion automatically.

Upstream timeout error metadata is not identical: native uses 504 for an
upstream-header timeout, while Apache 2.4.62 returns 502 when its status-line read
times out (outside the separate 100-Continue path). The explicit policy records
this existing native error-status difference. The source fixture first waits
for the previous delayed request to leave its backend, then checks each server's
own timeout and preserves ordinary healthy response bytes.
[Apache status-line error handling](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy_http.c).
