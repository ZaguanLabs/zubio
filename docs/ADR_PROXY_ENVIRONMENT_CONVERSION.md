# Apache proxy environment flags

Native Apache selections may opt into
`proxy_environment_policy = "zubio_proxy_environment_v1"` for one fixed root
HTTP proxy, through either the legacy planner or one direct root mapping under
`zubio_proxy_paths_v1`. This contract replaces specific transport flags; it does
not pass arbitrary environment variables to applications.

Only unconditional main-server/vhost `SetEnv` declarations for the six flags
below are recognized, with an omitted, empty, `0` or `1` value. APR environment
table keys are case-insensitive. Apache tests these flags by **presence**: an
empty string or `0` does not disable them. Main-server and vhost sets remain
present unless removed; removal or conditional environment edits have no
qualified conversion in this subset.

| Source flag | Native treatment under the explicit contract |
| --- | --- |
| `proxy-nokeepalive` | Disable upstream reuse and idle connections. |
| `proxy-initial-not-pooled` | Disable all upstream reuse and idle connections. This is stronger than Apache's first-request rule and can increase connection cost. |
| `proxy-sendchunked`, `proxy-sendchunks` | Keep bounded HTTP/1.1 streaming; both names are genuine Apache aliases. |
| `proxy-sendcl` | Permit only when a chunked alias is also present. Without an alias Apache requires full unknown-length body spooling, so conversion is blocked. |
| `force-proxy-request-1.0` | Always block, including value `0`; native upstream HTTP/1.1 cannot reproduce it. |

Known-length native requests retain Content-Length; unknown-length requests use
HTTP/1.1 chunked framing. Apache can prefetch small bodies and compute a length
even when the original request was chunked. This contract accepts that framing
difference; it is not byte-identical upstream HTTP or proof that an application
accepts streamed bodies. Qualify the actual upstream, request methods, upload
timing, error responses and capacity. No full-body proxy spooler or HTTP/1.0
mode is introduced, no quota is raised and no request replay is enabled.

Connection flags select the existing closed native pool. Stream-only flags
retain the independently qualified worker pool. Each original occurrence binds
to the emitted root handler's `upstream` reference, which selects that pool;
flags are not emitted as HTTP headers or CGI variables. Overridden occurrences
retain their provenance because even an assignment of zero leaves a flag set.

Missing, unknown, unused, nginx or fallback contracts remain blocking. Other
environment variables, UnsetEnv/PassEnv and conditional mutations retain their
coverage gates. Filesystem/URL/conditional contexts, multiple/non-root/balanced
proxies, WebSocket upgrades, PHP, static handlers and early redirects are not
qualified by this contract. Every other source, resource, TLS and authorization
gate still applies.

Regression coverage checks both root planners, missing and invalid contracts,
zero/empty values, case-insensitive keys, inheritance, both chunked aliases,
precise provenance and rejected mutations/contexts/phases. A bounded keep-alive
backend checks known-length and chunked payload digests at 32 bytes and 32 KiB.
Native checks use four frontend workers; an opt-in real Apache comparison also
verifies that fresh frontend connections cannot reuse a backend under either
connection flag. This initial-request fixture does not assert identical reuse
on later requests of one frontend connection. Small-body source framing may
differ as described above. Synthetic fixtures do not qualify actual applications.

Primary references are the target Apache 2.4.62 source:
[body framing and initial reuse](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy_http.c),
[request version and connection closure](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/proxy_util.c),
and [environment merging](https://github.com/apache/httpd/blob/2.4.62/modules/metadata/mod_env.c).
