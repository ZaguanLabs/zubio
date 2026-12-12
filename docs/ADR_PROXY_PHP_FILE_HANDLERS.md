# PHP FilesMatch handlers behind an unchanged root proxy

Apache's proxy storage-mapping hook bypasses the directory/file walk for an
already selected reverse-proxy request. A PHP `FilesMatch` handler that would
dispatch a local file therefore does not select FastCGI for the independently
qualified unchanged fixed whole-root HTTP proxy.

The compiler recognizes only complete global/vhost sections matching
`\.php$` or `\.(php|phar)$`, with exactly one ordinary `SetHandler` child.
The handler must be a bounded normal absolute Unix socket with
`proxy:unix:/path|fcgi://localhost` (an optional final slash is allowed).
No regex is compiled and no dormant socket or script is opened. Original source
IDs/parents remain; both section and child receive per-site reason
`qualified_apache_root_proxy_bypasses_php_filesmatch_handlers`, without generated
setting pointers. Other sites retain their own findings.

Unknown patterns/children, extra authorization, nested or unresolved contexts,
TCP/foreign/variable handlers and other PHP integrations remain gated. The root
proof excludes partial mappings, exclusions, changed upstream paths, balancing,
upgrades, rewrites and mixed native file/PHP handling. This is not general
FilesMatch, PHP, or FastCGI support. No daemon handler/dependency is added.
Eligible sections and their direct children are indexed once, avoiding a full
rule scan for every section. Storage remains bounded by the existing rule budget;
the tests include 96 overlapping dormant sections and extra-child rejection.

In particular, `SetEnvIfNoCase` authorization capture and URL `Require local`
remain independent active policy. This change does not discard either. SSI stays
blocked, including the disabled-filter ETag counterexample. File-walk inactivity
cannot be generalized to URL authorization or output processing.

The fixture places actual local source sentinels beside an owned Unix FastCGI
responder. GET/HEAD/empty POST over TCP and Unix HTTP upstreams, PHP/PHAR suffixes,
missing paths, uppercase suffixes, PATH_INFO, query and encoded-dot paths must
reach the HTTP upstream without contacting FastCGI. A separate unproxied Apache
host must contact that same socket and receive its fixed FastCGI marker. The
responder validates bounded record framing and uses fixed-size scratch reads;
it executes no PHP or application code. These are dispatch-boundary tests, not
real PHP/application qualification.

Primary source: Apache's [proxy storage mapping and handler selection](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy.c).

## Qualification on 5 November 2026

Full checks passed 588 Rust tests (35 external cases ignored by default), 51
Python tests, formatting, strict Clippy, binary builds, safety and runtime
dependency boundaries. All 65 selected fidelity cases passed under the service
identity with no capabilities and private networking, including twenty real
Apache comparisons. The new HTTP/1 fixture exercises two recognized patterns
and both HTTP upstream transports: 240 proxied requests make no FastCGI contact,
while four unproxied controls successfully dispatch to their owned responders.
Existing TLS/H2/session/SNI tests also pass. No PHP interpreter or real application
is exercised by this new fixture.

A separate target CLI fixture freshly observes nine module components, exports
a candidate with exactly two inactive PHP-handler rows, omits the dormant socket
path, and rejects nine missing/wrong-contract, prefix and stale-input cases. It
starts no serving listener and dials no upstream. Both target cgroups cap memory
at 256 MiB with no limit/OOM events: peak 29700096 bytes for the final 65-case run,
30056448 bytes for the final CLI. These fixture measurements do not qualify capacity.

Twelve real-source profile replays change only the per-site inactivity of rules
203/204 and 216/217. Earlier profiles remove 56 selected findings, the most
advanced remove 60. Source reports/fingerprints and all other evaluations remain
identical, including authorization-environment rows 202/215, URL policy 234/235
and SSI 144. No findings are added. The best profile still has 66 partial native
handler plans and no complete cutover candidate. The native binary is identical
to the prior measured artifact; public Apache remains active and installed public
binaries are unchanged. Real application and optimized release qualification
remain open.

The indexed child lookup passed the same complete checks and target matrix,
including the 96-section overlap and multi-child negative cases. All twelve
profile reports are byte-identical to the earlier functional qualification.
