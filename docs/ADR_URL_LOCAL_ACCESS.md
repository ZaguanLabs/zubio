# Native URL-local authorization

The daemon needs URL authorization independent of filesystem and handler phases.
A root HTTP proxy can bypass PHP file handlers while still executing Apache
`<Location>` authorization. Those source rows must remain migration blockers
until their complete inheritance and precedence are qualified.

Native sites accept a bounded `url_access` array of literal prefix rules with
`require = "local"`. The predicate follows Apache's local provider: the effective
client IP is loopback or equals the actual accepted socket's local IP. The
effective client comes from existing explicit trusted-peer identity resolution;
the destination comes from `TcpStream::local_addr`, including wildcard listeners.
Ports, authority strings, DNS and unsolicited forwarding headers are irrelevant.
IPv4-mapped IPv6 addresses are normalized before comparisons. IPv6 self-address
equality retains the actual peer/destination scope IDs; a different interface's
link-local address cannot satisfy equality. A forwarded identity has scope zero.

References: [Apache 2.4.62 authz_host source](https://github.com/apache/httpd/blob/2.4.62/modules/aaa/mod_authz_host.c),
[literal Location matching](https://httpd.apache.org/docs/2.4/mod/core.html#location),
[APR address equality](https://github.com/apache/apr/blob/1.7.x/network_io/unix/sockaddr.c).

Rules are opt-in, bounded to 32 per site and 4096 overall with unique canonical
unreserved ASCII prefixes of at most 1024 bytes. Segment-prefix matching respects
trailing slashes. No regex engine, resolver, filesystem or network operation is
needed. Empty policy returns immediately. Otherwise a decoded path may allocate
only when repeated slashes need collapsing, and at most 32 rules are scanned.
Both routing and decoded spellings must select identical guards; disagreement
fails with 403 even for a local client. Applications that reinterpret paths again
need independent qualification.

The common request admission path checks every guard after client identity and
target normalization, before selecting a route. All handler types, missing routes,
synthetic responses and both frontend protocols are covered. Matched local rules
combine with AND and cannot weaken site/route CIDRs or authentication. Early
denial uses site response policy and cannot send 100 Continue or open an upstream.
An absent guard preserves existing behavior. Reload publishes the complete new
policy atomically; invalid candidates preserve the serving generation.

This unconditional native guard is deliberately stronger than Apache constructs
whose early translation redirects or merged authorization can bypass a Location
provider. It does not implement arbitrary Require providers, AuthMerging,
LocationMatch, Limit, expressions, .htaccess or authorization sections. The
migrator originally did not emit these rules; the later
[root-proxy conversion subset](ADR_URL_LOCAL_CONVERSION.md) adds explicit scoped
qualification while retaining all other gates.

Tests cover schema budgets and invalid inputs, IPv4/IPv6/mapped IP predicates,
decoded-path disagreement, exact/child/neighbor prefixes, trusted and untrusted
headers, H1 early body denial, H2 stream isolation, no upstream contact and reload
rollback. An explicitly ignored real-Apache fixture compares literal URL guards
and trusted effective identities; it requires reviewed authz_host/remoteip modules
and unprivileged private-network execution. Default test runs do not qualify it.

On 2026-11-05 the scoped candidate passed 598 default Rust tests (36 ignored)
and 51 Python tests, formatting, strict Clippy and ownership/runtime-boundary
checks. The fidelity private-network run passed 76 targeted tests, including
21 real-Apache comparisons. The new fixture compared eight URL spellings and
four identity/header cases against each server: 64 requests in total. Its scope
used UID 969/GID 968 with zero effective capabilities, a 256 MiB memory limit,
one CPU and 256 tasks; observed peak memory was 29,884,416 bytes with no limit
or OOM events. The private test ELFs used a staged compatibility loader; native
daemon children used fidelity's loader/libc. This is fixture evidence, not actual
application authorization qualification.

All twelve existing 130-site corpus reports remained byte-identical to the prior
PHP-handler milestone: 65/66 partial handler plans, zero complete candidates.
No source authorization gate was waived. Public Apache remained active and the
public binaries were unchanged. A four-worker fresh-TLS/H1 static 4 KiB debug
benchmark measured 512 requests at concurrency 1/8/32 for the prior binary,
current empty policy and current 32-rule policy. All 4,608 measured requests
completed, with zero rejection/partial counts, settled reservations and 12 FDs.
One short run with TLS/Python costs does not establish a performance regression,
scaling result, production capacity or optimized release qualification.
