# Source hostname ownership and canonical hints

Status: bounded ownership analysis implemented; native wildcard routing remains
unqualified. This advances M5 without clearing site or deployment gates.

Separate source identity analysis from the names emitted into native routing.
A known conflict blocks its participating scopes. An unknown identity can affect
any scope and blocks the complete selection. Unknown application policy keeps
its existing scope/inheritance checks independently of name analysis.

Apache site-local `ServerName` accepts a literal ASCII DNS name, optional
`http://` or `https://` scheme and optional decimal port in 1..65535. Normalize
case and decimal port spelling. Reject paths, userinfo, IP literals, wildcard
primaries, unsupported schemes, empty/overflow/signed ports and trailing port
garbage. A canonical port is metadata, never a listening socket: ownership stays
keyed by the explicit VirtualHost port. Public origin must preserve an explicit
canonical scheme/port and use the primary name when either hint is present.
An omitted hint does not invent a value. Source TLS activation still has its
separate scheme/certificate gate; global canonical-name inheritance is not newly
qualified.

For Apache aliases, analyze literals and the restricted `*.DNS-suffix` form.
The star can span labels, requires a nonempty prefix, and does not match the
suffix apex. Match case-insensitively at label boundaries. Check literal/literal,
literal/suffix and suffix/suffix overlap in either input order, within each
resolved source port. Two overlapping unselected scopes do not poison a third
provably disjoint scope. Different-address/default-host precedence remains
unqualified, so an overlapping selected scope cannot be exported.

Selected wildcard-bearing sites still fail native **and** explicit fallback
name emission. This is no wildcard router, fallback bypass or claim of full
Apache wildcard semantics. Other wildcard/regex syntax, unresolved bindings,
conditional identity declarations and unsupported name contexts remain global
blockers. nginx retains literal names only. Each site has at most 100 supplied
names before deduplication; wildcard comparisons have a shared 100,000-operation
limit. Exceeding it produces global `E_HOST_BUDGET`, with no candidate.

A top-level Apache section with a legacy trailing annotation can supply a
literal identity for separation analysis. Its independent review disposition
and selected-listener/fallback checks still prohibit conversion. A name proof
does not approve section syntax or retain unknown application behavior.

Read the supplied Apache 2.4.69 `server/core.c` and `server/vhost.c` for canonical
name/port separation and literal versus wildcard matching. Independently derive
the restricted analysis above; no implementation, comments, examples or tests
are copied. In particular, Zubio rejects permissive trailing port garbage.
Original regression fixtures cover normalization, origin mismatch, same-port
conflicts despite different canonical ports, apex/multiple-label/boundary cases,
scope attribution, conditional aliases, legacy review and comparison limits.
The reviewed disposable Apache comparison also uses an explicit canonical
scheme/port while retaining its existing file, auth and client-address corpus.
