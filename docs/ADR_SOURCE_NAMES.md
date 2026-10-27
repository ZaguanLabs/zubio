# Source hostname ownership and canonical hints

Status: bounded ownership analysis implemented; native wildcard routing remains
unqualified. This advances M5 without clearing site or deployment gates.

Separate source identity analysis from the names emitted into native routing.
A known conflict blocks its participating scopes. Unresolved bindings/global
identity block the complete selection; unresolved site-local names fence their
proven address/port cohort. Unknown application policy keeps its existing
scope/inheritance checks independently of name analysis.

Apache site-local `ServerName` accepts a literal ASCII DNS name, optional
`http://` or `https://` scheme and optional decimal port in 1..65535. Normalize
case and decimal port spelling. Reject paths, userinfo, IP literals, wildcard
primaries, unsupported schemes, empty/overflow/signed ports and trailing port
garbage. A canonical port is metadata, never a listening socket: ownership stays
keyed by the explicit source address and port. Public origin must preserve an explicit
canonical scheme/port and use the primary name when either hint is present.
An omitted hint does not invent a value. Source TLS activation still has its
separate scheme/certificate gate; global canonical-name inheritance is not newly
qualified.

For Apache aliases, analyze literals and the restricted `*.DNS-suffix` form.
The star can span labels, requires a nonempty prefix, and does not match the
suffix apex. Match case-insensitively at label boundaries. Check literal/literal,
literal/suffix and suffix/suffix overlap in either input order, within each
resolved source address/port cohort. Two overlapping unselected scopes do not
poison a third provably disjoint scope. Within a cohort, name/alias/first-host
precedence remains unqualified, so an overlapping selected scope cannot be
exported.

## Literal address cohorts

Resolve one unconditional numeric address/port per site. Exact destination
addresses select their own source namespace before wildcard/default address
fallback. Different numeric addresses may therefore have the same names without
sharing ownership. An unselected wildcard/default address with missing or
unsupported names cannot shadow a qualified exact-address namespace. This
applies to address selection, not DNS wildcard routing.

Normalize IPv4-mapped IPv6 addresses to their IPv4 counterpart. Keep other
literal IPv4/IPv6 addresses distinct. Conservatively combine unspecified address
families into one fallback cohort; this does not qualify dual-stack socket
options. Apache `_default_:PORT` is the address-wildcard spelling `*:PORT`.
Normalize decimal port aliases and `0.0.0.0:PORT`; nginx duplicate default-server
checks use the same normalized IPv4 bind key. A port-only Listen is valid;
a port-only VirtualHost is rejected because it lacks an address. Site bindings
with omitted/wild ports, scoped IPv6, hostnames, multiple addresses/listens or
unresolved VirtualHost contexts remain unbounded and block all selections.

Unknown site-local names, including conditional aliases, can affect every site
in that proven cohort and fence all its members. They do not affect another
cohort. Global/ownerless identity remains global. Aggregate uncertain ownership
once per affected scope, with a representative originating rule, rather than
creating a rule-by-site cross product. Keep the separate wildcard-comparison
budget. Selected sites still need qualified local names, a unique actual source
listener and one shared source address/port/TLS cohort per export. Nothing
consolidates different source addresses into one emitted native namespace.

The deployment contract chooses a staging listener independently. These are
source-selection proofs, not authorization for a public rebind, proof of live
DNS/endpoint association or permission to flatten distinct production addresses.
Inventory, verification against the selected source endpoint and release gates
remain mandatory.

Selected wildcard-bearing sites still fail native **and** explicit fallback
name emission. This is no wildcard router, fallback bypass or claim of full
Apache wildcard semantics. Other wildcard/regex syntax, unresolved bindings,
conditional identity declarations and unsupported name contexts remain blockers
for the affected cohort, or globally when they cannot be bounded. nginx retains
literal names only. Each site has at most 100 supplied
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

Checkpoint 37 adds five original regressions for same-name/different-address
selection, mapped IPv6, unknown name/binding fences, default-address equivalence,
strict VirtualHost syntax, duplicate defaults and bounded fence counts. The
existing Apache/nginx TCP/Unix comparison now serves three loopback addresses
on one port. Put the other-name/default cohorts first; the selected address
still reaches only its own backend, and both other endpoints serve theirs.
Compare source and generated configurations for the existing corpus, retaining
the known stricter hidden-path difference. Read the supplied Apache vhost
address-selection implementation/manual and nginx address-group handling only
for invariants; no implementation/comments/examples/tests are copied.
