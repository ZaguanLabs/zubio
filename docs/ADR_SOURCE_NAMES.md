# Source hostname ownership and canonical hints

Status: bounded ownership analysis and explicit ordered DNS-suffix routing are
implemented. Other site and deployment gates remain mandatory.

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
poison a third provably disjoint scope. Within a cohort, overlapping selected
scopes require the explicit ordered-name contract below; ordinary selections
retain the conservative conflict fence.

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
listener and one shared source address/port/TLS cohort per target listener.
Legacy deployment contracts still have one target; explicit named listener
contracts can retain multiple separate cohorts in the same export. Nothing
consolidates different source addresses into one emitted native namespace.

The deployment contract chooses a staging listener independently. These are
source-selection proofs, not authorization for a public rebind, proof of live
DNS/endpoint association or permission to flatten distinct production addresses.
Inventory, verification against the selected source endpoint and release gates
remain mandatory.

Without an ordered native-name contract, selected wildcard-bearing sites still
fail native and explicit fallback name emission. Other wildcard/regex syntax, unresolved bindings,
conditional identity declarations and unsupported name contexts remain blockers
for the affected cohort, or globally when they cannot be bounded. nginx retains
literal names only. Each site has at most 100 supplied
names before deduplication; wildcard comparisons have a shared 100,000-operation
limit. Exceeding it produces global `E_HOST_BUDGET`, with no candidate.

## Explicit ordered native names

Selected Apache native sites can specify
`name_policy = "zubio_ordered_names_v1"`. It maps the restricted `*.DNS-suffix`
form to native site names; suffixes need at least two labels. Every participant
in an overlapping namespace must be selected with this policy. Omitting either
a participant or its policy remains blocking, even if the partial selection
would look harmless in one source order. Exact duplicate names or wildcard
patterns across sites remain unrepresentable and block. Unknown names, global
identity, address/listener fences, comparison budgets and all other policies
are unaffected. nginx and Apache fallback cannot opt into this native contract.

All selections opting into ordered names must also survive complete handler
planning together. If any fails, every opted-in plan is withheld with
`E_NAME_COHORT`. This prevents a partial export from transferring an earlier
wildcard owner's namespace to a later literal owner. Unrelated selections retain
their independent gates; a partial candidate is never full-site equivalence.

The emitter keeps source occurrence order, independently of deployment selection
order. Native literal and suffix lookup chooses the earliest matching configured
site on the accepting listener. The star requires a nonempty prefix, can span
DNS labels, and cannot match its suffix apex or an unrelated label boundary.
It does not give literal names or more-specific suffixes priority over an earlier
site. Native names opt in through literal `*.suffix` configuration entries;
valid existing literal-only configurations retain their behavior. At most 128
wildcard names are accepted across the configuration. Runtime lookup uses bounded
DNS-label suffix lookups rather than scanning every configured pattern.

TLS uses the same ordered ownership lookup, restricted to that listener's cohort.
Unknown SNI fails without a default certificate. The leaf certificate must carry
the exact wildcard DNS SAN, and native name validation also checks a concrete
representative against rustls. A representative-only certificate cannot qualify.
Keys are shared by Arc between listener resolvers; ownership and certificate
changes publish transactionally. Host/H2 authority must resolve to the same site
as SNI. Standard TLS wildcard certificates cover one label; a multiple-label
router match does not establish certificate validity for that SNI. Certificate
issuance and actual client trust remain separate qualification requirements.

Regression coverage includes source-order preservation, complete overlap
selection, missing/unknown policy, duplicate/unknown patterns, native budgets,
label/apex/case boundaries, HTTP reload ordering, verified TLS, H2 authority,
listener SNI isolation and rejection of a representative-only certificate.

Source semantics are documented in Apache's
[ServerAlias rules](https://httpd.apache.org/docs/2.4/mod/core.html#serveralias)
and [virtual host matching](https://httpd.apache.org/docs/2.4/vhosts/details.html).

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
