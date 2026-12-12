# Application-specific client IP headers

A proxy handler may explicitly set `client_ip_header="x-fixture-client-ip"`.
Omission preserves existing behavior. Names must be lowercase ASCII x-...-ip
fields of 6..64 bytes, using only letters, digits and hyphens; x-forwarded- and
x-zubio- namespaces are reserved. This adds one computed address field, with no
request expression engine, arbitrary header templating or agent attestation.

The value comes only from the request context's independently resolved client
address. Site client_ip trust rules remain separate. Original duplicates and
underscore aliases are removed after hop sanitization, then one canonical field
is inserted. Client Connection nominations cannot remove this reconstructed
field. Both ordinary HTTP and WebSocket requests use the same upstream request
builder. No content, credential, session or authorization field can be selected.

Apache migration requires `request_header_policy='zubio_proxy_client_ip_header_v1'`
and an unchanged whole-root private HTTP mapping. It proves exactly one ordered
vhost-local RequestHeader unset/set pair, with the same bounded field name and
literal `expr=%{REMOTE_ADDR}`, followed or preceded by a matching literal
X-Forwarded-Proto and optional X-Forwarded-Port. No source expression is executed.
Duplicate/reversed/incomplete pairs, other expressions, additional edits, global
header mutations and transport disagreement remain blocked. Both occurrences
are active mapped provenance to the emitted client_ip_header.

Normal Apache/native values agree. Native explicitly strengthens underscore
alias removal and reconstruction after client Connection nominations; the owned
source fixture demonstrates Apache forwarding the underscore alias and removing
the nominated canonical field. The explicit migration policy records these
security differences. IP trust and application authorization remain independent.

The proof composes with a completely qualified read-only guard. Only the
proven guard rules leave the later root handler planning view. The original
source report stays unchanged. Root-proxy proofs share a single projection;
SSI metadata qualification sees the same proven view and cannot accidentally
reject a converted inline local 503 page or ignore an unqualified custom error.
Unconsumed Authorization captures can be proven inactive only with the complete
header pair; any possible environment consumer still vetoes that proof.

Local H1/H2 checks cover TCP/Unix upstreams, trusted/untrusted peers, IPv4/IPv6,
multiple forged values, underscore aliases and H1 hop nominations. Eight exact
private fidelity cases passed under UID 969 and zero capabilities, including
six owned Apache header cases and the 56-case generated read-only regression.
These are component/development results, not an optimized release or cutover.
