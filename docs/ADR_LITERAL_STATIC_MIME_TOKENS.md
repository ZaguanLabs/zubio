# Literal static MIME extension tokens

Static MIME map keys use the same bounded literal token grammar as proxy MIME
fallback: 1..32 UTF-8 bytes, Unicode alphanumeric characters or `-`, `_`, `.`,
`+`, with ASCII uppercase forbidden in native configuration. MIME values retain
their existing header validation. This accepts captured entries such as `g³`
and `1905.1` without interpreting them as paths, patterns or executable handlers.

The existing lookup folds ASCII case only. Unicode case remains byte-exact;
`Ä` and `ä` are different keys. Lookup still examines individual filename
extensions. A key containing a dot is retained literally and does not introduce
compound-suffix matching. File confinement, PHP/CGI source guards, response
limits, index handling and transactional reload remain unchanged.

Apache migration requires explicit `[sites.files]`
`mime_extension_policy='zubio_literal_mime_extensions_v1'` to adopt this grammar
for captured TypesConfig entries. Without the policy, conversion retains its
previous ASCII-only gate. Unknown policies and other source kinds fail closed.
AddType contexts keep their independent, narrower checks. Source MIME types
that select PHP, type-map, server-parsed, send-as-is or directory handlers are
rejected rather than reclassified as static metadata. The policy authorizes
neither content sniffing nor the retirement of SSI or other active filters.

Tests cover bounded syntax, ASCII/Unicode case behavior, inert dotted keys,
H1/H2 GET and HEAD, failed transactional reload, explicit per-site conversion,
source/provenance preservation and PHP fallback without worker dispatch. An
optional real-Apache comparator checks captured token behavior; Apache remains
a development test dependency only.
