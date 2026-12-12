# Root-proxy MIME magic and the SSI boundary

An unchanged fixed whole-root Apache HTTP proxy does not resolve a local file
for the response. Apache 2.4.62's `magic_find_ct` declines a request with
`APR_NOFILE` before opening a resource or inspecting bytes. The compiler may
therefore record a recognized server/vhost `MIMEMagicFile` as inactive for that
selected proxy, using the existing independently qualified root-proxy proof.

The declaration must be one literal bounded normal absolute or server-relative
path. Unknown/conditional scopes, variables, dot components and unusual path
tokens remain gated. The compiler does not open the database or create a native
sniffer. Apache can read its database during startup; this rule concerns the
selected request handler, not Apache's startup-resource validation.

The proof excludes partial mappings, exclusions, changed upstream root paths,
WebSockets, balancing, rewrites and mixed file/PHP/redirect handling. Static sites
and other scopes keep their own findings. Original IDs and parents remain in the
source report; per-site inactivity uses
`qualified_apache_root_proxy_has_no_local_magic_resource`, with no generated
configuration pointer. Imported source files are unchanged; no runtime handler
or dependency is added.

SSI remains blocking, including a lone `AddOutputFilter INCLUDES .shtml` with
default Options. A real Apache comparison found that a filter with Includes
disabled can leave its body untouched while still removing the response ETag.
Body equality alone is insufficient to prove a filter inactive. The regression
keeps this metadata counterexample alongside an enabled SSI positive control
using an inert `DOCUMENT_URI` echo. No shell/command or external include executes.
URL authorization, FilesMatch handlers and environment rules remain independent.

The fixture also supplies a custom magic database and a real local file that
positively receives its synthetic media type, while identical proxy bytes remain
untyped without extension/backend metadata. It compares TCP/Unix upstreams,
GET/HEAD, encoded/compound extensions, queries, validators and no-body responses.
These synthetic resources do not qualify real applications or a public cutover.

The no-body case records a separate frontend difference: native retains permitted
304 Content-Length metadata, whereas the reviewed Apache HTTP protocol filter
removes it. Both send an empty body. This is existing native framing behavior,
not magic inspection or an SSI waiver; the fixture asserts both outcomes.

Primary source: Apache's [MIME-magic hook](https://github.com/apache/httpd/blob/2.4.62/modules/metadata/mod_mime_magic.c)
and [INCLUDES setup/filter](https://github.com/apache/httpd/blob/2.4.62/modules/filters/mod_include.c).

## Qualification on 5 November 2026

Full checks passed 584 Rust tests (34 external cases ignored by default), 51
Python tests, formatting, strict Clippy, binary builds, safety and runtime
dependency boundaries. All 60 selected fidelity tests passed as the service
identity with no capabilities and private networking, including nineteen real
Apache comparisons. The new HTTP/1 fixture uses both TCP and Unix upstreams;
existing TLS/H2/session/SNI tests also passed. Its positive controls prove both
the local magic match and SSI's active transformation / disabled-filter ETag
effect. No real application endpoint was contacted.

The legacy Apache string matcher needs a 64-byte value buffer even for a shorter
prefix match. The initial short synthetic body could not satisfy that positive
control; the corrected body exceeds 64 bytes and the media-type assertion stays
strict. Earlier failed runs are retained, including the SSI counterexample that
prevented an unsafe inactivity mapping. Native SSI support was not added.

A separate target CLI test freshly observes six module components, exports a
candidate with exactly one inactive magic row, omits the unused database path,
and rejects nine missing/wrong-contract, prefix and stale-input cases. It starts
no serving listener and contacts no upstream. The target test cgroups cap memory
at 256 MiB with no limit/OOM events: peak 29593600 bytes for the 60-case run and
29892608 bytes for the CLI. These are fixture measurements, not capacity claims.

Twelve real-source profile replays change only source rule 147's per-site
inactivity. Earlier profiles remove fourteen selected findings; the most advanced
remove fifteen. Source reports/fingerprints, SSI rule 144, all other evaluations
and independent gates remain unchanged, with no added findings. The best profile
still has 66 partial native handler plans and no complete cutover candidate.
The native binary is identical to the prior measured artifact. Public Apache
remains active and installed public binaries are unchanged; application and
optimized release qualification remain open.
