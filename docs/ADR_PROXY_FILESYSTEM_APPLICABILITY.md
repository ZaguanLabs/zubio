# Filesystem policy on a full-root Apache proxy

Status: narrow per-site applicability implemented in checkpoint 42. Server-level
representation policy and complete real-site conversion remain open.

## Decision

A literal Directory section does not automatically govern HTTP reverse-proxy
responses. Apache's matched proxy request uses its proxy storage hook instead
of the core directory/file walks. URL and proxy contexts have different roles;
server defaults and later response processing still matter.

The compiler records narrowly recognized filesystem declarations as inactive
for a selected native full-root proxy. It retains every original occurrence,
parent, include chain and fingerprint. This does not alter the captured source,
declare a directive globally harmless or waive an unknown source behavior.
Candidate emission still requires every other relevant rule and phase to qualify.

Qualification requires the existing literal site/listener checks, one fixed
root ProxyPass with qualified endpoint/Host/reuse policy, no redirects and no
file, PHP or redirect deployment contract. Partial mappings, exclusions,
duplicate/conditional passes, URI replacement and unqualified worker policy do
not establish full-root coverage. nginx and explicit Apache fallback retain
their existing paths.

| Source declaration | Treatment for this proxy selection |
|---|---|
| Literal server/site DocumentRoot | Inactive; it does not provide the matched proxy resource. |
| Literal absolute Directory directly under server/site | Inactive context. |
| Direct known static-subset or literal response-header child of that Directory | Inactive for that site; it has no generated native setting. |
| Directory Options | Additionally qualify All or a list of known absolute options, or a consistently relative list. Mixed/unknown options remain blocking. |
| Directory AllowOverride All | Inactive because that request does not walk the directory or read its access files. Static/PHP migration still requires its own override analysis. |
| Unknown child, expression/variable, unresolved conditional, nested or wildcard/regex context | Keep its own blocking finding; recognizing a parent never discards descendants. |
| Server-level TypesConfig, AddType, charset or other representation policy | Keep the existing mapping gate; filesystem inactivity does not prove response inactivity. |
| URL access/header rules, Proxy sections and other active policy | Keep the independent mapping/blocking checks. |

The options list recognizes ExecCGI, FollowSymLinks, Includes, IncludesNOEXEC,
Indexes, MultiViews and SymLinksIfOwnerMatch, case-insensitively. Existing static
subset forms such as Options None remain recognized. This is an inactive-context
syntax boundary; it enables no directory indexes, CGI or symlink traversal in
Zubio.

## Report and planning

Each site has `inactive_rule_ids`. Each evaluation has `inactive_scopes` and
`inactive_reason`, using the fixed reason
`qualified_apache_root_proxy_bypasses_filesystem_walk`. Other evaluations have
an empty list and null reason. These are additive report fields. The original
disposition and rule ownership remain visible because a shared global rule can
still matter to another site.

Only the qualified site's effective planning view excludes those occurrences;
its original `rule_ids` and the complete source remain unchanged. They receive
no generated-setting pointers and are distinct from `retained_scopes`, which
denotes policy delegated to explicit Apache fallback. A static/unselected site
does not inherit another site's inactivity. Unknown descendants remain in the
planning view and still block output.

This phase result is conditional on the qualified root-proxy model, not an
attestation that an incompletely understood live configuration executes only
that route. Unknown translation hooks, modules and application/security rules
retain their blocking gates. Future handler/rewrite support must re-establish
coverage before reusing this result.

## Independent evidence

Original fixtures use owned temporary directories, loopback listeners and TCP/
Unix backend transports. The document root contains an existing resource with
different bytes and an intentionally invalid `.htaccess`. Global and site
Directory sections deny access and add distinguishing response headers.

Apache and the generated native proxy both return the backend's bytes for the
existing path and a bodyless successful HEAD for a missing local path. Directory
headers do not leak; a server-level header remains present. A literal URL IP
restriction allows the tested peer and denies another loopback source without
reaching the backend. Source bytes and the invalid access file remain unchanged.
These are ordinary requests against owned processes, with no kernel tracing or
production changes.

A separate source-only variant enables a captured MIME table, an overriding
server AddType and AddDefaultCharset UTF-8. Apache supplies the configured type
when the backend omits Content-Type and adds a charset to its text/plain
response. The compiler emits no native file for that unrepresented policy.
This prevents treating every file-related directive as irrelevant to a proxy.

Regression tests also preserve per-site provenance when a global Directory is
shared with an unselected file site. Negative cases cover unknown options and
children, mixed option syntax, variables, conditional/regex/wildcard sections,
FilesMatch/Proxy contexts, server representation policy, reverse URL mapping,
partial/excluded/duplicate root routes and missing or unqualified proxy policy.

## Reference ideas

Review the supplied Apache 2.4.69 `server/request.c`
(`ap_process_request_internal`), `server/core.c` (`core_map_to_storage`),
`modules/proxy/mod_proxy.c` (`proxy_map_location`),
`modules/http/mod_mime.c` (`find_ct`) and
`modules/proxy/mod_proxy_http.c` (response Content-Type handling), together with
`docs/manual/sections.html.en`. They establish phase/context distinctions to
test. No upstream implementation, comments, examples or tests are copied.

Next: represent active proxy-response MIME/charset semantics and reverse URL
mapping, then repeat source conversion and application qualification. The
existing handcrafted Next.js runtime comparison does not satisfy those gates.
