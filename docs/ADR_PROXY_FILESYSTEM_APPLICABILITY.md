# Filesystem policy on a full-root Apache proxy

Status: narrow per-site directory, alias and index applicability implemented.
Active representation policy needs separate conversion; complete real-site
conversion remains open.

The additional bounded DirectoryMatch and autoindex-decoration subset is in
[ADR_PROXY_INACTIVE_CONTENT.md](ADR_PROXY_INACTIVE_CONTENT.md), with its own
inactivity reason and independent source/runtime evidence. It does not weaken
the unknown regex/context/child gates described below.

Literal CGI mappings, local-only access in literal filesystem directories and
explicitly disabled UserDir have a separate bounded
[inactivity subset](ADR_PROXY_INACTIVE_CGI.md). URL access and response filters
retain their independent checks.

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

The same whole-root coverage also supports separate, per-site
[upstream TLS applicability analysis](ADR_PROXY_TLS_APPLICABILITY.md). Its
inactive reason and source settings are distinct from filesystem walking.

Qualification requires the existing literal site/listener checks, one fixed
root ProxyPass with qualified endpoint/Host/reuse policy, no redirects and no
file or PHP deployment contract. A valid unused redirect contract is harmless
when the source has no redirects. Partial mappings, exclusions,
duplicate/conditional passes, URI replacement and unqualified worker policy do
not establish full-root coverage. nginx and explicit Apache fallback retain
their existing paths.

Literal server/vhost `Alias` and `DirectoryIndex` have a separate, narrower
proof: one unchanged fixed root HTTP proxy, with no file/PHP deployment,
balancing, upgrades or additional proxy routes. Apache's proxy translation wins
before filesystem aliases, and the request does not become a local directory
eligible for an index lookup. An alias target's type, existence or symlink
spelling is irrelevant to this result; the compiler neither probes it nor
creates a static mount. A static site still needs complete alias/target/path
qualification. Only two-argument literal absolute-path aliases and 1..16 plain
index names (each at most 255 bytes) qualify. An index named `index.php` does not
authorize executing PHP: it is inactive for this proxy selection. URI/regex/
expression index entries, narrower URL contexts and unknown directives remain
blocked. This adds no new handler or configuration opt-in.

| Source declaration | Treatment for this proxy selection |
|---|---|
| Literal server/site DocumentRoot | Inactive; it does not provide the matched proxy resource. |
| Literal server/site Alias or DirectoryIndex | Inactive only under the narrower unchanged fixed root HTTP proof above. |
| Literal absolute Directory directly under server/site | Inactive context. |
| Direct known static-subset or literal response-header child of that Directory | Inactive for that site; it has no generated native setting. |
| Directory Options | Additionally qualify All or a list of known absolute options, or a consistently relative list. Mixed/unknown options remain blocking. |
| Directory AllowOverride All | Inactive because that request does not walk the directory or read its access files. Static/PHP migration still requires its own override analysis. |
| Literal Directory AddDefaultCharset with a bounded label/On/Off | Inactive only for the proven bypassed directory walk; server/vhost charset remains active. |
| Unknown child, expression/variable, unresolved conditional, nested or unrecognized wildcard/regex context | Keep its own blocking finding; recognizing a parent never discards descendants. |
| Server-level TypesConfig, AddType, charset or other representation policy | Keep the existing mapping gate; filesystem inactivity does not prove response inactivity. |
| URL access/header rules, Proxy sections and other active policy | Keep the independent mapping/blocking checks. |

The options list recognizes ExecCGI, FollowSymLinks, Includes, IncludesNOEXEC,
Indexes, MultiViews and SymLinksIfOwnerMatch, case-insensitively. Existing static
subset forms such as Options None remain recognized. This is an inactive-context
syntax boundary; it enables no directory indexes, CGI or symlink traversal in
Zubio.

Literal server/vhost default charset now has a separate explicit root-HTTP
conversion in [ADR_PROXY_CHARSET.md](ADR_PROXY_CHARSET.md). It does not waive
filename-based MIME fallback. Response-only reverse URL aliases likewise have
their own [contract](ADR_PROXY_REVERSE_ALIASES.md); they create no network targets.

## Report and planning

Each site has `inactive_rule_ids`. Each evaluation has `inactive_scopes` and
`inactive_reason`, using the fixed reason
`qualified_apache_root_proxy_bypasses_filesystem_walk`. The narrower alias/index
result uses `qualified_apache_root_proxy_precedes_alias_and_index`. Other
evaluations have an empty list and null reason. These are additive report fields. The original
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

An additional 176-request source-only observation on fidelity compares full and
partial proxy mappings, both alias/proxy module loading orders, and both
DirectoryCheckHandler values. Full-root requests consistently reach the backend;
partial-proxy controls still serve local alias files. Separate Apache/native
regressions exercise global/vhost file, directory, missing and symlink aliases,
existing PHP index names and denied local directories with invalid access files.
They compare GET/HEAD response bodies and metadata across TCP/Unix upstreams and
both module loading orders. Source bytes/fingerprints remain unchanged. These
owned fixtures establish phase behavior, not real-application equivalence.

Compiler regressions retain shared global rules for unselected file sites,
preserve original source IDs and emit no settings for inactive rules. Other
translation hooks, unknown contexts, authorization, filters, charset, partial/
excluded/replaced/multiple/WS mappings and invalid literal forms remain gated.

## Reference ideas

Review the supplied Apache 2.4.69 `server/request.c`
(`ap_process_request_internal`), `server/core.c` (`core_map_to_storage`),
`modules/proxy/mod_proxy.c` (`proxy_map_location`),
`modules/http/mod_mime.c` (`find_ct`) and
`modules/proxy/mod_proxy_http.c` (response Content-Type handling), together with
`docs/manual/sections.html.en`. They establish phase/context distinctions to
test. No upstream implementation, comments, examples or tests are copied.

The independently reviewed upstream hook order is also visible in Apache's
[proxy registration](https://github.com/apache/httpd/blob/2.4.x/modules/proxy/mod_proxy.c),
[alias registration](https://github.com/apache/httpd/blob/2.4.x/modules/mappers/mod_alias.c)
and [directory fixups](https://github.com/apache/httpd/blob/2.4.x/modules/mappers/mod_dir.c).
The runtime observations above check that reasoning against the target Apache;
an upstream branch alone does not establish a particular installed build.

Literal proxy MIME fallback now also has a separate explicit
[shared-table contract](ADR_PROXY_MIME_FALLBACK.md). It does not make filters,
forced types or other active source behavior irrelevant. Next: qualify remaining
translation, conditional, representation and response policy, then repeat complete
source conversion and application qualification. Literal charset and reverse
aliases have the separate bounded contracts linked above. The
existing handcrafted Next.js runtime comparison does not satisfy those gates.
