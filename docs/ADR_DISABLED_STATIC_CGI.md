# Disabled CGI remains source denial

Zubio's native static server does not install or execute CGI programs. Migrating
an Apache installation that declares `AddHandler cgi-script .cgi` while disabling
`ExecCGI` must not turn those scripts into downloadable source files. Retiring
package CGI routes is separate from the application's remaining filename policy.

Static handlers and explicit PHP static fallbacks accept
`representation.deny_cgi_sources = true`. It defaults to true to prevent accidental
source disclosure on new or upgraded native installations. Explicit false is an
operator opt-out for intentional public source downloads; it enables no CGI
execution. PHP source protection remains mandatory regardless of this option.

The guard checks the selected regular file's basename before response metadata,
conditional/range processing, Markdown rendering or payload reads. Any dot
extension equal to `cgi`, compared without ASCII case, returns bounded native 403.
This includes `worker.CGI.txt`, `worker.txt.cgi`, an implicit `index.cgi` and a
negotiated `page.cgi.md`. A directory named `public.cgi` does not prevent serving
its ordinary `plain.txt` child. No interpreter, filename regex, magic database or
per-request allocation is added. Existing directory redirects, no-follow opens,
route/index/alternate ownership and protected-resource checks remain enforced.
Apache documents the case-insensitive, multi-extension handler rule in
[mod_mime](https://httpd.apache.org/docs/current/mod/mod_mime.html#addhandler).

A selected native Apache static root can explicitly opt into
`[sites.files] cgi_policy='zubio_disabled_static_cgi_v1'`. The initial subset
requires 1..32 ordinary global/vhost exact `AddHandler cgi-script cgi` declarations
(with one optional leading dot and case-insensitive extension). Other handlers,
extensions, unknown scopes or expressions are not removed. It requires one
literal `Directory /` with explicit Options None, AllowOverride None and
AllowOverrideList None. Every remaining Options/override declaration must also
be disabled; unknown directory walks remain blocking. Access-file, alias,
Markdown and mixed PHP conversion are excluded from this first subset. Approved
package routes can be independently retired before this proof, without dropping
unrelated global CGI policy.

Only these handler rows leave the static filesystem planning view. They stay
active and map to the emitted `representation.deny_cgi_sources` field for exact
selected owners. Other handlers, authorization, overrides, execution options,
rewrites and inherited policy keep their own gates. The contract records native
bounded errors replacing source error pages. Source files and source provenance
remain unchanged. Omitting the contract preserves existing migration outputs.

Regression coverage includes default/boolean validation, source/provenance binding,
unknown handler/option/override rejection, direct and compound filenames, implicit
indexes, Markdown alternatives, H1/H2, conditional/range guards and transactional
reload rejection. A PHP static-fallback fixture verifies zero PHP connections for
denials and continued dispatch for a normal clean URL. The optional Apache cgid
fixture uses inert executable canaries, checks matching disabled-execution
statuses, confirms no HTTP-triggered execution and cleans up its private helper
process group. External comparison fixtures are development dependencies only.
