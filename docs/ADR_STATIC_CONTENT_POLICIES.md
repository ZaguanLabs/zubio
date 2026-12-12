# Explicit static content policies

Two optional Apache `[sites.files]` contracts use the existing native static
handler without adding runtime dependencies or source-server/package assets.

`mime_fallback_policy='zubio_static_binary_fallback_v1'` deliberately replaces
MIMEMagicFile content sniffing with the existing `application/octet-stream`
fallback and `X-Content-Type-Options: nosniff`. Known extension mappings remain
active. Unknown future types need explicit MIME mappings. The compiler accepts
at most 32 ordinary global/vhost declarations with bounded literal paths; it
never opens the source magic database. Forced media types, unknown contexts,
aliases and other source policy retain their gates. This is an explicit behavior
change, not a claim that Apache's magic module was inactive. Apache documents
magic as a fallback after extension mapping in its
[module reference](https://httpd.apache.org/docs/2.4/mod/mod_mime_magic.html).

`inactive_content_policy='zubio_disabled_static_content_v1'` excludes finite
autoindex decoration and exact `UserDir disabled` declarations only after the
complete static plan qualifies. It requires one unchanged root under
`zubio_directory_tree_nofollow_v2`, disabled Indexes/Includes/ExecCGI/MultiViews,
complete override/access policy, no aliases or active routing handlers, and no
enabled user-directory expansion. The finite display grammar is shared with
the existing root-proxy inactivity proof; DirectoryMatch authorization is
excluded from this new proof. Unknown flags, contexts and descendants stay
unmapped. No icon, header/readme template, user lookup or listing is installed.

Both contracts are opt-in, Apache-only and fail closed for unknown values.
Application PHP dispatch cannot acquire this inactivity proof. Mandatory native
source-file/dot-resource guards and directory confinement remain in force.
Authorization captures, SSI filters, content sniffing without its separate
replacement policy and other active policy remain independently gated. In
particular, disabled SSI parsing can still affect validators: it is not treated
as a completely inactive output filter.

Regression tests cover source/provenance preservation, shared declarations with
different owners, unknown contracts and contexts, forced types, active features,
unknown handlers/filters/captures and a nonexistent source magic database.
Native fixtures verify binary/nosniff output, known types, denied listings and
preserved application files beneath `/icons`. An optional real-Apache fixture
records the deliberate sniffing difference and verifies disabled listing and
user-directory behavior. Apache is a development comparator only.
