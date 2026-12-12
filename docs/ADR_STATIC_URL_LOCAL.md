# Local-client URL guards on static sites

`url_local_policy='zubio_static_url_local_v1'` is an explicit per-site Apache
conversion policy. It maps complete literal global/vhost Location sections
containing exactly one Require local and optional AuthMerging Off to existing
native URL admission. The original whole-root proxy policy remains unchanged.

The subset requires one unchanged static document root under the explicit
no-follow directory-tree policy. Aliases, PHP dispatch, proxy mappings, rewrites,
redirects and other routing handlers are excluded. Independently retired PHP
handlers and the explicitly adopted exact Markdown handler can compose; their
own complete validation remains mandatory. Regex, conditional, overlapping or
nested URL sections, extra children and other Require providers fail closed.

Physical authorization remains active in the static planning view. The compiler
must still qualify Basic/file authentication, a deny-all baseline, root grants,
complete restrictive access snapshots, protected resources and other policy.
Only the reviewed Location sections leave that view. Shared global sections
are mapped for exact opted-in owners and retain their gate elsewhere.

Native permissions intersect. This deliberately differs from Apache's
[AuthMerging Off replacement behavior](https://httpd.apache.org/docs/2.4/mod/mod_authz_core.html#authmerging):
a local client can still need Basic credentials or satisfy a narrower IP rule.
The URL guard never lifts a file restriction. Existing native admission checks
the effective trusted client identity against the actual socket endpoints and
checks normalized/decoded URL spellings before authentication, body consumption,
filesystem dispatch or upstream admission. Nonlocal requests cannot force
password verification by supplying an invalid Authorization value.

Basic authentication still requires HTTPS and private bounded bcrypt input.
No new runtime authentication mechanism, regex engine, dependency or source
server installation is introduced. Native error bodies and rejection order can
differ. Unknown physical authorization and application policies are not waived.

Unit tests cover explicit opt-in, source/provenance preservation, per-owner
mapping, unknown contexts and handlers, missing/widening access snapshots and
TLS-only Basic authentication. Native H1/H2 fixtures cover local/nonlocal trusted
identities, malformed/valid credentials, URL aliases and immutable file access.
An optional Apache comparator records the intentional stricter intersection;
it is a development dependency only.
