# Literal Apache directory inheritance

Static Apache selections may opt into
`directory_policy = "zubio_directory_tree_v1"` under `[sites.files]`. Omission
retains the original two-directory contract. nginx and unknown policy names fail.
This is a migration policy, not a daemon configuration directive.

The supported tree has literal global and selected virtual-host ancestors of
DocumentRoot, including sections naming that exact root. They merge shortest
path first across both scopes. For the same path, main-server sections merge
before virtual-host sections even if declared later in the input; declaration
order is retained within each scope. A more specific global directory therefore
can override a virtual-host ancestor. Virtual-host scope alone does not move its
ancestor after every global directory. Descendants, regex/glob paths and
unresolved conditions remain blocked. At most 256 applicable sections qualify.

Require an explicit global Directory / baseline denying all, effective Options
None at every directory boundary, and effective AllowOverride/AllowOverrideList
None at every strict ancestor. These boundary checks matter: disabling access
files at the document root does not establish that ancestor files were disabled.
Sections for the same path merge before its access-file decision. Root overrides
must also be disabled unless the separate restrictive access-file contract is
selected with its coverage/permission checks.

Effective document-root authorization must grant all or use the approved Basic
authentication contract. AuthMerging is Off or its default; And/Or fail. Basic
metadata must retain one approved declaration origin, with no competing URL
authorization phase. Inherited credential merging is not inferred. Existing
static MIME, index, canonical redirect, header, namespace, target-resource and
credential-boundary checks remain in force.

Known directory declarations disjoint from the document root can be inactive
only in the proven static namespace. Aliases, script aliases, proxies, rewrites,
redirects and handler translation disable that proof. No source module, include
or handler is executed. Only the literal directory and its direct recognized
static/header children are classified inactive. Unknown children and nested or
conditional policy keep their own blockers. Descendant restrictions are never
discarded as unrelated. Source paths are compared by filesystem components,
preserving the distinction between `/public` and `/public-other`. These are the
original source spellings, not canonicalized filesystem paths. An owned Apache
fixture verifies that the logical symlink spelling can select different
authorization and access-file policy from the resolved spelling for both
DocumentRoot and Alias. An explicit target directory does not authorize dropping
source policy, bypassing type observations or weakening native no-symlink opens.

Inactivity is per selection. The original occurrence, parent, fingerprint and
affected scopes stay in the report; inactive declarations receive no generated
pointer. The reason is `qualified_apache_static_tree_excludes_disjoint_directory`.
A shared rule may have different reasons for different sites, for example a
full-root proxy and a disjoint static directory. Such rows have
`inactive_reason=null` and an `inactive_reasons` map from scope ID to reason.
Rows with one reason preserve the existing scalar and omit the map. This also
prevents older proxy/redirect proofs from overwriting one another's explanation.

The ordered effective directory levels feed existing index/MIME/header resolution
and the optional restrictive access-file compiler. Source argument values remain
private and final native schema/resource preflight is mandatory. Input snapshots
do not prove the live site's filesystem, module state or application behavior.

Tests cover ordering, shadowing/inheritance, root policy without a vhost directory,
same-path override decisions, virtual-host ancestors, Basic mapping, source/namespace failures, inactive
unknown children, selected/unselected sharing and mixed per-site explanations.
The explicitly invoked Apache comparison uses owned static files and reviewed
modules; GET/HEAD index bodies, MIME and inherited headers match. Intentionally
invalid ancestor and root access files stay unread when effective overrides are
disabled. Alias comparisons include a shared virtual-host ancestor whose headers
apply to static destinations and do not leak onto disjoint proxy responses.
This does not qualify the remaining fidelity aliases, PHP or application policies.

Primary references: [configuration-section merging](https://httpd.apache.org/docs/2.4/sections.html#merging),
[authorization merging](https://httpd.apache.org/docs/2.4/mod/mod_authz_core.html#authmerging).
