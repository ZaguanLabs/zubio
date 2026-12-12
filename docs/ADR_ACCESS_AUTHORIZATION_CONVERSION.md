# Restrictive access-file authorization conversion

An Apache static selection may opt into
`access_policy = "zubio_access_restrictive_v1"` under `[sites.files]`. This adds
native conversion of a finite subset to the source-bound access inventory. It
never enables runtime `.htaccess` interpretation.

Retain the existing static source shape, MIME/index/resource/canonical redirect
contracts: one global Directory / explicitly disables overrides/options and denies
all; one site-local Directory matching DocumentRoot has Options None, Require all
granted and explicit AuthMerging Off. Its override declarations must be explicit:
AllowOverride All/AuthConfig/None and AllowOverrideList None or names drawn from
Require/AuthMerging. Every active statement must be permitted by a category or
list. Nonfatal/other override classes remain blocked. Both knobs None keep files
inactive, including malformed files.

Require complete matching inventory coverage, no resolved root alias, and the
single effective/default protected filename `.htaccess`. Global disabled overrides
make ancestor files inactive. Complete capture is supplied deployment evidence;
the compiler does not scan live document roots. Recapture changes and verify the
actual mapped target before deployment.

Each active file may be empty/comments or one flat Require all granted/denied or
Require ip with at most 256 full literal IPs/CIDRs, plus optional AuthMerging Off.
Names, expressions, mapped IPv6, partial/dotted-mask addresses, duplicate providers,
containers, conditions, authentication, rewrites, handlers and other statements
remain blocked. Require one static namespace without PHP/proxy/early redirects,
Basic authentication or additional URL/file/regex authorization phases. Independent
protected-file/inactive-scope proofs retain their own gates.

Process assets from parent to child. Empty files inherit. A child may preserve or
tighten the parent: a denied parent remains denied, and each child CIDR must fit
inside one allowed parent CIDR of the same family. Coverage by several parent
ranges together is conservatively left unresolved. A child grant that widens
access blocks the candidate.

The root decision becomes root-route admission. Descendant providers become
static directory-prefix routes with the same root, representation and headers.
Path segment boundaries, trusted peer identity, protected-file checks, confined
opens and index/variant route agreement remain enforced. A prefix restriction can
deny a directory pathname after it becomes a regular file; this contract
deliberately retains that restriction. Widening grants cannot safely use that
projection and need separately qualified filesystem-aware authorization.

Policies become immutable native configuration; application-written access-file
changes do not take effect automatically. Recapture/recompile and reload a
qualified generation. Existing strict-static differences in generic denial bodies,
some error metadata and missing/replaced path statuses remain. Actual application
and mutation/load qualification are still required.

Bounds: 256 assets/site, 16384 access-rule bindings/compile, plus ordinary native
config/route limits. Copied MIME maps count for every emitted route against the
16384-map aggregate budget; oversized policy trees fail rather than lose rules.
Only candidates passing native schema/resource preflight receive separate
`report.access_rules` with source scope, logical file, **local** rule ID,
S_ACCESS_FILE_RESTRICTION and exact generated access pointers. Exports add
`access-provenance.json`. Server provenance also identifies copied static/header
policies. The source inventory's effective_policy_qualified=false still describes
capture alone; these per-selection bindings describe the qualified subset.

Regression fixtures exercise override permission, narrowing, blocked widening and
unknown policy, coverage, phases and provenance. Native H1/TLS-H2 tests cover real
peer identity, spoofed forwarding headers, indexes, segment boundaries and a
directory-to-file replacement. An explicitly invoked owned Apache fixture compares
GET/HEAD decisions and successful bodies under All, AuthConfig and an explicit
Require-only list. This is component evidence, not fidelity application acceptance.

Primary semantic references:
[AuthMerging](https://httpd.apache.org/docs/2.4/mod/mod_authz_core.html#authmerging),
[AllowOverride](https://httpd.apache.org/docs/2.4/mod/core.html#allowoverride),
[AllowOverrideList](https://httpd.apache.org/docs/2.4/mod/core.html#allowoverridelist).
