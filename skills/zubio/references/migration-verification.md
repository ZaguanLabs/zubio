# Migration and behavioral verification

These are separate tools and separate claims. Inspection explains captured
configuration; staging emits a candidate; verification compares specified cases.
None activates a deployment or establishes complete application equivalence.

Report site `native_handler_plan` records that a partial native handler plan was
constructed, even when unmapped source policy or later checks block it. It is
not a count of usable sites. `candidate` requires emitted native configuration
and resource preflight; production readiness additionally needs real application
and release qualification. Fallback does not count as native planning progress.

Apache `--apache-alias-targets MANIFEST` imports supplied alias target types after
module and optional access inventory discovery. Schema 1 binds the prior
`source_sha256`, an `observation_sha256` and 1..256 `{rule,kind}` entries, where
kind is `directory`, `file` or `unqualified`. Explicit file/unqualified observations
block directory inference even for trailing-slash aliases. The bounded manifest opens without following links;
the importer never probes target paths or executes source code. Preserve actual
bounded metadata observations in a protected receipt. Types do not establish
ancestor safety, contents, authorization or application parity. Inspection reports
redacted type/rule/hash metadata, and the new fingerprint requires deployment
rebinding. Missing/stale/duplicate/unknown evidence fails; attach types last.
See `docs/ADR_APACHE_ALIAS_TARGET_TYPES.md` before constructing evidence.

For a live source, `--inspect --root ROOT --capture-alias-targets OUTPUT` collects
at most 256 eligible directory aliases through confined directory-only opens.
It requires an explicit root and forbids snapshot/import/dry-run combinations.
It reads neither file contents nor children. Choose a private parent outside
web roots: new 0600 OUTPUT and OUTPUT.observation.json never overwrite. Links,
files, outside-root or unreadable targets retain a failure receipt without a
manifest. Unknown contexts remain skipped/blocking. Capturing normally still
exits 1 and does not change the source fingerprint; separately import OUTPUT and
rebind the deployment. Readability applies to the collecting identity/view,
not automatically to the eventual service. See the ADR for exact scope/errors.

Partial supplied type tables are allowed. If capture is incomplete, preserve its
failure receipt and qualify only explicitly successful observations; record
excluded IDs and keep the same receipt hash. Preserve failed lookups as explicit
`unqualified` entries when using that capture, so negative evidence is not lost.
Unobserved aliases retain their
source gates. Do not infer a type from a failed no-follow open or change the
collector's all-or-nothing default. Stage exports from a matching snapshot with
output outside its boundary.

Apache inspection/staging accepts optional `--apache-access-files MANIFEST` after
ordinary/module discovery. The strict JSON manifest binds that config fingerprint,
coverage roots and access filenames to hashed confined relative snapshots below
the manifest directory. It never scans live document roots or expands access-file
includes. `source.access_inventory` reports local parsed rules/diagnostics with
arguments redacted; rule IDs are local to each asset and cannot become global
server policy. `<IfVersion>` operands parse but branches remain unevaluated.
Missing/stale/unconfined/over-budget input fails. Omission keeps existing behavior.

Coverage and parsed policy are separate claims. `complete=false` records a gap;
true is supplied capture evidence, not importer traversal. `resolved_root` records
an observed alias without enabling native symlinks. Effective AccessFileName,
AllowOverride/AllowOverrideList, conditions, authorization/path merging and
conversion require qualification. Enabled overrides need a separate conversion;
proven disabled overrides still ignore those files. Assets/coverage enter the
final source fingerprint, so rebind the deployment after attaching them. Read
`docs/ADR_APACHE_ACCESS_INVENTORY.md` before preparing a manifest.

Apache static `[sites.files]` may opt into
`access_policy='zubio_access_restrictive_v1'` for flat all/IP restrictions in
`.htaccess`, with explicit override permissions and complete matching coverage.
Only parent-preserving or tighter child policies qualify; widening grants,
conditions/containers, Basic auth, handlers, rewrites and mixed PHP/proxy/redirect
phases stay blocked. Source policies become fixed native prefix admission and
need recapture/recompile/reload after changes; restrictions persist if a directory
becomes a file. Local bindings appear in separate `report.access_rules` and
`access-provenance.json`, never global server IDs. Ordinary static/index/MIME/
resource constraints remain, and repeated metadata counts against compile budgets.
Read `docs/ADR_ACCESS_AUTHORIZATION_CONVERSION.md` before selecting this contract;
it is not general effective `.htaccess` support or application acceptance.

Per-selection `[sites.retired_package_routes]` with
`policy='zubio_retired_package_routes_v1'` and 1..32 explicit
`aliases=[{rule=ID,path='/icons/',target='/srv/legacy/icons/'}]` can deliberately
retire exact global package Alias/ScriptAlias occurrences for a static namespace.
Obtain the owner's decision; source fingerprint, IDs and literal URL/destination
spellings must match. It emits bounded native 403 prefix routes without opening
or bundling package targets. Only complete finite disjoint package Directory
sections become inactive. Application overlaps, unknown children, remaining
handlers and mixed PHP/proxy/rewrite phases keep their gates. This is an explicit
behavior change, not source equivalence. Read `docs/ADR_RETIRED_PACKAGE_ROUTES.md`;
never ignore all global rules or assume administration applications are disposable.

For disabled application CGI, `[sites.files]`
`cgi_policy='zubio_disabled_static_cgi_v1'` maps only exact ordinary cgi-script/.cgi
handlers with explicit disabled execution and override policy to native static
source denial. It never enables an interpreter or waives other handlers. The
initial subset requires Directory / and all remaining Options/override declarations
at None; access-file, alias, Markdown and mixed PHP conversions stay excluded.
Read `docs/ADR_DISABLED_STATIC_CGI.md`; retiring package aliases does not establish
that unrelated CGI files are safe to publish.

For one unchanged static root, `[sites.files]`
`protected_directory_policy='zubio_static_protected_directories_v1'` can map exact
ordinary VCS DirectoryMatch deny-only templates to mandatory native dot-resource
admission. It installs no runtime regex. It requires identical source/target
roots outside VCS directories and excludes aliases, relocated roots and mixed
PHP conversion. Restrictive access snapshots retain their separate complete
capture/permission/narrowing gates. Unknown children, grants and other policy remain gated.
Native case-insensitive/all-dot denials and bounded errors are stricter than the
source template. Read `docs/ADR_STATIC_PROTECTED_DIRECTORIES.md`; a physical VCS
component above the public URL must never be treated as an ordinary URL guard.

For sites independently verified to have no PHP application, an explicit owner
decision can select `[sites.files] php_policy='zubio_retired_static_php_v1'`.
It retires only complete ordinary global/vhost `\.(php|phar)$` Unix-FPM handler
sections and plain lowercase PHP/PHAR index choices. Mandatory native source
denial remains; future PHP requires an explicit mapping. This flag authorizes
execution retirement and does not scan or certify an application inventory.
Bind complete stable metadata observations to the exact source fingerprint and
root, evaluate the real source patterns without shell tokenization, and recheck
before cutover. Unknown handlers, relocation, aliases and mixed PHP remain gated;
PHP applications keep native FPM support. Read `docs/ADR_RETIRED_STATIC_PHP.md`.

`directory_policy='zubio_directory_tree_nofollow_v2'` is an explicit alternative
to v1 for one unchanged static root with no aliases. It evaluates finite Options
inheritance and disabled override defaults, then requires listings, SSI, CGI and
MultiViews disabled. Source symlink permissions become native no-follow denial.
Complete known disjoint literal/single-component-star method directories may be
excluded only after namespace proof; matching or descendant globs, unknown
children and enabled UserDir translation stay gated. Root access snapshots still
need complete, non-widening capture and an explicit AllowOverride. Do not waive
enabled directory listings or infer an application's full readiness from this
proof. Read `docs/ADR_STATIC_DIRECTORY_DEFAULTS.md`.
An explicitly selected `zubio_commonmark_v1` may compose through its exact
`AddHandler markdown .md`; complete handler/context/template validation remains
mandatory. Do not treat other handlers or unconfined fragments as equivalent.

Per-site `url_local_policy='zubio_static_url_local_v1'` can map complete literal
Require-local Location sections on one unchanged no-follow static root. Native
URL guards intersect with independently converted Basic authentication and
restrictive access snapshots; they never lift file permissions. This can require
credentials/IP permission where Apache AuthMerging Off replaced those rules.
Nonlocal denial runs before authentication/body/file work. Mixed handlers,
aliases, regex/overlapping sections and unknown authorization stay gated. Read
`docs/ADR_STATIC_URL_LOCAL.md`; the existing proxy-only policy remains distinct.

`[sites.files] mime_extension_policy='zubio_literal_mime_extensions_v1'` explicitly
adopts bounded literal UTF-8 TypesConfig extension keys for Apache static
conversion, including `g³` and `1905.1`. Native lookup folds ASCII case only;
dotted keys are not compound patterns. AddType and execution/filter contexts
remain independently gated. Unknown policies fail closed. Read
`docs/ADR_LITERAL_STATIC_MIME_TOKENS.md` before changing captured MIME semantics.

`mime_fallback_policy='zubio_static_binary_fallback_v1'` deliberately replaces
Apache magic sniffing with `application/octet-stream` and native `nosniff` for
unknown extensions on an explicit no-follow static root. Preserve known MIME
mappings; document the adoption and never call the source magic database
inactive or read/import it into Zubio.
`inactive_content_policy='zubio_disabled_static_content_v1'` separately proves
finite listing decorations and exact `UserDir disabled` inactive only after
the complete static directory plan qualifies. Enabled listing/SSI/CGI,
user-directory expansion, aliases, handlers and unknown contexts stay gated.
SSI metadata and authorization captures keep their independent gates. See
`docs/ADR_STATIC_CONTENT_POLICIES.md` for both opt-in contracts and regression scope.

`ssi_policy='zubio_disabled_static_ssi_v1'` can adopt ordinary native static
validators for the exact INCLUDES `.shtml` filter only after the full no-follow
tree proves parsing disabled. Bytes remain unparsed; native ETags and 304/412
preconditions can differ from Apache's disabled-filter metadata. It enables no
SSI interpreter. `authorization_policy='zubio_static_authorization_capture_v1'`
separately proves exact local HTTP_AUTHORIZATION captures unused after complete
static/override/Basic planning and a conservative reader scan. Unknown directives
prevent that proof; Basic/TLS and other source policy remain active. See
`docs/ADR_STATIC_UNPARSED_SSI.md` and retain the recorded comparison differences.

Static `encoded_slash_policy='zubio_static_encoded_slash_reject_v1'` explicitly
retains native separator rejection for ordinary Off/NoDecode source settings;
it emits `preserve_encoded_slashes=false` and can return 400 for source literal
percent-file accesses. It does not enable the proxy-only preservation contract.
`upstream_tls_policy='zubio_unused_static_upstream_tls_v1'` proves only finite
SSLProxy engine/verification fields unused after complete static namespace
planning. Unknown consumers, other TLS fields and mixed handlers remain gated;
frontend TLS, certificate assets and Basic authentication stay independent. Read
`docs/ADR_STATIC_TRANSPORT_POLICIES.md` and retain the explicit differences.

Optional top-level deployment `default_site_body_bytes` emits a bounded fallback
only for sites without converted explicit source body limits. It must be nonzero
and fit `limits.body_bytes`; it never overrides source limits or waives an
unlimited source declaration. Use it to preserve ordinary 16 MiB caps when a
larger global ceiling is required for explicitly configured 100 MiB sites.
Validate effective per-site limits as well as buffer/spool quotas.

`php_policy='zubio_retired_static_php_v2'` extends approved static-only retirement
to exact PHP-only/PHP-PHTML sections and plain lowercase PHTML indexes. Only
bounded literal opening-tag comments can qualify; closing annotations, escapes,
variables, delimiters and unknown children stay blocked. Discovery's annotation
gate remains visible and the compiler uses private source-bound syntax facts.
Verify PHP absence separately and revalidate before cutover, as for v1. See
`docs/ADR_RETIRED_STATIC_PHP.md` and `tests/migration_runtime/retired_static_phtml{,_native}.rs`.

## Inspect an Apache/nginx snapshot

Use controlled files with the intended include namespace. The inspector reads
bounded source/MIME/module evidence without executing the source server, modules
or directives. Do not run arbitrary captured configuration as a discovery step.

```console
zubio-migrate apache --source /protected/snapshot/etc/httpd/conf/httpd.conf \
  --snapshot-root /protected/snapshot --inspect --json \
  --report /protected/new-inspection.json
```

`nginx` accepts the same basic mode flags. `--root DIR` provides a containment
boundary for local-file mode; `--snapshot-root DIR` maps the original absolute
namespace beneath the snapshot. They are mutually exclusive. Apache additionally
accepts `--server-root DIR` and source-bound `--apache-modules PATH` evidence.
Module evidence qualifies documented positive identities and explicit observed
absence, not unknown code. Schema 3 needs independently observed absence facts
bound to the complete matching server/module inventory; missing names in a
module list are insufficient. The isolated alias/absence probe scripts never
start a serving listener. Read `docs/ADR_APACHE_MODULES.md` before collecting or
combining facts; the importer validates shape/source binding, not attestation.

Schema 4 also accepts explicitly observed `IfDirective` availability bound to
the complete ordered module-load prefix at that condition. Later module presence
does not establish an earlier result. Unknown loads/includes/macros keep later
checks blocking; active children keep their individual conversion gates. Use
`scripts/probe_apache_directives.py` only with reviewed components in a confined,
non-serving fixture. See `docs/ADR_APACHE_DIRECTIVES.md` for the exact schema and
binding sequence; no raw condition override is accepted.

A successful inspection normally exits **1** and reports deployment blocked.
Read its diagnostics, `source_sha256` and discovered scope IDs; do not infer tool
failure from that code. Do not copy sample scope IDs or placeholder fingerprints.
Changes to content, includes, logical namespace or supplied module evidence
require a new report and deployment binding.

An optional top-level deployment `frontend_workers = 4` emits an explicit native
runtime worker count (1..64), bound by deployment and candidate hashes. Omission
retains one. This does not waive source MPM policies or multiply global quotas;
qualify actual target concurrency, and restart for subsequent worker-count changes.

An Apache native site selection may opt into `url_local_policy='zubio_url_local_v1'`
for 1..32 disjoint canonical literal global/vhost Location prefixes with exactly
one `Require local` and optional `AuthMerging Off`, over one unchanged whole-root
HTTP proxy. It emits native site `url_access`; source RemoteIP still needs its
separate explicit trusted-proxy contract. Redirects, rewrites, changed paths,
mixed handlers, regex/nested/overlapping sections, extra children and unresolved
authorization remain blocked. `mapped_scopes` records qualified active translation
for exact site IDs, distinct from inactivity and fallback retention; a shared
global rule can remain blocked for other sites. `generated` points to each guard
only when a candidate is emitted. Omission preserves existing report bytes.
See `docs/ADR_URL_LOCAL_CONVERSION.md` for the subset and phase boundaries.

Per-selection `proxy_authorization_policy='zubio_proxy_authorization_v1'` can
omit 1..32 reviewed global/vhost SetEnvIfNoCase Authorization captures to
HTTP_AUTHORIZATION for an unchanged root HTTP proxy only when no consumer can
be active and SSI execution is disabled. Unknown edits/readers, expressions,
filters, context and other handler phases remain blocked. Disabled SSI metadata
is still an independent gate. Captures become inactive for exact site IDs, never
synthetic upstream HTTP_AUTHORIZATION fields. Ordinary one-field Authorization
is preserved; native mandatory H1/H2 rejection of duplicate Authorization with
400 is stricter than Apache joining. See `docs/ADR_PROXY_AUTHORIZATION_ENVIRONMENT.md`.

The unchanged whole-root HTTP proof may mark a complete ordinary physical
Directory section inactive when its only children are one bounded `Require method`
and optional known AllowOverride/Options declarations. Absolute normal ASCII
paths with at most one whole-component `*` qualify without glob expansion or
filesystem access; unknown/extra/nested/conditional children keep the whole proof
unresolved. Per-site inactivity includes every recognized section/child ID and
does not introduce a native method allowlist. Apache skips this filesystem policy
for the proxy; URL-local authorization and unrelated filters/environment still
apply. Source-local controls must demonstrate that the method and access-file
rules work when the directory walk runs. See `docs/ADR_PROXY_METHOD_DIRECTORIES.md`.

An all-native Apache deployment may choose top-level
`module_policy='zubio_compiled_modules_v1'`, with observed module evidence, for
reviewed standard-path loading declarations only. It adopts the fixed binary;
active directives and implicit application dependencies still need qualification.
The reviewed Markdown loading declaration has its own behavioral contract below.
Other custom modules, unexpected paths/contexts and fallback remain outside this
contract. Read `docs/ADR_COMPILED_MODULE_POLICY.md` before using it.

The independent Apache/all-native top-level `sni_policy='zubio_strict_sni_v1'`
replaces exactly one literal global SSLVHostSNIPolicy with mandatory native
same-site SNI/Host/H2-authority ownership. Same-site aliases work, but cross-site
reuse permitted by authonly/secure/insecure can receive 421, and missing/unknown
SNI has no default-site fallback. This is a deliberate stricter compatibility
choice; qualify clients/intermediaries. It neither implements client-certificate
authentication nor waives other TLS/cipher/protocol/certificate rules. Unknown,
duplicate/scoped/conditional declarations remain blocking unless a source-bound
observation proves a transparent wrapper. See `docs/ADR_STRICT_SNI_CONVERSION.md`.

The separate Apache/all-native `tls_lifecycle_policy='zubio_tls_lifecycle_v1'`
replaces one global builtin/absolute-exec key dialog with noninteractive native
unencrypted-key loading, and builtin crypto device with the fixed provider. It
never invokes a helper or decrypts encrypted keys. A paired literal global shmcb
cache/timeout caps native `limits { tls_sessions { ... } }` bytes/lifetime without raising
operator budgets; entry count and disabled mode are preserved. Other providers,
defaults/ambiguity, vhost overrides, external engines/FIPS, client authentication,
cipher/protocol and application policy keep their gates. Stateless tickets and
early data remain disabled. See `docs/ADR_TLS_LIFECYCLE.md` before choosing this
different key/cache/provider model; actual target crypto policy still matters.

The Apache/all-native top-level `http_protocol_policy='zubio_http_protocols_v1'`
maps literal global/vhost HTTP/1.1 or h2/HTTP/1.1 with server ordering to per-site
TLS ALPN. Local lists replace global lists; absent lists use Apache's HTTP/1.1
default. Dual protocol requires source TLS and source-bound observations of loaded
`http2_module` and the qualified event MPM without conflicts; text alone is
insufficient. Other process models require separate qualification. Repeats, client ordering, reversed or
unknown lists, h2c and unresolved scopes stay blocked. Other TLS/security and
application gates remain independent. See `docs/ADR_TLS_HTTP_PROTOCOLS.md`.

`site_charset_policy='zubio_uniform_charset_v1'` can convert a complete explicit
Apache global/vhost AddDefaultCharset plus identical ordinary physical-directory
values into one native site default across ordinary static/PHP/HTTP responses.
On maps to iso-8859-1 and Off disables the default. Differing, URL, regex,
conditional/nested and unknown settings remain blocked, as do upgrades, fallback,
nginx and simultaneous legacy proxy-charset conversion. This proves metadata
uniformity only; all content, filter, path and access checks remain independent.
Read `docs/ADR_SITE_CHARSET.md` and verify application encoding separately.

Per-native-site `tls_security_policy='zubio_modern_tls_v1'` requires complete
ordinary global/vhost SSLProtocol, SSLCipherSuite and SSLHonorCipherOrder settings.
It explicitly adopts the TLS 1.2/1.3 intersection and native forward-secret AEAD
suites, preserving source TLS 1.2 order and server/client preference. It removes
enumerated legacy algorithms and uses native TLS 1.3 ordering; it does not emulate
OpenSSL/system/FIPS policy. Expressions, missing defaults, unknown/scoped settings
and independent TLS/authentication gates stay blocking. Read
`docs/ADR_TLS_CRYPTO_POLICY.md` and qualify clients before adopting the difference.

`encoded_slash_policy='zubio_encoded_slashes_v1'` requires an explicit effective
AllowEncodedSlashes NoDecode over one proven unchanged canonical root HTTP proxy.
It maps to site `preserve_encoded_slashes`, retaining decoded resource guards and
rejecting traversal, nested percent spellings, controls and backslashes. On,
conditional/scoped/repeated policy and mixed/changed/group/upgrade routes stay
blocked. This is stricter than general Apache NoDecode behavior; qualify real
application URLs. Read `docs/ADR_ENCODED_SLASH_PROXY.md`.

An Apache deployment with exclusively native selections can independently choose
`logging_policy='zubio_journal_v1'`. Reviewed file log destinations, known formats,
environment-only log conditions and levels are explicitly replaced by native
bounded, lossy JSON stderr metadata with access logging enabled. Apache files,
columns, conditions and debug output are not retained. Programs/providers, unknown
formats and unresolved contexts remain blocked. Qualify journal delivery,
retention and monitoring changes on the actual target; see
`docs/ADR_JOURNAL_LOGGING_CONVERSION.md`. Other source rules retain their gates.

The separate Apache/all-native `protected_files_policy='zubio_protected_files_v1'`
can map complete reviewed filename deny-only sections to mandatory native guards.
Unknown patterns, grants, other children and unresolved conditions stay blocked;
override/access/application gates remain. Native guards can deny more paths than
the source. See `docs/ADR_PROTECTED_FILES_CONVERSION.md` and review public URLs
ending in `.save`, `.sql.gz`, `.log` or `.env` before upgrading an older artifact.

The independent Apache/all-native top-level `service_policy='zubio_service_v1'`
can replace reviewed global User/Group account names (plain, non-root, at most
32 ASCII characters), GracefulShutdownTimeout (decimal 0..86400), global/server
EnableSendfile/EnableMMAP On/Off, global ServerTokens Prod/ProductOnly,
server-scope ServerSignature Off and literal ServerAdmin mailboxes (at most 254
ASCII characters, optionally prefixed with mailto:). It adopts the
selected native identity/lifecycle, bounded file reads and generated metadata;
it does not install a service, copy accounts/permissions or emulate source process
mechanics. Root/numeric identities, unknown values/contexts, request limits,
chroot/suEXEC, auth, TLS and other MPM settings remain gated. Qualify the actual
service identity, file/socket access, storage, budgets and shutdown independently.
Explicit/application response headers retain their semantics. See
`docs/ADR_SERVICE_OPERATIONAL_CONVERSION.md` for the finite recognition rules.

Literal global/server `TraceEnable Off` maps independently to mandatory native
TRACE rejection; no service-policy waiver is required. On/extended, invalid
contexts and unresolved conditions remain blocking, including through fallback:
the frontend owns this method restriction. See `docs/ADR_TRACE_METHOD_POLICY.md`.

## Stage an explicit conversion

The unchanged fixed root HTTP proof can also mark bounded literal ScriptAlias,
`AddHandler cgi-script`, literal-directory `Require local` and `UserDir disabled`
as inactive per site. Original rows/ownership remain; file sites and unknown
children retain their gates. This enables no CGI, user-directory lookup or
filesystem authorization mechanism. Active URL/proxy access, enabled UserDir,
other handlers, filters and MIME stay blocked independently. Read
`docs/ADR_PROXY_INACTIVE_CGI.md`, including the source CGI-execution controls and
the observation that SSI filters can still transform proxy responses.

That same narrow root HTTP proof can mark a recognized literal server/vhost
`MIMEMagicFile` inactive per site: the magic hook has no local resource to inspect.
The compiler never opens the unused database and adds no native sniffer. Other
scopes/sites keep their gates. SSI remains blocking by default even with Includes
disabled: the body may be unchanged while ETag is removed. Read
`docs/ADR_PROXY_REPRESENTATION_FACTS.md` for the positive controls and boundary.

Per-selection `ssi_metadata_policy='zubio_disabled_ssi_metadata_v1'` can translate
exactly one ordinary global/vhost `AddOutputFilter INCLUDES .shtml` on an unchanged
root HTTP proxy into bounded final `omit_etag_extensions=['shtml']`. The source
filter remains active with `mapped_scopes` provenance. Includes must stay disabled;
other filters/SSI/cache/handler/error policy, changed/mixed routing and independent
gates remain blocked. This is metadata compatibility, not an SSI engine or a
source-rule waiver. Read `docs/ADR_PROXY_SSI_METADATA.md` and qualify the exact
artifact and application before deployment.

That root HTTP proof can also mark a complete global/vhost PHP `FilesMatch`
with one literal Unix-FastCGI `SetHandler` inactive, preserving both source IDs
and site ownership. Only `\.php$` and `\.(php|phar)$` qualify. The compiler opens
no socket/script and adds no regex/PHP handler. Extra children, unknown
patterns/handlers, other scopes and mixed phases stay blocked. Authorization
environment capture, URL access rules and SSI keep independent gates. See
`docs/ADR_PROXY_PHP_FILE_HANDLERS.md` for the real Apache/synthetic FastCGI control.

The proven unchanged fixed root HTTP proxy model also recognizes a bounded
DirectoryMatch/all-grant-or-deny and autoindex-decoration inactivity subset.
Source IDs/scopes remain explicit; unknown regexes/children, URL authorization,
filters/MIME/handlers and mixed phases retain their gates. It adds no regex
engine, file/icon/header/readme lookup, autoindex or native handler. Native hidden
resource protection remains effective. Read `docs/ADR_PROXY_INACTIVE_CONTENT.md`
for the exact three patterns, allowed directives, bounds and evidence.

One unchanged fixed root Apache HTTP proxy with effective ProxyPreserveHost On
and complete literal Host/X-Forwarded-Host sets may select
`request_header_policy='zubio_proxy_fixed_host_v1'`. The public host must exactly
match public_origin; the fixed upstream Host is bounded to255 bytes and changes
only existing upstream authority/configured handler policy. Endpoints and
transport trust remain independent. Native forwarding emits one trusted public
host after stripping spoofable aliases/hop nominations; Apache's appended backend
host list and client suppression effects are explicitly not preserved. The
migration report documents that difference; qualify application host/proxy trust
before cutover. The older scheme/port contract still rejects Host edits. Read
`docs/ADR_PROXY_FIXED_HOST.md`; this is not arbitrary RequestHeader support.

For one unchanged HTTPS-origin root HTTP proxy,
`request_header_policy='zubio_proxy_derived_identity_v1'` recognizes only the
exact X-Forwarded-For `expr=%{REMOTE_ADDR}` and X-Forwarded-Host `%{HTTP_HOST}s`
setters plus matching literal HTTPS scheme/optional port. It requires explicit
ProxyPreserveHost On, SSLEngine On and ProxyAddHeaders Off. Existing trusted
client-IP and validated request-authority reconstruction supply the values.
No source expression executes. Unknown expressions/contexts, incomplete modes
and mixed/changed handlers stay blocked; client aliases/hop nominations and
source forwarding suppression follow documented native normalization.
Authorization captures still need the independent complete no-consumer proof.
Read `docs/ADR_DERIVED_PROXY_IDENTITY.md` before selecting this contract.

A proven unchanged fixed root Apache HTTP proxy can record literal server/vhost
Alias and plain DirectoryIndex names as inactive, retaining original source IDs
and per-site reason `qualified_apache_root_proxy_precedes_alias_and_index`.
No alias target is opened and no static mount or PHP handler is inferred. Shared
rules remain active for file sites. Partial/multiple/replaced/balanced/upgrade
phases, URL/regex/expression contexts, unknown hooks and active MIME/charset/
authorization policy retain independent gates. See
`docs/ADR_PROXY_FILESYSTEM_APPLICABILITY.md`; this is not general alias support.

The separate `proxy_shadow_policy='zubio_shadowed_proxy_v1'` can prove 1..32
later same-vhost whole-path ProxyPassMatch captures unreachable after one
unchanged ordinary root HTTP ProxyPass. It requires the path contract, finite
`/(.*)`/`^/(.*)`/`^/(.*)$` patterns, literal private HTTP bases ending in `/$1`
and at most `nocanon`. Earlier/global captures, worker/interpolation/mapping
options and competing/mixed handlers remain blocked. Proven IDs become inactive
per owner; dead endpoints are neither emitted nor opened. Read
`docs/ADR_SHADOWED_PROXY.md`; all other policy and trust gates remain mandatory.

For captured Apache TypesConfig plus literal server/vhost AddType, one fixed
unchanged-root HTTP proxy can select `proxy_mime_policy='zubio_proxy_mime_v1'`.
The explicit global table must be captured. The subset preserves duplicate and
override order and emits identical effective tables once, under aggregate MIME
budgets. Each original row binds to the handler's table reference. Backend type
wins; the last recognized filename extension supplies only a missing type before
charset. No sniffing/handler/file access occurs. Params, escaped/continued/inline
table syntax, narrower contexts, filters, forced types, other MIME effects and
mixed/partial/upgrade phases remain blocked. Default charset requires its own
contract. See `docs/ADR_PROXY_MIME_FALLBACK.md`; real application qualification
and every other source gate remain separate.

For literal Apache server/vhost AddDefaultCharset, one fixed root HTTP proxy
can select `proxy_charset_policy='zubio_proxy_charset_v1'`. Vhost values replace
inherited server values; the last declaration within each scope wins. On means
iso-8859-1, Off disables the transform, and bounded literal labels retain their
spelling. Native `default_charset` appends metadata using Apache's substring
checks, preserves existing charset declarations and never transcodes the body.
Enabled policy rejects duplicate/non-ASCII Content-Type and checks the complete
header-byte bound. Other source phases remain blocked. Proved bypassed literal
directory charset is inactive for a full-root proxy, while server charset is
active. TypesConfig/AddType/other MIME policy still need independent conversion:
Apache can infer Content-Type from a proxy URL when the backend omits it.
See `docs/ADR_PROXY_CHARSET.md`, including upgrade/synthetic/204/304 limitations.

For unpaired literal Apache `ProxyPassReverse` response URL aliases, one fixed
root HTTP proxy can select `proxy_reverse_policy='zubio_proxy_reverse_aliases_v1'`
alongside `proxy_policy='zubio_proxy_paths_v1'`. The public prefix must match
the qualified root mapping. The ordered table is capped at 32 entries and
rewrites Location/Content-Location/URI/Destination only. Aliases never create
endpoints, resolve DNS, connect, authorize a remote address or activate TLS.
Request destinations keep all transport gates. Missing/unused/unknown contracts,
interpolation, malformed/conditional/narrower declarations and mixed
file/PHP/upgrade/redirect phases stay blocked. Native canonical origin, path case
and port spelling can differ from Apache; qualify actual application responses.
Destination also follows this mapping on existing native reverse tables in the
current build. See `docs/ADR_PROXY_REVERSE_ALIASES.md`.

For literal Apache server/vhost proxy `SetEnv` flags, one fixed root HTTP proxy
can select `proxy_environment_policy='zubio_proxy_environment_v1'`. These flags
test presence: empty values and `0` still enable them. Both `proxy-sendchunks`
and `proxy-sendchunked` are valid aliases. The contract accepts bounded native
HTTP/1.1 streaming, including small-body framing differences. `proxy-sendcl`
alone requires unknown-length spooling and remains blocked; so does
`force-proxy-request-1.0`, even with value `0`. `proxy-nokeepalive` and
`proxy-initial-not-pooled` select a closed pool; disabling all reuse is stronger
than Apache's initial-request rule and may cost extra connections. Stream-only
flags keep the separately qualified worker pool. No arbitrary application
environment, conditional mutation or mixed handler/URL phase is converted.
The root may use the legacy or single-direct-root path planner. Qualify actual
upstream framing, timing and capacity; see `docs/ADR_PROXY_ENVIRONMENT_CONVERSION.md`.

For complete literal Apache main-server/vhost `RequestHeader set` declarations
of X-Forwarded-Proto/Port, a fixed root HTTP proxy can select
`request_header_policy='zubio_proxy_identity_v1'`. Final values must match the
qualified transport/public origin; global edits precede vhost edits and the last
set wins per field. Port sets enable native `forwarded_port_header=true`; client
aliases and hop nominations cannot supply or suppress that computed value.
One direct root HTTP mapping under the path-proxy policy also qualifies. Other
headers, expressions, setifempty/early/conditional edits, URL/filesystem contexts
and non-root/multiple/balanced/WS/file/PHP/redirect/fallback phases stay blocked. See
`docs/ADR_PROXY_IDENTITY_CONVERSION.md`; this is not arbitrary header rewriting
or an application proxy-trust qualification.

Native Apache selections can opt into `body_policy='zubio_body_limit_v1'` for an
explicit finite server/vhost `LimitRequestBody`. Vhost values replace inherited
global values; the last literal declaration within each scope wins, rather than
combining values by minimum. Effective zero/unlimited, version-dependent
defaults, malformed/conditional or directory/file/URL
body declarations and early redirects remain blocked. The site bound must fit
the native global `limits.body_bytes`; the migrator never raises or clamps it.
Native admission rejects known oversize lengths early and counts streamed data;
streamed proxies may contact upstream before overflow. Error timing/metadata
can differ, and storage/spool/deadline/application capacity needs qualification.
Read `docs/ADR_BODY_LIMIT_CONVERSION.md` for the contract and provenance.

Apache static `[sites.files]` can select
`alias_policy='zubio_alias_directories_v1'` together with the literal directory
tree contract and explicit `[[sites.files.aliases]]` entries containing `path`
and absolute target `root`. Every associated source Alias must map exactly once;
source URL/destination have matching trailing separators. Trailing-slash pairs
qualify as before; a nonslash pair needs a bound `directory` type observation.
File observations do not enable file aliases. At most 32 aliases per site/256 per
compilation qualify. URL prefixes and source/target roots must be disjoint,
including DocumentRoot. Each destination retains its own tree/index/MIME/header
policy and becomes a static `strip_prefix=true` route. Missing contracts,
overlaps, script/regex/file aliases, enabled overrides, auth/URL/file contexts,
PHP/redirect/Markdown phases and unknown declarations stay blocked. Explicit
`proxy_policy='zubio_proxy_paths_v1'` can combine qualified HTTP/WebSocket paths
with directory aliases only when their URL component namespaces are disjoint.
Proxy `/asset` and alias `/assets/` are disjoint; proxy `/assets` overlaps that
alias. Root proxies, overlaps, exclusions, unclaimed proxy
declarations and missing proxy contracts stay blocked; directory metadata and
headers do not apply to proxy responses. This
does not establish source file identity, application parity or live readiness.
Read `docs/ADR_STATIC_ALIAS_CONVERSION.md` for the exact subset and report fields.

Apache static `[sites.files]` can separately select
`directory_policy='zubio_directory_tree_v1'`. It merges literal global and selected
vhost ancestors shortest-path first. Same-path global declarations precede vhost
declarations even when appearing later in the file. A deeper global directory can
override a vhost ancestor; scope alone does not override path depth.
Options None and disabled ancestor
access files are checked at each boundary; enabled root access files still need
their separate contract. Only recognized disjoint directory/static/header rules
can be inactive, with aliases/URL/handler translation and unknown children still
blocked. Descendants, regex paths and conditional policy remain outside this
model. Source spellings are not canonicalized: logical symlink paths can select
different authorization and access-file policy from resolved paths. Mapped target
roots do not waive source policy, type evidence or native no-symlink opens.
Basic credentials keep one approved origin without competing
URL auth. Read `docs/ADR_DIRECTORY_INHERITANCE.md` before enabling it.

When a shared occurrence has different inactivity proofs across sites,
`inactive_reason` is null and `inactive_reasons` maps each scope to its reason.
Use those per-site facts; one site's inactivity cannot qualify another's policy.
Single-reason rows retain the original scalar. These are provenance claims,
not application or deployment acceptance.

Create a private deployment contract bound to that exact report. Its core shape
is shown below; the values must come from the actual snapshot and intended target.
Handler-specific contracts may also be required; this is not a universal complete
contract for every source site.

```toml
schema_version = 1
source_sha256 = "REPLACE_WITH_ACTUAL_INSPECTION_SHA256"
frontend_policy = "zubio_strict_v1"
runtime_directory = "/run/zubio-staging"
listener = "127.0.0.1:19090"

[[sites]]
scope = 4 # Replace with an actual discovered occurrence ID.
mode = "native"
public_origin = "http://public.example.test"
```

For a qualified fixed-root HTTP proxy, the core contract above is sufficient:
its backend comes from the inspected source. Conversion still requires a known
listener/name cohort, supported forwarding/buffering/header policy and no
unresolved rules. It does not infer a different backend from the importing host.

For several resolved source cohorts, replace the top-level `listener` with
1..32 native-shaped `[[listeners]]` entries (`name`, numeric `address`, optional
`https`), and add `listener = "chosen-name"` directly to each site selection.
Do not mix the two forms or omit a site's binding in explicit mode. Each target
listener must retain one source address/port/TLS cohort and match its TLS policy.
Generated native sites restrict both route and SNI ownership to that listener,
allowing separate HTTP/HTTPS sites for the same hostname. This preserves cohort
separation; it does not waive source name, access or application blockers.

Apache native sites with overlapping literal/`*.DNS-suffix` names additionally
need `name_policy='zubio_ordered_names_v1'` on every overlapping owner, all selected
together. Emission keeps source order rather than contract selection order.
All opted-in owners must survive complete planning; a failed wildcard handler
cannot be dropped while emitting a later literal owner. Duplicate exact names
or patterns, unknown identities, unsupported wildcards and default identity
remain blocking. Read `docs/ADR_SOURCE_NAMES.md` for the bounded contract.

A file-serving native selection additionally requires the following table under
its existing `[[sites]]` entry:

```toml
[sites.files]
root = "/srv/zubio-staging/public"
representation_policy = "zubio_static_v1"
```

The target root is an explicitly approved real directory, independent of the
source's logical DocumentRoot/root or snapshot location. It must pass no-follow
preflight. The policy accepts native validators, protected-file handling and
specified MIME/redirect differences; it does not waive source restrictions.
Apache static conversion needs proven disabled overrides, qualified Directory
access/options, indexes and captured MIME policy. nginx needs a qualified root
location, explicit MIME policy and `disable_symlinks on` without skipped
components. Unknown auth, aliases or rewrite behavior remains blocking.

Apache-only `representation_policy='zubio_static_request_host_v1'` additionally
maps effective canonical-name On to the configured directory-redirect origin,
and Off/default to an already matched normalized request name. Physical-port
policy must be Off/default; DNS and unknown contexts remain blocked. This accepts
using the configured public port instead of client-selected ports; it preserves
all file/access/override/MIME gates and does not qualify PHP identity or htaccess.
See `docs/ADR_STATIC_CONVERSION.md` and compare actual redirect behavior.

For literal HTTP/WS prefix mappings and paired ProxyPassReverse, use the selected
site contract `proxy_policy='zubio_proxy_paths_v1'`. It checks first-match source
order against native longest-prefix order and keeps canonical/protected path guards
after replacement. Generated routes use `prefix_match='segment'`: `/ws` matches
`/ws/chat`, but not `/ws-more`. Earlier importer output incorrectly used
byte-prefix matching; regenerate and qualify those candidates with an identified
corrected migrator. Explicit native `literal` matching is a separate option.
Qualified static roots can own the remaining namespace. DNS,
exclusions, arbitrary options and unqualified phase/auth overlap
remain blocking. Compare Location/Content-Location/URI/Destination and upgrade behavior.

Qualified site-local HTTP/WS groups additionally require
`balancer_policy='zubio_balancer_v1'`: byrequests integer weights, supported
failure statuses, uniform GET/HEAD health and bounded worker options only.
No sticky sessions, DNS, inherited groups, forced recovery or unknown options
qualify. The contract selects native HTTP/1.1 bounded health probes and
conservative 503 when all members are unavailable. Reverse clauses apply in
source order across all routes, expanding members. Read
`docs/ADR_BALANCER_CONVERSION.md` and compare actual backend behavior.

One site-local root Upgrade/Connection rewrite can additionally select
`websocket_policy='zubio_websocket_rewrite_v1'`. It keeps ordinary HTTP on its
root destination and selects a distinct WS destination only after valid native
negotiation. Only the exact bounded pattern in
`docs/ADR_WEBSOCKET_REWRITE_CONVERSION.md` qualifies; generic rewrites, extra
conditions, inherited policy and partial route overlap remain blocking.

For native trusted client metadata, selected sites require
`client_ip_policy='zubio_remoteip_v1'`. Literal `RemoteIPHeader` plus numeric
trusted proxies or a captured `RemoteIPTrustedProxyList` map to site `client_ip`.
The list shares source discovery budgets/fingerprints; update evidence/contracts
when its bytes change. No DNS, implicit trust-all or internal proxies qualify.
Vhost trust arrays replace inherited global arrays. Native strict header bounds,
raw identity stripping and physical-peer admission require application comparison.

Separate Apache `SSLCertificateChainFile` is preserved as `tls.chain_certificate`;
local preflight and a root-trusting handshake must both pass.

For a separate Zubio certificate store, a native Apache selection may add
`[sites.tls]` with `asset_policy='zubio_tls_assets_v1'`, exact effective
`source_certificate`, `source_key`, optional `source_chain_certificate`, and
explicit target `certificate`, `key`, optional `chain_certificate`. Chain presence
must agree. The converter copies no secrets and does not compare inaccessible
source bytes; provision private approved copies, record identity and run target
preflight as the actual service. Source TLS/security gates remain independent.
Omission preserves source paths. Plaintext, nginx, fallback, unknown policies and
ambiguous source bindings remain blocked. Renew the target store externally and
qualify validated reload; an immutable test copy does not prove renewal.
See `docs/ADR_TLS_ASSET_MAPPING.md`.

A qualified Apache static root using local `AuthType Basic`, `AuthName`,
`AuthUserFile` and `Require valid-user` can add `[sites.files.basic_auth]` with
`parameter_policy = "zubio_basic_auth_bcrypt_v1"`, exact absolute
`source_user_file`, and approved absolute target `user_file`. The realm comes from
the source; the converter does not copy credential files. Target preflight must
prove private root/service ownership, no-follow paths and supported bounded
bcrypt records. HTTPS is mandatory. File changes are read on each check; no
configuration reload is needed for revocation. Other provider/user/group rules,
unqualified directory/override policy and authenticated CGI identity still block.

Approved PHP conversion extends that files contract with explicit source/target
entries, for example:

```toml
[sites.php]
parameter_policy = "zubio_fastcgi_v1"

[[sites.php.entries]]
path = "/index.php"
source_script = "/srv/legacy/public/index.php"
script = "/srv/zubio-staging/public/index.php"
authorization = false
```

Every discovered source entry needs exactly one matching approval; do not invent
entries from `.php` files or framework conventions. Apache can separately choose
`zubio_fastcgi_request_host_v1` for validated Host and effective On/Off/default
SERVER_NAME behavior; all existing script/handler/static/auth gates remain.
See `docs/ADR_FASTCGI_REQUEST_IDENTITY.md`.

The target script must be a real
regular PHP file in the intended namespace. Source endpoint, counted-body and
CGI/Authorization policy must be supported and agree with the approval. Generic
regex/capture mappings, PATH_INFO guessing and unknown FPM parameters block.

For qualified literal redirects, add
`redirect_policy = "zubio_redirect_v1"` directly to the selected site table,
before opening its nested tables. It accepts documented native response/query
differences; it does not permit general rewrite conversion.

A qualified literal Apache root redirect may record narrowly known DocumentRoot/
Directory settings as inactive before filesystem walking, with per-site source
provenance. It requires no files/PHP contract; an explicit file deployment is
rejected. Partial redirects, proxy overlap, unknown children and URL/rewrite
policy retain their gates. See `docs/ADR_REDIRECT_CONVERSION.md`.

The additional per-site `redirect_phase_policy='zubio_early_redirect_v1'` qualifies
finite inherited filesystem, MIME/SSI, CGI/PHP, autoindex and complete literal
Require-local sections bypassed by one ordinary literal root Redirect. It needs
the existing redirect contract and excludes partial/competing/regex/rewritten or
mixed content phases. Early Authorization captures require the separate bounded
no-consumer proof and use a different inactivity reason. Unknown policy remains
blocking; no native file/SSI/PHP handler or runtime interpreter is added. Shared
rules retain facts per owner, and ordered-name owners must still qualify together.
Read `docs/ADR_EARLY_REDIRECT_PHASES.md` before choosing this policy.

The separate `redirect_phase_policy='zubio_early_https_redirect_v1'` applies the
same finite later-phase proof to one complete existing
`redirect_rewrite_policy='zubio_https_redirect_v1'` template on an HTTP origin.
Both redirect contracts are required; inherited/extra/competing rewrites,
file/PHP deployments, proxies, unknown hooks and earlier environment readers
stay blocked. Active rewrite IDs remain mapped; only proven later clauses become
inactive for that owner. It excludes literal redirect-shadow conversion and
still requires a separate explicit native custom-error replacement when needed.
Read `docs/ADR_EARLY_HTTPS_REDIRECT.md`; this is not general rewrite support.

The further per-site `redirect_shadow_policy='zubio_shadowed_redirect_v1'`
requires both redirect contracts and exactly one literal root Redirect before
1..32 ordinary permanent `^/(.*)$` capture redirects to literal HTTP(S) URL
prefixes ending in `/$1`. Apache merges vhost entries before globals; include/
occurrence order applies within each level. Earlier entries, other patterns,
targets, contexts or competing routes remain blocked. The source clauses become
inactive only for proven owners; no native regex or dead target is emitted.
Keep independent phase, policy and shared-name gates. Read
`docs/ADR_SHADOWED_REDIRECTS.md` and run the reversed/inherited Apache controls.

Per-site `error_response_policy='zubio_redirect_errors_v1'`, with the literal
early-redirect contracts, explicitly adopts existing bounded native errors for
1..4 ordinary global/vhost ErrorDocument 403/404 declarations to canonical local
URIs. Error status/body/Location can differ; custom URI routes are not executed.
These are active `mapped_scopes` replacements, with generated pointers to the
owning `sites[N]` container when emitted, not inactivity. Duplicate statuses at a
level, other statuses/targets/contexts, mixed routes and unknown policy stay
blocked. The converter opens no error page and adds no native error interpreter.
Read `docs/ADR_REDIRECT_NATIVE_ERRORS.md` before selecting this deliberate change.

Exact site-local root redirect templates additionally require
`redirect_rewrite_policy='zubio_https_redirect_v1'`: HTTPS-off/SERVER_NAME (302),
fully covered SERVER_NAME equality/REQUEST_URI (301), or THE_REQUEST capture to a
literal HTTPS origin (301/308). All use canonical path/query handling. Name
targets honor On/Off canonical-name preference; literal targets stay configured.
Only the unconditional capture template can replace an entire TLS site.
Uncovered aliases, extra/host-conditional rewrites and mixed proxy/redirect phases
remain blocked; see
`docs/ADR_HTTPS_REDIRECT_REWRITE.md`.

`redirect_rewrite_policy='zubio_host_redirect_v1'` separately qualifies one
literal owned-host/captured-path redirect, optionally followed by one final
whole-site captured-path fallback. Named redirects use native `hosts` selectors
before ordinary proxy dispatch; other names retain their qualified application
routes. Extra groups, arbitrary regexes, wrong transport ports, foreign hosts
and unqualified proxy/PHP/auth policy remain blocked. Native normalized-name
matching ignores client Host ports/trailing-dot spelling rather than evaluating
the source raw-header regex. See `docs/ADR_HOST_REDIRECT_REWRITE.md` for this
explicit policy difference and regression requirements.

Apache native direct proxy selections can opt into
`proxy_tunnels=[{kind='wireguard',address='10.0.0.2:3006',interface='wg0'}]`.
Addresses must exactly match actual numeric private non-loopback HTTP/WS targets;
all such targets in an opted-in site need approval. Duplicate/unmatched/public/
local/DNS/CIDR approvals, balanced groups with approvals, fallback and nginx use
are rejected. Approvals never bypass actual native WireGuard preflight. See
`docs/ADR_WIREGUARD_TRANSPORT.md`; preserve every other source/application gate.

```console
zubio-migrate apache --source /protected/snapshot/etc/httpd/conf/httpd.conf \
  --snapshot-root /protected/snapshot --dry-run \
  --deployment /protected/site-deployment.toml \
  --output /protected/new-staging-export --json
```

The private runtime directory must exist with the required identity/mode. Output
must be a new directory. The `--deployment` contract remains strict TOML, while
`--dry-run` emits staged native `zubio.conf` (strict brace-block `.conf` syntax)
and JSON provenance; it performs local preflight but does not bind/dial sockets,
install binaries, change services or modify source files. Use the same
source/module inputs used for the fingerprint. `--inspect` conflicts with
`--dry-run`.

Apache static selections with `sites.files.markdown_policy='zubio_commonmark_v1'`
can explicitly replace one literal `AddHandler markdown .md`. Header/footer
paths must be literal absolute files under source DocumentRoot; they map to
relative files in the approved target root and undergo native preflight.
Unknown handlers/flags/contexts and active overrides remain gated. This adopts
bounded CommonMark, trusted raw HTML, native negotiation/HEAD/cache behavior and
verbatim wrappers; Discount heading anchors, bare-URL autolinks and output
equivalence are not provided. Verify actual content and deep links. Whole-root
proxy/redirect inactivity is separately proven per site. See
`docs/ADR_MARKDOWN_CONVERSION.md`; the module loading declaration alone does not
enable rendering or waive any active source directive.

Qualified subsets include static files with an explicit files/representation
contract, literal redirects, approved fixed PHP entries, and fixed-root HTTP
proxies with supported literal access/response-header rules. Broader rewrites,
active `.htaccess`, conditional/module behavior, arbitrary PHP mapping and unknown
source security rules are blockers, not permission to silently drop behavior.
The strict frontend policy explicitly selects some native host/error/framing
behavior; it does not waive unresolved source policy.

For a qualified whole-root HTTP/WS proxy, narrowly recognized `SSLProxy*`
declarations may be inactive for that selected site because no backend TLS
connection is made. Their source provenance remains explicit. HTTPS/WSS targets,
frontend TLS, unknown contexts and other policy stay gated; no verification
bypass is generated. See `docs/ADR_PROXY_TLS_APPLICABILITY.md`.

Whole-site Apache fallback is available for **Apache input only**. An explicit
site selection has this shape instead of a native/files/PHP selection:

```toml
[[sites]]
scope = 4 # Actual inspected Apache occurrence ID required.
mode = "apache_fallback"
public_origin = "http://public.example.test"
[sites.fallback]
authority_policy = "validated_request"
https_policy = "trusted_forwarded"
client_ip_policy = "trusted_forwarded"
application_policy = "retained_apache"
[sites.fallback.endpoint]
transport = "tcp"
address = "127.0.0.1:28080"
```

Choose the real approved private backend; a typed Unix endpoint is also possible.
Contract strings do not configure Apache to trust Zubio or prove application
identity. The backend must retain its access/secret-path/application rules and
correctly consume the reconstructed peer/scheme metadata. Unknown frontend names,
TLS, includes or listener identity still block. Source/listener schemes and
backend authority must agree with the selected public origin. With no explicit
fallback pool table, reuse is disabled and idle capacity is zero. This creates an
exclusive whole-site route, not an overlay or a fallback after native errors.

Fallback is never inferred from failed conversion and cannot make unknown nginx
policy an Apache-retained policy. For source features outside these qualified
contracts, consult the matching repository's conversion ADRs or obtain the
matching source before proceeding. Keep listener/name cohorts separate instead
of flattening sites into one default host.

## Compare approved endpoints

Pin numeric connection endpoints independently of each case's public authority:

```console
zubio-verify --baseline https://127.0.0.1:8443 \
  --candidate https://127.0.0.1:9443 --ca-file /protected/site-ca.pem \
  --cases /protected/cases.toml --report /protected/new-verification.json
```

URLs allow HTTP/HTTPS, numeric IPv4 or bracketed IPv6, a port and optional `/`.
No DNS, credentials, path prefix, query or fragment. HTTPS requires explicit PEM
trust roots and validates chain, name and time. There is no insecure mode. Public
case authority supplies Host and TLS name independently of the pinned port;
confirm the accepted local address selects the intended source virtual host.

A minimal manifest for a known deterministic public asset:

```toml
schema_version = 1
request_timeout_ms = 10000
run_timeout_ms = 60000
body_bytes = 1048576

[[cases]]
id = "public-asset"
authority = "public.example.test"
method = "GET"
path = "/assets/site.css"
expected_status = 200
```

Choose actual approved paths/statuses, optional known lowercase SHA-256 via
`expected_body_sha256`, and explicit `{name, value}` request header entries.
Do not put secrets in labels or reports. GET/HEAD/OPTIONS are the default methods;
establish that those particular application routes have no mutation effects.
Even an explicitly empty request-body field requires disposable mode.

Both endpoints must match the expected status, body length/SHA-256 after transfer
decoding, and required header values including order/repetition. The comparison
always includes content metadata, redirects, cookies, validators, caching,
authentication and security headers. `compare_headers` adds fields; it does not
remove required checks. Content is not automatically decompressed. Dynamic
cookies/CSRF tokens or validators need deterministic fixtures, not weakened
expectations. Generic hidden-path status expectations are not universal across
native routes and delegated applications.

There is no redirect following, cookie jar, authentication negotiation, retry,
connection reuse, DNS discovery or automatic cleanup. The tool uses fresh HTTP/1.1
connections by default. Add `--http2` to require HTTPS and negotiated h2 on
both endpoints, with the same trust checks and manifest limits. WebSockets,
SSE, multiplexed load and browser flows require dedicated tests. A passing
corpus is evidence only for the tested requests, protocol and artifact pair.

## Disposable writes require two independent fixtures

Mutations require **both** `--disposable` and manifest `disposable = true`, plus
separately established isolated application/data instances and dedicated accounts.
Two ports or loopback endpoints do not prove separate storage. A mode flag does
not make a production application disposable.

Supported write/DAV cases may supply UTF-8 `request_body` or canonical padded
`request_body_base64`, never both. Bodies are bounded to 64 KiB; manifests to
1 MiB/128 cases; request timeout to 60 seconds, run timeout to 15 minutes and
response body cap to 16 MiB. Specify application headers and scope Destination/
resource paths to the fixtures; the tool does not rewrite them for isolation.

Cases execute baseline case 1, candidate case 1, then case 2. Include explicit
verification/deletion cases. Ordinary case failures do not skip subsequent cases,
but termination/run timeout can leave data behind. Inspect both fixtures after
an interruption and clean only owned test resources. Never replay an ambiguous
write automatically or claim the tool rolled it back.

A complete v2 PHP section may also contain literal `SetHandler None`. Record that
Apache may expose source bytes through this override; Zubio keeps mandatory PHP
source denial. This requires the same verified static inventory and never
permits arbitrary handlers or extra section children.

For batches of fixed redirects, `redirect_phase_policy='zubio_early_https_redirect_v2'`
also supports the unconditional request-line capture form on source TLS listeners.
It may discard bounded literal-prefix `SetEnvIf Request_URI` bare flags only after
proving no active operand reads them. Readers in exact log declarations can be
excluded only under the separately selected `zubio_journal_v1` replacement; this
records that native access logging retains metadata for requests Apache might
exclude. Auth, application, header and rewrite readers stay blocking. TLS assets,
crypto and all namespace proofs remain independent. Use focused tests while
editing a related batch, then run full checks and target qualification before
counting new candidates. Do not repeatedly rebuild/requalify unchanged daemon
artifacts for compiler-only deployment changes.

The optional global `acme_http01` table selects `zubio_acme_http01_v1`, a
purpose-only absolute challenge directory, and exact HTTP scope IDs. It appends
an existing native static handler only to fully qualified plaintext whole-root
redirects, preserving previous route indexes and every source gate. There is no
embedded issuer or automatic HTTPS-to-HTTP exception. Provision the producer and
service permissions separately, test file creation/removal and protected paths
inside the actual service sandbox, and qualify public CA reachability and
certificate publication/reload before changing renewal profiles. Do not count
this operational overlay as an additional migrated site or application.

## Native operational routes

Explicit `web_admin_policy='zubio_native_web_admin_v1'` converts only literal
vhost-local `/balancer-manager` and `/server-status` Location namespaces with
matching handlers and explicit finite Require-ip access, inside a whole-root
balanced HTTP namespace with optional balanced WebSocket upgrades. It restores
those declared handlers ahead of application proxying even when Apache's source
exclusions were late, absent, or differed at suffix boundaries. This route
precedence correction is intentional and recorded; the native UI/JSON is not an
Apache scoreboard or API clone. Administrative changes require same-origin
HTTPS POST plus a generation-scoped token, affect configured members only and
reset on reload/restart. Independent authorization remains blocking.

Related independent policies are `url_local_policy='zubio_web_admin_url_local_v1'`
for complete disjoint inherited Require-local URL guards,
`balancer_metadata_policy='zubio_private_balancer_metadata_v1'` for narrowly
recognized public worker-URL header removal, and
`ssi_metadata_policy='zubio_web_admin_ssi_metadata_v1'` for disabled INCLUDES
metadata on ordinary HTTP responses without changing upgraded streams.
`proxy_transport_policy='zubio_web_admin_transport_v1'` requires all five finite
vhost-local source KeepAlive/KeepAliveTimeout/MaxKeepAliveRequests/Timeout/
ProxyTimeout settings. It retains HTTP/1 request count and inherited worker
response timeouts while requiring native frontend timers at most 60 seconds and
no longer than their source counterparts. Other quotas/deadlines still apply.

Separate `tls_security_policy='zubio_tls13_defaults_v1'` retains an explicit
TLS1.3-only source protocol set and deliberately replaces unspecified cipher/order
defaults with native fixed TLS1.3 AEAD suites/server preference. Explicit cipher,
ordering, system crypto, client authentication or unknown TLS controls cannot be
waived by it. Unsigned Apache SSLProtocol operands reset the preceding set.
Read `docs/ADR_NATIVE_WEB_ADMINISTRATION.md`; qualify source comparison, target
service identity/sandbox and the actual resulting artifact before activation.

Within that same closed operational namespace only,
`site_charset_policy='zubio_web_admin_charset_v1'` accepts complete uniform
source defaults for ordinary HTTP responses while preserving informational
handshakes and upgraded frames. Independent
`proxy_mime_policy='zubio_web_admin_mime_v1'` retains captured TypesConfig/AddType
fallback for missing ordinary upstream Content-Type without file access or
sniffing. Unknown metadata contexts and handlers remain blocking.

`proxy_environment_policy='zubio_web_admin_environment_v1'` applies the existing
complete literal transport-flag validation in this closed namespace. Presence of
proxy-nokeepalive or proxy-initial-not-pooled disables reuse and idle retention
for all balanced ordinary/upgrade members while preserving their timeouts and
quotas. Chunked aliases retain native bounded streaming precedence over sendcl.
HTTP/1.0 forcing, sendcl without a chunked alias, application environment and
unknown/conditional environment consumers remain blocking.

## Unconditional plaintext root denial

`denial_policy='zubio_root_denial_v1'` converts one literal vhost-local root
Location with Require all denied and default/explicit AuthMerging Off to native
deny-all access plus a deny handler. It requires a plaintext site with no
competing content/routing deployment. Finite known content metadata is recorded
inactive, default error representation uses bounded native errors, and trusted
client identity/literal vhost response headers retain their normal proofs.
Competing earlier translations, custom errors, merged/conditional authorization,
authentication, physical response headers and unknown children stay blocking.
It does not make files, CGI or PHP accessible, including future files. Read
`docs/ADR_ROOT_DENIAL.md` and qualify the actual source/service sandbox.

## Literal HTTP worker timeouts

`proxy_pool_policy='zubio_literal_http_pool_v1'` additionally opts one unchanged
root HTTP ProxyPass into bounded literal connectiontimeout/timeout seconds,
disablereuse and HTTP-inactive flushpackets on/off conversion. It requires the
ordinary proxy-path contract and rejects explicit/shared workers, multiple
mappings, alternate protocols, file/PHP or upgrades. Independent no-keepalive
conversion retains explicit timeouts; frontend upload/downstream bounds remain
separate. Original source occurrences/fingerprint are preserved. Rewrites,
headers, errors, budgets and applications retain their gates. Read
`docs/ADR_LITERAL_HTTP_POOL.md` and qualify actual source/target behavior.

For file-controlled read-only admission, follow `docs/ADR_READ_ONLY_ADMISSION.md`.
Require complete ordered source proof before converting rewrites, and check the
marker parent as the service identity. Never toggle a live Apache maintenance
marker for a test. The owned Apache fixture compares method/path exemptions and
inline 503 bytes; native checks also cover H1/H2 unfinished uploads, overload,
HEAD metadata, one-byte flow control, transactional reload and stalled-storage
quota retention. Application proxy/FastCGI 503 bodies must remain unchanged.
Do not mark an entire site compatible from qualification of this primitive.

The explicit `zubio_read_only_admission_v1` converter is in `crates/zubio-migrate/src/migration/proxy/read_only.rs`, with `tests/migration_read_only/mod.rs` and `tests/migration_runtime/read_only_native.rs`. It maps a complete ordered fixed-root proof; other source headers and body/header limits remain blocking until independently qualified.

Application client-IP fields: `docs/ADR_APPLICATION_CLIENT_IP_HEADER.md`,
`src/server/proxy/headers.rs`,
`crates/zubio-migrate/src/migration/proxy/request_headers/client_ip_header.rs`,
`tests/proxy_runtime/client_ip_header.rs` and
`tests/migration_runtime/client_ip_header_native.rs`.
The explicit `zubio_proxy_client_ip_header_v1` proof requires the complete
unset/set REMOTE_ADDR pair. Native fills the field from independently trusted
identity and removes forged duplicates/underscore aliases. Keep trust,
authorization consumers and unrelated header edits independently gated.

Resolved-resource access controls: `docs/ADR_RESOLVED_URL_ACCESS.md`,
`src/static_files.rs`, `src/server/mod.rs`,
`tests/runtime_local_access/mod.rs`,
`tests/fpm_response/resolved_url_access.rs`.
URL guards apply to both the requested URL and internally selected resource.
Keep original trusted client/socket identity through indexes, siblings and PHP
fallbacks. Access-controlled responses must remain no-store after response-header
policy, including targeted CDN cache directives; public assets keep their cache
policy. Do not substitute route ownership alone for resource authorization.

Whole-root PHP application conversion uses the explicit Apache-only
`sites.php.parameter_policy='zubio_fastcgi_filesmatch_v1'` contract and a bounded
`[[sites.php.entries]]` allowlist of unchanged source/target .php paths. Each entry
needs matching Authorization policy and bounded response buffering. This subset
keeps PATH_INFO disabled and requires one qualified static root without aliases
or authentication. Root access-file metadata requires its separate explicit
contract. Unapproved/future scripts are denied
until an administrator changes and reloads the list. Never treat a native handler
plan or component test as application or all-site qualification. Consult
`docs/ADR_PHP_APPLICATION_CONVERSION.md` in the matching source revision.

PHP application URL-local guards require the additional explicit
`sites.url_local_policy='zubio_php_url_local_v1'` contract. Keep physical access
checks and requested/resolved-script guards; do not substitute the static-only
or HTTP-proxy URL policy for a PHP application.

`sites.files.access_policy='zubio_php_root_metadata_v1'` supports exactly one
complete captured root .htaccess containing only Options -Indexes and/or a finite
literal DirectoryIndex list. It requires explicit source AllowOverride All, no
descendant access files, and PHP indexes already in the approved script list.
Keep the captured source hashes and separate metadata provenance; regenerate
native config after changes. Other options, auth, rewrites, handlers, expressions
and incomplete coverage stay blocking. This never reads live .htaccess at request
time.

Native PHP application proof can compose the separately selected VCS guards,
no-follow directory/default metadata, binary MIME fallback and disabled listing/
SSI/CGI policies. A complete proof must precede projection of PHP declarations;
Authorization captures stay active on PHP, never static env inactivity. Retired
package URL prefixes must not overlap approved script URLs. Source input coverage
alone never proves .htaccess is active: preserve effective AllowOverride behavior.
# Bounded PHP application policies

For a fully proved `zubio_fastcgi_filesmatch_v1` application, explicit
`sites.php.rewrite_policy='zubio_php_root_front_controller_v1'` supports a complete
literal-root Directory rewrite program with finite sensitive-path denials and
REQUEST_FILENAME !-f/!-d fallback to the first approved primary .php file using QSA,L.
It preserves the original query and emits fixed native URL denial selectors; no
runtime regex or general rewrite evaluator is added. Source effective Options must
permit Apache per-directory rewriting. Native files remain confined without links.
Competing/inherited rewrites, extra flags/conditions and variable targets stay blocked.

Separate `sites.php.environment_policy='zubio_php_literal_environment_v1'` maps
literal SetEnv values at complete global/vhost/applicable ancestor Directory scopes
to bounded per-handler FastCGI `environment`, with more-specific values winning.
Substitutions, partial scopes, CGI/HTTP identity, interpreter and loader controls
remain blocked. Source environment captures for Authorization retain their existing
separate proof. These policies require regression and real Apache/PHP comparisons;
an emitted native plan is not production qualification.



The separate opt-in `http_protocol_policy='zubio_tls_http_protocols_v1'` accepts
finite TLS projections of `h2 h2c http/1.1` and repeated protocol lists whose TLS
projections agree. It proves disabled direct mode from the complete first-vhost
listener cohort, including unselected sites and exact-IP precedence over default
bindings. Never infer direct-mode behavior from only the requested SNI site.
Effective direct mode, ambiguous wildcard cohorts, plaintext h2c and unresolved
conditions remain blocking. This changes no native protocol dispatch. See
`docs/ADR_TLS_HTTP_PROTOCOL_PROJECTION.md` and retain all independent application,
filesystem, TLS and deployment checks.
