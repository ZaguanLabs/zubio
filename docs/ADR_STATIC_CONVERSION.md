# Static-site conversion and MIME assets

Status: initial Apache/nginx static conversion implemented. Actual site,
application and full M5 qualification remain open.

Qualified observed-symbol module guards may now make a global TypesConfig
available through the explicit [Apache evidence path](ADR_APACHE_MODULES.md).
The active file hash enters the final binding; original parent provenance stays
in discovery while effective scope is used for conversion. This neither maps
unknown module defaults nor relaxes the file/access/override contracts below.

## Explicit target and representation contract

A selected native site with file-serving declarations requires this additional
snapshot-bound deployment table:

```toml
[[sites]]
scope = 4
mode = "native"
public_origin = "https://static.example.test"

[sites.files]
root = "/srv/zubio-staging/site"
representation_policy = "zubio_static_v1"
```

All values above are illustrative. `root` is the operator-approved actual target
directory, which must pass native preflight. Source DocumentRoot/root remains a
logical source declaration; the converter never treats a source snapshot path
as permission to walk the importing host's document roots. Mapping a different
target does not prove its contents, permissions or layout match the source.
Mapped root components must not be symlink aliases under this no-follow subset.
Runtime and TLS material remain outside every document root.

`files` is native-only, requires a reviewed representation policy and cannot be
combined with a proxy handler. A proxy-only selection cannot silently discard
newly recognized file-serving declarations. Generated static sites have one
native root route and no synthetic upstream. Common names/listener cohorts,
TLS references, root Location/access rules and literal response headers retain
their existing validation. File rule pointers name the real route handler.

The explicit profile selects native weak metadata ETag identities when source
ETags are enabled, conservative date If-Range behavior, nosniff and protected-file
guards, and octet-stream fallback where Apache supplies no type. Source ETags
disabled by FileETag None or etag off remain disabled. These choices can change
validator values, conditional/range outcomes and generic error/redirect metadata.
No source restriction is waived by this profile. The strict verifier reports
actual differences; real application and cache behavior still need acceptance.

## Apache source shape

Require an effective literal DocumentRoot, one global literal `<Directory />`
and one site-local literal Directory matching that source root. Both directory
scopes explicitly declare `Options None`, `AllowOverride None` and
`AllowOverrideList None`. The global directory denies all; the document-root
directory grants all with explicit AuthMerging Off. Other directory contexts,
Files/regex sections, authentication, aliases, rewrites and handler bindings
remain blockers. Known root Location authorization retains its separate checks.

This proves the supported source does not consult access files at any ancestor
or descendant of the root: no recursive .htaccess read is needed for this
disabled-override case. An enabled/unknown override policy still blocks native
generation; active .htaccess discovery/translation remains separate required
work. Explicit source-bound access snapshots can now be captured and parsed via
[the separate inventory input](ADR_APACHE_ACCESS_INVENTORY.md); that does not
waive enabled overrides. A separate opt-in [restrictive authorization
contract](ADR_ACCESS_AUTHORIZATION_CONVERSION.md) qualifies flat all/IP restrictions
under explicit permissions and complete coverage; other active policies remain
blocked. No access file is interpreted
by Zubio at request time.

The separate opt-in [literal directory tree policy](ADR_DIRECTORY_INHERITANCE.md)
extends the original two-directory model to global and selected virtual-host
ancestors, with ordered metadata/auth/override inheritance and
per-site disjoint-directory provenance. Namespace, boundary and unknown-policy
gates remain; it is not general DirectoryMatch, alias or rewrite support.
[Apache override policy](https://httpd.apache.org/docs/2.4/mod/core.html#allowoverride).

Resolve DirectoryIndex arrays across known server/directory levels. A local
array replaces its inherited array; repeated declarations append at that level
and a standalone `disabled` clears it. Indexes must be unprotected plain file
names, at most 16; PHP/front-controller discovery is not inferred. Support
DirectorySlash On, DirectoryIndexRedirect Off, AcceptPathInfo Off and
AddDefaultCharset Off. Unsupported values block. Canonical redirects require
UseCanonicalName On and UseCanonicalPhysicalPort Off under `zubio_static_v1`.
The explicit public origin uses the primary source name and protocol-default port.
[Apache directory indexes](https://httpd.apache.org/docs/2.4/mod/mod_dir.html).

The separate Apache-only `representation_policy='zubio_static_request_host_v1'`
retains every file/access/override/MIME/index gate above and accepts effective
UseCanonicalName On, Off, or its documented Off default. On retains the configured
origin; Off/default emits `directory_redirect_authority='validated_name'`.
UseCanonicalPhysicalPort must be Off or its documented Off default. DNS, On for
physical ports, duplicate scalar declarations and unknown contexts remain blocked.
The already matched normalized DNS name replaces only the origin hostname.
Client-selected ports, raw Host casing/trailing dots, forwarded fields and reverse
DNS are not reproduced. The configured public port always wins, an explicit
difference from Apache Off semantics that requires application qualification.
This contract does not select the independent FastCGI identity policy or authorize
live access files. [Apache canonical-name/port semantics](https://httpd.apache.org/docs/2.4/mod/core.html#usecanonicalname).

All native static directory Location values are bounded by request-target and
response-header budgets. Overflow returns 500 with no Location; scheme/port remain
configured. Path/query validation, listener ownership, SNI isolation and confined
filesystem opens precede redirect construction. Native H1/H2 tests cover aliases,
wildcards, spoofed forwarding metadata, bounded output and reload; source-mapping
tests cover defaults/On/Off and retained file-policy failures. The explicitly
invoked `real_apache_directory_redirect_host_policy_matches_qualified_names_and_defaults`
fixture compares default/Off/On against a reviewed local Apache executable and
static DSOs, using four native frontend workers, GET/HEAD, escaped paths and
queries. It does not require nginx or proxy modules. Apache's generated bodies
and client-port behavior remain explicit differences. These component tests do
not qualify captured applications or a full-server cutover.

Require one effective global captured TypesConfig. Per-vhost TypesConfig is
blocked: the reviewed module initializes a global table and must not be modeled
as independent per-site MIME registries. Resolve AddType overrides in known
server/directory order and preserve its lowercase value behavior. ForceType
may fix a literal type or select None. Handler-related `application/x-httpd*`
types are blocked. Apache filename matching uses the rightmost recognized
extension, including an earlier extension followed by an unknown suffix.

Literal directory response headers use the known directory merge order. Native
scoped headers also apply to its filesystem errors. Apache may reject a symlink
before installing local directory filters, so its denial can omit those fields.
The profile/report records this difference rather than claiming identical error
headers. No other directory behavior is inferred from a header declaration.

## nginx source shape

Use the existing single HTTP/server/root-location shape with a literal effective
root and effective `disable_symlinks on` without skipped components. Index
arrays inherit as a whole; repeated local index declarations append. Require
an explicit effective `types` block, including an empty block for no mappings.
Child types tables replace their inherited table; duplicate extension ownership
inside one table blocks unresolved source validity. Default type is the literal
effective default_type or nginx's text/plain default. Matching uses the final
filename extension. Support etag on/off and autoindex/charset/expires off;
other policies, calculated cache rules, aliases, try_files and dynamic handlers
remain blockers.

Canonical redirects require server_name_in_redirect on, port_in_redirect off and
absolute_redirect on. The public origin uses the primary source name without
an explicit port. Native static output uses 301 for directory slash redirects,
preserves escaped paths/query bytes and performs no external redirect lookup.
[nginx static core settings](https://nginx.org/en/docs/http/ngx_http_core_module.html).

The reviewed nginx runtime re-enters its header filter on an unsatisfiable static
range and can duplicate add_header fields on 416. Native finalization applies
the declared policy once. This is an explicit recorded error-path difference,
not evidence of identical generic error responses.

## Bounded MIME data discovery

Apache inspection captures literal global TypesConfig data after configuration
discovery, resolving relative operands against the established ServerRoot.
Absolute operands use the same explicit source namespace as includes. Reads
share discovery file/aggregate/per-file budgets, remain regular/bounded/contained
and never fall back to host paths missing from a snapshot. MIME data is never
interpreted as configuration, included or executed.

Report-version-2 `mime_files` entries contain the owning rule and the usual file
path/size/hash metadata. They are separate from parsed config `files`. Captured
contents remain absent from JSON/Debug. Their logical paths, rule ownership and
hashes enter source_sha256. nginx types-row media values are also redacted from
JSON/Debug: their public directive label is `mime_type` and the compiler retains
the actual literal privately. Snapshot placement stays outside the fingerprint.
Changing a MIME file requires a fresh fingerprint/contract even if no config
file changes. Protect MIME snapshots and reports as deployment metadata.

Accept bounded literal media/extension rows with whole-line comments, plain
ASCII token separators and no quoting/escapes/continuations/inline comments.
Physical lines are at most 4096 bytes. Unsupported media/extension tokens block
instead of dropping them or reproducing legacy truncation. At most 4096 MIME
extension mappings are permitted per native handler and 16384 across a compile
selection; existing native config-size and rule/site association budgets apply.
Source static policy processing is capped at 4096 associated rule occurrences.
Use smaller site batches if the aggregate/native-size budget is exceeded.

## Evidence and remaining qualification

Reviewed the supplied Apache 2.4.69 directory/MIME/core and nginx 1.30.5 static/
index/core modules for the invariants above. No source implementation, comment,
sample or test was copied or translated. The independent fixture uses reviewed
Apache 2.4.68 modules (including dir, mime and autoindex) and nginx 1.30.4 in an
unprivileged isolated environment; no packages/services are installed or changed.

Four source/candidate pairs cover normal and overridden/disabled indexes/MIME/
ETags. There are 62 paired response cases plus eight native protected-file
requests: 132 requests total. Compare successful body/type/length/date/cache/range
metadata, HEAD, escaped canonical redirects, 403/404/416 decisions and per-server
conditional validators. Keep generic body/header and explicit legacy differences
separate. A malformed .htaccess fixture stays unread/unchanged under the proven
override policy. Additional tests cover source-namespace escape/budgets,
fingerprint changes, output pointers, disabled validators/wildcards, MIME-table
limits, unknown policy and no generated config on failure.

This does not qualify an inventoried site or target-host module/permission state.
General active .htaccess, PHP entry points, additional routing/redirect policy,
source handler/module inventories, mutation/load/release and cutover gates stay
open. Export compatibility remains a staging result with `deployable: false`.
