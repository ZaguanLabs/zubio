# Deployment inventory — evidence pending

A later 27 October check finds 12 changed files among the 138 known configuration
paths. Older fingerprints/module observations retain their historical binding;
refresh effective-policy evidence before public migration. The selected static
source file and four public assets remain unchanged. [Native content staging](MVP_UAT_STATIC.md)
passes 44 checks under an explicit test profile, without claiming a complete
fresh Apache inventory, automatic compatibility or public deployment approval.

Read-only SSH collection on 25 October 2026 established that `fidelity` is
Linux x86-64, with Apache and PHP-FPM active. Direct `httpd -S`, `-M` and
`-t -D DUMP_INCLUDES` were captured privately; the installed `apachectl` wrapper
does not support the first two diagnostic flags. No service/configuration changes
were made and no load was generated.

Protected local evidence is under ignored `private/fidelity-inventory/` (directory
0700, files 0600): host/service metadata, Apache include/vhost/module diagnostics,
FPM configuration diagnostics and a bounded snapshot of 285 `.conf` files
(432046 bytes). The snapshot excludes certificate/key files; FPM/configuration
outputs may contain secrets and must never be committed. The vhost diagnostic
has 122 namevhost lines and the module output has 94 module lines. The exact
initial numeric include-dump extraction identifies 135 configuration paths. These are diagnostic
counts, **not** a deduplicated site inventory or proof of effective policy.

A second capture follows the **actual include dump**, rather than assuming a
recursive directory walk covers symlinked configuration directories. It stores
those 135 active `.conf` files (151592 bytes, zero read failures) separately under
`active-httpd/`, with SHA-256, logical/resolved paths, mode and ownership in a
private manifest. **111 logical paths resolve through aliases.** The earlier
285-file walk is retained as separate evidence and must not be mistaken for
complete active coverage. No certificate/key files were copied.

A subsequent capture includes the dump's `(*)` entrypoint and the configuration
outside `/etc/httpd` omitted by the numeric/prefix extraction: **137 files,
165669 bytes, zero read failures**. All earlier 135 hashes match. Private
`all-active-files/` preserves the complete absolute-path namespace beneath its
snapshot root; `all-active-files-manifest.json` records logical/resolved paths,
ownership, modes, byte counts and hashes. This is the current include-dump capture;
it still does not establish effective runtime policy. No certificate/key files
were copied and original absolute include operands were not rewritten.

Heuristic literal-DocumentRoot extraction from the 135-file capture finds 51 references and 22 distinct
absolute roots. Read-only root/ancestor/index metadata and six root/ancestor
`.htaccess` captures are private. This is not recursive `.htaccess` coverage or
effective configuration analysis. Apache runtime diagnostics, CoreX systemd
metadata and Unix listener metadata are also captured privately; their presence
does not establish application persistence or transport compatibility.

The discovered configuration count justifies raising the inspector's bounded
file-read budget from 128 to 512; the 8 MiB aggregate byte bound remains. The
inspector now maps original absolute includes/ServerRoot through an explicit
`--snapshot-root`, without rewriting bytes or falling back to local host files.
See [MIGRATION.md](MIGRATION.md) for the namespace and report contracts.

A protected report-version-2 rescan discovers **136 files, 2324 rule occurrences
and 123 VirtualHost block occurrences**, with zero syntax diagnostics. All 137
captured files retain their SHA-256 values. These are parser/discovery counts,
not deduplicated sites, effective inheritance or complete active coverage: one
captured file remains outside the resolved traversal. The report retains 193
conditional, 83 variable and 581 unsupported occurrences, plus 1462 behavior
reviews and two explicitly reviewed legacy section suffixes. It is still
nondeployable. Private `discovery-v2-summary.json` indexes the protected report;
no source arguments or credentials enter the public report schema.

M0 remains incomplete. Root/`.htaccess` policy, deployment-user access, renewal
arrangements, actual CoreX socket/persistence, per-site normalization, baseline
measurements and production budgets still require evidence. Never fill these
from example names/ports/socket paths. Store sensitive findings privately and
retain only a redacted evidence index here.

Static qualification needs the effective global Apache TypesConfig
asset in the protected logical snapshot namespace. The 67,454-byte asset is now
captured read-only. Ordinary inspection keeps its IfModule unresolved. Explicit
source-bound observed-module evidence now resolves that symbol condition and
binds the asset into the evidence-aware fingerprint; unobserved source filename aliases,
other unknown conditions and native module behavior remain blocking. See
[ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md). For qualified sources, inspection captures its data
separately and binds its hash into source_sha256; missing assets do not fall back
to local host files. The existing configuration-capture counts above do not prove
that MIME assets or application trees have been captured/qualified. See
[ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md) for the explicit mapping,
disabled-override subset and remaining active .htaccess gate.

Checkpoint 35 checks positive file coverage against two identical bounded,
non-serving Apache parsed-config dumps. Both contain 125 VirtualHost occurrences;
the prior snapshot inspected 123. One omitted 1,105-byte configuration file
accounts for the two extra occurrences. Preserve the old evidence and capture a
new snapshot: **138 config files/166,774 bytes**; inspection traverses **137 files,
2,344 rules and 125 VirtualHost occurrences**, with no syntax diagnostics. A
captured file still remains outside traversal. All 138 config hashes/alias targets
are verified before/after the reconciled query; a final separate check verifies
those plus the MIME asset (139 files). No activation date is inferred for the
previously omitted file.

The original manifest fails the new positive parsed-file coverage check; the
larger manifest passes. The dump names 124 source files and elides loaders/
includes; unlisted files are not proved inactive. It establishes neither merged
request policy nor the running master's cached configuration. Fresh module
evidence and deployments need the larger source fingerprint. Map occurrence
locations/include chains: selected static scope 1198 becomes 1218, Nextcloud
1745 becomes 1765. The rebound static proposal remains blocked with 229 findings.
See [ADR_APACHE_PARSED_COVERAGE.md](ADR_APACHE_PARSED_COVERAGE.md) and the current
hashes/private evidence index in [SITE_CANDIDATES.md](SITE_CANDIDATES.md).

Checkpoint 36's five directly observed filename aliases resolve 34 additional
guard occurrences, for **45 known guards (43 true/two false)**. Evidence-aware
inspection now traverses **all 138 captured config paths**, with exact manifest
set equality, 2,346 rules/125 VirtualHost occurrences and one MIME asset. The
125 site source locations/multiplicities still match the parsed dump. Default
inspection and schema-1 facts retain their earlier counts/fingerprints.
The final full-invocation module observation verifies 146 paths (138 configs,
MIME, executable, five target DSOs and one prerequisite DSO). All isolated
non-serving probe namespaces are removed. Current source location mapping is
static 1218 → 1212, Nextcloud 1765 → 1767. The static proposal remains blocked by
215 findings. Unobserved identities/absence, active application policy, accepted
budgets and complete deployment qualification remain open; see
[ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md).

Checkpoint 37 refines ownership within that unchanged capture by literal
destination address/port. An unnamed address-wildcard/default host cannot
shadow an exact-address cohort. Unknown site-local names fence their resolved
cohort; unbounded bindings/global identity remain global blockers. The identical
static proposal now has 214 findings and no runnable file, with its own same-
cohort name overlap still blocking. This local analysis adds no target query;
see [ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md#literal-address-cohorts).

Checkpoint 38 maps 49 literal proxy-route occurrences to 29 distinct target
ports for navigation only. The bounded live observation finds 21 Node runtimes,
16 direct Node socket owners and 16 processes with installed Next.js metadata.
Eleven distinct cwd values contain that framework package; none of these counts
is a deduplicated application inventory or proof of effective routing.

Selected candidate scope 1306 has a source TCP target/listener/Node/systemd parent
association and installed Next.js 16.4.0 metadata. Four verified public TLS GETs
return 200. Three referenced assets are absent from four conventional locations
beneath the process cwd, so serving-build identity remains unresolved. All 146
captured source/component paths match before/after the queries. The bounded
reader, exact evidence limits and next staging corpus are in
[NEXTJS_STAGING.md](NEXTJS_STAGING.md). No service, permissions or application
data is changed, and no target listener is introduced.

Checkpoint 39 retains occurrence 1306's build-origin issue and selects occurrence
379 for the real application comparison: installed Next.js 16.3.4, a held
connection's actual owner, systemd ancestor and three matching filesystem/public
assets. Fifty paired Apache/Zubio comparisons across HTTP/1.1/2 pass with direct
origin references; the application's unsatisfiable-range 500 stays explicit.
Source/component/process/package/build/asset checks still match afterward.
Its source-bound proposal has 224 findings, including unresolved listener
ownership, and emits no native file. No build/restart/mutating request or target
setting change is performed. See [NEXTJS_READONLY.md](NEXTJS_READONLY.md).

Checkpoint 40 qualifies the source's optional literal HTTP/HTTPS Listen label.
The identical protected snapshot/module facts/deployment contracts replay with
byte-identical inspection. The static proposal has 213 findings; the selected
Next.js proposal has 223. Its listener check now passes and planning reaches an
inherited static-contract gate. No native file is emitted. No new target query
or application request is made; see [ADR_CONVERSION.md](ADR_CONVERSION.md#apache-listen-protocol-labels)
and the current [candidate evidence](SITE_CANDIDATES.md).

Checkpoint 41 qualifies native validated Host preservation and narrow Apache
reverse-proxy/worker defaults. Byte-identical discovery and unchanged deployment
contracts retain 213 static and 221 Next.js findings. The latter still reaches
inherited filesystem policy before its proxy can be planned; no native export
exists. A fresh 50-pair read-only application comparison passes with the new
optimized binary, separately retaining the upstream invalid-range error. Before/
after checks match all 146 source/component paths, selected process/package/build
identity and three public/filesystem assets. No production setting is changed.

Checkpoint 42 adds explicit per-site filesystem applicability for qualified
root proxies. Replay the same 138 config copies, MIME file, module facts and
deployment contracts with byte-identical discovery. Selected Next.js records
27 known Directory/child occurrences as inactive and retains 218 findings;
server-level MIME/index and other unknown policy still block export. Static
retains 213 findings. Real owned TCP/Unix fixtures separately establish directory
bypass, active URL restrictions and active MIME/charset response decoration.
No new target query/application request or production change is performed. See
[ADR_PROXY_FILESYSTEM_APPLICABILITY.md](ADR_PROXY_FILESYSTEM_APPLICABILITY.md).

For each actual site record:

- Public names, aliases, canonical origin, listener/address/default-host behavior.
- Workload/application build/version, HTTP and TCP/Unix/FPM endpoints.
- Config entrypoint, include order, module/define evidence and source hashes.
- Document roots/aliases, symlinked releases, index rules, MIME/cache/header rules.
- Global/directory/location/file restrictions, auth, effective AllowOverride and
  AccessFileName, all relevant `.htaccess` including parent contexts.
- Redirect/rewrite/query/PATH_INFO behavior and representative protected paths.
- Certificate/key references, names/expiry, renewal owner/hook, service-user access.
- Body/upload limits, normal/peak connections, streaming/WebSocket/DAV behavior.
- Native candidate or explicit whole-site Apache fallback; unresolved blockers.
- Verification cases, authorized disposable mutation fixtures and rollback route.

CoreX listener inspection matches three pathname listener entries to the three
running service PIDs. One path is a verified socket (0660, with no group/other
writable ancestors); two fail lookup in both the host and corresponding
process-root view. Keep those as unresolved findings, not usable endpoints.
Exact paths/PIDs/ownership and service metadata remain private. No socket was
removed, rebound or connected to during this inspection. Source checkout and
persistence/connection-state review are still pending. PHP-FPM reports version
8.2.35; this alone does not establish which site/pool is qualified.

Subsequent authorized functional checks identify the deployed CoreX 0.53.10
artifact and locate its Go checkout. The matching executable passes an isolated
TCP/Unix fixture; live TCP/Unix persistence and temporary loopback Zubio TLS
comparisons pass. The build records `vcs.modified = true`, so its revision alone
is not complete source identity. Public API/backend association, two other socket
paths and the full application corpus remain open. Controlled three-way
benchmarks now pass locally and on fidelity; see
[the target cohort](COREX_TARGET_BENCHMARK.md). See
[COREX_QUALIFICATION.md](COREX_QUALIFICATION.md) for evidence, exact scope and
completed temporary-process cleanup.

CoreX: verify deployed source/build, actual TCP/socket endpoints (the example
`/run/corex/corex.sock` is not evidence), persistence and connection-state behavior,
idle/request limits, socket/directory ownership, service isolation and restart/
rebind lifecycle. Establish backend counters for accepted/reused connections.

Read-only application-file inspection on 26 October finds one referenced
installed Nextcloud tree reporting **34.0.2**, with two independent code markers
and private file hashes/metadata. The probe checks 28 literal DocumentRoot/Alias
references; all 137 local snapshot hashes remain unchanged. It does not establish
active routing, live opcode-cache/application version or the serving PHP pool.
No application/configuration code or production request was executed. Version-
matched upstream documentation and the remaining acceptance matrix are recorded
in [NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md).

On 27 October, a checked read-only `/status.php` request to the configured local
address/public Host/SNI reports installed Nextcloud 34.0.2, maintenance false and
no database upgrade needed. Literal source handler/pool matching plus current
socket/master/unit/executable metadata associates the declared Unix FPM endpoint
with PHP-FPM 8.3.36. This does not establish every effective mapping or enabled
app/configuration. See [SITE_CANDIDATES.md](SITE_CANDIDATES.md).

Nextcloud: verify the active version/build, public path, DAV/client/upload requirements,
Apache fallback endpoint, trusted domains/proxies and public HTTPS detection.
Custom PHP: establish whether FPM exists or the site currently uses mod_php,
then record pool/version/socket/permissions and approved entry points.

A later read-only PHP inventory finds two running FPM services (8.2.35 and
8.3.36), four readable pool files and no pool-file read errors. Both observed
production sockets have mode 0660/root ownership with named-user ACLs: mode bits
alone cannot decide effective access. Native preflight already uses effective
access checks without dialing. No permission changes are needed or authorized
by this observation. Active vhost-to-pool association remains unproved.

An isolated **Nextcloud 34.0.2/PHP 8.3.36** instance now passes 268 baseline/
candidate HTTP/1.1 and HTTP/2 functional cases on fidelity, with matching observed version-file
hash and fresh generated data/configuration, including cookie login/logout/CSRF
and a resumed chunk assembly/cancellation sequence. This is separate from the deployed
application and does not establish its enabled apps, live routing or PHP pool.
See [the qualification scope](NEXTCLOUD_FALLBACK.md).

Host evidence: architecture/kernel/CPU/RAM, open-file budgets, runtime/spool
directories and capacity, service user/groups, ports, certificate renewal and
backup/rollback arrangements. M0 cannot be marked complete until this evidence
and the performance budgets in BASELINE.md exist.

A separate read-only capacity probe captures **16 logical CPUs** and kernel
MemTotal **62.20 GiB**, plus point-in-time memory/load and current Apache/FPM
systemd limit properties. See [BASELINE.md](BASELINE.md) for scope and timestamp.
These observations do not select Zubio budgets or establish workload capacity.

The current [site candidate index](SITE_CANDIDATES.md) records an actual four-file
static baseline, a blocked native proposal, source/runtime Nextcloud association
and the selected Next.js read-only comparison plus the earlier candidate's
unresolved serving-build origin.
Current evidence-aware inspection covers 138 captured configs and 125
VirtualHost occurrences, distinct from a deduplicated site inventory. Custom-PHP
selection and effective application/deployment qualification remain open.
