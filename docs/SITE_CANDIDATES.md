# Target site candidates and unresolved migration policy

Status: read-only evidence, 27 October 2026. No site is approved for cutover.
Names, addresses, filesystem paths, certificates, source values and detailed
reports remain in ignored private storage. Scope IDs below identify **occurrences
in this snapshot**, not permanent site identifiers or unique domains.

Scope: the [MVP completion audit](MVP_COMPLETION_AUDIT.md) governs remaining
work. The conversion findings and research steps below remain valid evidence,
but broader compatibility is post-MVP. They are not prerequisites for a
feature-complete UAT candidate. Actual site acceptance requires reviewed native
policy or explicit whole-site fallback; unresolved imports stay blocking.

Later checking finds drift in 12 of the 138 captured live configuration paths.
The selected static site's file is unchanged; the older snapshot and source-bound
module evidence remain historical bindings, not fresh certification of current
Apache policy. Separate [native content UAT](MVP_UAT_STATIC.md) passes 44 H1/H2
checks with the four actual assets under an explicit loopback/test-name allowlist.
It does not mark wildcard, inherited-policy or public cutover issues compatible.

## Evidence binding

Checkpoint 35 reconciles the snapshot against a non-serving installed Apache
parsed-config dump. It identifies one omitted 1,105-byte file containing two
VirtualHosts. The current capture has **138 config files/166,774 bytes**;
inspection without evidence or with schema-1 facts traverses **137 files/2,344
rules/125 VirtualHost occurrences**, with no syntax diagnostics. One captured
config remains outside that traversal. Old
snapshots/evidence remain intact; this observation does not establish when the
omitted file became active.

Current unresolved source fingerprint:
`c361ebfd6f3ba9bbac57b4c60f6a89ed1c46451973218d22342621573397638e`.
Schema-1 source-bound module evidence reports 94 modules/resolves 11 true
symbol conditions and binds one MIME asset. Its preserved fingerprint is:
`2b5fae86f4dd1ef9d770628d5a14494e4132aba835bcf7b09de17c55ecdadf96`.
All 138 config hashes/alias targets match before/after that module query. A final
separate read also verifies those files plus the MIME asset (139 files).

The two parsed dumps match exactly: 134,373 bytes, 2,158 directive entries,
124 positively named files and 125 VirtualHost occurrences. Their SHA-256 is
`eb7b82f00be5ea8188c38ecdda8f905f2edd2c629025f1d8709fbf9d7726d9db`.
The old manifest fails positive file coverage; the larger manifest passes. The
dump elides includes/loaders and does not prove inactive files, condition results
or effective request policy. It supplies no compiler override. See
[ADR_APACHE_PARSED_COVERAGE.md](ADR_APACHE_PARSED_COVERAGE.md).

All 125 VirtualHost source file/line keys and their multiplicities match the
parsed dump through recorded aliases. This correlates occurrences, not their
arguments, merged request policy or migration compatibility.

Checkpoint 36 adds five explicitly probed filename aliases. Each alias and its
exported symbol are absent before, then present after one isolated LoadModule.
No serving listener or production configuration is used. Source order and the
exact first eligible load operand remain mandatory in conversion. Full module
observation checks **146 source/component files** before/after: 138 configs,
one MIME asset, the Apache executable, five probed DSOs and one prerequisite DSO.
All disposable target namespaces are removed.

Current schema-2 inspection resolves **45 guards: 43 true/two false**, including
34 alias conditions. It traverses **all 138 captured config paths**, with exact
logical-set equality to the manifest, 2,346 rules/125 VirtualHost occurrences,
one MIME asset and no syntax diagnostics. The 125 site file/line keys and
multiplicities still match the parsed dump. Current fingerprint:
`43061c362aba89b83f70e29dfb43bd58176ff0ae0d1609c0d468eb93d78036c7`.
Unobserved identities/absence/other conditions and active policy remain gated;
see [ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md).

### Earlier bindings (checkpoints 31–34)

Target reads confirmed all **137 configuration files/165,669 bytes** still
matched the earlier protected capture, including resolved alias targets. That
inspector traverses 136 files/2,324 rules/123 VirtualHost occurrences with no
syntax diagnostics. One captured file remains outside traversal. Its unresolved
source fingerprint is
`a8ea1fdee08c3dcbad10d8560ca2ea05c74df1f777deb921b45479851d76638e`.

Capture the declared MIME asset separately: **67,454 bytes**, SHA-256
`c602d2152b37b3b29b1c3145a1ce298ecb7689163b693023db820ca6993d18d3`.
Without module evidence, its TypesConfig guard remains unresolved. Ordinary
inspection correctly keeps `mime_files` empty: merely providing that file does
**not** resolve the condition or bind its bytes into this source fingerprint.
Do not call the asset translated, active or compiler-qualified until that gate
is resolved. The private asset receipt binds the captured file independently.

Checkpoint 33 adds optional [source-bound module observations](ADR_APACHE_MODULES.md).
A fresh installed-binary `httpd -M` query reports 94 modules; all original hashes/
alias targets match before and after it. Positive-symbol/source-order evidence
resolves **11 true conditions** and binds the MIME asset in the evidence-aware
fingerprint `722b654a0d19d561147c52c90316897ac919ed258f3a9e59ee1ec1ea88eede5e`.
That mode retains 136 files/2,324 rules, one MIME asset and no syntax diagnostics.
No target condition is proved false. Ordinary inspection without evidence still
has the unresolved fingerprint above. The observation describes the installed
binary's query, not the running master's cached DSO byte identity.

The checkpoint-31 private navigation index groups directives by its parent occurrence IDs.
Its argument extraction is heuristic and explicitly marked for navigation only;
conversion decisions below come from the existing compiler. No conditional,
module, variable, directory policy or runtime handler is evaluated by that index.

## Selected work items

| Work item | Observed evidence | Next required result |
|---|---|---|
| Static, scope 1212 (formerly 1218/1198) | Four flat regular files: HTML, CSS, JavaScript, SVG; 45,065 bytes total; no links, hidden entries or truncated metadata walk. Five checkpoint-31 TLS GETs match the captured source bytes. | Resolve wildcard aliases, address/listener/name ownership, inherited conditional policy and effective directory/options/access-file behavior; then generate and qualify the native candidate. |
| Nextcloud fallback, scope 1767 (formerly 1765/1745) | Literal DocumentRoot matches the identified 34.0.2 tree. Checkpoint-31 checked TLS GET `/status.php` reports installed 34.0.2, maintenance false and no database upgrade needed. Source handler/pool/socket/process association was checked separately then. | Review effective routing/handler and enabled-app/configuration policy; draft the actual private Apache fallback listener/trust/limits/rollback changes, then qualify staging. Existing controlled 268-case evidence remains applicable only to its disposable instance. |
| Other PHP | Index/handler declarations exist in several scopes. Unrecognized handler names and inherited rules are not treated as FPM evidence. | Identify the selected custom application, its approved entry points, database/external effects, effective handler and representative disposable test data before executing any production script in a fixture. |
| Selected Node/Next.js application, scope 379 | Installed Next.js 16.3.4; source endpoint/process/service association, held-connection ownership and three matching filesystem/public assets. Fifty read-only Apache/Zubio comparisons pass across HTTP/1.1/2, repeated with checkpoint 41's validated-authority runtime and direct-origin references; an upstream invalid-range 500 remains explicit. | Checkpoint 42 records 27 known filesystem occurrences as inactive only for this root proxy and retains 218 findings: 181 unmapped, 33 conditional, three variable and one static contract. Qualify active server MIME/index/representation policy, reverse URL mapping and remaining source behavior, then the wider application corpus. No native file is emitted; see [NEXTJS_READONLY.md](NEXTJS_READONLY.md) and [NEXTJS_STAGING.md](NEXTJS_STAGING.md). |
| Earlier Node candidate, scope 1306 | Installed/reported Next.js 16.4.0 and actual connection owner agree; three direct backend assets match public responses. Assets remain absent from checked build locations/known Node cwd values. | Retain the unresolved serving-build origin before migrating this deployment; do not treat occurrence 379's result as its qualification. |

## Static baseline and blocked proposal

The selected static VirtualHost binds a **specific local address**. A loopback
connection selects another host/certificate on this installation. Initial TLS
verification failures stopped before HTTP; an unverified **certificate-only**
observation is retained solely to diagnose that identity mismatch, never as an
application pass. No insecure HTTP request was sent.

Confirm the configured address belongs to a target interface before dialing it.
The corrected baseline checks TLS 1.3, public Host/SNI, certificate chain/time/
hostname and the exact configured public leaf fingerprint. Certificate extraction
uses `openssl x509` output only; no private key is read into the local capture.
With that binding, GET `/` and the four known public asset paths all return 200
and match filesystem SHA-256/lengths. HTML is served as UTF-8; CSS, JavaScript
and SVG retain their observed literal MIME types. No cache or security-header
parity is inferred from those byte comparisons.

This is a verified **Apache baseline**, not a Zubio staging result. Its public
assets are copied only into a private analysis directory, preserving file times.
At checkpoint 31, the explicit snapshot-bound native dry run emits a report/provenance and **no
runnable `zubio.toml`**. For this selection it records 309 applicable issues:
73 host-selection, 169 unmapped-rule, 66 conditional and one site-name finding.
These are rule/cohort findings, not 309 independent defects. Wildcard ServerAlias
is a concrete blocker; the local Options declaration subtracts flags rather than
providing the converter's required explicit disabled-options contract. Unresolved
inherited/global policy stays blocking. Do not delete those rules, replace
source bytes or bypass the compiler to make the proposal pass.

Checkpoint 32 fixes cross-port name ownership and repeats the **identical**
source-bound contract with the new optimized binary. An explicit source port
separates same-named HTTP/HTTPS sites; selected output still requires a unique
Listen match, and source ports are not combined into one exported listener.
Same-port/address/default precedence and unresolved identities remain blocking.
The replay removes 54 cross-port ownership findings and adds one explicit
unresolved-binding finding. Scope 1198 now has **256** applicable issues:
20 host-selection, 169 unmapped-rule, 66 conditional and one site-name finding.
No runnable file is emitted. Source fingerprint, wildcard-alias and inherited
policy blockers are unchanged; this correction does not qualify the site.

Final optimized binary SHA-256:
`60f33cc05e6ba1e3ff2b8c811df386f99b0241e4180fca0215faa01d4673dd21`.
Private final replay report SHA-256:
`80d92825a5d49641b9eec8dcaba6276e6a5b001b6e9cc0523294c214c013f532`.

With checkpoint 33's final evidence-aware converter, the old deployment binding
is rejected. Rebinding explicitly to the new fingerprint retains **245** findings:
20 host-selection, 173 unmapped-rule, 48 conditional, three variable and one
site-name finding. Previously conditional children now expose their own
unresolved behavior; proving a guard does not waive that policy. No runnable
file is emitted. Filename aliases, unsupported behavior, wildcard names and
inherited/static requirements remain open.

Checkpoint-33 optimized binary SHA-256:
`c8400ad552a1ca8801fcf07c0cd75cccd1e0cdfd4341133cf44567d7d552c06d`.
Private final proposal report SHA-256:
`058046d5eb23ae59dbf7ecc786a34590c5894c8c0ba5d28125b00fd6ca769744`.
Evidence JSON SHA-256:
`1f1a0c6c74bc522adfc6c54a1b4251a7da13f0401cf39b9450fc9ef670c6f632`.

Checkpoint 34 normalizes Apache canonical name hints and analyzes restricted
unselected suffix aliases without enabling native wildcard routing. Known name
overlaps are attributed to involved scopes; unknown identity stays global.
The final optimized replay uses the **identical** checkpoint-33 deployment,
source fingerprint, evidence JSON and inspection report bytes. It retains
**229** applicable findings: four host-selection, 173 unmapped-rule, 48 conditional,
three variable and one site-name. The four host findings include unsupported-
context identity, unresolved source identity/binding and a same-port overlap
involving the selected scope. Selected wildcard routing and inherited/static
policy remain unqualified. **No runnable configuration is emitted.**

Checkpoint-34 optimized binary SHA-256:
`91311a63654ffb50bfb809024cb140181b15d7933d5bd4840d550bac2a4030a7`.
Private final proposal report SHA-256:
`0f3997ea1d30fff9b2cb3ff2b2acb5854758d99d3a13a66614574225e0d40dfb`.
This is a converter correction, not a new production request or staging pass.

Checkpoint 35's larger snapshot invalidates the previous deployment binding.
Map the same source occurrence by file/line/include chain (1198 → 1218), then
explicitly rebind to the new evidence-aware fingerprint. The proposal still has
**229** findings in the same code categories and emits no runnable file. No
policy gate is relaxed to reconcile the source set. Replay uses checkpoint 34's
unchanged optimized executable; Rust/runtime/dependency code is unchanged.

Checkpoint-35 private proposal report SHA-256:
`7ff5e03ef67d6c7fe2fca470f28b4e2449e7f127207d5ad11b41d2b8984e45f9`.
Checkpoint-35 inspection JSON SHA-256:
`718bb47389e5f911df1c63b17502d8b8e7848881c03b8314d0da8b374a2a3167`.
Checkpoint-35 evidence JSON SHA-256:
`8f7f15e130aeddf2fa3bca383feda916f452c5177e10fcfcbb1ab3fe87911f02`.

With checkpoint 36's final schema-2 facts, reject that old deployment binding.
Map the same occurrences by source span/include chain (static 1218 → 1212,
Nextcloud 1765 → 1767), then rebind explicitly. The static proposal retains
**215** findings: two host-selection, 176 unmapped-rule, 33 conditional, three
variable and one site-name. Three additional active policy findings are exposed;
proving module identity does not waive them. **No runnable file is emitted.**

Checkpoint-36 optimized binary SHA-256:
`065d95424afcda48be1a6741a41a777e8d805203eb2e551a98c8772b75083f27`.
Checkpoint-36 proposal report SHA-256:
`468f0e0b8064b1ad48152868b2146cb764fbda8993bc62b429b375e8471df5f2`.
Current inspection JSON SHA-256:
`5c5cf18d7ef9e5d481a3bd27853c2edffd0f5a8f4545ebcdcab965a40daaf0d0`.
Current evidence JSON SHA-256:
`e9c453adca0eae889f42858d8e5f169dc447c2b8663f86492858cd8107558cc4`.

Checkpoint 37 separates literal source destination address/port cohorts before
name matching. The unselected `_default_:443` namespace cannot shadow the
selected site's exact numeric address. Replay with the **identical** deployment,
source fingerprint, inspection bytes and module facts. The selected site retains
**214** findings: one same-cohort host overlap, 176 unmapped-rule, 33 conditional,
three variable and one site-name. Its own wildcard/name overlap and application
policy remain unresolved. **No runnable file is emitted.** Unknown bindings
still block all cohorts; unknown names fence their proven cohort. No public
listener consolidation, source-key capture or production request occurs.

Checkpoint-37 optimized binary SHA-256:
`2a090ad71819830236a4887a6ef265efdcd9692631c2b476a440ebaff827bd44`.
Current private proposal report SHA-256:
`0b3046ed375089b3ffd3b28df7e160cab51e6c9a67112760af086bcc805e226b`.
Inspection/evidence hashes remain the checkpoint-36 values above. See
[ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md#literal-address-cohorts).

Checkpoint 40 qualifies the optional HTTP/HTTPS Listen label and retains the
unique literal binding and separate effective TLS checks. Inspection bytes,
source/module fingerprints and both existing deployment contracts are unchanged.
The static proposal has **213 findings**: one host overlap, 175 unmapped-rule,
33 conditional, three variable and one site-name. The Next.js proposal has
**223**: 186 unmapped-rule, 33 conditional, three variable and one static-contract.
Its listener check passes; planning now reaches inherited filesystem declarations
that cannot yet be discarded for a proxy. Native source/Host/reuse/URL policy and
all other unknown rules remain unqualified. Neither proposal emits a native file.

Checkpoint-40 optimized binary SHA-256:
`dc3e96153e61d38dd7b79cd98d2a7d0296dce0b40ad19ac450c5f7abcaacd48d`.
Static proposal report SHA-256:
`4d13441fbaed361292c57f250bf2152058ff2f1f0edaf2e0fbf086c777f5f9a3`.
Next.js proposal report SHA-256:
`29233e427fea043bb03c97ecb238febaaac27d241f9f6953df85e685b45c5161`.
This is an offline replay of the protected source, with no target query/request.
The checkpoint-39 runtime experiment retains its own recorded binary identity.

Checkpoint 41 qualifies native validated request authority and narrow Apache
reverse-proxy/Host/reuse defaults. Replaying the unchanged source/contracts gives
**213 static findings** (same categories) and **221 Next.js findings**: 184
unmapped, 33 conditional, three variable and one static-contract. Inherited
filesystem applicability and reverse URL mapping remain blocking; neither
proposal emits a native file. Inspection remains byte-identical to checkpoint 37.

Checkpoint-41 optimized binary SHA-256:
`876e97d8c52ea7275b87dac2e4e5b39d7a7f9b7f4476fabb536fdce0e3526609`.
Static proposal report SHA-256:
`023bcb77adfeb5ab5ceb47ea78e369ad09a2d7c9a1f83a97a855246aceeb0197`.
Next.js proposal report SHA-256:
`872d01bfb55ede845b61ae36b449d03218d1c532201447c78a80a4aef4142e4c`.
The same optimized binary separately passes the repeated read-only application
comparison; its exact result and remaining gates are in
[NEXTJS_READONLY.md](NEXTJS_READONLY.md#validated-authority-repeat-checkpoint-41).

Checkpoint 42 adds per-site filesystem applicability after qualifying the fixed
root proxy shape. Selected Next.js records **27 inactive occurrences**: eleven
Directory contexts, three Options, four AllowOverride, eight Require and one
directory-local DirectoryIndex. All remain in source/provenance and retain their
meaning for other sites. **218 findings** remain: 181 unmapped, 33 conditional,
three variable and one static-contract. Four server-level index declarations,
one MIME table and five AddType occurrences remain outside this inactive subset.
The static proposal retains 213 findings with the same categories. Neither
proposal emits a native file; discovery is byte-identical to checkpoint 37.

Checkpoint-42 optimized binary SHA-256:
`3033eb0eaff17d86f6e40c4b8a526a69d5aac301c37551c0999512175a0f4348`.
Static proposal report SHA-256:
`99aa4a5afd60a2c6e9a6d9748c5c8424e1348ccff1b6d7bacf8eba711fa01d71`.
Next.js proposal report SHA-256:
`839b15ee24b95eb582df2d50934c653af712f8f446e4d6ed660f7358406af501`.
No target query or application request is added. Checkpoint 41 retains the latest
live read-only comparison's exact binary/report identity. See
[ADR_PROXY_FILESYSTEM_APPLICABILITY.md](ADR_PROXY_FILESYSTEM_APPLICABILITY.md)
for the original owned Apache/TCP/Unix evidence and active MIME/charset boundary.

The address lesson also applies to the verifier: select the observed numeric
endpoint independently of public authority/SNI. Do not assume `127.0.0.1` reaches
the same Apache VirtualHost as its configured address. See
[VERIFICATION.md](VERIFICATION.md).

## Nextcloud runtime association and limits

The configured address is independently confirmed local. A checked TLS request
with the public Host/SNI and matching configured leaf fingerprint returns the
public application status. No authenticated production request, write, `occ`,
database operation or production PHP/configuration-code execution is used.

The source's literal Unix handler matches exactly one pool-file listen operand.
A separate read-only check correlates that listening socket's master PID with
the current systemd unit and executable, reports FPM **8.3.36**, and confirms
the pool-file hash still matches the capture. Root-owned process/certificate/
socket metadata uses bounded read-only queries where ordinary access is denied;
no ACL, mode, socket, process or service setting changes.

This establishes a current public status/version observation plus a concrete
source-handler/pool/listener association. It does not prove every effective
runtime mapping, opcode-cache code identity, enabled app, user policy, trusted
proxy setting, upload/external-storage limit or future fallback endpoint. Keep
those gates explicit in [NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md).

## Private evidence index

All entries are under `private/fidelity-inventory/`, with directories 0700 and
files 0600. They are not release artifacts and must not be committed.

- `snapshot-freshness31.json`: all source hashes and alias targets rechecked.
- `mime-asset31.json` and the captured logical asset: bytes/hash/provenance.
- `discovery31.json`, `discovery31-summary.json`: current compiler inspection.
- `site-navigation31.json`: explicitly nonauthoritative navigation index.
- `static-scope1198-tree31.json`, `static-scope1198-public31.json`: bounded tree
  metadata and four private public-asset captures.
- `static-scope1198-cert-read31.json`, `static-scope1198-cert31.json`,
  `static-scope1198-pinned31.json`, `static-scope1198-peer31.json`: initial
  access/trust/endpoint diagnostics; the peer-only record is unverified.
- `static-scope1198-local-address31.json`: successful corrected baseline.
- `static-candidate31/`: explicit deployment contract, mapped public assets,
  blocked export/provenance and issue summary; nothing was activated.
- `static-candidate32-final/`: unchanged deployment contract replayed by the
  checkpoint-32 optimized binary, blocked export/provenance and issue summary.
  Earlier `static-candidate32/` output belongs to an intermediate implementation
  and is retained as development evidence, not the final result.
- `module-observation33-controller.py.txt`, `module-observation33.json`,
  `module-evidence33.json`: read-only collector, fresh module/binary observation,
  before/after source checks and bounded source-bound fact file.
- `discovery33.json`, `static-candidate33-stale/`, `static-candidate33-final/`:
  final evidence-aware inspection, rejected stale binding and explicitly rebound
  blocked proposal. Earlier `discovery33-debug.*` files are development evidence.
- `checkpoint34-replay.py`, `discovery34.json`, `static-candidate34-final/`:
  captured-byte checks and final optimized replay, unchanged inspection bytes,
  blocked export/provenance and digest/count summary. Earlier numbered attempts
  retain controller path/schema/expected-exit diagnostics; they are not final
  conversion evidence.
- `effective-config35/`, `effective-config35-reconciled/`: bounded collectors,
  identical private parsed dumps, before/after source verification, omitted-file
  capture, old/new coverage reports, occurrence map and final 139-file check.
  An earlier final-byte-check attempt confused a physical snapshot identity with
  a remote MIME alias; its diagnostic is retained separately from the successful
  `final-byte-check-final.json` receipt, which uses the original asset receipt.
- `all-active-files35/`, `all-active-files-manifest35.json`,
  `discovery35-unresolved.json`, `discovery35.json`, `module-observation35/`,
  `module-evidence35.json`, `static-candidate35-stale/`, `static-candidate35-final/`:
  larger snapshot, fresh source-bound module facts and blocked/rebound proposal.
- `alias-proof36-target-final/`, `alias-proof36-additional/`,
  `module-observation36-final/`: final isolated identity specs/transcripts,
  source/tool snapshots, component hashes, namespace cleanup and full-invocation
  observation with 146 before/after verified paths. Earlier local/target and
  single-alias module observations are development evidence.
- `alias-replay36/`, `discovery36-v1.json`, `discovery36.json`,
  `module-evidence36.json`, `static-candidate36-stale/`, `static-candidate36-final/`:
  preserved schema-1 fingerprint, final five-alias inspection, location mapping,
  old-binding rejection and blocked rebound proposal. `*-ssl-only.json` and
  early v2 summaries belong to the intermediate single-alias replay.
- `discovery37.json`, `static-candidate37-final/`, `validation37/`: unchanged
  inspection bytes, identical deployment, blocked optimized replay and final
  local validation/code/artifact digests. This checkpoint adds no target query.
- `application-association38/`: bounded socket/process/package observations,
  provisional route 1306/systemd association, public certificate/four GETs,
  unresolved asset/build comparison, collector/reader snapshots and digest
  summary. Final comparison is `asset-match-qualified-reader.json`; failed and
  intermediate attempts are retained separately. See
  [NEXTJS_STAGING.md](NEXTJS_STAGING.md).
- `application-association39/`: earlier-candidate direct/connection-owner/layout
  investigation and source-policy navigation. `candidate379/` contains its
  service/public/asset association, filtered profile, held-connection owner,
  final `runtime-attempt5/` plus matching input snapshots, post-runtime byte/
  process/asset guard, digest manifest and blocked `native-proposal/`.
  Earlier numbered runtime attempts are development evidence; they are not the
  final comparison. See [NEXTJS_READONLY.md](NEXTJS_READONLY.md).
- `checkpoint40/`: 138-config/MIME local byte verification, byte-identical
  inspection, unchanged static/Next.js deployment contracts, blocked optimized
  replays and digest/count summary, plus full local validation logs. It introduces
  no new target query or application request.
- `php-source-associations31.json`, `nextcloud-live-association31.json`,
  `nextcloud-fpm-owner31.json`: source correlation, public status and separately
  completed socket/process ownership check. The initial combined record retains
  its process-metadata PermissionError; only the separate owner check completes
  that part of the evidence.

No production configuration file or serving listener is changed by these
inventory/replay checkpoints. Production HTTP requests comprise five known
public static reads and one public Nextcloud status read in checkpoint 31,
plus four public Next.js page/asset reads in checkpoint 38;
checkpoint 33 adds the read-only module query; checkpoint 35 adds non-serving
parsed-config/module queries and source-byte checks/capture. Accepted
workload budgets and full M0/M2–M6 release gates remain open. Checkpoint 39 adds
bounded read-only page/asset/HEAD/conditional/range/RSC requests through public,
direct and paired local-runtime paths, including separately retained development
attempts. The final run has 50 paired comparisons and 50 direct references.
Its two owned serving/forwarding processes are local and fully removed; no
target fixture listener or production setting changes.

Checkpoint 36 adds only isolated unprivileged non-serving module probes and
read-only module/source/component checks on the target. It creates/removes its
own disposable fixture files; no production config, permissions, listener or
application data is changed, and no production HTTP request is sent.
