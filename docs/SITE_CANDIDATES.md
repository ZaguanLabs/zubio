# Target site candidates and unresolved migration policy

Status: read-only evidence, 27 October 2026. No site is approved for cutover.
Names, addresses, filesystem paths, certificates, source values and detailed
reports remain in ignored private storage. Scope IDs below identify **occurrences
in this snapshot**, not permanent site identifiers or unique domains.

## Evidence binding

A fresh target read confirms all **137 configuration files/165,669 bytes** still
match the protected capture, including all resolved alias targets. The current
inspector traverses 136 files/2,324 rules/123 VirtualHost occurrences with no
syntax diagnostics. One captured file remains outside traversal. The current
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

The private navigation index groups directives by actual parent occurrence IDs.
Its argument extraction is heuristic and explicitly marked for navigation only;
conversion decisions below come from the existing compiler. No conditional,
module, variable, directory policy or runtime handler is evaluated by that index.

## Selected work items

| Work item | Observed evidence | Next required result |
|---|---|---|
| Static, scope 1198 | Four flat regular files: HTML, CSS, JavaScript, SVG; 45,065 bytes total; no links, hidden entries or truncated metadata walk. Five checked TLS GETs match the captured source bytes. | Resolve wildcard aliases, address/listener/name ownership, inherited conditional policy, MIME activation and effective directory/options/access-file behavior; then generate and qualify the native candidate. |
| Nextcloud fallback, scope 1745 | Literal DocumentRoot matches the identified 34.0.2 tree. Checked TLS GET `/status.php` reports installed 34.0.2, maintenance false and no database upgrade needed. The literal source Unix FastCGI handler matches one captured pool; its listener belongs to the current PHP-FPM 8.3.36 master. | Review effective routing/handler and enabled-app/configuration policy; draft the actual private Apache fallback listener/trust/limits/rollback changes, then qualify staging. Existing controlled 268-case evidence remains applicable only to its disposable instance. |
| Other PHP | Index/handler declarations exist in several scopes. Unrecognized handler names and inherited rules are not treated as FPM evidence. | Identify the selected custom application, its approved entry points, database/external effects, effective handler and representative disposable test data before executing any production script in a fixture. |
| Selected Node/Next.js application | Proxy declarations alone do not establish the framework/build or a suitable app corpus. | Associate a real selected application with its source/build, endpoint and lifecycle, then run its applicable staging suite. CoreX qualification does not substitute for this selection. |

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
- `php-source-associations31.json`, `nextcloud-live-association31.json`,
  `nextcloud-fpm-owner31.json`: source correlation, public status and separately
  completed socket/process ownership check. The initial combined record retains
  its process-metadata PermissionError; only the separate owner check completes
  that part of the evidence.

No target files were written or temporary serving listeners started in these
inventory/replay checkpoints. The only production HTTP requests were five known
public static reads and one public Nextcloud status read in checkpoint 31;
checkpoint 33 adds only the read-only configuration/module query. Accepted
workload budgets and full M0/M2–M6 release gates remain open.
