# Selected Next.js application: identity and staging gate

Status: checkpoint 42, 27 October 2026. Selected occurrence 379 has matching
filesystem/public assets and a passing read-only Apache/Zubio runtime comparison;
see [NEXTJS_READONLY.md](NEXTJS_READONLY.md). Its source-bound export retains
218 findings and emits no native file. Checkpoint 41's optimized validated-authority repeat
passes the same 50 paired comparisons. Broader application/source/deployment
qualification remains open. No production configuration is changed.

## Earlier candidate, occurrence 1306

Use occurrence **1306** in source fingerprint
`43061c362aba89b83f70e29dfb43bd58176ff0ae0d1609c0d468eb93d78036c7`.
IDs are snapshot-local; retain the source span/include chain privately when
remapping future captures.

The literal root ProxyPass target corresponds to a local TCP listener owned by
a Node process. Its cwd contains installed Next.js **16.4.0** package metadata
and a 21-byte `.next/BUILD_ID`. Process start time, executable and cwd identity
stay stable during observation. A three-process parent chain reaches the active
systemd service's main PID within its control group. The executable is hashed
as data. No Node command, package script, application configuration, environment
or database is executed/read. This associates a source declaration, endpoint,
process and on-disk metadata; it does not establish the running build or assess
framework security.

The public baseline uses the source's numeric address, independently confirmed
on a target interface, and its public Host/SNI. Certificate/hostname verification
remain enabled, with an additional public leaf-certificate pin. Four independent
TLS 1.3/HTTP/1.1 GETs return 200: `/` and three referenced `/_next/static/` assets,
totaling **647,579 response-body bytes**. No credentials, cookies, writes or
redirect following are used. HTML contains static references and a
`self.__next_f` marker. These are observations, not a streaming, navigation,
authentication or framework-version test.

**The three referenced assets are not found** at corresponding paths under the
process cwd in `.next/static/`, `public/_next/static/`,
`.next/standalone/.next/static/` or `out/_next/static/`. All twelve bounded reads
remain unresolved with FileNotFoundError. A non-executing inspection of inline
Flight data establishes no matching build field either; it is not a framework
protocol parser or proof that such a field must exist. Alternative layouts,
stale processes/builds, asset handling and effective proxy selection remain
hypotheses to investigate. Do not infer the cause or qualify a build yet.
Next.js supports a custom build directory through
[distDir](https://nextjs.org/docs/pages/api-reference/config/next-config-js/distDir);
qualification requires the actual deployment contract.

All **146 captured source/component paths** retain expected hashes and resolved
targets before/after the metadata, service and final asset queries. This does
not establish Apache's cached configuration or effective inherited request
policy. Root access is limited to bounded read-only metadata commands; HTTP
requests run without root. No restart, package installation, permission change,
temporary target listener or application-source edit occurs.

## Application acceptance and separate conversion research

The [completion audit](MVP_COMPLETION_AUDIT.md) controls MVP scope. Application
workflow, isolation, load and lifecycle checks below are acceptance/release
qualification. Broader inherited-policy resolution and automatic conversion are
post-MVP research, not an ordered prerequisite for UAT. A reviewed native
configuration or explicit whole-site fallback can be tested without claiming
that unsupported source rules were translated. Keep all source findings and
security requirements visible.

1. The optional Listen label is now qualified. Resolve occurrence 379's inherited
   filesystem applicability and effective proxy policy, then record its precise
   build/source/lifecycle contract. Matching public and
   filesystem assets do not prove Apache's cached configuration or all in-memory
   code. Keep occurrence 1306's unresolved serving-build origin explicit before
   migrating that deployment. Do not restart production to fix inventory.
2. Record actual application workflows/external effects: anonymous routes,
   authentication/sessions, navigation, forms/actions, incremental responses,
   APIs and persistence. Record feature applicability after inspection; the
   installed framework does not establish an available streaming/write route.
3. Prepare an isolated instance of the identified build, with disposable data
   and controlled external services. Read the application's repository rules
   before builds/source changes. Record build/executable hashes, UID,
   start/stop commands, endpoints, cleanup and corpus. Production accounts and
   data are not fixtures.
4. Qualify access/authentication, routing, redirects, forwarding, limits and
   destination/name ownership for the reviewed native or fallback staging policy.
   Separately, optional conversion research must generate through the importer
   and retain unsupported findings. Handcrafted runtime fixtures cannot qualify
   source conversion. Do not remove rules or bypass access controls for a pass.
5. Compare isolated Apache and Zubio using the same application build/data and
   public authority, both client HTTP versions and the applicable corpus below.
   Use its real backend transport; claim Unix support for this app only after
   verifying it. Generic TCP/Unix and CoreX tests remain separate evidence.
6. Apply recorded M0 workload/resource/recovery budgets under staging load.
   Record differences, resource cleanup, restart and drain behavior. Prepare
   rollback and an observation window before actual deployment changes. Do not
   invent performance-superiority thresholds.

## Required corpus and evidence

For selected occurrence 379, the page/asset/validator/range/HEAD and bounded RSC
representation comparison has the evidence and limits in
[NEXTJS_READONLY.md](NEXTJS_READONLY.md). Its remaining acceptance gates are
reviewed effective access/trust policy and an isolated workflow/incremental/
navigation/lifecycle corpus. The table describes this current selection;
the earlier occurrence 1306 evidence above remains separate. Converted
configuration qualifies conversion only; actual application acceptance can use
reviewed native configuration or explicit whole-site fallback.

Retain each linked result's executable identity. The later
[B3 H2 cancellation fix](MVP_UAT_H2_CANCELLATION.md) has a separate actual-RSC
cohort; earlier passes do not automatically qualify the changed candidate.

| Area | Concrete pass condition | Current evidence |
|---|---|---|
| Page/assets | Same intended build; status, body semantics, asset hashes, content types and cache/validator behavior agree. | Three filesystem/public asset matches; 50 paired read-only comparisons pass. The origin's unsatisfiable-range 500 is preserved, not claimed as a successful 416. |
| URLs/navigation | Deep links, query/encoding, redirects and actual client navigation preserve authority and behavior. | RSC canonicalization/bytes compare separately; [18 actual-build desktop browser checks](MVP_UAT_NEXTJS_BROWSER.md) pass through direct/native H1 paths. A separate [HTTPS/H2 run](MVP_UAT_NEXTJS_HTTPS.md) passes the same nine native and nine direct H1 checks for search input, Unicode/empty/short results, navigation/back/deep links, with normal isolated CA trust. Third-party effects, wider workflows and final site/certificate policy remain open. |
| Authentication | Disposable account login/logout, cookie attributes, authenticated navigation and revoked-session denial agree. | [Expanded source/build inspection](MVP_UAT_NEXTJS_APPLICABILITY.md) confirms provider membership/user/subscription integration. Controlled provider accounts/session workflows remain unaccepted; authentication is not globally inapplicable. |
| Forms/actions/API | Actual requests preserve bodies, CSRF/session decisions, redirects, errors and disposable state changes. | [Analytics POST API](MVP_UAT_NEXTJS_ANALYTICS.md) passes 18 H1/H2 cases using an owned provider, exact form/encoding assertions and application fallback/timeout behavior. The browser corpus verifies ten complete search response objects after trusted input. [The pinned build has no registered Server Actions](MVP_UAT_NEXTJS_APPLICABILITY.md), but provider newsletter/forms and membership workflows are present and remain unaccepted. |
| Incremental responses | A controlled app route produces multiple observable chunks before completion through both proxies; slow-reader backpressure, deadlines and cancellation release resources. | [Actual RSC bytes under a controlled wire pause](MVP_UAT_H2_CANCELLATION.md) pass prefix-before-completion, cancellation and recovery on the fixed build over H1/H2 and TCP/Unix. The test found/fixed B3. Natural app Suspense timing and slow-reader workload qualification remain open. |
| Upgrades | If used by this app, WebSocket handshake/subprotocol, bidirectional bytes, closure and cancellation agree. | No direct constructor or owned endpoint identified in the expanded source/build inspection; indirect external SDK behavior remains unqualified. Generic TCP/Unix tests exist. Enable only for a concrete reviewed application endpoint. |
| Identity/routing | Spoofed forwarding headers cannot alter client/protocol/authority decisions; source access restrictions and host/address isolation remain enforced. | Four exact runtime routes and other-path denials checked; actual source/trust qualification remains open. |
| Lifecycle/resources | Count keep-alive/reuse; dead/slow/restarted backend, queued cancellation, reload/drain and pressure meet recorded budgets without leaks. | [18 disposable actual-build stop/rebind cycles](MVP_UAT_NEXTJS_LIFECYCLE.md) and [two minutes of paced mixed H1/H2 traffic](MVP_UAT_MIXED_LOAD.md) pass with accounting/cleanup and native descriptor/RSS return. Backend RSS growth, production demand, accepted budgets and final service lifecycle remain open; this is not saturation or sustained-capacity acceptance. |

The later [isolated actual-build fixture](MVP_UAT_NEXTJS_ISOLATED.md) captures
selected source/manifests and runs the same application's copied build with
network isolation and read-only inputs. Four direct-origin and ten Zubio H1/H2
observations pass for page/asset bytes, search error/empty-result responses and
unlisted-path denials, with pool reuse and cleanup. It supplies a disposable
backend for the remaining corpus; it does not close browser navigation,
authentication/integration applicability, incremental delivery or load gates.
Analytics calls are present, so network isolation and controlled integration
fixtures are required before expanding browser interactions. Source and build
captures do not refresh the older Apache source/module binding.

[The subsequent search/article protocol corpus](MVP_UAT_NEXTJS_SEARCH.md) adds
complete result objects and query handling, search/article deep links,
HTML/HEAD/RSC and denial checks: 12 direct and 26 H1/H2 observations pass.
Same-request upstream observations verify all 24 admitted response bodies
without normalization; separate RSC semantics permit only two observed variable
values. Initial failed comparison/control evidence remains. Actual browser
interactions, incremental delivery, integrations and lifecycle/load remain open.

Retain manifests, semantic assertions, first/chunk/completion timings, backend
counters, resource samples, tool/build identities and cleanup receipts. Record
a justified not-applicable decision or keep a gate open; inconvenient routes
cannot simply be omitted.

## Reader and private evidence

`scripts/node_application_inventory.py` reads data; it does not run remote
commands or load application code. Opens anchor to the live cwd descriptor.
Absolute/above-root symlink traversal is rejected; internal relative package
links are supported. Symlink count, total component work and bytes are bounded;
files must be regular/stable and descriptors are closed. This is not a sandbox
against concurrent privileged filesystem reparenting or proof of in-memory
code identity. Output includes hashes/bounded package identity/framework fields;
scripts, arbitrary dependencies and environment fields are omitted. Keep all
output private.

The five reader tests remain part of the current **41 Python tests**, with
ResourceWarning treated as an error. They cover internal/escaping/absolute/
cyclic links, FIFOs, size/work/byte bounds, sensitive-field omission and stale
process identity. The reader's introduction in checkpoint 38 changed no Rust/
runtime/dependency code; checkpoint 40 changes only migration code and fixtures.
Checkpoint 41 adds native authority selection and qualifies narrow Apache Host/
worker defaults, with 200 Rust tests and the repeated live comparison. Filesystem
applicability, reverse URL mapping and wider workflow qualification remain open.
Checkpoint 42 records 27 narrowly qualified directory-context occurrences as
inactive only for this root proxy. Server-level MIME/index/representation policy
remains gated; real owned Apache fixtures prove why it cannot be skipped. The
203-test Rust validation includes eleven external-runtime fixtures. No new
selected-application runtime experiment or production change is introduced.

Ignored `private/fidelity-inventory/application-association38/` retains
navigation hypotheses, sockets/processes, filtered packages, service/parent
chain, public certificate/HTTP bodies, asset comparisons, collector/reader
snapshots and digest summary. Directories are 0700; files 0600. Failed initial
and intermediate asset attempts remain separate from the final
`asset-match-qualified-reader.json` receipt; its unresolved result is deliberate.

Final reader SHA-256:
`0fda2ca441681187c7d3738fb0cbc00197e1de9f8c805f49c77f5fe50b2f45f4`.
Earlier occurrence 1306 public baseline receipt SHA-256:
`fdfdb8ac83443a9fabcd0b1c638bfe85a46e0df5c78162c4a26e8808226cafd9`.
Earlier occurrence 1306 asset comparison receipt SHA-256:
`5e993fbd84025449c8b381e73a8c37eebc09db73a9d3cc2b85eec87e8693f695`.
Those initial checkpoint-38 package/service reads use the separately preserved earlier reader;
the final asset query uses the tested bounded reader and rechecks identical
selected package/build/process metadata. Each receipt retains exact identities.
