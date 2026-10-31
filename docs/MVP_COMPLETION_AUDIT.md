# MVP completion audit

Date: 27 October 2026. **B1/B2 and the reproduced aborted-upload defect are fixed.
Later UAT reproduced H2 cancellation defect B3, now fixed and regression-tested.
The fixed MVP is feature-complete for UAT; candidate qualification and production
acceptance remain open. Older `c77e42a` artifacts contain B3.**

## Current decision

**31 October priority correction:** the implementation is feature-complete, with
no unresolved source MVP blocker. Functional owner acceptance comes next,
controlled test deployment and rollback follow, and performance/capacity work
comes last before widening traffic. Previous requests for load/latency targets
are withdrawn as prerequisites for functional UAT and a controlled test deployment;
no owner acceptance of those proposed numbers is implied. Finite resource limits,
security invariants, existing tests and public deployment safeguards remain.

| Remaining work | Decision |
|---|---|
| **1. MVP blockers** | **B4 acceptance failure is under verification.** Owner login fails through the private fallback but succeeds through direct Apache in the same Brave profile. A synthetic test reproduces split HTTP/2 cookies forwarded incorrectly into HTTP/1. Current source fixes it and passes default validation; live confirmation is pending. The earlier `72d2562` executable/package contains B4. B1/B2, aborted-upload integrity and B3 remain closed. |
| **2. Acceptance and release qualification** | First finish actual owner workflows using the existing private profiles. Then qualify controlled deployment, TLS/permissions, security review, monitoring and rollback. Performance/capacity measurement and tuning come last before widening traffic. Candidate application checks, reproducibility and CI have the bounded evidence below. These are not missing server features. |
| **3. Post-MVP improvements** | Broader Apache/nginx conversion and compatibility, including complete fidelity conversion, proxy representation emulation and reverse rewriting; additional features and generalizations. |

The minimum UAT handoff already exists: a validated executable, the
[workload template](../config/zubio-uat.example.toml), and the
[acceptance checklist](MVP_UAT.md). Replace placeholder deployment values with
reviewed staging values and run full preflight before workload testing. No
importer expansion is needed. A documented unsupported rule remains blocking;
use reviewed native policy or explicit whole-site Apache fallback rather than
claiming that rule was converted.

The original documentation-only recheck verified all 136 files in the pinned
UAT source archive against that checkout, the candidate executable hash and the
retained passing validation record. It did not rerun or establish completion of
actual application acceptance. B3's later source change and validation are
recorded separately below. The ordinary UAT executable and the separately
reproduced executable have different build recipes and identities; prior test
results retain their recorded artifact identity.

## Acceptance and deployment follow-up

**The feature-complete UAT handoff is delivered. No additional feature or
importer compatibility implementation is currently justified.** Use the
[fixed package](MVP_FIXED_CANDIDATE_PACKAGE.md) and
[explicit executable instructions](MVP_UAT.md#candidate-and-preparation).
The minimum work to finish functional acceptance is the
[essential workflow checklist](MVP_UAT.md#essential-functional-acceptance).
No new implementation or performance study is required for that handoff.
The full M6 deployment milestone remains open; the follow-up below spans separate
stages and is not a list of prerequisites for starting UAT:

| Gate | Minimum next action and required proof |
|---|---|
| Actual sites and workflows | The owner has selected five real static HTML/Astro/Next.js/Nextcloud/PHP targets. The [first static canary](MVP_FIRST_PRIVATE_CANARY.md), [actual Astro canary](MVP_ASTRO_PRIVATE_CANARY.md) and [actual Next.js canary](MVP_NEXTJS_PRIVATE_CANARY.md) are active privately through Apache, with passing bounded origin/browser checks. Astro's unrepresented native policy stays with Apache; do not add compatibility rules to make it a source-MVP prerequisite. Next.js encoded-separator compatibility and the supplemental full-component replay remain explicitly unqualified. The [native PHP canary](MVP_PHP_PRIVATE_CANARY.md) also passes anonymous login/session/assets/browser and private stop/start checks over the existing FPM Unix socket without changing its ACL or restarting FPM. The [deployed Nextcloud canary](MVP_NEXTCLOUD_PRIVATE_CANARY.md) passes anonymous/login/assets/DAV-denial checks and private backend removal/restoration; its app inventory and storage metadata are observed. All five selected private profiles are available. Owner acceptance, public trust/policy and representative authenticated/sync workflows/account fixtures remain open. The [fixed live CoreX cohort](MVP_FIXED_COREX_LIVE.md) now corroborates observed public member routing and passes selected-member native TCP and separate third-instance Unix inference. Keep those instance scopes separate. Validate remaining representative workflows/storage/clients. Complete automatic fidelity conversion remains unnecessary. |
| Recorded findings and validation reliability | Preserve and disposition the initial unclassified live Unix/H2 assertion, upstream/application observations and policy drift. CI run 1078 also records `EADDRINUSE` while a test fixture reserves its stopped TCP endpoint, before refusal/restart assertions; the port owner was not captured. A later CI run 1086 passes, but no fixture fix or original-failure explanation is claimed. Obtain focused diagnostics without removing assertions or relabeling failures. |
| Final service and certificate access | The first actual private unit now passes a [test-leaf rotation and exact certificate/configuration inverse](MVP_PRIVATE_CANARY_TLS.md), including expected idle-connection retirement and same-process operation. The [Nextcloud private backend inverse](MVP_NEXTCLOUD_PRIVATE_CANARY.md) now also removes/restores both new listeners with guarded Apache reloads. The [dedicated-account qualification](MVP_SERVICE_IDENTITY.md) now passes for the first private fallback unit: locked principal, selected key/config access, kernel limits, identity inverse, same-process test-leaf rotation/rejection/restoration and sampled restart interruption. Production use across the selected profiles, upstream/real-key permissions, public/privileged listeners, accepted resource allocation and real renewal ownership/alerting remain open. Qualify those settings and the intended binary/listener/complete backend inverse; private test identity and controlled restoration do not prove public deployment readiness. |
| Independent review and authorized rollout | Assign independent review and deployed dependency monitoring; obtain an attributable decision for the pinned source/artifact and concrete profiles. Then authorize the prepared public changes, switch one site at a time, exercise the inverse and complete representative observation windows. The implementation plan keeps public release pending when review is unavailable. |
| Later performance/capacity qualification | After functional acceptance and controlled test deployment, establish representative rates/concurrency, upload/stream sizes and measured latency/resource targets before widening traffic. Reuse existing comparisons; repeat only for changed inputs or a specific concern. Finite security/resource caps and recovery/rollback requirements remain part of deployment preparation. No benchmark-target answer is required for functional UAT. |

## Retained qualification evidence

The following records retain their dates, scopes and unresolved findings. Their
references to pending performance decisions do not override the current order.

The initial audit rechecked candidate `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`
against the original functional requirements and retained validation evidence.
The later [B3 fix and actual-build repeat](MVP_UAT_H2_CANCELLATION.md) supersede
that executable for release acceptance. Frozen packages/results retain their
historical identities; they do not automatically qualify the changed candidate.
[The fixed candidate](MVP_FIXED_CANDIDATE.md) now has matching clean offline
builds of commit `72d2562`, successful CI run 1076 and a separate actual-build
RSC cancellation repeat on the reproduced executable. Its broader workload
and deployment gates remain open. The
[updated UAT/review handoff](MVP_FIXED_SECURITY_REVIEW.md) now preserves the
fixed source, artifact and unchanged dependency/notice inputs for qualification.
The same reproduced fixed executable now also passes a
[268-case disposable Nextcloud/PHP repeat](MVP_FIXED_NEXTCLOUD.md); the deployed
application's trust, enabled apps/storage and sync-client acceptance remain open.
Its [isolated operations repeat](MVP_FIXED_OPERATIONS.md) also passes existing
lifecycle, backend/FPM/Apache recovery and private storage-exhaustion checks.
Final service identity, renewal and public cutover/inverse remain category 2;
this does not add a feature prerequisite or establish source-version downgrade.

Later fixed-binary supplements now cover the existing static, Next.js browser,
CoreX streaming/restart, framing and protocol-pressure corpora. Its
[controlled three-way comparison](MVP_FIXED_COREX_BENCHMARK.md) also passes
54 trials/42,205 measured requests/216 warmups with zero response failures.
The [candidate record](MVP_FIXED_CANDIDATE.md) indexes their exact artifacts,
assertions and limits. None supplies production capacity or review approval. A
[later live CoreX cohort](MVP_FIXED_COREX_LIVE.md) adds three real-model passes
and observed public API member association; the earlier unclassified failure
remains open.

The [conditional first public-site packet](MVP_FIRST_PUBLIC_SITE.md) now records
actual listener/firewall/certificate/renewal ownership and unapplied service,
configuration, route and hook proposals. Its account-state, renewal, capacity,
review and public activation gates remain category 2; it establishes no new
source blocker and grants no public-change approval.
Its [disposable Certbot integration](MVP_CERTBOT_RENEWAL_REHEARSAL.md) now passes
actual installed successor storage/group-mode preservation, live-link replacement,
adapted hook rejection/recovery/inverse and verified served leaves. Production
paths/renewal and an attributable hook-failure watcher remain category 2.

The [29 October host revalidation](MVP_HOST_REVALIDATION.md) finds a changed
Apache executable/include set and a new four-member production Next.js profile.
The existing private Next.js backend remains single-member and is unqualified
for that changed complete profile. A twelve-request static repeat passes; this
adds no source feature blocker or requirement for native balancing/conversion.
The later [balanced private backend update](MVP_NEXTJS_BALANCED_PRIVATE_CANARY.md)
retains that four-member source policy through Apache and passes current sampled
content association, H1/H2 checks, observed worker distribution and exact inverse.
Current broader browser/workflows and accepted load/release gates remain category 2.
The [current browser repeat](MVP_NEXTJS_CURRENT_BROWSER.md) now passes three trust
controls, four public navigations and observed asset/source checks on that profile,
with a corrected direct-origin comparison and the first failed capture preserved.
Authenticated/integration acceptance and load/release decisions remain open.
The [29 October advisory/CI refresh](MVP_ADVISORY_REFRESH.md) adds a fresh pinned
zero-finding advisory scan and verified current CI 1115 logs for unchanged runtime
inputs. It adds no source blocker or approval and does not resolve earlier failed
fixture attribution. Workload, independent-review and public release gates remain.

The current source check verifies all 93 archived files outside `docs/` against
commit `72d2562`, including the pinned root README. The working repository's
later README update is documentation with a separate identity; the source
inventory and sealed package are unchanged. Runtime/test/configuration/
dependency inputs still match the fixed source. These checks establish handoff
identity, not completion of the gates above.

## Basis and evidence

Audit against the original [functional specification](ZUBIO_PROJECT_SPEC.md),
especially sections 3–5 and its explicit non-goals. The earliest committed
specification (`c6aa193250b1ac9b422587e2c5491ef8ea9bd099`) already requires
configurable access logs and appropriate per-site limits. Later importer
research does not add MVP prerequisites.

The initial audit baseline was checkpoint 42,
`fd0bd8420d7c466e8234db2955f09fbd47a62584`. Its optimized executable SHA-256 is
`3033eb0eaff17d86f6e40c4b8a526a69d5aac301c37551c0999512175a0f4348`.
Inspect the implementation, actual assertions and retained validation logs:
**203 Rust tests, eleven enabled external-runtime fixtures, zero ignored,
41 Python tests**, unsafe-code negative controls, Clippy, release build and
dependency checks passed. These are baseline results, not results for the
current candidate. The proxy MIME/charset prototype is frozen in a separate
research worktree, not fully validated and excluded from main and UAT scope.
No implementation code or tests were changed during the initial audit or this
documentation recheck; the separately recorded B1/B2 milestones closed its gaps.

Read-only schema probes against that exact executable accept the ordinary proxy
configuration and reject native logging controls and site body-limit overrides
with `E_TOML`. The private audit receipt also checks baseline source hashes and
the validation record. Evidence is retained under ignored
`private/mvp-completion-audit/`; no production query or change was needed.

## Implemented functional requirements

| Original requirement | Implementation and evidence | Remaining classification |
|---|---|---|
| HTTP, virtual hosts, routing (§3.1) | HTTP/1.1, TLS HTTP/2, IPv4/IPv6, explicit unknown-host/SNI behavior, exact/prefix precedence, methods, redirects, keep-alive, admission, reload and drain. [Runtime tests](../tests/runtime.rs) exercise framing, authority, listeners, reload, slow clients and resource failures. | Deployment/load qualification: category 2. |
| Static files (§3.2) | Confined regular-file serving, indexes, configurable MIME/UTF-8/cache policy, streaming, GET/HEAD, validators, single ranges and protected-path/symlink defenses. Tests assert response bytes/metadata, ranges, races and slow-reader budgets. | Real-site acceptance: category 2. Listings and dynamic compression remain deliberately disabled, not missing mandatory features. |
| Reverse proxy and CoreX (§3.3) | One fixed-target proxy over TCP/Unix, isolated bounded pools, persistence, duplex uploads/responses, SSE, H1 WebSockets, cookies, forwarding/header policy, failures, cancellation and no replay. [Proxy tests](../tests/proxy.rs) observe early stream delivery, connection counts and restart behavior. [CoreX evidence](COREX_QUALIFICATION.md) includes live TCP/Unix persistence and model SSE. | Wider application and lifecycle/load acceptance: category 2. |
| PHP-FPM (§3.4) | TCP/Unix FastCGI, approved scripts, explicit PATH_INFO/authorization, CGI metadata, duplex I/O, bounded anonymous spooling, stderr/framing/terminal validation. [FPM tests](../tests/fpm.rs) include real FPM forms, sessions, uploads and failures. | Identify/test the actual custom PHP application: category 2. |
| TLS (§3.5) | Rustls, TLS 1.2/1.3, SNI/ALPN, certificate/key checks, atomic replacement/reload and expiry diagnostics. Runtime/configuration/doctor tests cover these boundaries. | Target certificate access and renewal rehearsal: category 2. Native ACME: category 3. |
| Configuration, CLI, operations (§3.6) | Strict TOML/preflight; check/run/reload/status/doctor/migrate/verify; private control; structured bounded redacted events; non-root [systemd unit](../deploy/systemd/zubio.service) and operating/rollback guides. Access-log control now closes B1. | Actual service qualification: category 2. |
| Security and limits (§3.7) | Owned unsafe forbidden; reviewed pinned dependencies; strict framing; bounded global/per-peer/per-pool resources; confined files; no request-derived shell execution; protected keys/control; adversarial and bounded arbitrary-input tests. Site upload caps close B2; cancellation cannot signal successful unknown-length upload completion. | Further security/fuzz/stress review and final artifact checks: category 2. |
| Discovery/conversion (§§4.1–4.3) | Both syntaxes, bounded includes/contexts, source locations, deterministic documented subset, private create-new output and explicit findings. [Migration tests](../tests/migration.rs) and independent real Apache/nginx fixtures verify supported behavior and rejection of unknown security semantics. | Broader syntax/module/compatibility coverage: category 3. No complete fidelity conversion requirement. |
| Verification and Apache fallback (§4.4, §5) | Manifest comparisons, explicit disposable mutations, TLS/Host controls, no implicit retry or error fallthrough, explicit whole-site Apache fallback. [Verifier tests](../tests/verify.rs) reject matching-but-wrong results. Controlled Nextcloud evidence covers 268 H1/H2 cases. | Deployed Nextcloud trust, real clients/uploads and rollback: category 2. Native Nextcloud: category 3. |
| Performance and real deployment (§§8–9, §12) | Bounded async runtime, counters and controlled three-way CoreX comparisons exist. Native configuration does not depend on automatic source conversion. | Expected-load budgets, final measurements, operational rehearsals and progressive cutover: category 2. |

“Implemented” means the capability has source and behavioral evidence, not that
every deployment, application or adversarial condition has been qualified.

## 1. MVP blockers

**B1 — Configurable access logging: implemented.** The original §3.6 requires it.
At audit time native configuration had no logging policy and request events were
always emitted. B1 adds strict `[logging] access = true|false`, defaulting to
true, without changing JSON stderr, the bounded queue or diagnostic logging.

Minimum closure: explicit validated access-log enable/disable control, with
documented defaults and reload behavior. Keep the bounded JSON/journal path and
diagnostic logging. Verify the toggle, redaction and unchanged request behavior.
No custom log language, extra sinks or observability framework is required.

Closure evidence: configuration typing/default tests and an owned runtime test
verify enable/disable/re-enable, diagnostic events while disabled, unaffected
counters, redaction and rejection of invalid CLI/direct control reloads without
changing the working policy. Admitted requests retain their generation's policy;
pre-admission rejections use the current policy. See
[CONFIGURATION.md](CONFIGURATION.md) and the progress ledger for validation.

**B2 — Independent per-site upload caps: implemented.** The original §7 calls for
appropriate per-site limits, explicitly distinguishing Nextcloud uploads from an
unsuitable shared body limit. At audit time `Site` had no body-limit setting and
raising the global cap for one application raised it for every site. Native
`limits = { body_bytes = N }` now optionally caps an individual site below or at
the global ceiling; omission retains the default.

Minimum closure: an optional site request-body cap inheriting the global default
and bounded by the global ceiling. Enforce it for declared and streamed lengths,
before 100-continue where possible, including proxy and FPM/spool paths. Test two
sites with different caps on both frontend protocols and applicable transports;
rejections must retain cleanup, framing and no-replay guarantees. A general
per-site override for every runtime limit is not required.

Closure evidence: H1/H2 tests exercise streaming and nonstreaming handlers,
TCP/Unix proxies and FPM, known/unknown lengths, pre-continue rejection, per-site
spool reservations, cleanup and cap changes while an old request remains active.
Both sites' behavior and backend request counts are asserted; existing tests
remain intact. Global ceilings and aggregate quotas remain mandatory.

Full validation exposed a real cancellation defect: dropping an unknown-length
upload producer could be mistaken for a valid terminal frame, occasionally
delivering an empty/truncated request successfully upstream. A deterministic
regression failed before the fix. Producers now explicitly confirm validated
body/trailer completion; premature closure becomes an error. Both the regression
and the original strict backend-count test pass. This was an original-feature
integrity fix, not compatibility expansion.

The combined clean candidate passes **212 Rust tests**, all eleven external-
runtime fixtures enabled and zero ignored, and **41 Python tests**, plus unsafe
negative controls, strict Clippy, optimized build, formatting and dependency
checks. The new multi-workload UAT template passes schema validation; its actual
staging resources still require full preflight. See [MVP_UAT.md](MVP_UAT.md).

**B3 — H2 cancellation during a stalled upstream response: fixed.** Actual-build
UAT reproduces retention after a client `CANCEL`. A failing repository regression
localizes missing reset polling before headers and while waiting for body data.
The runtime now cancels those waits through the dependency's safe APIs. The
regression passes TCP/Unix, before/after headers, bounded cleanup and same-H2-
connection recovery with exact no-replay counts. The fixed ordinary build passes
213 Rust/41 Python tests and twelve actual Next.js delivery/cancellation/recovery
cases. [Exact evidence and limits](MVP_UAT_H2_CANCELLATION.md) include both retained
original failures. This is required cancellation behavior, not a new feature.

No functional blocker remains unresolved by these closure checks.
That is not a guarantee that UAT will find none. A newly reproduced
failure of an original required feature becomes a blocker with its failing case.
The observed Next.js invalid-range 500 originates upstream and is preserved by
both frontends; it is not evidence of a missing Zubio range implementation.

## 2. Acceptance and release qualification

The later [live H2 CoreX checks](MVP_UAT_COREX_HTTP2.md) add TCP/Unix success
witnesses but retain an initial failed/unclassified Unix probe. Its cause remains
a category-2 finding; a passing follow-up and three additional bounded Unix
probes do not clear it. Those three probes pass unchanged assertions without
reproducing the failure. No reproducible
Zubio defect has been localized from that probe, and no server change is made.

- The clean B1/B2 candidate, workload template and [UAT checklist](MVP_UAT.md)
  are delivered separately from the frozen MIME prototype. Retain exact
  source/binary/configuration identities and limitations for each UAT run.
- Replace the template's illustrative values with reviewed staging profiles for
  static serving, Next.js/CoreX, PHP-FPM and whole-site Nextcloud fallback.
  Use controlled/disposable data for
  mutations. Handwritten native configuration is valid; it does not declare an
  unsupported source rule translated or authorize dropping security policy.
- Finish remaining application acceptance: Next.js integrations/incremental
  delivery and applicable forms/auth/cookies/APIs; custom PHP entry points/uploads;
  CoreX socket permissions/restart/streaming; deployed Nextcloud trust, DAV,
  uploads, discovery and sync clients. Existing fixtures are evidence, not a
  substitute for these tests.
  [Static content UAT](MVP_UAT_STATIC.md) now passes 44 checks with the four actual
  assets under a handwritten allowlist. This qualifies bytes/MIME and native
  behavior, not the complete site's names, inherited policy or deployment.
  Twelve known Apache config paths changed; older source/module bindings are
  retained historically and are not presented as current live-host approval.
- Candidate-specific repeats now pass 50 paired Next.js read-only comparisons
  and all 268 disposable Nextcloud H1/H2 cases using the reproduced `c77e42a`
  executable. [MVP_UAT.md](MVP_UAT.md) records exact identities and limits. The
  upstream Next.js range expectation remains failed; actual wider workflows
  and deployment acceptance remain open. Neither result qualifies conversion.
  [The deployed Nextcloud trust-file observation](MVP_UAT_NEXTCLOUD_TRUST.md)
  adds stable source/configuration fingerprints and nine value-free summaries.
  It does not establish request-time environment/merged policy, enabled apps
  or actual fallback acceptance, and changes no production configuration.
  The selected actual Next.js build now also runs in a network-isolated
  disposable fixture: [four direct and ten H1/H2 observations](MVP_UAT_NEXTJS_ISOLATED.md)
  pass for page/asset and bounded search API behavior, with stable source/build
  inputs and cleanup. This prepares wider workflows without production writes;
  it does not close browser, integration, incremental-delivery or load gates.
  A later [search/article protocol corpus](MVP_UAT_NEXTJS_SEARCH.md) passes
  12 direct and 26 H1/H2 observations, including complete positive/encoded
  search results and article HTML/HEAD/RSC. Same-request upstream hashes prove
  body preservation despite two observed variable cross-request RSC values;
  failed initial comparison/control records remain. Browser/timing gates stay
  open; no server implementation change is justified by these observations.
  [Actual-build backend lifecycle](MVP_UAT_NEXTJS_LIFECYCLE.md) also passes
  18 disposable stop/rebind cycles and 820 expected frontend responses, with
  descriptor return, exact recovery bodies and retained RSS investigation.
  This is bounded recovery evidence, not final service/capacity acceptance.
  [The controlled analytics API corpus](MVP_UAT_NEXTJS_ANALYTICS.md) passes
  18 H1/H2 POST cases with an owned provider/token and complete form assertions,
  including provider failures and timeout fallback. Managed browser discovery
  finds no connected browser. A later [owned headless browser corpus](MVP_UAT_NEXTJS_BROWSER.md)
  passes 18 direct/native H1 UI observations and ten complete search API bodies,
  including trusted input, hydration-dependent results, navigation/back and deep
  links. Prior client/profile failures, upstream manifest 404s and fixture
  unselected-path Fetch denials remain explicit. A separate
  [HTTPS/H2 browser run](MVP_UAT_NEXTJS_HTTPS.md) passes the same nine native UI
  checks and nine direct H1 controls, with ten exact API bodies. All 88 observed
  native responses use verified TLS 1.3/H2; four isolated certificate controls
  include expected untrusted-CA/wrong-name rejection. This qualifies the selected
  desktop corpus, not third-party integrations, final site policy/certificates
  or public deployment.
  [Expanded workflow applicability](MVP_UAT_NEXTJS_APPLICABILITY.md) now confirms
  no registered Server Actions for the pinned build and identifies provider
  membership, newsletter and comments outside the earlier source-directory
  selection. Those workflows remain applicable/unaccepted; this inspection is
  not a runtime pass or proof of server-side authorization. Two expanded source
  observations and the original source/manifest/index guard match.
  [Two-minute actual-build mixed traffic](MVP_UAT_MIXED_LOAD.md) also passes
  1,200 scheduled H1/H2 observations with measured latency/CPU/resources and
  no missed slots. Native RSS/FDs return to baseline; separate backend RSS
  growth remains a workload-capacity question. Proposed UAT budgets await owner
  acceptance and do not qualify production load or saturation.
- The same reproduced artifact now passes two selected-model SSE checks through
  the actual CoreX TCP/Unix instance, with persistent health, stable endpoint/
  process identity and completed temporary-fixture cleanup. This closes the
  candidate-specific bounded live-stream repeat, not load/service acceptance.
  [Controlled actual-CoreX streaming/restart](MVP_UAT_COREX_STREAM_RESTART.md)
  now also passes 88 complete paired H1/H2 streams over TCP/Unix, two direct
  controls, two correctly incomplete crash streams, four expected down probes
  and same-endpoint recovery. A separate raw H2 diagnostic confirms reset
  code 2 without END_STREAM. This closes that bounded fixture cohort, not
  final service access, representative demand or the initial live Unix finding.
  The repaired existing CI workflow also passes both jobs in run 1045, with
  201 Rust tests/41 Python tests and eleven existing external fixtures ignored.
  The separate fully enabled local record remains 212 Rust tests. CI environment
  repair changes no server feature, test assertion or security invariant.
- Agree workload/resource budgets, then measure mixed traffic, slow clients,
  HTTP/2 pressure, memory/FD/spool ceilings and recovery on the final candidate.
  Controlled CoreX benchmark results do not establish production capacity.
  The reproduced MVP executable now has its own
  [controlled three-way cohort](MVP_UAT_COREX_BENCHMARK.md): 54 one-client trials,
  42,898 measured requests, verified bodies/reuse and zero response failures.
  Actual offered load, accepted limits and broader stress remain unqualified.
  [Eleven bounded protocol/slow-client cases](MVP_UAT_PRESSURE.md) also pass on
  the reproduced artifact under the restricted service, with 244 checked H1/H2
  ordinary responses and released resources. This is fixed-envelope evidence;
  actual mixed workloads, sustained application streaming/restart and accepted
  production limits still require qualification.
  [A seeded H1 framing campaign](MVP_UAT_HTTP1_FRAMING.md) additionally passes
  1,152 exact rejection/connection-close/no-backend-admission checks over
  TCP/Unix profiles and 44 positive proxy responses. This is finite header/
  pipeline evidence, not coverage-guided fuzzing or independent security review.
  [A bounded actual-log observation](MVP_UAT_DEMAND_OBSERVATION.md) also supplies
  a private partial Nextcloud traffic summary and budget-discussion draft.
  It supplies no Next.js/whole-host demand, concurrency/upload/latency model or
  accepted production limit. Owner workload/application decisions remain needed.
- Complete security review and broader fuzz/stress runs and final applicable
  advisory/license/source checks.
  The [independent review packet](MVP_SECURITY_REVIEW.md) now pins the candidate,
  source inventory, trust boundaries, existing evidence and unresolved findings.
  It is preparation only: no reviewer is assigned and no review approval exists.
  Actual CI execution passes
  [run 1045](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1045) for the
  unchanged application inputs; exact scope is in [MVP_UAT.md](MVP_UAT.md).
  Two clean offline builds of candidate
  `c77e42a` already match on this host: 10,240,280 bytes, SHA-256
  `1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
  Evidence is retained in ignored `private/mvp-repro-c77e42a/`; the
  [reproducibility recipe and limits](REPRODUCIBLE_BUILD.md) apply. Requalify
  changed release inputs; this result does not establish workload acceptance.
- Rehearse the restricted service, certificate renewal/reload, backend failures,
  restart, observability and rollback; obtain approval for concrete production
  changes, then cut over progressively with agreed observation windows.
  The reproduced candidate now passes the bounded
  [isolated service rehearsal](MVP_OPERATIONS_QUALIFICATION.md): shipped sandbox
  settings, valid/invalid config and certificate reload, in-flight response,
  binary restart/rollback and verified cleanup. Final service identity/access,
  actual renewal integration, load and public
  switch/inverse remain open. No server implementation change was needed.
  A subsequent run also rejects an explicitly expired fixture certificate and
  proves owned TCP/Unix HTTP backend failure/rebind recovery over H1/H2, with
  exact no-replay connection counts and released reservations.
  The same artifact also passes 32 sandboxed PHP-FPM/storage observations:
  TCP/Unix H1/H2 uploads, stopped/rebound FPM, and real ENOSPC in a private
  2 MiB runtime mount. Full storage returns 507 before backend admission;
  capacity and reservations recover. Final filesystem/access and actual custom
  PHP application acceptance remain open.
  Six further H1/H2 observations pass against an independent real Apache
  process: whole-site fallback returns 502 when it stops and recovers on rebind,
  with exact request/attempt counts, released reservations and verified cleanup.
  Existing production Apache services remain unchanged.

These remain necessary for acceptance/production claims. They do not justify
adding speculative server features or expanding the importer.

## 3. Post-MVP improvements

- Full fidelity Apache conversion, more module/default/inheritance semantics,
  reverse URL/cookie rewriting, proxy MIME/charset emulation, broader aliases,
  wildcard routing, nested/regex rules and other conversion generalizations.
  The frozen MIME prototype belongs here unless an original-feature UAT defect
  demonstrates a narrowly necessary change.
- Native Nextcloud hosting, runtime `.htaccess`, native ACME, compression,
  multipart ranges, HTTP/3, load balancing/caching, additional transports and
  administration/plugin frameworks remain outside the agreed initial scope.

Unsupported rules remain **unsupported/blocking** in reports. Keep all existing
security invariants and tests. Checkpoint 42's 218 selected Next.js findings are
compatibility outcomes, not 218 tasks that must be implemented to finish the
MVP. For a real site, explicitly review native policy or keep the complete site
on Apache fallback; never delete captured rules or mark an unresolved import
compatible to obtain a green result.

## Minimum delivery path

Compatibility expansion remains frozen. B1/B2, regression closure and candidate
validation complete the functional work identified here. The workload template
and acceptance checklist define the handoff for **feature-complete MVP UAT**.
Passing category-2 workload/release gates is a separate claim. The full project
goal remains open.

Further implementation requires a reproducible original-feature defect or an
explicitly approved scope change. A conversion finding outside the documented
subset does not itself reopen feature-complete MVP status. Existing security
invariants, tests and unsupported/blocking classifications remain mandatory.
