# MVP user acceptance testing

The MVP scope is fixed by [the completion audit](MVP_COMPLETION_AUDIT.md).
UAT checks the implemented server against reviewed workloads. It does not
require broader Apache/nginx conversion, and it is not production cutover.

**31 October current candidate:** [B4 is fixed and live-confirmed](MVP_UAT_SPLIT_COOKIES.md).
The owner can log in through private Zubio in Brave; a disposable browser file
upload/download/rename/delete workflow passes, including exact downloaded bytes.
All five selected private profiles run the new private build;
its source and executable identities are in that record. Earlier `72d2562`
executables/packages contain B4. Preparation instructions below retain their
historical identities; use the current private session for this acceptance,
not that older package. A new reproducible release package remains separate.

The PHP acceptance target is now the owner-selected staging Laravel application,
with its front-controller policy preserved through private Apache fallback.
Its pages/assets/login redirect/denials match direct Apache; home and Gigs
navigation render in Brave. The owner reports that the usual staging workflow
works. Broader integrations and routes outside the staging hostname are not
qualified by these observations.
Use `private/mvp-brave-uat-20261031/CURRENT_ACCESS.md` for the running Brave tabs
and closure instructions. Earlier Chrome launchers are historical instructions;
Brave is the browser for subsequent work.

The profile/candidate summaries immediately below retain their earlier scope.

The owner-selected five-site [private canary plan](MVP_CANARY_PLAN.md) now gives
the deployment sequence. Its current root HTTPS baselines are separate from
the fixture results below. The first site's [persistent private canary](MVP_FIRST_PRIVATE_CANARY.md)
is now active after the approved Apache reload, with passing bounded direct-origin
and browser checks. Owner acceptance, wider workflows and public rollout remain
open. The [actual Astro canary](MVP_ASTRO_PRIVATE_CANARY.md) is also now active,
with passing build/browser checks through Apache fallback. Its unrepresented
native policy is reported explicitly. The [actual Next.js canary](MVP_NEXTJS_PRIVATE_CANARY.md)
is also active with passing anonymous page/assets/browser checks and an explicit
encoded-separator compatibility difference. The [native PHP canary](MVP_PHP_PRIVATE_CANARY.md)
now also passes anonymous login/session/assets/browser and private stop/start
checks over the existing FPM Unix socket. The [deployed Nextcloud canary](MVP_NEXTCLOUD_PRIVATE_CANARY.md)
also passes anonymous/public checks and private backend removal/restoration.
All five private profiles have deployment evidence. Functional owner acceptance,
including applicable authenticated/sync workflows, is the immediate task. Public
release and later performance qualification are separate; no conversion requirement
is added to the source MVP.

**Candidate update:** later actual-build UAT reproduced H2 cancellation defect
[B3, now fixed](MVP_UAT_H2_CANCELLATION.md). The fixed ordinary executable passes
213 Rust/41 Python tests and the scoped actual-build repeat. The older `c77e42a`
executables/packages below contain B3 and are superseded for release acceptance.
Their recorded passes remain historical evidence; updated candidate-specific
qualification is still required. The separately
[reproduced fixed candidate](MVP_FIXED_CANDIDATE.md) now has two matching clean
builds, successful CI and its own scoped RSC repeat; wider gates remain open.

## Essential functional acceptance

31 October 2026: finish ordinary user workflows before performance work. Use the
existing private profiles and the pinned fixed candidate; follow the protected
connection instructions linked from [the canary plan](MVP_CANARY_PLAN.md).
Check readiness and candidate identity before a session. A stopped or stale profile
needs operational attention, not another feature or importer expansion.

- [ ] Static HTML and Astro: open pages, follow links and load their normal assets.
- [ ] Next.js: navigate ordinary public routes and confirm the application works.
  Exercise required forms/auth only with an approved disposable account/data.
- [x] Replacement staging PHP: owner reports the usual workflow works through
  the private Brave profile; automated page/assets/redirect/denial checks pass.
- [x] Nextcloud through Apache, browser workflow: owner login and one disposable
  small-file upload/download/rename/delete pass; downloaded bytes match exactly.
  A required external DAV/sync client still needs its own scoped deployment check.
  Broader capacity tests come later.
- [ ] Record the candidate/profile, workflow, pass/fail/not tested and cleanup;
  obtain the owner's functional acceptance or a concrete failing case.

Existing protocol, CoreX, security and lifecycle evidence remains required; the
checklist below records that broader contract. Reuse matching evidence instead
of rerunning every fixture for each owner session. Missing account/data permission
leaves a workflow not tested; it is not permission to mutate real application data.

Functional acceptance is complete when the applicable owner workflows pass and
no original-feature defect remains. No throughput or p95/p99 target is required.
Then prepare controlled test deployment and rollback under the separate public
release safeguards. Performance measurement and tuning come last, before widening
traffic. Finite limits, backpressure, timeouts and security checks stay enforced.

**31 October availability check:** all five existing private units are active,
ready at generation 1, disabled at boot and have zero automatic restarts. Their
running binary matches the pinned fixed candidate and all installed manifests
pass. Seven bounded, normally verified TLS 1.3/HTTP/1.1 requests return the
expected root pages, Nextcloud redirect, status and login page. This is readiness
evidence, not authenticated acceptance. No service/configuration change or
performance test was needed. The first helper fails before HTTP requests on
connection context management and numeric sudo-user lookup; its corrected second
attempt passes, with both records retained privately.

The consolidated owner instructions are in
`private/mvp-functional-acceptance-20261031/OWNER_ACCEPTANCE.md`, with one existing
browser command per site, disposable-data boundaries and the remaining workflows.
That handoff predates the owner-provided Nextcloud session and PHP-target change;
use the current Brave access record above. The earlier readiness check submitted
no credentials or application mutations; the later scoped file workflow is
recorded separately and does not change its original scope.

## Candidate and preparation

Use the [fixed UAT/review package](MVP_FIXED_CANDIDATE_PACKAGE.md) and its
[external receipt](MVP_FIXED_PACKAGE_RECEIPT.csv). Application source is
`72d2562c914f1d1e72a3ba03de685cfa5f44be85`; its reproduced executable is
`bin/zubio`, SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
Verify the archive and payload identities before use. From the verified extracted
bundle root, check the executable and template using:

```console
sha256sum ./bin/zubio
./bin/zubio --version
./bin/zubio check --config ./config/zubio-uat.example.toml --schema-only --json
```

The hash must match the value above; `--version` alone does not distinguish
these builds. These exact commands pass against the retained fixed bundle.
Use its explicit executable path for the staging commands below.

The [candidate record](MVP_FIXED_CANDIDATE.md) separates matching clean offline
builds from source validation: 213 Rust tests including eleven enabled external
fixtures and 41 Python tests. Exact-source CI run 1076 passes 202 Rust/41 Python
tests, leaving those eleven external fixtures ignored. Artifact-specific workload
receipts retain their own scope. The [review instructions](MVP_FIXED_SECURITY_REVIEW.md)
preserve unresolved findings; packaging supplies no approval.

The [historical supplement-3 package](MVP_UAT_PACKAGE.md) contains B3 and is
superseded for new acceptance. Retain separate source, documentation, workflow
and artifact identities. The frozen MIME prototype remains excluded.

[zubio-uat.example.toml](../config/zubio-uat.example.toml) supplies four workload
profiles in one loopback-only instance: native static files; Next.js/TCP and
CoreX/Unix HTTP proxies; approved PHP-FPM; and whole-site Nextcloud/Apache
fallback. Every name, endpoint, path and cap is a placeholder. Its larger shared
upload ceiling with lower site caps demonstrates B2; these numbers are not
accepted fidelity capacity budgets.

Copy the template outside git into protected staging storage. Replace values
using actual reviewed application/security requirements. Use owned non-root
directories and disposable data; provision application services separately.
CoreX/FPM own their sockets. Zubio does not create, unlink or change them.
Provide matching valid certificates with approved private-key permissions and
trust their public certificates only in the explicit test clients. Keep runtime,
keys, static roots and application data separate. Do not change production DNS,
listeners, permissions or services for this test.

Run in order, using the candidate executable:

```console
./bin/zubio --version
./bin/zubio check --config /protected/uat.toml --schema-only --json
./bin/zubio check --config /protected/uat.toml --json
./bin/zubio doctor --config /protected/uat.toml --json
./bin/zubio run --config /protected/uat.toml
```

The unedited template can pass only schema validation. Missing resource/permission
diagnostics from full preflight must be resolved, not bypassed. `doctor` checks
local deployment prerequisites; it does not establish backend health. Keep
configuration, credentials, response captures and reports protected.

Preserve public Host/SNI independently of the staging connection port. For the
template static site, a client command is:

```console
curl --noproxy '*' --http2 --cacert /protected/uat-public-ca.pem \
  --connect-to static.uat.test:443:127.0.0.1:8443 \
  https://static.uat.test/
```

Use the reviewed staging names/ports/trust inputs. Do not disable TLS verification
or put real credentials in command arguments. Confirm the negotiated protocol;
the client must actually support HTTP/2. Use dedicated protected application
checkers for authenticated workflows and SSE.

## Acceptance checklist

| Workload/control | Required observation |
|---|---|
| Static | Correct page/assets and MIME/cache metadata; GET/HEAD, 304 and single ranges; no body for HEAD; unknown host/path and protected/symlink/source-file probes fail as documented. |
| Next.js | Actual navigation/hydration, assets, redirects, cookies and applicable auth/forms/APIs behave correctly; incremental responses arrive before completion. Use disposable state for mutations. Enable WebSockets only for reviewed application routes; generic TCP/Unix upgrade coverage remains in the existing test suite. |
| CoreX | Correct health/auth behavior, persistent TCP/Unix requests and actual incremental SSE with the selected model; missing/refused sockets and owned backend restart produce bounded failures/recovery without replay or socket changes by Zubio. Keep credentials in protected inputs. |
| PHP-FPM | Approved entry points, forms, sessions/cookies, binary uploads and redirects work. Other scripts/source files stay inaccessible. Failed FPM/spool operations release resources and never serve script source. |
| Nextcloud fallback | Validate the private Apache endpoint and trusted proxy/HTTPS policy. On disposable staging data exercise login/logout, discovery, DAV, ordinary and resumable uploads, protected paths and relevant sync clients. Apache retains complete application policy. |
| Upload separation | In one instance, a payload within the larger site's cap but beyond the smaller site's cap succeeds only on the larger site. Repeat declared and streamed lengths on H1/H2 and applicable TCP/Unix/FPM paths. Oversized declared bodies get 413 before 100-continue/backend admission. Rejected/aborted streams must not become successful truncated/empty backend requests. |
| Logging | Disable/re-enable access logging by reload; request events follow policy while counters and lifecycle/error diagnostics remain. No credentials, query values, headers or body contents appear. |
| Lifecycle | Valid reload publishes a complete generation; invalid config/cert reload preserves the working one. In-flight requests retain their selected upload/logging policy. Shutdown/drain is bounded and no owned temporary files/processes remain. |
| Importer subset | Supported Apache/nginx fixtures convert and pass check/comparison. Adding unknown security policy blocks output. Actual unsupported source rules remain blocking; a handwritten UAT config is not a translated source certificate. |

Record **pass/fail/not applicable/not tested** for each applicable workflow,
with exact candidate/configuration identities, corpus, observations and cleanup.
Not tested is not a pass. Any reproduced failure of an original required feature
returns to the MVP blocker list with a failing case.

Use [the verifier](VERIFICATION.md) for finite deterministic comparisons;
[CoreX qualification](COREX_QUALIFICATION.md),
[Next.js read-only evidence](NEXTJS_READONLY.md) and
[Nextcloud fallback fixtures](NEXTCLOUD_FALLBACK.md) supply prior evidence and
dedicated test boundaries. Earlier application results keep their recorded
binary identities; they do not automatically qualify this candidate.

## Recorded candidate qualification — 27 October 2026

The [B3 closure report](MVP_UAT_H2_CANCELLATION.md) records the fixed executable
separately: SHA-256
`9588237cf943bccb68bb980ca94f198776c9c7922bbac2122771e7f84ae05639`.
Its twelve actual Next.js delivery/cancellation/recovery cases and twelve relay
controls pass. [The reproduced fixed artifact](MVP_FIXED_CANDIDATE.md), SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`,
also passes its own twelve-case/twelve-control repeat. The following table
retains the older candidate's identities; it does not qualify either new
executable automatically.

The reproduced fixed executable subsequently passes its own
[268-case disposable Nextcloud/PHP repeat](MVP_FIXED_NEXTCLOUD.md), with 134
baseline/134 native observations across H1/H2 and verified runtime/cleanup.
Deployed trust, apps/storage/clients and wider release gates remain open. This
new supplement does not replace the historical rows below.

The same fixed executable also passes the
[isolated service/recovery repeat](MVP_FIXED_OPERATIONS.md): 15 lifecycle groups,
12 HTTP-backend observations, 32 FPM/storage cases and six Apache fallback cases.
Fresh cleanup and five sandbox preflights pass. Restoration switches between
two builds of the same fixed source; final service/certificate/renewal and public
cutover/inverse acceptance remain open.

Its [bounded protocol-pressure repeat](MVP_UAT_PRESSURE.md#fixed-executable-repeat)
also passes eleven unchanged cases and 244 ordinary H1/H2 responses, with
resource drain, no process restart and independent cleanup. Measurements retain
their diagnostic fixture scope; accepted production load budgets and independent
security review remain open.

The fixed executable's [controlled actual-CoreX streaming/restart repeat](MVP_UAT_COREX_STREAM_RESTART.md#fixed-executable-repeat)
passes 88 complete streams, two interrupted streams and four backend-down probes,
plus the separate frame diagnostic. Exact original fixture assertions and fresh
cleanup pass; the earlier live Unix/H2 finding remains unclassified. These
controlled-provider tests make zero real model calls and do not establish
representative production demand or final cross-account socket access.

The fixed executable's [seeded H1 framing repeat](MVP_UAT_HTTP1_FRAMING.md#fixed-executable-repeat)
passes 1,152 malformed connections and 52 control responses with exact backend
start/completion isolation. Its [controlled three-way benchmark](MVP_FIXED_COREX_BENCHMARK.md)
now passes 54 trials/42,205 measured requests/216 warmups with zero response
failures, verified reuse/resources and fresh cleanup. Earlier rejected host
preflights remain recorded; this one-client fixture sets no production budget.

Its [pinned static-file repeat](MVP_UAT_STATIC.md#fixed-executable-repeat) passes
44 TLS H1/H2 checks under the service sandbox, with exact historical asset/case
identities, resource drain and fresh cleanup. It uses the captured native
allowlist profile; it does not refresh or qualify current production policy,
public names or final service/content/certificate access.

Its [actual Next.js browser repeat](MVP_UAT_NEXTJS_HTTPS.md#fixed-executable-repeat)
passes eighteen unchanged UI/ten exact API-object checks and four fresh CA/name
controls. All 84 recorded native browser responses use normal verified TLS
1.3/H2. Source/build guards and fresh cleanup pass; observed denials, manifest
404s and the browser/native counter-scope difference stay recorded. Wider
integrations, full-site acceptance and final deployment remain open.

**Historical validation:** the ordinary UAT executable SHA-256
`054f436bbe832c832153e33672c00cc3fda1a36257fb4060852c53074e8e2adc`
passed 212 Rust tests including eleven enabled external fixtures and 41 Python
tests, plus the recorded safety/build/dependency checks. It contains B3 and is
superseded. These counts are not the fixed candidate's validation record.

The separately reproduced historical executable from application revision
`c77e42a36dcd76ea7dc6dc270da80b4b09a66321` now has the following direct runtime
evidence. Its SHA-256 is
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
It differs from the ordinary optimized UAT build above because the
[release recipe](REPRODUCIBLE_BUILD.md) remaps build paths. The 212/41 full-suite
results retain their ordinary-build identity; these application checks explicitly
run the reproduced artifact.

| Check | Result and limit |
|---|---|
| Next.js read-only comparison | 50 paired H1/H2 comparisons pass; 100 Apache/Zubio responses, 50 direct-origin references and two denied unknown paths. Source/application guards match before and after. The upstream invalid-range 500 remains an unmet 416 application expectation; wider navigation/auth/forms/incremental timing remain untested. |
| [Isolated actual Next.js build](MVP_UAT_NEXTJS_ISOLATED.md) | Network-isolated disposable instance: four direct and ten H1/H2 frontend observations pass for page/asset bytes, search error/empty-result behavior and denied paths. Native reuse and cleanup pass; selected source/process/build records remain stable. Browser workflows, integrations and wider acceptance remain open. |
| [Actual Next.js search/article protocols](MVP_UAT_NEXTJS_SEARCH.md) | 12 direct and 26 H1/H2 observations pass for complete positive/encoded search results, deep links, article HTML/HEAD/RSC and denials. All 24 admitted bodies match their same-request upstream emission; cross-request RSC semantics allow only two observed variable keys. Initial failed comparison/control remain recorded. This does not execute browser workflows or prove delivery timing. |
| [Actual-build Next.js backend lifecycle](MVP_UAT_NEXTJS_LIFECYCLE.md) | 18 disposable stop/rebind cycles pass across three cohorts: 820 expected responses, H1/H2 asset/search recovery, descriptor return and bounded native pool accounting. RSS follow-ups retain initial growth and a cache-warmed finite-envelope result; no sustained leak/capacity claim. Final service identity, browser/integrations and accepted load budgets remain open. |
| [Actual Next.js analytics API](MVP_UAT_NEXTJS_ANALYTICS.md) | 18 H1/H2 POST cases and 15 controlled provider calls pass, including complete form/encoding checks, count responses, malformed inputs, provider failures and the application's five-second timeout fallback. Only owned provider/token inputs are used. Live-provider/widget integration remains open; the separate headless corpus qualifies selected search/navigation. |
| [Actual Next.js desktop browser corpus](MVP_UAT_NEXTJS_BROWSER.md) | Owned headless Chrome passes nine direct/nine native H1 UI checks plus ten exact search API bodies: trusted input, positive/Unicode/empty/short queries, navigation/back/deep links. Prior client/profile failures remain; final bounded profile, resource parity and cleanup pass. Third-party requests are blocked; metadata 404s and unselected-path Fetch 403s remain explicit. The separate HTTPS run below extends transport coverage; integrations and full deployment policy remain open. |
| [Actual Next.js HTTPS/H2 browser corpus](MVP_UAT_NEXTJS_HTTPS.md) | Nine native TLS 1.3/H2 UI checks and nine plain H1 direct controls pass with ten complete search API comparisons. All 88 recorded native responses are secure TLS 1.3/H2. Four isolated trust/hostname controls pass, including expected certificate rejection; no verification bypass or global trust change. Source guards and cleanup pass. Unselected Fetch denials/manifest 404s remain explicit; public certificate deployment, wider workflows, review and capacity remain open. |
| [Selected Next.js workflow applicability](MVP_UAT_NEXTJS_APPLICABILITY.md) | Two read-only expanded captures match: 70 files, including 62 src code files; 67 code files parse without syntax diagnostics. Original 55 source/manifest/index records still match. No registered Server Actions; two local API handlers have prior bounded evidence. Provider membership/newsletter/comments are present and remain unaccepted. No owned upgrade endpoint identified; external SDK behavior and incremental timing remain unqualified. Source evidence only, not new workflow passes. |
| [Actual-build mixed H1/H2 measurement](MVP_UAT_MIXED_LOAD.md) | Two 60-second phases pass 1,200 scheduled responses at approximately ten requests/s, plus 512 verified warm-ups. Latency/CPU and 1,195 resource samples are retained; native RSS/FDs return to baseline with bounded reservations. Four workers are a ceiling; sampled overlap is low. Backend RSS grows, budgets are only proposed, and production capacity remains unaccepted. |
| Disposable Nextcloud corpus on fidelity | All 268 H1/H2 cases pass with the verified target PHP/FPM 8.3.36 runtime and publisher-verified Nextcloud 34.0.2 archive. This covers controlled session/CSRF, DAV, binary and resumable uploads, not the deployed site's trust/apps/storage/client profile. |
| Live CoreX TCP/Unix SSE | One selected-model inference per transport passes through the same identified CoreX instance using temporary non-root Zubio TLS/H1 listeners. Both answers arrive incrementally, terminate correctly within the requested 32-token bound and allow subsequent health on the same TLS connection; each pool records one connect/one reuse. This does not establish H2 streaming load, capacity, or public-API instance association. |
| Live CoreX H2 observations | Five successful strict selected-model streams over TCP and Unix, including same-connection health and native reuse. The initial Unix probe fails an unclassified final assertion and remains failed. Three bounded additional Unix probes do not reproduce it; passing follow-ups do not clear it. [Results](MVP_UAT_COREX_HTTP2.md) retain all six probes. |
| Controlled CoreX three-way performance | The same reproduced executable passes 54 one-client trials/42,898 measured requests plus 216 warmups on fidelity, using a disposable CoreX instance and synthetic provider. Apache/TCP, Zubio/TCP and Zubio/Unix have checked connection policies, bodies, timing and CPU/RSS/FD evidence. This is not accepted capacity or a real inference benchmark. |
| [Controlled actual-CoreX streaming/restart](MVP_UAT_COREX_STREAM_RESTART.md) | 88 complete paired H1/H2 streams over TCP/Unix, two direct controls, two correctly incomplete crash streams and four expected down responses pass. Same-endpoint restart recovers without Zubio reconfiguration. A separate frame probe confirms H2 reset code 2 without END_STREAM; curl exit zero does not override failed strict SSE. Final service access, representative load and the initial live Unix finding remain open. |
| Bounded protocol pressure/slow clients | Eleven cases under the restricted service pass 244 ordinary H1/H2 response checks. Stalled handshakes/headers/bodies/readers, H2 zero windows, control/reset bursts, excess streams and malformed/oversized headers recover with released resources. Scope is the fixed static-traffic envelope, not exhaustive security or accepted production load. |
| [Seeded H1 framing/pipeline isolation](MVP_UAT_HTTP1_FRAMING.md) | 1,152 complete malformed connections across nine header families and TCP/Unix upstreams each receive one empty 400 and EOF, with no backend admission or sentinel. Forty-four proxy and eight direct positive responses pass. First fixture preflight failure is retained; no server change. Plain H1 only, finite corpus, no independent-review or general fuzz-completeness claim. |
| [Deployed Nextcloud literal trust-file observation](MVP_UAT_NEXTCLOUD_TRUST.md) | Installed root/version and two pinned loader-source hashes match. Two read-only observations of one literal configuration agree; nine redacted setting summaries export no raw values or credentials. File-level trust/HTTPS inputs are observed, but request-time environment/merged policy and actual fallback acceptance remain unqualified. No application execution, production HTTP request or configuration change. |
| [Partial actual-traffic demand observation](MVP_UAT_DEMAND_OBSERVATION.md) | One Nextcloud-associated current-log segment yields private aggregate counts and minute peaks with no raw record export. Selected source hashes match; a server-log declaration stays unsupported and Next.js demand is not inferred. A budget-discussion draft is prepared, but production targets, concurrency/uploads/latency and owner acceptance remain open. |
| [Actual static content](MVP_UAT_STATIC.md) | Four guarded real assets/45,065 bytes pass 44 H1/H2 checks under an explicit five-URL native staging allowlist. Bytes/MIME, HEAD, native conditions/ranges and denied unlisted paths pass. Full names/inherited policy/browser/deployment remain unqualified; configuration drift is retained. |
| Cleanup | Next.js owns no remaining children or temporary namespace. Nextcloud actors stop, the runtime empties and its owned target namespace is removed. Production services/configuration are unchanged. |

Redacted observations are in [the Next.js CSV](MVP_UAT_NEXTJS_RESULTS.csv) and
[the Nextcloud CSV](MVP_UAT_NEXTCLOUD_RESULTS.csv), and
[the CoreX CSV](MVP_UAT_COREX_RESULTS.csv). Exact inputs, frozen tools,
reports and cleanup receipts are protected under ignored
`private/mvp-acceptance-c77e42a/`; its acceptance ledger retains failed and
not-tested areas explicitly. These results do not complete application UAT or
authorize deployment. Do not repeat passing checks merely to increase coverage
counts; address the remaining applicable workflows and release gates.
The [candidate performance record](MVP_UAT_COREX_BENCHMARK.md) and
[54-row export](MVP_UAT_COREX_BENCHMARK_RESULTS.csv) retain its methodology,
failed initial fixture attempt, complete cohort and verified cleanup separately
from earlier artifacts and production-workload acceptance.
The [pressure record](MVP_UAT_PRESSURE.md) and
[eleven-row export](MVP_UAT_PRESSURE_RESULTS.csv) retain exact bounds, observed
resets/GOAWAY behavior, intentional partial responses and verified cleanup.

The CoreX repeat also verifies before/after executable/process/socket identity
and direct TCP/Unix persistence. Both owned Zubio children exit cleanly and their
temporary files are removed; existing CoreX sockets, services and permissions
are unchanged. Its detailed boundary is in [COREX_QUALIFICATION.md](COREX_QUALIFICATION.md).

Remote CI now passes both jobs and all 18 steps in
[run 1045](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1045), workflow
revision `c1c1c1f99a71c614f0dd24b51d2f5a985ec69129`. Its **201 Rust/41 Python
tests**, unsafe negative control, Clippy, optimized build and dependency checks
qualify the unchanged application inputs with the repaired CI environment.
Eleven existing external-runtime fixtures remain ignored by default in CI;
the separately enabled local 212-test record and real application checks are
not relabeled as CI results. Earlier failed/skipped runs stay failed evidence.
The [safety policy](SAFETY_POLICY.md) records the non-root, anonymous-file-capable
job environment. No runner setting or production service has been changed.

## Release remains separate

The [independent security review packet](MVP_SECURITY_REVIEW.md) supplies pinned
source/artifact identities, a 93-file inventory, ten review boundaries, existing
evidence and unresolved findings. Its protected handoff includes source, binary,
current public documents and repaired CI separately from the historical source
workflow. Preparation is complete; independent review and approval are not.

The reproduced artifact also passes an isolated systemd lifecycle rehearsal on
fidelity: sandbox/preflight, binary upgrade, certificate/configuration reload,
in-flight response completion, rejected invalid reloads, whole-release rollback
and cleanup. [The operational record](MVP_OPERATIONS_QUALIFICATION.md) pins
artifacts, observations and remaining limits. It uses a disposable service under
the existing unprivileged account; final account/access, failure/load acceptance
and public cutover remain unqualified.
An extended run verifies expired-certificate rejection and disposable TCP/Unix
HTTP-backend stop/rebind recovery over H1/H2. All twelve
[backend observations](MVP_UAT_BACKEND_RECOVERY_RESULTS.csv) pass with exact
connection counts and released reservations. Another
[32 FPM/storage observations](MVP_UAT_FPM_STORAGE_RESULTS.csv) pass with actual
PHP-FPM over TCP/Unix, stopped/rebound backends and real ENOSPC in a private
service-namespace runtime mount. Full storage returns 507 without contacting
FPM; capacity and quotas recover. The actual custom PHP app, final filesystem/
account access and actual renewal integration remain
unqualified.
The separate [Apache fallback recovery run](MVP_UAT_APACHE_RECOVERY_RESULTS.csv)
passes six H1/H2 observations using an independent non-root Apache process,
including stopped/rebound service, exact no-retry counts and verified cleanup.
It does not qualify the deployed Nextcloud profile or a public listener switch.

After functional UAT, complete the scoped deployment/security decision, final
service/certificate/recovery checks and approved controlled test deployment with
rollback and an observation window. Reuse matching validation evidence; required
CI, security/fuzz and reproducibility checks remain part of the pinned release
evidence. Measure performance/capacity and tune last, before widening traffic;
proposed benchmark numbers do not block functional acceptance or the controlled trial. No performance
superiority or production readiness is claimed by delivering this UAT candidate.
Broader migration compatibility remains post-MVP unless a reproduced
original-feature defect requires a specific fix. Existing security invariants and tests remain mandatory.
