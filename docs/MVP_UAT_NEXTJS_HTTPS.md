# Actual Next.js browser workflows over HTTPS and HTTP/2

**Artifact note:** the initial observations below belong to `c77e42a`. A separate
[fixed-executable repeat](#fixed-executable-repeat) now passes the unchanged
workflow and certificate controls, with its own measurements and limits.

27 October 2026. **Nine browser workflow checks pass through Zubio using TLS 1.3
and HTTP/2, alongside nine direct-origin HTTP/1.1 controls.** All 88 recorded
native responses have secure browser state, TLS 1.3 and protocol `h2`. Ten search
API bodies match complete expected objects. Four separate certificate controls
pass with normal chain and hostname verification; no certificate-error bypass
is used. This extends the [earlier H1 browser corpus](MVP_UAT_NEXTJS_BROWSER.md).

Application revision `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`; reproduced
executable SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Server, existing tests, dependencies and security invariants remain unchanged.

## Isolated certificate trust

Use installed Chrome 156.0.8078.4 beta in fresh owned profiles, with its default
sandbox and an explicit child environment. Generate disposable test-only CA and
leaf keys; import only the public CA into the fresh child HOME's NSS database.
The [Chromium Linux certificate instructions](https://chromium.googlesource.com/chromium/src/+/ece3098a2d62b418a4ff4b59b37ddbcad2c13d1e/docs/linux/cert_management.md)
identify the new default database location used by this browser version.
Neither system trust nor the user's existing browser trust/profile is modified.
No packages, credentials or certificate/sandbox-disabling flags are supplied.

Before the actual application run, four independent fresh profiles exercise
owned HTTPS control servers:

| Control | Observation |
|---|---|
| Fresh untrusted profile | `ERR_CERT_AUTHORITY_INVALID`; navigation fails |
| Temporary CA, matching leaf | Navigation succeeds; secure TLS 1.3 |
| Temporary CA, wrong-name leaf | `ERR_CERT_COMMON_NAME_INVALID`; navigation fails |
| Another fresh untrusted profile | `ERR_CERT_AUTHORITY_INVALID`; navigation fails |

[Four certificate rows](MVP_UAT_BROWSER_CERTIFICATE_CONTROLS.csv) retain these
results separately. The control servers use HTTP/1.1; they are not H2 tests of
Zubio. A separate normally verified handshake against the native fixture checks
TLS 1.3, ALPN `h2` and the exact generated leaf fingerprint before browser use.

## Actual application checks

Use the same copied actual Next.js 16.3.4 build, pinned 55-entry search index,
source guards, loopback-only application namespace and owned Unix bridges/SSH
forwards as the prior successful H1 corpus. Only the native frontend gains TLS;
the direct origin remains a **plain H1 functional control**, not a second HTTPS
deployment. The upstream application connection is also plain HTTP.

Both paths retain the same nine core assertions: root-to-search navigation,
positive/Unicode/no-result/two-character queries, repeat input, article click,
browser back and query deep link. Native mouse/keyboard input and the trusted
input replacement control remain in use. Each path produces five successful
search API responses checked against complete independent expected objects.

[18 UI rows](MVP_UAT_NEXTJS_HTTPS_RESULTS.csv),
[ten API rows](MVP_UAT_NEXTJS_HTTPS_API_RESULTS.csv) and
[response groups with protocol/security state](MVP_UAT_NEXTJS_HTTPS_RESOURCES.csv)
retain separate scopes. Both flows have zero uncaught page exceptions; observed
scripts/styles succeed and shared public-resource statuses agree. All 88 native
responses, including error statuses, report `h2`, secure state and TLS 1.3.

Preserve **26 native Fetch 403s** outside the explicit corpus allowlist, four
direct and six native manifest 404s, and 18 fenced page HTTP requests. Specific
prefetch request headers were not recorded. Resource counts can differ between
flows. These are explicit fixture restrictions/application observations, not
successful manifest or third-party integration acceptance. The previous H1
attempt failures, upstream range failure and initial live CoreX Unix H2 finding
remain recorded under their existing scopes.

## Accounting and cleanup

Native counters reconcile 65 admitted/completed responses, zero partials,
17 connects/48 reuses and 26 rejected requests. Active requests, spool and pool
waiters return to zero. Nine idle upstream connections/1,769,472 reserved buffer
bytes remain before shutdown. Across 141 snapshots, sampled maxima are nine
upstream connections, 2,490,368 buffer bytes and one active request; spool stays
zero. These are finite observations, not a load or continuous-peak guarantee.

All 55 selected source records, process/package/build metadata, 354 build files,
three validated dependency links and the extra public asset match before/after.
Chrome and Zubio exit zero; the owned app exits on expected termination. Relays,
tunnels and fixture actors stop. Fresh read-only checks find no matching browser
processes, profile/key roots or remote staging root/worker across this run and
the four certificate profiles. Generated private keys and isolated trust stores
are removed; retained certificates are public. Production remains unchanged.

Protected tools, plans, screenshots, results and guards are under ignored
`private/mvp-acceptance-c77e42a/nextjs-browser-https/` and
`nextjs-browser-tls/`. Result SHA-256 values:

- Application run: `1c020ae319a2b48587370561a7f95ff53bd0bf0c48a19858ce0cb23c29835a3d`.
- Certificate controls: `51b2548b7d391e9e044994f85e601a3a17bbdc32db79bf11a13dc91ba4f13e65`.

This qualifies the selected desktop HTTPS/H2 workflows, not the final public
certificate/service arrangement, renewal, wider client matrix, integrations,
applicable authentication/forms/upgrades, incremental delivery timing or accepted
production capacity. Independent review and deployment acceptance remain open.

## Fixed-executable repeat

27 October 2026. **All eighteen browser workflow checks, ten exact API-object
checks and four fresh certificate controls pass on the reproduced fixed binary.**
Application source: `72d2562c914f1d1e72a3ba03de685cfa5f44be85`.
Executable SHA-256:
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
See the [candidate record](MVP_FIXED_CANDIDATE.md).

The managed browser reports no connected backend. Use the unchanged qualified
fresh-profile Chrome harness, with matching Chrome 156.0.8078.4 build metadata
and Node 24.20.0. Verify original controller, worker, UI, case, certificate and
support sources before execution. Only the outer runner's repository/binary
paths and pinned executable identity change. No workflow assertion, fixture
restriction, certificate validation or browser sandbox setting changes.

Four independent fresh profiles retain the untrusted-before, trusted-valid,
trusted-wrong-name and untrusted-after results. Their
[four new certificate rows](MVP_FIXED_BROWSER_CERTIFICATE_CONTROLS.csv) record
normal authority/name rejection and successful isolated CA trust. These control
servers use H1; the separate native endpoint handshake pins its generated leaf
and verifies TLS 1.3/ALPN H2. All private key roots, browser profiles and trust
stores are removed; system/user trust and existing profiles remain untouched.

The actual copied Next.js 16.3.4 build retains the same source/index and nine
workflow assertions per direct/native flow. The direct control uses plain H1;
native browser responses use checked TLS 1.3/H2. Root/search navigation,
positive/Unicode/no-result/short/repeated queries, article/back and deep-link
checks pass with trusted input. All ten search responses match complete expected
objects. [Eighteen UI rows](MVP_FIXED_NEXTJS_BROWSER_RESULTS.csv) and
[ten API rows](MVP_FIXED_NEXTJS_BROWSER_API_RESULTS.csv) retain those scopes.

The [resource groups](MVP_FIXED_NEXTJS_BROWSER_RESOURCES.csv) record **93 direct
and 84 native browser responses**. All 84 native observations have secure
state/TLS 1.3/H2, observed scripts/styles succeed and shared resource statuses
agree. Both flows have zero uncaught page exceptions. Preserve 24 observed
native Fetch 403s outside the explicit allowlist, four direct/six native manifest
404s and eighteen fenced page requests. No prefetch-header attribution or
third-party integration success is inferred.

Native accounting separately records **64 admitted/completed requests, 26
rejections, zero partials, nineteen connects and 45 reuses**. Pool completion
and connect/reuse totals reconcile; connect failures and queue outcomes/waits
are zero. Browser response listeners end before tab closure, while native
counters settle afterward. The records do not identify the six additional native
responses individually. Keep both scopes and their differences; this is not
a complete per-request wire capture. Historical counts remain unchanged.

Active requests, spool and waiters settle to zero. Nine idle upstream connections
and 1,769,472 buffer bytes remain before shutdown. Across 158 snapshots, observed
maxima are ten upstream connections, 2,818,048 buffer bytes and three active
requests. These finite observations establish no production capacity budget.

All 55 selected source records, the extra public asset, all 354 copied build
files/17,173,228 bytes and three dependency links match before/after and the
historical build capture. Browser and Zubio exit zero, the owned app terminates
as expected, relays/tunnels stop and generated keys are removed. Fresh checks
confirm all five browser profiles, generated key roots and remote fixture
tree/workers are gone. Production applications, services, configuration and permissions
remain unchanged; no real credentials or model inference are used.

Protected plans, tool snapshots, results/screenshots, source guards, projections,
cleanup and acceptance ledger are under ignored
`private/mvp-acceptance-72d2562/nextjs-browser/`. A projection-only CSV null/blank
comparison error is retained and corrected without rerunning the workloads or
altering any browser assertion. All published fields match the raw receipts.

| Result | SHA-256 |
|---|---|
| Application | `44613a97c8aa5cf5644bcae8a61a3953993aad8fd476f49a05c03346474c63e5` |
| Certificate controls | `3ba8471942a0ed8c4f594cd3e8af5f06a5401a0d5999045eef96ea0313ec5060` |

This supplements the unchanged [sealed handoff](MVP_FIXED_CANDIDATE_PACKAGE.md).
Earlier findings remain, including the live Unix/H2 assertion and upstream
range/manifest observations. External accounts/providers, applicable auth/forms/
upgrades, broader clients, natural streaming timing, accepted load budgets,
independent review and final service/certificate/renewal/cutover remain open.
No implementation, existing test, dependency, importer or security-policy change.
