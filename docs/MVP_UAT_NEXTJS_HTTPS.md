# Actual Next.js browser workflows over HTTPS and HTTP/2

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
