# Actual Next.js analytics API with a controlled provider

27 October 2026. **All 18 H1/H2 POST cases pass** against the selected actual
Next.js build, with 15 expected calls to a disposable analytics provider.
No live provider, production token or production application request is used.
This corpus advances API/integration checks; browser workflows are recorded
separately.

The later [owned headless browser corpus](MVP_UAT_NEXTJS_BROWSER.md) separately
qualifies selected actual search/navigation workflows. It blocks third-party
page requests and does not qualify the live analytics/comments integration.

Application revision: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Reproduced executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Use the [disposable actual-build fixture](MVP_UAT_NEXTJS_ISOLATED.md), with
354 verified regular build files and three confined dependency links. No server,
importer, existing test, dependency or security implementation changes.

## Isolation and provider contract

Next.js, Zubio and the owned provider run in one fresh network namespace with
only loopback. Production environment files, home directories and service
sockets are absent. Application dependencies/source/content/public files remain
read-only; build/cache/runtime data are disposable.

Check exactly eleven environment values: the seven ordinary fixture values,
plus an explicit local provider URL, synthetic site ID/token and the captured
application public-base value. The credential is fixture-owned; no live token
is read or supplied. The provider validates every request against the source
contract: POST to the expected path, exact form content type and the complete
eight-field set (`module`, `method`, `pageUrl`, `idSite`, `period`, `date`,
`format`, `token_auth`). Require one value per field and exact decoded values,
including the page URL, date range, site ID and synthetic token.

A direct-origin baseline must return the provider's known count and make exactly
one valid provider call before proxy testing. The native fixture allows only the
analytics API path and denies everything else. Full preflight passes. Every
frontend request verifies fixture TLS trust, hostname, TLS 1.3, requested H1/H2
and JSON response content type. No client redirects/retries or ambient proxies
are used. POST payloads are synthetic and target only the disposable services.

## Results

Each row runs once over H1 and once over H2. Verify the complete response object
and exact provider-call delta for every case.

| Case | Expected/observed response | Provider calls per case |
|---|---|---:|
| Missing page URL | 400, exact application error object | 0 |
| Malformed client JSON | 200, `views: 0`, the application's catch/fallback behavior | 0 |
| Provider array count | 200, `views: 123` | 1 |
| Provider object count | 200, `views: 456` | 1 |
| Empty provider object | 200, `views: 0` | 1 |
| Provider HTTP 500 | 200, `views: 0`, as defined by the application | 1 |
| Malformed provider JSON | 200, `views: 0` | 1 |
| Provider exceeds five-second application deadline | 200, `views: 0` | 1 |
| Page value containing Unicode and query delimiters | 200, `views: 123`; exact decoded provider form value | 1 |

The [18-row export](MVP_UAT_NEXTJS_ANALYTICS_RESULTS.csv) retains protocol,
status, body identity, expected count, provider-call count and elapsed time.
There are 16 successful-HTTP-status responses and two expected 400s. The timeout
responses complete in **5,012.605 ms (H1)** and **5,011.463 ms (H2)**, within the
predeclared 4.5–7.5 second observation window around the app's five-second abort.
The fixture delays those two provider responses for six seconds, observes the
closed clients and ends all active provider handlers.

All 15 provider calls, including the direct baseline, pass every form/path check.
The explicit eight-field contract and encoded-page case ensure that malformed or
re-encoded request data cannot obtain a pass merely by returning a count.
Provider errors/fallback status codes above are behavior of this actual app.

## Accounting, freshness and remaining work

Native status records 18 admitted/completed requests, one upstream connect,
17 reuses and 18 complete responses. There are no active/partial requests,
spool reservations, pool waiters, queue waits or connect failures. The live pool
retains one idle connection and 196,608 buffer bytes before shutdown.

All 55 selected source/index/configuration records and selected original
process/package/build metadata match before and after. Copied build-file hashes
and dependency links also pass before/after checks; runtime tool hashes match
the preceding qualification. Zubio exits zero; the disposable app/provider stop,
provider active requests reach zero and the staging tree is removed. A fresh
query finds no matching test tree or sandbox worker. Existing production
services/listeners/permissions remain unchanged.

Evidence is protected under ignored
`private/mvp-acceptance-c77e42a/nextjs-analytics/`, including exact controllers,
source/input/tool identities, provider assertions, cleanup and separate
acceptance snapshot. Result SHA-256:
`9020ec09f353bebb66eef529bcf1bec2eca77cfb97aaf5ab41ddff96557c2cbd`.

Managed browser discovery during this API cohort returns no connected browser,
and no UI action is attempted here. The later owned headless fallback qualifies
the selected search/navigation corpus separately; this API result itself
supplies no browser observation or live-widget acceptance.

Live analytics authorization/credentials/provider TLS, browser integration and
other widgets, authentication/form/upgrade applicability, incremental delivery,
sustained mixed-load budgets, independent review and final deployment remain
unqualified. This fixture does not justify new MVP features or importer rules.
