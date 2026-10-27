# Isolated Next.js search and article protocol checks

27 October 2026. The selected actual application passes **12 direct-origin and
26 Zubio H1/H2 observations**, covering positive searches, encoded queries,
deep links, article HTML/HEAD/RSC and denied paths. Browser hydration/navigation,
external integrations, incremental-delivery timing and load remain unqualified.

Use the same reproduced MVP executable and disposable application setup as
[the bootstrap record](MVP_UAT_NEXTJS_ISOLATED.md): application revision
`c77e42a36dcd76ea7dc6dc270da80b4b09a66321`, executable SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
No server, importer, existing test or security implementation changes.

## Corpus and independent expectations

Pin the actual public search index: 55 entries, 167,953 bytes, SHA-256
`8fcd82dac2cb451fd9728d31f95fe94185b45869fbecb2bac8640de23e5f1c37`.
Derive ordered complete expected result objects from those data, including all
fields and order. Requests use only the isolated instance; production receives
no application requests or mutations from this corpus.

| Case | Expected/observed result through both frontends |
|---|---|
| Exact article title | One complete matching result. |
| Mixed-case title word | Same one complete matching result. |
| Duplicate query parameter | First value controls the result; a second absent term cannot replace it. |
| Encoded Unicode character | All 37 complete matching results in index order. |
| Encoded delimiters | Literal ampersand/plus/percent/question/hash/equal characters remain query data; empty result array. |
| Empty query | 400 with the same JSON error as the direct origin. |
| Search page deep link | 200 HTML, exact direct-origin bytes and content type. This does not execute the client search interface. |
| Article GET/HEAD | 200 HTML with the selected title in H1; exact GET bytes/content type and empty HEAD body. |
| Article RSC | One bounded same-article `_rsc` canonicalization returns 307, then 200 `text/x-component` with the expected article data. |
| Captured asset | Exact pinned bytes/content type. |
| Unlisted path | Empty 403 on H1/H2; no upstream request. |

The [38-row final-run export](MVP_UAT_NEXTJS_SEARCH_RESULTS.csv) separates direct and
frontend observations. The native fixture allows exactly four paths: the
asset, search API, search page and selected article. Queries do not expand that
allowlist. Redirects are followed only as a separate explicit request after
checking the same path, no foreign authority/fragment and one bounded `_rsc`
parameter. This qualifies native staging behavior, not Apache conversion or
the production site's complete authority/access policy.

## Variable RSC data and response preservation

The initial run is retained **failed**: the H1 RSC body hash differs from an
earlier direct request, after the other H1 response checks pass. Two subsequent
direct-only repeats also differ, with no Zubio involved: only two 22-character
strings change in Flight row `e`, at paths `[3, "children", 1, 2]` and
`[3, "children", 2, 2]`. Original failed response bodies were not retained, so
do not retrospectively attribute every byte of that first difference.

The final run uses two separate checks:

- **Transport:** a raw byte-forwarding observer records the body hash, length
  and status emitted for each actual upstream request. All **24** admitted
  responses match those same-request observations exactly, including every
  RSC byte. No response normalization is used for this check.
- **Application data:** across separate canonical RSC requests, allow only the
  two observed strings to vary. Require their exact row/array shape, React
  element marker and 22-character length; all remaining Flight data must match
  the direct reference. Any other change fails. Ordinary responses retain
  exact cross-request byte comparisons and full search-result assertions.

Qualify the observer independently with literal raw chunked/trailer and HEAD
responses: forwarded wire bytes must remain exact, and decoded body hashes/
lengths must be correct. Both controls pass locally and on the target. Preserve
the first target control failure: the initial reader lacks the target Python
interface's `readinto` method and stops before the app starts. Complete that
reader interface, requalify it, then run the full corpus. Existing server tests
and security invariants are unchanged.

The observer is private test instrumentation, not a Zubio feature. Its I/O can
affect delivery timing; these checks establish bytes and application data, not
early delivery, latency or stream backpressure. The earlier failed run remains
failed evidence rather than being rewritten as a pass.

## Accounting, identity and cleanup

Full preflight passes. Clients verify the fixture certificate/hostname, TLS 1.3
and the requested H1/H2 protocol, with no ambient proxies, credentials, implicit
redirects or retries. Each frontend exchange creates one connection; no H2
multiplexing or frontend reuse claim follows.

Native counters record 24 admitted/completed requests, four pool connects and
20 reuses. The observer records exactly 24 corresponding responses and four
connections; denied paths produce no observer event. There are no active/
partial requests, spool reservations, pool waiters or connect failures. Idle
pool connections and 786,432 reserved buffer bytes remain until shutdown; do not
describe that live snapshot as zero buffer reservation.

All 55 selected source/index/configuration records and selected original
process/package/build metadata match before and after. The 354 copied regular
build files and three dependency links also pass before/after source checks.
The namespace still contains only loopback, with the seven checked fixture
environment values and read-only application inputs. No production environment
files, credentials, service sockets or writable application data are supplied.
This is not complete dependency/in-memory-code attestation or a refreshed Apache
source/module-policy qualification.

Zubio exits zero, the disposable app stops, the observer workers/listeners stop
and all owned trees are removed. A fresh query verifies no matching staging
trees or sandbox workers; runtime tool hashes match the bootstrap record.
Protected evidence is under ignored
`private/mvp-acceptance-c77e42a/nextjs-search-navigation/`, including the initial
failure, direct-repeat diagnostics, failed/passing observer controls, final
results and acceptance snapshot.
Final result SHA-256:
`e73ffc3bcd659fc60180f9afc1f3f63e1df18b9a28b402f830dee9aa3a156055`.

This advances protocol/API acceptance. Actual browser search/navigation and
hydration, controlled integrations and their auth/form/upgrade applicability,
incremental timing, lifecycle/mixed-load budgets, independent review and final
deployment remain open. The earlier upstream range failure and unclassified
CoreX H2 probe retain their existing classifications.
