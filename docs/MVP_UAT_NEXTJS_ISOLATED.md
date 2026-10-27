# Isolated actual Next.js workload preparation and API checks

27 October 2026. The selected occurrence-379 application now has a working
disposable runtime using its actual build. Four direct-origin observations and
ten Zubio HTTP/1.1/HTTP/2 observations pass. This adds bounded application/API
evidence; browser workflows and complete application acceptance remain open.

Zubio application revision: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Reproduced executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
No server, importer, existing test or security implementation changes.

## Application inspection and isolation

Bounded non-executing reads capture 54 files: 44 selected TypeScript/JavaScript
source files and ten manifests/configuration/package files. The app manifest
contains ten page entries, including the built-in not-found page, and three
handler entries, including a metadata route. Server-action maps and middleware
maps are empty. These observations do not establish that authentication,
mutations or external effects are absent. Content/MDX, dependencies, dynamic
execution and third-party widgets are outside this source-file review.

Inspection identifies a search GET handler and analytics POST/fetch paths.
The installed build has no standalone bundle. A disposable runtime copies
**354 regular build files, 17,173,228 bytes**, excluding build cache/dev trees.
Three relative dependency symlinks are preserved only after verifying that
their resolved targets and sandbox paths stay within the application's
separately read-only dependency tree. Source build hashes and link targets are
checked again after execution. No application build/install command is run.

Installed Bubblewrap runs as the unprivileged account in a new network namespace
with only loopback. The worker and Next.js/Zubio share that isolated namespace.
Application dependencies, source, public files, content and required config are
read-only; the build copy, caches, runtime and TLS material are disposable.
Production environment files, home directories and service sockets are not
mounted. Exactly seven environment values are checked: explicit PATH, NODE_ENV,
HOME, telemetry disablement, fixture HOSTNAME, locale and sandbox-generated PWD.
No production credentials are supplied. Missing integration credentials and
network isolation intentionally change the integration environment; this is
not acceptance of analytics, comments, subscriptions or other external services.

The final 54-file capture and selected original process/package/build metadata
match before and after. This is not complete dependency or in-memory-code
attestation, and it does not refresh historical Apache include/module policy.
The existing production application and listeners remain running unchanged.

## Bounded results

Use a handwritten three-path allowlist at `public.test`: root, one captured
asset and the inspected search endpoint; deny other paths. This is native
staging policy, not a conversion or production-authority compatibility claim.
Full Zubio preflight passes. TLS clients verify the fixture certificate and
hostname and require TLS 1.3 with the requested H1/H2 protocol. No redirects,
retries, credentials or ambient proxies are used.

| Case | Direct origin | Zubio H1 and H2 |
|---|---|---|
| Root page | 200, 136,896 bytes | Exact status/body match. |
| Captured asset | 200, 67,659 bytes; captured asset hash matches | Exact status/body match. |
| Search without query | 400, JSON error | Exact status/body match. |
| Search with unique absent term | 200, empty JSON array | Exact status/body match. |
| Unlisted path | Not sent upstream | 403, empty body on each protocol. |

The [14-row export](MVP_UAT_NEXTJS_ISOLATED_RESULTS.csv) separates direct and
frontend observations. Each curl exchange creates one frontend connection;
this does not test frontend connection reuse or H2 multiplexing. Native pools
independently record three connects, five reuses and eight completed upstream
responses. Eight requests are admitted/completed; the two denied requests are
rejected before admission. No active/partial requests, spool reservations,
waiters or connect failures remain. Three idle connections and 589,824 buffer
bytes remain in the live pools before shutdown; all owned processes then stop.

Keep failed fixture attempts. The first copy rejects the dependency links;
qualified confined links resolve that fixture limitation. Environment bootstrap
attempts fail before serving until the explicit environment includes the
sandbox's PWD. The first proxy run passes all ten response checks but fails an
incorrect ten-admitted-request expectation. Correct it to the documented
[admission counter scope](CONFIGURATION.md#initial-runtime), retaining both
denied wire observations and all body/protocol assertions; the full final run
passes with additional pool checks.

Zubio exits zero and the disposable Next.js process stops. Every owned staging
tree is removed; a fresh query finds zero matching trees or sandbox workers.
Tool hashes, controllers, captured inputs, failed/final results and cleanup are
protected under ignored `private/mvp-acceptance-c77e42a/nextjs-workflows/`.
Final result SHA-256:
`1e2e6ffba8d63e2d0435a84588e535172e82f8b385eccb77550bb4286cc01dba`.

## Remaining acceptance work

The disposable build supports the remaining workload corpus.

[The subsequent search/article corpus](MVP_UAT_NEXTJS_SEARCH.md) now passes
complete positive search results, encoded query semantics and article/deep-link
HTML/HEAD/RSC protocol checks over H1/H2. Browser interactions and delivery
timing remain separate from those observations.

- Browser hydration, deep links, internal navigation, search with real results,
  query changes/cancellation and client-side sorting/filtering.
- Controlled analytics and third-party widget fixtures; decide authentication,
  form/action and WebSocket applicability from actual behavior and integrations.
  Empty action/middleware maps alone cannot make these gates not applicable.
- Actual incremental delivery, cancellation, lifecycle/restart and mixed-load
  resource qualification under agreed budgets.

The historical upstream unsatisfiable-range 500 remains a failed application
expectation in [the earlier corpus](NEXTJS_READONLY.md); this run does not
exercise or clear it. The unclassified CoreX H2 probe, independent security
review and final deployment/cutover gates also remain open. This preparation
adds no MVP feature or Apache compatibility requirement.
