# Actual Next.js browser workflows

27 October 2026. **18 desktop UI checks pass: nine against the direct disposable
origin and nine through the unchanged MVP.** Ten browser search responses also
match complete expected objects. This qualifies the recorded navigation/search
corpus; production profile, integrations and wider acceptance remain open.

A subsequent [HTTPS/H2 run](MVP_UAT_NEXTJS_HTTPS.md) qualifies the same selected
workflows with verified TLS 1.3 and isolated certificate controls. The H1 results
and failed attempts below retain their original identities and scope.

Application revision `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`; reproduced
executable SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
No server, existing test, dependency or security-invariant change.

## Browser and fixture

The managed browser has no connected backend. An owned headless fallback uses
installed Google Chrome 156.0.8078.4 beta and Node 24.20.0, with a fresh temporary
profile and explicit environment. No package or extension is installed, existing
profile opened, credential supplied or global trust setting changed. A separate
smoke test reports namespace and Seccomp-BPF sandboxing enabled and passes DOM
interaction/cleanup. Sandbox-disabling flags are absent.

Use the same copied actual Next.js 16.3.4 build as earlier isolated checks:
354 regular build files/17,173,228 bytes and three validated dependency links.
Original application inputs are read-only; production environment files, sockets
and data are absent. The app runs in its loopback-only network namespace with
seven checked fixture environment values. An owned pathname-socket bridge and
SSH forwards expose the direct origin and native frontend to the local browser.

Browser-page HTTP requests are restricted to the selected fixture origin;
third-party page HTTP requests are blocked before dispatch. Eighteen fenced requests
remain explicit; external widgets/providers are not qualified by this corpus.
The local browser keeps its default sandbox; it is not described as sharing
the app's network namespace. Both browser paths use **plain HTTP/1.1** with
`public.test` resolved within the owned browser. Existing TLS/H2 results retain
their separate scope; this run adds no browser TLS/H2 claim.

## Checked behavior

Derive exact search expectations from the pinned 55-entry public index,
SHA-256 `8fcd82dac2cb451fd9728d31f95fe94185b45869fbecb2bac8640de23e5f1c37`.
Use native browser mouse/keyboard input. Before application navigation, controls
verify repeated ASCII/Unicode replacement, selected input ranges and trusted
input events. The app's actual handlers fetch its actual search API.

| Check, repeated on both paths | Required observation |
|---|---|
| Root → search | Click the rendered link and reach the actual search input |
| Exact-title search | Render the complete ordered expected title/path list |
| Unicode search | Same assertions for a Unicode context meeting the UI's three-character minimum |
| No-result search | Successful empty API result and no result cards |
| Two-character query | Empty cards and no search API request |
| Repeat positive search | Replace prior text and render the expected result again |
| Result → article | Click the rendered result and require its exact article H1 |
| Browser back | Return through browser history to the search interface |
| Query deep link | Open the query URL; require its input value and result list |

[18 UI rows](MVP_UAT_NEXTJS_BROWSER_RESULTS.csv) and
[ten API rows](MVP_UAT_NEXTJS_BROWSER_API_RESULTS.csv) retain separate scopes.
Every API response has status 200 and complete object/type/value equality with
the independent index expectation. Both flows have zero uncaught page exceptions.
Two document responses per flow cover the initial load and explicit deep link;
the corpus also exercises client-side input and browser history navigation.

For the proxy flow, observed scripts/styles succeed; observed shared
public-resource paths have the same statuses as the direct control. Resource
counts can differ because the fixture deliberately denies unselected routes.
[The response groups](MVP_UAT_NEXTJS_BROWSER_RESOURCES.csv) retain **27 Fetch
403s** for that allowlist and **four manifest 404s per flow**. The upstream
manifest failure remains an application observation, not a valid-manifest claim.
Screenshots are protected evidence, not committed application content.

## Retained failures and corrected test profile

The first run verifies one real positive result, then fails replacing the query
in the direct-origin control. Preserve it failed. Correct native selection,
focus/range checks and scroll positioning; the repeated trusted-input control
then passes. No application state setter or success assertion is substituted.

The second run passes all nine direct UI checks. Its proxy run fails with an
omitted public script, intentional unselected-path Fetch denials and a search 503. Verify the
script beneath the original app's public directory with a bounded stable read.
The original eight-slot global upstream budget was shared by isolated route
pools; its counters are consistent with insufficient fixture headroom. The
failed run lacks a contemporaneous allocation trace and stays failed.

The final run adds only that exact verified public asset and uses 24 global
upstream slots, four connections/one idle per route pool, eight waiters and
16 MiB buffers. Add bounded status snapshots and resource-status assertions.
The same core UI/API assertions pass. This changes a disposable native profile,
not server defaults, original tests, protected namespaces or source compatibility.
These are test bounds, not accepted production budgets.

## Accounting, identity and cleanup

Native counters reconcile 68 admitted/completed responses, zero partials,
17 connects and 51 reuses. Active requests, spool and pool waiters return to
zero. Nine live idle connections/1,769,472 buffer bytes remain before shutdown.
Across 145 snapshots, sampled upstream connections peak at nine, buffer
reservation at 3,145,728 bytes and active requests at one; spool remains zero.
This is neither a concurrency/capacity benchmark nor continuous peak proof.

All 55 selected source/index/configuration records, original process/package/
build metadata, 354 build files, three links and the additional public asset
match before/after. Chrome and Zubio exit zero; the disposable app and relays/
tunnels stop and temporary roots disappear. Fresh local/remote
checks cover all three attempts and find no owned browser/fixture workers or
runtime/profile roots. Production services and files remain unchanged.

Protected tools, controls, screenshots, failed/passing results and guards are
under ignored `private/mvp-acceptance-c77e42a/nextjs-browser/`,
`nextjs-browser-002/` and `nextjs-browser-003/`. Final result SHA-256:
`4bee50d659aa0a2b84d6a07038e9b19e5ca81fc7ffa4e44f3e2021cfb59d579f`.

Remaining: external integrations and applicable auth/forms/cookies/upgrades,
incremental-delivery timing, complete reviewed site policy/client matrix,
workload budgets, independent review and final service/deployment acceptance.
The upstream range failure and initial live CoreX Unix H2 finding remain open.
