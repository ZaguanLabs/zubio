# Current balanced Next.js site: browser qualification

29 October 2026. **The current private canary passes trust controls, four public
browser navigations and observed static-asset checks.** A corrected direct-origin
control passes the same navigations. This follows the
[balanced backend update](MVP_NEXTJS_BALANCED_PRIVATE_CANARY.md); no server,
configuration, dependency or existing test changes occur.

Use fixed source `72d2562`, reproduced executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.

## Isolation and current expectations

The connected browser runtime reports no available instances. Use a separate
owned test harness and fresh disposable profiles; actual browser version is
`Chrome/156.0.8078.4`. No personal browser/profile is controlled.

An owned loopback SSH tunnel reaches the private TLS listener. Process-local
hostname mapping preserves public HTTPS origin/Host/SNI. Import only the public
test CA into the trusted case's disposable NSS database. Direct-origin controls
use normal public trust and their own process-local mapping to Apache. No global
trust, DNS, listener or firewall change occurs.

Guard current include membership/hashes, Apache master/executable, four member
identities, retained-release metadata, manifest and private generation/readiness.
Five normally verified direct-origin GETs establish current root/navigation-page
expectations. Fence browser traffic to approved same-origin GET/HEAD paths;
authentication/private APIs, other methods and external requests are blocked.
Geolocation is denied; cache and service-worker bypass require fresh observations.
These conditions limit application/integration coverage.

## Results

| Check | Result and scope |
|---|---|
| Trust | Untrusted fresh profile rejects the private leaf; trusted profile loads; another untrusted fresh profile rejects again with the expected authority error |
| Root | Expected title/content; secure TLS 1.3/H2 to the private endpoint; screenshot visually inspected |
| Navigation | Four actual clicks to event/festival/artist/venue pages reach current titles/headings at the correct origin, without full-document responses for those transitions |
| Client protocol | Each click has a completed fresh secure H2 tree-prefetch response, 200–204 bytes. Full component replay/wider streaming remain unqualified by these small payloads |
| Candidate assets | 238 completed script/style/font responses, 65 unique paths; all complete, uncached, secure TLS 1.3/H2. Decoded body hashes/lengths match retained-release files |
| Corrected origin assets | 240 completed responses, 70 unique paths, same checks. All 65 paths shared with the candidate have identical hashes/lengths |

Candidate unique assets total 1,859,038 decoded bytes. These are content
observations, not wire-volume/latency/capacity results. Source reads use the app
owner, bounded regular-file reads and no-follow traversal. No authenticated
actions or business-write requests run. No static-resource loading failure is
recorded; client-aborted and explicitly blocked requests remain separate records.

Artist/venue headings expose untranslated labels in both browser paths under the
same fenced conditions. Preserve this observation; rendered content is not owner
acceptance and does not justify a Zubio content correction.

## Failed control, correction and final state

The first direct-origin control completes all four navigation checks but its
aggregate result **fails**: three script responses lack retrievable body captures.
HTTP/TLS metadata is valid; generic protocol errors do not establish their cause.
Retain that result and exact harness.

Add a bounded capture-completion barrier before top-level navigation/stopping and
detailed protocol-error reporting. Keep every original assertion and run one
corrected control in a new profile: it passes. This does not retrospectively
explain the first errors or relabel that attempt successful.

Final include/source/master/member/release/manifest guards pass: 147 inputs,
canary ready at generation 1 and partial counter zero. Fresh local checks prove
all five owned Chrome processes/groups/profiles gone, plus the owned tunnel gone
and its port closed. No daemon reload, deployment change or key upload occurs.

Protected evidence, screenshot, source comparisons and current operator handoff
are under `private/mvp-nextjs-current-browser/`. Owner acceptance, authenticated/
integration workflows, earlier encoded-separator/full-RSC exclusions, accepted
load budgets, independent review and public rollout remain open. This closes a
scoped category 2 browser repeat, not M6 or a source MVP feature gap.
