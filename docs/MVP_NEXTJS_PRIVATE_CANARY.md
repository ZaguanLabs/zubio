# Actual Next.js site: persistent private canary

27 October 2026. **The third owner-selected site is running privately on
fidelity through Zubio → Apache → its actual Next.js backend.** The blog and
Astro canaries remain active. Public traffic continues through Cloudflare/Apache;
owner acceptance and public rollout remain open.

**29 October update:** [host revalidation](MVP_HOST_REVALIDATION.md) finds that
production now uses four Apache-balanced members while this private endpoint
still selects the original member. Its readiness is not qualification of that
changed complete profile; preserve the earlier serving-build and source scope.
The later [balanced private update](MVP_NEXTJS_BALANCED_PRIVATE_CANARY.md) now
supersedes that single-member deployment: current four-member sampled content,
H1/H2 checks, observed private worker distribution and exact inverse pass.
Earlier browser/workflow results retain their original build scope.
A later [current browser repeat](MVP_NEXTJS_CURRENT_BROWSER.md) now passes the
four public navigation flows and observed assets on the balanced private profile,
with retained trust controls and separate direct-origin evidence.

Use the reproduced fixed source `72d2562`, executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
No runtime, importer, dependency or existing test changes occur.

## Deployment and application identity

Extract only the selected main TLS vhost. Its source file also contains an
authentication sibling; that sibling is excluded and its original configuration
remains untouched. Retain the main application's proxy directives, Host handling
and Apache fallback. The app and its process manager are not restarted.

The working-tree build is not the serving release. Resolve the bounded deployment
text markers and retained release, then associate all 58 sampled public assets
with exact release-file hashes. Pin process/start identity, selected framework
metadata, release markers and build manifests before/after testing. The process
self-reports Next.js 16.4.0; this is identity evidence, not framework security
approval or proof of every loaded server module.

| Component | Actual arrangement |
|---|---|
| Frontend | TLS on `127.0.0.1:18445`, separate fourteen-day test leaf for primary/alias, profile-local private CA trust |
| Backend | New Apache HTTP vhost on `127.0.0.1:18083`, forwarding to the selected existing Next.js process |
| Forwarding | Loopback-only remoteip trust, regenerated client address and explicit HTTPS/Host metadata; automatic duplicate proxy headers disabled |
| Service | `zubio-canary-site3`, fixed executable and shipped sandbox, existing non-root test identity, bounded private limits, disabled at boot |
| Existing host | All 143 pre-existing Apache include hashes and master/unit identity unchanged; earlier canary installed manifests and generations preserved |

Prepare the concrete diff/inverse and validate full-context Apache syntax before
installing the new live include. Validate final paths, native check/doctor, unit,
installed hashes and guarded application identity before the approved graceful
Apache reload and new-unit start. Verify loopback-only listeners, running binary,
sandbox, effective forwarded address and spoofed forwarding removal. No production
key is copied; the local CA private key is never uploaded.

## Qualification and explicit limits

| Check | Result |
|---|---|
| Public HTTP | Nine pages and 58 referenced assets over H1/H2; 142 compatible observations, 300 HTTP requests |
| Dynamic pages | Two independent origin controls per page; compare exact normalized text multiplicities, title, links, asset references, forms and selected representation/security headers |
| Asset identity | Exact origin/candidate/release-file bytes for all 58 sampled assets |
| Additional boundary | Four HTTP requests establish an encoded-separator difference: original 404, candidate 400; explicitly unqualified |
| Browser trust | Three fresh-profile controls: reject without CA, verified TLS 1.3/H2 with profile-local CA, reject again without CA |
| Navigation | Four trusted clicks through public discovery pages, changed rendered content/URL and fresh secure component-tree prefetch responses; no full-document navigation for those flow paths |
| Final state | All three services ready; third generation 1, zero restarts; idle resource counters and partial responses zero at final qualification sampling |
| Evidence cleanup | 1,305 exported files/22,999,624 bytes verify; both owned staging trees and temporary uploaded leaf-key copy removed; deployed leaf intentionally retained |

The page shuffles card order independently. Exact cross-request HTML hashes are
therefore not a valid equivalence assertion; retain both original controls and
their bodies. Static assets keep exact byte comparisons. The direct Apache TLS
origin preserves normal public Host/SNI and certificate verification; Cloudflare
is a separate edge baseline.

Keep the failed helper attempts. A caller initially requests a metadata read
limit above the existing reader's 2 MiB cap, after 18 page observations pass.
The continuation uses the correct cap and pins/reuses those individually passed
observations; it does not relabel the failed whole report. The 304 HTTP requests
above count that predecessor's 54 requests once, plus 250 continuation requests.

The first browser attempt cannot establish fresh network provenance for a later
component response. Preserve its failure; the exact cache layer is not proven.
A separate transport qualification disables cache and bypasses service workers,
retaining strict peer/TLS checks. It passes four clicks and small component-tree
prefetch responses, not full navigation component-payload equivalence. An extra
non-prefetch replay receives an original 307 redirect and remains unqualified.
The controlled root screenshot is inspected. The launcher headless check passes;
the ordinary GUI wrapper is not independently visually reviewed.

Apache's encoded-slash setting does not override Zubio's strict frontend path
guards. Do not call the observed difference compatible or weaken those guards.
Broader legacy compatibility remains post-MVP work. Some discovery headings
render upstream translation placeholders; they do not establish a Zubio defect.

Account/login, business writes, booking/payment, authenticated realtime/upgrades,
complete PWA/offline behavior and owner acceptance remain open. Controlled browser
tests fence those actions and external resources. Configuring upgrades does not
establish application-level WebSocket acceptance. Protected identities, raw
responses, failed attempts and export/cleanup manifests remain in
`private/mvp-canary-site3/`.

## Owner access and remaining work

From this workstation's repository root:

```sh
python3 private/mvp-canary-site3/open-browser.py
```

The launcher creates its own SSH forward and disposable Chrome trust database.
Closing that window removes local access; all three server canaries remain
running. Protected `BROWSER_ACCESS.md` provides manual curl, status/log access
and scope limits. Stop only this private unit with:

```sh
ssh -x fidelity 'sudo -n systemctl stop zubio-canary-site3'
```

The complete backend-removal inverse is prepared and remains unrehearsed.
Continue owner acceptance, agreed stateful fixtures, PHP/Nextcloud profiles,
accepted workload budgets, final public trust/identity/renewal, independent review
and an authorized public switch/inverse/observation. This milestone adds actual
profile qualification to the feature-complete source MVP.
