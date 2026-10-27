# Actual Astro site: persistent private canary

27 October 2026. **The second owner-selected site is running privately on
fidelity through Zubio → Apache.** The existing blog canary remains active and
unchanged. Public traffic continues through Cloudflare/Apache; owner acceptance
and public rollout remain open.

Use the reproduced fixed application source `72d2562`, executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
No runtime, dependency, importer or existing test changes occur.

## Policy decision and deployed arrangement

The current TLS vhost points to the actual deployed Astro build. Its port-80
redirect vhost points elsewhere; using that older document root would test the
wrong application. Inspect the TLS source and actual build without modification:
104 regular files/20,452,656 bytes, no symlinks, special files or observed
`.htaccess` files. Record inherited global policy separately.

The native static profile does not express every original filename denial
(including `.save`, `.log`, non-dot `.env` and `.sql.gz` suffixes), directory
listings or global aliases. **Do not call that policy compatible or relax it.**
Retain whole-site Apache fallback for this profile. Broader conversion/policy
expressiveness remains post-MVP work; it is not a missing server feature or a
requirement to finish automatic fidelity conversion. Native publication still
needs an explicit reviewed policy/deployment decision before it can be accepted.

| Component | Actual arrangement |
|---|---|
| Frontend | Zubio TLS on `127.0.0.1:18444`, separate fourteen-day test leaf for primary name and alias, explicit profile-local test CA trust |
| Backend | New Apache HTTP vhost on `127.0.0.1:18082`, original application/access directives and explicit canonical HTTPS origin |
| Client identity | Loaded Apache remoteip module accepts regenerated X-Forwarded-For only from the loopback proxy; controlled effective-address and spoof-removal checks pass |
| Service | `zubio-canary-site2`, same fixed executable and shipped sandbox, existing non-root test identity, small private resource caps, disabled at boot |
| Existing host | Original vhost files and 142 previously included configuration hashes unchanged; Apache master/unit identity unchanged after one graceful reload |

Prepare the concrete backend diff, final-path native check/doctor, unit/native
Apache validation and complete inverse before activation. Continue the approved
selected-site private-canary work using the existing Apache reload authorization.
Only new Astro canary files/listeners are installed. No production certificate
key is copied; the local CA private key is never uploaded. The blog's generation,
installed hashes, readiness and actual root body remain unchanged.

## Actual-build and browser results

| Qualification | Evidence |
|---|---|
| HTTP corpus | 312 observations/622 HTTP requests pass across H1/H2 against the direct TLS Apache origin; 86,317,612 body bytes checked |
| Build identity | All 104 file hashes/metadata verify before and after; every file body, including the complete 16,890,228-byte video, matches its source |
| Behavior | File/directory routes, Apache listings, primary/alias Host/SNI, MIME/representation headers, full/ranged bodies, validators, inherited filename denials and unknown-host rejection pass |
| Browser trust | Three fresh-profile controls pass: reject without CA, load with profile-local trust over loopback TLS 1.3/H2, reject again without CA |
| Actual clicks | Docs, Blog, Changelog and Linux download links pass through trusted mouse events; private landing responses retain the real default-port origin and verified TLS/H2 |
| Isolation | Wrong-site SNI fails in both directions between the blog and Astro listeners |
| Cleanup | All 2,506 exported files/87,666,413 bytes verify without private-key payloads; owned staging/test-key copy and local test profiles/tunnels are removed; both services remain active |

The initial browser report remains failed: its helper incorrectly expects the
Linux download landing page to remain open. The pinned HTML instead declares an
immediate external release-page refresh. Preserve that failure and source hash;
the corrected check keeps the trusted click and verified private landing response,
requires the exact declared external GET handoff and blocks that request before
fetching externally. No application or existing test changes are made.

Browser controls fence media, external/CDN and non-read-only requests. Full video
and byte ranges are checked separately through curl. External release downloads
and full browser media playback are not claimed. Inspect the controlled root
screenshot; it demonstrates the scoped page rendering, not complete client or
application acceptance. Direct-origin checks keep normal chain/name validation
and preserve original public Host/SNI; the Cloudflare edge is a separate health
baseline rather than an unmodified Apache representation.

Protected configuration, source-bound policy observations, raw results, both
browser attempts and export/cleanup manifests live in
`private/mvp-canary-site2/`. Earlier blog/certificate-rehearsal evidence manifests
still verify unchanged. Native policy gaps remain explicitly unqualified.

## Owner access and remaining work

From this workstation's repository root:

```sh
python3 private/mvp-canary-site2/open-browser.py
```

The disposable Chrome launcher maps both configured names through its own SSH
forward and private CA database. Closing the window removes that local access;
the two server canaries keep running. Use the existing blog launcher separately.
The adapted GUI wrapper is not independently visually reviewed; controlled
browser navigation and alias HTTP checks have the scopes recorded above.
Protected `BROWSER_ACCESS.md` supplies manual curl, status, log and inverse details.
Stop only the Astro unit with:

```sh
ssh -x fidelity 'sudo -n systemctl stop zubio-canary-site2'
```

Complete backend removal/reload remains prepared and unrehearsed. This private
test identity/certificate arrangement does not establish production identity,
renewal or a final Cloudflare/client trust chain for every profile. Continue with
the selected Next.js/PHP/Nextcloud workloads, owner acceptance, agreed budgets,
independent review and authorized public switch/inverse/observation. The source
MVP stays feature-complete for UAT; this adds actual profile qualification.
