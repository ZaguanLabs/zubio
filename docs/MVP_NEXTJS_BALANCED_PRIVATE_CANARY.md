# Current Next.js profile: private Apache balancing

29 October 2026. **The private Next.js backend now retains the current source's
four-member Apache balancing profile.** Scoped H1/H2 page/asset checks and an
exact private configuration inverse pass. No Zubio feature or importer changes.
Public routing, original vhosts and application processes are unchanged.

Use fixed source `72d2562`, reproduced executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
This follows the [host-drift finding](MVP_HOST_REVALIDATION.md), preserving the
[earlier single-member record](MVP_NEXTJS_PRIVATE_CANARY.md) as history.

## Current source and serving baseline

Read the selected public TLS vhost, existing owned private backend and installed
manifest. The selected source defines four fixed loopback members, equal weights,
by-request scheduling and its existing failure-status policy. Inspect the actual
four listeners/processes before qualifying application responses.

The first baseline stops before HTTP requests because one captured process no
longer exists. Preserve that failure. A fresh inspection and baseline in the same
session retain process/build guards throughout the successful run; no application
restart or automatic request retry is performed by the test client.

All four members return the same root-page title, visible-text counts, ordered
links, assets and forms. Eight sampled assets match exact files in the current
retained release on **every member**. Two normally verified direct-origin root
controls match the same contract: **38 baseline requests** in total. Preserve
actual process identities, retained-release metadata and asset hashes privately.
The working-tree `.next` marker alone is not the serving-build identity. These
checks associate the sampled content; they do not prove arbitrary backend state
or complete replica equivalence.

## Private change and native validation

Change only the owned private Apache backend and its corresponding installed
manifest line. Preserve the existing loopback listener, public authority, HTTPS
interpretation, forwarding reconstruction and explicit fallback. Give the private
balancer its own name; retain the source's four targets/weights/scheduler/failure
settings. Append the selected worker name to the existing private log, which
contains address/status/byte count and no URL, query, cookie or authorization data.
Apache documents this worker variable as the selected worker's name.
[Balancer environment variables](https://httpd.apache.org/docs/2.4/mod/mod_proxy_balancer.html#environment).

Validate the complete installed baseline and inverse natively. For the candidate,
use an owned preview main file and sorted configuration links, replacing only the
selected fragment and relocating its logs. Native candidate syntax passes; remove
the preview. Guard all 147 included-file hashes, Apache executable/master and
actual application process/release identities before changing the owned files.

## Forward, inverse and final forward

The existing private Apache reload authorization covers this scoped operation.
Atomically publish the private fragment and matching manifest, validate and reload
Apache gracefully. Complete these phases:

| Phase | Observed result |
|---|---|
| Balanced forward | 24 verified H1/H2 requests: eight root pages total plus eight assets per protocol; root contracts and exact asset bytes/type match. Private logs contain exactly 24 successful requests, six for each member |
| Exact inverse | Restore original private fragment/manifest bytes, validate/reload, require H1/H2 root contracts through the original single-member endpoint |
| Final balanced forward | Reapply the reviewed balanced fragment/manifest, validate/reload and repeat all 24 checks; again six logged requests per member |

There are **50 candidate requests** across these phases, plus three normally
verified direct-origin root controls. Apache's master remains unchanged across
the three graceful reloads; the four application process/release guards remain
stable. The Zubio unit stays at generation 1; no binary/configuration/certificate,
unit or application restart occurs. No failure-status injection, authenticated
write, failover/replay or production-capacity claim is made by this GET cohort.

## Final state and limits

Fresh native include membership and all current hashes match the expected set:
147 files, with only the owned private fragment changed from the pre-operation
snapshot. Installed manifest verification passes. All five canaries report ready,
generation 1, zero automatic restarts and unchanged fixed binaries. Fresh verified
root requests return their expected statuses: four 200s and the Nextcloud 302.
These are root smoke checks, not full acceptance for the other applications.

Preserve a failed finishing helper that assumes a single hostname in every native
name list; it stops before staging deletion. Correct it to select the first
configured hostname for the smoke request without modifying aliases/configuration.
Verify original backup hashes and the final result, then remove the owned root
staging directory. No key material is uploaded or copied into this evidence.

Current private operation/inverse instructions and sealed receipts are under
`private/mvp-nextjs-current-profile/`. The earlier browser/application results
retain their old build scope. A later [current browser repeat](MVP_NEXTJS_CURRENT_BROWSER.md)
passes trust controls, four public navigations and observed static-asset/source
checks. Authenticated workflows, wider
assets/routes, earlier encoded-separator/RSC exclusions, accepted load budgets,
independent review and public release gates remain open. This is category 2
qualification through existing Apache fallback; it adds no native balancer or
conversion prerequisite to the feature-complete source MVP.
