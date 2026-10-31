# Private canaries on fidelity

27 October 2026. The owner has selected five real test sites: static HTML,
Astro static HTML, Next.js, Nextcloud and PHP. Their domain mapping and current
configuration observations stay in protected
`private/mvp-acceptance-72d2562/production-canary/`.

**Current state (31 October): the five selected workloads have private profiles;
no public switch.** The PHP selection is now the staging Laravel application,
served through a new private Apache backend that retains its front-controller
and access policy. Its new frontend uses the locked Zubio account and existing
sandbox/finite limits. The earlier native PHP profile remains running as separate
historical evidence; it is no longer the selected PHP acceptance target.

All five selected frontends now run the [B4 cookie-fix build](MVP_UAT_SPLIT_COOKIES.md).
Owner Nextcloud login and a disposable browser file workflow pass. Staging root,
Gigs, two assets, the application's same-origin login redirect and `.user.ini`
denial match direct Apache over H1/H2; Brave home/Gigs navigation passes. Some
application links point at the production sibling and leave the staging route;
do not mistake those for private staging coverage. The owner reports the usual
staging workflow works. Broader integrations and any required external sync-client
workflow remain separate qualification.

Installation adds exactly one private backend to 147 unchanged Apache inputs,
with native syntax/unit checks before the already-approved graceful reload. A
new-directory umask error initially prevents frontend start; correcting only
its two root:zubio configuration directories to intended 0750 resolves it. The
original Apache/FPM master identities remain unchanged. Temporary uploaded test
key/staging copies are removed. No original application/FPM configuration, socket
ACL or public route changes. Detailed inputs/inverse are protected under
`private/mvp-staging-php-20261031/`; current Brave access is in
`private/mvp-brave-uat-20261031/CURRENT_ACCESS.md`.

The records below retain the earlier target selection and artifact identities.
[First-site activation](MVP_FIRST_PRIVATE_CANARY.md) and
[actual Astro qualification](MVP_ASTRO_PRIVATE_CANARY.md) and
[actual Next.js qualification](MVP_NEXTJS_PRIVATE_CANARY.md) and
[actual PHP qualification](MVP_PHP_PRIVATE_CANARY.md) and
[deployed Nextcloud qualification](MVP_NEXTCLOUD_PRIVATE_CANARY.md) supersede their
preparation-only states. The first canary now uses the
[dedicated locked service account](MVP_SERVICE_IDENTITY.md); its control command
requires `sudo -n -u zubio`. The other four profiles retain their existing test
identities. No public switch follows from this account change.
The [29 October revalidation](MVP_HOST_REVALIDATION.md) finds changed Apache and
production Next.js routing. All five units report ready, but the single-member
Next.js private backend is unqualified for the new complete four-member profile.
Retain earlier application results with their original environment identities.
The subsequent [balanced private update](MVP_NEXTJS_BALANCED_PRIVATE_CANARY.md)
now retains that source profile and passes scoped current serving-build/content,
H1/H2, private worker-distribution and exact inverse checks. Wider current
browser/workflow acceptance remains open. A later
[current Next.js browser repeat](MVP_NEXTJS_CURRENT_BROWSER.md) closes its four
public navigation flows and observed asset checks; authenticated and wider
integration acceptance remain open.
Each target's HTTPS root passes normal certificate verification and negotiates
H2. Four return 200; Nextcloud returns 302, which is recorded without following
the redirect or supplying credentials. [Five redacted observations](MVP_CANARY_BASELINE.csv)
are reachability baselines, not full application acceptance.

Twelve candidate configuration files are read without changes. Exact literal
name matching finds an HTTP and HTTPS vhost for each target. Each observed HTTP
vhost contains an explicit HTTPS redirect. These text observations do not prove
merged policy or a usable private backend. Pointing Zubio at the ordinary HTTP
listener could create a redirect loop; qualify a dedicated private Apache HTTP
endpoint before the first Zubio → Apache deployment.

## Deployment sequence

| Order | Workload | Acceptance focus |
|---|---|---|
| 1 | Static HTML | Root/assets, MIME/cache/validators/ranges, redirects and protected paths; first native-handler candidate after the proxy canary |
| 2 | Astro HTML | Generated routes/assets, links and error behavior; private fallback qualified, native policy gaps remain explicit before accepting a native static deployment |
| 3 | Next.js | Private public-page/assets/navigation checks pass against the actual backend; authenticated workflows and applicable full streaming/upgrades remain open |
| 4 | Staging PHP/Laravel | Private Apache fallback retains application policy; pages/assets/login redirect/denial and Brave home/Gigs navigation pass. Owner reports the usual staging workflow works. Broader integrations remain separate; earlier native PHP-FPM evidence stays historical. |
| 5 | Nextcloud | B4-fixed private login and browser upload/download/rename/delete pass; public/login/assets/DAV-denial and backend inverse retain their scoped records. External sync-client and overall owner acceptance remain open. |

Earlier fixed-binary fixtures prove capabilities within their recorded scopes.
They do not automatically qualify these newly selected deployment profiles.
Full automatic Apache conversion and native Nextcloud hosting remain unnecessary.

## First deployment deliverable

Prepare one persistent private canary using the pinned
[fixed binary](MVP_FIXED_CANDIDATE.md), a non-root service identity, bounded
runtime/resources, a loopback TLS listener and explicit client trust. Record
the exact executable/configuration/TLS identities and stop/rollback commands.
Keep the private controls and application storage separate.

For Zubio → Apache, prepare the concrete private Apache endpoint and source-bound
configuration diff first. Preserve the site's security policy, public Host and
HTTPS interpretation; test redirects/cookies and body behavior end to end.
Validate the daemon configuration and the complete inverse before authorizing
an existing-service reload. Existing port-80 redirects are not qualified backends.

Then run native `check`/`doctor` under the chosen identity, start the private
service and compare the first site's explicit corpus against Apache. Hand the
owner connection instructions and private status/log/stop access for interactive
UAT. Extend one profile at a time; use disposable accounts/data for stateful work.

**Current next step (31 October):** use the existing five private profiles for
[essential functional acceptance](MVP_UAT.md#essential-functional-acceptance),
including the authorized PHP and Nextcloud workflows. No further benchmark or
load-target decision is required. Record actual failures; implementation remains
closed unless an original-feature defect is reproduced. Controlled deployment
and rollback follow acceptance; performance/capacity work comes last.

The original estimate was one focused deployment session for the first private
canary, subject to that backend and access validation. Public canary traffic additionally
requires the final certificate/listener/renewal arrangement, independent review,
an authorized concrete switch/inverse and agreed observation windows. No public
cutover date or whole-host Apache replacement is established by this plan.

## Prepared first-site configuration and activation

The protected `private/mvp-canary-site1/` proposal contains the actual first
site's backend diff, Zubio configuration, systemd unit, separate test PKI,
six-file upload set with checksums, and activation/complete inverse runbook.
It uses the reproduced fixed executable, not a new application build. The local
CA private key and all production certificate keys are excluded from the upload.

| Component | Proposed private arrangement |
|---|---|
| Frontend | Zubio TLS on `127.0.0.1:18443`; explicit client trust in a separate test CA |
| Backend | Dedicated Apache HTTP vhost on `127.0.0.1:18081`, using the actual site's TLS-vhost application/access directives |
| Service | Existing non-root test identity, shipped sandbox with concrete paths, private runtime and bounded limits; start without enabling at boot |
| Certificates | Separate fourteen-day test leaf; expected short-expiry doctor observation, no production renewal claim |
| Inverse | Stop the new unit, verify installed-file hashes, remove only the new Apache fragment, validate/reload Apache, then remove owned files after health/socket checks |

An earlier proposed backend port is already occupied by a non-loopback Apache
listener; leave it untouched. Both replacement proposal ports are free during
preparation. On fidelity, full native `check` and `doctor`, `systemd-analyze
verify`, and Apache baseline/candidate syntax checks all pass in a relocated
temporary tree. Apache checks retain the verified running master's invocation
argument and evaluate the candidate in the complete installed configuration.
Removing the explicit candidate include returns to the baseline syntax input.
The temporary tree is removed, the selected source hash and Apache unit identity
are unchanged, and neither proposed port is bound. Protected receipts retain
these assertions and their limits.

This is configuration preparation, not serving or rollback rehearsal. Final-path
permissions, systemd execution, binds and effective inherited/`.htaccess` HTTPS
policy require actual checks after activation. Retaining vhost text alone does
not prove compatibility. Before the existing-service reload, recheck all guards
and review pending Apache changes: a reload applies the complete current disk
configuration. Do not infer equivalence to the running configuration from syntax
success. No access rule, redirect or assertion is relaxed to obtain a pass.

The owner subsequently approves the Apache reload. Install only new canary files,
validate their final paths and activate the dedicated backend/new Zubio unit.
Actual checks identify an HTTP directory redirect; correct only the private
vhost's canonical HTTPS origin using Apache's documented TLS-offload setting and
revalidate/reload. A direct-origin comparison now passes 30 observations, with
eight further validator observations and three normal browser-trust controls.
Retain the original public-edge differences: Cloudflare changes cache/ETag
headers. Do not treat the edge as an unmodified direct-Apache baseline.

The [actual deployment record](MVP_FIRST_PRIVATE_CANARY.md) provides the owner
launcher, current protected configuration/inverse identities and remaining
qualification. The unit stays active, disabled at boot; temporary staging and
local browser/tunnel actors are removed. The complete inverse includes an Apache
reload when removing the new backend and remains unrehearsed. No public switch
or original vhost edit occurs. The second site's
[private Astro canary](MVP_ASTRO_PRIVATE_CANARY.md) subsequently passes its actual
build/browser corpus while preserving unsupported native policy through Apache.
The [actual Next.js canary](MVP_NEXTJS_PRIVATE_CANARY.md) also passes scoped
public-page/assets/browser checks. Its encoded-separator compatibility difference
remains explicit. The [native PHP canary](MVP_PHP_PRIVATE_CANARY.md) subsequently passes anonymous
login/session/assets/browser and private stop/start checks against the existing
FPM Unix socket, without an Apache reload or socket ACL change. Owner acceptance,
authenticated workflows follow separately. The [deployed Nextcloud canary](MVP_NEXTCLOUD_PRIVATE_CANARY.md)
now also passes public/login/assets/DAV-denial checks and a private backend
removal/restoration rehearsal. All five are available for scoped owner UAT;
authenticated/sync/load and public release gates remain open.
