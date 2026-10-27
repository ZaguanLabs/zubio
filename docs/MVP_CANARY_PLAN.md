# First private canary on fidelity

27 October 2026. The owner has selected five real test sites: static HTML,
Astro static HTML, Next.js, Nextcloud and PHP. Their domain mapping and current
configuration observations stay in protected
`private/mvp-acceptance-72d2562/production-canary/`.

**Current state: targets baselined; no persistent canary or public switch yet.**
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
| 2 | Astro HTML | Generated routes/assets, links and error behavior; second native static candidate |
| 3 | Next.js | Real navigation/assets/API/auth and applicable streaming/upgrades; bind this target's actual backend before native proxy acceptance |
| 4 | PHP | Identify approved entry points and actual workflow; validate forms/session/uploads with disposable data before native FPM acceptance |
| 5 | Nextcloud | Keep Apache as the application backend; validate login/DAV/uploads, merged trust and relevant clients with an isolated account/data set |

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

The estimate is one focused deployment session for this first private canary,
subject to that backend and access validation. Public canary traffic additionally
requires the final certificate/listener/renewal arrangement, independent review,
an authorized concrete switch/inverse and agreed observation windows. No public
cutover date or whole-host Apache replacement is established by this plan.
