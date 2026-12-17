# Staged production rollout: 7–9 November 2026

The initial staged deployment ran the identified optimized Zubio daemon and
zubioctl pair on fidelity. Apache retains the public listeners and certificate
termination, and initially forwarded one selected application to Zubio over verified
loopback TLS. The user accepted that application, The Lounge, before expansion.
The first expansion added six applications through native HTTP proxy routes.
A second expansion added the Giggin identity domains and zweb. A subsequent
user correction made the hyphenated identity domain redirect-only. The current
scope is eleven application/API hosts, three additional asset hosts with a
narrow Markdown exception, four native redirect hosts and one canonical redirect
hostname at the public edge. Nineteen TLS sites are configured natively. The
remaining applications retain their existing request paths.

This is a production pilot. It does not establish that all Apache sites have
been replaced or that the Apache migration tool supports every deployed feature.
The 84 previously qualified configuration candidates were private migration and
fixture results; actual application acceptance is tracked separately.

The deployed daemon comes from the reproducible source snapshot
`c59d12807b1d1ee0b34aad912bc33b1116fb300b`. It includes the Actix HTTP framing
security correction documented in [dependency review](DEPENDENCY_REVIEW.md).
Subsequent converter-only development did not change its runtime source.

## Serving and access boundaries

The pilot uses a non-root `zubio` account, an empty capability set, a private
control socket, a loopback-only HTTPS listener and the service filesystem and
resource restrictions. Apache preserves the public Host for backend SNI and
requires certificate-chain, hostname and expiry verification. The bounded chain
verification depth accommodates the observed certificate chain.

The public frontend removes incoming X-Forwarded-For before rebuilding it. The
pilot accepts forwarded identity only from its loopback frontend. This temporary
configuration is not a general policy for moving private-address authorization
or administration routes behind another proxy; those need explicit application
checks. The public frontend retains its original URL access policy.

The native route's request-body ceiling is 16 MiB. WebSocket upgrades are enabled
for The Lounge's Socket.IO transport, and encoded slashes are rejected. These
application-specific settings supersede the imported configuration's non-upgrading
encoded-slash proxy mode. HTTP parsing,
protected-resource admission, upload deadlines, upstream limits and bounded
streaming remain active. No process runs a general Apache configuration
interpreter inside Zubio.

## Certificate lifecycle

The daemon reads controlled copies of the source certificate, key and chain.
A root-owned deploy hook and hourly timer compare the source material with the
active copy. Changed material is copied to a new private generation and checked
as the service user. Only a valid candidate is published through the confirmed
native reload operation. A failed reload restores the previous configuration.
The public Apache frontend is also reloaded when source material changes.

A forced refresh using the existing valid material exercised this publication
path before the public switch. A subsequent unchanged check skipped reload.
The expanded manifest uses distinct scope-specific asset names. The first batch
used 21 certificate, key and chain files across seven applications. The second
used 29 files across ten native TLS sites. The asset expansion used 38 files
across thirteen sites; the redirect expansion used 49 across seventeen. The
orchestrator expansion uses 53 files across nineteen sites. Forced publication
and unchanged-material checks passed for each expansion, with fresh public and
native TLS checks respecting each site's configured protocol policy.

## Qualification and rollback

The private rehearsal compared the current public route, direct native serving
and an owned Apache-to-Zubio TLS frontend. Fresh GET/HEAD responses succeeded,
and the homepage body matched exactly. Protected-resource requests were denied.
The public switch additionally required native request counters to advance,
healthy private status and zero partial responses. An automatic rollback timer
was armed before the change and cancelled only after those checks passed.

The first trial exercised rollback after a verification-script counter assertion
was too strict: early rejected requests do not increment admitted-request counts.
The original public route and previous installation were restored, the assertion
was corrected, and the switch was repeated successfully. This was a verification
harness correction, with no daemon source change.

Private deployment receipts retain the precise application URL, effective unit,
configuration and executable hashes, source-file backups and inverse command.
They contain infrastructure details and are not release artifacts. Restore the
original frontend route before stopping the native service during rollback.

The application check fetched six browser assets successfully and verified
Socket.IO upgrades through the application backend, direct native TLS listener
and public frontend. The frontend explicitly enables the WebSocket upgrade
parameter. This check exposed a gap between private converter qualification and
actual application acceptance; the production configuration was corrected without
a daemon rebuild.

The Lounge has user acceptance. The six new applications passed 198 comparative
HTTP requests covering pages, locale redirects, browser assets, protected paths
and encoded-path probes, followed by public-origin and public-DNS checks. Each
application's native upstream response counter advanced during the public
verification. The daemon process stayed unchanged; configuration and certificate
publication used confirmed native reloads. Interactive application workflows
remain a separate acceptance step.

The six additions are Agents of Games, AI Muse, ClawCast, Immigration Guide,
Zaguan Labs and Zaguán. Batch rollback restores only their Apache routes and keeps
The Lounge running. The original full rollback command now unwinds active batches
before restoring the initial pilot, so it cannot stop Zubio beneath routed sites.

SearXNG remains on its existing Apache path. Target sandbox checks reproduced
`E_UPSTREAM_TUNNEL` with the running service's family filter and passed when only
`AF_NETLINK` was added, with no capabilities in either case. The optional service
drop-in and operations guidance now include that requirement. It is not applied to
the live process yet: activating the filter needs a planned restart.

Migration-tool completeness is independent of this rollout. The original source
snapshot and per-batch backups remain the application-policy references; the live
Apache bridge configuration is not a replacement migration source.

## Identity and zweb expansion: 8 November

The second batch routes `id.gigginglobal.com`, `id.giggin-global.com` and
`zweb.kekepower.com` through native HTTP proxies. Their root redirects, login
pages, browser assets, cookie attributes and security headers were checked.
zweb's changing CSP nonces match the corresponding page attributes and preserve
the source policy. Public requests advanced each application's native pool.
Public encoded identity probes also advanced their pools and returned the
original 404, matching direct native requests. External HTTP/1.1 and HTTP/2
login-page checks and public-DNS checks passed. Interactive sign-in and application
workflows remain pending user acceptance for these three domains.

Two initial activation attempts rolled back automatically. One exposed duplicate
HSTS from the backend response and Apache's always table; the identity bridge now
removes the success-table copy and retains the original always-table policy.
The other exposed a blanket path-decoding override. Identity routes now retain
their qualified `NoDecode` policy and non-upgrade handlers; zweb retains its
separate path and WebSocket settings. A frontend must preserve each site's actual
path policy when building a staged bridge.

The private Apache fixture still re-encodes an encoded slash as `%252F`, producing
a conservative 400 on the identity probe. Trace evidence established that fixture
limitation; it is not application-equivalence evidence. Independent public and
direct-native checks passed, including native-pool proof for the public identity
probe. The test unit is stopped and failed evidence is retained.

The native generation reached 8 after a successful forced certificate refresh.
The daemon PID and installed binaries stayed unchanged, and the service reported
zero restarts. Both active batch rollback manifests and saved originals were
verified; full rollback unwinds the newest batch first. The beta Giggin candidate
was left on Apache because its existing route already returned 503.

The user subsequently clarified that `id.giggin-global.com` must only redirect to
`id.gigginglobal.com`. Both public HTTP and HTTPS listeners now return a permanent
308 redirect with paths and queries preserved, without contacting an application
upstream. The native alias site is also redirect-only, and its application
upstream was removed. Fresh GET/HEAD checks, HTTPS certificate validation, external
HTTP/1.1 and HTTP/2 checks passed. The canonical identity login page, zweb and The
Lounge remained healthy. Batch and full rollback now retain this approved
canonical-host behavior; the original source snapshots remain historical evidence
and must not override the correction during a future migration. Other native
sites and global settings stayed unchanged, and the daemon did not restart.

## Static asset expansion: 8 November

`media.clawcast.io`, `play.agentsof.games` and `staging.agentsof.games` now send
static asset requests through Zubio. This is a partial site rollout. Existing
direct documentation and the generated `/uploads/markdown/` namespace retain
Apache's Markdown renderer through a narrow exception. The namespace pattern
excludes hidden segments, retired package routes and compound script filenames.
The inventory found no current `index.md` files; future Markdown directory
indexes need qualification before treating these sites as wholly native.

155 source/native checks covered asset byte equality, MIME, HEAD, modification
dates, byte ranges, cache validators and protected paths, including real MP3
files. The final public activation passed 102 checks. Public responses expose
the native weak ETag and return 304 for it, establishing that Zubio served the
assets. Existing cache-control, CORS and security policies were checked; native
assets additionally receive `X-Content-Type-Options: nosniff`. Charset spelling
differs only in case. Validators change once during migration; conditional
requests and range bytes passed verification.

An initial activation rolled back when an exact-byte comparison rejected the
legacy Markdown output. Apache varies HTML entity encoding in email links
between renders. The final preservation check compares parsed HTML structure,
attributes and text, retaining declarations and comments. This is separate from
the observed native Markdown rendering difference, which remains unqualified.
The existing documentation was not silently re-rendered by Zubio.

All 38 TLS files passed a forced refresh and an unchanged-material check. Public
and native TLS 1.2/1.3 checks, external HTTP/1.1 and HTTP/2 byte ranges, public-DNS
asset checks and earlier-domain checks passed. Generation reached 13 without a
daemon restart; the three active batch rollback chains and saved originals were
verified. The canonical identity redirect remains intact. The user approved this
asset batch based on the automated evidence, explicitly without interactive
playback/game verification. That approval is recorded separately from test results.

## Redirect and orchestrator expansions: 8 November

`beta.giggin.es`, `giggin.es`, `giggin.eu` and `giggin.site` now use native HTTPS
redirects to `https://gigginglobal.com/`. Their original 301 status, paths,
queries and HSTS policy passed 80 private and 53 public checks. Fresh-generation
access logs confirmed native handling for all four sites. Plaintext listener
files were left unchanged. `beta.giggin.eu` remains on its existing path because
its destination, `beta.gigginglobal.com`, already returns 503.

`orchestrator-eu-fi-01.zaguanai.com` and `orchestrator.zaguanai.com` now use native
balanced HTTP proxies with their existing fixed member, active health checks,
TLS 1.3 policy and 3600-second upstream response timeout. The native balancer
manager and status pages retain the original IP allowlists. Application response
bytes and health checks matched; allowed administration, denied external access,
JSON views, protected paths and unauthorized-update rejection passed. External
HTTP/1.1 and HTTP/2 checks also denied admin access with forged forwarding headers.
Internal backend addresses are no longer disclosed in `X-Backend-Server`, matching
the qualified configuration's omission policy.

The two orchestrator bridges use distinct loopback source addresses, trusted only
where required for their forwarding headers. This avoids sharing the existing
frontend's 32-connection/32-request transport-peer allowance with long API work.
All global limits remain unchanged. Socket-destruction events verified the real
source addresses; a first activation rolled back because already-closed sockets
were absent from a `/proc/net/tcp` snapshot. This is per-site transport isolation,
not per-client admission behind a proxy.

These API changes passed 28 private and 22 public activation checks. No job
submissions or valid management mutations were used as tests. Native status
JSON has Zubio's schema, including for `?auto`; it is not Apache scoreboard text.
The manager's controls apply to configured native members and reset with a new
generation. A forced 53-file TLS refresh and the five active rollback chains
passed verification. Generation reached 18 with the original daemon PID and zero
service restarts. Earlier sites, static/Markdown exceptions and the approved
canonical identity redirect remain in place.

## Certificate incident follow-up

An AI Muse certificate report exposed a missing `www` mapping at the public
Apache frontend. Direct origin connections with SNI `www.aimuse.blog` selected
the default Agents of Games certificate, while fresh `aimuse.blog` connections
selected the correct certificate on both public Apache and private Zubio.
An explicit `www` TLS virtual host now uses the existing AI Muse certificate and
redirects to the canonical apex, with an HTTP companion redirect. Paths and
queries survive the redirect. Verification covered TLS 1.2/1.3 across all seven
applications and the new alias, external HTTP/1.1 and HTTP/2 checks, and the
alias's public Cloudflare addresses. Apache reloaded gracefully; neither daemon
restarted and the native generation stayed unchanged. The batch rollback
manifest accepts the updated source hash. This establishes the alias defect and
its repair; the originally reported browser warning for the exact apex hostname
was not reproduced. On 8 November the user confirmed that all domains and web
pages were working, accepting the deployed sites after the repair. That
confirmation closes the reported access problem without establishing the cause
of the original exact-apex warning.

A monitoring discrepancy remains recorded: a verified clean WebSocket close
through the public Apache TLS proxy increments the generic `partial` counter,
while a direct native clean close does not. The close-frame exchange and client
TLS shutdown complete, and active request quotas return to zero. Earlier probes
also deliberately closed upgraded transports without completing shutdown. Those
counters were preserved; no claim of a zero cumulative counter is made after
these probes. Separate tunnel-close accounting is follow-up work, and this
observation does not establish truncated HTTP application responses.

## First PHP companion canary: 9 November

The user explicitly selected direct production testing of experimental
`zubio-phpd` on one qualified site. `https://elvikingo.dev` now passes through a
separate loopback TLS Zubio frontend to an isolated PHP 8.5.12 companion. The main
nineteen-site native service, its installed binaries and the existing PHP-FPM
services retain their processes. Apache reloaded gracefully. Only the apex Host
uses the new route; wildcard aliases retain their original FPM handler, and
`llamadas.elvikingo.dev` retains its separate virtual host. Public certificate
selection and the HTTP redirect remain unchanged.

Fidelity's actual platform is AlmaLinux 9.8 with Remi PHP, distinct from local
Mageia qualification. Installing matching embed/development support added eight
packages without upgrading/removing the existing PHP providers. The companion
was built for glibc 2.34; the C worker uses the target's PHP 8.5.12 headers/library
and explicit compiler fortification level 2. Both keep the reviewed boundaries;
no private libc or forked PHP is installed. PDO, SQLite, mbstring and ctype load
from explicitly configured, descriptor-pinned, trusted package files. The new
extension admission is not selected by HTTP clients.

A separate non-login PHP UID has no TLS/control group membership. Its service
mounts application code read-only, only the selected data directory writable,
private bounded session/upload tmpfs and its shared socket directory. It cannot
read host TLS/control configuration or create Internet sockets. Startup checks
exercise those properties inside its real UID/namespace/seccomp/cgroup context.
The data filesystem is ZFS with ACLs disabled. Its existing data group is added
only to processes inside the jailed PHP unit; global account memberships,
database ownership/permissions and the original setgid directory are unchanged.
The frontend and PHP service retain independent 256/384 MiB memory ceilings.
Warm replacement is disabled; execution capacity is two, recycling is 100 and
body buffering is capped at 1 MiB each way.

Qualification first used a consistent private SQLite backup, with no production
route change. Homepage and other application responses matched byte-for-byte,
while protected routes retained denial. Seven owned Apache-bridge cases checked
verified backend TLS, apex-only selection, wildcard exclusion, PHP URL handling,
assets and access policy. Real-data probes then verified the same mounted database
inode and healthy responses from both runtimes. A second consistent SQLite backup
was retained before activation. No production application source was modified.

The public cutover passed sixteen checks: homepage, index/not-found behavior,
admin/login routes, static bytes, protected paths, HEAD and selected existing
sites. Native companion response counters advanced and private readiness stayed
healthy with no new partial responses. The rollback timer was cancelled after
verification. External hostname/chain verification and page/asset fetches passed.
The public edge negotiated HTTP/1.1 under its existing virtual-host policy; a
verified direct native connection negotiated HTTP/2 and returned 200. Eight
additional two-client requests verified concurrent coexistence of native PHP and
an unmigrated FPM wildcard alias against the same database and homepage bytes.
The login cookie was verified Secure, HttpOnly and SameSite=Strict without
recording its value. Authenticated sign-in, editing/publishing and longer traffic
acceptance remain user validation, not automated passes.

A separate hourly root-owned certificate refresh job copies only changed source
material into a private generation, checks it as the frontend identity and uses
confirmed native reload. Forced publication passed under its actual service
sandbox; unchanged material skipped publication. Preparation found and fixed
private-generation permissions under umask 0077 and the checker’s required runtime
write access. Source certificate/key material was not changed or transferred off
Fidelity. The application’s separate session store can require reauthentication;
companion restarts clear that bounded tmpfs.

The active unit names are `zubio-php-elvikingo-canary.service` and
`zubio-phpd-elvikingo-canary.service`; its certificate refresh timer is
`zubio-php-elvikingo-cert-refresh.timer`. The root-only current pointer is
`/var/lib/zubio-phpd-canary/current.json`. Protected receipts identify exact
artifacts, source, target packages, backups, live config, counters and rollback.
The installed rollback command restores the original Apache route and reloads it;
it intentionally does not restore an old database over subsequent user writes.
Do not stop the PHP/frontend service before public routing is restored and old
requests have drained. This canary is independent of the main pilot's batch
registry and does not qualify the remaining PHP applications or a general release.

## Laravel canary and Nextcloud assessment: 9 November

The user offered `staging.gigginglobal.com` (Laravel) and
`office.giggin-global.com` (Nextcloud) for PHP companion testing. A mixed Laravel
production canary was activated, then rolled back after failed user acceptance
(see the incident below). It used the same frontend, supervisor and PHP 8.5.12
worker artifacts as the first canary. No binary was replaced, no
application source or original environment permissions were changed, and the
main native service, Apache, existing FPM providers and Elvikingo canary retained
their processes. Apache reloaded gracefully for the new site bridge.

Laravel qualification first used a consistent InnoDB snapshot in a separate
MariaDB database with a generated clone-only SQL account, a private environment
file, fresh storage and private bootstrap caches. The snapshot and credentials
remain protected on Fidelity. Thirty checks passed, including public-page and
asset comparisons, health, redirects, CSRF rejection, session continuity and
two-client worker reuse. A valid CSRF-protected preference form submission also
passed on the clone. Comparisons explicitly normalize session CSRF tokens,
generated SVG IDs, deliberately shuffled home cards/panels and inter-tag
whitespace; they do not claim raw equality for those dynamic pages. Explicit
static MIME mappings preserve the source JavaScript and icon media types.

The production companion mounts the original application read-only, with only
its existing storage and bootstrap cache writable, plus bounded private tmpfs
and the private socket. Its distinct PHP UID receives group `stig` only inside
the jail, preserving the original setgid directories and ownership. It accesses
MariaDB through a single mounted Unix socket and cannot create Internet sockets.
Twelve explicit trusted extension files supply PDO/MySQL and Laravel's other
requirements. Execution capacity remains two workers with no warm spare,
100-request recycling and the unchanged 1 MiB request/response ceilings. The
frontend and backend have independent 256 MiB and 448 MiB memory ceilings.

This is a mixed application canary. Authentication (`/api/auth*`, `/login*`,
`/register*`), media (`/uploads*`), `/index.php/*`, non-root trailing-slash URLs
and request targets containing percent escapes retain the existing Apache/FPM
path. These exclusions preserve external identity access, large media and source
URL behavior. The private Apache rehearsal caught internal front-controller
rewrites escaping ordinary ProxyPass exclusions. Stable `THE_REQUEST` conditions
now retain the intended handler across those rewrites; fifteen rehearsal cases
proved dispatch using private native counters, including encoded requests and
session continuity across native PHP, FPM authorization initiation and native
PHP again. This bridge is transitional and is not standalone Laravel parity.

The original `.env` is owner-only and stays that way. A protected read-only copy
is mounted into the PHP jail. A root-owned path watcher and hourly reconciliation
job update it after deployment and restart the scoped companion/frontend, then
verify application health; failure restores the prior copy. Planned backend
restarts also restart the frontend through `PartOf`. Sessions use Laravel's
persistent existing file store. An independent hourly certificate job publishes
validated TLS generations with confirmed reload. Unchanged and forced refreshes
for both jobs passed inside their actual service sandboxes before activation.

The public cutover passed thirty-one checks, including application pages,
redirects, protected paths, health, CSRF rejection, shared session continuity and
successful redirection to the identity provider. Existing Nextcloud, identity,
Elvikingo, The Lounge and AI Muse endpoints remained healthy. External public
HTTP/2 checks verified TLS and fetched Laravel, identity discovery and Nextcloud
login successfully; direct native HTTP/2 health also passed. The activation
rollback timer was cancelled after these checks. The follow-up native snapshot
reported readiness and zero partial responses. Interactive sign-in, authenticated
workflows and longer traffic acceptance remain pending user testing.

The canary units are `zubio-php-laravel-canary.service` and
`zubio-phpd-laravel-canary.service`, with `zubio-php-laravel-cert-refresh.timer`,
`zubio-php-laravel-env-refresh.path` and
`zubio-php-laravel-env-refresh.timer`. The root-only application pointer is
`/var/lib/zubio-phpd-canary/laravel-current.json`; the first canary pointer is
unchanged. Protected receipts and consistent SQL backups are under
`/var/lib/zubio-phpd-canary/laravel-20261109-v1`. Rollback restores the original
Apache site and reloads it, disables the new refresh watchers/timers, and leaves
the loopback services available for draining. It never restores old data over
subsequent writes:

```console
sudo /usr/bin/python3.12 /var/lib/zubio-phpd-canary/laravel-20261109-v1/rollback.py
```

### Failed Laravel user acceptance and rollback

The user reported that none of the sidebar links worked and clicking the PWA
update notification's Update button did nothing. The passing HTTP comparison and
cutover checks did not qualify these browser interactions. The public site was
immediately restored to its original Apache/PHP-FPM route; its vhost matches the
protected original byte-for-byte. No application database was restored. The
independent identity discovery repair remains active.

The scoped refresh watchers/timers and automatic startup of the Laravel canary
were disabled. Its loopback services remain available for private investigation.
`laravel-current.json` now records `public_active=false` and failed user
acceptance. The successful activation receipts are historical observations,
not current qualification. The incident evidence is under the canary root's
`incident-links-popup-v1` directory. Requalification must cover actual sidebar
clicks and an existing service-worker update, in addition to HTTP responses;
the public route must not be treated as browser-qualified on HTTP status checks
alone.

The user subsequently identified a PHP application bug and explicitly requested
reactivation for another test. The protected environment was refreshed from the
updated source, the scoped companion/frontend restarted, and its running jail's
environment inode verified. The original mixed bridge was reactivated with a
rollback timer. Eighteen current response/asset/routing checks passed, native PHP
dispatch advanced its counters, and unrelated daemon PIDs remained unchanged.
The startup links and scoped refresh watchers/timers were re-enabled, and the
rollback timer cancelled. `reactivation-receipt-v2.json` records this transition;
`laravel-current.json` again has `public_active=true`, with user browser retest
pending. This authorization and new source state do not turn the earlier failed
browser acceptance into a pass. The independent identity discovery repair remains
active throughout.

### Identity discovery repair

Qualification exposed a pre-existing sign-in failure: canonical identity
discovery returned 403 while the direct application upstream returned valid OIDC
metadata. The native proxy site's hidden-path policy had no allowance for that
resource. Its `well_known` list now names only
`/.well-known/openid-configuration`; the existing unchanged-root proxy and encoded
slash policy remain intact. This allowance has path-prefix semantics, including
descendants, rather than exact-route semantics. The application returns 404 for
a child, while unrelated and nested hidden paths remain 403. Public and direct
native discovery and JWKS checks passed, as did selected existing sites. The
confirmed reload advanced the main generation from 18 to 19 without changing its
PID. The production certificate refresher reads the live config and retains this
policy. Future migrations must start from the current config rather than an
older batch snapshot that lacks this correction. The repair and rejected
candidates are retained under the Laravel evidence root's `identity-discovery*`
directories.

### Nextcloud qualification gate

Nextcloud 34.0.2 remains on its original PHP 8.3 FPM route. Seven public baseline
checks passed: status, root redirect, actual `/index.php/login`, unauthenticated
DAV OPTIONS/PROPFIND and CalDAV/CardDAV redirects. `/login` alone was already a
404 in the source setup. The installed version gate permits PHP 8.5, but version
compatibility does not establish companion compatibility.

At the initial baseline, the installed companion rejected PROPFIND (400 verified against the private
adapter), executes only one fixed script, has no PATH_INFO mapping, and fully
buffers each request and response with a hard 1 MiB ceiling. These are blocking
gaps for multiple Nextcloud entrypoints and normal file sync. Expanding its
buffer limit is not a substitute for bounded spooling/streaming. Redis locking,
APCu and extension lifecycle also need isolated application qualification.
Authenticated DAV upload/download, ranges, move/delete, locking, background jobs
and desktop sync must pass with disposable data before moving this site. No
Nextcloud production data or configuration was modified, and a status/login page
pass is not recorded as companion qualification.

Development follow-up added the explicit DAV method set and opt-in fixed-script
PATH_INFO mapping, tested with real PHP and on the target SDK. These changes have
not been installed in the live canaries. See the
[development qualification](EXPERIMENTAL_PHPD.md#development-dav-methods-and-fixed-script-path_info-9-november-2026).
The subsequent development build adds bounded multiple-entrypoint pools. A
disposable Nextcloud 34.0.2 instance passed 25 private-companion checks with
PHP 8.5.12, including authenticated small-file DAV upload/download, ranges,
COPY/MOVE and DELETE. Its application code was read-only; configuration, SQLite
database, account and data were private fixtures. The retained failed first run
led to strict SAPI normalization of an empty 204 response's zero Content-Length.
The fixture was stopped after testing. No production data, public routing or
live binaries were changed. See the
[entrypoint and application qualification](EXPERIMENTAL_PHPD.md#bounded-entrypoint-pools-and-private-nextcloud-qualification-9-november-2026).

The 10 November development follow-up adds an explicitly separate file-backed
companion protocol. The isolated Nextcloud fixture passed the same 25 checks
with a 32 MiB file, including ranges, COPY/MOVE and DELETE. The fixture had no
public HTTP listener and was stopped after qualification. The native HTTP
frontend has not yet been connected to this protocol; its current adapter still
has the 1 MiB ceiling. See the
[file-backed transport qualification](EXPERIMENTAL_PHPD.md#file-backed-companion-transport-10-november-2026).

Frontend integration of bounded large transfers, DAV filename policy, production database/locking and
full client workflows remain gates before a Nextcloud switch. The current
URL guard blocks hidden and protected-suffix filenames even when they name user
data under a DAV endpoint; source protection must not be disabled globally.

## Giggin ID discovery on the production listener, 17 December 2026

The full production export omitted the [earlier discovery allowance](#identity-discovery-repair).
All four Giggin workers received HTTP 403 while fetching OpenID metadata, so
login returned HTTP 500 before the browser could reach Giggin ID.

Keep both directives in the HTTPS site for `id.gigginglobal.com` in the
production template. The TLS synchroniser rebuilds the active configuration
from this template. The second directive blocks descendants because
`well_known` uses prefix matching.

```text
well_known "/.well-known/openid-configuration"
url_access "/.well-known/openid-configuration/" all_denied
```

After a fresh migration export, apply the private `giggin-id-discovery.patch`
to a staging copy before installing the template. Check the resulting diff,
validate the rendered configuration as the service user and confirm the reload.
The December repair advanced the production generation from 3 to 4 with the
same daemon PID.

For a smoke test, check that discovery and the advertised JWKS endpoint return
JSON with HTTP 200 and that appending a slash to the discovery path returns 403.
On `gigginglobal.com`, follow `/api/auth/id/login?callbackUrl=%2Fbackstage`.
The observed 307 and 302 led to the Giggin ID sign-in form with HTTP 200 over
HTTP/1.1 and HTTP/2. All four workers selected the callback on
`gigginglobal.com` and preserved `/backstage`. This check stops before credentials
are submitted.
