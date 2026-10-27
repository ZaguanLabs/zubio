# Actual PHP site: native private canary

28 October 2026. **The fourth selected site is running privately on fidelity
through native Zubio → PHP-FPM over the existing Unix socket.** Apache continues
serving public traffic; the three earlier private canaries remain ready. This
qualifies anonymous access, not authenticated application acceptance.

Use fixed source `72d2562`, reproduced executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
No implementation, dependency, importer or existing test changes occur.

## Actual profile and deployment

The public root contains an approved PHP entry point, three static assets and
an ignored `.htaccess` file. The entry point loads application code outside the
public root. Inspect routing/session policy and pin 18 application PHP files;
do not open the SQLite database or environment files in the qualification helpers.
Anonymous requests show the login form; no credentials or business mutations are
submitted. The selected source disables overrides/listings/CGI/includes and uses
the existing PHP-FPM Unix socket.

| Component | Actual arrangement |
|---|---|
| Frontend | TLS on `127.0.0.1:18446`, fourteen-day test leaf, explicit profile-local CA trust |
| PHP | Exact `/` and `/index.php` mappings execute only the approved public entry point; explicit script names/document root, PATH_INFO and Authorization forwarding disabled |
| Static | Only `/assets/` maps to the public root; index discovery disabled, explicit CSS/JavaScript/SVG MIME map |
| FPM | Existing PHP 8.5.12 service/socket; no socket ACL, pool configuration or service restart change |
| Identity | Existing Apache UID/GID 48 already has a named socket ACL; use it for this private unit, with the shipped sandbox and bounded private limits |
| Installed unit | `zubio-canary-site5`, root-owned config/test leaf readable by its service group, private runtime, disabled at boot |
| Original host | All 144 Apache include hashes, original Apache/FPM master identities and FPM executable/socket identity/ACL unchanged; earlier canary manifests/generations preserved |

Prepare the concrete new unit/config/inverse and validate schema/test leaf first.
Verify native check/doctor under the actual service identity, installed hashes and
systemd unit before start. The local CA private key is never uploaded; no original
certificate key is copied. No Apache backend/include/reload is needed. This uses
an existing shared identity, not a qualified dedicated production account.

## Qualification evidence and limits

The passing HTTP repeat has **122 requests**, with 72 assertion records and
20 paired negative-path observations across H1/H2:

- Twelve paired page comparisons cover root/index and anonymous login/queue/
  settings query routes. HTML bytes match after replacing only the one validated
  64-hex CSRF token. Application security/cache/content-type headers match.
- Four session checks retain the same CSRF/page bytes when reusing an anonymous
  cookie. Verify Secure, HttpOnly, SameSite=Lax, root path and no Domain attribute.
- All three public assets match original and source-file bytes. Check MIME, HEAD,
  exact byte ranges and 304 validators using each server's own ETag.
- Twenty negative pairs retain matching 403/404 statuses for protected files,
  backup/script-suffix paths, private-application paths, disabled listing and
  missing paths. Unconfigured Host receives 404 on this single-site unit.

Native static ETags are weak and differ from Apache's strong metadata ETags;
these are not interchangeable validator values. Native asset `nosniff` is
additional and remains enabled. No complete Apache representation compatibility
or broader PHP/script discovery is claimed.

The first HTTP report remains failed: the private deployment selects the closed
MIME mode without supplying its map, producing octet-stream assets. Correct only
the private configuration with the three observed MIME types; check/doctor and
reload it, then repeat the complete scoped corpus. An additional helper assertion
incorrectly expects unknown Host 421; the corrected helper requires the actual
single-site unknown-host 404. No source guard or existing test is relaxed.

Three fresh-profile browser controls pass: reject without CA, render with
profile-local trust over loopback TLS 1.3/H2, then reject again without CA.
Check the login form and three asset responses, inspect the controlled root
screenshot, and keep non-read-only/external requests fenced. The initial browser
helper fails while inspecting the form's shadowed `action` property. Retain it;
the separate successful attempt reads the literal DOM attribute. No app/CSP/TLS
change occurs. The disposable launcher's headless check also passes; the ordinary
GUI wrapper has not been independently visually reviewed.

Stop only the new private unit: its frontend and runtime directory disappear
while the original site, FPM and earlier canaries remain healthy. Restart it with
the same installed config/binary; the anonymous session and complete page bytes
survive. Current generation is 1 after this deliberate stop/start, with zero
automatic restarts. The earlier MIME correction used generation 2 before stop.
Wrong-site SNI fails in both directions against the first canary. Final sampled
connection/request/handshake/upstream/buffer/spool/partial counters are zero.

Verify all 990 exported files/1,077,487 bytes before removing the owned staging
tree and temporary uploaded leaf-key copy. Installed leaf intentionally remains.
All four canaries stay ready, and prior 703/69/2,617/1,458-file evidence manifests
verify unchanged. Protected configuration, responses, failures and cleanup records
remain in `private/mvp-canary-site5/`; this does not alter the sealed UAT package.

## Owner access and remaining work

From this workstation's repository root:

```sh
python3 private/mvp-canary-site5/open-browser.py
```

The launcher owns its SSH tunnel and disposable trust/profile. Closing the window
removes local access while the service remains running. Protected
`BROWSER_ACCESS.md` includes manual curl, status/log access and the prepared
inverse. Stop only this unit with:

```sh
ssh -x fidelity 'sudo -n systemctl stop zubio-canary-site5'
```

Credential submission, authenticated records/settings, writes/uploads and owner
acceptance remain open. Existing isolated FastCGI tests retain their separate
fixture scope; this anonymous production-app pass does not replace them. Full
installed-file removal/reinstallation remains unrehearsed. Continue the deployed
Nextcloud profile, agreed stateful fixtures and load budgets, final identity/
trust/renewal, independent review and authorized public switch/inverse/observation.
The feature-complete source MVP acquires another actual profile qualification.
