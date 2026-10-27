# Deployed Nextcloud: persistent private canary

28 October 2026. **All five owner-selected sites now have running private
canaries.** The fifth deployment uses Zubio → Apache → the existing Nextcloud
application/FPM/storage. Public traffic continues through Cloudflare/Apache;
authenticated workflows and owner acceptance remain open.

Use reproduced fixed source `72d2562`, executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
No implementation, dependency, importer or existing test changes occur.

## Actual application and deployment

Original public status and installed version metadata agree on Nextcloud 34.0.2,
maintenance false and no database upgrade needed. A read-only `occ app:list`
inventory records 56 enabled/8 disabled apps; names/versions remain identical
after qualification. This inventories the deployed profile, not all app workflows
or every loaded opcode. The intended representative authenticated workflows
remain acceptance work; exhaustive testing of every app is not a new MVP gate.

Preserve the selected vhost's complete application policy, actual `.htaccess`,
storage/private-code denials, authorization handling, HSTS and FPM mapping.
Selected literal configuration contains HTTPS overwrite and the public name;
environment/merged request-time configuration is not inferred from that file.
Read-only CLI-selected storage matches the observed literal and resides outside
the public root. Mount/path metadata and the existing Apache account's access
checks pass. Actual file I/O, quotas, external storage and sync clients remain open.

| Component | Actual arrangement |
|---|---|
| Frontend | Zubio TLS on `127.0.0.1:18447`, separate fourteen-day test leaf, profile-local CA trust |
| Backend | New Apache HTTP vhost on `127.0.0.1:18084`, canonical public HTTPS name, unchanged application/access directives |
| Offload boundary | Loopback-only regenerated-XFF interpretation and constant public HTTPS CGI metadata; effective Apache client address and spoof-removal checks pass |
| Application | Existing PHP83 FPM Unix socket, Nextcloud configuration and storage; no FPM restart, socket ACL change or app configuration edit |
| Service | `zubio-canary-site4`, fixed executable, shipped sandbox, existing test UID/GID 1000, disabled at boot |
| Limits | Same finite private limits, including a 1 MiB request-body cap; production upload sizes/default client chunking are unqualified |

Review the concrete diff/inverse, guard original sources/FPM/socket/app inputs and
the four prior canaries, then validate the candidate in Apache's complete context
before installing its live include. Final-path check/doctor, installed hashes and
unit verification pass before using the existing private-canary reload approval.
No production key is copied; the local CA private key is never uploaded.

## HTTP and browser qualification

The final restored service passes **292 HTTP requests/112 observations** across
H1/H2, using two independent original TLS-origin controls for paired comparisons:

- Public status, root redirect to the actual `/index.php/login` route, login HTML,
  secure session-cookie flags and anonymous session-ID reuse.
- All 22 referenced login assets return successfully. Ten static assets match
  deployed source-file hashes, totaling 6,165,067 bytes; generated assets match
  the independent origin controls. HEAD, exact ranges and 304 validators pass.
- Four discovery redirects retain the public HTTPS origin. Protected files,
  private-code/data paths and executable/hidden entry points retain denials.
- Unauthenticated DAV OPTIONS/PROPFIND and OCS user requests return the original
  401 behavior; the public capabilities response retains the original 200.
- Selected representation/security/authentication headers match. The CSP remains
  unchanged apart from its fresh nonce value, which agrees with the page nonce.

Retain all other HTML/initial-state bytes. Normalize only the validated CSRF token,
consistent CSP nonce and the one `nc_pageLoad` timestamp. Pin the installed source
that assigns `time()` and require each page-load value to fall within that
request's measured clock window before replacing it for byte comparison.
An earlier 292-request cohort passes before the backend rehearsal; it retains its
own scope. Failed helper attempts remain failed, including assumptions about the
canonical login path, repeated nonce appearances and HttpOnly cookie-jar parsing.
No existing test or security invariant is relaxed.

Three fresh-profile browser controls pass: reject without CA, render with
profile-local trust over loopback TLS 1.3/H2, then reject again without CA.
Check rendered username/password/submit controls and required asset transport;
inspect the login screenshot. External/non-read-only requests remain fenced, with
no credential submission. The first browser helper assumes a `<main>` element;
the separate successful attempt checks the actual visible page and rendered login
controls. An intermediate preparation failure launches no browser. The owner
launcher's headless check passes; its ordinary GUI wrapper is not independently
visually reviewed.

## Private backend inverse and final state

The passing rehearsal stops only the new unit, removes its verified backend
fragment, validates/reloads Apache and requires both new listeners gone. The
original site and prior canaries remain healthy. Restore the exact fragment,
validate/reload and restart the same unit/config/binary. Anonymous login works
after restoration. Included configuration goes **145 → 144 → 145**, retaining all
144 pre-existing file hashes; original Apache/FPM master identities and the FPM
socket identity/ACL remain unchanged.

The first combined rehearsal remains failed on its cross-second page timestamp
comparison. Recovery readiness is verified; the corrected full rehearsal and
subsequent clock-validated HTTP repeat pass. No app or server implementation fix
is needed. Complete installed-file removal/reinstallation and public cutover/
inverse remain separate. Wrong-site SNI rejects in both directions against the
first canary. Final generation 1 has zero automatic restarts and sampled active/
connection/handshake/upstream/buffer/spool/partial counters zero.

Verify all 2,514 exported files/80,657,881 bytes, then remove the owned staging
tree and temporary uploaded leaf-key copy. An initial cleanup helper rejects the
wrong profile-prefix expectation before deletion; the corrected exact-manifest
cleanup passes. Installed test leaf intentionally remains. All five services stay
ready; earlier 703/69/2,617/1,458/1,122-file evidence manifests verify unchanged.
Protected raw responses/configuration/results remain in `private/mvp-canary-site4/`.

## Owner handoff and remaining work

From this workstation's repository root:

```sh
python3 private/mvp-canary-site4/open-browser.py
```

The launcher owns its SSH forward and disposable trust/profile; closing it removes
local access while the service stays running. Protected `BROWSER_ACCESS.md` has
manual curl, status/log access and the inverse. Stop only this unit with:

```sh
ssh -x fidelity 'sudo -n systemctl stop zubio-canary-site4'
```

Continue agreed disposable-account login/DAV/upload/sync tests, representative
owner workflows and acceptance, accepted load budgets, final identity/public
trust/renewal, independent review and authorized public switch/inverse/observation.
Earlier isolated Nextcloud/FastCGI tests keep their fixture scopes. This actual
anonymous profile qualification does not complete those release gates or add
native Nextcloud hosting/complete Apache conversion to the feature-complete MVP.
