# First persistent private canary

27 October 2026. **The first owner-selected static site is running privately on
fidelity through Zubio → Apache.** This is actual site traffic through an SSH
forward, not a copied-site fixture. Public traffic continues through the existing
Cloudflare/Apache route. Owner acceptance and public deployment remain open.

The application is the [reproduced fixed candidate](MVP_FIXED_CANDIDATE.md),
source `72d2562`, executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
No runtime, importer, dependency or existing test changes are made. The
[current service-account handoff](MVP_SERVICE_IDENTITY.md) supersedes the original
test-identity status commands; use `sudo -n -u zubio` for current control access.

## Deployed arrangement

| Component | Actual state |
|---|---|
| Zubio frontend | TLS on `127.0.0.1:18443`, separate test CA/leaf, normal hostname/chain verification |
| Apache backend | Dedicated HTTP vhost on `127.0.0.1:18081`; explicit canonical public HTTPS scheme/port |
| Service | `zubio-canary-site1`, now active as the [dedicated locked account](MVP_SERVICE_IDENTITY.md), zero automatic restarts, disabled at boot |
| Isolation | Shipped sandbox verified through systemd properties and running-process UID/GID/capabilities; private runtime/log/control paths |
| Limits | Small private UAT profile; no production load/capacity claim |
| TLS ownership | Local CA private key never uploaded; new test leaf only, fourteen-day validity; production keys not copied |

The owner explicitly approves the Apache reload. Final-path native check/doctor,
unit verification and native Apache syntax checks pass before activation.
Record two graceful Apache reloads: initial backend activation and the canonical
origin correction below. The original 141 included Apache configuration files
retain their hashes, and Apache's master/unit identity stays unchanged.

## Actual workload evidence

| Check | Result and scope |
|---|---|
| Direct-origin comparison | 30 HTTP/1.1/H2 observations pass: real root/index/directory/assets, body hashes, selected representation/security headers, ranges, protected HEAD paths and unknown-host rejection |
| Cache validators | Eight further observations pass: actual origin ETag match/miss, Last-Modified conditionals and unknown-host rejection, with explicit expected statuses |
| Browser trust | Three fresh-profile controls pass: reject without the CA, load with profile-local trust, reject again without it; the successful navigation retains the real default-port origin and uses loopback, TLS 1.3/H2 |
| Owner launcher | Its headless check loads the expected document and removes its owned profile/tunnel; the visible window has not been visually reviewed |
| Final health | Direct origin and public edge both return the unchanged root hash over normally verified H2; private status is ready, zero active client connections/requests/handshakes, zero partial responses and zero reserved stream buffers in the final snapshot |
| Evidence and cleanup | All 547 exported files/13,350,007 bytes verify; remote staging and its temporary leaf copy are removed, temporary browser profiles/tunnels stop; installed service/key intentionally remain |

The two origin corpora contain 38 observations and 72 paired HTTP requests.
Browser controls and launcher checks are additional, separate evidence. The
automated browser fences external/non-GET requests; it does not establish
complete CDN rendering or application workflow acceptance.

A later [actual-unit certificate rehearsal](MVP_PRIVATE_CANARY_TLS.md) verifies
distinct test-leaf rotation and exact restoration in the same process. It also
verifies expected idle HTTP/1.1 retirement; the original certificate/configuration
were back in place at generation 5 when that rehearsal finished. The later
[dedicated-account qualification](MVP_SERVICE_IDENTITY.md) keeps the original
leaf/config, rehearses the identity inverse and returns current generation 1
after an observed private restart.
This supplies a certificate/configuration inverse, not complete backend removal.

Retain the failing attempts rather than replacing them with later passes:

- The first install helper stops before installing final paths or reloading
  Apache because fidelity's curl emits invalid zero-padded JSON numbers. Use
  explicit write-out fields; remove that owned failed staging tree.
- The first public-edge comparison records ETag/cache differences introduced
  by Cloudflare and an HTTP directory redirect from the new plain backend.
  They are not labelled compatible. Compare the same Apache origin using its
  original TLS Host/SNI and normally verified certificate, bypassing only the CDN
  connection path. Keep the public edge as a separate health baseline.
- Correct only the new private vhost's canonical HTTPS scheme/public port using
  Apache's documented `ServerName` TLS-offload setting. Validate before reloading;
  verify the resulting HTTPS redirect. Access rules and original vhosts remain
  unchanged. This is deployment configuration, not a new conversion feature.
- Preserve an initial browser title-whitespace expectation failure and a
  validator helper's assumption that curl creates a body file for 304. Normalize
  the expected DOM title and handle absent output only with an explicit 304
  guard. Retain exact title/origin/TLS and expected-status assertions.

Protected evidence lives under `private/mvp-canary-site1/`, including source-bound
diffs, authorization, both install attempts, correction/current installed hashes,
raw wire results, browser controls, export manifest and fresh cleanup receipts.
The original prepared upload/runbook retain their historical identity; the
current root-owned installed manifest includes the corrected backend fragment.

## Owner handoff and remaining gates

From this workstation's repository root:

```sh
python3 private/mvp-canary-site1/open-browser.py
```

This opens a disposable Chrome profile with its own CA trust and SSH forwarding,
preserving the site's real HTTPS URL. Closing that window cleans up local access;
the server remains running. The local forward port must be free. The protected
`BROWSER_ACCESS.md` also supplies manual curl, status, log, stop and complete
inverse instructions. Stop only the new service with:

```sh
ssh -x fidelity 'sudo -n systemctl stop zubio-canary-site1'
```

The bounded corpus does not prove all inherited/`.htaccess` or TLS-dependent
application policy. The canonical origin setting does not establish equivalence
for every SSL-module variable. Broader site behavior and owner feedback remain
qualification work. Do not bypass a failed policy or grow importer scope to
obtain acceptance.

Complete backend removal/reload has not been rehearsed; the inverse is prepared
and current installed hashes are recorded. Final production identity, real
renewal, accepted load/resource budgets, independent review and public switch/
observation remain open. The other four selected sites are not deployed in this
checkpoint. Proceed through the [existing sequence](MVP_CANARY_PLAN.md), retaining
Apache for initial fallback and Nextcloud. This milestone adds actual private
deployment evidence; it does not complete the overall implementation plan.
