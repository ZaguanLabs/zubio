# Certbot storage and reload-hook rehearsal

28 October 2026. **Disposable renewal integration passes on fidelity.** This
closes the test-material storage/access/hook exercise in the
[first public-site packet](MVP_FIRST_PUBLIC_SITE.md). Production certificate
access, actual ACME renewal, monitoring ownership and public activation remain
unqualified. No source feature, importer, dependency or existing test changes.

Use fixed source `72d2562`, reproduced executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.

## Tested boundary

Run the installed Certbot 3.1.0 storage and deploy-hook functions, without its
ACME client or renewal command. All config/work/log/archive/live paths point
inside a newly owned disposable fixture. Supply two existing private test leaves
and their keys plus the public test CA; never upload the CA private key. No
production private key contents are read/copied.

An independently named temporary systemd unit runs the fixed executable as
`zubio`, using the qualified sandbox, empty capabilities and finite private
limits. It binds only an allocated loopback port and proxies the existing static
site's private Apache backend. It is never enabled at boot. The five installed
canaries and public listeners are untouched.

The proposed public hook is adapted by changing exactly two string constants:
selected lineage and unit name. An AST comparison verifies all remaining behavior
matches. This tests the proposed mechanism, not the uninstalled public hook or
actual production lineage.

## Results

| Operation | Observed proof |
|---|---|
| Initial storage | Actual `RenewableCert.new_lineage` creates version 1 and relative live links; native unit preflights and actual-account check/doctor pass |
| Access | Restricted live/archive parents receive execute-only account ACLs; directory listing denied. Root-owned selected key is group-readable 0640, service cannot write it, unrelated user cannot read it |
| Successor storage | Actual `save_successor` creates version 2 with a different key, preserving root ownership, dedicated group and 0640 **without permission repair**; `update_all_links_to` changes the live links |
| Wrong lineage | Missing, unrelated and trailing-slash lineage values cause no reload; generation stays 1 |
| Failed reload | Restrict version-2 key to 0600. Direct hook exits nonzero; the service stays ready at generation 1 and fresh verified requests retain the original leaf and correct body |
| Certbot failure handling | Invoke the same failed hook through installed `_run_deploy_hook`: it logs the nonzero hook result and returns normally. Generation remains 1 |
| Recovery | Restore 0640, invoke the hook through Certbot, require generation 2 and the new served leaf |
| Disposable inverse | Restore version-1 live links through Certbot and invoke the hook; require generation 3 and original served leaf, same PID, zero automatic restarts |

Four health phases each pass two HTTP/1.1 requests using TLS 1.2 and TLS 1.3,
plus one HTTP/2 request: **12 actual root requests**, normal CA/hostname validation,
exact 66,810-byte source body/hash. The H1 handshakes also assert the expected leaf
DER hash. The final recorded status has no active requests/connections/handshakes,
partial responses, upstream connections or buffer/spool reservations.

Certbot reports hook errors separately from certificate renewal. Its documented
renewal exit status also treats “nothing due” as success. Consequently, neither
renewal command status nor an active Zubio unit establishes that the renewed leaf
was loaded. The release record must verify served certificate identity/expiry and
provide an attributable watcher for hook failures. No alert delivery or real
renewal success is claimed here. [Certbot renewal guidance](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates).

## Failed attempts and cleanup

Retain three failed setup attempts and their exact helper sources/results:
an empty plugin registry lacks Certbot's manual topic; the restrictive helper
umask masks intended fixture group traversal; manual preflight precedes runtime
creation. Each stops before installing/starting the test unit and removes its
fixture. Correct setup uses the installed plugin registry, explicitly applies
intended fixture directory modes, and lets systemd create RuntimeDirectory before
the existing ExecStartPre checks. Repeat account check/doctor after startup.
No assertion, server invariant or production access restriction is weakened.

The passing attempt stops the temporary unit, removes its transient unit file,
runtime and entire owned lineage, then reloads systemd's unit definitions. A
fresh query proves unit not found/inactive/PID zero, listener absent and fixture
absent. Verify eight staging-file hashes and remove the uploads, including both
test keys. The selected production renewal config, all four existing deploy-hook
hashes and root-only production-key metadata remain unchanged. All 145 Apache
include hashes/master match; all five installed canaries remain ready at
generation 1 with fixed executable hashes and zero automatic restarts.

Protected attempt receipts, hook comparison, journal, cleanup and evidence manifest
are under ignored `private/mvp-certbot-renewal/`. This qualifies one disposable
integration boundary in M6; it does not complete M6 or authorize public changes.
