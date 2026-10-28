# Certificate rotation on the running private canary

27 October 2026. The [actual first-site service](MVP_FIRST_PRIVATE_CANARY.md)
passes test-certificate replacement and exact restoration under its installed
permissions/systemd sandbox. It remains active on fidelity with the original
configuration, certificate/key and installed-file manifest restored. No Apache
reload, public certificate change or application implementation change occurs.

Use the same reproduced fixed source `72d2562` and executable
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
Generate a distinct fourteen-day test leaf locally with the existing private
test CA; never upload its CA key. Install the matching pair in a protected new
version directory and validate the candidate as the actual non-root identity.
Change only the private configuration's certificate/key paths, atomically publish
the file and update its protected installed manifest, then invoke the installed
unit's `ExecReload`. Restore the exact prior configuration/manifest and reload.

| Evidence | Result |
|---|---|
| Publication | Corrected rehearsal advances generations `3 → 4 → 5` with confirmed reload success |
| Served identity | Fresh normally verified TLS 1.3/H2 handshakes show original → distinct replacement → original leaf fingerprints |
| Real workload | Complete blog root bodies retain their expected hash over fresh H2 connections and the respective pre-reload H1 sessions |
| Retirement | Both idle HTTP/1.1 connections close after their generation retires; no request is replayed on them |
| Service continuity | Same PID/start identity and zero restarts throughout; no guarantee of persistent-connection continuity |
| Exact inverse | Original TOML and root-owned installed manifest return byte-for-byte; all six installed payload hashes pass |
| Host boundary | All 141 original included Apache config hashes verify; canary backend fragment and Apache unit identity stay unchanged |
| Cleanup | Twenty-two exported evidence files/315,112 bytes verify without private-key payloads; both staging trees, the unused installed version and the local generated test key are removed |
| Final state | Private service ready at generation 5, no active clients/requests/handshakes, no partial responses, no upstream connections or reserved stream buffers in the fresh cleanup snapshot |

The initial rehearsal remains a recorded failure. Its new helper incorrectly
asserts that an idle TLS connection should carry another request after reload;
the pinned implementation explicitly retires that identity. HTTP/1.1 checks
retirement before another request and refuses to reuse an old handshake for a
newly assigned site. See [the connection logic](../src/server/h1.rs) and
[generation publication](../src/server/mod.rs). Fresh handshakes already show
the replacement and restored certificates in that attempt, but the incorrect
connection assertion also prevents its helper from completing cleanup checks.
Independently verify the original files/current served certificate and remove
the unused version before the next attempt. Do not relabel the failed report.

The corrected qualification requires EOF on the old idle connection and uses
fresh handshakes for new-generation traffic. Preserve the initial assertion,
failure and source-backed disposition beside the corrected report. No existing
test, runtime behavior or security invariant is weakened. This rehearsal does
not test an active slow response across rotation; the prior fixed operations
corpus retains its separately scoped evidence.

Protected inputs, receipts, both attempts and fresh cleanup evidence are in
`private/mvp-canary-site1-tls/`. The previous canary evidence manifest still
verifies unchanged. The existing owner browser/curl instructions remain valid.

This qualifies a positive test-leaf rotation and its certificate/configuration
inverse on the actual private unit. It does not qualify production ACME issuance,
renewal ownership/alerting, final production identity, restart interruption or
complete Apache-backend removal/public-listener rollback. Those remain release
work alongside other site profiles, owner acceptance, budgets and independent
review. The overall milestone goal remains open.


The later [dedicated service-account qualification](MVP_SERVICE_IDENTITY.md)
changes the first canary from the SSH test identity to locked `zubio`, with
controlled selected group access. It separately verifies restricted-key reload
rejection, same-process test-leaf rotation/restoration and a measured private
restart. Current generation 1 and privileged status access supersede the historical
values/commands here; these original certificate receipts remain unchanged.
