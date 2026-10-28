# Dedicated service identity: private deployment qualification

28 October 2026. **The first private canary now runs as a dedicated locked
`zubio` system account.** Its original test leaf/configuration and loopback
listeners remain in place. The other four canaries retain their prior identities;
all five stay ready. No public routing, Apache reload or upstream permission
change occurs.

Use fixed source `72d2562`, reproduced executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
No implementation, importer, dependency or existing test changes occur.

## Actual identity and access boundary

The account/group names are absent before creation. Native system-account
creation assigns a locked password, `/sbin/nologin`, no created home and one
primary group. Verify no supplementary groups and a sudo-policy denial. No sudo
policy or existing account is modified. The two-line unit diff changes only
User/Group from the SSH test identity to `zubio`.

| Boundary | Actual verified state |
|---|---|
| Service | `zubio-canary-site1`, active, disabled at boot, zero automatic restarts |
| Config and test TLS | Root-owned directories `0750`, selected files `0640`, dedicated group read access; service cannot write them |
| Other secrets | Service cannot read the other four canary keys; SSH and unrelated identities cannot read its selected key |
| Control | Private runtime `0700`, control socket `0600`, owned by the service; unrelated-user connect denied |
| Privileges | Kernel UID/GID/groups match the account; effective/permitted/inheritable/bounding/ambient capability sets empty; NoNewPrivileges enabled |
| Sandbox | Existing ProtectSystem=strict, ProtectHome, PrivateTmp/Devices and address-family restrictions retained and verified |
| OS limits | Kernel soft/hard open-file limits 8192, core limit zero and cgroup task limit 256 verified |
| Backend | Same private Apache endpoint; CoreX/FPM socket access is not granted to this principal |

These are the existing bounded private resource settings, not accepted production
capacity budgets. This qualifies the HTTP-fallback profile. Cross-account Unix
backend access needs its own owner-controlled arrangement; do not grant the SSH
or Apache groups or silently alter upstream sockets as a workaround.

## Migration, reload and inverse evidence

Preserve original unit/config/manifest bytes and selected metadata; record keys
only by hashes. Stop only the private unit before transferring its selected group
access. Native check/doctor under the actual account, unit validation, running
binary/sandbox/limits, H1/H2 root bytes, private control and loopback bind pass.

Exercise **dedicated → original test identity → dedicated**, restoring exact
unit/manifest/permissions for the inverse. All three phases pass health checks;
the dedicated account remains active. Earlier local first-canary/TLS evidence
stays immutable and retains its historical identity/generation values.

With the dedicated account active:

- Temporarily remove group-read access from the root-owned test key. Reload
  returns the exact typed response `reloaded: false` with generation unchanged;
  the loaded original leaf and actual root response remain healthy. Restore `0640`.
- Install a distinct test leaf in a root-owned, group-readable versioned directory,
  validate, activate the matching TOML/manifest and reload. Verify the new leaf
  through normal CA/name-checked TLS 1.3/H2 in the same process.
- Restore exact original TOML/manifest and leaf, reload in that same process,
  then remove the hash-known versioned files. Generation advances 1 → 2 → 3.

The local test CA private key is never uploaded; no production key is read/copied.
This models root-managed certificate replacement, not actual ACME issuance,
renewal-hook ownership or alerting.

The failed helper reports remain failed. The first migration helper loses SSH
directory traversal after applying the intended group restriction and restores
the original service. Correct metadata reads use narrow privileged `stat`/hash
commands. A first reload checker incorrectly expects diagnostic words; the
successful attempt requires the actual structured rejection and unchanged
generation. A root sudo-list query exits successfully while reporting target-user
denial; its initial exit-code assumption is preserved separately. No access
restriction, source invariant or existing test is loosened.

## Observed private restart and final state

Restart only this private unit while sampling fresh normally verified H1 root
requests every 100 ms, with a 350 ms attempt timeout. Seven probes contain one
connection refusal. The restart command takes **116.049 ms**; surrounding
successful probes span **223.931 ms**. These are observations from one lightly
loaded private restart, not exact continuous downtime or a zero-downtime promise.
No certificate verification or response-integrity failure occurs.

Current generation is 1 after that restart. The original leaf/config are restored,
the running executable matches the fixed hash, final active/connection/handshake/
upstream/buffer/spool/partial counters are zero, and the other four canaries remain
ready at generation 1. All 145 Apache include hashes and master identity remain
unchanged. Verify 45 exported files/1,225,246 bytes, then remove owned staging and
the uploaded temporary test-key copy. Retain the installed original test leaf and
dedicated account. Protected receipts/current handoff and the 115-file evidence
manifest are in `private/mvp-service-identity/`.

## Current operator access and remaining release work

The existing disposable browser launcher still works:

```sh
python3 private/mvp-canary-site1/open-browser.py
```

The SSH identity no longer has direct config/control access. Its old unprivileged
status instructions are superseded by:

```sh
ssh -x fidelity 'sudo -n -u zubio /usr/local/libexec/zubio-canary-site1 status --config /etc/zubio-canary-site1/zubio.toml'
```

Protected `BROWSER_ACCESS.md` gives log/stop/inverse access. Production use across
the selected profiles, backend/socket and real certificate permissions, public/
privileged listener routing, renewal/alerting, accepted workload budgets, owner
acceptance, independent review and authorized public switch/inverse/observation
remain open. This closes a scoped service-account qualification step in M6; it
does not add a server feature or declare public deployment ready.
