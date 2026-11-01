# Separate runtime/admin pair on the private canaries

1 November 2026. **All five selected private canaries on fidelity run the matched
`zubio` and `zubioctl` pair.** Public traffic continues through Apache. This
updates the existing fallback deployments; it adds no server or importer feature.

| Artifact | Identity |
|---|---|
| Source | `b362e69a1eb71af1be80d5ee7cd81d5c1afafc4e` |
| `zubio` SHA-256 | `050e22ce8913c8359480693a08b65b63022307ea39c8f2b699c583f4fd9d4616` |
| `zubioctl` SHA-256 | `e942cdabe810a7feb5aa66c9d6fdaafc74b9a6d9197038580596a01a060518c9` |

These are the first artifact set from the successful [two-build record](REPRODUCIBLE_BUILD.md#four-executable-extraction-b362e69).
The versioned root-owned release directory contains the runtime, administrator
and source receipt. Migration and verification executables are not installed.

## Deployment and operational checks

Keep the original unit files and per-site monolithic binaries. Add one narrowly
scoped systemd drop-in per selected unit: startup uses `zubio`, while preflight,
doctor and reload use `zubioctl`. Retain both existing preflight steps. Installed
manifests retain all previous entries and additionally cover the new pair and
each drop-in. No native configuration, certificate/key, backend, service account,
resource limit or hardening setting changes.

Both executables run on the detected AlmaLinux host. Full local preflight and
doctor pass as each actual service identity before activation; unit verification
and installed/running artifact hashes pass. Update one static canary first,
verify its HTTP/1.1 and HTTP/2 responses, restore its exact previous manifest and
executable arrangement, verify responses again, then activate the new pair on
all five selected units. The original rollback payloads remain root-owned.

Every selected unit passes its actual `ExecReload` through `zubioctl`: generation
advances **1 → 2** with unchanged PID/start identity and zero automatic restarts.
All remain ready, disabled at boot and bound only to their existing loopback
listeners. Fresh checks after the browser work confirm the same processes,
generation and manifests, with no warning-level journal entries in their current
invocations. The unselected earlier native PHP canary remains unchanged.

Apache's master/start identity and all **149 included configuration files** retain
their recorded identities. No Apache reload or public routing change occurs.

## Application checks and limits

[The projection](MVP_BINARY_DEPLOYMENT_RESULTS.csv) contains 108 bounded workload
observations and 20 subsequent root/HEAD observations after reload. HTTP/1.1 and
HTTP/2 both use normal TLS/hostname verification against the private canaries and
direct Apache origin. Each paired check obtains two independent origin controls.

| Selected profile | Passed workload observations | Inconclusive byte comparisons |
|---|---:|---:|
| Static HTML | 18 | 0 |
| Astro | 16 | 0 |
| Next.js | 24 | 4 |
| Nextcloud | 24 | 0 |
| Replacement staging PHP | 22 | 0 |

Checks cover GET/HEAD, selected asset bytes/ranges/validators, missing/sensitive
paths, unknown-authority rejection, relevant response security headers and cookie
attributes. Static bodies/assets use exact bytes. Dynamic HTML uses a declared
document contract: title, visible-text counts, forms/input descriptors and asset
references; it does not assert equality of per-request tokens or script contents.
Nextcloud includes login-page rendering, status and unauthenticated DAV rejection.
PHP includes the staging Gigs page and login redirect.

The full workload attempt makes 304 HTTP requests. **104 observations pass; four
Next.js RSC exact-byte comparisons remain inconclusive** because the two direct
origin controls themselves vary. Both routes over both protocols return the
expected canonical redirect, then HTTP 200 component responses with a root record,
no error records and matching selected headers. This establishes delivery and
framing, not exact equivalence of dynamic component payloads. Preserve the raw
failed attempt and its assertions; do not relabel its aggregate result as passed.
All 20 later root/HEAD observations pass in 60 additional HTTP requests.

Reopen the existing isolated Brave acceptance profile using its scoped CA and
the existing private SSH forwards. Its previously authenticated Nextcloud session
survives refresh and displays Files. The staging application's existing session
renders Home and Gigs at the staging hostname. Retain protected screenshots.
No credentials are extracted or entered, no fresh login is claimed and no account
data is changed. Earlier upload/rename/delete evidence keeps its original build
identity; that workflow is not rerun here.

The first workload attempt retains two harness mistakes: an assumed 421 where
the existing unknown-host contract is an empty 404, and an assumed immediate RSC
200 where origin and candidate both return a canonical 307. Correct only the new
harness, verify the same-origin redirect target, and keep both attempts. An
optional character-level body diagnostic times out; terminate only its verified
orphan worker and use a bounded line inspection. No runtime, existing test,
security invariant or application policy is weakened.

## Retained state and handoff

Protected inputs, command diffs, deployment/inverse/reload reports, browser
receipts, raw wire data and current access instructions are under ignored
`private/mvp-binary-deploy-20261101/`. Verify all **1,966 exported files /
36,422,769 bytes** before removing the temporary upload/export trees. Installed
release and root-owned rollback records remain on fidelity. Check the guarded
rollback command's inputs after staging removal; the static inverse is rehearsed,
while the complete five-unit inverse is prepared but not executed.

Workload receipt SHA-256:
`e11c87aa5d04b860a1670372b93face6d231c029a5628541085b5149f8d01baf`.
Operational reload receipt SHA-256:
`0b943740edffcb97f565fe8a1c7a428fd93f0c4b38b809d8e9ff78b328694f15`.

This qualifies the binary extraction for continued private user acceptance.
Fresh authenticated mutations, broader integrations, public deployment and its
remaining release gates retain their separate scopes. No performance benchmark
or capacity claim is added.
