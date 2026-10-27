# Fixed-candidate isolated operations qualification

27 October 2026. **The reproduced fixed executable passes the existing isolated
service, recovery and storage-exhaustion corpus on fidelity.** This supplies
candidate-specific operational evidence; final deployment qualification remains
open. No implementation, dependency, existing test or security-policy changes.

Application source: `72d2562c914f1d1e72a3ba03de685cfa5f44be85`.
Candidate executable SHA-256:
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
See the [build record](MVP_FIXED_CANDIDATE.md).

## Scope and isolation

Repeat the [historical operations corpus](MVP_OPERATIONS_QUALIFICATION.md)
using its unchanged lifecycle, storage and Apache controllers, each with its
original sandbox probe and unchanged protocol helpers. Verify every controller
and helper before launching any cohort. Validate concrete units with the target
systemd before launch and verify running executable identities.

Use uniquely named transient units, private disposable runtime trees, owned
loopback listeners/TCP/Unix backends, synthetic files and fixture certificates.
Retain the shipped unit's hardening and resource controls; substitute the existing
unprivileged fixture identity and owned paths, and add sandbox preflight probes.
The storage cohort additionally mounts a 2 MiB tmpfs inside its own service mount
namespace. No persistent unit is installed. Production services, listeners,
configuration, data, permissions and sockets remain untouched.

Five sandbox preflights across three lifecycle starts and the storage/Apache
starts pass: unprivileged execution, no new privileges, empty capabilities,
read-only resources, hidden home/host temporary markers, working runtime anonymous
files, NOFILE 8192 and native `check`/`doctor`. The shipped unit remains unchanged.

## Results

The [65 exported rows](MVP_FIXED_OPERATIONS_RESULTS.csv) comprise **15 lifecycle
case groups, 12 separate HTTP-backend observations, 32 FPM/storage cases and six
Apache fallback cases**. Lifecycle groups include multiple protocol requests;
65 is not a total wire-request count.

| Cohort | Observed behavior |
|---|---|
| Start/restart/reload/restoration | Both H1/H2 serve expected bodies with checked TLS. Candidate restart changes PID and takes 160.313 ms including readiness/client checks. Valid config/certificate reload retains PID and advances generation once. An admitted 7,500,000-byte H1 response completes with its exact hash across reload. |
| Rejected reloads | Invalid handler configuration, mismatched key and explicitly expired fixture certificate each reject reload; the active generation, body and valid certificate remain. Valid files are restored after each case. Host clock is unchanged. |
| Binary/config/certificate restoration | Restore the ordinary B3-fixed executable, original config and certificate; new PID and expected H1/H2 responses pass. Restart/readiness/client checks take 151.612 ms. Both builds use the same fixed source revision. |
| HTTP TCP/Unix backend recovery | Per transport, H1/H2 return 200 while healthy, 502 after stop and 200 after rebind. Each pool records six attempts, four connects/completed responses and two classified failures, with no implicit replay. |
| PHP-FPM TCP/Unix | Healthy uploads pass, stopped FPM yields 502 without script execution, rebind restores success. Known/unknown-length 65,536-byte uploads over H1/H2 preserve exact payload metadata. Twenty successful script executions are observed overall. |
| Full upload storage | Eight uploads return 507 before backend connection or script execution. Static/status checks stay healthy. Removing the filler restores capacity; all eight recovery uploads pass. |
| Explicit whole-site Apache fallback | H1/H2 return exact expected bodies, then 502 while the private Apache is stopped, then 200 after rebind. Six connection attempts yield four Apache requests/completed responses and two refused connections. |

The bounded restart observer records eleven requests: nine expected bodies and
two connection refusals. These sampled timings and failures establish no
production availability budget or zero-downtime claim. The H1 client explicitly
pins the peer certificate DER; H2 checks trust/name/ALPN and response content.

Storage exhaustion fills only the verified private 2,097,152-byte mount to actual
ENOSPC with zero available bytes. Check the owned process identity and separate
mount namespace before filling; host control remains outside that mount. Capacity
is reclaimed exactly afterward. This does not fill the host filesystem. Installed
PHP-FPM 8.3.36 and the private Apache executable/modules match pinned identities.

Settled active requests, upstream connections, buffers, spool reservations,
uploads, blocking tasks and pool waiters are zero in all three cohorts. Pools
disable reuse for these recovery observations; they do not qualify pooling
performance. Each FPM pool records twelve attempts, ten connects/completed
responses and two failures. All owned actors stop. Stops take 30.047, 28.392 and
28.163 ms for lifecycle, storage and Apache respectively.

## Evidence and limits

Private plans, exact fixture sources, logs, transport receipts, raw results and
the updated acceptance ledger are under ignored
`private/mvp-acceptance-72d2562/operations-002/`. Raw result SHA-256 identities:

| Cohort | SHA-256 |
|---|---|
| Lifecycle | `4c8fd9cda779bd6a1c4399df3e1e75741ec14b55aa9f928411ead113d389a815` |
| FPM/storage | `cb3a11dde5a215a79dae01d5ae2c0ae75406cb5c80094d266ab29a26f536f245` |
| Apache | `b96587b63f64604794f1b4cc5567ac654132c5ccb44a7bb24e3fe2afcf317063` |

Retain an initial orchestration failure separately: a setup assertion found
different historical probe versions, but the driver incorrectly proceeded with
one lifecycle fixture before stopping on missing storage staging. Its fifteen
lifecycle groups passed and cleanup completed; it is not the authoritative
three-cohort result. Correct the outer runner's staging, per-cohort probe selection
and setup gate without relaxing server assertions. A fresh read-only check after
the corrected batch confirms all four units unloaded, runtime trees absent,
MainPID zero and no matching workers. No server defect is inferred from the
orchestration error.

The restored executable SHA-256 is
`9588237cf943bccb68bb980ca94f198776c9c7922bbac2122771e7f84ae05639`.
It and the candidate both contain B3's fix at source `72d2562`; this qualifies
binary/config/certificate restoration, **not source-version or schema downgrade
compatibility**. No known-B3 executable is used as rollback target.

This supplements the unchanged [sealed handoff](MVP_FIXED_CANDIDATE_PACKAGE.md).
Older results retain their artifact identities. The final `zubio` account and
cross-account backend/key access, actual certificate renewal, reviewed site
profiles, accepted load budgets, independent security review and authorized
public-listener cutover/inverse/observation window remain open. Controlled tests
do not waive those gates. The MVP remains feature-complete for UAT.
