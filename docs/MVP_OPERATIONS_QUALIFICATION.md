# Isolated service qualification

**Historical artifact:** the results below retain their `c77e42a` identity and
do not qualify the later fixed executable. Its separate
[operations repeat](MVP_FIXED_OPERATIONS.md) now passes the existing corpus,
with distinct restoration-artifact identities and explicit deployment limits.

27 October 2026. The reproduced MVP candidate passes an isolated systemd
lifecycle rehearsal on fidelity. This qualifies the bounded fixture below;
application acceptance and production cutover remain open.

## Identities and isolation

Candidate application revision: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Rollback uses the previously validated checkpoint-42 executable, SHA-256
`3033eb0eaff17d86f6e40c4b8a526a69d5aac301c37551c0999512175a0f4348`.
The fixture configuration uses the schema shared by both releases. It does not
test downgrading a configuration containing the newer logging/site-limit fields.

Use one uniquely named transient system service, a private disposable `/run`
tree, synthetic static content and three fixture certificates. The listener is
loopback-only. Both clients verify TLS trust and the public fixture hostname;
HTTP/2 additionally requires actual protocol negotiation. No production listener,
configuration, service, certificate, upstream socket or permissions are changed.
No persistent unit is installed or enabled.

The service runs as the existing unprivileged SSH account, rather than a newly
provisioned `zubio` account. Apply the shipped unit's privilege, filesystem,
device, address-family, resource, restart and journal settings. Substitute only
the fixture identity and paths, and add a preflight probe before native `check`
and `doctor`. Validate the concrete unit with the target's systemd 252 first.
The fixture uses a three-second application drain limit; systemd retains its
shipped start/stop deadlines.

## Results

| Operation | Observed result |
|---|---|
| Sandbox and preflight, on all three starts | Non-root; no new privileges; effective/bounding capabilities empty; home and host temporary markers inaccessible; resource tree read-only; runtime anonymous files work; NOFILE 8192; native `check` and `doctor` succeed. Effective systemd properties also match the required settings. |
| Baseline start | Checkpoint 42 serves the expected body over H1/H2 with certificate A. Process executable hash matches the pinned baseline. |
| Binary/configuration/certificate upgrade by restart | Candidate serves body B over H1/H2 with certificate B, a new PID and generation 1. Process executable hash matches the candidate. Restart plus readiness/client checks takes 179.203 ms. |
| Valid configuration/certificate reload | Same PID; generation increases once; fresh H1/H2 requests serve body C with certificate C. The H1 peer certificate's DER hash is checked explicitly. |
| In-flight response during reload | A previously admitted 7,500,000-byte response completes with its exact expected length and SHA-256. |
| Invalid handler configuration | Unit reload exits 1; direct control reload reports rejection; active generation, body C and certificate C remain. Restore valid files on disk. |
| Mismatched certificate/key | Same rejection and retained-service checks pass. Restore valid files on disk. |
| Complete release rollback by restart | Restore the baseline executable/configuration/certificate; a new PID serves body A over H1/H2 with certificate A and the pinned baseline executable hash. Restart plus readiness/client checks takes 161.241 ms. |
| Stop and cleanup | Stop completes in 33.346 ms; runtime and staging tree are removed, the transient unit unloads and MainPID is zero. The observer exits. A separate fresh target check confirms cleanup for every attempt. |

The bounded observer records nine requests: seven expected successful bodies
and two connection refusals around restarts. No unexpected response is observed.
These are sampled fixture timings, **not a zero-downtime claim or accepted
production availability budget**.

Two earlier attempts are retained as failed evidence: an oversized test payload
was rejected before service launch, and a probe incorrectly treated the expected
home-access denial as a test error. Correct those fixture errors without changing
server code, assertions about server behavior or sandbox protections. All three
attempts' resources are confirmed absent.

## Expired certificates and HTTP backend recovery

A subsequent rehearsal adds expired-certificate and owned HTTP-backend failure
checks under the same service sandbox and candidate identity. Generate a matching
fixture certificate with explicit validity dates of 1–2 January 2020; verify
those dates without changing the host clock. Its reload is rejected, with the
same active generation and valid certificate/body C still served over H1/H2.
Restore valid files on disk before rollback.

For each TCP/Unix backend, H1/H2 requests succeed, return 502 while the owned
backend is stopped, and succeed after rebinding the same endpoint. The
[twelve observations](MVP_UAT_BACKEND_RECOVERY_RESULTS.csv) include exact response
and backend-count assertions. Each route records six connection attempts, four
connections/complete responses and two classified failures: TCP `refused`, Unix
`not_found`. There is one attempt per request, no implicit replay and no idle
pool reuse in this fixture. Every observation settles with zero active requests,
upstream connections and spool reservations; both pools finish with no
connections or waiters. Failed responses complete in 1.840–13.226 ms including
the local client. This is failure recovery evidence, not a capacity benchmark.

The extended run also passes its inherited lifecycle/rollback checks and all
three sandbox preflights. Both owned backend threads stop, the service unloads
and resources are removed; a fresh target query verifies cleanup. Result SHA-256:
`067a4e0b9adc78aae59e489fcb9114e4019851e680c9cd1385ba5a35c461d95c`.
No server code, production backend or upstream socket is changed.

## PHP-FPM and full upload storage

The same reproduced executable passes [32 additional observations](MVP_UAT_FPM_STORAGE_RESULTS.csv)
under the service sandbox, with a separate disposable PHP-FPM 8.3.36 process
serving TCP and Unix pools. Its executable hash matches the runtime previously
qualified with Nextcloud:
`d500d82521c1b1ae796c143cd89ff8b58ff254875a36690b31d4ca2f1571e4c7`.
The synthetic PHP script counts executions and reports the exact request length
and SHA-256. Every upload is 65,536 deterministic binary bytes; both clients
verify TLS/hostname and negotiated H1/H2. This is not the actual custom PHP app.

| Phase | Observations |
|---|---|
| Healthy uploads | Eight successful known/unknown-length H1/H2 uploads across TCP/Unix; exact measured CONTENT_LENGTH, body length and digest. |
| Stopped FPM | Four unknown-length uploads return 502, execute no script and make exactly one connection attempt each. Static serving remains available. |
| FPM rebound on the same endpoints | Four uploads succeed and execute the script exactly once each. |
| Full private runtime | Eight known/unknown-length uploads return 507 without a connection attempt or script execution. Static serving and private status remain available. |
| Storage recovered | Eight uploads succeed after removing the owned filler; exact payload and execution counts remain correct. |

For the real disk-full case, add a 2 MiB tmpfs **inside the disposable service's
mount namespace**, beneath its writable runtime tree. Confirm its exact capacity,
different mount namespace and absence of its control socket from the host view
before filling it. Observe actual ENOSPC after writing 2,097,152 bytes and zero
available blocks. No host filesystem is filled and no host mount is installed.
The filler is written as the same non-root identity; namespace probes target
only the verified unit PID/executable and drop to that identity before running.
The shipped sandbox protections and resource limits remain enabled.

Both known and unknown-length uploads use the documented explicit request
buffering setting, so storage failure must precede backend admission. After
every case, active requests, upstream connections, waiters, blocking tasks and
spool reservations settle to zero. Each final pool records 12 attempts, ten
connections/complete responses and two expected classified connection failures.
There are exactly 20 PHP executions overall. Removing the filler restores the
exact pre-test available capacity. No failed upload serves script source.

Native check/doctor and the in-sandbox privilege/filesystem probe pass. Stop
takes 27.491 ms; FPM exits gracefully and the unit unloads. A fresh target query
confirms all five attempts' staging trees/units are absent and no recorded FPM
session members remain. Four initial fixture failures are retained: mount-layout
visibility, an incorrect approved script name, sequential-client handling of an
early final response, and decoding curl's already-decoded response twice. Fix
those private fixtures without changing server code or relaxing expected
statuses, payload checks or sandbox protections.

Successful result SHA-256:
`fd53a93e33434682131bcffb525a1c532fde814babfbb5ce26cf19a7421f2cbc`.
This qualifies the bounded failure/recovery behavior, not production filesystem
capacity, large-upload acceptance, load or the final service account.

## Evidence and remaining gates

The dedicated Apache fallback rehearsal also passes
[six H1/H2 observations](MVP_UAT_APACHE_RECOVERY_RESULTS.csv). Start an independent
non-root Apache process with its own configuration, runtime, content and loopback
listener. Verify its executable and four loaded module hashes against the prior
qualified target runtime. Zubio's site uses the documented whole-site
`apache_fallback` handler, with backend authority matching its public origin.

Both protocols serve the exact fixture body, return 502 while that owned Apache
process is stopped, and serve the body after restart on the same endpoint. Apache
records four requests total; the pool records six attempts, four connections/
complete responses and two refused connections. Every request makes one attempt;
there is no implicit retry or alternate handler. Reservations/connections/waiters
settle to zero after every case. Reuse is explicitly disabled in this fixture.

Native and sandbox preflight pass. Service stop takes 106.071 ms; the disposable
Apache process stops gracefully, the unit unloads and its tree is removed. A
fresh target check confirms no recorded Apache session members remain. Existing
Apache services/configuration are untouched. Result SHA-256:
`c60104e8acdf38cfa6ad29faf3cfd25394a0c3f3c65cf441d1b2ffa744018b36`.
This tests fallback lifecycle, not deployed Nextcloud trust, data or sync clients.

Protected evidence lives under ignored
`private/mvp-acceptance-c77e42a/operations/`. Each attempt preserves its exact
controller/helpers, input hashes, preflight, command failures, bounded journal,
observations and cleanup result. Successful result SHA-256:
`5d5cf7b7418c06456fb9a3e0562cb9818c637ca941fb727d02bf6fea64a20252`.
No private fixture paths, account details, journal contents or key material are
published here.

Still qualify the final service account and actual certificate/backend access,
real certificate-renewal integration, the final runtime filesystem and agreed load/resource budgets,
actual application workflows, security review and the specific public listener
switch and inverse. Earlier runtime fixtures retain their own scope and identity.
This rehearsal does not complete those gates or authorize production changes.
