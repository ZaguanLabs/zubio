# Progressive cutover and rollback

Status: public cutover remains pending. Private service, Apache backend and
rollback rehearsals are recorded in [the canary plan](MVP_CANARY_PLAN.md).
Functional acceptance comes first, controlled test deployment with rollback next,
performance/capacity qualification last before widening traffic.

## Required record before cutover

Keep a protected release/cutover record for each actual site. It must contain:

- Old and new binary/configuration/certificate hashes, immutable file locations,
  toolchain/lockfile identity and validation results. Retain the complete old set.
- Current Apache public listener ownership, the proposed Zubio listeners and any
  private Apache/app/FPM endpoints. Identify which source directives/services own
  each listener and exactly how to restore them. Resolve all direct/indirect loops.
- Public names/origin, expected Host/SNI, TLS renewal owner/hook, authoritative
  config paths, site routing mode and complete fallback/trusted-proxy policy.
- CoreX's actual TCP/Unix paths, persistence/reuse decision, owner/groups and
  restart procedure. Keep socket lifecycle with CoreX; transport changes must be
  explicit and qualified, never an automatic TCP fallback.
- Exact native admission/body/spool/time limits, unit/cgroup/FD limits,
  functional failure/health rollback triggers and an observation window. Record
  who watches and who can restore service. For broad production rollout, add
  measured capacity/latency targets from [BASELINE.md](BASELINE.md); choosing those
  targets does not block functional UAT or a limited controlled test deployment.
- An approved read-only manifest and dedicated TLS/streaming/WebSocket clients;
  disposable custom-PHP/Nextcloud/DAV mutation fixtures and expected outcomes.
  Do not replay writes against production to validate a candidate.
- A site-specific listener/configuration switch and its inverse, including
  command order, dependencies, privileges and measured interruption. Validate
  both configurations with their own daemon before the window.

Unknown required values for the proposed stage block its cutover. A generic
command that stops Apache cannot stand in for the per-site switch: the inventoried
Apache process serves other sites.

## Isolated rehearsal

1. Use a separate approved listener/runtime and the exact release binary/config.
   Keep Apache reachable as the baseline and at the qualified private fallback
   endpoints. Do not alter production ports to create the test environment.
2. Run `check` and `doctor` as the intended identity, validate the final unit and
   start the isolated candidate. Require private readiness, fresh TLS handshakes,
   the approved comparison corpus and actual application/transport tests.
3. Exercise valid and invalid config/certificate reload, replacement/expired
   certificates, idle and long-lived requests, backend/FPM/Apache failure,
   full spool storage and recovery. Use disposable resources. Record bounded
   completion, released quotas, observed errors and whether state was retained.
4. Run the CoreX three-way comparison and accepted mixed/slow/large-load tests.
   Investigate unexplained memory/FD growth, errors or lost streaming behavior.
5. Stop the candidate gracefully, restore the old complete release/configuration/
   certificate arrangement, restart where required, and rerun the corpus. Measure
   total interruption and drain behavior. A file backup without this rehearsal
   is not proven rollback.

Keep failures and measurements in the release record; do not call a skipped
application or capacity test a successful rehearsal.

## Authorized progression

The [isolated MVP rehearsal](MVP_OPERATIONS_QUALIFICATION.md) records a measured
candidate upgrade and complete executable/configuration/certificate rollback on
fidelity. Its loopback fixture does not qualify a production listener switch,
application-data recovery or final service-account access.

After a concrete deployment review and explicit authorization, switch one
qualified site at a time: low-risk static, selected app/CoreX, custom PHP, then
remaining supported sites. Introduce Nextcloud only after its Apache fallback
suite passes, preserving its backend application configuration and trusted-proxy
contract. Leave unqualified sites on the existing arrangement.

For each step: record the change time and listener owners, apply only that site's
rehearsed switch, require readiness and the dedicated site tests, then observe the
pre-recorded traffic window and budgets. Do not advance while unexplained errors,
auth/redirect/upload/stream failures, stale TLS, unhealthy diagnostics or budget
violations remain. Keep the old release and private Apache paths available.

## Restore on failure

1. Stop progression and preserve bounded redacted evidence: time, affected site,
   unit result, generation, counters, violated threshold and failing case IDs.
   Do not collect credentials, bodies, query values or key material in reports.
2. For a rejected reload, verify the old generation is still serving. Restore
   the previous files on disk so the next restart cannot load the rejected set.
   If a valid published generation regressed, restore the complete previous set,
   validate and reload; restart when listeners/runtime/limits/binary differ.
3. For cutover failure, execute the recorded inverse switch: remove only the
   candidate's ownership of the affected public listener, restore the prior
   Apache/listener arrangement, and start/reload the responsible services in the
   rehearsed order. Do not stop unrelated sites or expose private backends.
4. Require fresh public TLS/Host checks and the old site's corpus; confirm actual
   listener owners, certificate expiry, expected application state and baseline
   error/resource behavior for the recorded recovery window.
5. Record restoration time and unresolved impact. Keep further rollout stopped
   until the cause is fixed and the failed rehearsal/corpus passes again.

Proxy/binary rollback does not undo application writes or database migrations.
No application schema change is part of this cutover. If disposable mutation
tests expose state damage, use the application's separately validated recovery
procedure; do not promise that restoring a web-server binary restores its data.
