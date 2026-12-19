# Service operations and recovery

Use this for installed services. Read [commands.md](commands.md) for exact CLI
and control behavior; read [configuration.md](configuration.md) before editing
policy. Paths below describe the shipped layout, not every installation.

## Discover and preserve the deployment

Identify the actual host, unit, listeners, runtime directory, service UID/groups,
config and executable paths, drop-ins, certificate renewal hooks and upstream
owners. Inspect bounded unit properties, process identity, listener ownership,
recent journal errors and artifact SHA-256 values. Avoid printing Environment
secrets or unrestricted logs. An unprivileged access failure does not establish
that the resource is absent.

Keep a protected rollback bundle of the current config, matching binaries,
unit/drop-ins, certificate references/material under existing access controls,
permissions and any site/listener switches. A site sharing Apache with other
sites does not authorize stopping the shared server. Identify the exact inverse
before a transition. An executable/config rollback cannot undo application writes.

The supplied `deploy/systemd/zubio.service` uses:

| Item | Shipped value or meaning |
| --- | --- |
| Runtime/admin | `/usr/local/libexec/zubio`, `/usr/local/libexec/zubioctl` |
| Config | `/etc/zubio/zubio.conf` |
| Identity | Fixed non-root `zubio:zubio`, umask 0077 |
| Runtime | `/run/zubio`, systemd-created 0700, control socket 0600 |
| Start | Local `zubioctl check --json`, then `zubio run` |
| Reload | `zubioctl reload` and its confirmed result |
| Lifecycle | `Type=exec`, SIGTERM, mixed kill mode, stop timeout 75 seconds |
| Restart | On failure, 5-second delay; 3 starts per 60 seconds |
| Resources | NOFILE 8192, TasksMax 256, MemoryHigh 768M, MemoryMax 1G |
| CPU | Accounting enabled, CPUWeight 100; relative share, not a hard CPU quota |
| Confinement | No capabilities, no new privileges, strict system protection, hidden homes, private tmp/devices |
| Writable scope | `/run/zubio`; address families INET/INET6/UNIX |

These memory settings cover the documented default admission/spool profile with
headroom, not arbitrary increases. Requalify memory, FD and thread ceilings when
changing limits. Anonymous spools on tmpfs consume cgroup memory. Lowering memory
below configured reservations can cause OOM rather than a clean admission reject.

Keep binaries and configuration controlled by the administrator. Typical config
parent/file permissions are 0750/0640 with only the required reader group. The
service needs traversal/read access to content and certificate chains, and
restricted read access to private keys (0600, or controlled 0640). Document roots
should not be writable by the serving identity. Runtime storage is not a place
for persistent config, certificates, or application-owned FPM/proxy sockets.

Connection and request peer quotas use the transport peer, even when
`client_ip` resolves a trusted forwarding header for access policy and upstream
identity. A shared loopback frontend therefore aggregates its clients under one
peer allowance. During a staged Apache bridge, a separate `ProxySourceAddress`
per site can isolate those allowances without changing global limits. Trust only
the required source addresses for that site's forwarding header, verify the
actual source binding, and retain the global ceilings. This gives per-site
transport budgets, not per-client fairness. Closed sockets may disappear before
`/proc/net/tcp` snapshots; socket-destruction events can verify short connections
without capturing payloads. Standalone serving does not require this bridge.

Use narrowly scoped supplementary groups for application sockets. Do not fix
permissions with 0777, root execution, or disabling the sandbox. `ProtectHome`
can hide a readable home directory; `PrivateTmp` can hide an application's socket
under `/tmp`. Check the effective service namespace. A privileged-port drop-in
may grant only `CAP_NET_BIND_SERVICE` if the approved design requires it; do not
apply broad capabilities to the daemon executable.

For an approved document root under `/home`, preserve home isolation with
`ProtectHome=tmpfs` and an exact `BindReadOnlyPaths=/home/example/public` in a
service drop-in. Verify every source path component is a real directory and bind
only the required root; never bind an entire user's home. Existing filesystem
permissions still apply. Run preflight and serving probes inside that exact
namespace as the service user, with no extra capabilities. Keep the default
`ProtectHome=yes` when no home-based roots are needed. Do not relocate content or
change source ownership just to make a preflight pass.

Verified WireGuard upstreams additionally require `AF_NETLINK` in the service's
`RestrictAddressFamilies` for read-only route-netlink checks. The optional
`deploy/systemd/zubio-wireguard.conf` drop-in adds the family; install it as
`/etc/systemd/system/zubio.service.d/20-wireguard.conf` only for these upstreams.
No network-admin capability is needed. Installed units may omit the family even when a
login-shell preflight passes. Reproduce preflight in the effective sandbox;
changing the family filter requires a restart, with active streams planned for
reconnection. `daemon-reload` or a native configuration reload alone cannot
change a running process's filter.

## Prepare and activate a change

1. Read the current effective config and supported CLI. Make a private candidate
   and classify the transition below. Keep the prior file and its permissions.
2. Run schema validation, then local preflight/doctor with the effective service
   identity and access. Validation against a staging pathname does not test a
   later changed file. Neither preflight nor doctor binds the listener or dials
   the application upstream.
3. Place the reviewed candidate at the intended configured pathname with
   controlled permissions and an atomic replacement where appropriate. Keep
   certificate/key pairs and rollback coherent.
4. Perform the already authorized transition. If activation needs authorization
   that is absent, present the concrete candidate, checks, impact and inverse.
5. Confirm private readiness, generation and errors, then use fresh connections
   to check the intended public Host/SNI, TLS chain and approved application cases.
   Treat systemd process activity and application health as separate observations.

| Change | Required transition |
| --- | --- |
| Sites, routes, native policies, logging sinks/formats, upstream definitions, certificate/key contents | Transactional reload if all global settings remain identical |
| Rotated access/error log files (`logrotate`) | `zubioctl reopen-logs` (confirmed) or `SIGUSR1` (async); no reload or restart needed |
| Listeners, runtime directory, **any global limits**, frontend workers/queues, blocking task limit | Restart |
| Executables, service identity/groups or sandbox/resource drop-ins | Restart; systemd unit/drop-in changes also need `daemon-reload` |

A reload prepares resources before publication. Refusal keeps the previous
serving generation. Inspect `reloaded: true` and generation advancement rather
than only process liveness. Old connections retain their generation and TLS
identity while draining; the retired-generation count is bounded. Check new
connections after publication. This is not a promise of zero downtime for restart.

SIGINT/SIGTERM stop admission and drain for the configured shutdown interval
(default 30 seconds), followed by runtime shutdown with another bounded wait.
Workers drain concurrently. Keep the service manager timeout above the normal
combined interval. A running blocked OS syscall cannot be force-cancelled by
dropping its Rust future; it retains its blocking quota until it completes.

## Failed reload or startup

For the shipped paths and identity, local checks can be run as follows when the
operator already has the necessary access (adapt the privilege tool and paths to
the host):

```console
sudo -u zubio -- /usr/local/libexec/zubioctl check --config /etc/zubio/zubio.conf --json
sudo -u zubio -- /usr/local/libexec/zubioctl doctor --config /etc/zubio/zubio.conf --json
sudo -u zubio -- /usr/local/libexec/zubioctl status --config /etc/zubio/zubio.conf
```

These reproduce the account's ordinary access, **not** all systemd namespace,
supplementary-group or confinement settings. The unit's own `ExecStartPre` runs
inside its configured service context at the next authorized start. For
pre-activation namespace testing, use a separate check-only transient unit that
reproduces the actual unit's relevant properties and socket groups; do not copy
`ExecStart`, bind live listeners or restart a healthy daemon merely to diagnose
access. Preserve the existing runtime directory and its owner.

A rejected reload leaves **bad disk configuration** in place unless the operator
restores it. Restore the intended valid file before a future restart can load it.
`status` and `reload` parse disk config before using the control socket; their
failure alone does not prove that the old serving generation stopped. Use the
known private runtime/status protocol described in [commands.md](commands.md)
when necessary, with bounded reads and correct identity.

Private status includes `tls_sessions` health, current entries/charged bytes and
hit/miss counts; no session identifiers or secrets are exposed. Treat counts as
unavailable when `healthy=false`. Expired sessions cannot resume even before
their bounded cleanup slice runs. Successful reloads use fresh cache namespaces;
failed candidates retain the active cache. Cache-limit changes require restart.
Measure handshake CPU and real cgroup memory separately from charged cache bytes.

For startup failure inspect preflight diagnostics, exact unit paths/access,
existing listener owners and the private control path. The daemon deliberately
refuses to replace an existing control socket. Do not remove it while its owner
may be alive. A stale socket may be removed only after establishing the intended
service is stopped, the exact path belongs to it, and removal is within the
recovery scope. Prefer the normal service-manager runtime-directory lifecycle;
never recursively delete runtime or touch an upstream owner's sockets.

Repeated restart failure can hit systemd's start limit. Correct the cause first;
resetting the failure counter or looping restarts is not remediation. Preserve
the original error and use the known-good bundle if rollback is required.

## Certificates

Issuance, ACME challenge hosting and renewal are external. Before removing a
legacy server, inspect both the renewal authenticator and installer, CLI/profile
hooks and the challenge destination. A DNS authenticator can still have an Apache
installer configured. Qualify the replacement with the old server executables
and configuration inaccessible; retain a protected profile rollback and verify
that production certificate material is unchanged by staging/dry-run checks.
Existing DNS credentials must remain on the host under their original access
controls. Package removal does not establish renewal readiness.

A native HTTPS site's plaintext requests, including ACME paths, are rejected before its handlers; no
automatic HTTP challenge exception or redirect is supplied. Choose an explicit
challenge arrangement compatible with the actual listener/site layout.

The migration profile can explicitly select `acme_http01` with
`policy='zubio_acme_http01_v1'`, a purpose-only `acme-http01`/`acme-challenge`
directory and exact plaintext scope IDs. It adds a confined static challenge
exception only to fully qualified whole-root HTTP redirects. This uses existing
native serving; certificate issuance, token creation/cleanup and certificate
publication/reload remain external. Keep the producer privileged and Zubio
read-only. Test token creation, GET/HEAD, deletion, method rejection and symlink
denial in the service sandbox. Private-port success does not prove that a public
CA can reach port 80. Never convert a live renewal profile until its actual
challenge path and hooks have been qualified.

Stage a complete matching certificate/key pair readable by the service, run
preflight, then reload under the existing authorization. Verify the certificate
and expiry served by a **fresh** correctly named TLS connection. A successful
renewal scheduler or hook exit alone does not prove activation; inspect hook
results and the served chain. Keep renewal hooks aligned with the installed
split/older CLI layout and unit paths. Never print key contents.

## File logs and log rotation

When configuring `access_log` or `error_log` under `/var/log/zubio`, install
the optional `deploy/systemd/file-logs.conf.example` drop-in (`LogsDirectory=zubio`,
`LogsDirectoryMode=0750`, `ReadWritePaths=/var/log/zubio`) to preserve
`ProtectSystem=strict`. On hosts where `rsyslog` mirrors journald to
`/var/log/messages`, optionally install `deploy/rsyslog.d/zubio-journal-filter.conf.example`
and set `logging { access false }` to avoid duplicate request logging.

Use `deploy/logrotate.d/zubio.example` for rotation. In `postrotate`, invoke
`zubioctl reopen-logs --config /etc/zubio/zubio.conf` (synchronous confirmation:
flushes and closes old descriptors before returning `reopened: true`) or send
`SIGUSR1` (asynchronous reopen). If reopening fails (for example, broken ownership
or a symlink at the target path), the daemon keeps its active descriptors, logs
`logs_reopen_error` and returns `reopened: false`.

With default global `vcombined`, run `goaccess /var/log/zubio/access.log --log-format=VCOMBINED`
(and `--log-format=COMBINED` for default per-site logs). Check `dropped_file_logs`,
`file_log_errors`, and `file_log_sinks` in `status`, and `resources.log_files` /
`W_LOG_CAPACITY` in `doctor --json` (which never discloses log paths or creates files).

## Diagnose the boundary that failed

| Symptom | First checks |
| --- | --- |
| 421 | Plaintext reaching an HTTPS origin, unknown Host, authority port or SNI disagreement; fix routing/transport |
| 403 | Route/method/address/hidden-path policy, index or Markdown route disagreement; do not weaken guards blindly |
| 405 | Method policy; TRACE/case variants and CONNECT are rejected before upstream work, with no native enable switch |
| 404 | Host/route selection, regular file or approved script existence, prefix stripping |
| 408 / reset | Header/body deadline, sustained upload rate, cumulative upload lifetime; examine intentional limits |
| 413 / 431 | Body or header/target/count caps; compare actual request with intended contract |
| 429 | Bounded tarpit capacity/peer admission; inspect tarpit counters and peer identity |
| 503 | Ordinary request/upstream/pool waiter capacity; inspect settled quotas, not just configured maxima |
| 502 | Upstream access/connect, verified TLS, malformed HTTP/FastCGI response; inspect the application's own service |
| 504 | Upstream/progress deadline; distinguish slow application from client/backpressure behavior |
| Successful local check, failed service | Sandbox filesystem view, effective UID/groups, listener ownership, stale control path |
| Rising RSS/FDs | Active work, idle pool reservations, tmpfs spool use, TLS/kernel overhead; measure after settling |
| Confined-file preflight fails | Check root aliases, effective access and permitted Linux openat2 support inside the actual sandbox; map approved real roots instead of weakening confinement |
| Dropped logs / handoff rejections | Intentional bounded shedding; investigate load and worker/queue profile before increasing it (`dropped_logs`, `dropped_file_logs`, `file_log_errors`) |
| `reopen-logs` returns `reopened: false` | Check log directory permissions (not world-writable), file ownership, and symlinks (`O_NOFOLLOW`); active descriptors remain open until repaired |

Do not retry ambiguous upstream writes. Do not bypass certificate checks, trust
client-supplied forwarding identity, or raise quotas until the workload and host
budget justify the change. Bounded local diagnostics precede load generators;
never point benchmark/probe tools at a live application without the relevant
scope and resource budget.
