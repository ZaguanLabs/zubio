# Operating Zubio

Status: service artifacts and local diagnostics implemented. Target-host service,
application, capacity and rollback rehearsals are pending. Nothing in this
document records permission to change `fidelity` or means M6 has passed.

The [binary extraction](BINARY_LAYOUT.md) moves operator commands to separate
executables. Install the matched runtime/admin pair and update unit preflight,
reload and renewal-hook commands together. The runtime still validates startup
and reload internally. Existing deployed monolithic canaries keep their recorded
commands/artifact identities until an explicit deployment updates them.

## Files and service identity

Before installation, retain the exact committed source and independently built
matching artifacts from the [offline reproducibility recipe](REPRODUCIBLE_BUILD.md).
Bind that evidence to the reviewed tests/advisory results and deployment record;
matching binaries alone do not qualify this service or the actual applications.

The [unit](../deploy/systemd/zubio.service) runs as the fixed `zubio` user/group.
The [sysusers definition](../deploy/sysusers.d/zubio.conf) prepares a locked
service account; verify its shell path on the target. Keep account creation,
installation, group changes and activation in the reviewed deployment change.

| Item | Shipped layout / ownership contract |
|---|---|
| Runtime and administrator | `/usr/local/libexec/zubio` and `/usr/local/libexec/zubioctl`, root-owned, executable, not service-writable; migration/verifier executables need not be installed on the serving host |
| Configuration | `/etc/zubio/zubio.conf`, root-owned, service-readable; directory 0750 and file 0640 with a controlled service group |
| Runtime | `/run/zubio`, created by systemd as `zubio:zubio` mode 0700; control socket and anonymous upload spools only |
| Document roots/scripts | Explicit qualified paths outside runtime and certificate storage; service-readable, normally not service-writable |
| Certificates/keys | Explicit qualified paths outside document roots; renewal-managed and service-readable, with keys 0600 for the service owner or controlled 0640 for a root-owned file, without world access or group write |
| HTTP/FPM Unix sockets | Application-owned paths outside `/run/zubio`; establish parent-directory trust and service-user access separately |
| Logs | Structured stdout/stderr in the journal by default; optional Apache-compatible `access_log` and `error_log` files under a confined non-world-writable directory such as `/var/log/zubio` (`LogsDirectory=zubio` drop-in) |

The [service configuration example](../config/zubio-service.example.conf) is a
loopback HTTP static staging site on port 8080. It is not the production site/TLS
inventory. Do not replace an upstream socket's owner, permissions or pathname
to make an example work. Add only the inventoried supplementary groups in a
reviewed unit drop-in, then restart for group changes to take effect.

The unit uses `ProtectSystem=strict`, a private temporary directory, hidden home
directories and only INET/INET6/UNIX address families. Runtime is its writable
area. These settings must match real paths: home-hosted sites are hidden and
application sockets in `/tmp` may be invisible. Inspect actual unit overrides,
mounts, groups and namespace access. An unsandboxed root check cannot establish
service-user access. See [systemd execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).

No capabilities are enabled by default. For approved privileged frontend ports,
the [optional ports drop-in](../deploy/systemd/privileged-ports.conf.example)
grants only `CAP_NET_BIND_SERVICE` to the non-root process. Install it separately
only after listener ownership and rollback are established. Avoid file capabilities
on the binary: a unit-scoped grant keeps the privilege with that service.

`LimitNOFILE=8192` and `TasksMax=256` are development profile ceilings, not measured
production budgets. Align them with the accepted [baseline](BASELINE.md), actual
thread/FD observations and native admission limits. `TimeoutStopSec=75` allows
the default 30-second connection drain, a further runtime shutdown wait of up to
30 seconds for blocking work, and margin. Increase the unit stop timeout with
a documented margin if native deadlines change. Runtime is removed
when the unit stops; never put certificates, configuration or upstream sockets
there. Anonymous spools cannot survive process exit as named leftovers.

The hardened default profile sets `MemoryHigh=768M`, `MemoryMax=1G`, memory/CPU
accounting and `CPUWeight=100`. The weight is relative scheduling policy, not a
hard CPU-time cap. The [default-profile qualification](DAEMON_HARDENING.md)
filled 32 anonymous spools, all 512 MiB of spool reservations and the 64 MiB
buffer reservation budget in a disposable user service. That fixture peaked at
about 553 MiB with no high/max/OOM events. It does not qualify arbitrary TLS,
route-count, application or storage profiles. Requalify the ceilings in a unit
drop-in when increasing native budgets or changing the workload. Tmpfs-backed
spools are charged as memory; a buffer counter alone cannot size the cgroup.
The user-service fixture validates these resource properties, not the installed
system service's identity, filesystem sandbox, paths or certificate renewal.

## Preflight and local diagnosis

Run these as the service identity with the same filesystem/group view:

```console
/usr/local/libexec/zubioctl check --config /etc/zubio/zubio.conf --json
/usr/local/libexec/zubioctl doctor --config /etc/zubio/zubio.conf
/usr/local/libexec/zubioctl doctor --config /etc/zubio/zubio.conf --json
```

`doctor` report version 1 contains shared local preflight errors, effective UID/GID,
all configured native limits, socket ownership/mode/effective write-access results,
certificate-chain validity timestamps, the caller's soft/hard NOFILE and runtime
filesystem available bytes/inodes. Sites/upstreams use zero-based configuration
indices; endpoint paths, authorities, hostnames and key material are omitted.
Located errors still identify the configuration file. Protect these reports as
deployment metadata.

Local preflight rejects inaccessible or incorrectly owned runtime directories,
missing/non-socket Unix endpoints, missing effective write access, unreadable
handler resources, invalid TLS material and runtime/TLS files inside canonical
document roots. The new access checks are diagnostic snapshots, not permission
tokens or protection against later path replacement. Actual opens/connects still
decide access. Linux effective-credential access checks are described in
[access(2)](https://man7.org/linux/man-pages/man2/access.2.html).

The sample service hides home directories with `ProtectHome=yes`. A deliberately
approved home-based document root can instead use `ProtectHome=tmpfs` plus an
exact read-only bind, such as `BindReadOnlyPaths=/home/example/public`, in a local
service drop-in. Verify the source directory components, preserve their existing
permissions and expose only the required root. Preflight from a login shell does
not verify this mount namespace: repeat it and serving probes inside the effective
service sandbox. Keep unrelated home directories hidden and the serving identity
unprivileged.

Verified WireGuard upstreams need `AF_NETLINK` in `RestrictAddressFamilies` for
their read-only route-netlink link checks, both during preflight and on dialing.
The optional `deploy/systemd/zubio-wireguard.conf` drop-in permits this family
while retaining an empty capability set. Install it as
`/etc/systemd/system/zubio.service.d/20-wireguard.conf` only when these upstreams
are configured; the base unit keeps its smaller socket-family allowlist.
An older unit limited to INET/INET6/UNIX can pass a login-shell check and still
fail inside the service with `E_UPSTREAM_TUNNEL`. Repeat the check in the actual
sandbox. After changing this setting, a daemon restart is required; reloading
configuration or running `daemon-reload` does not relax the running process's
filter. Plan reconnection of active upgraded/streaming requests before restarting.

Warnings identify certificate expiry within 30 days, insufficient FD planning
headroom, unavailable runtime capacity and insufficient available spool space.
The FD estimate adds configured accepted sockets, upstream sockets, active
requests, spool uploads, listener count and 64 overhead descriptors. It is a
planning estimate, not a measured bound. Available filesystem space is shared
and can change. `null` NOFILE values mean unlimited; absent filesystem capacity
means unavailable. The report also explains shared admission when per-route
pool maxima exceed the global upstream limit. Warnings do not change exit 0;
operators must resolve relevant warnings before release.

`doctor` does not bind/dial, contact control, create spool files or change limits.
It cannot prove listener availability, upstream health/identity, application
behavior, anonymous-file support or the installed service sandbox. FPM startup
tests anonymous temporary-file creation. Local success is always separate from
live readiness and application qualification. Exit codes follow `check`: 0 local
checks passed, 1 invalid config/preflight, 2 invocation error, 3 config read error.

## Start, status and reload

Before an authorized installation/start, validate the final installed unit and
configuration with the target's own systemd and Zubio:

```console
systemd-analyze verify /etc/systemd/system/zubio.service
```

Use the actually installed unit path if packaged under `/usr/lib/systemd/system`.
Check the unit plus effective drop-ins. `ExecStartPre` runs `check` inside the
service's execution context; its failure prevents startup. The unit's `Type=exec`
means the executable was launched, not that Zubio or its backends are ready.
There is no socket activation or readiness notification in this release.
[systemd service lifecycle](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html).

After authorized startup, query private status as the service user:

```console
/usr/local/libexec/zubioctl status --config /etc/zubio/zubio.conf
```

Require `ready: true`, then run the approved Host/SNI/application manifest and
observe error/latency/resource budgets. Status readiness covers local runtime,
listener pressure and drain state; it is not upstream or application health.
Control access stays in the 0700 runtime directory. Do not proxy or publish it.
Control can time out under exhaustion/drain, so also inspect the main process,
listening sockets, unit result and bounded recent journal entries.

For configuration/certificate updates, retain the complete previous set, prepare
new material under protected paths, run `check`, then request reload:

```console
/usr/local/libexec/zubioctl reload --config /etc/zubio/zubio.conf
```

The unit's `ExecReload` uses that same command. Require exit 0 and
`reloaded: true`, a newer generation, successful new TLS connections and the
approved application cases. A failed candidate retains the old generation.
Limits, listener definitions and runtime settings require a validated restart.
Executable upgrades also require restart, with measured interruption. SIGHUP
also requests reload of the startup configuration path, but does not return
acceptance to its sender; use the control command for a confirmed result.

A successful reload retires existing frontend TLS identities. Idle HTTP/1.1
connections close; clients use a fresh connection for subsequent requests. An
old handshake must not access a newly assigned site. Active work has the bounded
drain behavior of the configured shutdown deadline. Certificate reload does not
promise that a persistent connection remains usable. The
[actual private-canary rehearsal](MVP_PRIVATE_CANARY_TLS.md) verifies idle
retirement and fresh certificate identities under its installed permissions.

Certificate renewal remains external. The renewal owner must install a complete
service-readable matching pair, run local validation and invoke reload; record
the hook, result, new served expiry and failure alerting. A successful renewal
tool alone does not prove Zubio loaded the renewed certificate. Expired or
not-yet-valid chain certificates fail preflight. Rehearse renewal and failed
reload before release, with the previous valid material retained.

## Apache-compatible file logs and rotation

When `access_log` or `error_log` is configured under `/var/log/zubio`, install
the optional [file-logs drop-in](../deploy/systemd/file-logs.conf.example)
(`LogsDirectory=zubio`, `LogsDirectoryMode=0750`, `ReadWritePaths=/var/log/zubio`)
so `ProtectSystem=strict` remains intact. Setting `logging { access false }`
suppresses redundant per-request JSON lines on stderr/journald while keeping
lifecycle/error diagnostics in the journal. On hosts where `rsyslog` mirrors
journald into `/var/log/messages`, the optional
[rsyslog filter](../deploy/rsyslog.d/zubio-journal-filter.conf.example) prevents
duplicate disk writes.

For `logrotate` (see [zubio.example](../deploy/logrotate.d/zubio.example)),
reopen log descriptors atomically after rotation without restarting or reloading
TLS/routes:

```console
/usr/local/libexec/zubioctl reopen-logs --config /etc/zubio/zubio.conf
```

`reopen-logs` requires exit 0 and `reopened: true`, confirming that every new
inode has been opened (`O_NOFOLLOW | O_APPEND`) and all previous buffers were
flushed and closed before returning. Sending `SIGUSR1` to the daemon triggers the
same reopen asynchronously without returning status to the caller. If reopening
fails (for example, broken ownership or a symlink at the target path), the daemon
retains its previous descriptors, logs `logs_reopen_error` and returns
`reopened: false`.

With the default global `vcombined` format (`%v:%p %h ...`), GoAccess reads the
shared file directly:

```console
goaccess /var/log/zubio/access.log --log-format=VCOMBINED
```

Per-site files default to `combined` (`goaccess --log-format=COMBINED`).
Check `dropped_file_logs`, `file_log_errors` and `file_log_sinks` in `zubioctl status`
and `log_files` / `fd_planning_estimate` in `zubioctl doctor --json`.

## Failure handling and release gate

SIGTERM requests draining; systemd permits 75 seconds in the example unit before
enforcing termination. Native drain and runtime shutdown have separate waits;
blocked filesystem work or control preparation still needs target-host stop
qualification. Native error categories and private counters are
documented in [CONFIGURATION.md](CONFIGURATION.md). On startup failure, inspect
the located `check` errors, effective service permissions, bind ownership and
bounded journal output. Do not hide collisions with automatic alternate ports.
Do not delete an upstream socket or an active control socket. Explicit service
stop removes this unit's runtime directory before a clean restart.

After functional acceptance, prepare controlled test deployment: qualify the
exact service sandbox, source/lock/toolchain/binary identity, dependency/security
review, reproducibility, actual site workflows, finite resource limits, TLS/renewal
and recovery. Reuse matching evidence and rehearse [ROLLBACK.md](ROLLBACK.md).
Performance/capacity measurement and tuning come last, before widening traffic;
benchmark targets do not block ordinary UAT or a limited controlled trial. An
installed unit and passing local tests do not complete public deployment gates.
Enablement, start, listener changes and progressive cutover require the concrete
reviewed deployment authorization.


The [actual private service-account qualification](MVP_SERVICE_IDENTITY.md)
records a dedicated locked principal, selected root-owned group-readable config/
test keys, kernel limits, identity rollback, reload rejection and certificate
rotation/inverse. The first canary now needs `sudo -n -u zubio` for control access.
One observed private restart includes a refused connection; use its recorded
sampling window rather than promising zero downtime. Other profiles' identities,
production keys/upstream access, accepted budgets and real renewal remain separate.

The [conditional first public-site packet](MVP_FIRST_PUBLIC_SITE.md) prepares a
separate non-root 8443 origin unit and one-host Cloudflare route, preserving the
shared Apache listeners and private canaries. It records the actual custom
firewall owner and existing renewal state. Its proposals are unapplied; complete
the stated review, permission, renewal and observation gates before activation.
The [Certbot integration rehearsal](MVP_CERTBOT_RENEWAL_REHEARSAL.md) now qualifies
disposable successor storage, preserved key group/mode and hook-driven reload/
inverse. Installed Certbot logs a failed hook without raising it to its caller;
check actual served expiry/identity and hook errors separately from renewal status.

## Frontend workers

The default remains one frontend worker. Set `[runtime] frontend_workers = 4`
explicitly to enable four frontend LocalSets, then check/doctor the candidate
and perform a validated restart. `worker_queue_capacity` defaults to 32 per
worker. Runtime worker/queue changes cannot be reloaded; a refused reload retains
the active generation. All workers share the same exact admission quotas,
upstream pools, blocking semaphore and Tokio blocking pool.

`doctor --json` reports the configured frontend count, queue capacity and
`thread_planning_estimate = 2 * frontend_workers + blocking_tasks + 4`.
Configuration rejects estimates above the supplied unit's `TasksMax=256`.
This leaves the daemon/controller/logger and reserve headroom in the planning
formula; inspect actual cgroup task use as well. Per-worker socket handoffs
consume the ordinary global connection/peer/buffer reservations before queuing.
A queue is not an additional budget. Status includes per-worker queued/active
counts, cumulative accepts, handoff rejection count and the worker failure flag.

Validate worker changes with the [frontend qualification](FRONTEND_WORKERS.md),
including full TLS handshakes and the actual application's traffic mix. CPU
weight is not a CPU quota. Requalify memory limits when worker counts or
admission settings change. An unexpected worker exit cancels acceptance and
returns an error so the unit's normal failure-restart policy can apply.
Workers drain concurrently on stop; an already running blocking syscall can
outlive its async waiter, so external `TimeoutStopSec` remains necessary.

## Optional tarpit policy

The [tarpit/canary milestone](TARPITS.md) is opt-in. Default configuration leaves
it disabled and creates no traps. Global tarpit quotas/timing/reputation settings
require restart; route-only changes can reload. Successful reload/stop cancels
old synthetic responses. Status keeps ordinary `active_requests` separate from
`tarpit.active`, while total request/access-log accounting includes both.

Qualification includes 64 retained tarpits and 8,192 reputation entries alongside
full default spool/buffer pressure, using one and four workers. Requalify for the
actual TLS/header/application mix. Canary tags identify the socket peer within a
site; they are unsuitable for distinct clients hidden behind a shared proxy/NAT
identity unless that behavior is intentional. Native authorization remains
independent of reputation expiry/eviction. This policy cannot force a scanner to
wait for the response or guarantee client/server CPU cost asymmetry.

## Optional agent serving

[Static Markdown and generated policy](AGENT_SERVING.md) are explicit opt-ins.
Markdown siblings are ordinary published files subject to the same native route,
filesystem and access checks. Maintain their content/encoding with the site;
there is no runtime HTML conversion or User-Agent trust. Keep `Vary: Accept` in
any external cache configuration as well. Native response rules preserve that
Vary dimension and separate Markdown ETags.

Generated policy text is public configuration data, subject to site/matching
native route guards, with no application-session lookup. Use only intentionally
advertised paths. Its crawl/token budgets are advisory, and its convenience
well-known alias is not a standardized authorization or signature endpoint.
Policy/site/route changes use the normal transactional reload; compiled bytes
stay attached to their generation. Service qualification includes the enabled
features alongside tarpit/reputation and full spool/buffer pressure.
