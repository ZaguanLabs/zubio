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
| Configuration | `/etc/zubio/zubio.toml`, root-owned, service-readable; directory 0750 and file 0640 with a controlled service group |
| Runtime | `/run/zubio`, created by systemd as `zubio:zubio` mode 0700; control socket and anonymous upload spools only |
| Document roots/scripts | Explicit qualified paths outside runtime and certificate storage; service-readable, normally not service-writable |
| Certificates/keys | Explicit qualified paths outside document roots; renewal-managed and service-readable, with keys 0600 for the service owner or controlled 0640 for a root-owned file, without world access or group write |
| HTTP/FPM Unix sockets | Application-owned paths outside `/run/zubio`; establish parent-directory trust and service-user access separately |
| Logs | Structured stdout/stderr in the journal; host policy must set retention/disk limits |

The [service configuration example](../config/zubio-service.example.toml) is a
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

## Preflight and local diagnosis

Run these as the service identity with the same filesystem/group view:

```console
/usr/local/libexec/zubioctl check --config /etc/zubio/zubio.toml --json
/usr/local/libexec/zubioctl doctor --config /etc/zubio/zubio.toml
/usr/local/libexec/zubioctl doctor --config /etc/zubio/zubio.toml --json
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
/usr/local/libexec/zubioctl status --config /etc/zubio/zubio.toml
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
/usr/local/libexec/zubioctl reload --config /etc/zubio/zubio.toml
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
