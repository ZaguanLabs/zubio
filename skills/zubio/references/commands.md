# Commands and observations

Read the target executables' help first. A source build normally places the four
binaries in `target/release`; the supplied service installs the runtime/admin
pair in `/usr/local/libexec`. Locate actual paths instead of assuming PATH or
switching to a stale binary.

## Current command grammar

```console
zubio --help
zubio --version
zubio run --config /absolute/path/zubio.conf
zubioctl check --config /absolute/path/zubio.conf --schema-only --json
zubioctl check --config /absolute/path/zubio.conf --json
zubioctl doctor --config /absolute/path/zubio.conf --json
zubioctl capacity --config /absolute/path/zubio.conf --clients 128 --requests 32 --upstreams 32 --json
zubioctl explain --config /absolute/path/zubio.conf --listener web --host public.example.test --peer 192.0.2.1 --target /
zubioctl diff --config /absolute/path/zubio.conf --candidate /absolute/path/next.conf --cases /protected/requests.json
zubioctl status --config /absolute/path/zubio.conf
zubioctl diagnose --config /absolute/path/zubio.conf
zubioctl errors --config /absolute/path/zubio.conf
zubioctl balancer --config /absolute/path/zubio.conf --group cluster --member app --disable
zubioctl reload --config /absolute/path/zubio.conf
zubioctl reopen-logs --config /absolute/path/zubio.conf
```

`run` accepts `--config=PATH` too, including dash-leading filenames. It does not
read configuration from stdin. It rejects duplicate options, unknown commands,
extra positionals and empty/missing paths. Help/version never start the daemon.
The current runtime has no operator-command dispatch or external operator-tool
requirement to serve traffic.

| Operation | What it does | What success establishes |
| --- | --- | --- |
| `check --schema-only` | Reads bounded native config; validates semantics | This executable understands the candidate schema |
| `check` | Also preflights local roots, scripts, TLS and socket access | Local snapshots of resources/access are acceptable |
| `capacity` | Offline counts of all client sockets, active requests and all upstream sockets including idle ones. Count clients retaining larger HTTP/2 windows with `--grown-http2` | Tests global counts, buffer budget and optional growth allowance. Peer, pool and additional charges can still bind. Exit 1 for excess demand or invalid config, 2 for usage, 3 for I/O. |
| `explain`, `diff` | Local JSON for synthetic requests with a physical peer and no credentials. Diff reads a separate JSON array of 1..256 cases, at most 256 KiB | Report selected routes, potential handlers and restart changes. Diff exits 1 on changes. Runtime behavior still needs verification. |
| `http2_upload_reserved_bytes`, `http2_upload_growth_skipped` in status | Extra credit already counted in shared buffer reservations and cumulative skipped increases | A skipped increase keeps the initial window. Stream resets and idle reuse retain granted credit until connection teardown. |
| `idle_pool_retirements`, `admission_rejections.site_requests`, `admission_rejections.per_peer_request_rate` in status | Cumulative idle sockets retired (under global pressure or `idle_decay_seconds`), requests refused at site caps, and `429` rejections from `per_peer_requests_per_second` | Compare successive readings with pool connects, reuses, and `idle_decayed`. |
| `diagnose` | Summarizes cumulative private admission failures | Use successive readings to identify changes. Requires a daemon with admission counters. |
| `errors` | Queries bounded recent malformed client request and upstream response captures (with sensitive headers redacted) | Instant root-cause visibility for framing/parser rejections without raising log verbosity. |
| `balancer` | Enables, disables, or reweights a balancer member by upstream name or index over the private control socket | Mutates the live generation without enabling the web `balancer_manager` endpoint; persists across reloads when `preserve_state_on_reload true` is set. |
| `doctor` | Adds redacted identity, certificate, storage, FD/thread/budget diagnostics | Local checks and planning observations; `service_health_checked: false` |
| `status` | Parses disk config, connects to private Unix control socket | Daemon readiness/generation/counters at that instant |
| `reload` | Requests preparation/publication from the startup config path | Only accepted when exit 0 and `reloaded: true` |
| `reopen-logs` | Atomically reopens active file log descriptors (`O_NOFOLLOW`) and flushes/closes previous FDs | Confirmed when exit 0 and `reopened: true` (safe for `logrotate` `postrotate`) |
| `run` | Preflights, binds listeners/control, starts serving | Live process; still needs readiness and application verification |

`status`, `reload` and `reopen-logs` print JSON directly; they have no `--json` option.
`doctor` has no `--schema-only` option. An invalid disk config can make either
control command fail before connecting, while an older generation remains live.

## Exit handling

- `check` / `doctor`: 0 local success, 1 rejected configuration/preflight, 2
  invocation error, 3 read/operational failure. Inspect JSON diagnostics and
  warnings; a warning does not necessarily change exit 0.
- `reload`: 0 accepted, 1 candidate refused, 2 bad invocation, 3 client/I/O failure.
  `reloaded: false` does not imply daemon shutdown.
- `reopen-logs`: 0 reopened (`reopened: true`, `files: N`), 1 reopen failed
  (`reopened: false`; previous FDs retained), 2 bad invocation, 3 client/I/O failure.
- `status`: 0 received state; client/config/socket/I/O failure is normally 3.
- `run`: malformed invocation is 2; startup/operational failure is 3. Check exact
  stderr and installed-version behavior, rather than guessing from a generic code.
- `zubio-migrate --inspect`: **normally exits 1 even after a successful inspection**
  because it cannot declare the site deployable. Read the report.
- `zubio-verify`: 0 complete corpus pass, 1 comparison/validation failure, 2
  invocation error, 3 operational/report I/O failure.

Do not blanket-retry commands on nonzero status. Requests may already have caused
application effects, a reload may have been refused intentionally, or a new
report may have been partly created before an I/O error.

## Private control and telemetry

The control socket is `runtime.directory/control.sock`, mode 0600 under a 0700
service-owned directory. Operate it as the intended service identity. Never
publish it through a route. For diagnosis only, its bounded protocol is a single
`status\n`, `reload\n` or `reopen-logs\n`, then a bounded JSON reply/EOF. A trusted operator with a
known runtime path can query `status\n` directly if invalid disk config prevents
the normal CLI parsing; preserve access checks and deadlines. Fix the actual disk
configuration before using normal lifecycle commands. Do not issue a speculative
raw reload or delete the socket.

When the disk config is invalid, this **status-only** fallback uses the already
established socket path, a cumulative ten-second bound and a 64 KiB reply cap.
Run as the intended control identity; replace the illustrative path. It does
not discover the runtime or repair configuration.

```sh
python3 - /run/zubio/control.sock <<'PY'
import json, socket, sys, time
deadline = time.monotonic() + 10
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(2)
        client.connect(sys.argv[1])
        client.sendall(b'status\n')
        reply = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('status deadline exceeded')
            client.settimeout(remaining)
            chunk = client.recv(min(4096, 65537 - len(reply)))
            if not chunk:
                break
            reply.extend(chunk)
            if len(reply) > 65536:
                raise ValueError('status reply too large')
    print(json.dumps(json.loads(reply)))
except (OSError, ValueError) as error:
    raise SystemExit('Private status failed: ' + str(error))
PY
```

Important status fields:

| Fields | Meaning |
| --- | --- |
| `ready`, `generation`, `worker_failed` | Local runtime/retirement/pressure state; not application health |
| `connections`, `active_requests`, `handshakes_active` | Global frontend and ordinary-request admission |
| `upstream_connections`, `pools_total`, `pools` | Shared live/idle/queued upstream capacity; displayed pools are bounded |
| `buffer_reserved_bytes`, `spool_reserved_bytes`, `spool_uploads_active`, `blocking_tasks_active` | Reservations, not whole-process RSS |
| `authentication_tasks_active` | Shared physical authentication jobs, bounded separately and charged against blocking capacity |
| `tunnel_checks_active` | Bounded physical WireGuard metadata checks; blocking slots/buffers remain charged through cancellation |
| `balancers_total`, `balancers`, `health_checks_active` | Balanced route/member health snapshots and bounded active probes; separate from direct `pools` |
| `status_truncated` | Detail arrays were bounded to keep the private response within 64 KiB; totals remain available |
| `frontend_workers`, `workers`, `handoff_rejected` | Worker queue/activity snapshots and intentional handoff shedding |
| `requests`, `completed`, `partial`, `rejected`, `http2_glitch_closes` | Cumulative counters; cancelled/synthetic responses can be partial; `http2_glitch_closes` tracks H2 frame-abuse terminations |
| `accept_errors`, `accept_resource_errors`, `listeners_under_pressure`, `control_accept_errors` | Listener failure/recovery observations |
| `dropped_logs`, `dropped_file_logs`, `file_log_errors`, `file_log_sinks`, TLS expiry fields | Lossy stderr/file logging pressure, active file sinks and certificate validity observations |
| `tarpit` | Separate synthetic slot/buffer/reputation state, when supported |

Idle upstream sockets retain real socket/buffer reservations. Do not label a
settled pool's configured idle capacity a leak. Compare settled outcomes and
appropriate interval deltas; maxima are lifetime maxima, and concurrent snapshots
are not transactions. Tarpits are excluded from ordinary `active_requests` but
included in total request/accounting and frontend sockets.

## Correct Host/SNI probes

Use a known read-only application path. Pin connection routing while preserving
public authority and certificate checks. For a public origin on 443 mapped to an
approved private 8443 listener, an illustrative command is:

```console
curl --cacert /protected/site-ca.pem \
  --connect-to public.example.test:443:127.0.0.1:8443 \
  https://public.example.test/approved-read-only-path
```

The address, name, path and trust file must match the actual profile. An IP URL
plus a Host header alone does not supply correct HTTPS SNI. Changing the public
URL port can also change validated authority policy. Do not use `-k` as a repair
or infer correct virtual-host selection from loopback connectivity alone.

For comparative testing, use the explicit numeric connection endpoints and case
`authority` in [migration-verification.md](migration-verification.md).
