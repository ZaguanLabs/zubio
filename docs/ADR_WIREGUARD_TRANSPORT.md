# Explicit WireGuard transport for private TCP upstreams

Native upstreams may opt into `tunnel={kind='wireguard',interface='wg0'}`. This is
Linux-only, restricted to numeric non-loopback private TCP destinations, at most
16 tunneled upstream declarations and at least two configured blocking tasks.
Without verified TLS or this explicit option, non-loopback TCP remains rejected.
Public/DNS/link-local destinations, Unix tunnel endpoints, unknown tunnel kinds,
verification bypasses and invalid interface names remain rejected. TLS may also
be used on the pinned connection; its CA/name checks remain mandatory then.

Preflight uses bounded NETLINK_ROUTE RTM_GETLINK queries to require the exact
configured interface name, positive interface index, WireGuard link kind and UP
flag. It tests an unconnected TCP socket's index binding as the actual caller.
It never reads WireGuard keys, dumps peers, creates interfaces, changes routing,
adds capabilities or contacts an application. Schema-only validation cannot
establish any of these kernel/permission facts.

Each parsed configuration caches its proved index for pool construction. Each
preflight rechecks the real link and rejects changed identity. Before each new
TCP connection, a kernel query rechecks name/kind/index/state; the outgoing socket
then uses SO_BINDTOIFINDEX. Failed proof or binding never opens an unbound socket.
Existing pooled sockets retain their interface binding. Numeric destination and
application authority remain separately configured. Kernel and privileged
network configuration, including WireGuard peer/AllowedIPs setup, remain trusted
parts of this transport boundary. This is not application health or agent
attestation.

Route queries run in the shared physical blocking pool because kernel dispatch
may wait for RTNL. Linux 5.14 registers GETLINK without the unlocked-doit flag;
see [rtnetlink.c](https://github.com/torvalds/linux/blob/v5.14/net/core/rtnetlink.c).
There are at most two concurrent runtime checks, also limited to half the blocking
quota. Each holds a unified blocking permit and 16 KiB reservation from the global
buffer quota. All reservations move into the physical job and survive caller
timeout/cancellation. The async proof wait is 250 ms; socket send/receive timeouts
are also configured. A stalled kernel syscall can outlive that waiter, retaining
its reservations rather than permitting replacement work without a bound.
The proof socket is closed before creating TCP; up to two retired proof fds can
outlive cancelled upstream attempts and are included in doctor planning.
Transport connect/TLS deadlines and no-replay behavior remain in force.

Admission exhaustion on tunnel-backed pools returns 503; proof/connect errors
return 502, or 504 for timeout. Existing Unix backlog behavior remains 502.
Private status includes `tunnel_checks_active`. Doctor reports tunnel upstream
count, check capacity and the probe reservation ceiling, charged within the
existing buffer budget. These are reservations, not a complete RSS estimate.

The shipped default unit does not allow AF_NETLINK. An opted-in deployment needs
an explicit service drop-in permitting that family while retaining the other
restrictions and empty capability sets, for example:

```ini
[Service]
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
```

Arrange existing WireGuard readiness outside Zubio. A missing/down/changed link
must fail closed rather than trigger automatic interface creation or plaintext
fallback. Qualify startup/reload under the actual UID and complete unit sandbox.

Regression coverage includes bounded/malformed/duplicate kernel metadata,
non-WireGuard and missing interfaces, strict typed config, zero unbound TCP
fallback and retained physical reservations through cancellation/timeout.
Actual fidelity preflight passed for the two private destinations under UID969 /
GID968, NoNewPrivileges and zero capabilities with AF_NETLINK allowed. Wrong-kind,
missing-interface and AF_NETLINK-denied sandbox cases failed as intended. This
was a local preflight only: no listener or application upstream was contacted.
Pinned application traffic, complete site migration and production activation
still require their own qualification.

## Exact source deployment approvals

An Apache native selection may explicitly declare:

```toml
proxy_tunnels = [
  {kind='wireguard', address='10.0.0.2:3006', interface='wg0'}
]
```

These are exact numeric socket addresses, with at most 16 unique approvals per
selection. Every approved address must occur as an actual direct HTTP/WebSocket
destination. Once opted in, every remote private direct destination in that site
needs approval. Unused/duplicate/foreign/loopback/public/CIDR/DNS approvals fail;
interfaces use the native validator. Approved data never changes destination IP,
port, application authority, route or request framing. The compiler emits typed
native upstream tunnel tables and the deployment/candidate hashes bind the
choice. Real native link/binding preflight remains mandatory; a source approval
cannot override it.

The initial subset rejects balanced groups when tunnel approvals are present:
shared group/member transport needs separate qualification. Apache fallback and
nginx approvals are unsupported. Other proxy/path/WebSocket/balancer/header and
application contracts keep their existing gates. This is not permission to treat
all private plaintext addresses as safe or to suppress source TLS policy.
