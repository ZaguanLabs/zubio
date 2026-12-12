# Opt-in tarpits and canary routes

The subsequent [static Markdown/agent-policy milestone](AGENT_SERVING.md) supplies
fresh serving and resource evidence. Results below retain their tarpit-only
artifact identity.

2 November 2026. This milestone implements the bounded synthetic-response and
canary portion of the roadmap after [frontend sharding](FRONTEND_WORKERS.md).
The feature is disabled by default. Running applications, installed services and
production cutover settings were not changed. Markdown variants, bot-tier
classification and message-signature verification remain separate work.

## Configuration

```conf
limits {
    tarpit {
        concurrency 16
        per_peer 1
        buffered_bytes 4194304
        max_duration_seconds 60
        drip_interval_seconds 10
        reputation_entries 1024
        reputation_ttl_seconds 300
    }
}

# Inside the intended `site` block, alongside its ordinary routes:
exact /.env {
    tarpit tag_peer
}

route /.git {
    tarpit tag_peer
}

# A tarpit without automatic peer tagging:
exact /unused-scanner-trap {
    tarpit
}
```

`concurrency` defaults to **0**, disabling the feature. All other defaults are
shown above. A tarpit route without enabled admission fails configuration
validation. Canary paths are explicit existing exact/segment-prefix route
matchers; there are no automatically installed traps or new wildcard grammar.
Only use paths that are intentionally unavailable for the selected application.
An Apache-fallback site retains its existing exclusive whole-site route rule.

| Setting | Accepted bounds |
| --- | --- |
| concurrency | 0..64, and when enabled at most one quarter of the global frontend connection limit |
| per_peer | 1..64, and when enabled at most concurrency |
| buffered_bytes | 1 byte..16 MiB; when enabled must cover at least one stream reservation |
| max_duration_seconds | 1..600 |
| drip_interval_seconds | 1..60 and, when enabled, strictly below the ordinary progress timeout |
| reputation_entries | 0..8192; tag_peer requires nonzero capacity |
| reputation_ttl_seconds | 1..3600 |

The effective tarpit capacity is the smaller of the concurrency setting and the
number of stream reservations fitting its byte pool. Per-peer admission can
reduce it further. Under default protocol sizes each stream reserves **258,048
bytes (252 KiB)** in the separate tarpit pool. The conservative planning formula
is twice header bytes, twice stream buffer bytes, four times target bytes,
128 bytes per header field and 16 KiB overhead. It covers retained request fields,
framing and H2 input planning; it is not an exact allocator/RSS measurement.
A 4 MiB pool covers sixteen such streams. Connection-level reservations remain
in the ordinary global connection/buffer budget.

All `[limits]` changes, including tarpit timing/reputation settings, require
restart. Route changes can be reloaded. A rejected reload preserves the active
generation. Successful reload cancels old tarpits and invalidates old reputation
on the first request consulting the new generation. A late old-generation
request cannot reset the cache back or insert an old tag into the new generation.

## Request and protocol behavior

Shared header framing, authority/SNI, site/route access, transport and target checks
precede tarpit admission. Existing deny routes and method restrictions still
win. Explicit tarpit routes may match protected dot paths because their response
is synthetic: no document-root open or upstream dispatch follows. Other routes
retain the existing protected-path and route/index agreement checks.

A bodyless request receives **403**, no-store and nosniff headers and an
8-byte HTML comment initially and at each interval, until the absolute deadline.
HTTP/1 uses the existing encoder and closes the connection. HTTP/2 uses the
existing frame/flow-control APIs and acts on the individual stream. Normal header
framing stays with actix-http/h2; no deliberately partial status lines or header
syntax were introduced. Tokio's existing timer implementation supplies one
bounded sleep per active response; there is no owned scheduler/timer wheel or
additional thread pool.

HEAD returns an immediate empty 403. Requests with bodies/upgrade-stream framing
also receive an immediate empty denial, without `100 Continue` or upload drain.
Unread HTTP/1 data cannot be reused for another request because the connection
closes. Unread H2 input receives no additional flow-control credit. A stalled
response cannot extend the absolute tarpit lifetime. Cancellation drops an
unfinished H2 send handle; the pinned library documents that this
[resets an unfinished exchange](https://docs.rs/h2/0.4.20/h2/struct.SendStream.html#overview).
HTTP/1 monitors one additional byte/EOF without accumulating input. New input,
disconnect, reload and shutdown cancel the synthetic response. An interrupted
response may end without a final body delimiter; it never appends application
content or another response.

Tarpit requests use their own global slot and byte semaphores plus peer accounting. They do not
consume ordinary request slots, route-pool sockets, upstream/global upstream
slots, spool quotas or blocking-file work. They still consume a frontend socket,
connection buffers and a lightweight task on the assigned frontend LocalSet.
Pool or peer exhaustion returns an immediate 429, with no application fallback.
Cancellation releases all owned tarpit reservations. Mandatory no-store/nosniff
headers are retained even if a response-header rule attempts to replace/remove
them.

## Reputation and trust boundaries

A valid request hitting `tag_peer=true` tags the **observed socket peer**, scoped
to the matched virtual host. Site aliases share that site's tag. Other sites do
not inherit it. Forwarded headers, cookies, User-Agent, header order and alleged
agent-signature headers cannot create a different identity or evade a tag.
Subsequent matching-site requests that pass native policy are diverted before
file, HTTP upstream or FastCGI work. Expiry or eviction restores ordinary policy;
it never grants authorization.

The cache has a single global capacity across all sites/workers. Standard-library
BTreeMap/BTreeSet indexes provide bounded-key lookup, expiry and LRU eviction;
there is no attacker-selected hash function or unbounded history/queue. Each
request purges at most sixteen globally expired entries, then checks its own key
and updates/evicts at most one live entry. All indexes remain within the entry
cap. TTL runs from the canary hit: ordinary lookups update LRU order but do not
extend expiry. A new canary hit can refresh TTL. There is no background per-entry
timer. Entry-count status can include expired entries pending bounded cleanup.

IP reputation is not proof of maliciousness or cryptographic agent identity.
People behind NAT can share a tag. Behind an external reverse proxy, all clients
may share the observed proxy address; keep this tagging policy disabled for that
profile unless that shared identity is deliberately acceptable. An attacker can
also rotate addresses or pollute a finite cache. Clients can disconnect or
ignore an error body immediately, so a tarpit cannot guarantee scanner delay or
make every attack cost the client more CPU than the server. These are bounded,
optional resource/response policies, not a zero-cost defense or an authentication
mechanism.

## Operator observations

Private status includes `tarpit.active`, `capacity`, `buffer_reserved_bytes`,
`buffer_capacity_bytes`, `per_stream_buffer_bytes`, cumulative `admitted`,
`rejected`, `canary_hits`, `reputation_hits`, `reputation_entries` and
`reputation_generation`. It exposes no stored peer identities. Ordinary
`active_requests` excludes tarpits; total requests/completed/partial counters
and normal access logging include them. Resets, disconnects and deadline closure
can contribute partial synthetic responses. Per-worker and global frontend
connection counts still include their sockets.

Doctor reports the configured nested limits and
`resources.tarpit_buffer_reservation_per_stream` (null when disabled). The full
process still needs the service memory/task envelope and workload qualification;
application reservation counters do not include every allocator/kernel cost.

## Validation and artifact

The new optimized daemon has SHA-256
`a7680a81dcfe7f5ffbb55752d666ec9d6bfabbc1cb066df7788d1486cd23f7e4`.
It builds locked/offline with all four workspace executables, without new crates,
features or owned unsafe code. The preceding worker artifact was preserved with
SHA-256 `ea4fff183a3d6636e9c04fbdbe03825821f07e79d32043ba2990c8d2ef6b9cd0`.
These local builds are not independently reproduced or deployed releases.

**247 Rust tests pass**, including twelve new cases for policy opt-in/bounds,
slot/peer/byte ownership, TTL/LRU/generation behavior and enabled protocol cases.
The runtime/proxy/FastCGI/tarpit suites were rerun with shared fixtures configured
for four frontend workers: **82 passing executions**, with the same two existing
external cases ignored in those suites. The workspace retains eleven existing
external fixtures ignored in total. Forty-one Python tests, strict Clippy,
formatting, twenty owned crate roots plus the unsafe compiler negative control,
and the 157-package production dependency boundary pass. Fresh cargo-audit finds
zero known vulnerabilities/informational warnings in 173 lockfile packages at
RustSec `263a4d951a0867d4bddc29dddd6d59427c78f9a7`; cargo-deny passes with its
existing duplicate-version warnings and no ignores.

Enabled wire regressions cover global isolation while normal request slots are
fully occupied, per-peer/global exhaustion, real socket disconnect/reset cleanup,
TTL expiry, site scope, forwarding-header spoofing, rejected policy reloads,
route-access checks, mandatory cache policy, no backend contact for diverted
proxy/FPM routes, HTTP/1 pipeline closure, no `100 Continue`, H2 zero-window
absolute expiry, healthy concurrent H2 traffic, reload and shutdown.
Release [one-worker](TARPIT_HARDENING_PROBES_1.json) and
[four-worker](TARPIT_HARDENING_PROBES_4.json) probes repeat the prior transport,
upload and partial-H2-header deadline controls against this same new artifact.

The enabled [one-worker](TARPIT_BUDGET_1.json) and
[four-worker](TARPIT_BUDGET_4.json) resource profiles both hold:

- All 64 tarpit slots and 8,192 reputation entries.
- 15.75 MiB of separate tarpit stream reservations.
- All 512 MiB of spool and 64 MiB of ordinary buffer reservations.
- 319 frontend connections and 32 ordinary active requests.

Before the ordinary FPM uploads began, the 8,192 canary requests and 64 retained
tarpits consumed zero ordinary request/upstream/spool/blocking admission. The
full-pressure samples peaked at **582,979,584 bytes (556.0 MiB)** for one worker
and **583,938,048 bytes (556.9 MiB)** for four, including Python and tmpfs files.
Fresh disposable user services applied MemoryHigh=768M, MemoryMax=1G,
CPUWeight=100, TasksMax=256 and LimitNOFILE=8192. Memory high/max/OOM deltas were
zero, service logs report zero swap, and both exited successfully and were
collected. These cases use small plaintext headers and inert backend sockets;
they do not qualify arbitrary large-header/TLS/application traffic or worker
counts above four.

A separate [disabled-feature four-worker control](TARPIT_DISABLED_BUDGET_4.json)
repeats the ordinary full spool/buffer workload on the same artifact, with zero
tarpit admission or reputation enabled. It also remains within the service
memory envelope and exits successfully.

## Disabled-feature performance observations

Fresh full-TLS/static benchmarks compare the preserved worker binary with the
new binary while `limits.tarpit.concurrency` remains zero. Each case validates
16,384 responses, with 64 warm-ups per worker setting, four Python driver
processes, 4 KiB bodies and access logging disabled. Native admission is sized
for the benchmark as in the worker report. All four artifacts had zero rejected
or partial requests and matching request/completion counts.

The first pair ran [preceding binary](TARPIT_DISABLED_BASELINE_TLS.json) before
[new binary](TARPIT_DISABLED_TLS.json):

| Clients | Previous 1 worker req/s | New 1 worker req/s | Previous 4 workers req/s | New 4 workers req/s |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1,458.7 | 1,402.7 | 1,433.6 | 1,342.5 |
| 8 | 5,951.8 | 5,529.4 | 8,056.5 | 7,837.1 |
| 32 | 5,782.4 | 5,503.4 | 12,799.2 | 12,009.1 |
| 128 | 5,684.7 | 5,268.7 | 12,979.1 | 12,732.8 |

This pair was approximately 2..7% slower with the new binary, so a second pair
reversed the order: [new binary first](TARPIT_DISABLED_TLS_REPEAT.json), then
[preceding binary](TARPIT_DISABLED_BASELINE_TLS_REPEAT.json):

| Clients | Previous 1 worker req/s | New 1 worker req/s | Previous 4 workers req/s | New 4 workers req/s |
| ---: | ---: | ---: | ---: | ---: |
| 32 | 5,383.6 | 5,366.5 | 11,710.6 | 11,616.1 |
| 128 | 5,220.9 | 5,079.5 | 11,936.5 | 12,022.9 |

The reversed pair places the new binary within 2.8% with one worker and within
1% with four workers at these two concurrency settings. The larger first-pair
gap did not recur; changes in host/order effects remain plausible. These runs
on a shared host do not isolate small code/CPU/cache costs or establish causal
attribution or a statistical regression bound. Both pairs are retained rather
than selecting one as a capacity guarantee. The new four-worker configuration
continues to demonstrate parallel execution. Enabled-cache throughput and
application-specific latency need separate workload qualification.

## Reproduction and remaining work

From the repository root, choose new report paths (exclusive creation, mode 0600):

```console
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test --workspace --locked --offline -j 2
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 ZUBIO_TEST_FRONTEND_WORKERS=4 cargo test -p zubio --test runtime --test proxy --test fpm --test tarpit --locked --offline -j 2
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target cargo build --workspace --bins --release --locked --offline -j 2
python3 scripts/benchmark_daemon.py --binary /tmp/zubio-daemon-audit-target/release/zubio --output /tmp/zubio-tarpit-disabled-tls.json --workers 1 4 --tls --fresh-connections --handlers static --processes 4 --requests 16384 --concurrency 1 8 32 128
systemd-run --user --wait --pipe --collect --unit=zubio-tarpit-qualification -p MemoryAccounting=yes -p MemoryHigh=768M -p MemoryMax=1G -p CPUWeight=100 -p TasksMax=256 -p LimitNOFILE=8192 /usr/bin/python3 "$PWD/scripts/qualify_daemon_budget.py" --binary /tmp/zubio-daemon-audit-target/release/zubio --workers 4 --tarpits --output /tmp/zubio-tarpit-budget.json
```

The resource fixture requires Linux cgroup v2, a user systemd manager and tmpfs
capacity for 512 MiB of spools. Without `--tarpits`, the qualifier preserves its
ordinary spool/buffer workload. No installed service is changed by the fixture.
Independent security/concurrency review, protocol fuzzing, stalled-storage soak
and target-service qualification remain open alongside the remaining roadmap.
