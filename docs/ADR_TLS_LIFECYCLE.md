# TLS lifecycle and expiring stateful resumption

Zubio previously inherited rustls 0.23.46's count-bound per-configuration server
cache without a Zubio expiry policy. The captured Apache configuration explicitly
sets 300 seconds. Native resumption now has global quotas and monotonic expiry.

## Native session limits

```toml
[limits.tls_sessions]
entries = 256
bytes = 1048576
lifetime_seconds = 300
```

These defaults apply to existing configurations. Permit 0..4096 entries, at most
64 MiB charged retained storage (at least 2048 bytes when enabled), and 1..86400
seconds lifetime. Zero entries disables resumption; bytes may then be zero.
All these global limits require restart when changed.

One pool charges all workers, listener cohorts and retained/candidate generations.
Distinct TLS cohorts and HTTP protocol policies have independent namespaces;
identical cohorts still share their prepared frontend/configurations. Successful reloads create fresh namespaces for new
connections. Failed reloads retain the active namespace. Namespace destruction
releases quotas and wipes retained keys/values, without retaining a Generation.

Each entry permits at most a 64-byte key and 16-KiB value. Charges include both key
copies, exact boxed value storage and a conservative 1024-byte metadata allowance.
These charges do not account for every allocator, in-flight TLS clone or kernel
cost; handshake admission remains independently bounded. Expiry-order eviction
and cleanup perform bounded work. Reads/replacement do not extend a live key's
deadline. Atomic take prevents repeated TLS 1.3 consumption; TLS 1.2 retrieval
can repeat within its deadline.

Expired entries never resume. A one-second timer removes up to 256 expired
entries per tick, skips missed ticks and is not polled on plaintext-only or
disabled-cache servers. Individual cache operations remove at most eight
background entries plus an exact expired lookup. This provides bounded physical
cleanup, not instantaneous erasure at the expiry instant. Resource pressure can
discard sessions early and trigger full handshakes. No timer exists per session.

Stateless tickets are explicitly disabled. Stateful TLS 1.3 tickets are enabled
with the cache; rustls advertises its built-in lifetime, but Zubio independently
enforces the shorter server deadline. Offering an expired ticket falls back to a
full handshake. This is a per-entry deadline, not a forced full certificate check
across newly issued tickets. Early data and half-RTT application data stay disabled.

Private status adds `tls_sessions` with enabled/healthy, entries, charged_bytes,
hits and misses. Debug and status expose no identifiers/secrets. Owned incoming
and retained buffers are zeroized on removal/drop; buffers returned to rustls
have that library's separate lifecycle. A poisoned cache rejects resumption and
reports unhealthy; full handshakes remain possible.
Treat numeric counts as unavailable when health is false.

## Apache migration choice

An Apache deployment with exclusively native selections may opt into:

```toml
tls_lifecycle_policy = "zubio_tls_lifecycle_v1"
```

Only single literal effective-global declarations qualify. Proven true wrappers
can establish this scope while discovery retains original parents. Duplicate,
unknown, variable, scoped and unresolved declarations remain blocking.

`SSLPassPhraseDialog builtin` or a literal absolute `exec:` helper is replaced by
noninteractive unencrypted-key preflight. Native never invokes a helper, shell or
prompt; encrypted keys fail without a candidate. `SSLCryptoDevice builtin` selects
the existing fixed native provider. External engines/devices remain unsupported.
This does not reproduce OpenSSL, system crypto/FIPS or hardware-token policy;
those retain independent qualification.

A paired global `SSLSessionCache shmcb:/absolute/path(size)` and
`SSLSessionCacheTimeout seconds` projects ceilings only. Require an explicit
2048-byte..64-MiB size and 15..86400 seconds. Native bytes/lifetime take the minimum
of source ceilings and configured native budgets; entry count is preserved and
disabled stays disabled. No shared-memory file or provider is opened. Other
providers, missing/default capacity/lifetime, vhost overrides and ambiguity remain
blocking. Native and Apache allocation/accounting models differ.

Reports mark recognized rules S_NATIVE_TLS_LIFECYCLE, not inactive. Cache rows
point to `limits.tls_sessions`; other rows associate with emitted sites. The
choice changes deployment hashes, not source fingerprints. Authentication,
certificates/renewal, protocols/ciphers, ticket directives, FIPS and application
rules are not waived. Apache documents the source [session timeout](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslsessioncachetimeout)
and [key dialog](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslpassphrasedialog).

## Regression scope

Core tests cover expiry/non-renewal, global count/bytes, namespace isolation/drop,
concurrent insertion and atomic consumption, bounded idle cleanup, input bounds,
disabled storage, poison handling and redaction. Native TLS 1.2/1.3 wire tests
observe valid resumption, offered expired sessions falling back to full handshakes,
successful/failed reload behavior, listener isolation and authority enforcement.
Disabled mode emits no TLS 1.3 tickets. Compiler tests cover explicit choices,
projection without budget increases and independent security gates.

The optional real Apache fixture uses owned certificates, cache and helper. It
compares full/resumed/expired handshakes, then positively executes the source
helper for an owned encrypted key. Native preflight must reject encrypted keys
without invoking it. Actual key access/renewal, clients, applications, source
completeness, throughput and release qualification remain deployment requirements.

## Qualification on 5 November 2026

Full checks passed 568 Rust tests (31 external cases ignored by default), 51
Python tests, format, strict Clippy, binary builds, safety and runtime dependency
boundaries. All 42 selected target tests passed as the service identity with no
capabilities in private networking, including sixteen real Apache comparisons.
The encrypted-key positive control waits for a completed TLS request before
checking the helper counter; an open TCP socket alone does not prove SSL startup
has completed. Current test ELFs match the checked source build.

The current CLI fixture freshly observes its module/directive checkpoint,
exports the explicit lifecycle choice with 512000 bytes/300 seconds, and rejects
seven missing/wrong-contract, prefix and stale-evidence cases. It starts no
serving listener and dials no upstream. During-execution target cgroup receipts
show the 256-MiB cap, no limit/OOM events and bounded fixture memory; these are not
production capacity measurements. Read-only target evidence records FIPS off
and the DEFAULT crypto-policy label, not native compliance attestation.

Eleven all-site replays retain 130 selections and no complete candidate. The new
profile changes only rules 237..240, clearing 520 selected-site findings (544
including six unselected source scopes). Source provenance/fingerprints and
other rule evaluations remain identical; 66 partial handler plans persist.

A separate isolated debug-binary comparison completed 1536 fresh full-TLS static
requests per artifact at concurrency 1, 8 and 32 with four frontend workers and
four Python drivers. Both runs validated all payloads without rejected/partial
requests or retained transport work. CPU/rate observations were similar in this
single run, and FDs settled to the same count. Python costs and an explicit
two-core CPU quota limit interpretation; it establishes neither production
capacity nor a statistical throughput improvement. Raw identities, timings and
resource/status observations are retained privately. No public service or
executable was replaced; application and optimized/reproducible release work
remain open.
