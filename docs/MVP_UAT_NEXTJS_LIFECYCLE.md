# Actual-build Next.js backend restart qualification

27 October 2026. **Eighteen disposable backend stop/rebind cycles pass** across
three separate cohorts on fidelity. H1/H2 asset/search checks and an H1 observer
see correct responses, expected failures while the backend is down and recovery
without restarting Zubio. Production processes, listeners and data are unchanged.

Application revision: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Reproduced executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Use the [isolated actual-build fixture](MVP_UAT_NEXTJS_ISOLATED.md), pinned search
index and selected original application identity. No server, importer, existing
test, dependency or security implementation changes.

## Method and behavior

Each cohort starts one unchanged Zubio process and a disposable copy of the
selected Next.js build in a network namespace containing only loopback. Bind
dependencies, public files, source, content and required config read-only;
supply only the seven checked fixture environment values. Production environment
files, credentials and service sockets are absent. Each cohort copies/verifies
354 regular build files and three confined dependency links.

Use two exact native routes: one pinned asset and the search endpoint. Verify
the complete positive search result against the actual 55-entry public index.
Retain pool reuse, with one connection and one idle slot per route, two waiting
slots, a one-second connect/idle timeout and two-second queue timeout. These are
fixture settings, not accepted production budgets. Full preflight passes.

Warm H1/H2 requests must return exact expected bytes. For every restart cycle:

1. Start an H1 observer and require a verified successful asset response.
2. Stop only the owned Node process; require its exit and an observed 502.
3. Check both routes over H1/H2 while down: every response is empty 502.
4. Start the same build on the same backend endpoint. Both routes over H1/H2
   must return their exact original 200 bodies; require observer recovery.
5. Stop the observer and check settled admission, pool and descriptor state.

TLS clients verify the fixture certificate/hostname, TLS 1.3 and requested ALPN.
No client retries, automatic redirects, credentials or ambient proxies are used.
The observer makes a fresh verified H1 connection per request, waits 50 ms after
completion, and has finite request/byte/time bounds. It is a sampling observer,
not a fixed offered-load benchmark. The follow-up warm-up also verifies that
every TLS connection is fresh, without session resumption.

## Results and measured interruption

| Cohort | Restarts | Explicit H1/H2 checks | H1 observer checks | Extra fresh-TLS warm-up | Native requests | Expected 502 / exact 200 |
|---|---:|---:|---:|---:|---:|---:|
| Initial | 2 | 20 | 14 | 0 | 34 | 16 / 18 |
| Concurrently conditioned | 8 | 72 | 64 | 0 | 136 | 68 / 68 |
| TLS-cache warm-up control | 8 | 72 | 66 | 512 | 650 | 70 / 580 |

All **820** frontend observations have expected statuses/bodies. The
[308-row response export](MVP_UAT_NEXTJS_LIFECYCLE_RESULTS.csv) contains individual
explicit/observer observations; the 512 additional warm-up requests are counted
and checked separately, with RSS/FD samples every 64 requests retained privately.
The [18-cycle export](MVP_UAT_NEXTJS_LIFECYCLE_CYCLES.csv) records stop/startup,
observer success gaps and settled resource state.

Observed last-success-to-first-recovery-success gaps range from **421.043 to
436.264 ms**. These include deliberate failed probes, the sampling pause, Node
startup/initialization and pool queueing. TCP-listen startup is recorded
separately from successful HTTP recovery. Do not interpret the gaps as production
restart latency, accepted recovery deadlines or zero downtime.

Acquisition accounting reconciles every request: across cohorts, **196 connect
attempts plus 624 reuses = 820 requests**. There are 42 successful connects,
154 expected refused connects and 666 complete upstream responses. Eighteen
queue waits complete; the longest is 147.234 ms. No queue rejection/timeout,
partial response, active request, spool reservation or waiter remains. This is
native accounting, not an independent application execution log.

Each live settled snapshot retains two idle connections and **393,216 buffer
bytes**, within the configured pools. Do not call that snapshot zero-resource
state. Descriptors return to baseline **13 after every cycle**, with sampled
peaks of 14–15. Process shutdown subsequently removes the retained pools.

## RSS investigation and its limits

The initial two-cycle cohort grows from 10,395,648 to 10,686,464 RSS bytes.
Concurrent conditioning followed by eight cycles still grows from 10,678,272
to 11,079,680 bytes. Retain both results; neither establishes memory stability.

Read-only review of [Zubio's TLS setup](../src/server/mod.rs) and the pinned
Rustls 0.23.46 source finds its default 256-entry session cache, two TLS 1.3
tickets and eviction of oldest entries. Zubio does not replace that storage.
The logging queue is also bounded to 512 lines. Protected evidence records exact
source hashes. These are bounded-retention candidates, not proof of which
allocations caused the RSS growth.

Keep the executable, TLS settings and logging unchanged. In the final control,
512 fresh verified TLS asset requests precede concurrent conditioning and eight
restart cycles. Warm-up RSS samples at requests 256, 320, 384, 448 and 512 are
identical: 10,608,640 bytes. Subsequent settled restart samples fluctuate within
**96 KiB above their 10,649,600-byte baseline**, ending at 10,747,904 bytes;
the last two are equal, and earlier samples include a decrease. Descriptors
remain at 13 when settled. This supports a warm-up/retention hypothesis within
this finite envelope; it neither attributes every allocation nor proves
sustained leak absence or production memory capacity.

## Identity, cleanup and remaining qualification

All 55 selected source/index/configuration records and original process/package/
build metadata match before and after; runtime tool hashes remain unchanged.
All three Zubio processes exit zero, all 21 disposable Node generations stop,
observers stop and owned trees are removed. A fresh target query finds no matching
staging roots or sandbox workers. The original production service is untouched.
Protected evidence and separate acceptance snapshot are under ignored
`private/mvp-acceptance-c77e42a/nextjs-lifecycle/`.

Result SHA-256s, in cohort order:

- `f2a07730300b2005d543301d924f686173eeee2afe36e6ccc7464f38ae97ab3f`
- `cf8b3c47856e1568da3a004811b42b59fe2f261309fd11ad4d28e26ccc490d2a`
- `9327da2abcbbfbb22e08bcda63e63fb39f14fafd91324e8ea189e6a9a7b3c71e`

This qualifies bounded failure/recovery for the actual build, not the final
application service identity/systemd arrangement, browser workflows, controlled
integrations, incremental delivery, sustained mixed load or accepted budgets.
Independent review and production deployment/rollback observation remain open.
