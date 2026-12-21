# HTTP performance and resource measurements

Local development measurements on 20–21 December 2026, Linux x86-64.
The [initial comparison](#initial-comparison) records the six HTTP and
resource changes before the HTTP/1 optimization below.

## HTTP/1 proxy follow-up

A 1,000-request Unix socket profile showed the HTTP/1 decoder still held
slices of the input allocation when the server started reading ahead.
After copying the independent request head, Zubio now releases those slices
immediately. A [pipeline test](../src/server/h1.rs) checks that the original
buffer can be reclaimed while two hosts' headers stay distinct.

Fixed forwarding field names and the zero content length use static
values. After a proxied request, the next request on that HTTP/1 connection
starts with room for at least seven fields. This covers Host, the four
forwarding fields, Via and one other field. The hint can cost some spare
capacity if the next request is local. Each request gets a fresh map and
independent host, route, access and header limit checks.

| Profile step | Allocations | Cumulative bytes allocated | Instructions |
|---|---:|---:|---:|
| Before optimization | 36,465 | 19,972,898 | 63,495,506 |
| Release input earlier and reuse constants | 30,673 | 18,034,016 | 61,544,019 |
| Also size the next header map | 24,606 | 16,791,872 | 58,120,943 |

These are whole-process Valgrind DHAT and Callgrind observations, including
startup and shutdown. One persistent client verified 4 KiB responses. The
32.5% drop in allocation count and 15.9% drop in allocated bytes measure
allocation activity. Resident memory is measured separately.

### Release throughput and cost

The original release is commit `146f483`. The middle column includes all
six HTTP and resource changes. The tuned release adds the HTTP/1 changes
above. Both newer binaries are 5,248,184 bytes. All three builds used
the default policies. A separate experiment scheduling upstream drivers
on the frontend thread lost 22% of Unix throughput on two CPUs. Zubio
retains the existing scheduler.

The Go client and backend used separate CPU sets and one CPU for Zubio.
Six runs per binary covered all six orders of the three builds. Each
run used 16 clients, 1,024 warm-up requests and 65,536 measured requests
per path. All 3,538,944 measured responses passed status and body checks.
Values are medians, with CPU time measured in the daemon.

| Metric | Original | Six changes | Tuned |
|---|---:|---:|---:|
| Static requests/s | 37,328 | 36,623 | 36,746 |
| Static p99 µs | 768 | 775.5 | 786.5 |
| Static CPU µs/request | 26.70 | 27.16 | 27.08 |
| TCP requests/s | 37,889 | 37,408 | 38,954 |
| TCP p99 µs | 703.5 | 723 | 690 |
| TCP CPU µs/request | 26.25 | 26.63 | 25.48 |
| Unix requests/s | 45,978 | 44,572 | 47,551 |
| Unix p99 µs | 630 | 626 | 626 |
| Unix CPU µs/request | 21.52 | 22.28 | 20.68 |

Tuning increased median throughput by 6.7% on Unix and 4.1% on TCP.
The tuned Unix runs ranged from 46,948 to 48,921 requests/s. The original
release ranged from 45,205 to 46,273. Static throughput was within 0.4%
of the six-change build and 1.6% below the original.

The Python driver on separate CPU sets gave different results. Six runs
per build with 16 clients and 24,576 Unix requests each completed all
442,368 responses. Zubio used less CPU after tuning, but end-to-end
throughput remained 3.7% below the original with this backend. The observed
RSS high-water mark increased by 268 KiB over the six-change build.

| Unix metric with Python client and backend | Original | Six changes | Tuned |
|---|---:|---:|---:|
| Requests/s | 17,704 | 17,035 | 17,051 |
| p99 ms | 3.191 | 3.299 | 3.274 |
| CPU µs/request | 31.13 | 32.55 | 30.52 |
| Peak RSS KiB | 7,666 | 7,860 | 8,128 |

To check the effect of the backend, a further four runs per build and
backend kept the Python clients and CPU placement fixed. With the Python
backend, median Unix throughput was 17,911 → 17,194 requests/s from the
original to the tuned build (−4.0%). With the Go backend it was 24,470 →
24,755 requests/s (+1.2%). Daemon CPU per request fell in both cases.
The Python process hosting the backend used 61.77 → 64.04 µs of CPU per
request. The results depend on the backend, and they do not isolate the
cost of a particular header or predict an application's production rate.

### Why the Python Unix socket result changed

The tuned build adds one field to the benchmark GET, `Via: 1.1 gateway`.
Captures at the local Unix socket showed the same request line and the
same other seven fields (224 → 242 bytes total). With the original build,
having the client supply that Via reduced median throughput by 3.38%.
An unrelated field of the same size reduced it by 2.83%. With ordinary
clients, the tuned build was 3.04% below the original in this comparison.

To separate the backend parser's work from socket I/O, a second experiment
kept the client request fixed. The Python 3.13.17 test backend read every
line from the socket. For these fixed GETs only, it passed either the seven
captured fields or the same seven plus Via to `http.client._parse_header_lines`.
Both binaries ran with each parser input. The Python CPU column includes
the benchmark coordinator and backend, excluding the client processes.

| Zubio | Fields parsed | Requests/s | p99 ms | Daemon µs CPU/request | Python µs CPU/request |
|---|---:|---:|---:|---:|---:|
| Original | 7 | 17,529 | 3.244 | 31.89 | 63.13 |
| Original | 8 | 17,011 | 3.351 | 31.89 | 64.85 |
| Tuned | 7 | 17,620 | 3.229 | 30.52 | 62.64 |
| Tuned | 8 | 16,956 | 3.353 | 31.13 | 65.13 |

Both experiments used eight blocks with the four cases in balanced order.
Each run used one frontend worker, 16 persistent clients, 64 warm-ups and
32,768 timed requests. Zubio ran on CPUs 2–3, the backend on 4–7 and the
two client processes on 8–11. All 2,097,152 timed responses passed status
and 4 KiB body checks. Completion counters matched, with zero rejections
or partial responses.

Parsing the eighth field reduced throughput in every block for both
builds. The medians fell 2.95% and 3.77% respectively. At a fixed field
count the two builds were within 0.6% of each other. In a separate
in-memory replay of `BaseHTTPRequestHandler.parse_request`, padding an
existing field to reach 242 bytes took 24.18 µs per request, compared
with 25.99 µs for Via and 25.92 µs for the unrelated eighth field
(medians of 12 shuffled runs of 10,000 parses each).

The cost of parsing another field in this Python backend accounts for
most of the observed difference. A backend with a different HTTP parser
can behave differently. Zubio retains the
[required Via field](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.3).

### Testing a smaller forwarded request

On 20 December an isolated prototype kept Via and omitted the generated
`Content-Length: 0` only for an already empty GET or HEAD with neither length
nor transfer coding and no WebSocket upgrade. HTTP/1.1 defines these
requests as having no body ([RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3)).
This also follows the guidance on generating
[Content-Length](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6).
An application that checks for the field's presence can observe the change.

Six runs per binary and backend covered all six orders with the normal
backend parsers. Each run had 16 clients. Python used 32,768 timed requests
per run and Go used 65,536. All 1,769,472 timed requests passed the status,
body and completion checks. Medians for the Unix socket path follow.

| Metric | Original | Tuned | Prototype |
|---|---:|---:|---:|
| Python requests/s | 17,826 | 17,093 | 17,633 |
| Python p99 ms | 3.189 | 3.288 | 3.203 |
| Daemon CPU µs/request with Python | 31.13 | 30.67 | 31.13 |
| Go requests/s | 45,529 | 48,089 | 47,490 |
| Go p99 µs | 632.5 | 622 | 628.5 |
| Daemon CPU µs/request with Go | 21.82 | 20.68 | 20.90 |

Compared with the tuned build, the prototype improved Python throughput
in all six blocks (+3.16% for the median). The Python backend process used
62.84 instead of 64.57 µs per request. The Go median fell 1.25%, with
three faster and three slower blocks.

Twelve longer Go pairs alternated the order of the two builds, with
131,072 timed requests per run. All 3,145,728 responses passed. The
prototype was faster in six pairs and slower in six. Median throughput
went from 48,075 to 47,708 requests/s (−0.76%), p99 from 637 to 651 µs
and daemon CPU per request from 20.60 to 20.75 µs. The Python runs had
overlapping peak RSS ranges, with medians of 8,022 and 8,080 KiB.
These results show a consistent benefit for the Python fixture and no
consistent speedup on Go.

Separate wire checks used HTTP/1.1 and certificate-verified HTTP/2
frontends with an HTTP/1.1 Unix upstream. Each ran GET, HEAD, POST, PUT
and OPTIONS with an empty request, an explicit zero length and a three-byte
body. On both frontends only GET and HEAD without a body or supplied length
lost a field. Every request kept Via and all payloads arrived intact.

### Bodyless GET and HEAD after v1.1.0

Both implementations tested on 21 December preserve explicit zero lengths
and Via. The local Unix socket fixture received 223 bytes for an ordinary
GET, down from 242. The 19 bytes saved are one field including its line
ending. Each build passed the 30 wire comparisons above. The
[integration tests](../tests/proxy_runtime/intermediary.rs) also cover
Apache fallback, unknown lengths and the exact outbound header limits.

The baseline here is the published Linux x86-64 v1.1.0 binary (`da861fa`).
Both candidates used the same locked workspace build and Rust toolchain.
All three executables were 5,244,088 bytes.

The implementation retained in Zubio checks for Content-Length and
Transfer-Encoding in the proxy before filtering headers. Across 16 pairs per
backend, median Python throughput rose from 16,557 to 17,309 requests/s
(+4.5%) and Go fell from 46,796 to 45,559 (−2.6%). The candidate won
13 of 16 Python pairs and 5 of 16 Go pairs. Eight longer Go pairs with
262,144 requests per run also favored the release in seven pairs
(45,830 → 44,859 requests/s, −2.1%).

An alternative recorded the presence of either field during the existing
request header validation loop. This avoided both lookups.
The request context stayed at 768 bytes on this target. To measure any
cost for static requests, the next comparison included both static files
and the Unix proxy. Six blocks covered all orders of the three builds.
Each run used 16 clients and verified 4 KiB responses. Go used 1,024
warm-ups and 131,072 timed requests per path. Python used 64 warm-ups
and 32,768 timed requests per run. All 5,308,416 timed responses passed.
Values are medians, with CPU time measured in Zubio.

| Metric | v1.1.0 | Proxy lookups | Admission flag |
|---|---:|---:|---:|
| Python Unix requests/s | 16,954 | 17,769 | 17,633 |
| Python Unix p99 ms | 3.351 | 3.223 | 3.232 |
| Python Unix CPU µs/request | 32.35 | 30.98 | 31.74 |
| Go Unix requests/s | 47,016 | 46,321 | 45,885 |
| Go Unix p99 µs | 673 | 674.5 | 675.5 |
| Go Unix CPU µs/request | 20.87 | 21.32 | 21.40 |
| Static requests/s | 36,659 | 36,100 | 36,878 |
| Static p99 µs | 826 | 816.5 | 828.5 |

Keeping the check in the proxy avoids extra work during admission for
unrelated requests. It improved Python throughput in all six blocks (+4.8% overall)
and trailed v1.1.0 in five Go blocks (−1.5% overall). Go Unix throughput
ranged from 45,185 to 47,535 requests/s on v1.1.0 and 45,882 to 46,475
with the change. Static throughput was 1.5% lower despite the static
path bypassing the proxy code. The runs shared a development machine.

With a loopback TCP upstream the Go results were much closer. In eight
pairs with 131,072 measured requests per run, each build was faster four
times. Median throughput went from 38,375 to 38,321 requests/s (−0.14%)
and p99 from 710.5 to 711.5 µs. All 2,097,152 responses passed.

Peak RSS in the Python tests was similar (median 7,732 → 7,708 KiB).
Using the 1,000-request profiles described above, v1.1.0 and the proxy
change reached 214,386 and 214,426 bytes of live heap. Allocation counts
were 24,725 and 24,639. Instructions rose from 58.87 to 59.27 million.
These measurements give little evidence of a change in memory use.

The [132-host workload](#mixed-load-across-132-hosts) below used four
workers and ten seconds per rate for this comparison. The first run with
the proxy change failed the timing check. The driver missed 241 of 51,300
scheduled starts, five at 1,510 requests/s and 236 at 3,010 requests/s.
All 51,059 issued requests succeeded. Both repeats completed all 51,300
scheduled requests, as did all three v1.1.0 runs. Every reload and drain
check passed. The cause of the missed starts remains unresolved.

### Mixed load across 132 hosts

Run the [fixed-rate driver](../scripts/benchmark_hosts.py) from the checkout
root with a trusted binary and a new output file. It generates disposable
configuration, content and local backends. No production config is needed.

```sh
python3 scripts/benchmark_hosts.py --binary target/release/zubio \
  --output "$OUTPUT" --sites 132 --workers 1 --seconds 20 --rate 100 250 500
```

The driver warms every host and rotates six persistent clients across 44
static roots, 44 TCP proxy sites and 44 Unix socket proxy sites. A seventh
client requests a slow response ten times a second from a Unix socket site.
The backend adds 20 ms to those responses. Each phase lasts 20 seconds.
The driver compares all 4,096 bytes against the expected host and transport.
Client latency starts at the scheduled release time. A start delayed by at
least one client period counts as missed. Missed starts, incorrect responses
and daemon counter mismatches fail the run. There are no retries.

After the timed phases the driver holds one response open across a reload.
It checks a new frontend connection before releasing the old response, then
checks that all upstream sockets and buffer reservations drain. This tests
HTTP/1.1 on loopback with access logging off. The host count is representative,
while the site content, traffic distribution and backends are synthetic.

The tuned release with one frontend worker completed all 102,600 scheduled
requests over 60 seconds with no missed starts, rejected requests or partial
responses. The following p99 latencies include client scheduling and reads.

| Offered requests/s | Static ms | TCP ms | Unix ms | Slow request ms | Daemon CPU µs/success |
|---:|---:|---:|---:|---:|---:|
| 610 | 0.254 | 0.368 | 0.365 | 20.646 | 51.64 |
| 1,510 | 0.213 | 0.316 | 0.312 | 20.523 | 44.04 |
| 3,010 | 0.207 | 0.304 | 0.298 | 20.533 | 41.20 |

Peak RSS reached 10,500 KiB during the scheduled phases. Each phase ended
with 88 idle upstreams holding 16.5 MiB of reservations. The control socket
reported a successful reload in 0.915 ms. After drain the sampled RSS was
10,332 KiB and buffer reservations were zero.

With four frontend workers and ten seconds per phase, all 51,300 requests
completed on the same schedule. At 3,010 requests/s, p99 was 0.214 ms
for static responses, 0.320 ms for TCP and 0.315 ms for Unix. The reload
took 0.967 ms. CPU time reached 52.49 µs per successful request at this
rate, compared with 41.20 µs for one worker. This workload gives no
reason to increase the worker count based on the number of hosts alone.

An earlier optimized run alongside compilation and tests on separate CPUs
missed two client starts in the highest-rate phase. All 102,598 issued
requests succeeded. The driver marked that run as failed. The table shows
the subsequent run after the other jobs finished. These tests measure
how a slow application affects its neighbors. Maximum capacity remains
unmeasured.

## Initial comparison

The baseline was commit `146f483`. Both release builds used the locked dependencies.
The candidate included all six changes. The daemon grew from 5,153,896 to
5,248,184 bytes (+1.83%). No new daemon dependency was required.
The default comparison kept HTTP/2 upload growth, asset manifests, site
caps and idle retirement disabled.

### Default behavior

Four runs per binary in ABBA ABBA order on the same CPUs. Each run served
12,288 validated 4 KiB responses per row over persistent HTTP/1.1 connections.
All 589,824 timed responses completed without partial or rejected requests.
Values are medians across runs. CPU time is daemon CPU per request. RSS is
the process lifetime high-water mark by the end of the last row, 8,306 KiB
before and 8,594 KiB after.

| Path | Clients | Requests/s before → after | p99 ms before → after | CPU µs before → after |
|---|---:|---:|---:|---:|
| Static | 1 | 12,626 → 12,258 | 0.107 → 0.111 | 17.90 → 18.31 |
| Static | 16 | 22,522 → 22,296 | 2.353 → 2.225 | 27.26 → 26.45 |
| TCP | 1 | 7,770 → 7,585 | 0.179 → 0.185 | 30.52 → 30.92 |
| TCP | 16 | 11,617 → 12,211 | 3.620 → 3.391 | 48.83 → 44.35 |
| Unix | 1 | 7,978 → 7,799 | 0.180 → 0.182 | 28.89 → 29.70 |
| Unix | 16 | 13,452 → 12,588 | 3.756 → 4.407 | 42.73 → 43.13 |

Run once for each binary and repetition, with a new output file each time.

```sh
taskset --cpu-list 2-9 python3 scripts/benchmark_daemon.py \
  --binary "$BINARY" --output "$OUTPUT" --workers 1 --processes 2 \
  --requests 12288 --concurrency 1 16 --handlers static tcp unix
```

Results varied with the driver and CPU placement. The largest slowdown
in the table was the Unix socket case with 16 clients. Throughput fell
6.4% and p99 rose 17.3%. The four individual runs ranged from 13,211
to 13,818 requests/s before and 11,908 to 13,291 after.

Repeating that case with the daemon on CPUs 2–3, backend on 4–7 and
clients on 8–11 reduced the difference. Six runs per binary with 24,576
responses each gave median throughput of 17,505 → 16,896 requests/s
(−3.5%), p99 of 3.250 → 3.333 ms and daemon CPU of 31.74 → 32.76 µs per
request. All 294,912 requests completed. Allow for a small Unix proxy cost
even with the optional features off.

A separate Go client and backend used distinct CPU sets and one CPU for
Zubio. Each of six runs per build used 16 clients, 1,024 warm-up requests
and 65,536 timed requests per path. All 2,359,296 timed responses passed
status and body checks. Both builds reported zero rejections and partial
responses. The median Unix throughput loss was 2.3% with this driver.

| Path | Requests/s before → after | p99 µs before → after | CPU µs before → after |
|---|---:|---:|---:|
| Static | 37,171 → 36,987 | 801 → 776.5 | 26.70 → 26.86 |
| TCP | 37,397 → 37,328 | 719 → 719.5 | 26.55 → 26.55 |
| Unix | 45,477 → 44,411 | 631 → 650.5 | 21.97 → 22.20 |

These are local observations. They cannot establish a regression bound
for an application under sustained production load.

## Opt-in upload growth

This comparison used the build at the HTTP/2 milestone. Only the receive
windows changed between cases. Each kept the default 64 KiB stream
buffer. The two opt-in cases used a 4 MiB allowance inside the 64 MiB pool.
Each cell is the median of ten fresh, certificate-verified TLS connections.
A loopback relay added 25 ms each way for the delayed cases. Time runs
from curl's pre-transfer point to the first response byte. The application
compared all 1 MiB of each upload before replying 204.

| Target | HTTP/2 local | HTTP/2 with 50 ms delay | HTTP/1.1 with 50 ms delay | Live proxy reservation | Extra retained per grown connection |
|---|---:|---:|---:|---:|---:|
| Default | 2.33 ms | 1,056 ms | 52.04 ms | 512 KiB | 0 |
| 128 KiB | 1.83 ms | 503 ms | 52.10 ms | 576 KiB | 64 KiB |
| 256 KiB | 1.60 ms | 352 ms | 52.08 ms | 704 KiB | 192 KiB |

A separate test ran four simultaneous 1 MiB HTTP/2 uploads on one delayed
connection, while a second TLS site served a small file every 5 ms. The
slow backend paused 12 ms after each 16 KiB read. Two runs per case.

| Backend | Target | All four uploads | Other site p99, from scheduled start | Peak daemon RSS |
|---|---|---:|---:|---:|
| Ordinary | Default | 5.62–5.72 s | 0.307–0.329 ms | 7,812–7,884 KiB |
| Ordinary | 256 KiB | 1.25–1.26 s | 0.289–0.347 ms | 7,836–7,852 KiB |
| Slow | Default | 5.93–6.25 s | 0.282–0.296 ms | 7,716–7,848 KiB |
| Slow | 256 KiB | 1.33–1.50 s | 0.347–0.367 ms | 7,804–7,828 KiB |

No start fell a full interval behind. After disconnection the extra charge
returned to zero. Four idle upstreams held 768 KiB in every run.
The faster cases yielded fewer neighboring requests. These short runs
cannot establish tail guarantees. They did not measure isolated cgroup
memory or model Internet packet loss, congestion or a bandwidth ceiling.
Keep growth opt-in and measure with the actual mix of sites before enabling it.
See the [configuration guide](CONFIGURATION.md#optional-http2-upload-window-growth)
and [peer and budget tests](../tests/proxy_runtime/h2_window.rs).

## Precompressed static releases

The [offline builder](../scripts/build_asset_manifest.py) prepared a 97,262-byte
copy of the configuration guide with a digest in the filename and a 677-byte
manifest. One persistent loopback HTTP/1.1 client made 24 warm-up requests
then 1,536 timed requests per representation. Two runs per case with the
ordinary route first and last. The client checked bytes, coding and cache
metadata. Times include reading the body.

| Route and selection | Body bytes | Median µs | p99 µs | Daemon CPU µs/request |
|---|---:|---:|---:|---:|
| Ordinary | 97,262 | 89.2–95.9 | 127.6–132.1 | 45.6–58.6 |
| Manifest, identity | 97,262 | 94.5–98.1 | 133.1–147.4 | 39.1–52.1 |
| Manifest, Brotli | 34,704 | 99.1–104.1 | 138.4–145.8 | 45.6 |
| Manifest, gzip | 36,617 | 98.1–99.6 | 133.8–149.5 | 32.6–45.6 |

Brotli saved 64.3% of the body bytes and gzip saved 62.4%. Encoded responses
open and check a second file. These short runs show some local latency cost.
CPU sampling was coarse and the test did not measure browser rendering.

To check reload memory, two read-only releases each held 1,500 small text
files and their private gzip and Brotli variants. Each manifest was 871,915
bytes. A slow proxy upload kept the previous generation alive through a
reload. The client verified content from both releases and completed the
upload. Medians of three runs per setting follow.

| Setting | Before reload RSS | Overlap RSS | RSS 150 ms after upload | Reload time |
|---|---:|---:|---:|---:|
| No manifest | 6,972 KiB | 7,036 KiB | 7,104 KiB | 0.18 ms |
| Both releases indexed | 8,656 KiB | 10,412 KiB | 10,416 KiB | 14.26 ms |

Using one sorted array per release reduced the observed overlap cost from
about 4.6 MiB with a tree index to 3.3 MiB. Resident memory remained high
after drain. Plan for overlapping generations and allocator retention.
The [manifest limits](CONFIGURATION.md#precompressed-static-releases)
bound input bytes, while decoded entries also consume memory.

## Reclaiming idle sockets

Three sites used separate HTTP pools against a loopback application returning
204, sharing a global limit of two upstream sockets. Each pool could hold
one idle socket for 30 seconds. A client made 36 requests, 30 ms apart,
alternating sites or staying for three requests at a time. This test ran
after adding both isolation controls, with site caps disabled.

| Policy | Successful requests | Connections opened, alternating | Connections opened, bursts of three | Idle reservation after test |
|---|---:|---:|---:|---:|
| Default reuse | 24/36 | 2 | 2 | 384 KiB |
| Reuse with idle retirement | 36/36 | 36 | 12 | 192 KiB |
| Reuse disabled | 36/36 | 36 | 36 | 0 |

With the default policy the third site received 503 on every request.
Under pressure the server retired 35 idle connections in the alternating
case and 11 in the burst case. With shorter intervals a request can still
arrive before the 25 ms cleanup pass frees a slot. Repeated TLS setup could
cost more than these plaintext connections. Keep this policy off unless
idle retention is a measured problem.

A separate [integration test](../tests/proxy_runtime/isolation.rs) holds an
upload open on a site capped at one active request. The next request to an
alias receives 503 while another site returns 204. A compatible reload
preserves the cap until the upload completes. See the [isolation
settings](CONFIGURATION.md#isolating-busy-sites) for restart requirements.
