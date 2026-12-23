# Static Markdown variants and generated agent policy

Static routes support authored Markdown siblings, on-demand conversion of
UTF-8 HTML, and explicit format selection. Each feature is opt-in. The site's
generated agent policy is independent of the static representation settings.

## Configure a site

```conf
site docs.example.test {
    origin "https://docs.example.test"
    # Keep the site's ordinary TLS/access configuration here.

    agent_policy {
        title "Example documentation"
        description "Public reference material for this site."
        markdown_paths "/docs/index.md" "/docs/api.md"
        documentation_paths "/docs/"
        requests_per_minute 60
        token_budget 8192
    }

    route / {
        static "/srv/example/public" {
            utf8_text true
            representation {
                markdown_variants true
                html_to_markdown true
                format_query true
            }
        }
    }
}
```

The HTTPS example also requires the site's existing certificate/key block.
`markdown_variants` defaults to false and `agent_policy` defaults to absent.
They can be enabled independently and changed through ordinary transactional
site/route reload. Unknown fields fail schema validation. No endpoints/files are
installed automatically when these options are absent.

## Markdown selection and authorization

A request for `/docs/page.html` or `.htm` with an explicitly acceptable
`text/markdown` range can select `/docs/page.md`. Directory requests follow the
configured HTML index order, replacing each HTML extension with `.md`; the
default `index.html` therefore maps to `index.md`. A missing HTML file/index can
use an acceptable Markdown sibling. Missing or differently routed Markdown falls
back to the ordinary static result. Canonical directory redirects still apply;
`/page.html/` cannot become a file alias.

Accept weights, wildcard specificity, MIME parameters and explicit q=0
exclusions are compared against the real configured fallback MIME. Equal quality
keeps the normal representation when it exists. A wildcard alone or an
agent-looking User-Agent does not select Markdown. Duplicate equally specific
ranges use the lower quality. Parsing uses at most 128 list items and sixteen
parameters per item, with integer thousandths for quality. Malformed or
unsupported syntax returns 400 on opted-in static routes. Disabled routes retain
their preceding Accept behavior. This is a bounded selection policy over the
existing MIME parser, not a new HTTP wire parser. The weighting/specificity
background is [RFC 9110 Accept](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.1).

Before probing a Markdown candidate, its URL must select the **same native
route** as the request. For an implicit index, the original HTML index URL must
agree too. Deny/access rules, different handlers and route-index aliases cannot
be bypassed through a directory or an alternate file. A disallowed Markdown
candidate is not probed; only the authorized normal fallback can be served.

File resolution uses the existing pinned directory descriptors, NOFOLLOW
component opens and regular-file metadata checks. Negotiated Markdown uses
`text/markdown; charset=utf-8`. Supply UTF-8 siblings. Their contents are
served verbatim. Direct `.md` URLs retain their own MIME and access policy.

## On-demand HTML conversion

Enable `html_to_markdown true` to convert a static `.html` or `.htm` file
served as `text/html`, including a directory index. With both options enabled,
a selectable authored Markdown sibling wins. The converter reads the original
source before precompressed asset selection. PHP and proxy responses are
outside its scope.

Enable `format_query true` for clients without header control. Literal
`fmt=md` or `fmt=html` overrides Accept for the configured Markdown features.
Other parameters can coexist, unknown values follow Accept, and repeated
`fmt=` fields return 400. Direct Markdown rendering still supports `?raw`.
Eligible HTML responses advertise the alternate with a relative Link target
`<?fmt=md>` that resolves against the current path, replacing the query.

```sh
curl -i 'https://docs.example.test/docs/?fmt=md'
curl -i -H 'Accept: text/markdown' https://docs.example.test/docs/
curl -i -H 'Accept: text/markdown' 'https://docs.example.test/docs/?fmt=html'
```

The native html5ever tokenizer decodes entities and skips scripts, styles,
and document metadata. The renderer preserves common headings, paragraphs,
lists, links, images and code. Table cells become pipe-separated text.
It does no CSS layout, JavaScript execution or article extraction. Malformed
HTML, nested formatting and complex tables may lose structure. Treat the
result as untrusted document content.

Inside `representation`, `conversion_input_bytes` defaults to 131072 (1 to
1048576) and `conversion_output_bytes` defaults to 2097152 (256 to 8388608).
Size limits and 64 levels of list nesting bound conversion. Exceeding a limit
returns 503. Invalid UTF-8 returns 500. The blocking and buffer budgets also
apply. A process-local FIFO cache retains up to 16 source/result pairs of at
most 128 KiB each. Each request reopens and reads the authorized source and
compares its bytes, so a change with the same size and timestamp takes effect
immediately. Larger pairs bypass the cache.

Generated responses use `Cache-Control: no-store`, `Vary: Accept` and no file
validators. HEAD reports the generated length. Wildcard preconditions apply
and byte ranges are ignored. The file validator rules below apply to authored
siblings.

## Cache and HTTP behavior

Every response selected through an opted-in static route retains `Vary: Accept`,
including HTML fallback, errors, directory redirects, 304 and 416. Valid existing
Vary dimensions are preserved, including a wildcard; response-header rules cannot
remove the Accept dimension. External caches must honor the
[Vary contract](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.5) as well.

Markdown weak ETags have a separate representation prefix. Even hard-linked
HTML/Markdown files with identical inode/length/timestamps cannot share those
validators at the negotiated URL. Existing HEAD, conditional, byte-range and
bounded file streaming behavior applies to the selected representation. The
implementation does not promise strong validators or date uniqueness across
variants; weak If-Range behavior retains the existing full-response fallback.

An observed mime 0.3.17 charset shortcut returned an incorrect parameter slice
for a quoted UTF-8 value followed by another parameter. Negotiation canonicalizes
semicolon whitespace before using its public MIME parser and retains a
mixed-case/quoted regression. No dependency fork or advisory suppression was added.
The owned negotiation boundary still needs independent review and future parser
upgrade testing.

## Generated policy and its trust boundary

`[sites.agent_policy]` renders `/llms.txt` and the convenience alias
`/.well-known/llms.txt` once into shared immutable bytes per generation. Both
serve the same UTF-8 text/plain content, with no-store/nosniff. HEAD and existence
conditionals are supported; Range is ignored and no ETag/Last-Modified is emitted.
The [llms.txt proposal](https://llmstxt.org/) describes Markdown guidance and
links; the well-known alias here is a local convenience, not an authorization or
provenance standard.

| Field or envelope | Bound |
| --- | --- |
| title | Required, nonblank, at most 128 UTF-8 bytes |
| description | Optional, at most 1,024 UTF-8 bytes |
| markdown_paths + documentation_paths | At most 64 entries total |
| Each path | At most 512 ASCII bytes; canonical local path using unreserved characters and `/`, with no double slash, dot segments, escapes, query or fragment |
| requests_per_minute / token_budget | Optional integers, 1..1,000,000 |
| Generated bytes | At most 16 KiB per site, 1 MiB total per generation |

Text must be single-line and contain no control/line-separator characters.
Markdown punctuation is escaped. Links always use the **configured public
origin**, without reflecting Host, forwarding headers, query strings or client
budgets. The server does not fetch links, enumerate documents, create files,
execute an application or infer public paths. These are explicitly advertised
configuration values: choose them as public information. Crawl/context budgets
are advisory metadata, with no implied quota or Retry-After enforcement.

Native site access and matching route access/deny/tarpit policy still apply.
The two explicit endpoints also work with no matching route, under site policy.
Otherwise they are generated before the matched static/proxy/FPM handler and do
not consult application-session authorization. Enabling this block intentionally
publishes the configured metadata at those URLs; it does not publish application
content or grant access to linked resources. Unrelated protected paths remain
blocked. Whole-site Apache fallback rejects this opt-in to preserve its delegated
namespace contract.

Reload prepares/validates every body before publication. Invalid input leaves the
active generation intact; disabling the block restores ordinary routing. Generated
bodies share storage between requests and remain bound to their generation.
Normal frontend/request admission and upload deadlines still apply. There is no
new unbounded per-client cache or upstream reservation for these responses.

## Artifact and correctness evidence

The optimized daemon has SHA-256
`938c71d70220ab0b527f6af7f45e5208cb23b4054724656d5c8de1077cd78d8f`.
All four workspace executables build locked and offline. The preceding tarpit
artifact was preserved as
`a7680a81dcfe7f5ffbb55752d666ec9d6bfabbc1cb066df7788d1486cd23f7e4`.
These are local builds, not independently reproduced/deployed releases.

**263 Rust tests pass**, including sixteen new cases covering bounds,
negotiation, authorization/cache isolation and generated policy. Runtime,
HTTP proxy, FastCGI and tarpit suites were rerun with their shared fixtures set to
four workers: **91 passing executions**, with the same two external fixtures
ignored in those suites. The workspace retains eleven existing external tests
ignored in total. The enabled cases cover HTTP/1 and HTTP/2, HEAD/ranges/304/416,
missing originals, denied and differently routed siblings/indexes, symlink
replacement races, authority/transport isolation, native access rules, unmatched
policy paths, reload/disable/rollback and zero backend contact over matched proxy
and FPM routes.

The expanded suite also exercised the existing reset-burst fixture's assumption
that 128 reset connections fit a 32-slot handoff queue. That accept-resilience
fixture now explicitly uses a 256-slot queue; production defaults and separate
full/closed-queue ownership regressions remain in force.

Forty-one Python tests, strict workspace/all-target Clippy, formatting, twenty
owned crate roots plus the unsafe compiler negative control, and the 157-package
production dependency-boundary check pass. Fresh cargo-audit finds zero known
vulnerabilities/informational warnings in 173 lockfile packages at RustSec
`263a4d951a0867d4bddc29dddd6d59427c78f9a7`; cargo-deny passes with existing
duplicate-version warnings and no ignores.

Release [one-worker](AGENT_SERVING_PROBES_1.json) and
[four-worker](AGENT_SERVING_PROBES_4.json) probes each validate **23 wire cases**.
They verify variant metadata/cache partition, quoted charset selection,
conditionals/ranges, missing HTML, trailing separators, denied/symlink siblings,
generated aliases, canonical-origin output, plaintext rejection and generated
responses over matched HTTP/FastCGI handlers. Inert backend listeners receive no
connections and frontend/upstream/spool/blocking/buffer reservations return to
zero. Their curated HTML/Markdown bodies are 4,122 and 40 bytes; that is fixture
content authored at different sizes, not a measured automatic conversion ratio.

The [one-worker](AGENT_SERVING_HARDENING_1.json) and
[four-worker](AGENT_SERVING_HARDENING_4.json) hardening probes also repeat upload,
transport and partial-H2-header controls against this same artifact.

## Resource and performance observations

Enabled [one-worker](AGENT_SERVING_BUDGET_1.json) and
[four-worker](AGENT_SERVING_BUDGET_4.json) profiles serve a 13,714-byte generated
policy over an otherwise FastCGI root, plus a static Markdown variant, then fill
64 tarpit slots, 8,192 reputation entries, 512 MiB of spool reservations and
64 MiB of ordinary buffer reservations. Both retain 319 frontend connections and
32 ordinary active requests alongside the tarpits. The agent prefill leaves no
upstream/spool/blocking/buffer reservations behind.

The full-pressure cgroup samples peaked at **585,404,416 bytes (558.3 MiB)** for
one worker and **585,723,904 bytes (558.6 MiB)** for four, including Python and
tmpfs files. Fresh disposable user services applied MemoryHigh=768M,
MemoryMax=1G, CPUWeight=100, TasksMax=256 and LimitNOFILE=8192. Memory high/max/OOM
deltas were zero, logs report zero swap, and both services exited successfully
and were collected. Only one generated policy and small plaintext headers are
used in this workload; the full generation byte ceiling is tested separately.
This does not qualify arbitrary TLS/header/application traffic or worker counts
above four.

The disabled-feature [preceding-artifact](AGENT_SERVING_DISABLED_BASELINE_TLS.json)
and [new-artifact](AGENT_SERVING_DISABLED_TLS.json) TLS runs use 16,384 validated
4 KiB responses per case, 64 warm-ups per worker setting, full handshakes on fresh
connections, four Python driver processes and the worker benchmark's explicitly
sized admission profile. Each artifact completes 65,664 requests, with zero
rejected/partial requests and matching completion counters.

| Clients | Previous 1 worker req/s | New 1 worker req/s | Previous 4 workers req/s | New 4 workers req/s |
| ---: | ---: | ---: | ---: | ---: |
| 32 | 5,314.1 | 5,237.5 | 11,476.3 | 11,301.0 |
| 128 | 5,003.8 | 5,069.0 | 11,498.3 | 11,319.6 |

These observations are within 2% on this shared host. They do not establish a
statistical regression bound or production capacity. Application traffic,
enabled-variant throughput, worst-size Accept/header inputs and actual upstream
workloads require separate qualification. No upstream CPU saving is inferred
from this static microbenchmark.

## Reproduction and remaining work

From the repository root, choose unused report paths:

```console
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test --workspace --locked --offline -j 2
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 ZUBIO_TEST_FRONTEND_WORKERS=4 cargo test -p zubio --test runtime --test proxy --test fpm --test tarpit --locked --offline -j 2
CARGO_TARGET_DIR=/tmp/zubio-daemon-audit-target cargo build --workspace --bins --release --locked --offline -j 2
python3 scripts/probe_agent_serving.py --binary /tmp/zubio-daemon-audit-target/release/zubio --workers 4 --output /tmp/zubio-agent-probes.json
python3 scripts/benchmark_daemon.py --binary /tmp/zubio-daemon-audit-target/release/zubio --workers 1 4 --tls --fresh-connections --handlers static --processes 4 --requests 16384 --concurrency 32 128 --output /tmp/zubio-agent-disabled-tls.json
systemd-run --user --wait --pipe --collect --unit=zubio-agent-qualification -p MemoryAccounting=yes -p MemoryHigh=768M -p MemoryMax=1G -p CPUWeight=100 -p TasksMax=256 -p LimitNOFILE=8192 /usr/bin/python3 "$PWD/scripts/qualify_daemon_budget.py" --binary /tmp/zubio-daemon-audit-target/release/zubio --workers 4 --tarpits --agent-serving --output /tmp/zubio-agent-budget.json
```

Reports use exclusive creation and mode 0600. The resource fixture requires
Linux cgroup v2, a user systemd manager and tmpfs capacity for the spool workload.
Independent security/concurrency review, protocol fuzzing, stalled-storage soak,
target-service/release qualification and the remaining signature/provenance
roadmap stay open. Markdown conversion and cryptographic agent identity were not
introduced by this milestone.
