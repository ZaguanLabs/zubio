# Bounded native Markdown-to-HTML serving

Static routes may explicitly render selected `.md` files to HTML. It is disabled
by default, separate from sibling negotiation and the unimplemented HTML-to-
Markdown extractor. There is no external process, template include language,
network fetch or Apache execution on the request path.

```toml
[sites.routes.handler.representation]
markdown_variants = true
[sites.routes.handler.representation.markdown_html]
header = "header.html"
footer = "footer.html"
max_input_bytes = 131072
max_output_bytes = 2097152
raw_html = false
```

The surrounding handler must be static or the explicit static fallback of a
fixed PHP front controller. Indexes remain independently configured; `index =
["index.md"]` selects Markdown for a directory. Existing Markdown files consume
no PHP connection. Existing retained-root/no-follow selection, regular-file,
protected-resource, decoded-path, sibling and index-route checks run first; only
the opened descriptor is rendered. A different route owning `/index.md` cannot
be bypassed by requesting its directory.

Selected `.md` files render by default. Explicit `Accept: text/markdown` with
higher quality than HTML, or an exact case-insensitive `?raw` query, selects raw
Markdown. Equal quality retains HTML; `?raw=1` is not the raw override. A sibling
negotiated as Markdown stays raw. No User-Agent/attestation inference occurs.
Quality matching includes the actual UTF-8 media-type parameter: a higher-quality
`text/html;charset=utf-8` preference takes precedence over Markdown.
Both representations vary on `Accept`. Raw Markdown uses `text/markdown;
charset=utf-8`, ordinary static ranges/validators and a distinct weak validator
prefix. Rendered HTML uses `text/html; charset=utf-8`, `nosniff`, `no-store` and
its complete wrapped length. HEAD computes the same representation without a
body. Rendered ranges are ignored; it exposes no ETag or Last-Modified, preventing
raw validators or template changes from validating stale HTML. Entity conditions
retain resource-existence semantics; date conditions are ignored without a
last-modification validator. Rendered output is currently uncached.

The content contract is **CommonMark with tables, strikethrough and smart
punctuation**; other extensions are disabled. Raw HTML events are escaped unless
`raw_html=true`. This is a renderer, not an HTML/URL sanitizer; use trusted site
content, as with ordinary HTML. Templates are authored HTML included verbatim.
They must be normal relative HTML paths within the same retained root. Hidden/
protected paths, traversal, absolute paths, symlinks and script extensions fail.
Each template must be a regular UTF-8 file of at most 64 KiB. Preflight checks
confinement/size and wrapper fit; runtime rechecks and reads them afresh. A missing
side uses a small HTML5 wrapper. No PHP/template code is executed.

Input is capped at 1 MiB (128 KiB by default), output at 8 MiB (2 MiB by default),
including wrappers. Counted reads recheck source growth. Parsing runs under the
shared blocking semaphore. Work reserves `64 * max_input_bytes + 2 * 65537`
bytes, plus one output ceiling for transient buffer growth, from shared buffer
admission; output separately reserves its maximum. Small outputs grow within
that ceiling and do not allocate the maximum capacity up front.
Validation leaves frontend buffer headroom. Exhaustion rejects immediately.
The capped writer, 64-level event depth and finite event count reject
excess before response commitment. Size/depth/output/quota exhaustion returns
503; invalid source UTF-8 and runtime template errors return generic 500. No
partial HTML is committed. Reservations are conservative accounting, not an
allocator/total-RSS proof; deployment still needs cgroup qualification.

The physical job keeps blocking/work reservations after waiter cancellation.
Output `Bytes` owns its reservation through every transport slice/clone. Work
memory releases when rendering ends; a slow H2 reader retains only its response
allocation. Reset releases that allocation independently of other streams.

The renderer pins `pulldown-cmark 0.13.6`, default features disabled, only `html`.
`pulldown-cmark-escape 0.11.0` is the other new package; existing versions remain
unchanged. The selected renderer forbids unsafe without SIMD. Runtime boundary
checks reject SIMD, CLI, test-generation and other unreviewed feature unification.
Archives/checksums/licenses and the selected no-op build-script branch were
reviewed before building; see [dependency review](DEPENDENCY_REVIEW.md).

This does **not** claim Discount compatibility. Apache's renderer has additional
defaults, heading anchors and wrapper behavior; syntax, bare links, whitespace,
HEAD and caching may differ. Source conversion needs an explicit reviewed policy
and source/application comparisons. The narrow
[source conversion contract](ADR_MARKDOWN_CONVERSION.md) selects these native
semantics; enabling the runtime option alone does not qualify source policy.

A disposable comparison on fidelity used the installed, RPM-verified
`mod_markdown 1.0.4-4.20211115git1bf4fb4.el9` and
`libmarkdown 2.2.4-7.el9`, alongside the current native renderer. Both fixtures
ran as UID 969/GID 968 without capabilities, using synthetic files and private
listeners. Seven cases confirmed raw query byte equality, but rendered output
differed: Discount added heading anchors, linked bare URLs and inserted wrapper
comments; the native policy did not. Apache also ignored Markdown `Accept` and
returned different HEAD metadata. Empty HEAD bodies alone do not establish
response equivalence. These are concrete conversion requirements, not permission
to waive comparison or source directives. Production services and binaries were
unchanged; both private fixture units were stopped.

Regressions cover rendering/encoding/expansion/depth bounds, physical cancellation,
output ownership, schema/template confinement, H1 negotiation/raw/HEAD/ranges/
conditions, wrapper edits/failed reload and H2 stalls/reset with quota counters.
Full server, application, release and target gates remain separate evidence.
