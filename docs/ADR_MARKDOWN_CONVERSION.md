# Explicit Apache Markdown conversion

The importer can replace a narrow `apache-mod-markdown` configuration with the
[bounded native renderer](ADR_NATIVE_MARKDOWN_HTML.md). This is an explicit
representation change, not Discount emulation or application acceptance.

Add this field to an existing, independently qualified native files selection:

```toml
[sites.files]
root = "/srv/public/site"
representation_policy = "zubio_static_v1"
markdown_policy = "zubio_commonmark_v1"
```

The source must be Apache and have exactly one applicable literal
`AddHandler markdown .md`. Supported contexts are effective global/server scope
or the already qualified global `/` and site document-root directory contexts.
Duplicate handlers, other extensions, RemoveHandler/SetHandler overrides,
MarkdownFlags and other unknown module settings remain blocking. Opting in
without a source handler, omitting the contract for an active static handler,
nginx or unknown policy values fails closed.

Optional `MarkdownHeaderFile` and `MarkdownFooterFile` require literal absolute
paths beneath the source DocumentRoot. They map to relative paths beneath the
explicit target root; no external template is imported and no source symlink is
translated. Even shadowed declarations must stay within that source root.
Effective scalars use the existing qualified directory inheritance, rejecting
duplicates at one scope. Native preflight checks the emitted template paths,
regular-file and no-follow constraints, size and memory budgets. Missing,
symlinked, hidden, protected and script templates cannot yield a runnable
candidate. Index selection and the remaining MIME/access/override/TLS/source
rules retain their independent gates.

The contract explicitly adopts native final-extension `.md` selection,
CommonMark/tables/strikethrough/smart punctuation, UTF-8, bounded input/output,
verbatim wrappers, HTML no-store/no validators, correct HEAD representation
metadata, Markdown Accept negotiation and raw query behavior. It enables
`raw_html=true` to preserve trusted authored HTML, as ordinary static HTML does;
this is not a sanitizer. It does not reproduce Discount heading anchors,
bare-URL autolinks, wrapper comments or every syntax extension. Check actual
deep links, navigation, generated markup and content before activation. Default
native input/output limits apply; a large source page is a migration gate,
not permission to silently truncate it or remove admission limits.

The separately opted-in, observed-module `zubio_compiled_modules_v1` policy also
recognizes the reviewed literal `LoadModule markdown_module
modules/mod_markdown.so` declaration. This exception does not allow arbitrary
custom modules or enable rendering by itself. Active module directives still
need the files contract above. Its declaration provenance remains visible.

For a separately proven whole-root HTTP/WS proxy or early whole-root redirect,
the supported handler/template declarations can instead be recorded as
filesystem policy inactive for that site. They are not executed on that path.
Partial/excluded/unqualified proxies and unknown module directives retain their
findings. Inactivity does not grant filesystem access or approve another site.

Reports distinguish `S_MARKDOWN_SUBSET`, generated handler pointers and per-site
inactivity, while retaining original occurrences and source fingerprints.
Regression cases cover the emitted native runtime, raw/HTML/HEAD, relocated
roots/templates, policy omission, invalid contexts/handlers, confinement and
whole-root versus partial proxy handling. The disposable source comparison in
the renderer ADR establishes known differences, not byte-for-byte equivalence.
