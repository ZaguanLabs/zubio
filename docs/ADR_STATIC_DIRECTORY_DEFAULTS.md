# Explicit static directory defaults and no-follow adoption

`[sites.files] directory_policy='zubio_directory_tree_nofollow_v2'` extends the
literal static directory tree converter without changing the older v1 policy.
It requires one unchanged normal document root, no aliases, a global deny-all
baseline and explicit effective root authorization. Other application phases
retain their independent conversion gates.

The finite evaluator follows Apache 2.4's default FollowSymLinks, absolute option
replacement and relative additions/removals. A first All/None may have signed
modifiers; other absolute/relative mixtures fail. At most one Options directive
per applicable directory and 16 tokens per directive are accepted. Inheritance
uses literal directory depth, then global/vhost declaration order. Effective
Indexes, Includes, ExecCGI and MultiViews must be disabled at the root. Includes
and IncludesNoExec share the disabled-feature gate; the converter implements no
SSI execution semantics. Unknown flags and other option contexts fail closed.

Native resolution remains strictly no-follow, including when Apache allowed
FollowSymLinks or SymLinksIfOwnerMatch. This is an explicit hardening change,
not symlink compatibility. Defaults for missing override declarations are None;
enabled root access files still require complete, non-widening restrictive
snapshots and an explicit effective AllowOverride. Only the override-list default
is added to that separate capture contract. There is no runtime htaccess parser.

Complete known disjoint literal Directory sections can be excluded from the
static namespace. A finite single whole-component star is accepted only through
the existing complete method-directory validator. A literal mismatch in the
shared root/pattern prefix proves exclusion; potentially matching ancestors or
descendants stay blocked. Unknown/nested children and enabled or uncertain
UserDir declarations cannot be discarded. This does not generally implement
directory globs or user-directory translation. An explicit PHP-retirement proof
may remove its exact known handlers from the planning view; it cannot waive
other translations.

An explicit `zubio_commonmark_v1` contract may retain the exact supported
`AddHandler markdown .md` declaration in this namespace. Markdown conversion
still independently requires one complete handler, qualified contexts and
confined templates; unknown extensions, flags and external fragments remain
blocked. Recognizing this reviewed file handler never authorizes another
handler or changes the document-root namespace.

Active source Options map to the native static handlers only after complete tree
validation. Source files and fingerprints are unchanged, no runtime options
interpreter is emitted, and no dependency or server installation is added.
Source directory listings and other enabled features require their own native
support rather than being silently disabled by this contract.

The implementation was checked against the maintained [Apache core reference](https://httpd.apache.org/docs/2.4/mod/core.html#options)
and the [2.4.62 core implementation](https://github.com/apache/httpd/blob/2.4.62/server/core.c).
Tests cover resets, relative inheritance, safe defaults, active-feature rejection,
syntax and provenance, disjoint/matching glob boundaries, unknown children and
incomplete access snapshots. Native/Apache fixtures must separately qualify
actual file serving and the explicitly stricter symlink behavior.
