# Explicit retirement of inherited package routes

Native Zubio installation and serving do not require Apache, nginx or their
packaged icons, manuals, CGI programs or administration applications. Native
errors use bounded built-in responses without external assets. PHP-FPM and
application proxies are separate explicit application dependencies. Apache
fallback and source-server comparison tests are optional, separate workflows.
Certificate issuance/renewal must be independent of any server being retired.

The fidelity migration owner approved retiring inherited icons, Gitweb/CGI and
both global phpMyAdmin aliases while preserving site applications. This decision
is deployment input, not a rule for other installations. No assets are bundled
and no package directories or applications are deleted by the migrator.

An Apache native selection with an explicit static root may supply:

```toml
[sites.retired_package_routes]
policy = 'zubio_retired_package_routes_v1'
aliases = [
  { rule = 12, path = '/icons/', target = '/srv/legacy-package/icons/' },
  { rule = 17, path = '/phpmyadmin', target = '/srv/legacy-package/admin' },
]
```

IDs and paths are illustrative. The containing deployment must bind the exact
source fingerprint. Each of 1..32 entries must match a unique, unconditional,
global two-argument `Alias` or `ScriptAlias` occurrence, including the literal
URL and destination spelling. Unknown fields, conditions, expressions, regexes,
site-local aliases and stale bindings fail. This is explicit endpoint removal,
not equivalent application conversion.

The first subset requires a static namespace without PHP, proxy, redirect,
rewrite, regex or fallback-resource phase competition. All source and target
application roots and remaining alias destinations must be disjoint from the
retired filesystem roots. Retired URL prefixes must be pairwise disjoint and
must not intersect a remaining source or target application alias. Pairwise URL
checks include the bare directory redirect boundary. Multiple retired aliases
may intentionally refer to the same package root.

Each retired alias becomes a native prefix route with `kind='deny'`. Component
and trailing-slash matching retain native route security: `/icons/` denies its
children without denying an unrelated bare application file `/icons`, while
`/phpmyadmin` also denies `/phpmyadmin/` but leaves `/phpmyadmin-other` alone.
Native decoding, route/index agreement, protected-file guards and transport
binding remain mandatory. Denial occurs before body admission, authentication,
filesystem opens or upstream dispatch; no retired target appears in the native
configuration. Built-in 403 responses replace source package pages and errors.

Literal ordinary `Directory` sections wholly below a retired root may become
inactive only with complete finite recognized children: standard Options,
AllowOverride None/All/AuthConfig, AllowOverrideList None, Require local or
all granted/denied, bounded literal DirectoryIndex, AddDefaultCharset and exact
`AddHandler cgi-script .cgi`. This list only establishes what is being retired;
it enables no execution or override feature. Unknown/nested children fail the
whole retirement proof. Ancestor Directory sections, global CGI handlers,
autoindex declarations, URL authorization and other source policy retain their
independent gates. In particular, removing a package CGI route cannot waive a
global executable-file policy and cause CGI source to be served as static data.

The source report and source files stay intact. Alias rows are actively mapped
to emitted denial routes for their exact selected owners. Physical package
Directory rows are marked inactive with
`explicitly_retired_disjoint_package_directory` and have no generated pointer.
Shared rules retain their gates for every owner without a complete retirement
proof. Omitting the contract preserves existing report/output behavior.

Regression coverage includes exact source/provenance binding, unknown directives,
application and alias overlaps, unqualified global CGI handlers, ScriptAlias
retirement, absent package directories, H1/H2 denials before unfinished uploads,
and neighboring application resources. The optional real Apache fixture records
successful package responses being deliberately replaced by 403 while application
neighbors retain their bodies. Source-server fixtures do not become runtime or
installation dependencies.

During qualification, TCP-only fixture readiness occasionally admitted test
requests before native serving startup was confirmed. Native comparison fixtures
now poll their own private control socket for `ready=true` and
`worker_failed=false` within the existing readiness deadline. They do not retry
application requests. An inert child with an already-listening TCP reservation
regression checks that readiness waits for the private response. Optional
`ZUBIO_TEST_PROCESS_DIAGNOSTICS=1` retains bounded synthetic child diagnostics.
