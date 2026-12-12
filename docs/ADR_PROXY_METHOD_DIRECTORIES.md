# Physical directory method policy behind a root HTTP proxy

Apache's proxy map-to-storage hook runs `proxy_walk` and returns without the core
directory/file walk. A physical Directory method restriction therefore does not
become a URL method allowlist for an unchanged whole-root HTTP proxy. Source:
[Apache 2.4.62 mod_proxy.c](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy.c).
The provider itself remains effective for ordinary filesystem requests:
[authz_core method provider](https://github.com/apache/httpd/blob/2.4.62/modules/aaa/mod_authz_core.c).

The converter now recognizes complete ordinary global/vhost Directory sections
with one explicit `Require method` and optional single AllowOverride/Options
declarations. The physical path is absolute, normal ASCII, at most 8192 bytes,
with either literal components or one whole-component `*`; root `/` is allowed.
No path/glob is resolved or opened. Relative, dot/empty/trailing components,
embedded/multiple stars, regexes, question/bracket patterns and variables remain
outside this subset.

Require accepts 1..7 unique uppercase methods from GET, HEAD, POST, PUT, DELETE,
PATCH and OPTIONS. AllowOverride accepts one All/None or unique categories from
AuthConfig, FileInfo, Indexes, Limit and Options. Options accepts one All/None or
unique standard ExecCGI, FollowSymLinks, Includes, IncludesNoExec, Indexes,
MultiViews and SymLinksIfOwnerMatch names; relative signs must be consistent.
Unknown, nested, conditional, repeated or extra children invalidate the complete
section proof. At most 128 eligible sections per site are indexed, each retaining
at most four source IDs; child indexing and lookup work remain bounded.

Only the separately qualified unchanged root HTTP proxy can use these facts.
Files/PHP, changed/partial proxy paths, exclusions, balancing, upgrades, rewrites
and mixed handlers do not qualify. The reason is
`qualified_apache_root_proxy_bypasses_physical_directory_methods`, recorded for
the section and all recognized children for that site alone. They receive no
generated pointers and remain intact for other sites. No native method filter,
glob matcher, .htaccess interpreter, executor or static handler is introduced.

Qualified URL-local sections may be projected out while proving proxy routing
shape. This checks their complete literal section/child syntax and never waives
other authorization. Full URL-local authorization qualification still runs
before mapping/output, after known inactive/protected source rows are removed.
The projection is idempotent so the fixed and literal-path planners compose with
these directory facts. Unknown URL children and other authorization still block.

Fixtures compare literal/wildcard paths, global/vhost sections and TCP/Unix
upstreams. GET/HEAD/POST/PUT/DELETE/PATCH/OPTIONS requests verify proxy forwarding,
bodyless/conditional status, ETag/Last-Modified/Content-Type and URL-local denial
without upstream contact. Unproxied local file controls demonstrate GET/HEAD
access, method denial of PUT/DELETE/PATCH and effective .htaccess denial. Default
tests do not run the ignored real-Apache fixture; qualify it separately with
reviewed modules, an unprivileged identity and private networking.

This preserves the source proxy behavior. A requirement to restrict proxy methods
needs a separate explicit URL/upstream policy and a deliberate behavior change.
Active server/vhost/URL filters, environment policy, authentication and all other
unresolved directives remain independent gates. Actual application authorization,
capacity, release artifacts and complete cutover qualification remain separate.

On 2026-11-05 the candidate passed 608 default Rust tests (38 ignored), 51 Python
tests and formatting, strict Clippy, safety and runtime-boundary checks. Fidelity
private-network qualification passed 88 targeted tests, including 23 real-Apache
comparisons. The new real fixture compared 1,568 proxy requests across eight
path/scope/transport combinations, including 112 URL-local denials with zero
upstream dispatch, and 48 local-file/access-file controls. The 256 MiB/one-CPU/
256-task scope ran as UID 969/GID 968 with zero capabilities and peaked at
30,248,960 bytes without limit/OOM events. Test ELFs used a staged compatibility
loader; native daemon children used fidelity's loader/libc.

The separate target CLI fixture qualified a fresh eleven-module checkpoint and
source-bound directive observations, four inactive method-directory rows, two
mapped URL-local rows and eleven negative evidence/policy cases. It started no
serving listener and made no upstream contact. Its 256 MiB/one-CPU/64-task scope
peaked at 30,924,800 bytes without limit/OOM events.

Thirteen 130-site corpus profiles were replayed. In the preceding twelve,
only source rules 259–262 changed evaluations: 56–60 directory findings were
removed per profile, with no new issues or unrelated evaluation/source changes.
They retained 65/66 partial handler plans and zero complete candidates. The
URL-local opt-in profile additionally mapped source rules 234/235 for proxy scope
436 and restored its partial handler plan (66 total). That site still has direct
blockers 144 (SSI output filtering), 202/215 (authorization-header environment),
plus the dependent ordered-name cohort constraint. These facts are not a complete
candidate or actual application authorization qualification.

The native daemon artifact remained SHA-256
`5dd5a23efabc073eb6e51d443212d2732a88456ae5b80846eefc2f6837116e7c`;
the preceding bounded URL-local benchmark applies to that exact binary. Public
Apache remained active and public binaries were unchanged. No optimized,
reproducible release or production capacity is qualified by these fixtures.
