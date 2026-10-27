# Conversion decision and isolated source-server evidence

Status: initial static/redirect/PHP/proxy and literal address/response-header conversion implemented.
Full M5/site qualification remains open.

Per-site filesystem applicability for qualified full-root Apache proxies is in
[ADR_PROXY_FILESYSTEM_APPLICABILITY.md](ADR_PROXY_FILESYSTEM_APPLICABILITY.md).
Known inactive directory policy remains in provenance; server-level MIME/
charset and unknown contexts retain independent gates.

Use a normalized occurrence/scope model and an explicit snapshot-bound deployment
contract. Recognized tokens alone do not establish effective policy. Unknown
global rules block every site; local unknown rules block their owning scope.
Unresolved listener/global name ownership blocks the whole selection. Unknown
site-local names fence their resolved address/port cohort. Known overlaps block
their involved scopes. Source inheritance and
request-target forms stay explicit. Canonical name hints and restricted Apache
suffix ownership analysis are in [ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md);
native wildcard routing remains unqualified.

Source name ownership now distinguishes proven literal ports. Previously an
ordinary HTTP/HTTPS pair with the same DNS name was rejected before either
selection could be evaluated. The converter now keys resolved literal names by
their source port and checks source listener identity independently of selected
public origin/staging exposure. Apache native/fallback paths share the same
unique unconditional Listen match, including multiple distinct global listens
and wildcard Listen covering a specific VirtualHost address. Normalize decimal
port aliases before matching. Literal destination addresses further partition
ownership before wildcard/default-address fallback. Same-cohort overlaps block
their involved scopes; unknown names fence their resolved cohort, while unknown
bindings/global identity block all. An export still cannot combine source
cohorts. [ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md#literal-address-cohorts) records
the supported boundary, normalization, limits and real-server evidence.

Independent tests select either backend from same-named sites on disjoint ports
in both dialects, preserve HTTP versus HTTPS/TLS references, reject combined
cohorts, and retain blocking for canonical duplicate ports, selected wildcard names,
conditional/multi-address/hostname binds, ambiguous/missing Apache listens and
multiple nginx listens. This is a source-selection correction, not broader
wildcard/inheritance support or evidence that a real site is ready to migrate.

The initial subset is in [CONVERSION.md](CONVERSION.md); literal address-policy
semantics and evidence are in [ADR_SOURCE_ACCESS.md](ADR_SOURCE_ACCESS.md).
The proxy subset requires qualified HTTP/Host/buffering/reuse/no-next-upstream/no-redirect-rewrite
policies, including the narrow Apache defaults below. Adding an unqualified route, unknown auth/module/header/filesystem behavior,
URI replacement or ambiguous context cannot retain a previously successful
native export. Broader PHP/routing/access/header policy and active
`.htaccess` analysis remain unimplemented. Static file/override/MIME semantics are
in [ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md). Explicit whole-site Apache
fallback retains source application policy without calling it translated; its contract and trust boundary
are in [CONVERSION.md](CONVERSION.md#explicit-whole-site-apache-fallback).

Qualified observed-symbol module guards now have an explicit source-bound
evidence path, described in [ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md).
Discovery retains original parents; conversion uses a separate effective view.
This does not qualify LoadModule defaults, unobserved filename aliases or arbitrary
conditions, and active security/application policy keeps its own mapping gate.
Explicit schema-2 filename identity additionally requires a differential probe
and the first eligible exact literal LoadModule path; it is not derived from
DSO naming conventions or parsed-config file coverage.

Literal response-header table/inheritance semantics and real-source comparison
are recorded in [ADR_RESPONSE_HEADERS.md](ADR_RESPONSE_HEADERS.md).
Literal redirect targets, phase/order checks and static/proxy coexistence are in
[ADR_REDIRECT_CONVERSION.md](ADR_REDIRECT_CONVERSION.md).
Approved PHP entries, CGI metadata and counted body policy are in
[ADR_PHP_CONVERSION.md](ADR_PHP_CONVERSION.md).

Target `zubio_strict_v1` retains Zubio's documented frontend guards, limits,
forwarded identity and generic responses. Explicit Apache fallback delegates
application namespace policy while preserving validated authority; ordinary native
routes retain their guards. Those are visible policy differences,
not evidence that source security restrictions are equivalent or disposable.
The explicit deployment contract chooses this policy and staging exposure. All
reports still say `deployable: false`; compatibility of a candidate never clears
application, inventory, renewal, resource, rollback or release gates.

## Apache Listen protocol labels

The selected actual Next.js proposal exposed a valid two-argument Listen that
the initial subset rejected. Qualify literal `http`/`https` labels independently
of the numeric address, case-insensitively. Both native and explicit fallback
plans share this parser and unique source-cohort check. Match address/port
declarations before validating their full argument shape, so a malformed or
unknown-protocol duplicate cannot be ignored while another declaration wins.
Unresolved contexts and non-HTTP protocols remain blocking; no DNS lookup,
module execution or unresolved-rule override is introduced.

These labels affect source protocol handling and accept optimizations. They do
not replace effective SSLEngine/certificate qualification. Explicit SSLEngine
On can serve TLS with either label; a label alone does not authorize generating
TLS or plaintext. Apache can also activate TLS implicitly when its protocol and
certificate defaults permit it. That valid source case remains unqualified:
the converter blocks output rather than silently exporting a plaintext site.

Independent native/fallback regressions cover label case, port/address aliases,
unknown/empty/extra labels, invalid binds, conditional declarations and duplicate
addresses carrying different/unknown labels. The existing three-address real
Apache proxy comparison uses explicit mixed-case HTTP labels over TCP/Unix.
A new real Apache TLS fixture checks explicit SSL with HTTP and HTTPS labels
against generated Zubio, then probes Apache's implicit TLS alone and verifies
that no native configuration is emitted for that unresolved case. Test keys stay
inside owned temporary storage and are unchanged by conversion.

The supplied Apache 2.4.69 manual
`docs/manual/mod/mpm_common.html.en` (Listen), `server/listen.c` and
`modules/ssl/ssl_engine_init.c` inform these invariants. No implementation,
examples, comments or tests are copied from them. This qualifies a declaration
shape, not other Protocols/TLS/module defaults or complete application policy.

## Apache Host preservation and worker defaults

Qualify absent `ProxyRequests` and `ProxyPreserveHost` as their documented Off
defaults only after normal scope/inheritance/condition checks. Explicit forward
proxy activation remains blocking. Global/site Host preservation On emits
`authority_policy = "validated_request"`; unsupported section overrides and
duplicate/unresolved scalars remain blocking.

Share the existing fallback authority validator with ordinary proxies: names
must belong to the matched site, HTTP2 authority and Host must agree, and an
explicit port must match the declared public origin. Preserve accepted spelling
and aliases in backend Host/trusted forwarding authority. The fixed endpoint,
native secret-path guards, trusted peer/scheme metadata and no-replay rule remain
in force. Namespace delegation remains exclusive to explicit Apache fallback.

A fixed root ProxyPass without worker parameters, or with only
`disablereuse=off`, enables the bounded native pool. `disablereuse=on` keeps the
closed-pool mapping. Native pool limits deliberately replace Apache's
process/thread-derived capacity; this is not accepted production sizing.
Other parameters, URI replacement, reverse URL rewriting and upgrades remain
separate qualification gates.

Independent H1/H2 tests cover TCP/Unix, aliases, spoofed identity, public-port
rejection and secret-path guards; H1 also proves sequential reuse and WebSocket
Host preservation. Extend the real Apache/generated TCP/Unix comparison with
Host On, aliases, absent ProxyRequests and default reuse. Its original backend
closes each response, so the separate persistent-backend test establishes reuse.
The supplied Apache manual `docs/manual/mod/mod_proxy.html.en` (ProxyRequests,
ProxyPreserveHost and ProxyPass worker parameters) and proxy configuration/request
construction code inform these invariants. No upstream code/comments/tests or
examples are copied. Inherited file policy and ProxyPassReverse still block the
selected real application's native proposal.

## Reference source review

Read the supplied Apache 2.4.69 `modules/proxy/mod_proxy.c`, `proxy_util.c` and
`mod_proxy_http.c` for worker/Unix URL parsing, authority construction, default
port removal, hostname case, canonical path quoting and merge semantics.
Read nginx 1.30.5 `src/core/ngx_inet.c` and
`src/http/modules/ngx_http_proxy_module.c` for Unix URL/URI separation, direct
proxy target construction, effective header-array inheritance and request-target
selection. Existing parser work reviewed their configuration token handling too.

The supplied Apache manual `docs/manual/vhosts/details.html.en` separately
describes destination address/port selection before name matching, and nginx's
`src/http/ngx_http.c` groups listening ports and addresses before virtual names.
These informed the separation invariant only; their code/examples/comments were
not copied. Zubio does not infer same-port IP/default precedence from a port-only
identity or reproduce the source servers' full listener algorithms.
An explicit VirtualHost port is enough to prove cross-port name separation;
matching a real Listen is a separate requirement for a selected output plan.
An inactive unselected VirtualHost on another literal port cannot shadow the
selected port and does not require an invented listener to pass ownership checks.

Zubio independently encodes an already validated, once-decoded path using RFC
3986 path characters in canonical mode. It keeps this separate from normalized
matching and original target preservation. Query bytes are appended separately;
rendered target length is bounded before transmission. Source samples, comments,
implementations and tests were not copied into Zubio. The independent fixtures
exercise behavior and expose mistakes in the mapping.

## Real-server test boundary

Official Mageia 10 stable RPMs were downloaded from configured URPM media and
verified with `rpmkeys --checksig` before any execution. Only regular executable/
library files were extracted under ignored private mode-0700 storage. No package
scripts, installation, repository changes, root privileges or host-service changes.
Host shared libraries are used; these test binaries are not Cargo dependencies or
bundled Zubio runtime components.

| Package | SHA-256 |
|---|---|
| apache-2.4.68-1.mga10.x86_64.rpm | `f931871162bd959deb4b121f2fbf9d80443d05a8e2151ff762f52a002965d47e` |
| apache-mod_proxy-2.4.68-1.mga10.x86_64.rpm | `86d12277c3a21d23cba5b64ba73f8967b2b47ac0b68bde089dc0d590e42e9d17` |
| apache-mod_ssl-2.4.68-1.mga10.x86_64.rpm | `14d133ad00d65000d2668f0fa1a75675a249f9c2e401655d1bab7e36a78da831` |
| nginx-1.30.4-1.mga10.x86_64.rpm | `005e6e723dca565ee91a7278a5848674aa53a92ca4601fbf0f6032f5839fe760` |

Observed runtimes: **Apache 2.4.68** (built 16 July 2026, APR 1.7.6/APR-util 1.6.3)
and **nginx 1.30.4** (OpenSSL 3.5.8 at runtime). They differ from the supplied
source-reference point versions and do not establish the deployed fidelity
module/build/environment behavior. The optional SSL package is available for
further qualification; this source comparison uses plain loopback frontends.

`tests/migration_runtime/mod.rs` runs only when explicitly selected with reviewed
executables. Apache uses single-process debug mode and explicit extracted
MPM/unixd/authz-core/proxy/proxy-http modules plus private lifecycle paths. nginx
disables daemon/master processes; harness-only log/temp/embedded-Perl module paths
stay private. App proxy directives are the original independent imported fixture.
Harness-only process/storage settings are supplemental test environment facts,
not directives that the converter silently accepts in real configurations.
Each child is guarded/reaped; all listeners/backends are disposable loopback or
private Unix sockets. Root runs are rejected. Neither reference server runs as
the Zubio application or as a production service.

The corpus compares source and generated Zubio configurations over TCP and Unix
HTTP backends using the actual `verify` command/library. It checks ordinary and
encoded paths/queries, HEAD metadata, literal redirects, ordered cookies, fixed
upstream Host, reserved characters, brackets, repeated slashes, double-encoded
percent sequences and UTF-8 escaping. Backend counts prove exactly one exchange
per endpoint/case with reuse disabled. Apache's lowercase/default-port Host and
canonical path differences were found and corrected through this comparison;
nginx's URI-less forwarding keeps its original spelling.

A separate negative corpus demonstrates an intentional profile difference:
source fixtures forward an encoded hidden path with status 200; Zubio rejects it
with 403 and makes no backend request. The verifier reports this as a failed
comparison. It is not hidden with an ignored body/header/status or called
equivalent. Actual applications must qualify the selected stricter policy.

Reproduce the source comparison (paths refer to separately reviewed fixtures):

```console
env ZUBIO_TEST_HTTPD=/protected/tools/root/usr/sbin/httpd \
    ZUBIO_TEST_APACHE_MODULES=/protected/tools/root/usr/lib64/httpd/modules \
    ZUBIO_TEST_NGINX=/protected/tools/root/usr/sbin/nginx \
    ZUBIO_TEST_NGINX_PERL5LIB=/protected/tools/root/usr/lib64/perl5/vendor_perl \
    cargo test --test migration real_source_servers --locked --offline -- --ignored
```

The Perl path is needed for this distribution's statically enabled nginx Perl
module and uses the matching verified package files. A differently built nginx
may not need it. No network/package fetching occurs in Cargo tests. The default
suite explicitly ignores this external-runtime gate; remote CI evidence is still
required. Real site/failure/load/TLS/renewal/module and application comparisons
remain separate from this finite proxy subset corpus.

## Explicit fallback evidence

Also review Apache 2.4.69 `modules/metadata/mod_remoteip.c` for the distinction
between trusted/internal proxy boundaries, header-derived identity and PROXY
protocol. Zubio does not implement or copy that code. It supplies a single fresh
X-Forwarded-For from the observed socket peer and requires separate backend trust
qualification; custom source identity headers/PROXY protocol are not guessed.

The additional `real_apache_fallback` test runs the reviewed Apache 2.4.68 binary
with explicit authn/authz/basic/file/host, headers and remoteip modules from the
same verified package extraction. All state, generated test credentials and
application files are disposable/private. Source policy bytes remain unchanged.
A client bound to 127.0.0.2 compares direct Apache against Zubio→Apache while
supplying a spoofed 127.0.0.3 identity. Apache's loopback proxy trust restores the
actual client for allow/deny rules. Basic challenges and valid fixture credentials,
protected config.php denial, allowed dot/config/key/backup filenames, retained
headers, missing-path status and response bytes match across ten cases. This is a
TCP Apache listener test; independent synthetic upstream tests cover TCP/Unix,
plain HTTP and verified TLS/HTTP2 authority/metadata parity. It does not establish
Apache Unix-listener support, real application policy or Nextcloud qualification.

Run it with the reviewed Apache executable/module variables above:

```console
cargo test --test migration real_apache_fallback --locked --offline -- --ignored
```
