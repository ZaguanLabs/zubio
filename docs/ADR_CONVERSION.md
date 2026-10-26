# Conversion decision and isolated source-server evidence

Status: initial proxy conversion implemented; full M5/site qualification open.

Use a normalized occurrence/scope model and an explicit snapshot-bound deployment
contract. Recognized tokens alone do not establish effective policy. Unknown
global rules block every site; local unknown rules block their owning scope.
Unresolved name ownership can affect other sites and therefore blocks the whole
selection. Source inheritance and request-target forms stay explicit.

The initial subset is in [CONVERSION.md](CONVERSION.md). It deliberately requires
explicit source HTTP/Host/buffering/reuse/no-next-upstream/no-redirect-rewrite
policies. Adding a second route, unknown auth/module/header/filesystem behavior,
URI replacement or ambiguous context cannot retain a previously successful
native export. Static/PHP/access/header conversion, `.htaccess` and fallback
generation remain unimplemented, rather than being approximated by this model.

Target `zubio_strict_v1` retains Zubio's documented frontend guards, limits,
forwarded identity and generic responses. Those are visible policy differences,
not evidence that source security restrictions are equivalent or disposable.
The explicit deployment contract chooses this policy and staging exposure. All
reports still say `deployable: false`; compatibility of a candidate never clears
application, inventory, renewal, resource, rollback or release gates.

## Reference source review

Read the supplied Apache 2.4.69 `modules/proxy/mod_proxy.c`, `proxy_util.c` and
`mod_proxy_http.c` for worker/Unix URL parsing, authority construction, default
port removal, hostname case, canonical path quoting and merge semantics.
Read nginx 1.30.5 `src/core/ngx_inet.c` and
`src/http/modules/ngx_http_proxy_module.c` for Unix URL/URI separation, direct
proxy target construction, effective header-array inheritance and request-target
selection. Existing parser work reviewed their configuration token handling too.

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
