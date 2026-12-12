# FastCGI integration decision

**Status:** implementation decision, 26 October 2026; real FPM/application
qualification remains required before migration.

Review the registry archive of `fastcgi-client 0.12.0`, Apache-2.0, owned by
jmjoy, released 29 July 2026. Its archive SHA-256 is
`85cfd059ff098f3113ea6193a2de26bfbc7c8d9b1f9e52ee0926c9331ee9dbc5`;
the embedded VCS revision is `266aaf040d28a6611e505eaa1252858b01a628c5`.
No build scripts were executed and the crate is not added to Zubio's graph.

Its public response-stream API waits for the complete request write before
reading output. That cannot provide Zubio's required simultaneous upload/response
draining. The inspected response path also lacks the strict record version/ID
and END_REQUEST-length checks required at this boundary. Reusing it would require
changes beyond a transport adapter. This is a targeted suitability review, not
an independent security audit. Evidence:
[versioned client source](https://github.com/jmjoy/fastcgi-client-rs/blob/266aaf040d28a6611e505eaa1252858b01a628c5/src/client.rs),
[response source](https://github.com/jmjoy/fastcgi-client-rs/blob/266aaf040d28a6611e505eaa1252858b01a628c5/src/response.rs),
[record source](https://github.com/jmjoy/fastcgi-client-rs/blob/266aaf040d28a6611e505eaa1252858b01a628c5/src/meta.rs).

Use the plan's bounded safe-Rust FastCGI adapter option: responder role, one
request per connection, no multiplexing, keep-alive or retries. Reuse the reviewed
Tokio transports/admission and maintained header types/parser. This is a FastCGI
integration state machine; HTTP, TLS and runtime implementations remain upstream.
Implement independently from protocol contracts; do not copy or translate the
inspected server or client implementations.

The [FastCGI specification](https://fastcgi-archives.github.io/FastCGI_Specification.html)
defines partial records, bounded lengths/padding, PARAMS/STDIN termination,
concurrent STDOUT/STDERR, request identity and explicit END_REQUEST status.
An empty STDOUT alone is not successful completion. A valid END_REQUEST may
terminate output without a preceding empty STDOUT: PHP 8.2's
[fcgi_flush](https://github.com/php/php-src/blob/PHP-8.2/main/fastcgi.c)
writes final output followed directly by END_REQUEST. Preserve that interoperability
while requiring the complete validated END_REQUEST body. Ignore reserved bytes;
never interpret them as uninitialized application data or require a copied value.

Required tests include fragmented records/CGI headers, malformed versions/IDs/
lengths/padding/statuses, stdout-end without END_REQUEST, duplex upload pressure,
HTTP_PROXY prevention and environment-name collisions, HEAD/bodyless framing,
bounded private unknown-length spooling, cancellation/quota release, and real
FPM forms/uploads/sessions. Neither a fake responder nor a clean advisory scan
substitutes for the actual site's FPM suite.

The initial `fastcgi` wire module now provides counted request writing and
incremental output events. Parameters are capped at 128 pairs/64 KiB, validated
as unique uppercase environment names, exclude HTTP_PROXY/NUL and must contain
CONTENT_LENGTH matching the counted input. Record payloads are split into bounded
chunks. Reader output exposes only stderr byte counts; cumulative stderr has a
finite cap. Reserved bytes/padding are ignored, while versions, IDs, record kinds,
stream transitions and complete terminal lengths/status values are checked.
Nonzero application and protocol statuses remain explicit events; the future
handler must interpret them before claiming success. Failed or cancelled partial
operations permanently poison their reader/writer so they cannot resume midway
through a record.

Nine independent wire tests exercise these rules, including simultaneous upload
and response pressure through a 64-byte in-memory stream. Checkpoint 7 kept
runtime activation blocked pending the adapter below.

## Runtime adapter and isolated FPM evidence

The runtime now dispatches fixed script mappings over shared bounded TCP/Unix
connectors. CGI headers use `httparse 1.10.1`'s safe, strict header API, already
resolved through the HTTP libraries. Trusted metadata construction, explicit
authorization forwarding, environment-name collision rejection, counted streaming,
bodyless/terminal validation and stderr redaction are implemented. See
[configuration](CONFIGURATION.md#php-fpm-adapter) for exact behavior.

Unknown input uses anonymous 0600 O_TMPFILE storage under a pinned private spool
directory (runtime directory by default). This deliberately requires Linux/filesystem support and fails activation
when its runtime probe fails; no named-temp-file fallback or external helper.
Reserve disk/concurrency before collection, bound lifetime/size, and move file,
quota and buffer ownership into each blocking job. Cancellation cannot release
those reservations while the job still owns file/data. Anonymous-file cleanup
after exit is the kernel's descriptor lifetime, not a best-effort pathname sweep.

Eleven original adapter integration tests cover both transports, HTTP1 and TLS
HTTP2, parameter identity/collisions/authorization, mapped/source/missing paths,
known/chunked uploads, quota/exhaustion/cancellation, anonymous inode/mode checks,
absolute spool lifetime, early rejection, opposing duplex pressure, slow uploads,
strict CGI framing/bodyless/terminal failures, timeouts, stderr-only metadata,
incremental delivery and saturated raw pools. Neither these fixtures nor the
following real test qualify the actual custom PHP application.

An additional test ran successfully against **PHP-FPM 8.4.26**, ZTS, built
24 September 2026, extracted from the existing official Mageia 10 Core Updates
media into ignored private storage. RPM signatures/digests were verified with
the installed keys before extraction/execution. No package scripts were run;
no packages, system configuration, repositories or services were changed.
The pool ran unprivileged with one worker, private session/upload directories,
loopback TCP or a private Unix socket, five-second request limit and explicit
process-group teardown. Only original disposable scripts/data were used.

| Inspected test package | SHA-256 |
|---|---|
| php8.4-fpm-8.4.26-1.1.mga10.x86_64.rpm | a652294816529e64b2c907cfe7c0fa5668e8be25abf840f755b038a6d9528827 |
| php8.4-common-8.4.26-1.1.mga10.x86_64.rpm | 0e67af425538761d1ddca1b55b8532869aba27155d31cb25f1169b0bdf50f9fd |
| php8.4-session-8.4.26-1.1.mga10.x86_64.rpm | 4475b153ce6badf2f8540a1dbca489ac822484e6205eb08f355519e30e2638ad |

The real test covers both transports: URL-encoded forms, an approximately 69 KiB
multipart upload via unknown-length spooling with PHP's uploaded-file and SHA-256
checks, sessions persisted across requests, repeated cookies, explicit authorization,
PATH_INFO/query/peer identity, HTTP_PROXY prevention, redirects, HEAD, existing
static PHP source denial, missing scripts and a stopped backend. Uploaded temporary
files are removed by PHP; Zubio's quotas/physical upstream reservations return to
zero. Re-run with an inspected executable/session extension (omit the extension
variable only when session support is already built in):

```console
ZUBIO_TEST_FPM=/absolute/path/php-fpm \
ZUBIO_TEST_PHP_SESSION=/absolute/path/session.so \
cargo test --locked --offline --test fpm real_php_fpm -- --ignored
```

The default test command explicitly ignores this external-runtime test. It is
separate evidence only when the command above runs successfully; remote CI has
not demonstrated that gate. `fidelity` has observed PHP-FPM 8.2.35 and 8.3.36
services, separate from this isolated 8.4.26 build. Actual pool ownership/namespace, deployed scripts,
sessions, upload requirements, resource budgets and an application corpus remain
required M4 qualification. Do not replace that gate with this fixture's success.

Checkpoint 28 corrects the real fixture's misspelled `cgi.fix_path_info` setting
to PHP's effective **`cgi.fix_pathinfo`** and asserts the value is zero from the
running script. The full 175-test suite, including all nine external-runtime
tests, passes after this correction. A separate disposable target comparison
runs the native adapter on installed FPM 8.3.36 with the same verified zero value;
forms, PATH_INFO, sessions, authorization and chunked multipart bytes pass.
Its Apache baseline deliberately uses a separate `cgi.fix_pathinfo=1` pool for
Apache's conventional PATH_TRANSLATED processing. Neither profile relaxes
`security.limit_extensions=.php`. Nextcloud uses the Apache pool on both sides,
never native PHP hosting; see [the exact scope](NEXTCLOUD_FALLBACK.md#disposable-target-qualification--checkpoint-28).

## Conversion and additional metadata

The initial source converter now compiles explicitly approved PHP entries; its
source scopes, known parameter symbols, body counting requirements and remaining
application gates are in [ADR_PHP_CONVERSION.md](ADR_PHP_CONVERSION.md). Native
CGI can use an explicit document root independently of the script parent, and
includes normalized DOCUMENT_URI plus actual frontend REMOTE_PORT/SERVER_ADDR
for HTTP1/2. These fields come from the accepted socket, never client headers.

Per-handler request_buffering can send known-length input through the same
bounded anonymous spool as unknown lengths. This preserves the nginx complete-
input boundary before FPM contact; false keeps existing known-length streaming.
Admission/cancellation tests require zero backend connections while a partial
buffered upload holds spool admission, 503 for a competing reservation and full
release after completion/cancellation. Reuse the same real-FPM process/response
helpers in runtime and conversion tests to keep lifecycle behavior consistent.

Native `front_controller=true` separately opts into fixed-script clean-URL
dispatch. Every URL selected by the route retains its canonical REQUEST_URI /
DOCUMENT_URI / query while SCRIPT_NAME and SCRIPT_FILENAME stay configured and
PATH_INFO stays empty. It requires a .php script_name and path_info=false.
Script existence/non-following descriptor checks still precede FPM contact;
request paths never select another script. Explicit static routes retain their
selection and protected/index/decoded-path guards. Static fallback requires the
separate explicit [existing-file policy](ADR_STATIC_FASTCGI_FALLBACK.md); no
.htaccess execution occurs, and existing fixed-entrypoint defaults remain.
TCP/Unix and TLS H2 tests cover clean paths, uploads, alternate PHP-looking URLs,
fixed CGI identity, explicit assets, protected targets and a removed controller.
Source rewrite/override conversion and actual framework verification remain
separate gates; enabling this flag cannot waive unknown Apache policy.
