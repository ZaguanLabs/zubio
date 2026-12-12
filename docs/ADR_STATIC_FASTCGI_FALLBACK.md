# Existing files before a fixed PHP controller

Status: native implementation and focused synthetic/isolated-PHP checks passed;
complete source/application migration remains unqualified.

Some PHP applications serve existing assets directly and send missing clean URLs
to one controller. Native `front_controller=true` alone deliberately sends every
accepted selected URL to its fixed script. This optional table adds the
filesystem decision without selecting executable paths from client input:

```toml
[sites.routes.handler]
kind = "fastcgi"
upstream = "php"
script = "/srv/app/public/index.php"
script_name = "/index.php"
document_root = "/srv/app/public"
front_controller = true
request_buffering = true
static_fallback = { index = ["index.php", "index.html"], utf8_text = true }
```

The explicit document root must contain that exact configured script path. The
index list is required, at most16 plain filenames, and may include only this
controller as a script. It can be empty to deny directory-index serving. Normal
static MIME/cache/charset/representation options and validation apply. Runtime,
TLS and authentication material remain outside the exposed root, including
resolved-path checks during preflight. Omission preserves existing behavior.

## Dispatch and security boundaries

Normal listener/SNI/name, decoded/public route agreement, access, body-limit and
CGI validation run first. Explicit native routes retain precedence. Authentication
then runs before file access. Existing-file selection uses the ordinary pinned,
component-relative, non-following root and shared blocking quota. It has a
progress-timeout bound and generation/shutdown cancellation; physical work keeps
its permit after the waiter leaves. No file bytes are read to decide dispatch.

An existing regular asset yields its native representation from the same opened
descriptor, with GET/HEAD, ranges, validators, bounded directory redirects and
optional pre-rendered Markdown behavior. No FastCGI connection or upload spool is
acquired. The prepared descriptor is held by the admitted request while any body
is drained; ordinary upload deadlines and quotas still apply. The request owns
at most one prepared file, released on completion/error/cancellation. Static
responses use downstream progress policy, independently of upstream response
timeouts. Directory redirects retain normal configured status/authority policy.

An actual NotFound open or the exact controller selected as a regular file yields
fixed-script dispatch. REQUEST_URI/DOCUMENT_URI/query retain the accepted request;
SCRIPT_NAME/FILENAME remain configured and PATH_INFO empty. Inputs must finish
bounded collection and frontend framing validation before acquiring PHP.
Known-empty inputs wait for actual body/stream termination without creating or
reserving a spool; other inputs use bounded spooling. A byte count alone cannot
prove HTTP/2 END_STREAM or valid trailers. The controller
is rechecked before contact. Existing directories without usable indexes remain
denied. Other scripts, protected files, special files, permission errors,
symlinks and implicit indexes selecting another route cannot yield controller
dispatch. NotADirectory returns404 rather than falling through; this also avoids
treating a rejected ancestor symlink as a missing clean URL. POST to an ordinary
file is405. No failed FPM response can expose script source.

The doctor reports static roots and static-fallback routes and includes configured
static/controller directory descriptors in its FD planning estimate. This remains
an estimate, not a bound on retired generations, all library/kernel descriptors
or process memory. Actual deployment budgets need measurement.

## Evidence and remaining qualification

TCP/Unix tests verify existing files use zero PHP connections, HEAD/ranges/
conditionals, static/controller indexes, protected/other-script/symlink/FIFO
failures, implicit-index route disagreement, clean CGI identity, full upload
buffering, absolute upload expiry and cancellation. TLS HTTP/2 covers static
selection, forbidden scripts, methods and unknown-length upload buffering.

An explicitly invoked isolated PHP-FPM8.4.26 test verifies clean URLs, fixed CGI
identity and form/query parsing over both transports. After stopping its single
worker pool, static assets remain available while dynamic paths fail. The cached
executable/extension match signed RPM payloads; artifact receipts are private
qualification evidence. No production PHP application or upstream was contacted.

This table does not interpret Apache/nginx rewrites or live access files, discover
additional scripts, implement source trailing-slash rewrites or import source
environment variables. Captured source and descendant access-file policies must
be resolved and explicitly translated before an application migration qualifies.
No Laravel/Nextcloud/all-site compatibility claim follows from these fixtures.

The [buffered request framing correction](ADR_BUFFERED_FASTCGI_FRAMING.md)
documents the separate counted-body completion check and empty-input spool
optimization used by this dispatch path.
