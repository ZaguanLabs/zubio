# Explicit multi-script PHP dispatch

Status: focused native regression checks; target PHP-FPM and release qualification
remain required. This does not qualify any production application migration.

The optional FastCGI `approved_scripts` list authorizes exact canonical executable
URL names under `document_root`, alongside the existing static fallback. Empty or
omitted lists retain fixed-script behavior. Names are bounded to4096 per route,
16384 across the config, and1024 ASCII bytes each; hidden, dot, empty, encoded or
noncanonical components are rejected. Suffixes are lowercase .php/.phar/.phtml.
The fixed script must be listed. Both upload and response buffering are mandatory;
Preserved encoded separators and partial-root handlers are forbidden. PATH_INFO
is disabled by default; explicit `path_info=true` requires
`front_controller=false` and selects only a slash-delimited suffix after an
approved regular file. The suffix never enters SCRIPT_FILENAME. Separator
collapsing cannot discover an executable prefix, and hidden/protected suffixes
retain the existing rejection policy.

The first existing configured index retains precedence. An approved index must
select the same route as its public URL. Static selection and executable checks
share one retained non-following root descriptor and the unified blocking quota.
No source bytes are read to decide dispatch. Unapproved scripts are never served
as static source. Existing static methods/redirects/representation policy remain.

Each request retains its selected script separately, including concurrent HTTP/2
streams. CGI SCRIPT_NAME/FILENAME use that approved name; PATH_INFO is empty
by default and for directory indexes. With the explicit suffix option it contains
only the once-decoded suffix, including its leading/repeated slashes;
REQUEST_URI and query preserve the accepted request. Front-controller fallback
for missing clean URLs remains explicitly controlled by `front_controller`.
The selected regular file is checked again after complete body collection and
before any PHP connection or worker admission. Physical storage jobs retain their
permits through cancellation. Existing response-buffering quotas apply unchanged.

PHP-FPM independently opens the absolute SCRIPT_FILENAME. The metadata check does
not transfer a descriptor, remove PHP's own filesystem privileges or eliminate a
race caused by an adversary able to replace the application tree between that
check and PHP's open. Protect code/ancestors from application uploads and use pool
identity/filesystem isolation. New or uploaded PHP names gain no authorization
unless an administrator explicitly adds them. No Apache rewrite, access-file,
Alias or source directory policy is inferred by this runtime feature.

Regression coverage includes direct/index selection, HTML index precedence,
symlinks, missing files, index route disagreement, source denial, post-upload
replacement with zero PHP acquisitions, parallel HTTP/2 uploads, transactional
permission revocation/readdition, and an explicitly invoked real PHP-FPM form and
CGI-identity test over TCP and Unix sockets. Release/target evidence must identify
the actual artifacts and invoked ignored tests; local pass counts are insufficient.
