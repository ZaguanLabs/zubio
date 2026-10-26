# Approved PHP entry-point conversion

Status: initial implementation passes isolated local fixtures. Actual custom-PHP
application, deployed pool and full M4/M5 qualification remain open.

## Explicit scripts and parameter policy

PHP conversion extends a qualified static site; it never invents the source's
default handler. Bind the existing files contract and a PHP entry list to the
inspection fingerprint:

```toml
[[sites]]
scope = 4
mode = "native"
public_origin = "http://public.example.test"

[sites.files]
root = "/srv/staging/public"
representation_policy = "zubio_static_v1"

[sites.php]
parameter_policy = "zubio_fastcgi_v1"

[[sites.php.entries]]
path = "/index.php"
source_script = "/srv/legacy/public/index.php"
script = "/srv/staging/public/index.php"
authorization = false
```

All names/paths above are illustrative. Every source entry must have exactly one
approved deployment entry; extra, missing or duplicate approvals block output.
Source scripts remain logical paths: inspection does not open imported document
roots or execute source PHP. Target scripts must be explicit regular `.php`
files passing native no-follow preflight. The existing files mapping supplies
the target CGI document root independently of a script's containing directory.
Paths and source fingerprints do not prove code identity, source permissions,
FPM filesystem namespaces or pool ownership; those remain deployment evidence.

`zubio_fastcgi_v1` selects the existing trusted CGI policy: canonical public
Host/name/port, observed connection identity, normalized request paths with raw
queries, explicit Authorization forwarding and no HTTP_PROXY. Protocol/framing,
header sanitization, CGI budgets and no replay remain mandatory. Generic backend
errors, absent versus explicit metadata and source software identity may differ.
The strict verifier must report actual differences; the profile is not a blanket
body-ignore or an assertion that applications accept every metadata change.

## Apache source contract

Require site-local ProxyPassMatch entries whose patterns are anchored literal
paths. Plain ASCII path characters and `[.]` for a literal dot form the supported
grammar. No general regex is compiled or executed by the importer. Reject
wildcards, captures, substitutions, PATH_INFO guessing and other proxy flags.
Each target is a literal private numeric TCP or pathname-Unix FCGI destination
with an explicit base path and `disablereuse=on`.

For this no-substitution form Apache appends the matched request URI to the
target. Resolve that append and compare the resulting filename with
`source_script`; never interpret the target base as a complete filename.
The supplied mod_proxy implementation and independent runtime fixture establish
this legacy rule. See [Apache FastCGI integration](https://httpd.apache.org/docs/2.4/mod/mod_proxy_fcgi.html)
for the module's FPM, Unix-socket, reuse and environment boundaries.

Require ProxyRequests Off and one literal `<Proxy *>` backend scope. It must
explicitly grant all with AuthMerging Off; denied/conditional/provider-based or
additional backend scopes cannot be discarded. Source Location authorization
interaction remains blocked. Resolve explicit ProxyFCGIBackendType FPM and
CGIPassAuth in this backend scope; CGIPassAuth is not a virtual-host directive.
The approved Authorization boolean must match its effective value, default Off.
Directory/override policy for static content remains independently required.

Require the precise transport control `SetEnv proxy-sendcl 1` inside that backend
scope. The reviewed handler can prefetch a small unknown-length body and compute
its length, while streaming a larger body without CONTENT_LENGTH unless this
control forces counting. PHP multipart parsing then receives no usable length.
Qualify the counted path with uploads larger than prefetch; do not shrink the
fixture to make the problem disappear. This one internal control is recognized;
arbitrary SetEnv/ProxyFCGISetEnvIf values remain blockers.

## nginx source contract

Require a non-slash-ending exact literal location for each entry, one local
fastcgi_pass and the same effective literal document root as the files contract.
TCP uses a numeric address/nonzero port; Unix uses a literal pathname. Additional
content handlers, regex/nested locations, split-path expressions, handler
discovery, cache/error interception and unknown policy remain unresolved.

Resolve the whole fastcgi_param array at HTTP/server/location levels: any local
array replaces its parent. Reject duplicate names. Require the documented script,
request, identity, content type/length fields and explicit HTTP_PROXY suppression.
Whitelist exact standard parameter symbols, rather than evaluating imported
expressions. SCRIPT_FILENAME may be a literal approved source path or the exact
`$document_root$fastcgi_script_name` form, folded only for the known root/exact
entry. SCRIPT_NAME/document-root literals must agree with that entry; a literal
HTTP_HOST must agree with public identity. Unknown symbols remain blocking,
including forwarded-address substitutions for the observed peer.

The required effective names are QUERY_STRING, REQUEST_METHOD, CONTENT_TYPE,
CONTENT_LENGTH, SCRIPT_FILENAME, SCRIPT_NAME, DOCUMENT_ROOT, REQUEST_URI,
SERVER_PROTOCOL, REQUEST_SCHEME, REMOTE_ADDR, SERVER_NAME, SERVER_PORT and
HTTP_PROXY. Supported optional names are DOCUMENT_URI, HTTPS (including its
if_not_empty form), GATEWAY_INTERFACE, SERVER_SOFTWARE, REMOTE_PORT, SERVER_ADDR,
REDIRECT_STATUS, empty PATH_INFO, HTTP_HOST and HTTP_AUTHORIZATION. Known symbol/
literal values are checked per name; this list does not permit arbitrary values.

Empty literal HTTP_* parameters suppress the corresponding incoming header in
the reviewed nginx implementation without sending an empty CGI variable. Respect
that behavior for HTTP_PROXY and disabled Authorization. Otherwise header
forwarding requires explicit approval. See the parameter inheritance, forwarding
and buffering contracts in
[nginx FastCGI](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_param).

Require response buffering off and next-upstream off. Keep body/header
forwarding on, connection reuse/interception off and ordinary cancellation.
Request buffering must be on, including its known default: a streaming chunked
request can otherwise evaluate `$content_length` before the length is known and
leave PHP uploads empty. Emit native request buffering too, preserving the
complete-input boundary before contacting FPM. Other dynamic controls and
unrepresented values block the affected site.

## Native dispatch, metadata and limits

Emit separate exact FastCGI routes and fresh-connection upstreams alongside the
existing static root. Preserve per-entry access/header inheritance and real
source-to-handler/access/header pointers. Never select scripts by extension or
walk progressively shorter request paths. Initial conversion keeps PATH_INFO
off. Root PHP indexes, front-controller rewrites, mod_php/SetHandler assumptions,
general regexes and active .htaccess remain separate work.

Native `document_root` is optional and defaults to the script parent. An explicit
value must be an accessible normal absolute no-follow directory. Keep it separate
from SCRIPT_FILENAME. Pass actual frontend REMOTE_PORT/SERVER_ADDR and normalized
DOCUMENT_URI, alongside the existing trusted fields. Socket identity belongs to
the accepted connection and is shared by HTTP/1 and HTTP/2; client forwarding
headers cannot supply these values.

Native `request_buffering` defaults false: known lengths stream; unknown lengths
use the existing measured anonymous-file spool. True sends both forms through
that same bounded spool before connecting. Per-file/global byte reservations,
concurrency, absolute lifetime, cancellation and physical-job ownership still
apply. No alternate temp implementation, dependency or unsafe exception is added.

Limit a site to 32 approved entries and 4096 associated source occurrences, a
selection to 256 entries and an effective parameter array to 128 declarations.
Existing discovery, affiliation, native-output, CGI parameter and response-header
budgets still apply. Missing/changed target scripts fail without static fallback;
a dead backend cannot cause PHP source delivery. FPM opens its own fixed pathname:
deployment must protect the script and its ancestors from untrusted replacement.

## Qualification

Use the previously reviewed isolated Apache/nginx and PHP-FPM/session binaries
without package installation or production service changes. Both source formats,
TCP/Unix endpoints, Authorization on/off and literal/known-template filenames
must pass. Exercise forms, larger unknown-length multipart uploads, sessions,
cookies, redirects, HEAD, mapped metadata, encoded entry paths, static coexistence,
unapproved scripts, missing files and stopped pools. Compare CGI differences
explicitly: canonical Host/public port, absent HTTPS versus native off,
Apache's absent DOCUMENT_URI and mapped filesystem paths.

The source fixture must keep source configuration, MIME assets and script bytes
unchanged and prove native spool/upstream/request reservations return to zero.
Synthetic scripts do not qualify the real custom PHP application, target PHP
version/extensions, permissions, upload sizes, budgets or renewal/cutover paths.
No upstream implementation, comment, sample or test is copied or translated.

The enabled external test covers eight source/candidate pairs and 104 paired
cases plus 32 native guard requests: 240 requests total. Re-run with explicitly
reviewed binary/module paths (and the package's Perl library path when needed by
the isolated nginx executable):

```console
ZUBIO_TEST_HTTPD=/absolute/path/httpd \
ZUBIO_TEST_APACHE_MODULES=/absolute/path/httpd/modules \
ZUBIO_TEST_NGINX=/absolute/path/nginx \
ZUBIO_TEST_FPM=/absolute/path/php-fpm \
ZUBIO_TEST_PHP_SESSION=/absolute/path/session.so \
cargo test --locked --offline --test migration \
  source_runtime::php::real_source_php_entries_match_approved_scripts_on_real_fpm \
  -- --ignored --exact
```
