# Literal redirect conversion and early responses

Status: initial Apache/nginx literal redirects implemented. Full M5 and actual
site qualification remain open.

## Explicit deployment contract

A native selection containing redirects requires this additional site field:

```toml
[[sites]]
scope = 4
mode = "native"
public_origin = "http://public.example.test"
redirect_policy = "zubio_redirect_v1"
```

Names, scope and origin above are illustrative. The existing source fingerprint,
frontend profile, listener/TLS and identity checks still apply. This policy
selects native empty redirect bodies, no-store/nosniff metadata, namespace guards
and bounded construction. It does not assert that generated source-server HTML,
body lengths, content types or generic error metadata are identical. The strict
verifier continues to report those differences. No exception is made for unknown
source access or handler behavior. The field is native-only; Apache fallback
retains redirects at Apache instead.

## Apache literal prefix redirects

Support literal global/VirtualHost Redirect, RedirectPermanent and RedirectTemp.
Redirect defaults to 302, accepts permanent/temp/seeother or numeric
301/302/303/307/308, and requires both source path and destination. Source paths
are plain canonical ASCII segment prefixes; no escapes, repeated separators,
dot segments or calculated paths. Destinations are literal absolute HTTP(S)
URLs with explicit paths and without credentials, spaces, controls or variables.
Relative destinations, status-only responses, regex redirects and directory/
Location expressions remain blockers.

Gather local redirects in occurrence order before inherited globals. Check every
overlap: a more specific prefix may precede its ancestor, matching native
longest-prefix routing. An earlier ancestor masking a later declaration blocks
conversion; do not reorder it or quietly remove its shadowed rule. Apache's
documented first-match and prefix behavior motivates these restrictions.
[Apache mod_alias](https://httpd.apache.org/docs/2.4/mod/mod_alias.html#redirect).

Append the unmatched normalized path to the **complete literal destination**.
Escape once-decoded suffix bytes with RFC 3986 path characters and lowercase
percent hex, including UTF-8 bytes. The lowercase form is observed in the
reviewed source runtime; the existing proxy encoder retains its uppercase form.
Append the original query bytes only when the resulting destination contains no
literal question mark. Do not reinterpret or improve the legacy composition:

| Configured target | Request suffix/query | Resulting Location |
|---|---|---|
| `https://destination.test/new` | `/child?q=a%26b` | `https://destination.test/new/child?q=a%26b` |
| `https://destination.test/new?owned=1` | `/child?discard=1` | `https://destination.test/new?owned=1/child` |
| `https://destination.test/new#part` | `/child?q=1` | `https://destination.test/new#part/child?q=1` |

Fragments must be quoted appropriately in source configuration. These examples
are independent fixtures, not deployable application settings. A destination
with its own query/fragment can yield surprising browser behavior even when the
header bytes are preserved; qualify the application's intended redirects.

A complete root redirect can form a whole-site handler. Partial prefixes can
accompany the qualified static contract. Apache Redirect plus ProxyPass is
blocked pending hook-order qualification. A whole-site redirect cannot discard
file/proxy declarations or an explicit files deployment.

## nginx literal returns and locations

Support return with an explicit allowed numeric redirect status and literal
absolute HTTP(S) URL, or a sole literal HTTP(S) URL selecting 302. Emit its exact
target bytes: no request suffix or query is appended. Dynamic values, relative
URLs, regex/nested locations and other rewrite instructions remain blockers.
nginx executes server rewrite instructions before location selection; a server
return therefore requires no location declarations in this subset. These phase
and return behaviors are documented by
[nginx rewrite](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#return).

Otherwise require one root prefix location. It may contain a root redirect or
the existing qualified static/proxy handler. Additional locations must contain
one literal return and use exact matching or a slash-ending prefix. Non-ending
character prefixes cannot become segment-boundary prefixes. Exact matches win
over prefixes; prefixes choose the longest match. Reject duplicates, regexes
and locations concealing additional content handlers. A redirect location may
contain only its return, qualified literal response headers and resolved
includes.

For both formats, access declarations alongside early redirects block native
generation pending explicit phase qualification. Never drop a restriction or
move a normal access check ahead of an early source return. Existing restrictions
for static directory scopes remain required independently. Directory/root-
location response headers apply only to their content route; redirect headers
resolve their own known server/location inheritance. Provenance records every
actual affected handler/header array, including shared inherited headers.

## Native representation and bounds

Native redirects retain constant targets by default (`append_path = false`,
`query = "discard"`). Explicit `append_path = true` uses the Apache-style suffix
composition above and requires a plain prefix matcher plus an absolute URL with
an explicit path. This prevents suffix data from extending a bare authority or
creating a network-path redirect. `query = "preserve_if_absent"` selects the
literal question-mark rule. Constant redirects can also use native absolute
paths; conversion initially requires absolute HTTP(S) URLs.

Native site `merge_slashes` defaults false. Converted native sites set it true,
matching the source defaults/qualified On policy before route selection, so an
encoded unreserved character or repeated separator cannot select an incorrect
overlapping redirect. Explicit Off remains unsupported. The original URI still
supplies raw query bytes and original-target proxy forwarding; no second decode
occurs. Initial target/protected-path checks stay in force. See the source
defaults in [Apache MergeSlashes](https://httpd.apache.org/docs/2.4/mod/core.html#mergeslashes)
and [nginx merge_slashes](https://nginx.org/en/docs/http/ngx_http_core_module.html#merge_slashes).
Explicit Apache fallback does not enable native slash merging.

Targets are at most 8192 literal bytes. Per selected site, cap redirects at 128,
total literal target bytes at 65536 and associated source occurrences at 4096.
Cap a compile selection at 2048 redirects, with the existing native document
size and association budgets still enforced. Rendered Location must fit both
request_target_bytes and header_bytes minus 512 bytes of base header headroom;
check lengths before assembling output. Overflow produces empty 500 without a
Location or partial target. Combined literal response-header policy retains its
separate final response-size enforcement. Redirects perform no upstream or
filesystem operation. Normal request/body admission and cancellation still apply.

## Evidence and open work

Reviewed the supplied Apache 2.4.69 mod_alias/core escaping and nginx 1.30.5
rewrite/script behavior for invariants. No upstream implementation, comment,
sample or test was copied or translated. Ordinary isolated non-root fixtures use
the previously reviewed Apache 2.4.68 and nginx 1.30.4 binaries, with Apache's
alias module loaded explicitly; no packages or production services change.

Seven source/candidate pairs cover whole-site/local/inherited Apache redirects,
static coexistence, nginx server and exact/prefix location returns, and content
proxy coexistence over TCP and Unix sockets. There are 115 paired cases plus
14 native guard requests: 244 requests total. Compare status, exact Location and
scoped header values for GET/HEAD/POST, lowercase escaped suffixes, UTF-8,
queries, fragments, slash normalization and exact/overlapping precedence. Check
static/proxy content still works and redirect requests never reach the upstream.
Source bytes/fingerprints remain unchanged.

Native coverage additionally checks HTTP/2, rendering overflow without target
disclosure, protected paths and retention after a rejected reload. Compiler
checks cover the explicit contract, deterministic private output/provenance,
unknown security policy, unsupported phases and the 128/129 redirect boundary.
These fixtures do not qualify actual sites, deployed modules, TLS/renewal paths
or the full application corpus. PHP entry-point conversion, wider routing/
policy, active .htaccess analysis and M0/M6 production gates remain open.
