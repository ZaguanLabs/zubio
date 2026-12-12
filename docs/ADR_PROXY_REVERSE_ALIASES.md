# Response-only Apache reverse aliases

One fixed root Apache HTTP proxy can opt into both
`proxy_policy = "zubio_proxy_paths_v1"` and
`proxy_reverse_policy = "zubio_proxy_reverse_aliases_v1"`. The additional
contract permits literal `ProxyPassReverse` response URL prefixes that differ
from the request's backend URL. The public prefix must still match the qualified
root request mapping. An ordinary paired table retains the existing path policy;
an unused alias contract is rejected.

Apache applies its ordered reverse table to response metadata, independently of
the address contacted for a request. A service may, for example, connect to a
loopback backend while that application emits an older or canonical origin in
Location. Treating that response prefix as another required connection target
would confuse metadata with network authorization.

```apache
ProxyPass / http://127.0.0.1:3000/
ProxyPassReverse / http://127.0.0.1:3000/
ProxyPassReverse / https://application-origin.invalid/private/
```

The importer emits one upstream, pointing only at `127.0.0.1:3000`, and two
ordered native reverse entries. Aliases never create endpoints, resolve DNS,
connect to an address, perform TLS, authorize a remote connection or change the
request target. DNS and non-loopback addresses can therefore appear as response
references while request destinations retain all existing transport checks.
HTTPS/WSS response references do not activate upstream TLS; HTTPS/WSS request
targets still require an independently supported and verified transport.

Aliases require absolute literal HTTP/HTTPS/WS/WSS URLs, valid authorities,
canonical ASCII prefix paths, no userinfo/query/fragment and at most 8 KiB each.
The complete expanded table, including paired rows, is capped at 32 entries.
Original source order and duplicates are retained. Every contributing source
reverse rule remains bound to the native proxy handler containing the table.

The runtime rewrites only Location, Content-Location, URI and Destination, using the first
matching entry. Other headers, cookies, Link values and response bodies are not
rewritten. Native mapping uses a parsed, case-insensitive scheme/authority and a
case-sensitive path, with literal explicit/default port spelling. Queries,
fragments and repeated values are preserved, and all output retains existing
response-header bounds. The replacement uses configured public-origin metadata,
never an unvalidated Host or an origin supplied by the backend. Apache's raw
prefix matching, path case handling and origin construction can differ; qualify
those differences against the actual application response corpus.

Destination now follows the same policy as the other three fields, including on
existing explicit native reverse tables. Configurations without a reverse table
are unaffected. Qualify any application that depended on an unmapped Destination
response field before upgrading an older artifact.

The first subset excludes multiple/non-root/balanced/WS/upgrade mappings and
mixed static/PHP/early-redirect phases. Inherited, URL/filesystem/conditional,
interpolated or malformed reverse declarations remain blocked. Missing or
unknown contracts cannot silently accept an unpaired response URL. nginx and
Apache fallback cannot select this native contract. All other source policy,
filesystem, authorization, TLS and resource gates remain independent.

Regression coverage checks explicit/unused/missing contracts, source order and
duplicates, the 32-entry ceiling, metadata-only DNS/IP/TLS references, exact
provenance and preserved request transport gates. A bounded owned backend tests
all four response fields over HTTP and verified HTTPS with GET/HEAD, repeated
values, overlapping aliases, unmatched authorities/ports/paths, relative values
and the documented path-case difference. Link, cookie, metadata and body values
stay unchanged. Native TCP/Unix tests also cover Destination on HTTP/1 and TLS
HTTP/2, including header limits. The opt-in real Apache comparison checks
synthetic fixtures; it does not qualify production application responses.

Primary reference: Apache 2.4.62
[ap_proxy_location_reverse_map](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/proxy_util.c).
