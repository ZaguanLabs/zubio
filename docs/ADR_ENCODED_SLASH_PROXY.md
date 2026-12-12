# Confined encoded-slash preservation for root HTTP proxies

Native site `preserve_encoded_slashes = true` is opt-in and requires one
unchanged canonical root HTTP proxy to a physical upstream. Mixed routes,
files/PHP, groups, upgrades, changed path prefixes, host-specific routes and
generated agent endpoints cannot use it. Omission retains strict encoded-slash
rejection everywhere, including ordinary static and FastCGI handling.

Accepted `%2F` and `%2f` separators retain their spelling on the upstream wire.
Other canonical encoding and query preservation retain their ordinary behavior.
Both routing and fully decoded resource views still participate in policy
checks. URL-local authorization and protected-resource guards inspect the
decoded view; forwarding does not turn it into a filesystem lookup. Identity
prefix mappings validate their result under the same policy before dispatch.

Decoded leading authority forms, separator-created dot traversal, nested percent
spellings, backslashes, controls and malformed escapes remain rejected. The
nested-percent restriction also applies to requests without an encoded slash
when the option is enabled. These are deliberate stricter bounds than general
Apache NoDecode support. Applications needing those URL spellings require
separate design and qualification; do not weaken the shared decoder.

Apache selections may choose
`encoded_slash_policy = "zubio_encoded_slashes_v1"` for an independently proven
unchanged whole-root HTTP proxy. Only unique ordinary global/vhost NoDecode or
overridden Off declarations qualify, with an effective explicit NoDecode.
Original occurrences actively map to the emitted site flag. On decoding,
missing/disabled, conditional, nested, repeated and changed/mixed mappings remain
blocked. Native and source TLS/security/authorization gates stay independent.
No `nocanon` or unrestricted raw-target bypass is introduced.

Regressions check default rejection, wire preservation, decoded guards, traversal
and nested-escape denial, HTTP/1 and verified HTTP/2, TCP/Unix upstreams, reload
enable/disable and invalid-candidate rollback without upstream contact. A separate
opt-in Apache fixture compares actual NoDecode proxy wire targets. Fixtures use
owned content and inert upstreams; real application URL behavior remains a
deployment requirement.

Primary implementation reference: Apache 2.4.62
[proxy HTTP canonicalization](https://github.com/apache/httpd/blob/2.4.62/modules/proxy/mod_proxy_http.c),
which uses `PROXY_CANONENC_NOENCODEDSLASHENCODING` for NoDecode.
