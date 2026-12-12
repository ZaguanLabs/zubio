# Per-site modern TLS crypto and explicit Apache modernization

Native `[sites.tls.crypto]` supports `versions = "tls12_tls13"` (default),
`"tls12"` or `"tls13"`, `prefer_server_ciphers = false` (default), and an optional
ordered `cipher_suites` array. Omission retains the previous provider defaults.
Explicit arrays contain at most nine unique supported AEAD suites, cover every
enabled version, and contain no suites belonging to disabled versions. Empty
arrays select the fixed provider defaults. Unknown algorithms and fields fail.

Supported suite names are `tls13_aes256_gcm_sha384`, `tls13_aes128_gcm_sha256`,
`tls13_chacha20_poly1305_sha256`, and the six combinations of `ecdhe_ecdsa_` or
`ecdhe_rsa_` with `aes256_gcm_sha384`, `aes128_gcm_sha256` or
`chacha20_poly1305_sha256`. These are rustls/ring primitives, not local crypto.
TLS 1.0/1.1, CBC, static RSA and finite-field DHE remain unavailable.

The listener selects the site's complete crypto and HTTP protocol policy from
SNI before negotiation. Distinct version, cipher order or preference policies
receive separate server configurations and session namespaces. All namespaces
still share global session count/byte limits. Reload generations invalidate old
resumption; failed candidates preserve the previous serving generation. Missing
or unknown SNI, cross-owner HTTP authorities, early data and stateless tickets
retain the existing strict policy.

Apache native selections may explicitly choose
`tls_security_policy = "zubio_modern_tls_v1"`. This is a modernization contract,
not an assertion that all OpenSSL algorithms or system policy are reproduced.
It requires complete ordinary global/vhost SSLProtocol, SSLCipherSuite and
SSLHonorCipherOrder declarations, with one occurrence per directive at each
level. Vhost declarations replace global declarations. All original occurrences
remain actively mapped to real native crypto fields, including overridden ones.
Missing settings do not infer OpenSSL or first-vhost defaults.

The protocol parser accepts a bounded finite spelling subset starting with
`all`, `-all`, `TLSv1.2` or `TLSv1.3`, followed only by recognized explicit modern
additions/removals or legacy removals. Its modern intersection must be nonempty.
The cipher parser accepts up to 64 finite literal names (optionally preceded by
the `SSL` selector), not an OpenSSL expression language. It preserves the order
of the six native TLS 1.2 suites, discards only the enumerated legacy names under
this explicit contract, and rejects unknown aliases/operators, repeated names,
empty modern intersections and explicit TLS 1.3 overrides. TLS 1.3 uses native
AES-256, AES-128, ChaCha20 order; source default preference may differ.
Server/client preference is retained through rustls's `ignore_client_order`.

The exact observed misspelling `DHE-RSA-AES128-GCM-SHA384` is also discarded under
the explicit modernization contract. Fidelity's OpenSSL selects the same list
with and without that token, and rejects the token alone. It never becomes a
native alias; a modern intersection is still mandatory and other unknown names
remain blocking. This follows
[OpenSSL's handling of unrecognized cipher-list items](https://docs.openssl.org/3.0/man3/SSL_CTX_set_cipher_list/).

Unknown/nested/conditional declarations, client authentication, crypto-device,
system/FIPS, curve/signature settings, certificates and application behavior keep
their independent gates. No subprocess or OpenSSL configuration is executed by
the converter. Plaintext, nginx and Apache fallback cannot use this contract.
Omitting it preserves prior reports and source-policy findings.

Qualification covers SNI-specific TLS versions, explicit cipher negotiation,
client/server ordering, verified TLS 1.2/1.3, HTTP ALPN, reload and old-session
offers after version changes. An optional Apache comparison uses owned keys and
inert upstreams. Target clients, certificate algorithms, operating-system crypto
requirements and application capacity still need deployment qualification.

Primary references: [Apache mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html),
[Apache 2.4.62 protocol parsing](https://github.com/apache/httpd/blob/2.4.62/modules/ssl/ssl_engine_config.c),
and the pinned rustls 0.23.46 `ServerConfig` and ring provider source.
