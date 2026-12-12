# Derived proxy identity templates

Apache-only `request_header_policy='zubio_proxy_derived_identity_v1'` recognizes
only these complete ordinary global/vhost setters:

```apache
RequestHeader set X-Forwarded-For expr=%{REMOTE_ADDR}
RequestHeader set X-Forwarded-Host %{HTTP_HOST}s
RequestHeader set X-Forwarded-Proto https
```

It requires one unchanged root HTTP proxy on an HTTPS public origin, effective
SSLEngine On, ProxyPreserveHost On and explicit ProxyAddHeaders Off. A literal
optional X-Forwarded-Port must match the public origin. Existing inheritance and
occurrence order apply to literal fields. At most 128 setters qualify.

The existing native boundary already reconstructs the effective client IP after
trusted-proxy admission, preserves validated request authority under the approved
Host policy and derives the public transport. The compiler binds these exact
source templates to that behavior. It emits no executable expression, general
interpolation engine or arbitrary header operation. Trust/URL access, body,
representation, TLS and upstream transport policies remain independent.

Original source variable rows remain unresolved without this complete opt-in.
Qualified rows map actively to the emitted handler, retaining IDs, parents and
source identity. Recognizing an identity template alone does not discard an
Authorization capture: the full identity policy and root-proxy shape must pass
before these two known nonconsuming setters can join the existing independent
no-environment-consumer proof. Other readers still block it.

Native identity aliases and hop nominations are stripped before reconstruction;
native Forwarded is synthesized even when Apache's ProxyAddHeaders is Off.
Underscore aliases, client lists and source suppression effects are not preserved.
The conversion report records this normalization, and real applications must
qualify their proxy-trust configuration.

Different variables, arbitrary expressions, early/conditional/URL/file edits,
Host overrides, absent/On automatic proxy headers, nonpreserving Host, plaintext
origins, changed paths, balancing, upgrades and mixed handlers stay blocked.
The older literal identity and fixed-Host contracts keep their previous behavior.

Primary source premises: Apache 2.4.62
[util_expr_eval.c](https://github.com/apache/httpd/blob/2.4.62/server/util_expr_eval.c)
binds REMOTE_ADDR to the effective request client address, and
[ssl_engine_vars.c](https://github.com/apache/httpd/blob/2.4.62/modules/ssl/ssl_engine_vars.c)
binds HTTP_HOST to the request Host field. These facts justify the finite compiler
templates; they do not authorize evaluating other source expressions.
