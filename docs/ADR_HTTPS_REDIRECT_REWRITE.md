# Bounded root redirect rewrites

A selected Apache native site requires both
`redirect_policy = "zubio_redirect_v1"` and
`redirect_rewrite_policy = "zubio_https_redirect_v1"`.
Each accepted template contains exactly one site-local engine declaration, one
condition and one rule. The first template is:

```apache
RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule (.*) https://%{SERVER_NAME}$1 [R,L]
```

The condition must precede the rule; `[L,R]` is also accepted. Two further exact
templates are supported:

```apache
RewriteEngine On
RewriteCond %{THE_REQUEST} "\s(/[^\s?]*)"
RewriteRule ^ https://destination.example%1 [R=301,L,NE]
```

The target is a literal HTTPS origin, with no path, userinfo, query or fragment;
an explicit valid port is allowed. Status 308 is also accepted. This template
replaces an entire HTTP or TLS site and uses a configured target authority,
including when it differs from the source site's names.

```apache
RewriteEngine On
RewriteCond %{SERVER_NAME} =source.example
RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]
```

This plaintext-only template emits 301. With canonical-name On, equality must
match the source primary name. With Off/default, every selected site name must
equal the condition; uncovered aliases or wildcards block conversion. A condition
that matches only part of a site's namespace cannot become a whole-site redirect.

No regex engine or expression interpreter runs in Zubio. Inherited/extra/partial
rewrites, maps, other flags, HTTP_HOST substitution, reverse-DNS canonical names
and mixed ProxyPass/ProxyPassReverse/literal redirect phases remain blocked.
Conditions cannot be mixed between templates. Active TLS sites cannot use either
of the plaintext-only templates, including the HTTPS-off template whose condition
would be false there. Host-conditional redirect/fallback rules and redirect-plus-
application sites require separate support; they are never collapsed into these
templates.

The HTTPS-off root redirect uses status 302. All templates append the canonical path and
preserves the accepted original query. Native encoding and namespace/framing
guards replace ambiguous source escaping; source generated HTML is replaced by
the bounded empty response chosen by the existing redirect contract. Compare
reserved/encoded characters and application behavior rather than claiming byte
equivalence for arbitrary malformed requests.

Absent/Off UseCanonicalName selects `authority_policy='validated_name'`; On uses
the configured source primary name. The dynamic policy uses only the already
matched Host/H2 DNS name, retains the configured target scheme/port, and ignores
client Host ports and forwarding headers. The target base requires an explicit
literal site owner. Native Host/SNI isolation, aliases/wildcards and header/target
ceilings remain mandatory. Overflow emits 500 without a partial Location field.

The early redirect can prove narrowly known filesystem/MIME/index settings
inactive. Its canonical-name setting remains active with handler provenance;
removing it would incorrectly change fixed redirects into name-preserving ones.
Explicit files/PHP deployments and unknown policy retain their own gates.

Tests cover both canonical modes/default, equality coverage, literal destinations,
301/302/308, active provenance, global MIME capture, missing contracts, unsupported
variants, unsafe targets, condition pairing, phase overlap, TLS capture conversion
and rejection of the plaintext-only templates on TLS sites.
Runtime regressions cover Host/H2 selection, alias/wildcard names, spoofed
forwarding, configured port retention, percent/query handling, reload and bounds.

Source semantics: [mod_rewrite](https://httpd.apache.org/docs/2.4/mod/mod_rewrite.html)
and [UseCanonicalName](https://httpd.apache.org/docs/2.4/mod/core.html#usecanonicalname).
