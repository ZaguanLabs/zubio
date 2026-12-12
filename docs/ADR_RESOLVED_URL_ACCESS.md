# Resolved resource authorization and private response caching

R01 is a high-impact authorization issue found in the working branch while
preparing PHP conversion. A configured URL-local guard could deny direct access
to index.html/index.php or a Markdown sibling, while a directory URL or controller
fallback selected the same resource through the same handler without rechecking
that guard. Existing route ownership checks did not cover the separate URL access
policy. Controlled regressions reproduced two static/Markdown disclosures and
unauthorized FastCGI dispatch before the correction. Production still runs Apache.

Static and approved-script selection now carry the original resolved client IP
and actual peer/local socket addresses. Each internally selected public resource
URL is canonicalized, checked against the same URL rules and required to remain
owned by the original route. Mounted roots use their public URL prefix, not their
physical filesystem path. The first existing directory index is never skipped
because access failed. A guarded Markdown sibling cannot supply bytes; an allowed
public HTML fallback remains possible. PHP indexes and missing-path controller
fallbacks also authorize the configured script URL before 100 Continue, upload
buffering or upstream acquisition. Existing protocol/transport/access checks,
root confinement and symlink rejection remain mandatory.

Access-controlled responses are also private to their admitted client. Site or
route IP restrictions, Basic authentication and matching URL guards require
Cache-Control: no-store after configured response-header edits. A frontend-local
Cell carries this property through resource resolution; it is not moved into
blocking storage jobs. Guarded representation candidates conservatively mark
negotiation private, including a denied Markdown candidate with a public HTML
fallback, so shared caches cannot mix representations selected by client identity.
Known targeted cache directives (CDN-Cache-Control, Cloudflare-CDN-Cache-Control,
Surrogate-Control, X-Accel-Expires) and Expires are removed. The same helper
hardens existing no-store local errors, agent responses and tarpits. Unrestricted
public assets retain their configured cache directives.

No configuration syntax or dependency is added by this correction. Its local
regressions cover H1/H2 indexes and siblings, trusted remote/local identities,
ordinary and approved PHP modes, unfinished uploads, no-continue/no-FPM rejection,
independent healthy streams, targeted cache overrides and public-cache retention.
The initial authorization correction passed six exact unprivileged fidelity cases,
including sixteen Apache/native directory-index requests; the subsequent cache
hardening passed eight exact fidelity cases. The full workspace passed 821 Rust
tests and 54 Python tests, plus Clippy, formatting, safety and runtime boundaries. These component checks do not
establish an optimized release or authorize partial public cutover.
