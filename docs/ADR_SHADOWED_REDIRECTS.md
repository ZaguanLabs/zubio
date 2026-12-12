# Unreachable Apache capture redirects

The per-site contract `redirect_shadow_policy='zubio_shadowed_redirect_v1'`
adds a finite source-order proof to the existing literal early redirect policy.
It requires both `redirect_policy='zubio_redirect_v1'` and
`redirect_phase_policy='zubio_early_redirect_v1'`. Defaults and earlier profiles
are unchanged. This changes the migrator only and adds no runtime regex engine,
target rewriting, dependency, listener or application dispatch.

Only 1–32 ordinary global/vhost `RedirectMatch permanent ^/(.*)$ URL/$1` clauses
(also accepting numeric 301) qualify. The target prefix must be a valid literal
absolute HTTP(S) redirect URL ending in `/`, with no other dollar reference,
query or fragment. There must be exactly one ordinary supported literal root
Redirect. Every capture clause must follow it in Apache's effective redirect
array: virtual-host declarations precede global declarations, then occurrence
order applies within each level, including expanded includes. Physical line or
file order alone does not prove inherited precedence.

The winning literal root handles regular absolute-path requests before these
capture entries are tested. Earlier capture redirects, unknown patterns/statuses
or replacements, nested/directory/location redirects, additional literal routes,
mixed content handlers and unresolved conditional policy remain blocking. The
independent complete early-phase proof still checks inherited declarations and
environment consumers. Native frontend/protected-resource/method checks and the
existing explicit redirect body/query/error differences remain in force.

Shadowed occurrences retain IDs, parents, source ownership and fingerprints.
Only the qualified owner receives inactivity reason
`qualified_apache_root_redirect_shadows_later_capture_redirect`; no native route,
regex, replacement target or generated-field pointer is emitted for them.
Other owners retain their findings. Ordered-name owners must still survive
planning together; this proof never permits dropping a failed namespace owner.

Apache 2.4.62's [mod_alias implementation](https://github.com/apache/httpd/blob/2.4.62/modules/mappers/mod_alias.c)
appends each directive to its server array, prepends virtual-host arrays during
merge, and returns the first matching redirect entry. Compiler regressions cover
all global/vhost ordering combinations, included declaration order, explicit
opt-in, ownership, negative patterns/targets/scopes, unknown policy and the
32/33-entry boundary. Optional real Apache fixtures compare the winning literal
target for multiple methods, paths, UTF-8 escaping and queries. Reversed-order
and inherited controls must select the capture target instead. Source bytes and
fingerprints remain unchanged, and no redirect is followed.

Passing those fixtures qualifies the recorded artifact and cases, not all source
applications or a production release. A partial native export remains distinct
from complete source compatibility and from the requested full-site cutover.
