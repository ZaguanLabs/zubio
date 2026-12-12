# Early HTTPS rewrite phase qualification

Apache-only site `redirect_phase_policy='zubio_early_https_redirect_v1'`
requires the existing `redirect_policy='zubio_redirect_v1'` and
`redirect_rewrite_policy='zubio_https_redirect_v1'` contracts. It qualifies one
complete existing three-directive, whole-root HTTPS redirect template on an
HTTP origin. It adds no expression evaluator or native handler.

The existing rewrite compiler must establish the complete condition/template,
ordinary vhost scope, order, effective SSL/canonical-name policy and full site
name coverage. Inherited, partial, competing, unknown and additional rewrites
remain blocking. Explicit file/PHP deployments and proxy mappings cannot share
this contract. Literal redirect-shadow conversion is separate and excluded.

This proof permits only the same finite known later-phase declarations as the
literal early redirect contract: filesystem walking, MIME/magic/disabled SSI,
CGI/PHP file handlers, autoindex and complete literal Require-local sections.
Unknown declarations remain in the planning view. Authorization captures need
the existing independent no-consumer proof; an earlier environment reader
continues to block conversion. Source IDs, scope ownership and active rewrite
provenance remain intact; no dead file, FPM socket or CGI program is opened.

Custom ErrorDocument 403/404 replacement still requires the separately explicit
`zubio_redirect_errors_v1` contract. Native protected-path checks, malformed-input
rejection, credential uniqueness, method policy and bounded empty redirect/error
responses remain the accepted frontend differences. No general rewrite or
custom-error interpreter is added.

The source-phase premise comes from Apache 2.4.62:
[mod_rewrite](https://github.com/apache/httpd/blob/2.4.62/modules/mappers/mod_rewrite.c)
registers its server URI rewrite at translate_name and returns the redirect
status there. [request.c](https://github.com/apache/httpd/blob/2.4.62/server/request.c)
returns that status before map_to_storage and the later authorization, MIME and
handler phases. The existing bounded template compiler establishes applicability;
the mere presence of a RewriteRule does not prove an early response.

Regression fixtures cover all three accepted templates, global/vhost late
declarations, unchanged active rewrite provenance, per-owner inactivity, source
identity, dormant FPM sockets, ordinary nonredirect controls, error replacement,
unknown hooks and earlier environment consumers. Real Apache comparisons require
reviewed modules and private unprivileged networking.

The SERVER_NAME/REQUEST_URI template's NE flag exposes Apache's decoded space
literally in Location. Its regression fixture asserts that exact source value
and the native percent-encoded value separately, as required by the existing
HTTPS rewrite encoding contract. Ordinary paths, the HTTPS-off template and
raw THE_REQUEST capture still compare exact Location fields. Redirect HTML is
not compared, because native redirects are bounded empty responses.

## Fixed redirects over TLS and replaced logging flags

The explicit per-site `zubio_early_https_redirect_v2` contract retains the full
v1 rewrite and namespace proof. It additionally permits the unconditional
`THE_REQUEST` path-capture form on a source TLS listener. Conditional HTTPS-off
rewrites on TLS, partial paths, host-dependent templates, inherited/competing
rewrites, file/PHP deployments and unknown hooks remain blocked. Frontend TLS
assets, crypto policy and protocol negotiation require their independent proofs.

V2 can project at most 32 ordinary global/vhost `SetEnvIf Request_URI` writers
whose pattern is a bounded `^/` literal prefix (ASCII letters/digits, slash,
underscore or hyphen) and whose sole target is a bounded bare ASCII environment
identifier. It never evaluates a regex or emits an environment engine. Every
other captured operand is conservatively checked for the flag name, ignoring
ASCII case; a possible reader blocks the proof. Assignments, backreferences,
other attributes, regex operators and narrower/conditional scopes remain gated.

Only explicit global `logging_policy='zubio_journal_v1'` allows a reader in an
independently qualified log declaration to be excluded from this scan. That
existing contract deliberately replaces file formats and environment conditions
with bounded metadata-only JSON access logging. Unknown logging formats,
expressions, executable loggers and application/auth/header/rewrite readers
remain blocked. Flag provenance receives its own scoped inactivity reason;
Authorization captures still require the separate no-consumer proof.

The original v1 contracts and report bytes remain unchanged. Regression coverage
includes positive and negative flag readers, the writer-count bound, method/path
comparisons against Apache, and TLS 1.2/1.3 fixed redirects that never open a
FastCGI socket.
