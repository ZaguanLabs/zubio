# Literal root redirects and inherited Apache policy

The per-site migration contract
`redirect_phase_policy = 'zubio_early_redirect_v1'`, together with the existing
`redirect_policy = 'zubio_redirect_v1'`, qualifies one ordinary literal Apache
root Redirect. It changes the converter only. Native frontend admission,
protected paths, credential/framing checks and redirect rendering stay intact.

Apache mod_alias returns a matching root redirect from translate_name. Its
request engine exits before map_to_storage, header_parser, authorization,
type_checker and normal filter insertion. The first Location walk has already
occurred, so only complete routing-neutral literal Require-local sections may
be projected out; handlers, expressions, headers and unknown children remain
blocking. A partial, competing, regex, rewritten or mixed proxy/file/PHP
deployment cannot use this proof. Listener/name/cohort and other source-policy
checks still apply.

The separate explicit `zubio_shadowed_redirect_v1` contract can additionally
prove a finite later capture-redirect subset unreachable under source merge/order
rules. See [ADR_SHADOWED_REDIRECTS.md](ADR_SHADOWED_REDIRECTS.md); ordinary early
redirect opt-in alone continues to reject those regex clauses.

Custom ErrorDocument rules are independently gated because they may still affect
frontend errors. The explicit replacement in
[ADR_REDIRECT_NATIVE_ERRORS.md](ADR_REDIRECT_NATIVE_ERRORS.md) adopts native
bounded errors and records active mapping, rather than declaring them inactive.

The finite later-phase recognizers reuse the already reviewed filesystem,
DirectoryMatch/autoindex, literal alias/index, CGI/UserDir, MIME magic, PHP
FilesMatch and complete physical Directory method subsets. One ordinary
`AddOutputFilter INCLUDES .shtml` may be inactive because MIME never inserts that
filter on the redirect response. Nothing enables SSI, CGI, PHP or file access.
Unknown directives retain individual findings; recognition never waives a whole
section's unknown children. The compiler opens no dormant handler/CGI/magic
resource. MIME assets already captured by inspection remain in source identity.

SetEnvIfNoCase Authorization captures are different: post_read_request may run
before translation. The existing finite capture recognizer and complete
no-consumer proof must qualify their omission. Environment-reading headers,
unknown capture edits, expressions or other consumers keep them blocking.
Their reason is
`qualified_apache_translate_redirect_has_no_authorization_environment_consumer`;
the later-phase reason is
`qualified_apache_translate_redirect_skips_later_phases`.
Both are scoped inactivity, with original IDs/parents and fingerprints retained.
A global filter may simultaneously be inactive for a redirect owner and actively
mapped to native ETag omission for a proxy owner. Neither fact qualifies another
owner or permits dropping a failed member of an ordered-name cohort.

Primary implementation references for the reviewed Apache 2.4.62 target:

- [mod_alias translate hook and redirect return](https://github.com/apache/httpd/blob/2.4.62/modules/mappers/mod_alias.c)
- [request processing hook order](https://github.com/apache/httpd/blob/2.4.62/server/request.c)
- [setenvif post-read and header-parser hooks](https://github.com/apache/httpd/blob/2.4.62/modules/metadata/mod_setenvif.c)

Compiler regressions cover explicit opt-in, source/site ownership, independent
capture provenance, mixed active/inactive filter facts, unknown policy and
competing routes. The optional real Apache fixture compares global/vhost
declarations, methods, canonical escaped paths, queries, Location and retained
literal headers, with no dormant FPM contact. Ordinary-source controls exercise
URL-local and method denial, .htaccess headers, SSI execution and magic typing;
a redirect header consumer demonstrates why early captures need their own
proof. Native protected-path and duplicate-credential denials stay explicit.
Source redirect HTML and native empty bodies are an existing accepted redirect
policy difference, not a new claim of byte-identical responses. Run and record
these fixtures for the actual artifact; ignored external tests are not passes.
