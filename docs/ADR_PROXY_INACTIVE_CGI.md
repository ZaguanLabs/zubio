# CGI declarations on a qualified root HTTP proxy

## Decision

The operator may record a narrow set of literal CGI and local-directory access
declarations as inactive under the existing unchanged fixed root HTTP proxy
proof. Required listener/name/endpoint/Host/reuse checks, and the exclusions for
file/PHP deployments, additional/excluded/replaced/balanced/upgrade/WS mappings
and rewrite rules/conditions, remain unchanged. No new deployment opt-in, runtime
schema, CGI executor, directory lookup or request-time work is introduced.

| Source declaration | Accepted inactive form |
|---|---|
| ScriptAlias directly under server/vhost | Exactly a strict plain URL prefix and a bounded literal absolute filesystem target. No regex, expression, additional option or target lookup. |
| AddHandler under server/vhost or literal Directory | Exactly `cgi-script` and1..32 plain extensions, at most32 bytes after removing one optional leading dot. |
| Require directly under a recognized literal Directory | Exactly `local`. URL/proxy access rules are not included. |
| UserDir directly under server/vhost | Exactly `disabled`, without exceptions or user lists. No user-directory mapping is enabled. |

Every original occurrence retains source ID, fingerprint, scope and include
provenance, with reason
`qualified_apache_root_proxy_bypasses_cgi_and_local_directory_access`. It emits
no native setting. The same global declarations still matter to file or
unselected sites. Unknown descendants/contexts remain individually blocking;
recognizing a directory never drops a subtree. Existing native protected-resource
admission remains in force.

## Independent behavior evidence

An owned fidelity observation makes48 GET/HEAD requests across full/partial proxy
coverage and global/directory-scoped CGI extension mapping. Source scripts write
only to a private fixture counter. Partial controls execute both the extension
handler and ScriptAlias programs (eight executions); full-root proxy requests
produce backend responses with zero CGI executions. A Location denial remains
403 without backend contact or script execution. UserDir is explicitly disabled,
so probes perform no home-directory lookup.

Source/native comparison fixtures use TCP/Unix backends, both handler scopes,
ordinary and missing script URLs, and `~` paths. They assert complete backend
body/authority, no local file/script sentinels and unchanged execution counters,
source bytes and fingerprints. The source cgid helper is isolated in the
fixture's private process group and stopped with its leader. These experiments
run as the service identity with no capabilities in a private network and check
public Apache/Zubio state and installed binary identities unchanged.

Fixture-only direct execution first verifies both counter scripts, including
proper shell quoting of a counter filename containing quotes, dollars and
backticks. Subsequent HTTP requests leave that starting count unchanged. This
positive control is separate from application/daemon dispatch.

Compiler regressions preserve shared-rule ownership and unselected-file policy,
emit exactly one HTTP proxy, and keep unknown handlers, regex/unsafe aliases,
malformed/oversized extensions, URL/proxy access, narrower/conditional contexts,
enabled UserDir, mixed phases and active filters/MIME blocked. This is not native
CGI support, filesystem authorization conversion, or an attestation that an
incompletely understood live configuration executes only a proxy route.

## Filters and MIME remain independent

A separate owned40-request observation confirms that AddOutputFilter INCLUDES
can transform proxied HTML when server includes are enabled. The compiler keeps
that gate; a CGI handler exemption cannot be extended to response filters.
MIMEMagicFile also stays blocked: the experiment did not establish a working
static magic-type positive control. Unchanged sampled proxy headers alone do not
prove that source policy is irrelevant. The source evidence and its limitation
are retained for later investigation.

Primary references: Apache's
[proxy-first translation](https://github.com/apache/httpd/blob/2.4.x/modules/proxy/mod_proxy.c),
[alias handling](https://github.com/apache/httpd/blob/2.4.x/modules/mappers/mod_alias.c),
[extension handler proxy guard](https://github.com/apache/httpd/blob/2.4.x/modules/http/mod_mime.c),
[user-directory handling](https://github.com/apache/httpd/blob/2.4.x/modules/mappers/mod_userdir.c)
and [includes filter](https://github.com/apache/httpd/blob/2.4.x/modules/filters/mod_include.c).
Installed-build observations establish the behavior tested here; an upstream
branch alone cannot attest another target or vendor backport. Application,
resource, complete-source and release qualification remain separate gates.
