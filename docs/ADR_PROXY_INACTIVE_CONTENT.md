# Directory matching and index decoration on a root HTTP proxy

## Decision

The operator compiler records a narrow set of directory-match and autoindex
declarations as inactive for one independently qualified unchanged fixed root
HTTP proxy. It reuses the alias/index coverage proof: qualified listener/name/
endpoint/Host/reuse policy, no file/PHP deployment, exclusions, additional routes,
URI replacement, balancing, upgrades or rewrite conditions/rules. There is no new
runtime handler, schema field, regular-expression engine or deployment opt-in.

Each original occurrence remains in the source and per-site provenance, with
`qualified_apache_root_proxy_bypasses_directory_match_and_autoindex`. It emits no
native setting. Other selected/unselected sites retain their independent source
policy. Unknown children remain in the planning view even when their recognized
parent is inactive. This result does not attest complete live-site behavior.

## Exact syntax boundary

Only direct server/vhost declarations qualify, including contexts made
transparent by independently captured module evidence:

| Declaration | Accepted inactive forms |
|---|---|
| DirectoryMatch | Exactly one of `.*`, `^/.*$`, `/\.(git\|svn\|hg)(/\|$)`; no general regex parsing or evaluation. |
| Direct Require child of that DirectoryMatch | Exactly `all denied` or `all granted`. |
| IndexOptions | `None` alone, or up to32 FancyIndexing/HTMLTable/VersionSort flags, all absolute or consistently prefixed with +/-. |
| AddIcon, AddIconByEncoding, AddIconByType | One bounded literal root-path icon and1..32 bounded filename/encoding/type patterns. AddIcon additionally accepts Apache's DIRECTORY/BLANKICON markers. |
| DefaultIcon | One literal root-path icon. |
| HeaderName, ReadmeName | One plain filename,1..255 ASCII bytes; no initial dot, path, query or expression. |
| IndexIgnore |1..32 bounded filename-glob patterns, including one literal comma with nonempty pattern parts for forms such as `*,v`. |

Icon paths are at most1024 bytes and use the existing strict plain URL-prefix
validator. Optional `(ALT,/path)` icon forms allow at most32 ASCII letters/digits/
underscore/hyphen in ALT. Pattern tokens are at most255 bytes with a bounded
literal alphabet; type patterns have one slash. Unknown flags, remote icon URLs,
unrecognized regexes/globs, nested/URL contexts, variables and expressions remain
blocked. These are syntax gates for inactive metadata, not implementations of
Apache regexes, matching, index generation or fetching icon/header/readme files.

## Phase and security evidence

An owned 192-request fidelity observation compares full and partial HTTP proxy
coverage, directory-match all-denial enabled/disabled and index decoration
enabled/disabled across TCP/Unix upstreams. Local files and header/readme
sentinels prove that partial-proxy controls still enforce directory denial and
produce decorated directory listings. Full-root proxy responses contain backend
bytes without those sentinels. A separate Location denial remains effective on
proxied requests and causes no backend contact.

The observation runs as UID969/GID968, without capabilities, in a private network.
It uses disposable Apache/backend processes and checks public service states and
binary identities unchanged. It reads no production application resources.

Compiler regressions preserve source bytes/fingerprint and ownership for shared
global occurrences and unselected file sites. They retain findings for unknown
children, nonmatching contexts/patterns, URL/proxy authorization, filters, MIME,
rewrites, source budgets and unqualified proxy phases. Static/PHP serving never
inherits this proxy-only inactivity result.

The new native/Apache comparison exercises all three recognized patterns, TCP/
Unix upstreams, GET/HEAD, ordinary and missing paths, directory/index-sort URLs,
and unchanged upstream authority/body. Native protected-resource admission still
rejects `/.git/config` before upstream contact, even though the source's matched
proxy bypasses DirectoryMatch; that stricter native behavior is already selected
by the explicit frontend contract. This work does not enable hidden-file serving,
autoindex, CGI/PHP, weaker confinement or a URL authorization bypass. Existing
root-proxy directory/MIME/URL-access comparisons are rerun separately.

Source [request processing](https://github.com/apache/httpd/blob/2.4.x/server/request.c),
[proxy storage handling](https://github.com/apache/httpd/blob/2.4.x/modules/proxy/mod_proxy.c)
and [autoindex handler admission](https://github.com/apache/httpd/blob/2.4.x/modules/generators/mod_autoindex.c)
explain the distinctions tested here. Actual target observations, not an upstream
branch alone, establish installed-build behavior. URL authorization, response
filters/MIME magic, handlers, unresolved conditions and frontend TLS policy keep
their independent qualification gates.
