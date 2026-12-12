# Explicit FilesMatch PHP application conversion

Status: the original filesystem subset passed eleven exact unprivileged fidelity
cases with291 controlled requests. The added controller/environment subset passed
seven cases with99 requests and Apache/PHP comparisons on three installed PHP-FPM
versions;20 historical inventories remained byte-identical. The subsequent HTTP
decoder security update passed844 Rust tests and56 Python tests, Clippy, formatting,
safety and runtime boundaries. Target/release receipts must identify that patched
graph separately. These component checks do not qualify a production application
or an all-site cutover.

Apache-only `sites.php.parameter_policy='zubio_fastcgi_filesmatch_v1'` maps a
complete literal PHP FilesMatch Unix-FPM handler into one native whole-root PHP
handler with static fallback. Its explicit entries identify unchanged source and
target filenames under the same literal document root. Each application accepts
1..4096 canonical ASCII .php URL names, with a separate total budget of16384;
legacy exact-entry conversion retains its existing256-entry combined budget.
The first approved entry supplies the required fixed primary script. There is
no script discovery and no general expression, handler or rewrite engine.

Only ordinary global, vhost and applicable literal Directory FilesMatch sections
with an exact supported PHP suffix pattern and a single SetHandler qualify.
The complete section is checked, including unexpected children. Native dispatch
retains only the effective literal Unix socket; shadowed source handlers retain
active provenance. Directory and URL authorization, no-follow confinement,
transport, MIME, headers, indexes and unrelated source behavior remain separate
gates. Literal main/vhost and nested Directory precedence is checked against
owned Apache fixtures. Conditional module policy needs the existing source-bound
module evidence before this proof runs.

Each entry must agree on effective Authorization forwarding and explicit bounded
response buffering. Recognized complete Authorization captures map to the native
CGI header policy; additional environment readers or edits remain blocked. Host
comes from the validated request authority, while literal UseCanonicalName
controls SERVER_NAME. PHP receives a counted, completely buffered upload and its
response is drained into the existing bounded memory/disk spool. No PHP socket
is acquired for static assets or rejected/unapproved scripts.

PHP directory indexes require explicit approved names. Both the requested URL
and selected script retain access checks. New or uploaded scripts and other
suffixes remain denied until an administrator changes and reloads the allowlist.
This deliberate restriction and the buffering/CGI policies are recorded in the
migration report. PATH_INFO stays disabled in this conversion subset even though
the native runtime can explicitly support it. Aliases, authentication, access-file
snapshots, arbitrary rewrites and additional handlers are not inferred.

PHP-FPM reopens SCRIPT_FILENAME itself. Protect application code and ancestors
against untrusted replacement, separate uploaded data from code, and use isolated
pool identities. These metadata checks are not a descriptor handoff or a PHP
sandbox. The converter does not install or depend on Apache package content.

The separate `sites.url_local_policy='zubio_php_url_local_v1'` contract
allows complete literal Location/Require-local guards only after the full PHP
application proof succeeds. Physical authorization remains active; both the
requested URL and internally selected PHP index/script are checked. This does
not widen the existing static-only or whole-root HTTP proxy URL contracts.

The additional `sites.files.access_policy='zubio_php_root_metadata_v1'`
contract permits exactly one source-bound captured root .htaccess under explicit
AllowOverride All and complete unchanged-root coverage, with no descendant
access files. Only distinct flat `Options -Indexes` and a1..16-entry literal
DirectoryIndex list qualify. PHP index names must already belong to the explicit
application allowlist. Authorization, rewrites, handlers, expressions, other
options, nested files and incomplete inventories remain blocked. Metadata rules
receive separate active access-file provenance. The captured index list replaces
the main-server list; requests never parse live .htaccess files. Application
updates must regenerate and validate native configuration before reload.

Complete application proof now permits composing the separately selected native
VCS-directory guards, disabled-CGI source policy, no-follow directory inheritance,
binary MIME fallback, disabled SSI metadata and disabled listing/UserDir proofs.
Only a metadata planning view loses independently proven PHP handlers and active
CGI captures; those occurrences retain active PHP provenance. Captures never
become static environment inactivity. Literal disjoint directory exclusions and
listing decoration use explicit PHP-application reasons. Specific representation
provenance points into handler.static_fallback. Unknown contexts, active filters,
matching directory globs and enabled UserDir remain blocking. Package retirement
also requires a complete app proof and rejects approved script URLs overlapping
retired URL prefixes; it never brings package assets into the generated config.

Supplied access-file coverage is not proof that Apache consults those files.
An application with effective AllowOverride None keeps them ignored; the active
root metadata contract requires its separate explicit AllowOverride All proof.

Two further explicit application contracts compose with the handler proof:

- `sites.php.rewrite_policy='zubio_php_root_front_controller_v1'` accepts one
  complete ordered program in the literal document-root Directory: RewriteEngine
  On, finite denial rules, REQUEST_FILENAME !-f and !-d, and a fixed approved
  primary .php filename with QSA,L. Denials compile to bounded native segment,
  exact-filename or hidden-segment checks before body admission. Only literal
  ASCII alternatives, noncapturing groups and escaped dots qualify; there is no
  request-time regex interpreter. Bare alternatives whose anchors do not cover
  the whole expression, substitutions, extra conditions/flags and inherited or
  competing rewrites remain blocked. The fixed target has no query replacement;
  the existing request query reaches PHP unchanged. Future/unapproved executable
  names remain denied even with front-controller fallback enabled.
- `sites.php.environment_policy='zubio_php_literal_environment_v1'` maps complete
  literal SetEnv declarations at global, vhost and applicable ancestor Directory
  scopes to the bounded native FastCGI application environment. More-specific
  declarations override inherited values. No source interpolation is evaluated;
  CGI identity, PHP interpreter and loader/shell controls stay reserved. Other
  environment mutations/readers retain their independent conversion gates.

The rewrite proof evaluates the existing finite Options model and requires
effective FollowSymLinks or SymLinksIfOwnerMatch, matching
[Apache's per-directory rewrite prerequisite](https://httpd.apache.org/docs/2.4/mod/mod_rewrite.html).
Zubio still resolves files without following symlinks. Package retirement may
compose only after the complete application proof removes the exact recognized
rewrite occurrences from phase competition; other redirects, proxy maps and
rewrite behavior remain blocked. These contracts do not qualify live application
behavior or authorize a public cutover by themselves.
