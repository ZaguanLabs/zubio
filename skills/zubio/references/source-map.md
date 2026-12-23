# Authoritative source map

This skill carries ordinary operating knowledge and configuration templates.
The following are **repository-relative paths**, not files assumed to exist
inside an installed copy of the skill. If a task exceeds the bundled knowledge,
use the source/docs matching the actual artifact. Do not guess unsupported APIs
when the matching material is unavailable.

## Commands, configuration and deployment

| Need | Matching repository source/documents |
| --- | --- |
| Runtime command grammar | `src/main.rs`, `src/cli.rs`, `docs/DAEMON_CLI.md` |
| Operator CLI and exit behavior | `crates/zubioctl/src/`, `crates/zubio-migrate/src/`, `crates/zubio-verify/src/` |
| Native schema/defaults/strict validation | `src/config.rs`, `src/config/syntax.rs`, `src/config/parser.rs`, `docs/CONFIGURATION.md`, `config/zubio*.example.conf` |
| Apache-compatible file logs and rotation | `src/server/file_log.rs`, `src/source.rs`, `tests/file_logging.rs`, `deploy/systemd/file-logs.conf.example`, `deploy/logrotate.d/zubio.example`, `deploy/rsyslog.d/zubio-journal-filter.conf.example`, `docs/CONFIGURATION.md`, `docs/OPERATIONS.md` |
| Native URL-local authorization | `src/config/url_access.rs`, `src/routing/local_access.rs`, `docs/ADR_URL_LOCAL_ACCESS.md` |
| Bounded FastCGI application variables | `src/config/fastcgi_environment.rs`, `src/server/fpm/params.rs`, `tests/fpm_response/environment.rs` |
| Root-proxy URL-local conversion | `crates/zubio-migrate/src/migration/proxy/url_local.rs`, `docs/ADR_URL_LOCAL_CONVERSION.md` |
| Authorization admission and unused capture conversion | `src/server/mod.rs`, `crates/zubio-migrate/src/migration/proxy/authorization_environment.rs`, `docs/ADR_PROXY_AUTHORIZATION_ENVIRONMENT.md` |
| Root-proxy physical Directory method applicability | `crates/zubio-migrate/src/migration/proxy/inactive_method_directories.rs`, `docs/ADR_PROXY_METHOD_DIRECTORIES.md` |
| CLI separation and production graph | `docs/BINARY_LAYOUT.md`, workspace manifests, `scripts/check_runtime_boundary.py` |
| Unit, access, TLS and local diagnostics | `deploy/systemd/zubio.service`, `docs/OPERATIONS.md`, `crates/zubioctl/src/doctor.rs` |
| Recovery and cutover inverse | `docs/ROLLBACK.md`; actual target's current deployment receipt |
| Migration source namespace | `docs/MIGRATION.md`, `crates/zubio-migrate/src/discovery/` |
| Deployment contract and qualified subsets | `docs/CONVERSION.md`, `config/migration.example.toml`, `crates/zubio-migrate/src/migration/` |
| Static/redirect/PHP conversion decisions | `docs/ADR_STATIC_CONVERSION.md`, `docs/ADR_REDIRECT_CONVERSION.md`, `docs/ADR_PHP_CONVERSION.md` |
| Static Basic/file authentication conversion | `docs/ADR_BASIC_AUTH_CONVERSION.md`, `src/auth.rs` |
| Literal proxy paths/reverse references | `docs/ADR_PROXY_PATH_CONVERSION.md`, `src/server/proxy/path.rs`, `crates/zubio-migrate/src/migration/proxy/paths.rs` |
| Apache proxy environment flags | `docs/ADR_PROXY_ENVIRONMENT_CONVERSION.md`, `crates/zubio-migrate/src/migration/proxy/environment.rs` |
| Apache response-only reverse aliases | `docs/ADR_PROXY_REVERSE_ALIASES.md`, `crates/zubio-migrate/src/migration/proxy/paths.rs`, `src/server/proxy/path.rs` |
| Proxy default charset | `docs/ADR_PROXY_CHARSET.md`, `crates/zubio-migrate/src/migration/proxy/charset.rs`, `src/server/proxy/path.rs` |
| Fixed upstream Host/public forwarding identity | `docs/ADR_PROXY_FIXED_HOST.md`, `crates/zubio-migrate/src/migration/proxy/request_headers.rs`, `tests/migration_runtime/fixed_host_native.rs` |
| Shared proxy MIME fallback | `docs/ADR_PROXY_MIME_FALLBACK.md`, `crates/zubio-migrate/src/migration/proxy/mime.rs`, `src/server/proxy/mime.rs` |
| Root proxy directory/alias/index applicability | `docs/ADR_PROXY_FILESYSTEM_APPLICABILITY.md`, `crates/zubio-migrate/src/migration/proxy/static_files.rs`, `tests/migration_runtime/proxy_translation_native.rs` |
| Root proxy DirectoryMatch/autoindex inactivity | `docs/ADR_PROXY_INACTIVE_CONTENT.md`, `crates/zubio-migrate/src/migration/proxy/inactive_content.rs`, `tests/migration_runtime/proxy_content_native.rs` |
| Root proxy literal CGI/local-directory inactivity | `docs/ADR_PROXY_INACTIVE_CGI.md`, `crates/zubio-migrate/src/migration/proxy/inactive_cgi.rs`, `tests/migration_runtime/proxy_cgi_native.rs` |
| Root proxy MIME magic and SSI metadata boundary | `docs/ADR_PROXY_REPRESENTATION_FACTS.md`, `crates/zubio-migrate/src/migration/proxy/inactive_representation.rs`, `tests/migration_runtime/proxy_representation_native.rs` |
| Disabled SSI metadata conversion and native final ETag policy | `docs/ADR_PROXY_SSI_METADATA.md`, `crates/zubio-migrate/src/migration/proxy/ssi_metadata.rs`, `src/server/proxy/path.rs`, `tests/migration_runtime/ssi_metadata_native.rs`, `tests/proxy_runtime/etag.rs` |
| Literal early redirect phase qualification | `docs/ADR_EARLY_REDIRECT_PHASES.md`, `crates/zubio-migrate/src/migration/proxy/early_redirect.rs`, `tests/migration_runtime/early_redirect.rs`, `tests/migration_runtime/early_redirect_native.rs` |
| Early HTTPS rewrite phase qualification | `docs/ADR_EARLY_HTTPS_REDIRECT.md`, `crates/zubio-migrate/src/migration/proxy/early_redirect.rs`, `tests/migration_runtime/early_redirect_batch.rs`, `tests/migration_runtime/early_redirect_native.rs` |
| Shadowed whole-path proxy captures | `docs/ADR_SHADOWED_PROXY.md`, `crates/zubio-migrate/src/migration/proxy/shadowed_proxy.rs`, `tests/migration_runtime/shadowed_proxy_native.rs` |
| Derived proxy identity templates | `docs/ADR_DERIVED_PROXY_IDENTITY.md`, `crates/zubio-migrate/src/migration/proxy/request_headers.rs`, `tests/migration_runtime/derived_identity.rs` |
| Unreachable capture-redirect ordering proof | `docs/ADR_SHADOWED_REDIRECTS.md`, `crates/zubio-migrate/src/migration/proxy/shadowed_redirects.rs`, `tests/migration_runtime/shadowed_redirects.rs`, `tests/migration_runtime/shadowed_redirect_native.rs` |
| Redirect-only native error replacement | `docs/ADR_REDIRECT_NATIVE_ERRORS.md`, `crates/zubio-migrate/src/migration/proxy/error_responses.rs`, `tests/migration_runtime/error_responses.rs`, `tests/migration_runtime/error_responses_native.rs` |
| Root proxy PHP FilesMatch applicability | `docs/ADR_PROXY_PHP_FILE_HANDLERS.md`, `crates/zubio-migrate/src/migration/proxy/inactive_php.rs`, `tests/migration_runtime/proxy_php_handlers_native.rs` |
| Native HTTP member groups and health | `src/config/balancer.rs`, `src/server/proxy/balancer.rs`, `docs/ADR_BALANCER_CONVERSION.md` |
| Distinct Upgrade rewrite destinations | `docs/ADR_WEBSOCKET_REWRITE_CONVERSION.md`, `crates/zubio-migrate/src/migration/proxy/websocket.rs` |
| Observed Apache module identity/absence | `docs/ADR_APACHE_MODULES.md`, `scripts/probe_apache_module_{alias,absence}.py` |
| Ordered Apache directive availability | `docs/ADR_APACHE_DIRECTIVES.md`, `scripts/probe_apache_directives.py`, `tests/discovery_directives/mod.rs` |
| Fixed-binary replacement of module declarations | `docs/ADR_COMPILED_MODULE_POLICY.md`, `crates/zubio-migrate/src/migration/proxy/module_metadata.rs` |
| Listener/name cohorts | `docs/ADR_SOURCE_NAMES.md` and current conversion validation |
| Explicit strict SNI migration choice | `docs/ADR_STRICT_SNI_CONVERSION.md`, `crates/zubio-migrate/src/migration/proxy/sni.rs`, `tests/migration_runtime/sni_native.rs` |
| TLS key/cache lifecycle and server session expiry | `docs/ADR_TLS_LIFECYCLE.md`, `src/server/tls_sessions.rs`, `tests/runtime_sessions/mod.rs` |
| Explicit Apache TLS asset relocation | `docs/ADR_TLS_ASSET_MAPPING.md`, `crates/zubio-migrate/src/migration/proxy/tls_assets.rs`, `tests/migration_runtime/tls_assets.rs` |
| Per-site TLS HTTP protocol selection | `docs/ADR_TLS_HTTP_PROTOCOLS.md`, `src/server/tls_frontend.rs`, `tests/runtime_protocols/mod.rs` |
| Per-site modern TLS crypto and Apache modernization | `docs/ADR_TLS_CRYPTO_POLICY.md`, `src/config/tls_crypto.rs`, `tests/runtime_protocols/crypto.rs` |
| Uniform site response charset defaults | `docs/ADR_SITE_CHARSET.md`, `src/server/response_headers.rs`, `tests/migration_runtime/site_charset.rs` |
| Confined encoded-slash proxy preservation | `docs/ADR_ENCODED_SLASH_PROXY.md`, `src/routing.rs`, `tests/proxy_runtime/encoded_slashes.rs` |
| Bounded behavioral comparison | `docs/VERIFICATION.md`, `config/verify*.example.toml`, `crates/zubio-verify/src/` |

## Runtime boundaries and qualification

| Need | Matching repository source/documents |
| --- | --- |
| Runtime ownership and module map | [architecture.md](architecture.md), `src/server/`, `src/{routing,source,static_files,streaming}.rs` |
| Audit findings and post-audit controls | `docs/DAEMON_SECURITY_PERFORMANCE_AUDIT.md`, `docs/DAEMON_HARDENING.md` |
| Frontend handoff and shared quotas | `docs/FRONTEND_WORKERS.md`, `src/server/workers.rs` |
| Tarpit limits and reputation | `docs/TARPITS.md`, `src/server/tarpit.rs`, `tests/tarpit.rs` |
| Markdown and generated public policy | `docs/AGENT_SERVING.md`, `src/{agent,negotiation,static_files,html_to_markdown,markdown_html}.rs` |
| Unsafe/advisory/license policy | `docs/SAFETY_POLICY.md`, `docs/DEPENDENCY_REVIEW.md`, `deny.toml`, `scripts/check_safety.py` |
| Child fixture readiness/coordination | `docs/ADR_PROCESS_FIXTURES.md`, `tests/common/mod.rs` |
| Reproducible release recipe | `docs/REPRODUCIBLE_BUILD.md`, `scripts/check_reproducible.py` |
| Workload probes | `scripts/{benchmark_daemon,probe_daemon_security,probe_agent_serving,qualify_daemon_budget}.py` |
| Real application evidence | `docs/NEXTCLOUD_FALLBACK.md`, `docs/COREX_QUALIFICATION.md`, selected UAT records and application fixture scripts |

When updating Zubio, update the relevant skill reference/template if a command,
field, default or operating invariant changes. Validate portable templates with
that revision's `zubioctl check --schema-only --json`. Keep shipped knowledge in
sync rather than teaching agents to work around new strict-validation errors.

Inventory, README/UAT milestones and qualification JSON are dated evidence.
Read their exact artifact/source/host/workload scope. They neither prove the
current target is that deployment nor qualify a new executable. Roadmap/spec
text describes intent where the parser, runtime and tests do not implement it.

Package independence and explicit endpoint retirement: `docs/ADR_RETIRED_PACKAGE_ROUTES.md`, `crates/zubio-migrate/src/migration/proxy/retired_packages.rs`, `tests/migration_runtime/retired_packages.rs` and `retired_packages_native.rs`.

Disabled CGI source denial: `docs/ADR_DISABLED_STATIC_CGI.md`, `src/static_files.rs`, `crates/zubio-migrate/src/migration/proxy/static_files/disabled_cgi.rs`, `tests/runtime_protocols/static_cgi.rs` and `tests/migration_runtime/disabled_static_cgi_native.rs`.

Static VCS directory policy: `docs/ADR_STATIC_PROTECTED_DIRECTORIES.md`, `crates/zubio-migrate/src/migration/proxy/static_files/protected_directories.rs` and `tests/migration_runtime/static_protected_directories{,_native}.rs`.

Explicit static-only PHP retirement: `docs/ADR_RETIRED_STATIC_PHP.md`, `crates/zubio-migrate/src/migration/proxy/static_files/retired_php.rs` and `tests/migration_runtime/retired_static_php{,_native}.rs`. Application inventory is separate operator evidence; the compiler authorizes no automatic PHP detection.

Explicit static directory defaults/no-follow adoption: `docs/ADR_STATIC_DIRECTORY_DEFAULTS.md`, `crates/zubio-migrate/src/migration/proxy/static_files/directories/` and `tests/migration_runtime/directory_defaults{,_native}.rs`.

Static URL-local authorization intersection: `docs/ADR_STATIC_URL_LOCAL.md`, `crates/zubio-migrate/src/migration/proxy/url_local.rs` and `tests/migration_runtime/static_url_local{,_native}.rs`. Physical authentication/access remains independently qualified.

Literal static MIME tokens: `docs/ADR_LITERAL_STATIC_MIME_TOKENS.md`, `src/config.rs`, `crates/zubio-migrate/src/migration/proxy/static_files.rs` and `tests/migration_runtime/static_mime_tokens{,_native}.rs`. The explicit conversion policy preserves bounded captured keys; it does not authorize source execution or SSI retirement.

Explicit static binary fallback and disabled listing/user-directory proofs: `docs/ADR_STATIC_CONTENT_POLICIES.md`, `crates/zubio-migrate/src/migration/proxy/static_files/content.rs` and `tests/migration_runtime/static_content{,_native}.rs`. Magic replacement is an approved behavior change; only complete finite disabled display/expansion policy is inactive.

Disabled SSI/native-validator adoption and unused static authorization captures: `docs/ADR_STATIC_UNPARSED_SSI.md`, `crates/zubio-migrate/src/migration/proxy/static_files/content.rs` and `tests/migration_runtime/static_unparsed_ssi{,_native}.rs`. This is compiler-only; no SSI interpreter or application environment is installed.

Static separator rejection and unused upstream TLS: `docs/ADR_STATIC_TRANSPORT_POLICIES.md`, `crates/zubio-migrate/src/migration/proxy/static_files/transport.rs` and `tests/migration_runtime/static_transport{,_native}.rs`. Frontend TLS remains separately qualified; no upstream verification setting is emitted.

HTTP-01 operational overlay: `docs/ADR_ACME_HTTP01_OVERLAY.md`,
`crates/zubio-migrate/src/migration/acme_http01.rs`,
`tests/migration_runtime/acme_http01.rs`, and
`tests/migration_runtime/acme_http01_native.rs`. Native serving remains in the
existing confined static handler.

Explicit multi-script FastCGI dispatch: `docs/ADR_APPROVED_PHP_SCRIPTS.md`,
`src/server/fpm.rs`, `src/static_files.rs`, and `tests/fpm_approved_scripts/mod.rs`.
Native operational pages: `docs/ADR_NATIVE_WEB_ADMINISTRATION.md`,
`src/server/admin.rs`, `src/server/proxy/balancer.rs`, and
`tests/proxy_web_admin/mod.rs`. These are opt-in artifact capabilities; source
migration and a running installation need separate qualification.

Native operational-route migration and transport contracts:
`crates/zubio-migrate/src/migration/proxy/{web_admin,admin_transport}.rs`,
`tests/migration_web_admin/mod.rs`, `tests/migration_runtime/web_admin_native.rs`.
TLS protocol operand replacement and explicit TLS1.3 default adoption:
`crates/zubio-migrate/src/migration/proxy/tls_security.rs`,
`tests/migration_runtime/{tls_security,protocols_native}.rs`.
Per-site HTTP/1 connection request cap: `src/server/h1.rs`, `src/config.rs`,
`tests/config_web_admin/mod.rs`, `tests/proxy_web_admin/mod.rs`.

Unconditional plaintext root denial: `docs/ADR_ROOT_DENIAL.md`,
`crates/zubio-migrate/src/migration/proxy/root_denial.rs`,
`tests/migration_root_denial/mod.rs`,
`tests/migration_runtime/root_denial_native.rs`. This is a converter contract
using existing native deny/access primitives, with independent source and target
qualification; it does not authorize dropping custom errors or authentication.

Literal root HTTP worker options: `docs/ADR_LITERAL_HTTP_POOL.md`,
`crates/zubio-migrate/src/migration/proxy/http_pool.rs`,
`tests/migration_http_pool/mod.rs`, `tests/migration_runtime/http_pool_native.rs`.
The private planning projection keeps the original source report unchanged;
explicit connect/response timeouts do not relax frontend admission deadlines.

File-controlled write admission and local 503 pages: `docs/ADR_READ_ONLY_ADMISSION.md`,
`src/read_only.rs`, `src/server/local_errors.rs`,
`tests/runtime_read_only/mod.rs`, `tests/proxy_runtime/read_only_apache.rs`,
`tests/fpm_response/local_errors.rs`. These require matching daemon and
zubioctl builds; never assume the installed public binaries already implement
checkout-only fields. Marker parents are pinned, trusted, stable namespaces;
only owned fixtures may toggle markers during qualification. Exemptions are
finite exact decoded paths, local bodies are bounded, and application 503 bodies
remain owned by the upstream. Native support alone does not qualify arbitrary
Apache maintenance rewrite conversion.

The explicit `zubio_read_only_admission_v1` converter is in `crates/zubio-migrate/src/migration/proxy/read_only.rs`, with `tests/migration_read_only/mod.rs` and `tests/migration_runtime/read_only_native.rs`. It maps a complete ordered fixed-root proof; other source headers and body/header limits remain blocking until independently qualified.

Application client-IP fields: `docs/ADR_APPLICATION_CLIENT_IP_HEADER.md`,
`src/server/proxy/headers.rs`,
`crates/zubio-migrate/src/migration/proxy/request_headers/client_ip_header.rs`,
`tests/proxy_runtime/client_ip_header.rs` and
`tests/migration_runtime/client_ip_header_native.rs`.
The explicit `zubio_proxy_client_ip_header_v1` proof requires the complete
unset/set REMOTE_ADDR pair. Native fills the field from independently trusted
identity and removes forged duplicates/underscore aliases. Keep trust,
authorization consumers and unrelated header edits independently gated.

Resolved-resource access controls: `docs/ADR_RESOLVED_URL_ACCESS.md`,
`src/static_files.rs`, `src/server/mod.rs`,
`tests/runtime_local_access/mod.rs`,
`tests/fpm_response/resolved_url_access.rs`.
URL guards apply to both the requested URL and internally selected resource.
Keep original trusted client/socket identity through indexes, siblings and PHP
fallbacks. Access-controlled responses must remain no-store after response-header
policy, including targeted CDN cache directives; public assets keep their cache
policy. Do not substitute route ownership alone for resource authorization.

Whole-root FilesMatch PHP proof: `crates/zubio-migrate/src/migration/proxy/php/application.rs`,
`tests/migration_php_application/mod.rs`, and
`tests/migration_runtime/php_application_native.rs`. Keep source handler scope and
entry mapping checks separate from runtime PHP script confinement.

| Apache TLS-only protocol projection | `docs/ADR_TLS_HTTP_PROTOCOL_PROJECTION.md`, `crates/zubio-migrate/src/migration/proxy/protocols.rs`, `tests/migration_runtime/protocols.rs`, `tests/runtime_protocols/direct_apache.rs` |

| WireGuard service sandbox | `deploy/systemd/zubio-wireguard.conf`, `docs/OPERATIONS.md`, `src/tunnel.rs` |
