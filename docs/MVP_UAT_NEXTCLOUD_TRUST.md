# Deployed Nextcloud proxy-trust file observation

27 October 2026. **The installed configuration file is now observed; effective
request-time policy and deployed fallback acceptance remain unqualified.**
This is read-only deployment evidence, not a missing server feature or an
automatic migration result.

The installed tree resolves to the earlier identified location, and its version
file retains the recorded 34.0.2 hash. Both installed configuration-loader files
match the retrieved version-pinned upstream bytes. This establishes source/file
identity, not running opcode-cache identity or active request routing.

Ordinary SSH metadata finds one candidate configuration file, a regular
mode-0640 file that the ordinary account cannot read. A narrowly scoped
privileged reader opens it read-only with a nonblocking shared lock, finite byte
bounds and stable metadata checks. It parses only a literal `$CONFIG` array;
there is no PHP evaluation, application bootstrap, `occ`, database command,
production HTTP request or configuration/service/permission change.

## Observations

[Nine setting rows](MVP_UAT_NEXTCLOUD_TRUST_RESULTS.csv) export presence/type,
counts and selected booleans only. No domain, address, path or raw setting value
is exported. The file contains:

- Two literal trusted-domain entries.
- HTTPS `overwriteprotocol` and an HTTPS `overwrite.cli.url` without userinfo.
- No literal `trusted_proxies`, `forwarded_for_headers`, `overwritehost`,
  `overwritewebroot`, `overwritecondaddr` or `htaccess.RewriteBase` entry.

Absence in this file is not evidence of absence at request time. The version's
[configuration loader](https://github.com/nextcloud/server/blob/v34.0.2/lib/private/Config.php)
merges the main file with naturally ordered additional configuration files and
gives `NC_` environment overrides precedence. Its
[bootstrap](https://github.com/nextcloud/server/blob/v34.0.2/lib/base.php)
also permits a different configuration directory through
`NEXTCLOUD_CONFIG_DIR`. This probe observes one file in the installed default
directory; it does not inspect the actual request-time environment.

Two separate read-only observations agree, including the complete file
fingerprint and metadata. Full configuration contents stay in remote process
memory and are never copied to a report or local file. The response contains
only allowlisted structural summaries. An additional in-memory guard checks
that actual password/secret/salt/token field values do not occur in that
serialized response. Parser controls cover literal array forms and single-quote
escaping, ignored-secret suppression and rejection of dynamic expressions,
duplicate root keys and extra code. Unsupported syntax would stop observation,
not become an assumed default. This inspection helper is not a PHP evaluator
or part of Zubio's importer.

Protected inputs, helpers, controls, pinned public source hashes, two observations
and validation are under ignored
`private/mvp-acceptance-c77e42a/nextcloud-deployed-trust/`. Paths, ownership,
configuration fingerprint and all raw deployment metadata remain private.
The browser availability check still returns zero connected browsers; no browser
workflow is run or relabeled as passed.

## Minimum remaining deployment work

1. Establish the actual configuration directory, merged inputs and relevant
   environment overrides for the selected Apache/FPM request path. Refresh
   effective Apache identity/header policy; older captured configuration has
   known drift. Do not interpret this literal-file observation as that review.
2. Specify the private Apache listener and one end-to-end proxy identity policy.
   The existing disposable profile lets Nextcloud consume Zubio's rebuilt
   forwarding fields and requires trust in the intended proxy peer. If that
   profile is chosen, review the exact trusted-peer entry and header choice;
   do not add a broad trust range or blindly edit the production file. Preserve
   the observed public-domain/HTTPS policy. Account for any Apache identity
   processing before deciding the application settings.
3. Prepare concrete native/Apache/Nextcloud changes and their inverse for review,
   then qualify them on disposable staging data with the actual enabled-app/
   storage profile, spoofed-identity cases, sessions/DAV/uploads and sync clients.
   Independent security review, final service access and approved cutover/
   rollback observation remain separate release gates.

No present vulnerability or required code change is inferred from this file's
lack of a trusted-proxy entry: the current direct Apache path and proposed
fallback path have different deployment requirements. The existing 268-case
disposable Nextcloud result retains its original scope and is not promoted to
deployed application acceptance.
