# Deployment inventory — evidence pending

This is a collection template, not an audit of `fidelity`. No SSH connection,
service inspection or production change has been performed. Do not fill blanks
from example hostnames, ports or socket paths. Store source snapshots, module
lists, credentials and private findings under protected storage outside git
(`private/` is ignored), and retain a redacted evidence index here.

For each actual site record:

- Public names, aliases, canonical origin, listener/address/default-host behavior.
- Workload/application build/version, HTTP and TCP/Unix/FPM endpoints.
- Config entrypoint, include order, module/define evidence and source hashes.
- Document roots/aliases, symlinked releases, index rules, MIME/cache/header rules.
- Global/directory/location/file restrictions, auth, effective AllowOverride and
  AccessFileName, all relevant `.htaccess` including parent contexts.
- Redirect/rewrite/query/PATH_INFO behavior and representative protected paths.
- Certificate/key references, names/expiry, renewal owner/hook, service-user access.
- Body/upload limits, normal/peak connections, streaming/WebSocket/DAV behavior.
- Native candidate or explicit whole-site Apache fallback; unresolved blockers.
- Verification cases, authorized disposable mutation fixtures and rollback route.

CoreX: verify deployed source/build, actual TCP/socket endpoints (the example
`/run/corex/corex.sock` is not evidence), persistence and connection-state behavior,
idle/request limits, socket/directory ownership, service isolation and restart/
rebind lifecycle. Establish backend counters for accepted/reused connections.

Nextcloud: record deployed version, public path, DAV/client/upload requirements,
Apache fallback endpoint, trusted domains/proxies and public HTTPS detection.
Custom PHP: establish whether FPM exists or the site currently uses mod_php,
then record pool/version/socket/permissions and approved entry points.

Host evidence: architecture/kernel/CPU/RAM, open-file budgets, runtime/spool
directories and capacity, service user/groups, ports, certificate renewal and
backup/rollback arrangements. M0 cannot be marked complete until this evidence
and the performance budgets in BASELINE.md exist.
