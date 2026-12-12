# Explicit native service replacement of Apache settings

Apache staging deployments can select this top-level contract:

```toml
service_policy = "zubio_service_v1"
```

It requires exclusively native selections. Missing approval, unknown values,
nginx and any selected Apache fallback retain or produce blocking findings.
Source/deployment hashes bind the selection to the captured configuration. It
does not install a service, change accounts, grant permissions or inspect account
databases. Actual service identity, namespaces, resource budgets and application
access remain deployment qualification requirements.

Only a finite vocabulary is recognized:

| Source setting | Qualified spelling and scope | Adopted behavior |
| --- | --- | --- |
| User / Group | One bounded plain non-root account name, global only | The separately qualified service identity replaces Apache privilege switching; source accounts/groups are not copied |
| GracefulShutdownTimeout | One decimal integer in 0..86400, global only | Native configured finite shutdown/drain limits and service-manager termination replace the source duration, including source zero/infinite |
| EnableSendfile / EnableMMAP | On or Off, global or direct virtual host | Native bounded read/write file delivery replaces optional sendfile/mmap; target storage/performance qualification is required |
| ServerTokens | Prod or ProductOnly, global only | Native generated responses add no built-in version/OS/module banner |
| ServerSignature | Off, global or direct virtual host | Native generated error responses have no Apache signature footer |
| ServerAdmin | One bounded literal mailbox, optionally mailto:, global or direct virtual host | Native generic errors do not publish a contact address; operational contact management is external |

An account name is at most 32 ASCII characters, begins with a letter or underscore,
and otherwise contains letters, digits, underscore or hyphen. Root and numeric
identity notation are excluded. Mailboxes use a bounded literal local part and
plain DNS-style host labels; URL programs, expansion and arbitrary contact syntax
are not interpreted. These are recognition limits, not general account or mail
validation implementations.

Only effective server scopes qualify; observed true IfModule scopes use their
existing flattened parents. Directory/location settings and unresolved conditions
remain gated. Every recognized row retains its source occurrence as
`S_NATIVE_SERVICE_REPLACEMENT`; emitted provenance identifies the applicable native
site. Source values are not copied into a hidden execution path or shell command.

The contract does not waive timeouts, body/header limits, request-read rules,
authentication, per-directory access, chroot/suEXEC, custom errors, hooks, TLS,
logging or any unknown MPM/process setting. It does not infer that the runtime
will switch identities or reproduce Apache worker/thread capacities. TRACE Off
has its separate mandatory [native method policy](ADR_TRACE_METHOD_POLICY.md).

Banner/footer statements concern generated daemon metadata. Explicit response
header rules and application/upstream response metadata retain their existing
semantics and independent privacy review. No claim is made that arbitrary
upstream identity fields are removed.

Source semantics follow the official documentation for
[User/Group](https://httpd.apache.org/docs/2.4/mod/mod_unixd.html),
[graceful shutdown](https://httpd.apache.org/docs/2.4/mod/mpm_common.html#gracefulshutdowntimeout)
and [core I/O/metadata](https://httpd.apache.org/docs/2.4/mod/core.html).
The contract explicitly adopts the native mechanisms; it does not promise equal
performance, response formatting, shutdown duration or application privileges.
