# Explicit replacement of Apache logging with native metadata

Apache deployment contracts may opt into:

```toml
logging_policy = "zubio_journal_v1"
```

This top-level policy requires exclusively native selections and Apache input.
Unknown policies, nginx and any selected Apache fallback are rejected. Omission
preserves the existing blocking behavior for Apache logging directives. The
source fingerprint and deployment hash bind the approval to the captured input.

This is an explicit operational replacement. It does not preserve Apache log
files, rotation, format columns, conditional suppression, module debug traces or
per-site destinations. Generated configuration enables `[logging] access=true`.
The daemon writes its existing JSON metadata to stderr through a bounded, lossy
512-line queue, filtered to its own target at INFO or higher severity. Request
events contain request/generation/site indexes, status, submitted body-byte count,
completion and elapsed time. Request targets, headers, usernames and peer
addresses are absent. Byte submission is not proof of client receipt. Early
rejections and lifecycle events retain their native fields and behavior.

Systemd can capture stderr into the journal, but the migration tool neither
configures nor proves journal delivery, persistence, access, rotation or retention.
These must be qualified against the actual unit and logging service before
cutover. Existing file-based monitoring and processing must be adapted explicitly;
the source-to-generated site order is needed to interpret numeric site indexes.
The queue can shed events under pressure; this is not an audit-complete log.

## Qualified source syntax

Only effective global or direct virtual-host occurrences qualify. Resolved
`IfModule` scopes use their existing independently observed effective parents;
unresolved conditions, directory/location contexts and unknown directives stay
blocked. No source path is opened and no source logging program is run.

- `ErrorLog` accepts one plain ASCII file path. Pipes, provider syntax including
  `syslog`, variable expansion, dot traversal and trailing directory slashes fail.
- `LogFormat` requires a bounded reviewed format and one plain nickname.
- `CustomLog` requires a plain file path and reviewed inline format or a uniquely
  resolved nickname. A local nickname replaces the global declaration; another
  virtual host cannot supply it. Ambiguous duplicate declarations fail. One
  optional `env=NAME` or `env=!NAME` is accepted; expressions and extra flags fail.
  Native metadata events are emitted regardless of that source condition. This
  does not waive separate `SetEnvIf`, privacy or application-policy findings.
- `LogLevel` accepts bounded known levels and module-name/level selections. The
  adopted native INFO filter replaces them; source debug data is not reproduced.

Format fields are limited to `%%`, `%a`, `%h`, `%l`, `%u`, `%t`, `%s`, `%>s`,
`%b`, `%B`, `%m`, `%r`, `%U`, `%H`, `%v`, `%I`, `%O`, `%{Referer}i`,
`%{User-Agent}i` and `%{BALANCER_WORKER_NAME}e`, with printable ASCII literals and
known C-style escapes. Fields are recognized, never evaluated or emitted.
Unknown fields, including arbitrary header/environment lookups, remain blocked.
This bounded vocabulary covers the captured conventional and privacy-oriented
formats without promising a general Apache format interpreter.

Each qualified occurrence retains its source ID with `S_JOURNAL_LOGGING` and,
when emitted, provenance points to `logging.access`. It is neither marked
inactive nor retained in Apache. Authentication, response headers, request limits,
debug hooks and every other source directive retain their own checks.

The implementation follows the documented source syntax for
[CustomLog and LogFormat](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html)
and [ErrorLog/LogLevel](https://httpd.apache.org/docs/2.4/mod/core.html#errorlog).
Recognizing that syntax is not a claim of equivalent output.

## Regression evidence

Conversion cases cover explicit approval and omission, source-hash changes,
native access enablement, retained response headers, source-only details absent
from generated TOML, provenance, local/global nickname resolution, cross-site
isolation, duplicate names, programs/providers, unknown formats/conditions,
extra arguments, unsupported scopes, independent auth/debug hooks and
fallback/nginx/unknown-contract rejection. The existing runtime logging test
separately checks JSON events, reload, counters and target/header/cookie redaction.
Neither suite qualifies production journal retention or application equivalence.
