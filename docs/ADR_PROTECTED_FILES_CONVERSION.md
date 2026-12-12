# Reviewed filename denials and mandatory native protection

Source comparison found that the captured Apache backup-file deny rule included
four suffixes missing from Zubio's protected-resource policy: `.save`, `.sql.gz`,
`.log` and `.env`. The last includes filenames such as `application.env`, not
just the already denied dotfile `.env`. A public root containing these files
could disclose sensitive contents. This finding establishes a policy gap, not
that any deployed host was compromised or served such a file.

Native admission now denies these suffixes case-insensitively in every path
segment, alongside the existing protected patterns. This happens before native
static, HTTP proxy or FastCGI dispatch. Once-decoded spellings retain the same
guard; a permitted well-known prefix does not exempt sensitive filenames below
it. Existing Apache fallback delegates its complete namespace and still needs
its own source protection; this change does not qualify a delegated application.
Applications using public URLs ending in these suffixes must be adjusted before
upgrading. There is no implicit public-file exception based on a matching route.

## Explicit conversion contract

An Apache deployment with exclusively native selections may choose:

```toml
protected_files_policy = "zubio_protected_files_v1"
```

The policy adopts mandatory native protection, which may deny more paths than
Apache's filename/phase-specific rule. It does not add an interpreter or disable
the guards when omitted. Omitting approval preserves previous conservative
source-conversion behavior. Unknown policy, nginx and selected Apache fallback
are rejected. Source and deployment fingerprints bind the approval.

Only these finite source templates qualify:

| Context | Single pattern operand |
| --- | --- |
| `Files` | `.ht*`, `.user.ini` |
| `FilesMatch` | `^\.`, `^\.(env\|git)`, `^\.(?:htaccess\|user\.ini)$`, `\.(bak\|old\|orig\|save\|swp\|sql\|sql\.gz\|log\|env)$` |

The table escapes `|` for Markdown; actual source operands use ordinary regex
alternation. This is an exact reviewed vocabulary, not a general regex compiler.
The parent must be effective global, virtual-host or Directory scope. Each
section must contain exactly one effective `Require all denied` and no other
behavior. Independently resolved `IfModule` wrappers retain their observations;
unresolved branches, extra grants, headers, handlers, nested policy, empty
sections and unknown patterns remain blocked. Directory/override/access and
application handler qualification remain independent requirements.

Qualified section and deny occurrences retain IDs, source/fingerprint and
affected scopes with `S_PROTECTED_RESOURCE_GUARD`. They are actively covered by
native guards, not marked inactive or retained in Apache. Generated provenance
points to the affected native site, whose admission always applies the guard.
The compiler excludes only those fully proven occurrences from subsequent
filesystem/access planning; it never removes another child's finding.

## Regression scope

Runtime regressions use existing sensitive files, escaped and uppercase paths,
well-known subpaths, TCP/Unix proxy/FPM admission and TLS H2 FPM rejection. The
upstream counter must not advance for the protected requests. Unit cases check
the mandatory suffix policy. Compiler tests cover each pattern, explicit approval
and omission, response-header preservation, provenance, unknown/grant/handler/
condition rejection, static override gates, independently observed module
conditions and nginx/fallback/unknown-policy rejection. These fixtures do not
replace an actual application corpus or target filesystem/access qualification.
