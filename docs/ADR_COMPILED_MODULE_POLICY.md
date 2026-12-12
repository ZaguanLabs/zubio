# Explicit fixed-binary replacement of Apache loading metadata

Opt in at the deployment contract's top level:

```toml
module_policy = "zubio_compiled_modules_v1"
```

This requires Apache input, source-bound `--apache-modules` observations and
exclusively native selections. Unknown policy, missing observations, nginx and
Apache fallback are rejected. Omitting the field retains previous behavior.

Only a bounded allowlist of declarations from the
[Apache distribution](https://httpd.apache.org/docs/2.4/mod/) qualifies, with two
literal operands at effective global scope: `NAME_module` and exactly
`modules/mod_NAME.so`. The authoritative list is
`crates/zubio-migrate/src/migration/proxy/module_metadata.rs`. The reviewed
`apache-mod-markdown` loading declaration is one explicit exception to the
distribution list; its active settings require the separate
[Markdown conversion](ADR_MARKDOWN_CONVERSION.md) contract. Other custom modules,
unexpected/absolute/variable paths, local declarations and unresolved conditions
remain blocking.

Rows retain their original occurrence/fingerprint with
`S_COMPILED_MODULE_DECLARATION`; they are neither copied into a module loader nor
marked inactive/Apache-retained. The importer opens no DSO and executes no server.
Observations remain trusted operator input, rather than attestation.

The contract adopts the fixed native runtime and parameter set. It does not
emulate Apache process mechanics, automatic environment values such as UNIQUE_ID,
filtering, logging side effects or plugin defaults. Compare application dependencies
on those implicit behaviors. Every active directive still needs its own mapping:
loading approval cannot drop headers, auth, hooks, CGI handlers, filesystem
restrictions or TLS policy. Unknown security/application rules still block output.

Tests cover observations/contract, preserved active headers, unsupported modules
and paths, active auth/hooks/CGI/debug behavior, conditional/local scope and
fallback/nginx rejection. Declaration qualification is not application equivalence.
