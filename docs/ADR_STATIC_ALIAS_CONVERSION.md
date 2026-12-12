# Literal Apache directory aliases

Apache static selections may explicitly enable
`alias_policy = "zubio_alias_directories_v1"` together with
`directory_policy = "zubio_directory_tree_v1"` under `[sites.files]`.
Every source alias needs an explicit target mapping:

```toml
[sites.files]
root = "/srv/site/public"
representation_policy = "zubio_static_v1"
directory_policy = "zubio_directory_tree_v1"
alias_policy = "zubio_alias_directories_v1"

[[sites.files.aliases]]
path = "/assets/"
root = "/srv/shared/assets"
```

The source declaration must be an unconditional, two-argument Alias at global
or virtual-host scope, with a non-root canonical ASCII URL prefix. Both source
URL and filesystem destination must have matching trailing separators. Both may
end in `/`; a nonslash pair additionally needs a source-bound `directory`
observation via `--apache-alias-targets`. File observations do not enable file
aliases. See [the type-evidence contract](ADR_APACHE_ALIAS_TARGET_TYPES.md).
The operator supplies
a normal absolute target directory; native resource preflight checks that mapped
directory and rejects symlinks and secret-root exposure. Source filesystem identity
and contents still need deployment verification.

Mappings must cover every associated source Alias exactly once. There are at
most 32 per site and 256 across a compilation. URL prefixes cannot overlap, and
all source roots and all mapped target roots must separately be pairwise disjoint,
including DocumentRoot. This avoids approximating Apache ordering, shadowing or
authorization through multiple paths to one subtree. Regex/script aliases,
per-directory forms, URL/file contexts, authentication, rewrites and
redirect phases remain blocked. Access-file and Markdown conversion contracts
cannot be combined with this subset. Unknown declarations retain their blockers.

An explicit `proxy_policy = "zubio_proxy_paths_v1"` at site scope may combine
qualified HTTP/WebSocket proxy paths with directory aliases when their URL
namespaces are disjoint. Only source ProxyPass/ProxyPassReverse occurrences
claimed by that independently validated proxy plan leave the internal filesystem
planning view; their report evaluations and generated proxy bindings remain.
Headers, authorization, contexts and all unclaimed translations retain their
checks. Filesystem inheritance still applies separately to each static root;
directory headers are not promoted onto proxy responses.

The overlap check uses component boundaries for both ProxyPass and Alias,
including the bare alias directory redirect. For example, proxies `/asset` and
`/assets-other` are disjoint from alias `/assets/`.
Proxy `/assets/` conflicts with alias `/assets` or `/assets/nested/`.
Root proxies, overlapping namespaces (`E_ALIAS_PROXY_ORDER`), exclusions,
unqualified source phases and missing proxy contracts remain rejected. This
subset does not approximate ordered overlapping Alias/ProxyPass handling or
enable filesystem-policy inactivity for unrelated directories.

Each destination uses the existing literal tree checks: explicit global deny
baseline, effective Options None and disabled overrides at every ancestor
boundary, and an all-granted destination. Ancestor, same-path global and vhost
ordering, MIME/index selection and headers apply separately to each destination.
A directory excluded from one internal planning view must belong to another
destination's view; unrelated directories keep their gates. This is not a
report-level claim that an active destination is inactive.

The generated alias is a native static prefix route with `strip_prefix = true`.
Indexes remain in the full public namespace. Each alias has its own metadata
and headers. Source provenance names its handler and header settings; DocumentRoot
does not receive false alias bindings. Repeated MIME tables count against the
existing 16384-entry aggregate budget, including an early per-site check. Missing
contracts also fail under the older static converter, so recognizing Alias syntax
cannot discard a mapping or admit it through an unqualified proxy/redirect.

Separately, the existing qualified whole-root redirect proof can classify these
reviewed literal aliases as inactive for that redirect site: its translation
returns before alias resolution. The original occurrence and per-site reason
remain in the report, with no generated alias pointer. This needs the explicit
redirect contract and no file/PHP deployment. Partial/host-specific redirects,
proxies, script/regex aliases and unknown syntax retain their gates. An unselected
file site does not inherit another site's inactivity. The source comparison
tests both serving the actual alias and redirecting that same namespace.

The explicit static representation contract still selects native validators,
error pages and protected-resource behavior. A source fixture does not qualify
all URLs, target permissions, source types/contents or a production cutover.
The importer executes no source server or module.

# Report interpretation

Each site reports `native_handler_plan` separately from `candidate`.
`native_handler_plan=true` means the native planner constructed a partial handler
plan. Unmapped source declarations, global/site issues, cohort checks, aggregate
budgets, emission and preflight can still block it. It is neither a capability
count nor a deployable candidate. `candidate=true` means emitted configuration
passed native preflight; application and release qualification remain independent.
Fallback selections never count as native plans. No field authorizes activation.
