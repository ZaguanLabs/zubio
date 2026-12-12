# Static directory mounts

Native static handlers may explicitly enable `strip_prefix = true` on a
non-root literal ASCII prefix route. The default remains false. Prefix `/assets`
with root `/srv/shared` maps `/assets/logo.svg` to `logo.svg` beneath the retained
root descriptor. An exact route, root prefix, encoded/non-ASCII prefix or
noncanonical prefix cannot enable stripping. This supports directory mounts;
single-file aliases and CGI handlers need separate policies.

Request routing and access checks happen in the public URL namespace before
filesystem work. Only the selected route's prefix is removed from the validated,
once-decoded and separator-collapsed resource path. Component matching prevents
`/assets-other` from entering `/assets`. Paths still resolve through the retained
ReadRoot capability with Linux openat2 BENEATH/NO_MAGICLINKS/NO_SYMLINKS. Secret
root checks, regular-file checks, script-source guards and blocking quotas apply.
The feature adds no new filesystem fallback, public endpoint or dependency.

Directory indexes and Markdown siblings reconstruct their full public URL before
checking route ownership. Removing the prefix must never make `/assets/index.md`
look like `/index.md` to an authorization check. Directory redirects retain the
public mount and query. MIME, validators, HEAD, ranges and bounded streaming use
the selected file as before. FastCGI static fallback has no mount option.

This native mapping is necessary but insufficient for Apache Alias conversion.
Source ordering, overlapping mappings, Directory/Location/Files authorization,
ancestor access files, destination identity and indexes must still qualify. The
migrator continues to reject those unqualified declarations. Native configuration
alone is not evidence of parity with any live application's namespace.
