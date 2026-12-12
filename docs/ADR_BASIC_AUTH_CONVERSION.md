# Native file-based Basic authentication conversion

The converter now supports a narrow authenticated **static document root**.
This does not qualify arbitrary Apache authentication or the complete live site
set. The existing static-directory, override, MIME, TLS, listener/name and access
proofs remain required; unknown source rules still block output.

## Source and deployment binding

Require one qualified document-root Directory with explicit `AuthType Basic`,
`AuthName`, absolute `AuthUserFile`, `Require valid-user`, and the existing
`AuthMerging Off` policy. `AuthBasicProvider file` may be explicit; its documented
[default is file](https://httpd.apache.org/docs/2.4/mod/mod_auth_basic.html#authbasicprovider).
Alternative/multiple providers, user/group-specific authorization, digest auth,
conditional/extra authentication contexts and nonauthoritative fallthrough remain
blocked. A bare `Require valid-user` without a proven Basic/file context remains
unmapped; explicit Apache fallback retains that rule instead of claiming native
translation. Authentication does not waive the disabled-override/no-follow
requirements of the static subset.

Extend the selected site's existing files contract:

```toml
[sites.files]
root = "/srv/zubio-staging/public"
representation_policy = "zubio_static_v1"

[sites.files.basic_auth]
parameter_policy = "zubio_basic_auth_bcrypt_v1"
source_user_file = "/etc/httpd/private-site.users"
user_file = "/etc/zubio/auth/private-site.users"
```

The source pathname must exactly match the captured directive. The target is an
explicit approved private file, not permission to read the source server's
credential database on the importing host. The converter copies no hashes or
accounts and never executes source modules. Credentials must be provisioned
under the intended service access, without exposing them to the conversation or
reports. The source AuthName becomes the native realm. Generated provenance
points the authentication rules to `sites[N].basic_auth`, not a static handler.
Authenticated PHP conversion remains blocked pending a qualified CGI identity
policy; this initial contract does not invent REMOTE_USER behavior.

## Native checks and operational behavior

The native schema requires an HTTPS origin and exclusively HTTPS-selected
listeners. Files use bounded bcrypt 2a/2b/2y records, a uniform work factor of
4..12 and at most 256 unique printable ASCII usernames. Each file is at most
64 KiB; preflight limits the total declared file bytes to 1 MiB per generation.
Unsupported/malformed hashes and untrusted ownership/permissions fail preflight.
The credential namespace is pinned through non-following descriptors and must
be root/service-owned without group/other write. Root-owned sticky ancestors
such as `/tmp` preserve isolated development fixtures. Keep files outside runtime
storage and document roots. Do not reuse an application-writable namespace.

The generation retains the credential-directory capability and realm/path policy,
not a cached successful login or old password table. Each well-formed credential
attempt rereads and validates the current bounded file inside its physical work
job. Atomic file replacement, password changes and revocations therefore affect
subsequent checks without a configuration reload. A missing, changed-during-read,
malformed or newly insecure file fails closed with 503; repairing the file restores
checks. Changes to the configured directory, filename or realm use transactional
reload. Refused reload keeps the prior policy but cannot make an invalid current
credential file usable.

Hashing and credential reads take both the shared physical blocking permit and
a global authentication permit before submission. Authentication is capped at two
jobs and at half the blocking capacity, preserving filesystem capacity. There is
no unbounded queue; both permits remain held through physical completion after
async cancellation. Request/body/upstream admission remains bounded independently.
The gate precedes uploads, 100 Continue and backend/upgrade acquisition, including
HTTP/2 and generated agent metadata. Protected responses enforce no-store and
edge 401 challenges cannot be removed by response-header policy.

The explicit native policy uses empty challenge bodies and a UTF-8 Basic
challenge, rejects NUL and passwords beyond 72 bytes, and deliberately restricts
hash schemes, costs and usernames. Native errors/challenge details/cache policy
may differ from Apache; preserve those differences in verification results rather
than ignoring them. File mapping and successful preflight do not prove matching
accounts, plaintext passwords or application behavior. Validate an isolated corpus
and actual approved authentication cases before activation.
