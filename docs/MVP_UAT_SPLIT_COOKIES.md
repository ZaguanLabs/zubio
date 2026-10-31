# B4: split HTTP/2 cookies and deployed Nextcloud login

31 October 2026. **Fixed and confirmed through the private Nextcloud profile.**

| Candidate | Identity |
|---|---|
| Source fix | `6034ab7955f2636f303bf20fffa25e9ab486bb11` |
| Private test executable | SHA-256 `13b4a46e7b9341cecc62e116e4e1e76fa11d37f37e9b055a1b941ff751874b31` |
| Earlier executable/package | `72d2562` contains B4; retained evidence is historical |

This is a tested release build for private acceptance. It has not acquired a new
two-build reproducibility result or sealed public-release package. Earlier build
and application records retain their exact artifact identities.

## Reproduction and correction

The owner could log in through direct Apache in the same isolated Brave profile,
but the private fallback returned to login without an application error. The
local tunnel was switched for that comparison, then restored; server public
routing was unchanged. Brave's host-resolver warning did not explain the result.

A synthetic extension of the existing TLS H2 proxy test fails before the fix:
the HTTP/1 upstream receives two Cookie fields instead of one. HTTP/2 permits
split cookie fields, but requires semicolon-space concatenation before forwarding
them to HTTP/1 or an application. [RFC 9113 §8.2.3](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.3).

The correction joins request cookie bytes in order after hop/identity filtering.
It preserves repeated cookie names and values, keeps response Set-Cookie fields
separate, and adds no secret logging, dependency, unsafe code or relaxed limit.
The strengthened existing test passes over both TCP and Unix upstreams, retaining
all upload/header/response assertions. Default validation passes: 202 Rust tests,
41 Python tests, format, strict Clippy, ten owned roots and compiler unsafe
negative control, plus release build. Eleven existing external fixtures remain
ignored in this run; their older results are not relabeled as current passes.

## Live confirmation

All five selected private frontends receive this build, with their old binaries/
manifests retained for inverse. These binary updates require no Apache reload.
All return ready at generation 1, disabled at boot, with the expected running
executable hash, passing installed manifests and expected TLS root responses.
The unselected earlier native PHP profile retains its historical executable.

One remaining-profile deployment helper checks status with the wrong service
identity. Its guarded inverse restores the prior binary/manifest for that unit;
the corrected attempt observes the actual service users and passes. Preserve
both records; no socket/control permission or security check is relaxed.

The owner confirms login now succeeds through Zubio. In the same Brave session,
one uniquely named disposable 65-byte file uploads, downloads with an exact byte
hash match, renames persistently across reload, and is deleted from the active
folder. Other account files remain untouched. Normal Nextcloud trash semantics
apply; no permanent trash purge or external sync-client test is claimed.

Protected validation/deployment and browser workflow records are under
`private/mvp-cookie-fix-20261031/` and `private/mvp-brave-uat-20261031/`.
Current owner access/closure instructions are in the latter's `CURRENT_ACCESS.md`.
Brave is the selected browser going forward. Nobox launches regular Brave; it
does not recognize the validated dedicated desktop entry. This isolated profile
uses a direct owned launch, scoped trust/routing, then nobox window controls.
No personal browser stores are inspected or edited; global trust, hosts file and
public routing stay unchanged.
