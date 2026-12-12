# Atomic Linux file resolution beneath retained roots

Status: implemented and qualified locally and against a private fidelity fixture.
The complete application/configuration migration remains separate work.

## Resolution policy

Linux capability-relative reads in `src/source.rs` use the existing safe rustix
`openat2` API with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS`.
The kernel resolves the complete relative path beneath the retained root in one
operation. Application code does not replace a failed lookup with a weaker path
walk. File opens retain NONBLOCK, CLOEXEC and NOFOLLOW; trailing separators still
require a directory. Callers check descriptor type before reading file bytes.
Empty relative paths clone the retained directory capability.

Ordinary roots are opened from the filesystem root with the same kernel policy.
Private namespaces retain their ancestor ownership/write checks and probe the
constrained operation before activation. Static and local PHP-script preflight
use these capabilities. Static generation construction opens the configured path
through the confined resolver; canonical paths only inform secret/runtime
boundary checks and never choose a different directory to serve.

The former component opens rejected symlinks, but could retain an intermediate
directory capability after that child moved outside the serving root. The kernel
boundary addresses whole-path confinement during resolution. Retained serving
roots intentionally remain bound to their opened inode when an administrator
replaces their pathname. This is not a snapshot of file contents or an atomic
execute-the-verified-FD guarantee for external PHP-FPM.

Linux needs an available, permitted openat2 implementation (introduced in 5.6;
vendor backports can also supply it). Unsupported/filtered syscalls and uncertain
resolution fail closed. Non-Linux retains component resolution and has no claim
of this Linux kernel guarantee. Mount traversal is allowed so approved read-only
bind mounts work; NO_XDEV is intentionally absent.
[Linux openat2 documentation](https://man7.org/linux/man-pages/man2/openat2.2.html).

## Operational effects

Resolve configured root aliases to explicit approved real target paths before
deployment. Do not disable confinement or widen filesystem permissions to repair
a failed preflight. Ancestor symlinks now fail with a forbidden lookup rather
than sometimes presenting as not-a-directory. A request can fit its HTTP target
budget while exceeding the kernel's path lookup limit; that static resource is 404
and must not become PHP fallback. Targets above the configured HTTP budget remain
414. No retry loop is added for resolution races or denial.

Filesystem jobs keep the existing blocking quota and physical cancellation
accounting. The change adds no crate or feature and removes per-component
open/duplicate operations from ordinary Linux request-path resolution. Throughput
and process budgets still need release/workload measurement.

## Qualification

Unit cases cover normal/invalid relative paths, trailing file slashes, proc-fd
magic links, retained roots and 20000 opens during controlled child-directory
renames. The outside canary exists only while its parent is outside the root;
the fixture waits for in-flight reads before restoring that parent. Static-root
alias preflight and existing static/PHP/Markdown/route/index guards are exercised.
Kernel path-limit failures also verify zero controller acquisitions.

On fidelity, the exact recorded debug daemon/operator ran only a controlled
loopback fixture under UID 969/GID 968, capability set 0, NoNewPrivileges and four
frontend workers. The sandbox used the standard service syscall group. Doctor
passed with openat2 allowed and failed when it was explicitly denied. Requests
for a real file, final/ancestor symlinks, parent escape and a missing path produced
the expected 200/403/403/400/404 without exposing the outside canary. The transient
server stopped afterward; public Apache stayed active and public Zubio inactive.
These checks do not qualify actual sites, upstreams or a release cutover.
