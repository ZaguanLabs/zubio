# Subprocess fixture descriptor handoffs

Status: implemented; full integration qualification recorded in PROGRESS.md.
The lock coordinates test setup within each integration-test process.

A forked child inherits references to its parent's open descriptors. Marking a
descriptor close-on-exec closes it when exec completes, so another child can
still retain it during process creation. [Linux fork(2)](https://man7.org/linux/man-pages/man2/fork.2.html),
[execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html).

The integration fixtures reserve a TCP listener, write configuration, close the
reservation and launch a process which binds the same address. Concurrent
subprocess creation in the parent can copy that listener before it is closed.
The intended server then receives EADDRINUSE even with distinct selected port
numbers. A probe can also connect to the inherited reservation and report a
listener ready before the intended server has actually bound it.

Moving reservations outside the automatic ephemeral allocator addresses a
separate allocation window. It does not eliminate inherited references. The
additional process lock covers reservation creation through the synchronous
spawn/exec handshake, including other OpenSSL/CLI/source-server subprocesses in
that integration binary. Opaque guard tokens are required by reservation and
source-process helpers. Release the lock before request traffic/readiness work
where the launch sequence permits; server request workloads remain concurrent.
The backend-refusal test also waits for outstanding launch handshakes before
rebinding its stopped socket. No startup retry hides a failed bind.

The real FPM fixture now requires a successful Unix socket connection, matching
its TCP readiness level, instead of treating socket-file existence as proof of
a listening backend. EOF probes do not execute application PHP. Stale or
not-yet-listening paths no longer satisfy that fixture check.

The lock is test-only and uses safe standard-library synchronization. Product
startup does not retry occupied addresses or serialize unrelated connections.
An external process can still claim a released port; that remains a visible test
failure with the fixture's startup log. No production configuration, process,
sysctl or resource limit is changed.
