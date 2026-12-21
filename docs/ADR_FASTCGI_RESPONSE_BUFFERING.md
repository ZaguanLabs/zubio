# Explicit complete FastCGI response buffering

Native FastCGI routes may opt into `response_buffering = {}`. Omission preserves
incremental delivery, including event streams. Migrating an Apache route does
not establish that waiting for the entire response is compatible with its
application. The deployment profile must select buffering for each PHP entry.

The default policy reserves 64 KiB of memory, permits up to 16 MiB of response
data and gives upstream acquisition, headers, collection and final preparation
one 60-second absolute deadline. Configuration can set `memory_bytes` (1 byte
through 8 MiB), `max_bytes` (at least the memory threshold, within the shared
spool budget) and `timeout_seconds` (1 through 3600). Large download routes need
explicit ceilings. Buffering delays first-byte delivery and computes a final
Content-Length; it changes flush/SSE behavior and must be tested per application.

First acquire the [peer's response slot](CONFIGURATION.md#fastcgi-peer-limits-and-queueing)
when the peer has a separate ceiling. A contended slot uses the same waiter
capacity and remaining queue time as upload and socket admission. The absolute
response deadline starts before this wait. The request keeps any existing
upload spool charged and releases its queue place on cancellation.

Before acquiring an upstream, reserve a global buffered-response slot, the memory
threshold and bounded parsing/I/O workspace. `limits.fpm_buffered_responses`
defaults to 32 and includes responses being delivered from either memory or disk.
Crossing the memory threshold reserves the full configured response ceiling from
the same aggregate `limits.spool_bytes` used by request spools, then spills to an
anonymous 0600 O_TMPFILE. Reservations are conservative ceilings, not measured
filesystem blocks. Request and response reservations can compete; capacity must
cover simultaneous uploads and downloads. A response ceiling may exceed 4 GiB;
the reservation uses bounded chunks without narrowing the total to u32.

`runtime.spool_directory` optionally separates spool storage from the control
socket directory. It must already exist, be service-owned 0700, permit confined
directory descriptor resolution and support O_TMPFILE. Omission uses
`runtime.directory` as before. Both paths must remain outside every static or
static-fallback root. Preflight checks paths/access without creating files;
generation preparation pins the descriptor and probes anonymous creation.
Changing the path requires restart. Provision a dedicated disk directory and
explicit service write access for large bodies. `/run` and other tmpfs storage
count against cgroup memory; moving the path alone does not qualify disk capacity,
storage latency or resource limits. The request spool file ceiling now permits
up to 2 GiB; its default remains 16 MiB and body/admission caps still apply.

Validate the entire FastCGI output, declared length and successful END_REQUEST
before publishing any response. Close both upstream halves before handing stored
data to the downstream transport. A stalled reader therefore retains only its
bounded response storage/admission, not the PHP connection. HEAD/bodyless
responses retain their existing bounded terminal validation and metadata rules.
Malformed or oversized output returns 502, quota rejection 503, storage failure
507 and absolute response expiry 504 while headers remain uncommitted.

Physical storage jobs own the file, bytes and all associated reservations after
async cancellation. File replay uses the shared blocking quota; transported
memory chunks retain their memory permits until their last clone drops. Stream
reset, rejected preparation and shutdown release resources when their physical
owners finish, rather than merely when an awaiting future is dropped.

This does not add reusable FastCGI connections, multiplexing or retries. The
existing fresh-connection policy remains. Complete input isolation still requires
`request_buffering=true`; known-length input otherwise streams. Request spools
still use disk from the first byte. Ordinary HTTP proxy responses retain bounded
streaming. These boundaries and application-specific streaming needs remain
separate production migration gates.
