#!/usr/bin/env python3
"""Fill the default anonymous spool budget in a disposable loopback fixture.

Run under a fresh user service with MemoryHigh=768M, MemoryMax=1G and
CPUWeight=100 to qualify the supplied default-profile resource envelope.
"""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

from benchmark_daemon import control, resources


def cgroup():
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            return Path("/sys/fs/cgroup") / line[3:].lstrip("/")
    raise RuntimeError("cgroup v2 accounting is required")


def events(root):
    return {key: int(value) for key, value in
            (line.split() for line in (root / "memory.events").read_text().splitlines())}


def qualify(binary, workers=1, tarpits=False, agent_serving=False):
    group = cgroup()
    if (group / "memory.max").read_text().strip() != str(1024**3):
        raise RuntimeError("run in a fresh cgroup with MemoryMax=1G")
    if (group / "memory.high").read_text().strip() != str(768 * 1024**2):
        raise RuntimeError("run in a fresh cgroup with MemoryHigh=768M")
    before = events(group)
    held = []
    clients = []
    stop = threading.Event()
    result = {}
    with tempfile.TemporaryDirectory(prefix="zubio-budget-qualification-") as temporary:
        directory = Path(temporary)
        script = directory / "index.php"
        script.write_text("<?php /* inert fixture; no PHP process is run */")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(128)
            listener.settimeout(0.1)

            def hold_backend():
                while not stop.is_set():
                    try:
                        sock, _ = listener.accept()
                        held.append(sock)
                    except TimeoutError:
                        pass

            thread = threading.Thread(target=hold_backend, daemon=True)
            thread.start()
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            agent_policy = ""
            agent_routes = ""
            if agent_serving:
                public = directory / "public"
                (public / "docs").mkdir(parents=True)
                (public / "docs" / "page.html").write_text("<html>ordinary HTML</html>")
                (public / "docs" / "page.md").write_text("# Compact agent fixture\n")
                paths = " ".join(json.dumps("/docs/" + "x" * 195) for _ in range(32))
                agent_policy = f'''    agent_policy {{
        title "Agent resource qualification"
        markdown_paths {paths}
    }}
'''
                agent_routes = f'''    route /docs {{
        static {json.dumps(str(public))} {{
            utf8_text true
            representation {{
                markdown_variants true
            }}
        }}
    }}
'''
            config = directory / "zubio.conf"
            tarpit_policy = (
                "    tarpit {\n        concurrency 64\n        per_peer 1\n        buffered_bytes 16777216\n        max_duration_seconds 60\n        drip_interval_seconds 10\n        reputation_entries 8192\n    }\n"
                if tarpits else ""
            )
            tarpit_routes = (
                "    exact /trap {\n        tarpit\n    }\n    exact /.env {\n        tarpit tag_peer\n    }\n"
                if tarpits else ""
            )
            worker_line = f"    frontend_workers {workers}\n" if workers != 1 else ""
            config.write_text(f'''schema 1
runtime {{
    directory {json.dumps(str(directory))}
{worker_line}}}
logging {{
    access false
}}
limits {{
    shutdown_timeout_seconds 2
{tarpit_policy}}}
listener qualification 127.0.0.1:{port}
upstream inert-fpm fastcgi {{
    tcp 127.0.0.1:{listener.getsockname()[1]}
    pool {{
        connections 1
        waiting_requests 32
        wait_timeout_seconds 60
        reuse false
        idle_connections 0
    }}
}}
site audit.test {{
    origin "http://audit.test"
{agent_policy}    route / {{
        fastcgi inert-fpm {{
            script {json.dumps(str(script))}
            script_name "/index.php"
            request_buffering true
        }}
    }}
{tarpit_routes}{agent_routes}}}
''')
            with (directory / "stderr").open("xb") as stderr:
                child = subprocess.Popen([str(binary), "run", "--config", str(config)],
                                         stdout=subprocess.DEVNULL, stderr=stderr)
                try:
                    deadline = time.monotonic() + 10
                    while not (directory / "control.sock").exists():
                        if child.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError("budget fixture failed startup")
                        time.sleep(0.01)
                    chunk = b"x" * 65536
                    started = time.monotonic()
                    tarpit_prefill = None
                    agent_prefill = None
                    if agent_serving:
                        bodies = {}
                        for path in ("/llms.txt", "/docs/page.html"):
                            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                            try:
                                connection.request("GET", path, headers={"Host": "audit.test", "Accept": "text/markdown"})
                                response = connection.getresponse()
                                body = response.read()
                                if response.status != 200 or not body.startswith(b"# "):
                                    raise RuntimeError("agent resource fixture returned unexpected content")
                                bodies[path] = len(body)
                            finally:
                                connection.close()
                        settle = time.monotonic() + 3
                        while True:
                            status = control(directory)
                            if not status["connections"] and not status["active_requests"]:
                                break
                            if time.monotonic() >= settle:
                                raise RuntimeError("agent prefill did not settle")
                            time.sleep(0.005)
                        if any(status[key] for key in ("upstream_connections", "spool_reserved_bytes", "spool_uploads_active", "blocking_tasks_active", "buffer_reserved_bytes")):
                            raise RuntimeError("agent prefill retained application/storage admission")
                        agent_prefill = {"body_bytes": bodies, "status": status}
                    if tarpits:
                        # Unique local peers fill the global bounded table;
                        # these addresses never carry the ordinary FPM uploads.
                        for index in range(8192):
                            peer = f"127.1.{index // 256}.{index % 256}"
                            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3,
                                                                    source_address=(peer, 0))
                            try:
                                connection.request("HEAD", "/.env", headers={"Host": "audit.test"})
                                response = connection.getresponse()
                                if response.status != 403 or response.read():
                                    raise RuntimeError("canary fixture returned unexpected data")
                            finally:
                                connection.close()
                        for index in range(64):
                            sock = socket.socket()
                            sock.settimeout(3)
                            sock.bind((f"127.2.0.{index + 1}", 0))
                            sock.connect(("127.0.0.1", port))
                            clients.append(sock)
                            sock.sendall(b"GET /trap HTTP/1.1\r\nHost: audit.test\r\n\r\n")
                            header = bytearray()
                            while not header.endswith(b"\r\n\r\n"):
                                byte = sock.recv(1)
                                if not byte or len(header) >= 32768:
                                    raise RuntimeError("tarpit fixture response did not arrive")
                                header.extend(byte)
                            if not header.startswith(b"HTTP/1.1 403 "):
                                raise RuntimeError("tarpit admission failed")
                        tarpit_prefill = control(directory)
                        if tarpit_prefill["tarpit"]["active"] != 64 or tarpit_prefill["tarpit"]["reputation_entries"] != 8192:
                            raise RuntimeError("tarpit prefill did not reach requested occupancy")
                        if any(tarpit_prefill[key] for key in ("active_requests", "upstream_connections", "spool_reserved_bytes", "spool_uploads_active", "blocking_tasks_active")):
                            raise RuntimeError("synthetic requests consumed ordinary/upstream/storage admission")
                    for count in range(32):
                        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                        clients.append(sock)
                        sock.sendall(b"POST /index.php HTTP/1.1\r\nHost: audit.test\r\nContent-Length: 16777216\r\n\r\n")
                        for _ in range(256):
                            sock.sendall(chunk)
                        deadline = time.monotonic() + 5
                        while control(directory)["spool_uploads_active"] < count + 1:
                            if time.monotonic() >= deadline:
                                raise RuntimeError("spool admission did not reach requested occupancy")
                            time.sleep(0.01)
                    # Allow the final upload's queued disk write to finish.
                    deadline = time.monotonic() + 5
                    while control(directory)["blocking_tasks_active"]:
                        if time.monotonic() >= deadline:
                            raise RuntimeError("spool writes did not settle")
                        time.sleep(0.01)
                    for peer in range(2, 11):
                        for _ in range(32):
                            sock = socket.socket()
                            sock.settimeout(3)
                            sock.bind((f"127.0.0.{peer}", 0))
                            sock.connect(("127.0.0.1", port))
                            clients.append(sock)
                    time.sleep(0.05)
                    status = control(directory)
                    # A bounded handoff can shed the initial burst before the
                    # memory boundary. Retry slowly from another local peer so
                    # qualification still samples the complete byte envelope.
                    for _ in range(32):
                        if status["buffer_reserved_bytes"] == 64 * 1024**2:
                            break
                        sock = socket.socket()
                        sock.settimeout(3)
                        sock.bind(("127.0.0.11", 0))
                        sock.connect(("127.0.0.1", port))
                        clients.append(sock)
                        time.sleep(0.01)
                        status = control(directory)
                    if status["buffer_reserved_bytes"] != 64 * 1024**2:
                        raise RuntimeError("the full default buffer envelope was not retained")
                    if status["spool_reserved_bytes"] != 512 * 1024**2 or status["spool_uploads_active"] != 32:
                        raise RuntimeError("the full default spool budget was not retained")
                    if status["buffer_reserved_bytes"] > 64 * 1024**2:
                        raise RuntimeError("application buffer quota exceeded")
                    if tarpits:
                        trap = status["tarpit"]
                        if trap["active"] != 64 or trap["reputation_entries"] != 8192:
                            raise RuntimeError("tarpit/reputation envelopes did not remain saturated")
                        if trap["buffer_reserved_bytes"] != 64 * trap["per_stream_buffer_bytes"]:
                            raise RuntimeError("tarpit byte reservations disagree with held streams")
                    after = events(group)
                    if any(after.get(key, 0) != before.get(key, 0) for key in ("high", "max", "oom", "oom_kill")):
                        raise RuntimeError("default-profile memory pressure boundary was crossed")
                    result = {"elapsed_seconds": round(time.monotonic() - started, 3),
                              "daemon": resources(child.pid), "status": status,
                              "tarpit_prefill": tarpit_prefill,
                              "agent_prefill": agent_prefill,
                              "cgroup_memory_current_bytes": int((group / "memory.current").read_text()),
                              "cgroup_memory_peak_bytes": int((group / "memory.peak").read_text()),
                              "cgroup_memory_high_bytes": 768 * 1024**2,
                              "cgroup_memory_max_bytes": 1024**3,
                              "memory_event_deltas": {key: after[key] - before.get(key, 0) for key in after}}
                finally:
                    for sock in clients:
                        sock.close()
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                        raise RuntimeError("budget fixture exceeded its shutdown deadline")
                    stop.set()
                    thread.join(timeout=2)
                    for sock in held:
                        sock.close()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--tarpits", action="store_true", help="also saturate 64 tarpit slots and 8192 reputation entries")
    parser.add_argument("--agent-serving", action="store_true", help="also enable a generated policy and static Markdown variant")
    args = parser.parse_args()
    if not 1 <= args.workers <= 64:
        parser.error("workers must be 1..64")
    binary = args.binary.resolve(strict=True)
    result = {"schema_version": 1, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "frontend_workers": args.workers, "tarpit_stress": args.tarpits, "agent_serving": args.agent_serving, "qualification": qualify(binary, args.workers, args.tarpits, args.agent_serving)}
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(f"Saved budget qualification (tarpit stress={args.tarpits}) to {args.output}")


if __name__ == "__main__":
    main()
