#!/usr/bin/env python3
"""Isolated HTTP/1 daemon microbenchmark; never contacts configured services.

Use a trusted local release binary. Results include Python client/backend costs
and are observations on this host, not a production capacity qualification.
"""

import argparse
import concurrent.futures
import hashlib
import http.client
import http.server
import json
import multiprocessing
import ssl
import os
from pathlib import Path
import platform
import socket
import socketserver
import statistics
import subprocess
import tempfile
import threading
import time

class BenchmarkFailure(RuntimeError):
    """Retain bounded fixture evidence before temporary process cleanup."""

    def __init__(self, evidence):
        super().__init__(evidence["error"])
        self.evidence = evidence


BODY = b"z" * 4096


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        if self.connection.family == socket.AF_INET:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *_args):
        pass


class TcpServer(http.server.ThreadingHTTPServer):
    request_queue_size = 128


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 128


def control(directory):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2)
        sock.connect(str(directory / "control.sock"))
        sock.sendall(b"status\n")
        chunks = []
        while chunk := sock.recv(65536):
            chunks.append(chunk)
        return json.loads(b"".join(chunks))


def resources(pid):
    proc = Path("/proc") / str(pid)
    # The executable name has no spaces; fields after ')' are still used so
    # this remains valid if the supplied binary is renamed.
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    status = {}
    for line in (proc / "status").read_text().splitlines():
        name, _, value = line.partition(":")
        status[name] = value.strip().split()[0]
    frontend_cpu = {}
    for task in (proc / "task").iterdir():
        try:
            name = (task / "comm").read_text().strip()
            if name.startswith("zubio-front-"):
                ticks = (task / "stat").read_text().rsplit(")", 1)[1].split()
                frontend_cpu[name] = (int(ticks[11]) + int(ticks[12])) / os.sysconf("SC_CLK_TCK")
        except FileNotFoundError:
            pass
    return {
        "frontend_cpu_seconds": frontend_cpu,
        "cpu_seconds": (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
        "rss_kib": int(status["VmRSS"]),
        "lifetime_peak_rss_kib": int(status["VmHWM"]),
        "threads": int(status["Threads"]),
        "fds": len(list((proc / "fd").iterdir())),
    }


class TLSConnection(http.client.HTTPConnection):
    def __init__(self, port, certificate):
        super().__init__("127.0.0.1", port, timeout=10)
        self.context = ssl.create_default_context(cafile=certificate)
        self.context.set_alpn_protocols(["http/1.1"])
    def connect(self):
        raw = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        try:
            self.sock = self.context.wrap_socket(raw, server_hostname="audit.test")
        except BaseException:
            raw.close()
            raise
        if self.sock.session_reused:
            raise RuntimeError("full-handshake fixture unexpectedly resumed TLS")


def workload(port, path, count, certificate=None, fresh=False):
    samples = []
    connection = TLSConnection(port, certificate) if certificate else http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        for _ in range(count):
            started = time.perf_counter()
            headers = {"Host": "audit.test"}
            if fresh:
                headers["Connection"] = "close"
            connection.request("GET", path, headers=headers)
            if fresh:
                # getresponse() closes the connection immediately for a Close
                # response, before its body is read. Keep ownership of this
                # fresh socket until body validation and TLS close_notify finish.
                response = http.client.HTTPResponse(connection.sock, method="GET")
                response.begin()
            else:
                response = connection.getresponse()
            body = response.read()
            if response.status != 200 or body != BODY:
                raise RuntimeError(f"benchmark {path} response failed validation: status={response.status}, bytes={len(body)}")
            if fresh:
                if certificate:
                    connection.sock.unwrap().close()
                    connection.sock = None
                connection.close()
            samples.append((time.perf_counter() - started) * 1000)
    finally:
        connection.close()
    return samples


def client_group(port, path, counts, certificate, fresh):
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(counts)) as executor:
        futures = [executor.submit(workload, port, path, count, certificate, fresh) for count in counts]
        return [sample for future in futures for sample in future.result()]


def percentile(samples, fraction):
    return sorted(samples)[min(len(samples) - 1, int(len(samples) * fraction))]


def wait_idle(directory):
    deadline = time.monotonic() + 5
    while True:
        status = control(directory)
        if status["connections"] == 0 and status["active_requests"] == 0:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError("benchmark frontend resources did not drain")
        time.sleep(0.01)


def benchmark(binary, count, concurrencies, workers=1, processes=1, tls=False, fresh=False, handlers=("static", "tcp", "unix"), legacy=False):
    rows = []
    with tempfile.TemporaryDirectory(prefix="zubio-daemon-benchmark-") as temporary:
        directory = Path(temporary)
        runtime_options = f"    blocking_tasks {max(16,max(concurrencies))}\n" + ("" if legacy else f"    frontend_workers {workers}\n    worker_queue_capacity 256\n")
        peer_limit = max(32, max(concurrencies) * 2)
        certificate = None
        tls_site = ""
        if tls:
            certificate = str(directory / "tls.pem")
            subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes","-days","1","-subj","/CN=audit.test","-addext","subjectAltName=DNS:audit.test","-addext","basicConstraints=critical,CA:FALSE","-keyout",str(directory / "tls.key"),"-out",certificate],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            tls_site = f"    tls {{\n        certificate {json.dumps(certificate)}\n        key {json.dumps(str(directory / 'tls.key'))}\n    }}\n"
        root = directory / "public"
        root.mkdir()
        (root / "blob").write_bytes(BODY)
        tcp = TcpServer(("127.0.0.1", 0), Handler)
        unix_path = directory / "backend.sock"
        unix = UnixServer(str(unix_path), Handler)
        servers = [tcp, unix]
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
        for thread in threads:
            thread.start()
        child = None
        try:
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            config = directory / "zubio.conf"
            https_flag = " https" if tls else ""
            pool_cap = max(32, max(concurrencies))
            config.write_text(f'''schema 1
runtime {{
    directory {json.dumps(str(directory))}
{runtime_options}}}
limits {{
    per_peer_connections {peer_limit}
    per_peer_requests {peer_limit}
    handshakes {pool_cap}
    buffered_bytes 134217728
}}
logging {{
    access false
}}
listener benchmark 127.0.0.1:{port}{https_flag}
upstream tcp http {{
    authority "audit.test"
    tcp 127.0.0.1:{tcp.server_port}
    pool {{
        connections {pool_cap}
        waiting_requests {pool_cap}
    }}
}}
upstream unix http {{
    authority "audit.test"
    unix {json.dumps(str(unix_path))}
    pool {{
        connections {pool_cap}
        waiting_requests {pool_cap}
    }}
}}
site audit.test {{
    origin "{'https' if tls else 'http'}://audit.test"
{tls_site}    route / {{
        static {json.dumps(str(root))}
    }}
    route /tcp {{
        proxy tcp
    }}
    route /unix {{
        proxy unix
    }}
}}
''')
            with (directory / "stderr").open("xb") as stderr:
                child = subprocess.Popen([str(binary), "run", "--config", str(config)],
                                         stdout=subprocess.DEVNULL, stderr=stderr)
                deadline = time.monotonic() + 10
                while True:
                    if child.poll() is not None:
                        raise RuntimeError("isolated daemon failed startup")
                    try:
                        if control(directory)["ready"]:
                            break
                    except (OSError, ValueError):
                        pass
                    if time.monotonic() >= deadline:
                        raise TimeoutError("isolated daemon did not become ready")
                    time.sleep(0.01)
                with concurrent.futures.ProcessPoolExecutor(max_workers=processes, mp_context=multiprocessing.get_context("spawn")) as executor:
                    for name in handlers:
                        path = {"static": "/blob", "tcp": "/tcp", "unix": "/unix"}[name]
                        [future.result() for future in [executor.submit(client_group, port, path, [64 // processes + (i < 64 % processes)], certificate, fresh) for i in range(processes)]]
                        wait_idle(directory)
                        for concurrency in concurrencies:
                            before = resources(child.pid)
                            start = time.perf_counter()
                            quotient, remainder = divmod(count, concurrency)
                            counts = [quotient + (i < remainder) for i in range(concurrency)]
                            groups = [counts[i::min(processes, concurrency)] for i in range(min(processes, concurrency))]
                            futures = [executor.submit(client_group, port, path, group, certificate, fresh) for group in groups]
                            samples = [sample for future in futures for sample in future.result()]
                            elapsed = time.perf_counter() - start
                            wait_idle(directory)
                            after = resources(child.pid)
                            rows.append({
                                "handler": name, "concurrency": concurrency,
                                "requests": len(samples), "elapsed_seconds": round(elapsed, 6),
                                "requests_per_second": round(len(samples) / elapsed, 1),
                                "median_ms": round(statistics.median(samples), 3),
                                "p95_ms": round(percentile(samples, 0.95), 3),
                                "p99_ms": round(percentile(samples, 0.99), 3),
                                "daemon_cpu_seconds": round(after["cpu_seconds"] - before["cpu_seconds"], 3),
                                "frontend_cpu_seconds": {name: round(value - before["frontend_cpu_seconds"].get(name, 0), 3) for name, value in after["frontend_cpu_seconds"].items()},
                                "resources_after": after,
                                "outcome_counters": {key: value for key, value in control(directory).items() if key in (
                                    "requests", "completed", "rejected", "partial", "handoff_rejected",
                                    "accept_errors", "accept_resource_errors", "connections", "active_requests",
                                )},
                            })
                status = control(directory)
                if status["rejected"] or status["partial"]:
                    raise RuntimeError("benchmark had rejected or partial requests")
                expected = len(handlers) * (64 + count * len(concurrencies))
                if status["requests"] != expected or status["completed"] != expected:
                    raise RuntimeError("benchmark request/completion counters disagree with validated responses")
                if not legacy and (status["worker_failed"] or status["frontend_workers"] != workers or any(worker["active"] or worker["queued"] for worker in status["workers"])):
                    raise RuntimeError("benchmark worker state did not return to idle")
                return {"scenarios": rows, "status_after": status}
        except Exception as error:
            evidence = {
                "error_type": type(error).__name__, "error": str(error)[:2048],
                "frontend_workers": workers, "scenarios": rows,
                "daemon_exit": child.poll() if child is not None else None,
            }
            try:
                evidence["status_after"] = control(directory)
            except (OSError, ValueError) as status_error:
                evidence["status_error_type"] = type(status_error).__name__
            log = directory / "stderr"
            if log.is_file():
                with log.open("rb") as source:
                    evidence["daemon_stderr"] = source.read(8192).decode("utf-8", errors="replace")
            raise BenchmarkFailure(evidence) from error
        finally:
            if child is not None:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
            for server in servers:
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--requests", type=int, default=1024)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 8, 32])
    parser.add_argument("--workers", type=int, nargs="+", default=[1])
    parser.add_argument("--processes", type=int, default=1)
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--fresh-connections", action="store_true")
    parser.add_argument("--handlers", nargs="+", choices=["static", "tcp", "unix"], default=["static", "tcp", "unix"])
    parser.add_argument("--legacy-runtime", action="store_true", help="omit worker settings for pre-sharding baseline binaries")
    args = parser.parse_args()
    if not 32 <= args.requests <= 100000 or any(c < 1 or c > min(128, args.requests) for c in args.concurrency):
        parser.error("use 32..100000 requests and 1..128 concurrent clients")
    if any(w < 1 or w > 64 for w in args.workers) or not 1 <= args.processes <= 8 or (args.legacy_runtime and args.workers != [1]):
        parser.error("use 1..64 workers, 1..8 driver processes, and only worker=1 for legacy binaries")
    if any(2 * workers + max(16, max(args.concurrency)) + 4 > 256 for workers in args.workers):
        parser.error("combined worker/blocking profile exceeds the native thread budget")
    if args.output.exists():
        parser.error("output already exists; choose a new evidence path")
    binary = args.binary.resolve(strict=True)
    runs = []
    failure = None
    try:
        for workers in args.workers:
            runs.append({"frontend_workers": workers, **benchmark(binary, args.requests, args.concurrency, workers, args.processes, args.tls, args.fresh_connections, args.handlers, args.legacy_runtime)})
    except BenchmarkFailure as error:
        failure = error.evidence
    result = {
        "schema_version": 2, "passed": failure is None, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "platform": platform.system(), "machine": platform.machine(),
        "logical_cpus": os.cpu_count(), "body_bytes": len(BODY),
        "protocol": "HTTP/1.1", "tls": args.tls, "fresh_connections": args.fresh_connections, "access_logging": False,
        "fresh_connection_close_header": args.fresh_connections,
        "graceful_tls_teardown": args.tls and args.fresh_connections,
        "latency_includes_fresh_teardown": args.fresh_connections,
        "driver_processes": args.processes, "legacy_runtime": args.legacy_runtime,
        "limits": {"buffered_bytes":134217728,"per_peer_connections":max(32,max(args.concurrency)*2),"per_peer_requests":max(32,max(args.concurrency)*2),"blocking_tasks":max(16,max(args.concurrency)),"handshakes":max(32,max(args.concurrency)),"pool_connections":max(32,max(args.concurrency)),"pool_waiters":max(32,max(args.concurrency)),"worker_queue_capacity":None if args.legacy_runtime else 256}, "python": platform.python_version(),
        "runs": runs,
        **(runs[0] if len(runs)==1 and failure is None else {}),
        **({"failure": failure} if failure is not None else {}),
    }
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write((json.dumps(result, indent=2) + "\n").encode())
    if failure is not None:
        print(f"Saved failed benchmark evidence to {args.output}")
        raise SystemExit(1)
    print(f"Saved {sum(len(run['scenarios']) for run in runs)} validated scenarios to {args.output}")


if __name__ == "__main__":
    main()
