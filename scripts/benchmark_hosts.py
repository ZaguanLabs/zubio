#!/usr/bin/env python3
"""Fixed-rate HTTP/1.1 load on synthetic sites and disposable loopback backends."""

import argparse
import collections
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import math
import multiprocessing
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

if __package__:
    from .benchmark_daemon import Handler, TcpServer, UnixServer, control, resources, wait_idle
else:
    from benchmark_daemon import Handler, TcpServer, UnixServer, control, resources, wait_idle


LANES = 6
SLOW_RATE = 10
DELAY = 0.020


def host(index):
    return f"site{index}.example.test"


def kind(index):
    return ("static", "tcp", "unix")[index % 3]


def payload(name, handler):
    # A wrong site or backend must fail even when the response length matches.
    return f"{name} {handler}\n".encode().ljust(4096, b"x")


class Backend(Handler):
    def do_GET(self):
        if self.path == "/slow":
            time.sleep(DELAY)
        elif self.path == "/hold":
            self.server.entered.set()
            if not self.server.release.wait(timeout=5):
                self.send_error(504)
                return
        data = payload(self.headers.get("X-Forwarded-Host"), self.server.handler)
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def configuration(directory, sites, workers, port, tcp, unix):
    text = [f'''schema 1
runtime {{
    directory {json.dumps(str(directory))}
    frontend_workers {workers}
}}
logging {{ access false }}
listener test 127.0.0.1:{port}
''']
    for name, endpoint in (("tcp", f"tcp 127.0.0.1:{tcp}"), ("unix", f"unix {json.dumps(str(unix))}")):
        text.append(f'''upstream {name} http {{
    authority "backend.test"
    {endpoint}
    pool {{ idle_connections 1 }}
}}
''')
    for index in range(sites):
        name = host(index)
        handler = kind(index)
        if handler == "static":
            root = directory / name
            root.mkdir()
            (root / "blob").write_bytes(payload(name, handler))
            action = f"static {json.dumps(str(root))}"
        else:
            action = f"proxy {handler}"
        text.append(f'''site "{name}" {{
    origin "http://{name}"
    route / {{ {action} }}
}}
''')
    return "".join(text)


def get(client, index, path="/blob"):
    name = host(index)
    client.request("GET", path, headers={"Host": name})
    response = client.getresponse()
    body = response.read(4097)
    if response.status != 200:
        return str(response.status)
    if body != payload(name, kind(index)):
        return "wrong_body"
    return "ok"


def connection(port):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=3)


def lane(port, sites, number, rate, duration, start):
    slow = number == LANES
    frequency = SLOW_RATE if slow else rate
    period = 1 / frequency
    offset = 0 if slow else period * number / LANES
    results = collections.Counter()
    latency = collections.defaultdict(list)
    with contextlib.closing(connection(port)) as client:
        for i in range(frequency * duration):
            index = 2 if slow else (i + number * sites // LANES) % sites
            due = start + offset + i * period
            remaining = due - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            if time.monotonic() - due >= period:
                results["missed"] += 1
                continue
            try:
                result = get(client, index, "/slow" if slow else "/blob")
            except (OSError, http.client.HTTPException):
                result = "io_error"
            results[result] += 1
            if result == "ok":
                latency["slow" if slow else kind(index)].append((time.monotonic() - due) * 1000)
            else:
                client.close()
    return results, latency


def summarize(results):
    counts = collections.Counter()
    latencies = collections.defaultdict(list)
    for outcomes, samples in results:
        counts.update(outcomes)
        for key, values in samples.items():
            latencies[key].extend(values)
    timings = {}
    for handler, values in latencies.items():
        values.sort()
        timings[handler] = {"count": len(values), **{
            f"p{p}_ms": round(values[math.ceil(len(values) * p / 100) - 1], 3)
            for p in (50, 95, 99)
        }}
    return {"outcomes": dict(counts), "latency_from_schedule": timings}


def phase(executor, pid, port, args, directory, rate):
    wait_idle(directory)
    prior = control(directory)
    start = time.monotonic() + 0.25
    jobs = [executor.submit(lane, port, args.sites, n, rate, args.seconds, start)
            for n in range(LANES + 1)]
    before = resources(pid)
    row = summarize(job.result(timeout=args.seconds + 8) for job in jobs)
    elapsed = time.monotonic() - start
    wait_idle(directory)
    after = resources(pid)
    live = control(directory)
    delta = {key: live[key] - prior[key] for key in
             ("requests", "completed", "partial", "rejected", "handoff_rejected")}
    offered = LANES * rate + SLOW_RATE
    count = offered * args.seconds
    ok = row["outcomes"].get("ok", 0)
    cpu = after["cpu_seconds"] - before["cpu_seconds"]
    row.update(offered_per_second=offered, scheduled=count, elapsed_seconds=round(elapsed, 4),
               counters=delta, cpu_us_per_success=round(cpu * 1e6 / ok, 2) if ok else None,
               resources_after=after, idle_upstreams=live["upstream_connections"],
               reserved_bytes=live["buffer_reserved_bytes"])
    row["responses_valid"] = (
        ok > 0 and sum(row["outcomes"].values()) == count
        and ok + row["outcomes"].get("missed", 0) == count
        and delta == dict(requests=ok, completed=ok, partial=0, rejected=0, handoff_rejected=0)
        and not live["worker_failed"] and live["frontend_workers"] == args.workers
    )
    row["passed"] = row["responses_valid"] and ok == count
    return row


def verify_reload(directory, port, server):
    # Retain an old generation while verifying a new connection after publication.
    with contextlib.closing(connection(port)) as old, concurrent.futures.ThreadPoolExecutor(1) as pool:
        pending = pool.submit(get, old, 2, "/hold")
        try:
            if not server.entered.wait(timeout=3):
                raise RuntimeError("no in-flight backend request")
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(3)
                sock.connect(str(directory / "control.sock"))
                started = time.monotonic()
                sock.sendall(b"reload\n")
                with sock.makefile("rb") as stream:
                    response = json.load(stream)
                elapsed = time.monotonic() - started
            with contextlib.closing(connection(port)) as new:
                if not response["reloaded"] or get(new, 0) != "ok":
                    raise RuntimeError("new generation check failed")
        finally:
            server.release.set()
        if pending.result() != "ok":
            raise RuntimeError("old generation did not finish")
    wait_idle(directory)
    return round(elapsed * 1000, 3)


def run(args, report):
    with tempfile.TemporaryDirectory(prefix="zubio-hosts-") as tmp, contextlib.ExitStack() as stack:
        directory = Path(tmp)
        unix_path = directory / "backend.sock"
        tcp = stack.enter_context(TcpServer(("127.0.0.1", 0), Backend))
        unix = stack.enter_context(UnixServer(str(unix_path), Backend))
        for server, label in ((tcp, "tcp"), (unix, "unix")):
            server.handler = label
            server.entered = threading.Event()
            server.release = threading.Event()
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
            config = directory / "zubio.conf"
            config.write_text(configuration(directory, args.sites, args.workers, port, tcp.server_port, unix_path))
        log = stack.enter_context((directory / "stderr").open("xb"))
        child = subprocess.Popen([args.binary, "run", "--config", config], stdout=subprocess.DEVNULL, stderr=log)
        try:
            deadline = time.monotonic() + 10
            while True:
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("daemon failed startup")
                try:
                    if control(directory)["ready"]:
                        break
                except (OSError, ValueError):
                    pass
                time.sleep(0.01)
            with contextlib.closing(connection(port)) as client:
                for index in range(args.sites):
                    if get(client, index) != "ok":
                        raise RuntimeError(f"incorrect warm-up response for site {index}")
            with concurrent.futures.ProcessPoolExecutor(
                LANES + 1, mp_context=multiprocessing.get_context("spawn")
            ) as executor:
                # Start client processes before assigning fixed release times.
                for job in [executor.submit(time.sleep, 0.1) for _ in range(LANES + 1)]:
                    job.result(timeout=10)
                for rate in args.rate:
                    report["phases"].append(phase(executor, child.pid, port, args, directory, rate))
            report["reload_ms"] = verify_reload(directory, port, unix)
            deadline = time.monotonic() + 4
            while True:
                live = control(directory)
                if live["buffer_reserved_bytes"] == 0 and not live["upstream_connections"]:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("reservations remained after reload")
                time.sleep(0.01)
            report["drained"] = resources(child.pid)
            report["passed"] = all(row["passed"] for row in report["phases"])
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            if not report["passed"]:
                with (directory / "stderr").open("rb") as source:
                    report["daemon_stderr"] = source.read(8192).decode("utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--sites", type=int, default=132)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--rate", type=int, nargs="+", default=[100, 250, 500],
                        help="scheduled requests/s per fast client, six clients plus ten slow requests/s")
    parser.add_argument("--seconds", type=int, default=20, help="duration of each rate")
    args = parser.parse_args()
    if not (3 <= args.sites <= 240 and 1 <= args.workers <= 8 and 1 <= args.seconds <= 120
            and len(args.rate) <= 8 and all(1 <= rate <= 1000 for rate in args.rate)):
        parser.error("use 3..240 sites, 1..8 workers, 1..120 seconds and 1..8 rates of 1..1000")
    args.binary = args.binary.resolve(strict=True)
    report = dict(schema_version=1, passed=False,
                  binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  sites=args.sites, workers=args.workers, seconds_per_rate=args.seconds,
                  lanes=LANES, rate_per_lane=args.rate, slow_rate=SLOW_RATE,
                  slow_delay_ms=DELAY * 1000, phases=[])
    with os.fdopen(os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as output:
        try:
            run(args, report)
        except Exception as error:
            report["error"] = f"{type(error).__name__}: {error}"[:2048]
        json.dump(report, output, indent=2)
        output.write("\n")
    print(f"Saved mixed-load evidence to {args.output}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
