#!/usr/bin/env python3
"""Bounded, local-only three-way CoreX experiment. Never targets live services."""

import argparse
from contextlib import ExitStack
import hashlib
import http.client
import json
import math
import multiprocessing
import os
from pathlib import Path
import resource
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from corex_benchmark_fixture import App, Provider, corpus, private_file, reserve, stage


def write(path, text):
    with private_file(path) as stream:
        stream.write(text.encode())


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def process_sample(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    return {"cpu_seconds": (int(fields[11]) + int(fields[12])) / ticks,
            "user_seconds": int(fields[11]) / ticks,
            "system_seconds": int(fields[12]) / ticks,
            "rss_bytes": int(fields[21]) * os.sysconf("SC_PAGE_SIZE"),
            "fds": len(list(Path(f"/proc/{pid}/fd").iterdir()))}


class Connection(http.client.HTTPConnection):
    def __init__(self, port, certificate):
        super().__init__("public.test", port, timeout=10)
        self.connects = 0
        self.context = ssl.create_default_context(cafile=certificate)
        self.context.set_alpn_protocols(["http/1.1"])
        # Equal TLS protocol/cipher family; library implementations still differ.
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.maximum_version = ssl.TLSVersion.TLSv1_3

    def connect(self):
        raw = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock = self.context.wrap_socket(raw, server_hostname="public.test")
            if self.sock.selected_alpn_protocol() != "http/1.1" or self.sock.session_reused:
                raise ValueError("unexpected frontend TLS state")
            details = {"version": self.sock.version(), "cipher": self.sock.cipher(),
                       "alpn": self.sock.selected_alpn_protocol(), "session_reused": self.sock.session_reused}
            if hasattr(self, "tls") and self.tls != details:
                raise ValueError("frontend TLS varied within a worker")
            self.tls = details
            self.connects += 1
        except BaseException:
            raw.close()
            raise


def request(connection, payload, expected, identifier, fresh):
    connection.request("POST", "/v1/chat/completions", payload,
                       {"Host": "public.test", "Authorization": "Bearer fixture-client",
                        "Content-Type": "application/json", "X-Zubio-Bench-Id": identifier,
                        "Connection": "close" if fresh else "keep-alive"})
    response = connection.getresponse()
    body = response.read(4_194_305)
    if response.status != 200 or len(body) > 4_194_304:
        raise ValueError("benchmark response status or size")
    value = json.loads(body)
    if (value["choices"][0]["message"]["content"] != expected
            or value["choices"][0]["finish_reason"] != "stop"):
        raise ValueError("benchmark response content")
    return len(body)


def worker(port, certificate, workload, fresh, count, duration, number, pipe):
    connection = None
    try:
        payload, expected = corpus(workload)
        connection = Connection(port, certificate)
        warm = json.dumps({"model": "openai/gpt-4o-mini", "messages": [{"role": "user", "content": "warmup-gate"}], "stream": False, "max_tokens": 32}).encode()
        request(connection, warm, "zubio-bench-ok", f"w-{number}-gate", fresh)
        for i in range(3):
            request(connection, payload, expected, f"w-{number}-{i}", fresh)
        pipe.send({"ready": True})
        if pipe.recv() != "start":
            raise ValueError("worker start protocol")
        before = resource.getrusage(resource.RUSAGE_SELF)
        frontend_before = connection.connects
        times = []
        sizes = []
        start = time.perf_counter()
        i = 0
        while i < count or time.perf_counter() - start < duration:
            if i >= 10_000:
                raise ValueError("bounded sample storage exhausted before duration")
            tick = time.perf_counter_ns()
            sizes.append(request(connection, payload, expected, f"m-{number}-{i}", fresh))
            times.append((time.perf_counter_ns() - tick) / 1_000_000)
            i += 1
        wall = time.perf_counter() - start
        after = resource.getrusage(resource.RUSAGE_SELF)
        frontend_connects = connection.connects - frontend_before
        if frontend_connects != (i if fresh else 0) or (not fresh and frontend_before != 1):
            raise ValueError("frontend connection policy not observed")
        pipe.send({"latencies_ms": times, "response_bytes": sum(sizes), "seconds": wall,
                   "tls": connection.tls,
                   "frontend_connects_before": frontend_before, "frontend_connects_measured": frontend_connects,
                   "user_seconds": after.ru_utime - before.ru_utime,
                   "system_seconds": after.ru_stime - before.ru_stime})
        # Hold frontend/upstream connections until the parent snapshots counters.
        pipe.recv()
    except BaseException as error:
        pipe.send({"error": type(error).__name__})
    finally:
        if connection:
            connection.close()
        pipe.close()


class Proxy:
    def __init__(self, scenario, fresh, clients, root, output, binaries, modules, app, cert, key):
        self.child = None
        self.scenario = scenario
        self.root = root
        self.output = output
        reserved = reserve()
        self.port = reserved.getsockname()[1]
        if scenario == "apache-tcp":
            configuration = f'''ServerRoot "{root}"
ServerName public.test
DefaultRuntimeDir "{root}"
PidFile "{root / 'apache.pid'}"
ErrorLog "{output / 'apache.error'}"
LogLevel warn
Listen 127.0.0.1:{self.port}
ServerLimit 1
ThreadLimit {clients}
ThreadsPerChild {clients}
StartServers 1
MinSpareThreads {clients}
MaxSpareThreads {clients}
MaxRequestWorkers {clients}
MaxConnectionsPerChild 0
KeepAlive On
MaxKeepAliveRequests 0
KeepAliveTimeout 60
Timeout 30
LimitRequestBody 4194304
ProxyRequests Off
SSLSessionCache none
LogFormat "%{{X-Zubio-Bench-Id}}i %{{proxy-source-port}}n %>s" transport
CustomLog "{output / 'apache.access'}" transport
<VirtualHost 127.0.0.1:{self.port}>
SSLEngine On
SSLProtocol -all +TLSv1.3
SSLCertificateFile "{cert}"
SSLCertificateKeyFile "{key}"
ProxyPass / http://127.0.0.1:{app.port}/ max={clients} smax={clients} ttl=60 connectiontimeout=5 timeout=30 acquire=5000 disablereuse={'on' if fresh else 'off'}
<Location />
Require all granted
</Location>
</VirtualHost>
'''
            command = [str(binaries["apache"]), "-X", "-f", str(root / "apache.conf")]
            for name in ("mpm_event", "unixd", "authz_core", "authz_host", "proxy", "proxy_http", "ssl", "log_config"):
                command.extend(["-C", f'LoadModule {name}_module "{modules / ("mod_" + name + ".so")}"'])
            write(root / "apache.conf", configuration)
        else:
            endpoint = (f"transport = 'unix'\npath = {json.dumps(str(app.socket))}" if scenario == "zubio-unix"
                        else f"transport = 'tcp'\naddress = '127.0.0.1:{app.port}'")
            configuration = f'''schema_version = 1
[runtime]
directory = {json.dumps(str(root))}
[limits]
progress_timeout_seconds = 30
idle_timeout_seconds = 60
shutdown_timeout_seconds = 3
body_bytes = 4194304
[[listeners]]
name = 'benchmark'
address = '127.0.0.1:{self.port}'
https = true
[[upstreams]]
name = 'corex'
protocol = 'http'
authority = '127.0.0.1:{app.port}'
[upstreams.endpoint]
{endpoint}
[upstreams.pool]
connections = {clients}
idle_connections = {0 if fresh else clients}
waiting_requests = {clients}
wait_timeout_seconds = 5
connect_timeout_seconds = 5
idle_timeout_seconds = 60
max_age_seconds = 300
max_requests = 1000000
reuse = {'false' if fresh else 'true'}
[[sites]]
names = ['public.test']
public_origin = 'https://public.test'
[sites.tls]
certificate = {json.dumps(str(cert))}
key = {json.dumps(str(key))}
[[sites.routes]]
prefix = '/'
[sites.routes.handler]
kind = 'proxy'
upstream = 'corex'
'''
            write(root / "zubio.toml", configuration)
            command = [str(binaries["zubio"]), "run", "--config", str(root / "zubio.toml")]
        write(output / "proxy-config.txt", configuration)
        with private_file(output / "proxy.stdout") as stdout:
            reserved.close()
            self.child = subprocess.Popen(command, cwd=root, env={k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stdout, start_new_session=True)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if self.child.poll() is not None:
                    raise ValueError("proxy exited during startup; inspect private proxy.stdout")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), .1):
                        return
                except OSError:
                    time.sleep(.02)
            raise ValueError("proxy readiness deadline")
        except BaseException:
            self.close()
            raise

    def snapshot(self):
        if self.scenario == "apache-tcp":
            return None
        control = socket.socket(socket.AF_UNIX)
        control.settimeout(2)
        try:
            control.connect(str(self.root / "control.sock"))
            control.sendall(b"status\n")
            data = bytearray()
            while len(data) <= 1_048_576:
                block = control.recv(65536)
                if not block:
                    return json.loads(data)
                data.extend(block)
            raise ValueError("control status limit")
        finally:
            control.close()

    def close(self):
        if self.child is not None and self.child.poll() is None:
            os.killpg(self.child.pid, signal.SIGTERM)
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.child.pid, signal.SIGKILL)
                self.child.wait(timeout=3)
                raise ValueError("proxy graceful shutdown failed")
        if self.child is not None and self.child.returncode:
            raise ValueError("proxy exited unsuccessfully")


def receive(pipe, timeout):
    if not pipe.poll(timeout):
        raise ValueError("load worker deadline")
    result = pipe.recv()
    if "error" in result:
        raise ValueError("load worker failed: " + result["error"])
    return result


def trial(proxy, app, provider, certificate, workload, fresh, clients, samples, duration):
    context = multiprocessing.get_context("spawn")
    workers = []
    pipes = []
    stop = threading.Event()
    peaks = {"proxy": process_sample(proxy.child.pid), "corex": process_sample(app.child.pid)}

    def monitor():
        while not stop.wait(.02):
            for label, pid in (("proxy", proxy.child.pid), ("corex", app.child.pid)):
                sample = process_sample(pid)
                for field in ("rss_bytes", "fds"):
                    peaks[label][field] = max(peaks[label][field], sample[field])

    sampler = threading.Thread(target=monitor, daemon=True)
    try:
        provider.warm_barrier = threading.Barrier(clients)
        for number in range(clients):
            parent, child = context.Pipe()
            process = context.Process(target=worker, args=(proxy.port, str(certificate), workload, fresh, samples, duration, number, child))
            process.start()
            child.close()
            pipes.append(parent)
            workers.append(process)
        for pipe in pipes:
            if receive(pipe, 20) != {"ready": True}:
                raise ValueError("load warmup protocol")
        before = {"proxy": process_sample(proxy.child.pid), "corex": process_sample(app.child.pid)}
        pool_before = proxy.snapshot()
        provider_before = provider.requests
        controller_before = time.process_time()
        sampler.start()
        start = time.perf_counter()
        for pipe in pipes:
            pipe.send("start")
        finish_deadline = time.monotonic() + duration + 30
        results = [receive(pipe, max(.01, finish_deadline - time.monotonic())) for pipe in pipes]
        wall = time.perf_counter() - start
        controller_cpu = time.process_time() - controller_before
        after = {"proxy": process_sample(proxy.child.pid), "corex": process_sample(app.child.pid)}
        pool_after = proxy.snapshot()
        completed = sum(len(result["latencies_ms"]) for result in results)
        if provider.requests - provider_before != completed or provider.unexpected:
            raise ValueError("provider request accounting")
        latency = [value for result in results for value in result["latencies_ms"]]
        metrics = {label: {"cpu_seconds": after[label]["cpu_seconds"] - before[label]["cpu_seconds"],
                           "user_seconds": after[label]["user_seconds"] - before[label]["user_seconds"],
                           "system_seconds": after[label]["system_seconds"] - before[label]["system_seconds"],
                           "rss_before_bytes": before[label]["rss_bytes"],
                           "rss_peak_sampled_bytes": max(peaks[label]["rss_bytes"], after[label]["rss_bytes"]),
                           "fds_before": before[label]["fds"], "fds_peak_sampled": max(peaks[label]["fds"], after[label]["fds"]),
                           "fds_after": after[label]["fds"]} for label in before}
        backend = {"queue_wait": None}
        if pool_after is not None:
            first, last = pool_before["pools"][0], pool_after["pools"][0]
            backend.update({field: last[field] - first[field] for field in ("connects", "reuses", "responses_complete")})
            backend["queue_wait"] = {field: value - first["queue"][field] for field, value in last["queue"].items() if field != "max_wait_ns"}
            backend["queue_wait"]["lifetime_max_wait_ns"] = last["queue"]["max_wait_ns"]
            backend["before"] = first
            backend["after"] = last
            if backend["responses_complete"] != completed:
                raise ValueError("native completion accounting")
            if fresh:
                if backend["connects"] != completed or backend["reuses"] != 0:
                    raise ValueError("native fresh connection policy not observed")
            elif backend["connects"] != 0 or backend["reuses"] != completed:
                raise ValueError("native warm connection policy not observed")
        else:
            lines = (proxy.output / "apache.access").read_text().splitlines()
            selected = [line.split() for line in lines if line.startswith("m-")]
            if len(selected) != completed or any(len(row) != 3 or row[2] != "200" or not row[1].isdigit() for row in selected):
                raise ValueError("Apache backend connection accounting")
            backend["distinct_tcp_source_ports"] = len({row[1] for row in selected})
            backend["requests_per_observed_port"] = len(selected) / backend["distinct_tcp_source_ports"]
            if not fresh and backend["distinct_tcp_source_ports"] != clients:
                raise ValueError("Apache warm backend connection policy not observed")
        return {"scenario": proxy.scenario, "workload": workload, "mode": "fresh" if fresh else "warm",
                "clients": clients, "minimum_samples_per_client": samples, "minimum_seconds": duration,
                "requests": len(latency), "errors": 0,
                "seconds": wall, "requests_per_second": len(latency) / wall,
                "p50_ms": percentile(latency, .5), "p95_ms": percentile(latency, .95), "p99_ms": percentile(latency, .99),
                "response_bytes": sum(result["response_bytes"] for result in results), "processes": metrics,
                "provider_and_controller_cpu_seconds": controller_cpu, "backend": backend,
                "workers": results}
    finally:
        provider.warm_barrier = None
        stop.set()
        if sampler.ident is not None:
            sampler.join(timeout=2)
        for pipe in pipes:
            try:
                pipe.send("stop")
            except (BrokenPipeError, EOFError):
                pass
        for process in workers:
            process.join(timeout=3)
            if process.is_alive():
                process.terminate()
                process.join(timeout=3)
            if process.is_alive():
                process.kill()
                process.join(timeout=3)
        for pipe in pipes:
            pipe.close()


def bounded_integer(minimum, maximum):
    def parse(value):
        number = int(value)
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(f"require {minimum}..{maximum}")
        return number
    return parse


def apache_path(path):
    # These paths enter a generated Apache directive, not a shell command.
    if any(ord(character) < 32 or character in '\\"' for character in str(path)):
        raise ValueError("Apache fixture paths cannot contain controls, quotes or backslashes")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("corex", "zubio", "httpd", "apache-modules", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--clients", type=bounded_integer(1, 4), default=2)
    parser.add_argument("--samples", type=bounded_integer(2, 200), default=20)
    parser.add_argument("--repeats", type=bounded_integer(1, 5), default=3)
    parser.add_argument("--duration", type=bounded_integer(0, 30), default=2,
                        help="minimum seconds per worker/trial; zero is for harness qualification")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("run as an ordinary user")
    os.umask(0o077)
    args.output = apache_path(args.output.absolute())
    args.apache_modules = apache_path(args.apache_modules.resolve(strict=True))
    args.output.mkdir(mode=0o700)
    report = {"complete": False, "scope": "isolated local synthetic-provider CoreX experiment; not target capacity qualification", "trials": []}
    try:
        with tempfile.TemporaryDirectory(prefix="zubio-bench-") as temporary, ExitStack() as stack:
            root = apache_path(Path(temporary))
            binaries = {}
            report["sha256"] = {}
            for label, source in (("zubio", args.zubio), ("apache", args.httpd)):
                target = root / label
                report["sha256"][label] = stage(source, target)
                binaries[label] = target
            report["sha256"]["harness"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
            report["sha256"]["fixture"] = hashlib.sha256(Path(__file__).with_name("corex_benchmark_fixture.py").read_bytes()).hexdigest()
            write(args.output / "benchmark-harness.py.txt", Path(__file__).read_text())
            write(args.output / "provider-fixture.py.txt", Path(__file__).with_name("corex_benchmark_fixture.py").read_text())
            report["environment"] = {"kernel": os.uname().release, "machine": os.uname().machine, "cpus": os.cpu_count(), "python": os.sys.version, "tls": ssl.OPENSSL_VERSION}
            report["versions"] = {}
            for label, option in (("zubio", "--version"), ("apache", "-v")):
                version = subprocess.run([str(binaries[label]), option], capture_output=True, timeout=5, check=True)
                report["versions"][label] = version.stdout.decode().strip()
            report["apache_module_sha256"] = {name: hashlib.sha256((args.apache_modules / ("mod_" + name + ".so")).read_bytes()).hexdigest() for name in ("mpm_event", "unixd", "authz_core", "authz_host", "proxy", "proxy_http", "ssl", "log_config")}
            report["policy"] = {
                "frontend": "TLS1.3 HTTP/1.1 certificate/name/ALPN verified; no resumed sessions",
                "warmup_requests_per_worker": 4, "clients": args.clients,
                "minimum_samples": args.samples, "minimum_seconds": args.duration,
                "maximum_samples_per_worker": 10000, "repeats": args.repeats,
                "sampling_interval_seconds": .02, "backend_connection_limit": args.clients,
                "native_max_requests": 1000000, "native_max_age_seconds": 300,
                "apache_max_keepalive_requests": 0, "queue_limit_native": args.clients,
                "native_wait_seconds": 5, "apache_acquire_ms": 5000,
                "load_generator_retries": False, "native_proxy_retries": False,
                "backend_failures_in_timing_corpus": False, "client_and_provider_tcp_nodelay": True}
            cert, key = root / "tls.pem", root / "tls.key"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=public.test", "-addext", "subjectAltName=DNS:public.test", "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", str(key), "-out", str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            provider = Provider()
            stack.callback(provider.close)
            app = App(args.corex, root, args.output, provider)
            stack.callback(app.close)
            report["sha256"]["corex"] = app.sha256
            version = subprocess.run([str(root / "corex"), "--version"], capture_output=True, timeout=5, check=True)
            report["versions"]["corex"] = version.stdout.decode().strip()
            report["environment"]["cpu_model"] = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")), "unreported")
            report["environment"]["load_before"] = os.getloadavg()
            report["environment"]["memory_before"] = Path("/proc/meminfo").read_text()
            scenarios = ["apache-tcp", "zubio-tcp", "zubio-unix"]
            for repeat in range(args.repeats):
                order = scenarios[repeat % 3:] + scenarios[:repeat % 3]
                for workload in ("small", "upload", "download"):
                    for fresh in (False, True):
                        for scenario in order:
                            label = f"r{repeat}-{workload}-{'fresh' if fresh else 'warm'}-{scenario}"
                            directory, output = root / label, args.output / label
                            directory.mkdir(mode=0o700)
                            output.mkdir(mode=0o700)
                            with ExitStack() as trial_stack:
                                proxy = Proxy(scenario, fresh, args.clients, directory, output, binaries, args.apache_modules.absolute(), app, cert, key)
                                trial_stack.callback(proxy.close)
                                row = trial(proxy, app, provider, cert, workload, fresh, args.clients, args.samples, args.duration)
                            row["repeat"] = repeat
                            report["trials"].append(row)
                            write(output / "result.json", json.dumps(row, indent=2) + "\n")
                            print(json.dumps({key: row[key] for key in ("scenario", "workload", "mode", "repeat", "requests", "requests_per_second", "p95_ms")}), flush=True)
            report["provider_requests"] = provider.requests
            report["provider_unexpected"] = provider.unexpected
            report["environment"]["load_after"] = os.getloadavg()
            for label, path in (("harness", Path(__file__)), ("fixture", Path(__file__).with_name("corex_benchmark_fixture.py"))):
                if hashlib.sha256(path.read_bytes()).hexdigest() != report["sha256"][label]:
                    raise ValueError("benchmark source changed during the experiment")
        report["complete"] = True
    except Exception as error:
        report["failure_type"] = type(error).__name__
        report["failure"] = str(error)
    finally:
        write(args.output / "report.json", json.dumps(report, indent=2) + "\n")
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
