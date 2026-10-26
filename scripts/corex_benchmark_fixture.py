"""Owned synthetic provider and isolated, existing CoreX executable for benchmarks."""

import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import threading
import time


MODEL = "openai/gpt-4o-mini"
SIZE = 1_048_576


def private_file(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")


def stage(source, destination):
    """Copy a stable bounded executable; execution uses only the verified copy."""
    with Path(source).open("rb") as reader, private_file(destination) as writer:
        before = os.fstat(reader.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > 134_217_728:
            raise ValueError("unqualified executable input")
        total = 0
        digest = hashlib.sha256()
        for data in iter(lambda: reader.read(1_048_576), b""):
            total += len(data)
            if total > 134_217_728:
                raise ValueError("executable limit")
            writer.write(data)
            digest.update(data)
        after = os.fstat(reader.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError("executable changed")
    if hashlib.sha256(destination.read_bytes()).hexdigest() != digest.hexdigest():
        raise ValueError("staged executable mismatch")
    destination.chmod(0o700)
    return digest.hexdigest()


def reserve():
    low, high = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    minimum = max(1024, int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text()))
    candidates = range(minimum, low) if low > minimum else range(max(high + 1, minimum), 65536)
    for attempt, port in enumerate(candidates):
        if attempt >= 2048:
            break
        listener = socket.socket()
        try:
            listener.bind(("127.0.0.1", port))
            return listener
        except OSError:
            listener.close()
    raise ValueError("no isolated listener port")


def corpus(name):
    prompt = {"small": "small", "upload": "upload:" + "u" * SIZE, "download": "download:" + str(SIZE)}[name]
    expected = {"small": "zubio-bench-ok", "upload": hashlib.sha256(("u" * SIZE).encode()).hexdigest(), "download": "D" * SIZE}[name]
    payload = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": prompt}], "max_tokens": 262144 if name == "download" else 32, "stream": False}, separators=(",", ":")).encode()
    return payload, expected


class Provider(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.lock = threading.Lock()
        self.requests = 0
        self.accepts = 0
        self.unexpected = 0
        self.warm_barrier = None
        super().__init__(("127.0.0.1", 0), ProviderHandler)
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    def get_request(self):
        result = super().get_request()
        result[0].setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with self.lock:
            self.accepts += 1
        return result

    def close(self):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=2)


class ProviderHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def reply(self, status, value):
        data = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        model = {"id": "gpt-4o-mini", "object": "model", "created": 1, "owned_by": "owned-fixture"}
        if self.path.split("?", 1)[0] == "/v1/models":
            self.reply(200, {"object": "list", "data": [model]})
        elif self.path == "/v1/models/gpt-4o-mini":
            self.reply(200, model)
        else:
            with self.server.lock:
                self.server.unexpected += 1
            self.reply(404, {"error": {"message": "unknown fixture route"}})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if self.path != "/v1/chat/completions" or not 0 < length <= 4_194_304 or self.headers.get("Authorization") != "Bearer fixture-provider":
            with self.server.lock:
                self.server.unexpected += 1
            self.close_connection = True
            self.reply(400, {"error": {"message": "invalid fixture request"}})
            return
        value = json.loads(self.rfile.read(length))
        text = value["messages"][-1]["content"]
        if isinstance(text, list):
            text = "".join(part["text"] for part in text if part["type"] == "text")
        with self.server.lock:
            self.server.requests += 1
        if text == "warmup-gate" and self.server.warm_barrier is not None:
            self.server.warm_barrier.wait(timeout=10)
        answer = "zubio-bench-ok"
        if text.startswith("upload:"):
            answer = hashlib.sha256(text[7:].encode()).hexdigest()
        elif text.startswith("download:"):
            size = int(text[9:])
            if size != SIZE:
                raise ValueError("fixture download size")
            answer = "D" * size
        self.reply(200, {"id": "owned-fixture", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini", "choices": [{"index": 0, "message": {"role": "assistant", "content": answer}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 262144 if len(answer) == SIZE else 4, "total_tokens": 262145 if len(answer) == SIZE else 5}})


class App:
    def __init__(self, binary, root, output, provider):
        self.child = None
        executable = root / "corex"
        self.sha256 = stage(binary, executable)
        reserved = reserve()
        self.port = reserved.getsockname()[1]
        self.socket = root / "corex.sock"
        config = f"""server:
  host: '127.0.0.1'
  port: {self.port}
  socket: {json.dumps(str(self.socket))}
  ports: []
  sockets: []
  listenMode: 'both'
  logLevel: 'error'
  redirectRootTo: '/healthz'
  maxRequestBodySizeMB: 4
  shutdown:
    drainTimeout: 1
    gracePeriod: 1
    healthCheckDelay: 0
auth:
  method: 'simple'
  fallbackToSimple: false
security:
  testAPIKey: 'fixture-client'
  rateLimitRPM: 1000000
  bodyLimitBytes: 4194304
cache:
  backend: 'memory'
  redis:
    address: ''
database:
  enabled: false
credits:
  enabled: false
healthMonitoring:
  enabled: false
openaiRealtime:
  enabled: false
providers:
  openai:
    enabled: true
    api_key: 'fixture-provider'
    host: 'http://127.0.0.1:{provider.server_port}/v1'
    max_concurrency: 4
"""
        path = root / "corex.yaml"
        with private_file(path) as f:
            f.write(config.encode())
        log = output / "corex-application.log"
        private_file(log).close()
        with private_file(output / "corex.stdout") as stdout:
            reserved.close()
            self.child = subprocess.Popen([str(executable), "--config", str(path), "--logfile", str(log)], cwd=root, env={k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}, stdout=stdout, stderr=stdout, start_new_session=True)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if self.child.poll() is not None:
                    raise ValueError("CoreX startup failed")
                try:
                    connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=.1)
                    try:
                        connection.request("GET", "/healthz")
                        response = connection.getresponse()
                        if response.status == 200 and response.read(4097) == b"ok":
                            return
                    finally:
                        connection.close()
                except OSError:
                    pass
                time.sleep(.02)
            raise ValueError("CoreX readiness deadline")
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.child is not None and self.child.poll() is None:
            os.killpg(self.child.pid, signal.SIGTERM)
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.child.pid, signal.SIGKILL)
                self.child.wait(timeout=3)
                raise ValueError("CoreX graceful stop failed")
        if self.child is not None and self.child.returncode:
            raise ValueError("CoreX exited unsuccessfully")
