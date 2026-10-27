"""Bounded curl HTTP/2 test client; secrets enter a private stdin config only."""

import http.client
import io
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import time


MARKER = b"\nZUBIO_CURL_RESULT="
HEADER_LIMIT = 65_536


def option(name, value):
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("curl config control character")
    return name + ' = "' + value.replace("\\", "\\\\").replace('"', '\\"') + '"\n'


def bounded_run(executable, configuration, limit):
    """Pump both pipes; bound memory, wall time and child lifetime on every exit."""
    data = configuration.encode()
    if len(data) > 16_384:
        raise ValueError("curl config limit")
    output = bytearray()
    with subprocess.Popen([str(executable), "-q", "--config", "-"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/bin:/bin"}, start_new_session=True) as child:
        try:
            os.set_blocking(child.stdin.fileno(), False)
            os.set_blocking(child.stdout.fileno(), False)
            deadline = time.monotonic() + 25
            offset = 0
            with selectors.DefaultSelector() as poll:
                poll.register(child.stdin, selectors.EVENT_WRITE)
                poll.register(child.stdout, selectors.EVENT_READ)
                while poll.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("curl client deadline")
                    for key, _event in poll.select(min(remaining, .2)):
                        if key.fileobj is child.stdin:
                            offset += os.write(child.stdin.fileno(), data[offset:])
                            if offset == len(data):
                                poll.unregister(child.stdin)
                                child.stdin.close()
                        else:
                            block = os.read(child.stdout.fileno(), 65_536)
                            if not block:
                                poll.unregister(child.stdout)
                            elif len(output) + len(block) > limit:
                                raise ValueError("curl response limit")
                            else:
                                output.extend(block)
            if child.wait(timeout=max(.01, deadline - time.monotonic())) != 0:
                raise ValueError("curl transfer failed")
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=3)
    return bytes(output)


def reply(wire, limit, *, head=False):
    try:
        message, metadata = wire.rsplit(MARKER, 1)
    except ValueError as error:
        raise ValueError("missing curl protocol proof") from error
    # A new curl process handles each case; both negotiated protocol and actual
    # connect count must agree with that policy.
    if metadata != b"2 1\n":
        raise ValueError("HTTP/2 negotiation/connect count mismatch")
    consumed = 0
    while True:
        header_block, separator, body = message.partition(b"\r\n\r\n")
        consumed += len(header_block) + len(separator)
        if not separator or consumed > HEADER_LIMIT:
            raise ValueError("curl response header limit/framing")
        status_line, separator, fields = header_block.partition(b"\r\n")
        tokens = status_line.split()
        if len(tokens) < 2 or tokens[0] != b"HTTP/2":
            raise ValueError("curl response is not HTTP/2")
        try:
            status = int(tokens[1])
        except ValueError as error:
            raise ValueError("invalid HTTP/2 response status") from error
        if not 100 <= status <= 599:
            raise ValueError("invalid HTTP/2 response status")
        if status < 200:
            message = body
            continue
        headers = http.client.parse_headers(io.BytesIO(fields + b"\r\n\r\n"))
        if headers.get_all("Transfer-Encoding"):
            raise ValueError("HTTP/2 transfer-encoding field")
        lengths = headers.get_all("Content-Length", [])
        if len(lengths) > 1 or len(body) > limit:
            raise ValueError("ambiguous/oversized HTTP/2 response")
        if lengths and (not lengths[0].isascii() or not lengths[0].isdigit()
                        or len(lengths[0]) > 20 or int(lengths[0]) > 18_446_744_073_709_551_615):
            raise ValueError("invalid HTTP/2 content length")
        if lengths and not head and status not in (204, 304) and int(lengths[0]) != len(body):
            raise ValueError("HTTP/2 response length mismatch")
        if (head or status in (204, 304)) and body:
            raise ValueError("bodyless HTTP/2 response carried data")
        return status, headers, body


class Client:
    http_version = "2"

    def __init__(self, executable, root, port, certificate, hostname="public.test"):
        if hostname not in ("public.test", "php.test", "alias.test") or not 1024 <= port <= 65535:
            raise ValueError("HTTP/2 client requires an owned fixture endpoint")
        self.executable, self.root = executable, root
        self.port, self.certificate, self.host = port, certificate, hostname

    def close(self):
        pass  # Every exchange reaps its curl child before returning.

    def exchange(self, method, path, body, headers, unknown_length, limit):
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("fixture request requires an origin path")
        configuration = "silent\nshow-error\ninclude\nhttp2\npath-as-is\ngloboff\n"
        for name, value in (("noproxy", "*"), ("proto", "=https"), ("tlsv1.3", None),
                            ("tls-max", "1.3"), ("connect-timeout", "3"), ("max-time", "20"),
                            ("cacert", str(self.certificate)),
                            ("connect-to", self.host + ":443:127.0.0.1:" + str(self.port)),
                            ("request", method), ("url", "https://" + self.host + path)):
            configuration += name + "\n" if value is None else option(name, value)
        # No redirects, retries, environment proxy/CA settings, curlrc or verbose
        # logging. A trailing proof is generated by curl, outside application data.
        configuration += 'write-out = "\\nZUBIO_CURL_RESULT=%{http_version} %{num_connects}\\n"\n'
        configuration += option("header", "Expect:")
        for name, value in headers.items():
            configuration += option("header", name + ": " + value)
        with tempfile.TemporaryDirectory(prefix="h2-client-", dir=self.root) as temporary:
            if body is not None:
                target = Path(temporary) / "body"
                total = 0
                with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                    for block in ([body] if isinstance(body, bytes) else body):
                        total += len(block)
                        if total > limit:
                            raise ValueError("HTTP/2 fixture upload limit")
                        stream.write(block)
                configuration += option("upload-file", str(target))
                if unknown_length:
                    configuration += option("header", "Content-Length:")
            return reply(bounded_run(self.executable, configuration, limit + HEADER_LIMIT + 128), limit)
