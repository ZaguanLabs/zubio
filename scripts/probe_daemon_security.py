#!/usr/bin/env python3
"""Observe transport/deadline behavior in disposable loopback fixtures.

The default preserves the original audit observations. --expect-hardened
requires the new deadline and transport controls. Requires OpenSSL.
"""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time

from benchmark_daemon import control


def port():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


def head(sock):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk or len(data) + len(chunk) > 65536:
            raise RuntimeError("missing or oversized fixture response")
        data.extend(chunk)
    return bytes(data).split(b"\r\n", 1)[0].decode("ascii")


def exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise RuntimeError("HTTP/2 fixture connection ended")
        data.extend(chunk)
    return data


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def h2_deadline(context, port, active):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname="audit.test") as sock:
            wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0)
            if active:
                wire += frame(1, 5, 1, b"\x82\x87\x04\x06/large\x01\x0aaudit.test")
            stream = 3 if active else 1
            wire += frame(1, 1, stream, b"\x82\x87\x04\x05/blob\x01\x0aaudit.test")
            sock.sendall(wire)
            started = time.monotonic()
            time.sleep(1.3)
            try:
                sock.sendall(frame(9, 4, stream))
            except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
                pass
            data = bytearray()
            try:
                while chunk := sock.recv(65536):
                    data.extend(chunk)
                    if len(data) > 131072:
                        raise RuntimeError("H2 deadline probe exceeded response budget")
            except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
                pass
            seen_active = False
            offset = 0
            while offset + 9 <= len(data):
                length = int.from_bytes(data[offset:offset + 3], "big")
                kind = data[offset + 3]
                identity = int.from_bytes(data[offset + 5:offset + 9], "big") & 0x7fffffff
                if kind == 1 and identity == stream:
                    raise RuntimeError("stalled H2 headers reached application dispatch")
                if kind == 1 and identity == 1:
                    seen_active = True
                offset += 9 + length
            if active and not seen_active:
                raise RuntimeError("concurrent response was not established")
            return {"active_response": active, "active_response_seen": seen_active,
                    "stalled_headers_dispatched": False,
                    "closed_after_seconds": round(time.monotonic() - started, 3)}


def probe(binary, hardened=False, workers=1):
    with tempfile.TemporaryDirectory(prefix="zubio-security-probe-") as temporary:
        directory = Path(temporary)
        root = directory / "public"
        root.mkdir()
        (root / "blob").write_text("isolated fixture content")
        (root / "large").write_bytes(b"x" * 262144)
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=audit.test",
            "-addext", "subjectAltName=DNS:audit.test", "-addext", "basicConstraints=critical,CA:FALSE",
            "-keyout", str(directory / "tls.key"), "-out", str(directory / "tls.pem"),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        plain, secure = port(), port()
        if plain == secure:
            raise RuntimeError("fixture port reservation collision")
        config = directory / "zubio.conf"
        upload_policy = (
            "    upload {\n        max_duration_seconds 1\n        min_rate_bytes_per_second 1\n        rate_window_seconds 10\n    }\n"
            if hardened else ""
        )
        worker_line = f"    frontend_workers {workers}\n" if workers != 1 else ""
        config.write_text(f'''schema 1
runtime {{
    directory {json.dumps(str(directory))}
{worker_line}}}
limits {{
    header_timeout_seconds 1
    progress_timeout_seconds 2
    idle_timeout_seconds 3
    shutdown_timeout_seconds 2
{upload_policy}}}
listener plain 127.0.0.1:{plain}
listener tls 127.0.0.1:{secure} https
site audit.test {{
    origin "https://audit.test"
    tls {{
        certificate {json.dumps(str(directory / "tls.pem"))}
        key {json.dumps(str(directory / "tls.key"))}
    }}
    route / {{
        static {json.dumps(str(root))}
    }}
}}
''')
        with (directory / "stderr").open("xb") as stderr:
            child = subprocess.Popen([str(binary), "run", "--config", str(config)],
                                     stdout=subprocess.DEVNULL, stderr=stderr)
            try:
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
                result = {"header_timeout_seconds": 1, "progress_timeout_seconds": 2,
                          "idle_timeout_seconds": 3}
                context = ssl.create_default_context(cafile=str(directory / "tls.pem"))
                context.set_alpn_protocols(["http/1.1"])
                with socket.create_connection(("127.0.0.1", plain), timeout=5) as sock:
                    sock.sendall(b"GET /blob HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")
                    result["https_origin_over_plain_http"] = head(sock)
                    if hardened and " 421 " not in result["https_origin_over_plain_http"]:
                        raise RuntimeError("plaintext listener dispatched an HTTPS site")
                with socket.create_connection(("127.0.0.1", secure if hardened else plain), timeout=5) as raw:
                    transport = context.wrap_socket(raw, server_hostname="audit.test") if hardened else contextlib.nullcontext(raw)
                    with transport as sock:
                        sock.sendall(b"GET /blob HTTP/1.1\r\nHost: audit.test\r\nContent-Length: 8\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
                        if " 100 " not in head(sock):
                            raise RuntimeError("fixture did not admit the request body")
                        started = time.monotonic()
                        for _ in range(4 if hardened else 7):
                            time.sleep(0.18 if hardened else 0.45)
                            sock.sendall(b"x")
                        result["progressing_upload"] = {
                            "elapsed_before_final_byte_seconds": round(time.monotonic() - started, 3),
                            "active_requests_before_final_byte": control(directory)["active_requests"],
                        }
                        if not hardened:
                            sock.sendall(b"x")
                        result["progressing_upload"]["response"] = head(sock)
                        result["progressing_upload"]["elapsed_until_response_seconds"] = round(time.monotonic() - started, 3)
                        if hardened and " 408 " not in result["progressing_upload"]["response"]:
                            raise RuntimeError("progressing upload did not expire")
                context = ssl.create_default_context(cafile=str(directory / "tls.pem"))
                context.set_alpn_protocols(["h2"])
                if hardened:
                    result["delayed_h2_headers"] = [h2_deadline(context, secure, active) for active in (False, True)]
                    deadline = time.monotonic() + 3
                    while True:
                        status = control(directory)
                        if all(status[field] == 0 for field in ("connections", "active_requests", "upstream_connections", "blocking_tasks_active", "buffer_reserved_bytes")):
                            result["resources_released"] = True
                            break
                        if time.monotonic() >= deadline:
                            raise RuntimeError("expired probes retained resources")
                        time.sleep(0.01)
                else:
                    with socket.create_connection(("127.0.0.1", secure), timeout=5) as raw:
                        with context.wrap_socket(raw, server_hostname="audit.test") as sock:
                            if sock.selected_alpn_protocol() != "h2":
                                raise RuntimeError("fixture did not negotiate HTTP/2")
                            # HPACK GET, https, literal /blob path and audit.test authority.
                            block = b"\x82\x87\x04\x05/blob\x01\x0aaudit.test"
                            sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) + frame(1, 1, 1, block))
                            started = time.monotonic()
                            time.sleep(1.5)
                            sock.sendall(frame(9, 4, 1))
                            for _ in range(32):
                                header = exact(sock, 9)
                                length = int.from_bytes(header[:3], "big")
                                if length > 65536:
                                    raise RuntimeError("oversized fixture frame")
                                payload = exact(sock, length)
                                if header[3] == 1 and int.from_bytes(header[5:], "big") == 1:
                                    result["delayed_h2_headers"] = {
                                        "elapsed_seconds": round(time.monotonic() - started, 3),
                                        "status_200": payload[:1] == b"\x88",
                                    }
                                    break
                            else:
                                raise RuntimeError("fixture response HEADERS missing")
                return result
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--expect-hardened", action="store_true", help="require transport rejection, upload expiry and H2 deadline enforcement")
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    if not 1 <= args.workers <= 64:
        parser.error("workers must be 1..64")
    binary = args.binary.resolve(strict=True)
    result = {"schema_version": 1, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "frontend_workers": args.workers, "expect_hardened": args.expect_hardened, "observations": probe(binary, args.expect_hardened, args.workers)}
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(f"Saved observations to {args.output}")


if __name__ == "__main__":
    main()
