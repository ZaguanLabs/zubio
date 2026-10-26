#!/usr/bin/env python3
"""Check one bounded CoreX inference stream at an explicitly pinned TLS endpoint."""

import argparse
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import signal
import time
from urllib.parse import urlsplit


def sha256(value):
    return hashlib.sha256(value).hexdigest()


class Stream:
    """Finite OpenAI-style SSE profile, independent of HTTP read boundaries."""

    def __init__(self):
        self.buffer = b""
        self.total = 0
        self.text = ""
        self.done = False
        self.events = []
        self.reads = 0
        self.finish_reasons = []
        self.reasoning_bytes = 0
        self.usage = None

    def feed(self, data, elapsed_ms):
        self.reads += 1
        self.total += len(data)
        if self.total > 1_048_576:
            raise ValueError("body limit")
        self.buffer = (self.buffer + data).replace(b"\r\n", b"\n")
        while b"\n\n" in self.buffer:
            event, self.buffer = self.buffer.split(b"\n\n", 1)
            if len(event) > 65_536:
                raise ValueError("event limit")
            lines = [line[5:].lstrip(b" ") for line in event.split(b"\n") if line.startswith(b"data:")]
            if not lines:
                continue
            payload = b"\n".join(lines)
            if self.done or len(self.events) >= 256:
                raise ValueError("terminal/event count")
            observation = {"read": self.reads, "elapsed_ms": round(elapsed_ms, 3)}
            if payload == b"[DONE]":
                self.done = True
                observation["done"] = True
            else:
                value = json.loads(payload)
                if not isinstance(value, dict) or "error" in value or value.get("object") != "chat.completion.chunk":
                    raise ValueError("chunk shape")
                choices = value.get("choices")
                if not isinstance(choices, list) or len(choices) > 1:
                    raise ValueError("choice shape")
                for choice in choices:
                    if not isinstance(choice, dict) or choice.get("index") != 0:
                        raise ValueError("choice index")
                    delta = choice.get("delta")
                    if not isinstance(delta, dict):
                        raise ValueError("delta shape")
                    if "role" in delta and delta["role"] != "assistant":
                        raise ValueError("role")
                    text = delta.get("content")
                    if text is not None:
                        if not isinstance(text, str):
                            raise ValueError("content shape")
                        self.text += text
                        observation["content_bytes"] = len(text.encode())
                    reasoning = delta.get("reasoning_content")
                    if reasoning is not None:
                        if not isinstance(reasoning, str):
                            raise ValueError("reasoning shape")
                        self.reasoning_bytes += len(reasoning.encode())
                    reason = choice.get("finish_reason")
                    if reason is not None:
                        if not isinstance(reason, str):
                            raise ValueError("finish reason")
                        self.finish_reasons.append(reason)
                        observation["finish_reason"] = reason
                if len(self.text.encode()) > 65_536:
                    raise ValueError("content limit")
                if value.get("usage") is not None:
                    usage = value["usage"]
                    if not isinstance(usage, dict) or self.usage is not None:
                        raise ValueError("usage shape")
                    self.usage = {}
                    for field in ("prompt_tokens", "completion_tokens", "total_tokens"):
                        count = usage.get(field)
                        if type(count) is not int or not 0 <= count <= 1_000_000:
                            raise ValueError("usage count")
                        self.usage[field] = count
            self.events.append(observation)
        if len(self.buffer) > 65_536:
            raise ValueError("unfinished event limit")

    def result(self):
        content_reads = [e["read"] for e in self.events if e.get("content_bytes", 0)]
        terminal_read = next((e["read"] for e in self.events if e.get("done")), None)
        return {
            "passed": self.done and not self.buffer.strip() and self.text == "zubio-ok"
                and self.finish_reasons == ["stop"] and self.usage is not None,
            "done": self.done, "answer_matches": self.text == "zubio-ok",
            "incremental_content": bool(content_reads and terminal_read and min(content_reads) < terminal_read),
            "body_bytes": self.total, "content_bytes": len(self.text.encode()),
            "content_sha256": sha256(self.text.encode()), "reasoning_bytes": self.reasoning_bytes,
            "reads": self.reads, "events": self.events, "usage": self.usage,
        }


def run(args):
    origin = urlsplit(args.origin)
    if origin.scheme != "https" or origin.username is not None or origin.password is not None or not origin.hostname or not origin.hostname.isascii() or origin.path not in ("", "/") or origin.query or origin.fragment or origin.port not in (None, 443):
        raise ValueError("origin")
    endpoint = urlsplit("//" + args.connect)
    if endpoint.username is not None or endpoint.password is not None or endpoint.path or endpoint.query or endpoint.fragment or endpoint.port is None or endpoint.port == 0:
        raise ValueError("endpoint")
    address = str(ipaddress.ip_address(endpoint.hostname))
    key = os.environ.get("ZAGUAN_API_KEY", "")
    if not key or len(key) > 8192 or "\r" in key or "\n" in key:
        raise ValueError("key")
    payload = json.dumps({
        "model": args.model, "messages": [{"role": "user", "content": "Reply with exactly zubio-ok and nothing else."}],
        "max_tokens": 32, "temperature": 0, "stream": True, "stream_options": {"include_usage": True},
    }, separators=(",", ":")).encode()
    if not args.model or len(args.model) > 256:
        raise ValueError("model")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ca_sha256 = None
    if args.ca_file:
        with args.ca_file.open("rb") as source:
            pem = source.read(1_048_577)
        if len(pem) > 1_048_576:
            raise ValueError("trust limit")
        context.load_verify_locations(cadata=pem.decode("ascii"))
        ca_sha256 = sha256(pem)
    else:
        context.load_default_certs()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    report = {"report_version": 1, "passed": False, "model_sha256": sha256(args.model.encode()),
        "origin_sha256": sha256(args.origin.encode()), "connect_sha256": sha256(args.connect.encode()),
        "request_sha256": sha256(payload), "ca_sha256": ca_sha256}
    # Reserve the report before opening any connection or incurring inference.
    with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as output:
        connection = http.client.HTTPSConnection(origin.hostname, 443, context=context, timeout=20)
        connection._create_connection = lambda _address, timeout=None, source_address=None: socket.create_connection((address, endpoint.port), timeout, source_address)
        start = time.monotonic()
        stream = Stream()
        def deadline(_signum, _frame):
            raise TimeoutError("network deadline")
        previous_handler = signal.signal(signal.SIGALRM, deadline)
        previous_timer = signal.setitimer(signal.ITIMER_REAL, 45)
        try:
            connection.request("POST", "/v1/chat/completions", body=payload, headers={
                "Authorization": "Bearer " + key, "Content-Type": "application/json",
                "Accept": "text/event-stream", "Accept-Encoding": "identity"})
            response = connection.getresponse()
            report["status"] = response.status
            headers = response.headers
            lengths = headers.get_all("Content-Length", [])
            codings = headers.get_all("Transfer-Encoding", [])
            if len(lengths) > 1 or len(codings) > 1 or lengths and codings or codings and codings[0].lower().strip() != "chunked" or lengths and (not lengths[0].isascii() or not lengths[0].isdecimal() or int(lengths[0]) > 1_048_576):
                raise ValueError("framing")
            if response.status != 200 or headers.get_content_type() != "text/event-stream" or headers.get("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("response status/type")
            while True:
                remaining = 45 - (time.monotonic() - start)
                if remaining <= 0:
                    raise TimeoutError("run deadline")
                if connection.sock is not None:
                    connection.sock.settimeout(min(20, remaining))
                data = response.read1(4096)
                if not data:
                    break
                stream.feed(data, (time.monotonic() - start) * 1000)
            if response.length not in (None, 0):
                raise ValueError("truncated body")
            report.update(stream.result())
            if stream.usage and stream.usage["completion_tokens"] > 32:
                report["passed"] = False
                report["error"] = "E_COREX_TOKEN_LIMIT"
            original = connection.sock
            if original is None:
                raise ValueError("persistent connection absent")
            connection.sock.settimeout(5)
            connection.request("GET", "/healthz", headers={"Accept-Encoding": "identity"})
            health = connection.getresponse()
            body = health.read(4097)
            report["health_after_stream"] = health.status == 200 and body == b"ok" and connection.sock is original
            report["passed"] = report["passed"] and report["health_after_stream"] and report["incremental_content"]
        except (OSError, ValueError, TypeError, RecursionError, http.client.HTTPException):
            report["passed"] = False
            report.setdefault("error", "E_COREX_STREAM")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_handler)
            if previous_timer[0]:
                signal.setitimer(signal.ITIMER_REAL, max(.001, previous_timer[0] - (time.monotonic() - start)), previous_timer[1])
            connection.close()
            report["elapsed_ms"] = round((time.monotonic() - start) * 1000, 3)
            json.dump(report, output, indent=2)
            output.write("\n")
    print("CoreX stream check passed" if report["passed"] else "CoreX stream check failed; inspect the private report")
    return 0 if report["passed"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="public HTTPS origin, without a path")
    parser.add_argument("--connect", required=True, help="explicit numeric IP:port connection target")
    parser.add_argument("--model", required=True, help="approved test model; one request, at most 32 requested output tokens")
    parser.add_argument("--ca-file", type=Path, help="explicit PEM trust roots, otherwise system roots")
    parser.add_argument("--output", required=True, type=Path, help="create-new private JSON report")
    args = parser.parse_args()
    try:
        return run(args)
    except (OSError, ValueError, TypeError):
        print("CoreX stream check could not start; verify explicit inputs, trust, environment key and new output path")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
