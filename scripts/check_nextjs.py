#!/usr/bin/env python3
"""Compare known public GET/HEAD representations through an owned Zubio fixture.

SSH carries two private Unix forwards to the inventoried Apache/Node endpoints.
No application code is executed by this checker and no production setting changes.
This is runtime evidence, never source-conversion or deployment qualification.
"""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import time
from urllib.parse import parse_qsl, urlsplit

from corex_benchmark_fixture import private_file, reserve, stage
from http2_fixture import HEADER_LIMIT, bounded_run, option, reply


LIMIT = 2_097_152
CORE_HEADERS = {"content-type", "content-encoding", "cache-control", "etag",
                "last-modified", "content-range", "accept-ranges", "location", "vary", "set-cookie", "strict-transport-security"}
FRAMING = {"date", "server", "connection", "keep-alive", "transfer-encoding", "content-length"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    with private_file(path) as stream:
        stream.write(value.encode() if isinstance(value, str) else value)


def load(path, limit, *, identity=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("bounded regular JSON input required")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if (len(data) > limit or len(data) != before.st_size
                or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("JSON input changed")
    value = json.loads(data)
    return (value, sha(data)) if identity else value


def public_requests(receipt):
    """Accept exactly the captured root and three static assets; never discover URLs."""
    if (not receipt.get("certificate_verified") or not receipt.get("leaf_pinned")
            or receipt.get("auth_supplied") or receipt.get("method") != "GET"
            or receipt.get("followed_redirects")):
        raise ValueError("verified unauthenticated public baseline required")
    rows = receipt.get("requests", [])
    if len(rows) != 4 or rows[0].get("path") != "/":
        raise ValueError("one root and three captured assets required")
    seen = set()
    for index, row in enumerate(rows):
        path = row["path"]
        if (not isinstance(path, str) or len(path) > 4096 or path in seen
                or not all(32 < ord(c) < 127 for c in path) or "\\" in path):
            raise ValueError("public path boundary")
        parsed = urlsplit(path)
        if (parsed.scheme or parsed.netloc or parsed.fragment
                or index and not re.fullmatch(r"/_next/static/[A-Za-z0-9_./@()+~-]+", parsed.path)
                or any(part in (".", "..") for part in parsed.path.split("/"))):
            raise ValueError("public asset namespace")
        body = base64.b64decode(row["body_base64"], validate=True)
        if row["status"] != 200 or not 32 <= len(body) <= LIMIT or len(body) != row["bytes"] or sha(body) != row["sha256"]:
            raise ValueError("public baseline body identity")
        if parsed.path in seen:
            raise ValueError("duplicate public asset path")
        seen.add(parsed.path)
        yield row, body


def cases(receipt):
    rows = list(public_requests(receipt))
    result = []
    for index, (row, body) in enumerate(rows):
        fields = {name.lower(): value for name, value in row["headers"]}
        shared = {"route": index, "path": row["path"], "representation_size": len(body)}
        for method in ("GET", "HEAD"):
            result.append(shared | {"id": f"route-{index}-{method.lower()}", "method": method,
                                    "headers": {}, "status": 200, "expected": body if method == "GET" else b""})
        if index == 0:
            result.append(shared | {"id": "root-rsc", "method": "GET", "headers": {"RSC": "1"},
                                    "status": 200, "expected": None, "rsc": True})
        else:
            if not fields.get("etag") or not fields.get("last-modified"):
                raise ValueError("captured asset validators required")
            for label, headers, status, expected in [
                ("etag", {"If-None-Match": fields["etag"]}, 304, b""),
                ("modified", {"If-Modified-Since": fields["last-modified"]}, 304, b""),
                ("range", {"Range": "bytes=1-31"}, 206, body[1:32]),
                ("unsatisfied", {"Range": f"bytes={len(body)}-"}, 416, None),
                ("if-range-miss", {"Range": "bytes=1-31", "If-Range": '"zubio-fixture-miss"'}, 200, body),
            ]:
                result.append(shared | {"id": f"route-{index}-{label}", "method": "GET",
                                        "headers": headers, "status": status, "expected": expected,
                                        "unsatisfied_range": label == "unsatisfied",
                                        "range_total": len(body) if label == "range" else None})
    return result


def fields(headers):
    return {name.lower(): headers.get_all(name) for name in set(headers.keys())}


def vary(headers):
    return sorted({token.strip().lower() for value in headers.get_all("Vary", [])
                   for token in value.split(",") if token.strip()})


def rsc_target(location):
    """Only one canonical cache-buster redirect on the already captured root."""
    parsed = urlsplit(location)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if (not location.startswith("/") or parsed.scheme or parsed.netloc or parsed.fragment or parsed.path != "/"
            or len(pairs) != 1 or pairs[0][0] != "_rsc" or not re.fullmatch(r"[A-Za-z0-9_-]{0,128}", pairs[0][1])
            or not re.fullmatch(r"/\?_rsc(?:=[A-Za-z0-9_-]{0,128})?", location)):
        raise ValueError("non-canonical or foreign RSC redirect")
    return location


def compare(case, reference, candidate, origin=None):
    a, ah, ab = reference
    b, bh, bb = candidate
    af, bf = fields(ah), fields(bh)
    changed = sorted(name for name in af.keys() | bf.keys() if name not in FRAMING and af.get(name) != bf.get(name))
    semantic_changed = set(changed)
    if vary(ah) == vary(bh):
        semantic_changed.discard("vary")
    expected = case["expected"]
    expectation_met = a == b == case["status"]
    valid = expectation_met and ab == bb and (expected is None or ab == expected)
    preserved_vary = False
    if origin is not None:
        status, headers, body = origin
        # A gateway must preserve an observed origin error. Keep the unmet
        # application expectation separate; never turn its 500 into a 416 pass.
        if case.get("unsatisfied_range") and a == b == status == 500:
            valid = ab == bb == body and expected is None
        else:
            valid = valid and status == a and body == ab
        preserved_vary = vary(bh) == vary(headers)
        if "vary" in semantic_changed and preserved_vary and set(vary(ah)) < set(vary(headers)):
            core_changed = (CORE_HEADERS - {"vary"}) & semantic_changed
        else:
            core_changed = CORE_HEADERS & semantic_changed
        valid = valid and preserved_vary and not core_changed
        origin_fields = fields(headers)
        valid = valid and all(bf.get(name) == origin_fields.get(name)
                              for name in CORE_HEADERS - {"vary", "strict-transport-security"})
    else:
        valid = valid and not (CORE_HEADERS & semantic_changed)
    if case.get("rsc"):
        valid = valid and ah.get_content_type() == bh.get_content_type() == "text/x-component"
    if case["method"] == "HEAD":
        for headers in [ah, bh] + ([origin[1]] if origin else []):
            lengths = headers.get_all("Content-Length", [])
            if lengths:
                valid = valid and (len(lengths) == 1 and lengths[0].isascii() and lengths[0].isdigit()
                                   and len(lengths[0]) <= 20 and int(lengths[0]) == case["representation_size"])
        if origin:
            valid = valid and bh.get_all("Content-Length", []) == origin[1].get_all("Content-Length", [])
    if case.get("range_total"):
        required = [f"bytes 1-31/{case['range_total']}"]
        valid = valid and all(headers.get_all("Content-Range", []) == required
                              for headers in [ah, bh] + ([origin[1]] if origin else []))
    return {"id": case["id"], "route": case["route"], "method": case["method"],
            "runtime_passed": bool(valid), "header_differences": changed,
            "semantic_header_differences": sorted(semantic_changed),
            "application_expectation_met": expectation_met, "preserved_origin_vary": preserved_vary,
            "expected_application_status": case["status"],
            "vary_tokens": {"apache": vary(ah), "zubio": vary(bh), "origin": vary(origin[1]) if origin else None},
            "origin_status": origin[0] if origin else None,
            "responses": [{"server": name, "status": status, "bytes": len(body), "sha256": sha(body),
                           "headers_sha256": {key: sha(json.dumps(value).encode()) for key, value in fields(headers).items()}}
                          for name, (status, headers, body) in [("apache", reference), ("zubio", candidate)]]}


class H1(http.client.HTTPConnection):
    def __init__(self, hostname, context, endpoint, pin):
        super().__init__(hostname, timeout=10)
        self.context, self.endpoint, self.pin = context, endpoint, pin
        self.connects = 0

    def connect(self):
        raw = socket.socket(socket.AF_UNIX) if isinstance(self.endpoint, Path) else socket.socket()
        raw.settimeout(self.timeout)
        try:
            raw.connect(str(self.endpoint) if isinstance(self.endpoint, Path) else self.endpoint)
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host)
            if self.sock.selected_alpn_protocol() != "http/1.1" or sha(self.sock.getpeercert(binary_form=True)) != self.pin:
                raise ValueError("TLS identity or ALPN mismatch")
            self.connects += 1
        except BaseException:
            raw.close()
            raise

    def exchange(self, case):
        self.request(case["method"], case["path"], headers={"Host": self.host, "Accept-Encoding": "identity",
                                                          "User-Agent": "zubio-readonly-nextjs/39", **case["headers"]})
        response = self.getresponse()
        with response:
            body = response.read(LIMIT + 1)
            if len(body) > LIMIT:
                raise ValueError("response byte limit")
            return response.status, response.headers, body


class Origin(H1):
    def __init__(self, hostname, endpoint):
        super().__init__(hostname, None, endpoint, None)

    def connect(self):
        raw = socket.socket(socket.AF_UNIX)
        raw.settimeout(self.timeout)
        try:
            raw.connect(str(self.endpoint))
            self.sock = raw
            self.connects += 1
        except BaseException:
            raw.close()
            raise

    def exchange(self, case):
        # The private SSH carrier is already bound to the inventoried origin.
        # Mirror Zubio's public HTTPS metadata for this direct reference only.
        return super().exchange(case | {"headers": {"X-Forwarded-Proto": "https", "X-Forwarded-Host": self.host,
                                                    "X-Forwarded-Port": "443", **case["headers"]}})


class H2:
    def __init__(self, executable, hostname, certificate, endpoint, public_key_pin):
        self.executable, self.host, self.certificate = executable, hostname, certificate
        self.endpoint, self.pin = endpoint, public_key_pin

    def exchange(self, case):
        config = "silent\nshow-error\ninclude\nhttp2\npath-as-is\ngloboff\n"
        if case["method"] == "HEAD":
            config += "head\n"
        for name, value in [("noproxy", "*"), ("proto", "=https"), ("tlsv1.3", None), ("tls-max", "1.3"),
                            ("connect-timeout", "3"), ("max-time", "20"), ("cacert", str(self.certificate)),
                            ("pinnedpubkey", self.pin), ("request", case["method"]),
                            ("url", "https://" + self.host + case["path"])]:
            config += name + "\n" if value is None else option(name, value)
        if isinstance(self.endpoint, Path):
            config += option("unix-socket", str(self.endpoint))
        else:
            config += option("connect-to", self.host + ":443:127.0.0.1:" + str(self.endpoint[1]))
        for name, value in {"Accept-Encoding": "identity", "User-Agent": "zubio-readonly-nextjs/39", **case["headers"]}.items():
            config += option("header", name + ": " + value)
        config += 'write-out = "\\nZUBIO_CURL_RESULT=%{http_version} %{num_connects}\\n"\n'
        return reply(bounded_run(self.executable, config, LIMIT + HEADER_LIMIT + 128), LIMIT,
                     head=case["method"] == "HEAD")


def run_command(argv, output, *, data=None, timeout=10):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=timeout, check=False,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    write(output, result.stdout + result.stderr)
    if result.returncode:
        raise ValueError("fixture command failed; inspect private log")
    return result.stdout


def public_key_pin(certificate, output, label):
    pem = run_command(["/usr/bin/openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"], output / (label + "-public.pem"))
    der = run_command(["/usr/bin/openssl", "pkey", "-pubin", "-outform", "DER"], output / (label + "-public.der"), data=pem)
    return "sha256//" + base64.b64encode(hashlib.sha256(der).digest()).decode()


def stop(child, expected):
    if child.poll() is not None:
        raise ValueError("owned fixture exited prematurely")
    os.killpg(child.pid, signal.SIGTERM)
    try:
        child.wait(timeout=7)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        child.wait(timeout=3)
        raise ValueError("owned fixture exceeded shutdown deadline") from None
    if child.returncode not in expected:
        raise ValueError("unexpected owned fixture exit")


def reap(child, expected):
    if child.poll() is None:
        stop(child, expected)


def snapshot(root):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(root / "control.sock"))
        sock.sendall(b"status\n")
        data = bytearray()
        while len(data) <= 1_048_576:
            block = sock.recv(65536)
            if not block:
                return json.loads(data)
            data.extend(block)
    raise ValueError("control response limit")


def run(specification, output):
    spec, spec_sha = load(specification, 65_536, identity=True)
    required = {"hostname", "ssh_host", "source_ip", "source_port", "backend_ip", "backend_port",
                "public_certificate_pem", "public_receipt", "zubio", "zubio_sha256", "zubioctl", "zubioctl_sha256", "scope", "source_sha256"}
    if not isinstance(spec, dict) or spec.keys() != required:
        raise ValueError("strict fixture specification required")
    host = spec["hostname"]
    if (not isinstance(host, str) or len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*", host)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", spec["ssh_host"])
            or not ipaddress.ip_address(spec["backend_ip"]).is_loopback):
        raise ValueError("inventoried hostname and loopback backend required")
    source_ip = ipaddress.ip_address(spec["source_ip"])
    backend_ip = ipaddress.ip_address(spec["backend_ip"])
    for port in (spec["source_port"], spec["backend_port"]):
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("inventoried endpoint port required")
    receipt, receipt_sha = load(spec["public_receipt"], 4_194_304, identity=True)
    if receipt.get("scope") != spec["scope"]:
        raise ValueError("source occurrence mismatch")
    public_der = ssl.PEM_cert_to_DER_cert(spec["public_certificate_pem"])
    if any(row.get("leaf_der_sha256") != sha(public_der) for row in receipt["requests"]):
        raise ValueError("captured public certificate identity mismatch")
    plan = cases(receipt)
    output.mkdir(mode=0o700)
    report = {"report_version": 1, "scope": spec["scope"], "source_sha256": spec["source_sha256"],
              "checker_sha256": sha(Path(__file__).read_bytes()), "http2_client_sha256": sha(Path(__file__).with_name("http2_fixture.py").read_bytes()),
              "public_receipt_sha256": receipt_sha, "spec_sha256": spec_sha,
              "fixture_helpers_sha256": sha(Path(__file__).with_name("corex_benchmark_fixture.py").read_bytes()),
              "tool_binaries_sha256": {name: sha(Path("/usr/bin", name).read_bytes()) for name in ["ssh", "curl", "openssl"]},
              "runtime_passed": False, "deployment_qualified": False, "source_converted": False,
              "authority_policy": "validated_request",
              "methods": ["GET", "HEAD"], "credentials_supplied": False, "cases": [], "cleanup_complete": False,
              "transport": "local Unix SSH carrier to the existing TCP backend; not native application Unix support"}
    deadline = time.monotonic() + 180
    children, clients, all_children = [], [], []
    root = None
    try:
        with ExitStack() as lifetime:
            temporary = lifetime.enter_context(tempfile.TemporaryDirectory(prefix="zubio-nextjs-"))
            root = Path(temporary)
            executable = root / "zubio"
            if stage(Path(spec["zubio"]), executable) != spec["zubio_sha256"]:
                raise ValueError("Zubio artifact identity mismatch")
            report["zubio_sha256"] = spec["zubio_sha256"]
            administrator = root / "zubioctl"
            if stage(Path(spec["zubioctl"]), administrator) != spec["zubioctl_sha256"]:
                raise ValueError("Zubio administrator artifact identity mismatch")
            report["zubioctl_sha256"] = spec["zubioctl_sha256"]
            cert, key, public = root / "fixture.crt", root / "fixture.key", root / "source.crt"
            write(public, spec["public_certificate_pem"])
            run_command(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "1", "-nodes",
                         "-keyout", str(key), "-out", str(cert), "-subj", "/CN=" + host,
                         "-addext", "subjectAltName=DNS:" + host], output / "certificate.log")
            source_pin, fixture_pin = public_key_pin(public, output, "source"), public_key_pin(cert, output, "fixture")
            backend, apache = root / "backend.sock", root / "apache.sock"
            address = "[" + str(source_ip) + "]" if source_ip.version == 6 else str(source_ip)
            backend_address = "[" + str(backend_ip) + "]" if backend_ip.version == 6 else str(backend_ip)
            ssh_options = ["-x", "-T", "-oBatchMode=yes", "-oConnectTimeout=10", "-oControlMaster=no", "-oControlPath=none",
                           "-oControlPersist=no", "-oForwardAgent=no", "-oPermitLocalCommand=no", "-oExitOnForwardFailure=yes",
                           "-oStreamLocalBindMask=0177", "-oStreamLocalBindUnlink=no"]
            configured = run_command(["/usr/bin/ssh", *ssh_options, "-G", spec["ssh_host"]], output / "ssh-profile.log").decode()
            if any(line.startswith(("localforward ", "remoteforward ", "dynamicforward ")) for line in configured.splitlines()):
                raise ValueError("SSH profile has unrelated configured forwarding")
            with private_file(output / "ssh.log") as log:
                child = subprocess.Popen(["/usr/bin/ssh", *ssh_options, "-N", "-L", f"{backend}:{backend_address}:{spec['backend_port']}",
                                          "-L", f"{apache}:{address}:{spec['source_port']}", spec["ssh_host"]],
                                         stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
            children.append((child, {0, -signal.SIGTERM}))
            all_children.append(child)
            lifetime.callback(reap, child, {0, -signal.SIGTERM})
            startup = time.monotonic() + 12
            while not all(path.exists() for path in (backend, apache)):
                if child.poll() is not None or time.monotonic() > startup:
                    raise ValueError("private SSH forward startup failed")
                time.sleep(.02)
            for path in (backend, apache):
                mode = path.stat()
                if not stat.S_ISSOCK(mode.st_mode) or stat.S_IMODE(mode.st_mode) & 0o077 or mode.st_uid != os.getuid():
                    raise ValueError("private SSH forward permissions")
            reserved = reserve()
            lifetime.callback(reserved.close)
            port = reserved.getsockname()[1]
            q = json.dumps
            configuration = (f'schema_version = 1\n[runtime]\ndirectory = {q(str(root))}\n'
                             f'[limits]\nshutdown_timeout_seconds = 3\n'
                             f'[[listeners]]\nname = "owned"\naddress = "127.0.0.1:{port}"\nhttps = true\n'
                             f'[[upstreams]]\nname = "app"\nprotocol = "http"\nauthority = {q(host)}\n'
                             f'[upstreams.endpoint]\ntransport = "unix"\npath = {q(str(backend))}\n'
                             f'[upstreams.pool]\nconnections = 1\nidle_connections = 1\nmax_requests = 1000\n'
                             f'[[sites]]\nnames = [{q(host)}]\npublic_origin = {q("https://" + host)}\n')
            hsts = [value for name, value in receipt["requests"][0]["headers"] if name.lower() == "strict-transport-security"]
            if len(hsts) > 1:
                raise ValueError("ambiguous source HSTS baseline")
            if hsts:
                configuration += f'response_headers = [{{name = "strict-transport-security", operation = "set", value = {q(hsts[0])}}}]\n'
            configuration += f'[sites.tls]\ncertificate = {q(str(cert))}\nkey = {q(str(key))}\n'
            for row, _body in public_requests(receipt):
                configuration += f'[[sites.routes]]\nexact = {q(urlsplit(row["path"]).path)}\n[sites.routes.handler]\nkind = "proxy"\nupstream = "app"\nauthority_policy = "validated_request"\n'
            configuration += '[[sites.routes]]\nprefix = "/"\n[sites.routes.handler]\nkind = "deny"\n'
            config = root / "zubio.toml"
            write(config, configuration)
            write(output / "runtime-config.toml", configuration)
            run_command([str(administrator), "check", "--config", str(config)], output / "check.log")
            reserved.close()
            with private_file(output / "zubio.log") as log:
                child = subprocess.Popen([str(executable), "run", "--config", str(config)],
                                         env={"PATH": "/usr/bin:/bin"}, cwd=root, stdin=subprocess.DEVNULL,
                                         stdout=log, stderr=log, start_new_session=True)
            children.append((child, {0}))
            all_children.append(child)
            lifetime.callback(reap, child, {0})
            startup = time.monotonic() + 8
            while not (root / "control.sock").exists():
                if child.poll() is not None or time.monotonic() > startup:
                    raise ValueError("owned Zubio startup failed")
                time.sleep(.02)
            for label, certificate, endpoint in [("source", public, apache), ("candidate", cert, ("127.0.0.1", port))]:
                context = ssl.create_default_context()
                context.load_verify_locations(cafile=certificate)
                context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
                context.set_alpn_protocols(["http/1.1"])
                pin = sha(ssl.PEM_cert_to_DER_cert(certificate.read_text()))
                clients.append(H1(host, context, endpoint, pin))
                lifetime.callback(clients[-1].close)
            report["pool_before"] = snapshot(root)
            origin = Origin(host, backend)
            lifetime.callback(origin.close)
            for protocol, pair in [("1.1", clients), ("2", [H2(Path("/usr/bin/curl"), host, public, apache, source_pin),
                                                           H2(Path("/usr/bin/curl"), host, cert, ("127.0.0.1", port), fixture_pin)])]:
                for case in plan:
                    if time.monotonic() > deadline or any(child.poll() is not None for child, _expected in children):
                        raise ValueError("fixture lifetime deadline or premature exit")
                    direct, reference, candidate = origin.exchange(case), pair[0].exchange(case), pair[1].exchange(case)
                    if case.get("rsc") and direct[0] == 307:
                        target = rsc_target(direct[1].get("Location", ""))
                        if any(response[1].get("Location") != target for response in (reference, candidate)):
                            raise ValueError("RSC redirect identity differs")
                        redirect = case | {"id": "root-rsc-redirect", "status": 307, "rsc": False, "expected": b""}
                        report["cases"].append(compare(redirect, reference, candidate, direct) | {"http_version": protocol})
                        canonical = case | {"path": target}
                        direct, reference, candidate = origin.exchange(canonical), pair[0].exchange(canonical), pair[1].exchange(canonical)
                    compared = compare(case, reference, candidate, direct)
                    report["cases"].append(compared | {"http_version": protocol})
                denied = {"method": "GET", "path": "/zubio-unconfigured-fixture", "headers": {}}
                if pair[1].exchange(denied)[0] != 403:
                    raise ValueError("non-corpus path was not denied")
            report["pool_after"] = snapshot(root)
            pools = report["pool_after"]["pools"]
            settled = report["pool_after"]
            report["pool_accounting_passed"] = (
                settled["requests"] == settled["completed"] == sum(pool["responses_complete"] for pool in pools) == len(report["cases"])
                and settled["partial"] == settled["active_requests"] == settled["spool_reserved_bytes"] == settled["spool_uploads_active"] == 0
                and settled["rejected"] - report["pool_before"]["rejected"] == 2
                and settled["pools_total"] == len(pools) == 4
                and all(pool["waiting"] == 0 and pool["connect_attempts"] == pool["connects"] and pool["reuses"] > 0
                        and not any(pool["connect_failures"].values()) for pool in pools))
            if not report["pool_accounting_passed"]:
                raise ValueError("settled private pool accounting mismatch")
            report["h1_frontend_connects"] = [client.connects for client in clients]
            report["origin_h1_connects"] = origin.connects
            report["runtime_passed"] = all(case["runtime_passed"] for case in report["cases"])
            report["application_expectations_passed"] = all(case["application_expectation_met"] for case in report["cases"])
            report["source_header_policy_parity"] = all(not case["semantic_header_differences"] for case in report["cases"])
            for client in clients:
                client.close()
            clients.clear()
            for child, expected in reversed(children):
                stop(child, expected)
            children.clear()
        report["cleanup_complete"] = True
    except BaseException as error:
        report["error_type"] = type(error).__name__
        report["error_reason"] = str(error)[:256]  # Private report only; never console output.
        raise
    finally:
        for client in clients:
            client.close()
        for child, expected in reversed(children):
            try:
                reap(child, expected)
            except (OSError, ValueError):
                report["cleanup_error"] = True
        report["owned_children_remaining"] = sum(child.poll() is None for child in all_children)
        report["cleanup_complete"] = report["owned_children_remaining"] == 0 and (root is None or not root.exists())
        write(output / "report.json", json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    def deadline(_signal, _frame):
        raise TimeoutError("whole fixture deadline")
    previous = signal.signal(signal.SIGALRM, deadline)
    signal.setitimer(signal.ITIMER_REAL, 180)
    try:
        report = run(args.spec, args.output.absolute())
        print(json.dumps({key: report[key] for key in ["runtime_passed", "application_expectations_passed", "source_header_policy_parity", "cleanup_complete", "deployment_qualified"]}))
        return 0 if report["runtime_passed"] and report["cleanup_complete"] else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, TimeoutError) as error:
        print(json.dumps({"error_type": type(error).__name__, "runtime_passed": False}))
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
