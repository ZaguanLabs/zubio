#!/usr/bin/env python3
"""Verify opt-in static Markdown and generated policy in disposable TLS fixtures.

Only connects to synthetic loopback services. Reports use exclusive creation.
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
import time

from benchmark_daemon import TLSConnection, control, wait_idle

HTML = b"<html><body>" + b"h" * 4096 + b"</body></html>"
MARKDOWN = b"# Compact context\n\nPublic documentation.\n"


def port():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


def command(directory, text):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(directory / "control.sock"))
        sock.sendall(text.encode() + b"\n")
        chunks = []
        while chunk := sock.recv(65536):
            chunks.append(chunk)
        return json.loads(b"".join(chunks))


def probe(binary, workers):
    observations = []
    with tempfile.TemporaryDirectory(prefix="zubio-agent-probe-") as temporary:
        directory = Path(temporary)
        root = directory / "public"
        root.mkdir()
        for name in ("page.html", "private.html", "escape.html"):
            (root / name).write_bytes(HTML)
        for name in ("page.md", "private.md", "only.md"):
            (root / name).write_bytes(MARKDOWN)
        (directory / "outside").write_bytes(b"OUTSIDE FIXTURE DATA")
        (root / "escape.md").symlink_to(directory / "outside")
        (root / "folder").mkdir()
        (root / "folder" / "index.html").write_bytes(HTML)
        (root / "folder" / "index.md").write_bytes(MARKDOWN)
        script = directory / "index.php"
        script.write_text("<?php /* inert fixture */")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=audit.test",
                        "-addext", "subjectAltName=DNS:audit.test,DNS:alias.test",
                        "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", str(directory / "tls.key"),
                        "-out", str(directory / "tls.pem")], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        secure, plain = port(), port()
        if secure == plain:
            raise RuntimeError("fixture listener collision")
        with socket.socket() as http_backend, socket.socket() as fpm_backend:
            for backend in (http_backend, fpm_backend):
                backend.bind(("127.0.0.1", 0))
                backend.listen(8)
                backend.setblocking(False)
            static = f'''        static {json.dumps(str(root))} {{
            utf8_text true
            representation {{
                markdown_variants true
            }}
        }}'''
            config = directory / "zubio.conf"
            text = f'''schema 1
runtime {{
    directory {json.dumps(str(directory))}
    frontend_workers {workers}
}}
logging {{
    access false
}}
limits {{
    shutdown_timeout_seconds 2
}}
listener https 127.0.0.1:{secure} https
listener http 127.0.0.1:{plain}
upstream http http {{
    authority "backend.test"
    tcp 127.0.0.1:{http_backend.getsockname()[1]}
}}
upstream fpm fastcgi {{
    tcp 127.0.0.1:{fpm_backend.getsockname()[1]}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
site audit.test alias.test {{
    origin "https://audit.test"
    header set Vary "Accept-Encoding"
    agent_policy {{
        title "Public Docs"
        description "Synthetic agent fixture"
        markdown_paths "/page.md"
        documentation_paths "/folder/"
        requests_per_minute 60
        token_budget 4096
    }}
    tls {{
        certificate {json.dumps(str(directory / "tls.pem"))}
        key {json.dumps(str(directory / "tls.key"))}
    }}
    route / {{
{static}
    }}
    exact /private.md {{
        deny
    }}
    route /proxy {{
        proxy http
    }}
    route /php {{
        fastcgi fpm {{
            script {json.dumps(str(script))}
            script_name "/index.php"
        }}
    }}
}}
'''
            config.write_text(text)
            with (directory / "stderr").open("xb") as stderr:
                child = subprocess.Popen([str(binary), "run", "--config", str(config)],
                                         stdout=subprocess.DEVNULL, stderr=stderr)
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        if child.poll() is not None:
                            raise RuntimeError("isolated agent fixture failed startup")
                        try:
                            if control(directory)["ready"]:
                                break
                        except (OSError, ValueError):
                            pass
                        if time.monotonic() >= deadline:
                            raise TimeoutError("agent fixture startup deadline")
                        time.sleep(0.01)

                    def request(case, path, status=200, expected=None, accept=None, method="GET", fields=None, vary=False, tls=True):
                        connection = TLSConnection(secure, str(directory / "tls.pem")) if tls else http.client.HTTPConnection("127.0.0.1", plain, timeout=3)
                        try:
                            headers = {"Host": "audit.test", **(fields or {})}
                            if accept is not None:
                                headers["Accept"] = accept
                            connection.request(method, path, headers=headers)
                            response = connection.getresponse()
                            body = response.read()
                            received = {}
                            for name, value in response.getheaders():
                                received.setdefault(name.lower(), []).append(value)
                            if response.status != status or (expected is not None and body != expected):
                                raise RuntimeError(f"agent case {case}: unexpected status/body")
                            if vary and not any(part.strip().lower() in ("accept", "*") for value in received.get("vary", []) for part in value.split(",")):
                                raise RuntimeError(f"agent case {case}: missing cache partition")
                            observations.append({"case": case, "status": response.status,
                                                 "content_type": received.get("content-type", []),
                                                 "vary": received.get("vary", []), "body_bytes": len(body),
                                                 "validated": True})
                            return received, body
                        finally:
                            connection.close()

                    html, _ = request("html", "/page.html", expected=HTML, vary=True)
                    md, _ = request("markdown", "/page.html", expected=MARKDOWN, accept="text/markdown", vary=True)
                    if md.get("content-type") != ["text/markdown; charset=utf-8"] or md.get("etag") == html.get("etag"):
                        raise RuntimeError("Markdown metadata isolation failed")
                    request("quality_veto", "/page.html", expected=HTML, accept="text/markdown;q=0", vary=True)
                    request("wildcard", "/page.html", expected=HTML, accept="*/*", vary=True)
                    request("quoted_charset", "/page.html", expected=MARKDOWN, accept='TEXT/MARKDOWN; CHARSET="UTF-8";Q=0.75,text/html;q=0.5', vary=True)
                    request("head", "/page.html", expected=b"", accept="text/markdown", method="HEAD", vary=True)
                    request("range", "/page.html", status=206, expected=MARKDOWN[:4], accept="text/markdown", fields={"Range": "bytes=0-3"}, vary=True)
                    request("conditional", "/page.html", status=304, expected=b"", accept="text/markdown", fields={"If-None-Match": md["etag"][0]}, vary=True)
                    request("missing_html", "/only.html", expected=MARKDOWN, accept="text/markdown", vary=True)
                    request("ordinary_missing_html", "/only.html", status=404, expected=b"", vary=True)
                    request("trailing_separator", "/only.html/", status=404, expected=b"", accept="text/markdown", vary=True)
                    request("private_sibling", "/private.html", expected=HTML, accept="text/markdown", vary=True)
                    request("private_url", "/private.md", status=403, expected=b"")
                    request("symlink", "/escape.html", status=403, expected=b"", accept="text/markdown", vary=True)
                    request("directory_index", "/folder/", expected=MARKDOWN, accept="text/markdown", vary=True)
                    request("malformed_quality", "/page.html", status=400, expected=b"", accept="text/markdown;q=8", vary=True)
                    policy, body = request("policy", "/llms.txt", fields={"Host": "alias.test:12345"})
                    if b"https://audit.test/page.md" not in body or b"alias.test" in body or policy.get("cache-control") != ["no-store"]:
                        raise RuntimeError("policy canonical-origin/cache checks failed")
                    request("policy_alias", "/.well-known/llms.txt", expected=body)
                    request("policy_post", "/llms.txt", status=405, expected=b"", method="POST")
                    request("plaintext_policy", "/llms.txt", status=421, expected=b"", tls=False)
                    request("protected_other_path", "/.well-known/private", status=403, expected=b"")
                    for kind, handler in [
                        ("http", "        proxy http"),
                        ("fpm", f'        fastcgi fpm {{\n            script {json.dumps(str(script))}\n            script_name "/index.php"\n        }}'),
                    ]:
                        config.write_text(text.replace(static, handler))
                        if not command(directory, "reload")["reloaded"]:
                            raise RuntimeError("policy fixture reload failed")
                        request(f"policy_over_{kind}", "/llms.txt", expected=body)
                    wait_idle(directory)
                    state = control(directory)
                    for key in ("connections", "active_requests", "upstream_connections", "spool_reserved_bytes", "spool_uploads_active", "blocking_tasks_active", "buffer_reserved_bytes"):
                        if state[key]:
                            raise RuntimeError(f"agent fixture leaked {key}")
                    for backend in (http_backend, fpm_backend):
                        try:
                            socket_, _ = backend.accept()
                        except BlockingIOError:
                            continue
                        socket_.close()
                        raise RuntimeError("generated policy contacted an application backend")
                    return {"cases": observations, "status_after": state, "upstream_contacted": False,
                            "resources_released": True, "html_body_bytes": len(HTML), "markdown_body_bytes": len(MARKDOWN)}
                finally:
                    if child.poll() is None:
                        child.terminate()
                        try:
                            child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait()
                            raise RuntimeError("agent fixture exceeded shutdown deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    if not 1 <= args.workers <= 64:
        parser.error("workers must be 1..64")
    binary = args.binary.resolve(strict=True)
    result = {"schema_version": 1, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "frontend_workers": args.workers, "observations": probe(binary, args.workers)}
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(f"Saved {len(result['observations']['cases'])} validated agent-serving cases to {args.output}")


if __name__ == "__main__":
    main()
