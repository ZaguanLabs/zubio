#!/usr/bin/env python3
"""Qualify an explicitly supplied, publisher-verified disposable Nextcloud release."""

import argparse
import base64
from contextlib import ExitStack, closing
import hashlib
import http.client
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET

from nextcloud_fixture import Fixture, VERSION, plain_path, write


class Client(http.client.HTTPConnection):
    def __init__(self, port, certificate, hostname="public.test"):
        super().__init__(hostname, port, timeout=20)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.context.check_hostname = True
        self.context.load_verify_locations(cafile=certificate)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.maximum_version = ssl.TLSVersion.TLSv1_3
        self.context.set_alpn_protocols(["http/1.1"])

    def connect(self):
        raw = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host)
            if self.sock.selected_alpn_protocol() != "http/1.1":
                raise ValueError("frontend ALPN mismatch")
        except BaseException:
            raw.close()
            raise


def send(client, method, path, body=None, headers=None, cookies=None, chunked=False):
    fields = {"Host": client.host}
    fields.update(headers or {})
    if cookies:
        fields["Cookie"] = "; ".join(name + "=" + value for name, value in cookies.items())
    client.request(method, path, body, fields, encode_chunked=chunked)
    response = client.getresponse()
    lengths = response.headers.get_all("Content-Length", [])
    if len(lengths) > 1 or lengths and response.headers.get_all("Transfer-Encoding"):
        raise ValueError("ambiguous frontend framing")
    data = response.read(4_194_305)
    if len(data) > 4_194_304:
        raise ValueError("application response limit")
    if cookies is not None:
        for value in response.headers.get_all("Set-Cookie", []):
            parsed = SimpleCookie()
            parsed.load(value)
            for name, item in parsed.items():
                if item["max-age"] == "0":
                    cookies.pop(name, None)
                else:
                    cookies[name] = item.value
    return response.status, response.headers, data


class Checks:
    def __init__(self, fixture, report):
        self.fixture, self.report = fixture, report

    def case(self, name, client, method, path, expected, body=None, headers=None, cookies=None, chunked=False):
        self.report["phase"] = name
        status, fields, data = send(client, method, path, body, headers, cookies, chunked)
        if status not in ([expected] if isinstance(expected, int) else expected):
            raise ValueError("unexpected application status at " + name + ": " + str(status))
        self.report["cases"].append({"name": name, "method": method, "status": status,
                                     "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        return fields, data

    def app(self, role, port):
        with closing(Client(port, self.fixture.certificate)) as client:
            fields, body = self.case(role + "-status", client, "GET", "/status.php", 200)
            value = json.loads(body)
            assert value["installed"] is True and value["maintenance"] is False
            assert value["needsDbUpgrade"] is False and value["versionstring"] == VERSION
            fields, _body = self.case(role + "-root-redirect", client, "GET", "/", 302)
            location = urllib.parse.urlsplit(urllib.parse.urljoin("https://public.test", fields["Location"]))
            assert location.scheme == "https" and location.hostname == "public.test"
            assert location.path in ("/login", "/index.php/login")
            fields, body = self.case(role + "-login", client, "GET", location.path, 200)
            assert b"Nextcloud" in body and b"text/html" in fields.get("Content-Type", "").encode()
            assert fields.get("Content-Security-Policy") and fields.get_all("Set-Cookie")
            for name in ("caldav", "carddav"):
                fields, _body = self.case(role + "-discovery-" + name, client, "GET", "/.well-known/" + name,
                                           (301, 308))
                destination = urllib.parse.urlsplit(fields["Location"])
                assert destination.scheme == "https" and destination.hostname == "public.test"
                assert destination.port in (None, 443) and destination.path.rstrip("/") == "/remote.php/dav"
            for path in ("/config/config.php", "/lib/base.php", "/data/"):
                _fields, body = self.case(role + "-source-denial-" + str(len(self.report["cases"])), client,
                                          "GET", path, (403, 404))
                assert b"<?php" not in body and b"$CONFIG" not in body
            _fields, body = self.case(role + "-unauthorized-dav", client, "PROPFIND",
                                      "/remote.php/dav/files/fixture/", 401, headers={"Depth": "0"})
            assert ET.fromstring(body).tag == "{DAV:}error"
            token = base64.b64encode(("fixture:" + self.fixture.password).encode()).decode()
            authentication = {"Authorization": "Basic " + token}
            folder = "/remote.php/dav/files/fixture/zubio-" + role
            self.case(role + "-mkcol", client, "MKCOL", folder, 201, headers=authentication)
            for name in (".gitignore", "settings.conf", "secret.key", "archive.bak"):
                path = folder + "/" + name
                content = ("owned-disposable-" + name).encode()
                self.case(role + "-put-" + name, client, "PUT", path, 201, content, authentication)
                fields, data = self.case(role + "-get-" + name, client, "GET", path, 200, headers=authentication)
                assert data == content and fields.get("ETag")
                prop = b'<d:propfind xmlns:d="DAV:"><d:prop><d:getcontentlength/><d:getetag/></d:prop></d:propfind>'
                _fields, xml = self.case(role + "-propfind-" + name, client, "PROPFIND", path, 207, prop,
                                         dict(authentication, Depth="0", **{"Content-Type": "application/xml"}))
                tree = ET.fromstring(xml)
                assert tree.tag == "{DAV:}multistatus"
                assert tree.find(".//{DAV:}getcontentlength").text == str(len(content))
                destination = path + ".moved"
                self.case(role + "-move-" + name, client, "MOVE", path, 201,
                          headers=dict(authentication, Destination="https://public.test" + destination, Overwrite="F"))
                _fields, data = self.case(role + "-moved-get-" + name, client, "GET", destination, 200,
                                          headers=authentication)
                assert data == content
                self.case(role + "-delete-" + name, client, "DELETE", destination, 204, headers=authentication)
            large = bytes(range(256)) * 8192
            path = folder + "/large.bin"
            self.case(role + "-large-put", client, "PUT", path, 201, large, authentication)
            fields, data = self.case(role + "-large-get", client, "GET", path, 200, headers=authentication)
            assert data == large
            etag = fields["ETag"]
            _fields, data = self.case(role + "-range", client, "GET", path, 206,
                                      headers=dict(authentication, Range="bytes=3-1026"))
            assert data == large[3:1027]
            _fields, data = self.case(role + "-conditional", client, "GET", path, 304,
                                      headers=dict(authentication, **{"If-None-Match": etag}))
            assert not data
            self.case(role + "-delete-folder", client, "DELETE", folder, 204, headers=authentication)

    def php(self, role, port):
        with closing(Client(port, self.fixture.certificate, "php.test")) as client:
            _fields, data = self.case(role + "-php-configuration", client, "GET", "/index.php?case=configuration", 200)
            value = json.loads(data)
            assert value["sapi"] == "fpm-fcgi"
            assert value["fix_pathinfo"] == (1 if role == "baseline" else 0)
            self.report.setdefault("php_runtime", {})[role] = value
            form = b"name=Jane+Doe&value=%25"
            fields, data = self.case(role + "-php-form", client, "POST", "/index.php/info?case=inspect", 200,
                                      form, {"Content-Type": "application/x-www-form-urlencoded",
                                             "Authorization": "Bearer disposable-fixture", "Proxy": "http://untrusted.invalid"})
            value = json.loads(data)
            assert value["method"] == "POST" and value["path_info"] == "/info"
            assert value["script"] == "/index.php" and value["https"] == "on"
            assert value["post"] == {"name": "Jane Doe", "value": "%"} and value["raw"] == form.decode()
            assert value["http_proxy"] is None and value["authorization"] == "Bearer disposable-fixture"
            assert len(fields.get_all("Set-Cookie", [])) >= 2
            cookies = {}
            for visits in (1, 2):
                _fields, data = self.case(role + "-php-session-" + str(visits), client,
                                          "GET", "/index.php?case=session", 200, cookies=cookies)
                assert json.loads(data)["visits"] == visits
            payload = bytes(range(256)) * 257
            boundary = "zubio-owned-boundary"
            body = ("--" + boundary + '\r\nContent-Disposition: form-data; name="document"; filename="fixture.bin"\r\n'
                    'Content-Type: application/octet-stream\r\n\r\n').encode() + payload + ("\r\n--" + boundary + "--\r\n").encode()
            _fields, data = self.case(role + "-php-chunked-multipart", client, "POST", "/index.php?case=upload", 200,
                                      iter([body[:4096], body[4096:]]),
                                      {"Content-Type": "multipart/form-data; boundary=" + boundary}, chunked=True)
            value = json.loads(data)
            assert value["error"] == 0 and value["uploaded"] is True and value["size"] == len(payload)
            assert value["sha256"] == hashlib.sha256(payload).hexdigest()
            assert int(value["content_length"]) == len(body)


def expired(*_args):
    raise TimeoutError("whole qualification deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "php", "fpm", "php-extensions", "httpd", "apache-modules", "zubio", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--probe", type=Path, default=Path(__file__).resolve().parents[1] / "tests/fixtures/fpm.php")
    args = parser.parse_args()
    if os.geteuid() == 0 or not __debug__:
        parser.error("run as an ordinary user with Python assertions enabled")
    os.umask(0o077)
    for name in ("archive", "php", "fpm", "php_extensions", "httpd", "apache_modules", "zubio", "probe"):
        setattr(args, name, plain_path(getattr(args, name).resolve(strict=True)))
    args.output = plain_path(args.output.absolute())
    args.output.mkdir(mode=0o700)
    identities = {"checker": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  "fixture": hashlib.sha256(Path(__file__).with_name("nextcloud_fixture.py").read_bytes()).hexdigest(),
                  "probe": hashlib.sha256(args.probe.read_bytes()).hexdigest()}
    report = {"complete": False, "phase": "setup", "cases": [], "source_sha256": identities,
              "python": os.sys.version, "kernel": os.uname().release}
    for name, path in (("checker", Path(__file__)), ("fixture", Path(__file__).with_name("nextcloud_fixture.py")),
                       ("probe", args.probe)):
        write(args.output / (name + "-source.txt"), path.read_text())
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(600)
    try:
        with tempfile.TemporaryDirectory(prefix="znc-") as temporary, ExitStack() as stack:
            root = Path(temporary)
            report["phase"] = "extract-install-fpm"
            print(json.dumps({"stage": report["phase"]}), flush=True)
            fixture = Fixture(args, root, args.output, stack)
            report["identities"], report["archive"] = fixture.identities, fixture.archive
            report["phase"] = "start-web"
            print(json.dumps({"stage": report["phase"]}), flush=True)
            fixture.start_web(args.apache_modules)
            checks = Checks(fixture, report)
            for role, port in (("baseline", fixture.baseline_port), ("candidate", fixture.candidate_port)):
                print(json.dumps({"stage": role + "-php"}), flush=True)
                checks.php(role, port)
                print(json.dumps({"stage": role + "-nextcloud"}), flush=True)
                checks.app(role, port)
            report["native_status"] = fixture.status()
            assert report["native_status"]["active_requests"] == 0
        report["complete"] = True
        report["phase"] = "complete"
        for name, path in (("checker", Path(__file__)), ("fixture", Path(__file__).with_name("nextcloud_fixture.py")),
                           ("probe", args.probe)):
            if hashlib.sha256(path.read_bytes()).hexdigest() != identities[name]:
                report["complete"] = False
                raise ValueError("qualification source changed during execution")
    except Exception as error:
        report["failure_type"] = type(error).__name__
        report["failure"] = str(error)
    finally:
        signal.alarm(0)
        write(args.output / "report.json", json.dumps(report, indent=2) + "\n")
    print(json.dumps({"complete": report["complete"], "phase": report["phase"], "cases": len(report["cases"])}), flush=True)
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
