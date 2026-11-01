#!/usr/bin/env python3
"""Qualify an explicitly supplied, publisher-verified disposable Nextcloud release."""

import argparse
import base64
from contextlib import ExitStack, closing
import hashlib
from html.parser import HTMLParser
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
from http2_fixture import Client as Http2Client


RESPONSE_LIMIT = 8_388_608


class Page(HTMLParser):
    """Read only the documented page token; never persist page/session values."""
    def __init__(self, body):
        super().__init__(convert_charrefs=True)
        self.token = None
        self.user = None
        self.feed(body.decode("utf-8"))
        if not self.token:
            raise ValueError("page lacks a request token")

    def handle_starttag(self, tag, attrs):
        if tag == "head":
            for name, value in attrs:
                if name == "data-user":
                    self.user = value
                if name == "data-requesttoken":
                    if self.token is not None or not value or len(value) > 4096:
                        raise ValueError("invalid page request token")
                    self.token = value


def public_location(value):
    parsed = urllib.parse.urlsplit(urllib.parse.urljoin("https://public.test", value))
    if (parsed.scheme != "https" or parsed.hostname != "public.test"
            or parsed.port not in (None, 443) or parsed.username is not None
            or parsed.password is not None or parsed.fragment):
        raise ValueError("redirect/destination escaped public origin")
    return parsed


def dav_response(body, path, length=None):
    tree = ET.fromstring(body)
    assert tree.tag == "{DAV:}multistatus"
    responses = tree.findall("{DAV:}response")
    assert len(responses) == 1
    href = public_location(responses[0].find("{DAV:}href").text)
    assert urllib.parse.unquote(href.path).rstrip("/") == path.rstrip("/")
    if length is not None:
        properties = [p.find("{DAV:}prop") for p in responses[0].findall("{DAV:}propstat")
                      if p.find("{DAV:}status").text == "HTTP/1.1 200 OK"]
        assert len(properties) == 1
        assert properties[0].find("{DAV:}getcontentlength").text == str(length)
        assert properties[0].find("{DAV:}getetag").text


def session_cookie_flags(fields):
    count = 0
    for field in fields.get_all("Set-Cookie", []):
        parsed = SimpleCookie()
        parsed.load(field)
        for name, item in parsed.items():
            if name.startswith("oc"):
                assert item["secure"] and item["httponly"] and item["path"] == "/"
                assert item["samesite"].lower() in ("lax", "strict")
                count += 1
    assert count >= 2


class Client(http.client.HTTPConnection):
    http_version = "1.1"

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
            if self.sock is not None:
                self.sock.close()
                self.sock = None
            raw.close()
            raise


def send(client, method, path, body=None, headers=None, cookies=None, chunked=False):
    fields = {"Host": client.host}
    fields.update(headers or {})
    if cookies:
        fields["Cookie"] = "; ".join(name + "=" + value for name, value in cookies.items())
    if isinstance(client, Http2Client):
        status, fields, data = client.exchange(method, path, body, fields, chunked, RESPONSE_LIMIT)
    else:
        client.request(method, path, body, fields, encode_chunked=chunked)
        response = client.getresponse()
        status, fields = response.status, response.headers
        data = response.read(RESPONSE_LIMIT + 1)
    lengths = fields.get_all("Content-Length", [])
    if len(lengths) > 1 or lengths and fields.get_all("Transfer-Encoding"):
        raise ValueError("ambiguous frontend framing")
    if len(data) > RESPONSE_LIMIT:
        raise ValueError("application response limit")
    if cookies is not None:
        for value in fields.get_all("Set-Cookie", []):
            parsed = SimpleCookie()
            parsed.load(value)
            for name, item in parsed.items():
                if item["max-age"] == "0":
                    cookies.pop(name, None)
                else:
                    cookies[name] = item.value
    return status, fields, data


class Checks:
    def __init__(self, fixture, report, http2=False):
        self.fixture, self.report = fixture, report
        self.http2 = http2

    def client(self, port, hostname="public.test"):
        if self.http2:
            return Http2Client(self.fixture.curl, self.fixture.root, port, self.fixture.certificate, hostname)
        return Client(port, self.fixture.certificate, hostname)

    def case(self, name, client, method, path, expected, body=None, headers=None, cookies=None, chunked=False):
        self.report["phase"] = name
        status, fields, data = send(client, method, path, body, headers, cookies, chunked)
        if status not in ([expected] if isinstance(expected, int) else expected):
            raise ValueError("unexpected application status at " + name + ": " + str(status))
        self.report["cases"].append({"name": name, "method": method, "status": status,
                                     "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                     "http_version": client.http_version})
        return fields, data

    def app(self, role, port):
        with closing(self.client(port)) as client:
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
                dav_response(xml, path, len(content))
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
            self.chunks(role, client, port, folder, authentication)
            self.case(role + "-delete-folder", client, "DELETE", folder, 204, headers=authentication)

    def chunks(self, role, client, port, folder, authentication):
        first = bytes(range(256)) * 20_480  # A full 5 MiB, not a sub-minimum test chunk.
        last = b"last-chunk-\x00\xff" * 4097
        total = len(first) + len(last)
        destination = folder + "/assembled.bin"
        upload = "/remote.php/dav/uploads/fixture/zubio-" + role
        fields = dict(authentication, Destination="https://public.test" + destination,
                      **{"OC-Total-Length": str(total)})
        self.case(role + "-chunks-start", client, "MKCOL", upload, 201, headers=fields)
        self.case(role + "-chunks-last-first", client, "PUT", upload + "/00002", 201, last, fields)
        # Resume from a new frontend connection. The upload state belongs to the
        # application, rather than the HTTP connection or Zubio's pool.
        with closing(self.client(port)) as resumed:
            self.case(role + "-chunks-resume-first", resumed, "PUT", upload + "/00001", 201, first, fields)
            self.case(role + "-chunks-intermediate-denied", resumed, "GET", upload + "/00001", 405,
                      headers=authentication)
            self.case(role + "-chunks-assemble", resumed, "MOVE", upload + "/.file", 201, headers=fields)
            _fields, data = self.case(role + "-chunks-exact-get", resumed, "GET", destination, 200,
                                      headers=authentication)
            assert data == first + last
            self.case(role + "-chunks-upload-removed", resumed, "PROPFIND", upload, 404,
                      headers=dict(authentication, Depth="0"))
            self.case(role + "-chunks-abort-start", resumed, "MKCOL", upload, 201, headers=fields)
            self.case(role + "-chunks-abort-put", resumed, "PUT", upload + "/00001", 201, first, fields)
            self.case(role + "-chunks-abort", resumed, "DELETE", upload, 204, headers=authentication)
            self.case(role + "-chunks-abort-removed", resumed, "PROPFIND", upload, 404,
                      headers=dict(authentication, Depth="0"))
            # Aborting another upload to the same destination must not corrupt
            # the already completed file.
            _fields, data = self.case(role + "-chunks-abort-preserves-file", resumed, "GET", destination, 200,
                                      headers=authentication)
            assert data == first + last
        self.report.setdefault("chunked_upload", {})[role] = {
            "first_bytes": len(first), "last_bytes": len(last), "total_bytes": total,
            "sha256": hashlib.sha256(first + last).hexdigest(), "resumed_new_connection": True}

    def login(self, role, port):
        cookies = {}
        form_headers = {"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://public.test"}
        login_path = "/index.php/login"
        user_path = "/ocs/v2.php/cloud/user?format=json"
        ocs = {"OCS-APIRequest": "true"}
        with closing(self.client(port)) as client:
            fields, body = self.case(role + "-session-login-page", client, "GET", login_path, 200, cookies=cookies)
            session_cookie_flags(fields)
            Page(body)
            bad = urllib.parse.urlencode({"user": "fixture", "password": self.fixture.password,
                                         "requesttoken": "zubio-invalid-token"}).encode()
            fields, _body = self.case(role + "-session-bad-csrf", client, "POST", login_path, 303,
                                      bad, form_headers, cookies)
            assert public_location(fields["Location"]).path.rstrip("/").endswith("/login")
            self.case(role + "-session-bad-csrf-unauthenticated", client, "GET", user_path, 401,
                      headers=ocs, cookies=cookies)
            fields, body = self.case(role + "-session-fresh-login-page", client, "GET", login_path, 200, cookies=cookies)
            token = Page(body).token
            good = urllib.parse.urlencode({"user": "fixture", "password": self.fixture.password,
                                          "requesttoken": token}).encode()
            fields, _body = self.case(role + "-session-authenticate", client, "POST", login_path, 303,
                                      good, form_headers, cookies)
            location = public_location(fields["Location"])
            assert not location.path.rstrip("/").endswith("/login")
            # Authentication rotates the session token. Obtain the token from
            # the resulting authenticated page, as the browser does.
            for step in range(4):
                path = urllib.parse.urlunsplit(("", "", location.path, location.query, ""))
                fields, body = self.case(role + "-session-app-" + str(step), client, "GET", path,
                                          (200, 301, 302, 303, 307, 308), cookies=cookies)
                if fields.get("Location"):
                    location = public_location(fields["Location"])
                else:
                    page = Page(body)
                    assert page.user == "fixture"
                    token = page.token
                    break
            else:
                raise ValueError("authenticated application redirect limit")
            _fields, body = self.case(role + "-session-cookie-identity", client, "GET", user_path, 200,
                                      headers=ocs, cookies=cookies)
            value = json.loads(body)["ocs"]
            assert value["meta"]["status"] == "ok" and value["data"]["id"] == "fixture"
            path = "/remote.php/dav/files/fixture/"
            self.case(role + "-session-dav-missing-csrf", client, "PROPFIND", path, 401,
                      headers={"Depth": "0"}, cookies=cookies)
            _fields, body = self.case(role + "-session-dav-valid-csrf", client, "PROPFIND", path, 207,
                                      headers={"Depth": "0", "requesttoken": token}, cookies=cookies)
            dav_response(body, path)
            old_cookies = dict(cookies)
            fields, _body = self.case(role + "-session-logout", client, "GET", "/index.php/logout", 303,
                                      headers={"requesttoken": token}, cookies=cookies)
            assert public_location(fields["Location"]).path.rstrip("/").endswith("/login")
            self.case(role + "-session-logout-revokes-old-cookie", client, "GET", user_path, 401,
                      headers=ocs, cookies=old_cookies)
        self.report.setdefault("login_session", {})[role] = {
            "cookie_identity": True, "invalid_csrf_rejected": True, "dav_csrf_checked": True,
            "logout_revoked_old_cookie": True, "secure_httponly_samesite_session_cookies": True}

    def php(self, role, port):
        with closing(self.client(port, "php.test")) as client:
            _fields, data = self.case(role + "-php-configuration", client, "GET", "/index.php?case=configuration", 200)
            value = json.loads(data)
            assert value["sapi"] == "fpm-fcgi"
            assert value["fix_pathinfo"] == (1 if role.startswith("baseline") else 0)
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
    for name in ("archive", "php", "fpm", "php-extensions", "httpd", "apache-modules", "zubio", "zubioctl", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--curl", type=Path, help="also run the corpus over checked HTTP/2 with this inspected curl")
    parser.add_argument("--probe", type=Path, default=Path(__file__).resolve().parents[1] / "tests/fixtures/fpm.php")
    args = parser.parse_args()
    if os.geteuid() == 0 or not __debug__:
        parser.error("run as an ordinary user with Python assertions enabled")
    os.umask(0o077)
    if args.curl:
        args.curl = plain_path(args.curl.resolve(strict=True))
    for name in ("archive", "php", "fpm", "php_extensions", "httpd", "apache_modules", "zubio", "zubioctl", "probe"):
        setattr(args, name, plain_path(getattr(args, name).resolve(strict=True)))
    args.output = plain_path(args.output.absolute())
    args.output.mkdir(mode=0o700)
    sources = {"checker": Path(__file__), "fixture": Path(__file__).with_name("nextcloud_fixture.py"),
               "http2_client": Path(__file__).with_name("http2_fixture.py"),
               "support": Path(__file__).with_name("corex_benchmark_fixture.py"), "probe": args.probe}
    identities = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in sources.items()}
    report = {"complete": False, "phase": "setup", "cases": [], "source_sha256": identities,
              "python": os.sys.version, "kernel": os.uname().release}
    for name, path in sources.items():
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
            for http2 in ([False, True] if args.curl else [False]):
                checks = Checks(fixture, report, http2)
                for role, port in (("baseline", fixture.baseline_port), ("candidate", fixture.candidate_port)):
                    role += "-h2" if http2 else ""
                    print(json.dumps({"stage": role + "-php"}), flush=True)
                    checks.php(role, port)
                    print(json.dumps({"stage": role + "-nextcloud"}), flush=True)
                    checks.app(role, port)
                    print(json.dumps({"stage": role + "-login-session"}), flush=True)
                    checks.login(role, port)
            report["native_status"] = fixture.status()
            assert report["native_status"]["active_requests"] == 0
        report["complete"] = True
        report["phase"] = "complete"
        for name, path in sources.items():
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
