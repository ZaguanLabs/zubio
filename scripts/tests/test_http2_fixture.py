"""Test the external client's protocol proof, bounds and process cleanup."""

from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from http2_fixture import Client, MARKER, bounded_run, option, reply  # noqa: E402


class Http2ClientTests(unittest.TestCase):
    def test_head_has_representation_length_without_response_body(self):
        wire = b"HTTP/2 200\r\ncontent-length: 4096\r\n\r\n" + MARKER + b"2 1\n"
        self.assertEqual(reply(wire, 1024, head=True)[2], b"")
        with self.assertRaises(ValueError):
            reply(wire, 1024)
        with self.assertRaises(ValueError):
            reply(wire.replace(MARKER, b"forbidden" + MARKER), 1024, head=True)
        for value in [b"-1", b"+1", b"invalid", b"18446744073709551616"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                reply(wire.replace(b"4096", value), 1024, head=True)

    def test_protocol_framing_cookies_and_binary_bytes(self):
        body = b"binary\x00\xff" + MARKER + b"spoofed"
        wire = (b"HTTP/2 100\r\n\r\nHTTP/2 200\r\ncontent-length: " + str(len(body)).encode()
                + b"\r\nset-cookie: one=1\r\nset-cookie: two=2\r\n\r\n" + body + MARKER + b"2 1\n")
        status, fields, actual = reply(wire, 1024)
        self.assertEqual(status, 200)
        self.assertEqual(fields.get_all("Set-Cookie"), ["one=1", "two=2"])
        self.assertEqual(actual, body)
        for broken in (wire.replace(b"2 1\n", b"1.1 1\n"), wire.replace(b"2 1\n", b"2 0\n"),
                       wire.replace(b"HTTP/2 200", b"HTTP/1.1 200"),
                       wire.replace(b"content-length:", b"transfer-encoding:"),
                       wire.replace(b"content-length:", b"content-length: 1\r\ncontent-length:"),
                       b"HTTP/2 204\r\n\r\nforbidden" + MARKER + b"2 1\n"):
            with self.assertRaises(ValueError):
                reply(broken, 1024)
        with self.assertRaises(ValueError):
            reply(wire, len(body) - 1)
        self.assertEqual(reply(b"HTTP/2 204\r\n\r\n" + MARKER + b"2 1\n", 1)[0], 204)

    def test_secret_configuration_private_body_and_unknown_length(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            client = Client(root / "curl", root, 12345, root / "cert", "php.test")
            def inspect(executable, configuration, limit):
                self.assertEqual(executable, root / "curl")
                self.assertIn('header = "Authorization: Bearer secret-token"', configuration)
                self.assertIn('header = "Content-Length:"', configuration)
                self.assertNotIn('location\n', configuration)
                files = list(root.glob("h2-client-*/body"))
                self.assertEqual(len(files), 1)
                self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
                self.assertEqual(files[0].read_bytes(), b"unknown\x00body")
                return b"HTTP/2 200\r\ncontent-length: 2\r\n\r\nok" + MARKER + b"2 1\n"
            with patch("http2_fixture.bounded_run", side_effect=inspect):
                self.assertEqual(client.exchange("POST", "/index.php", iter([b"unknown\x00", b"body"]),
                                                 {"Authorization": "Bearer secret-token"}, True, 1024)[2], b"ok")
            self.assertEqual(list(root.iterdir()), [])
        self.assertEqual(option("header", 'value "quoted" \\ end'), 'header = "value \\"quoted\\" \\\\ end"\n')
        for value in ("x\ny", "x\ry", "x\x00y"):
            with self.assertRaises(ValueError):
                option("header", value)

    def test_bounded_pipe_pump_kills_and_reaps_overflow_child(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "curl"
            executable.write_text("#!" + sys.executable + "\nimport os,sys,time\nsys.stdin.buffer.read()\n"
                                  "os.write(1,b'x'*8192)\ntime.sleep(30)\n")
            executable.chmod(0o700)
            children = []
            original = subprocess.Popen
            def spawn(*args, **kwargs):
                self.assertEqual(args[0], [str(executable), "-q", "--config", "-"])
                self.assertNotIn("secret", " ".join(args[0]))
                child = original(*args, **kwargs)
                children.append(child)
                return child
            with patch("http2_fixture.subprocess.Popen", side_effect=spawn):
                with self.assertRaisesRegex(ValueError, "response limit"):
                    bounded_run(executable, "header = secret\n", 64)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())
            self.assertTrue(children[0].stdin.closed and children[0].stdout.closed)


if __name__ == "__main__":
    unittest.main()
