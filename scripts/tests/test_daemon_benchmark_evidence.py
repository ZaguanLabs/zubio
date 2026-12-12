"""A failed benchmark must retain evidence and preserve prior outputs."""
import hashlib
import importlib.util
import socket
import ssl
import threading
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/benchmark_daemon.py"


class DaemonBenchmarkEvidence(unittest.TestCase):
    def test_failed_startup_retains_bounded_evidence_and_binary_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "failed-fixture"
            binary.write_text("#!/bin/sh\nexit 7\n")
            binary.chmod(0o700)
            output = root / "failure.json"
            run = subprocess.run([sys.executable, str(SCRIPT), "--binary", str(binary),
                                  "--output", str(output), "--requests", "32",
                                  "--concurrency", "1", "--handlers", "static"],
                                 capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 1, run.stderr)
            report = json.loads(output.read_text())
            self.assertFalse(report["passed"])
            self.assertEqual(report["binary_sha256"], hashlib.sha256(binary.read_bytes()).hexdigest())
            self.assertEqual(report["failure"]["daemon_exit"], 7)
            self.assertEqual(report["failure"]["scenarios"], [])
            self.assertEqual(report["failure"]["error"], "isolated daemon failed startup")
            self.assertLessEqual(len(report["failure"]["daemon_stderr"].encode()), 8192)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_fresh_tls_driver_finishes_close_notify_after_reading_a_close_response(self):
        spec = importlib.util.spec_from_file_location("daemon_benchmark", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            certificate, key = root / "cert.pem", root / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj",
                            "/CN=audit.test", "-addext", "subjectAltName=DNS:audit.test",
                            "-addext", "basicConstraints=critical,CA:FALSE", "-keyout",
                            str(key), "-out", str(certificate)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate, key)
            failures = []
            observed = []
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(2)
                listener.settimeout(5)
                def serve():
                    try:
                        for _ in range(2):
                            raw, _ = listener.accept()
                            raw.settimeout(5)
                            with context.wrap_socket(raw, server_side=True,
                                                     suppress_ragged_eofs=False) as tls:
                                header = bytearray()
                                while not header.endswith(b"\r\n\r\n"):
                                    part = tls.recv(1)
                                    if not part or len(header) >= 16384:
                                        raise RuntimeError("fixture request header failed")
                                    header.extend(part)
                                self.assertIn(b"Connection: close\r\n", header)
                                tls.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4096\r\n\r\n" + module.BODY)
                                # Strict TLS EOF distinguishes close_notify from
                                # an abruptly closed TCP socket after a full body.
                                self.assertEqual(tls.recv(1), b"")
                                tls.unwrap().close()
                                observed.append(True)
                    except BaseException as error:
                        failures.append(error)
                worker = threading.Thread(target=serve, daemon=True)
                worker.start()
                samples = module.workload(listener.getsockname()[1], "/blob", 2,
                                          str(certificate), True)
                worker.join(timeout=6)
                self.assertFalse(worker.is_alive())
                self.assertEqual(failures, [])
                self.assertEqual(len(samples), 2)
                self.assertEqual(observed, [True, True])

    def test_existing_output_rejects_before_running_a_fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "unused-fixture"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o700)
            output = root / "existing.json"
            output.write_bytes(b"preserved evidence\n")
            run = subprocess.run([sys.executable, str(SCRIPT), "--binary", str(binary),
                                  "--output", str(output), "--requests", "32",
                                  "--concurrency", "1"], capture_output=True, timeout=5)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(output.read_bytes(), b"preserved evidence\n")


if __name__ == "__main__":
    unittest.main()
