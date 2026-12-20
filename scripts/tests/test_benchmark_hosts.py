"""Fixed-rate evidence must account for missing starts and misrouted replies."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from scripts import benchmark_hosts as hosts


class BenchmarkHostsTests(unittest.TestCase):
    def test_equal_length_response_from_wrong_host_or_transport_fails(self):
        client = Mock()
        response = client.getresponse.return_value
        response.status = 200
        for site, kind, expected in [(2, "unix", "ok"), (5, "unix", "wrong_body"),
                                     (2, "tcp", "wrong_body")]:
            response.read.return_value = hosts.payload(hosts.host(site), kind)
            self.assertEqual(hosts.get(client, 2), expected)
        response.status = 503
        self.assertEqual(hosts.get(client, 2), "503")

    def test_late_slots_count_as_missed_without_catch_up_traffic(self):
        with patch.object(hosts, "get") as get:
            result = hosts.lane(0, 132, 0, 100, 1, time.monotonic() - 3)
        get.assert_not_called()
        report = hosts.summarize([result])
        self.assertEqual(report["outcomes"], {"missed": 100})
        self.assertEqual(report["latency_from_schedule"], {})

    def test_percentiles_keep_slow_and_unaffected_sites_separate(self):
        report = hosts.summarize([
            ({"ok": 4}, {"unix": [1, 3, 2], "slow": [21]}),
            ({"ok": 1, "503": 2}, {"unix": [4]}),
        ])
        self.assertEqual(report["outcomes"], {"ok": 5, "503": 2})
        self.assertEqual(report["latency_from_schedule"]["unix"]["p99_ms"], 4)
        self.assertEqual(report["latency_from_schedule"]["slow"]["p99_ms"], 21)

    def test_failure_retains_private_report_and_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "daemon"
            binary.write_text("#!/bin/sh\nexit 1\n")
            binary.chmod(0o700)
            output = Path(tmp) / "evidence.json"
            cmd = [sys.executable, hosts.__file__, "--binary", str(binary),
                   "--output", str(output), "--sites", "3"]
            self.assertEqual(subprocess.run(cmd, capture_output=True, timeout=15).returncode, 1)
            evidence = output.read_bytes()
            self.assertFalse(json.loads(evidence)["passed"])
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertNotEqual(subprocess.run(cmd, capture_output=True, timeout=15).returncode, 0)
            self.assertEqual(output.read_bytes(), evidence)
