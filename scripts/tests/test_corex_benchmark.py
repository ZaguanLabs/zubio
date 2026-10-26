"""Qualify the original local provider's workload and connection contract."""

import argparse
import http.client
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from corex_benchmark_fixture import Provider, SIZE, corpus  # noqa: E402
from benchmark_corex import apache_path, bounded_integer, percentile  # noqa: E402


class ProviderTests(unittest.TestCase):
    def test_real_wire_small_upload_download_reuse_and_wrong_credentials(self):
        provider = Provider()
        connection = http.client.HTTPConnection("127.0.0.1", provider.server_port, timeout=2)
        try:
            connection.request("GET", "/v1/models")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read())["data"][0]["id"], "gpt-4o-mini")
            for name in ("small", "upload", "download"):
                payload, expected = corpus(name)
                connection.request("POST", "/v1/chat/completions", payload,
                                   {"Authorization": "Bearer fixture-provider", "Content-Type": "application/json"})
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(json.loads(response.read())["choices"][0]["message"]["content"], expected)
            self.assertEqual(provider.requests, 3)
            self.assertEqual(provider.accepts, 1)
            self.assertEqual(provider.unexpected, 0)
            connection.request("POST", "/v1/chat/completions", corpus("small")[0])
            response = connection.getresponse()
            self.assertEqual(response.status, 400)
            response.read()
            self.assertTrue(response.will_close)
            self.assertEqual(provider.requests, 3)
            self.assertEqual(provider.unexpected, 1)
        finally:
            connection.close()
            provider.close()

    def test_corpus_has_actual_large_input_and_output_and_exact_quantiles(self):
        upload, digest = corpus("upload")
        self.assertGreater(len(upload), SIZE)
        self.assertEqual(len(digest), 64)
        download, text = corpus("download")
        self.assertLess(len(download), 1024)
        self.assertEqual(len(text), SIZE)
        values = list(range(1, 101))
        for fraction, expected in ((.5, 50), (.95, 95), (.99, 99)):
            self.assertEqual(percentile(values[::-1], fraction), expected)
        for value in ("0", "5"):
            with self.assertRaises(argparse.ArgumentTypeError):
                bounded_integer(1, 4)(value)
        for value in ('/tmp/path\nListen 0.0.0.0:8080', '/tmp/"quoted', '/tmp/\\escaped'):
            with self.assertRaises(ValueError):
                apache_path(Path(value))


if __name__ == "__main__":
    unittest.main()
