"""Regression guard for unexpected protocol and renderer features."""
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / "check_runtime_boundary.py"
spec = importlib.util.spec_from_file_location("runtime_boundary", path)
boundary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boundary)


class RendererBoundaryTests(unittest.TestCase):
    def test_reviewed_library_features_pass(self):
        boundary.validate_runtime_features("pulldown-cmark", ["html", "pulldown-cmark-escape"])
        boundary.validate_runtime_features("pulldown-cmark-escape", [])

    def test_unification_cannot_enable_unreviewed_renderer_code(self):
        for feature in ["simd", "getopts", "gen-tests", "serde"]:
            with self.subTest(feature=feature), self.assertRaises(AssertionError):
                boundary.validate_runtime_features("pulldown-cmark", ["html", feature])
        with self.assertRaises(AssertionError):
            boundary.validate_runtime_features("pulldown-cmark-escape", ["simd"])
        with self.assertRaises(AssertionError):
            boundary.validate_runtime_features("pulldown-cmark", [])

    def test_actix_codec_without_optional_features_passes(self):
        boundary.validate_runtime_features("actix-http", [])

    def test_unification_cannot_enable_http_decompression_or_another_protocol_stack(self):
        for feature in ["default", "__compress", "compress-brotli", "compress-gzip",
                        "compress-zstd", "http2", "rustls-0_23", "ws"]:
            with self.subTest(feature=feature), self.assertRaises(AssertionError):
                boundary.validate_runtime_features("actix-http", [feature])


if __name__ == "__main__":
    unittest.main()
