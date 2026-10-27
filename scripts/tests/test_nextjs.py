"""Public corpus boundaries and strict response oracles for the live checker."""

import base64
from copy import deepcopy
from email.message import Message
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_nextjs import cases, compare, public_requests, rsc_target  # noqa: E402


def receipt():
    rows = []
    for index in range(4):
        body = bytes(range(128)) + bytes([index])
        rows.append({"path": "/" if index == 0 else f"/_next/static/chunks/asset{index}.js?dpl=fixture",
                     "status": 200, "body_base64": base64.b64encode(body).decode(),
                     "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                     "headers": [["ETag", '"fixture"'], ["Last-Modified", "Mon, 26 Oct 2026 10:00:00 GMT"]]})
    return {"certificate_verified": True, "leaf_pinned": True, "auth_supplied": False,
            "followed_redirects": False, "method": "GET", "requests": rows}


class NextjsTests(unittest.TestCase):
    def test_only_captured_root_assets_and_readonly_methods_are_generated(self):
        corpus = cases(receipt())
        self.assertEqual(len(corpus), 24)
        self.assertEqual({case["method"] for case in corpus}, {"GET", "HEAD"})
        self.assertEqual({case["path"] for case in corpus}, {row["path"] for row in receipt()["requests"]})
        self.assertTrue(all(case["expected"] == b"" for case in corpus if case["method"] == "HEAD"))
        selected = next(case for case in corpus if case["id"] == "route-1-range")
        self.assertEqual(selected["expected"], bytes(range(1, 32)))
        self.assertEqual(selected["status"], 206)

    def test_unverified_authenticated_redirected_corrupt_and_foreign_receipts_fail(self):
        for key, value in [("certificate_verified", False), ("leaf_pinned", False),
                           ("auth_supplied", True), ("followed_redirects", True), ("method", "POST")]:
            data = receipt()
            data[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                list(public_requests(data))
        for path in ["//foreign.test/asset.js", "https://foreign.test/asset.js", "/api/private", "/_next/static/../private",
                     "/_next/static/%2e%2e/private", "/_next/static/a\r\nInjected: value", "/_next/static/file#fragment"]:
            data = receipt()
            data["requests"][1]["path"] = path
            with self.subTest(path=path), self.assertRaises(ValueError):
                list(public_requests(data))
        data = receipt()
        data["requests"][1]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            cases(data)
        data = receipt()
        data["requests"][2]["path"] = data["requests"][1]["path"] + "-another-query"
        with self.assertRaises(ValueError):
            cases(data)

    def test_oracle_checks_bytes_cache_cookie_and_rsc_semantics_without_logging_values(self):
        case = {"id": "owned", "route": 0, "method": "GET", "status": 200, "expected": b"same"}
        fields = Message()
        fields["Content-Type"] = "text/html"
        fields["ETag"] = '"owned"'
        fields["Set-Cookie"] = "session=private-token; Secure; HttpOnly"
        result = compare(case, (200, fields, b"same"), (200, fields, b"same"))
        self.assertTrue(result["runtime_passed"])
        self.assertNotIn("private-token", json.dumps(result))
        for status, body in [(201, b"same"), (200, b"diff")]:
            self.assertFalse(compare(case, (200, fields, b"same"), (status, fields, body))["runtime_passed"])
        for key in ["ETag", "Set-Cookie", "Content-Type"]:
            altered = deepcopy(fields)
            altered.replace_header(key, "different")
            self.assertFalse(compare(case, (200, fields, b"same"), (200, altered, b"same"))["runtime_passed"])
        rsc = case | {"rsc": True}
        self.assertFalse(compare(rsc, (200, fields, b"same"), (200, fields, b"same"))["runtime_passed"])
        fields.replace_header("Content-Type", "text/x-component")
        self.assertTrue(compare(rsc, (200, fields, b"same"), (200, fields, b"same"))["runtime_passed"])

    def test_only_one_root_cachebuster_redirect_can_be_followed(self):
        self.assertEqual(rsc_target("/?_rsc=owned_123"), "/?_rsc=owned_123")
        self.assertEqual(rsc_target("/?_rsc="), "/?_rsc=")
        self.assertEqual(rsc_target("/?_rsc"), "/?_rsc")
        for target in ["https://foreign.test/?_rsc=x", "//foreign.test/?_rsc=x", "/login?_rsc=x",
                       "/?_rsc=x&write=1", "/?_rsc=x&_rsc=y", "/?_rsc=%0d%0a", "/?_rsc=x#fragment"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                rsc_target(target)

    def test_head_and_partial_metadata_cannot_agree_on_a_wrong_length(self):
        head = {"id": "head", "route": 0, "method": "HEAD", "status": 200,
                "expected": b"", "representation_size": 129}
        fields = Message()
        fields["Content-Length"] = "0"
        wrong = (200, fields, b"")
        self.assertFalse(compare(head, wrong, wrong, wrong)["runtime_passed"])
        fields.replace_header("Content-Length", "129")
        self.assertTrue(compare(head, wrong, wrong, wrong)["runtime_passed"])
        partial = head | {"method": "GET", "status": 206, "expected": b"x" * 31, "range_total": 129}
        fields.replace_header("Content-Length", "31")
        fields["Content-Range"] = "bytes 1-31/999"
        response = (206, fields, b"x" * 31)
        self.assertFalse(compare(partial, response, response, response)["runtime_passed"])
        fields.replace_header("Content-Range", "bytes 1-31/129")
        self.assertTrue(compare(partial, response, response, response)["runtime_passed"])

    def test_origin_proves_stricter_vary_and_keeps_application_error_visible(self):
        source, origin = Message(), Message()
        source["Vary"] = "Accept-Encoding"
        origin["Vary"] = "RSC, Accept-Encoding"
        case = {"id": "owned", "route": 0, "method": "GET", "status": 200, "expected": b"same"}
        result = compare(case, (200, source, b"same"), (200, origin, b"same"), (200, origin, b"same"))
        self.assertTrue(result["runtime_passed"])
        self.assertTrue(result["preserved_origin_vary"])
        reordered = deepcopy(origin)
        reordered.replace_header("Vary", "accept-encoding, rsc")
        result = compare(case, (200, reordered, b"same"), (200, origin, b"same"), (200, origin, b"same"))
        self.assertTrue(result["runtime_passed"])
        self.assertEqual(result["semantic_header_differences"], [])
        dropped = compare(case, (200, source, b"same"), (200, source, b"same"), (200, origin, b"same"))
        self.assertFalse(dropped["runtime_passed"])
        error = case | {"status": 416, "expected": None, "unsatisfied_range": True}
        reply = (500, source, b"Internal Server Error")
        result = compare(error, reply, reply, reply)
        self.assertTrue(result["runtime_passed"])
        self.assertFalse(result["application_expectation_met"])
        self.assertFalse(compare(case, reply, reply, reply)["runtime_passed"])


if __name__ == "__main__":
    unittest.main()
