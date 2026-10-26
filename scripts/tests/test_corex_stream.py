"""Owned finite stream fixtures; no production credentials or network calls."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("corex_stream", Path(__file__).parents[1] / "check_corex_stream.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def event(delta=None, reason=None, usage=None):
    value = {"object": "chat.completion.chunk", "choices": []}
    if delta is not None:
        value["choices"] = [{"index": 0, "delta": delta, "finish_reason": reason}]
    if usage is not None:
        value["usage"] = usage
    return b"data: " + json.dumps(value, ensure_ascii=False).encode() + b"\n\n"


USAGE = {"prompt_tokens": 1, "completion_tokens": 3, "total_tokens": 4}
COMPLETE = event({"role": "assistant", "content": "zubio"}) + event({"content": "-ok"}) + event({}, "stop") + event(usage=USAGE) + b"data: [DONE]\n\n"


class StreamTests(unittest.TestCase):
    def test_every_byte_split_preserves_the_exact_answer_and_terminal_state(self):
        for split in range(len(COMPLETE) + 1):
            stream = checker.Stream()
            stream.feed(COMPLETE[:split], 0)
            stream.feed(COMPLETE[split:], 1)
            self.assertTrue(stream.result()["passed"], split)
            self.assertEqual(stream.result()["usage"], USAGE)

    def test_coalesced_events_do_not_claim_incremental_delivery(self):
        stream = checker.Stream()
        stream.feed(COMPLETE, 0)
        self.assertTrue(stream.result()["passed"])
        self.assertFalse(stream.result()["incremental_content"])
        stream = checker.Stream()
        first = COMPLETE.index(b"\n\n") + 2
        stream.feed(COMPLETE[:first], 0)
        stream.feed(COMPLETE[first:], 1)
        self.assertTrue(stream.result()["incremental_content"])

    def test_crlf_comments_multiline_data_and_partial_characters(self):
        source = event({"reasoning_content": "é🙂"}) + COMPLETE
        data = b": heartbeat\r\n\r\n" + source.replace(b'data: {', b'data: {\ndata: ').replace(b"\n", b"\r\n")
        stream = checker.Stream()
        for byte in data:
            stream.feed(bytes([byte]), 0)
        self.assertTrue(stream.result()["passed"])
        self.assertEqual(stream.result()["reasoning_bytes"], 6)

    def test_incomplete_and_wrong_answers_fail_even_with_a_done_marker(self):
        for value in [COMPLETE[:-1], COMPLETE.replace(b"zubio", b"other"), COMPLETE.replace(b'"stop"', b'"length"'), COMPLETE.replace(event(usage=USAGE), b"")]:
            stream = checker.Stream()
            stream.feed(value, 0)
            self.assertFalse(stream.result()["passed"])

    def test_duplicate_terminal_data_after_terminal_and_error_chunks_are_rejected(self):
        for tail in [b"data: [DONE]\n\n", event({"content": "extra"})]:
            stream = checker.Stream()
            stream.feed(COMPLETE, 0)
            with self.assertRaises(ValueError):
                stream.feed(tail, 1)
        for value in [b'data: {"error":{"message":"fixture"}}\n\n', b'data: {"object":"other","choices":[]}\n\n', b'data: invalid\n\n']:
            with self.assertRaises(ValueError):
                checker.Stream().feed(value, 0)

    def test_malformed_content_role_usage_and_event_budgets_are_rejected(self):
        for value in [event({"content": 1}), event({"role": "user"}), event(usage={"prompt_tokens": True}), event(usage=USAGE) * 2, event({}) * 257, b":" * 65_537, b":" * 1_048_577]:
            with self.assertRaises(ValueError):
                checker.Stream().feed(value, 0)


class InputTests(unittest.TestCase):
    def test_invalid_inputs_and_existing_output_never_open_a_connection(self):
        with tempfile.TemporaryDirectory(prefix="zubio-corex-check-") as directory:
            output = Path(directory) / "report.json"
            args = argparse.Namespace(origin="https://public.test", connect="127.0.0.1:8443", model="fixture/model", ca_file=None, output=output)
            with patch.dict(os.environ, {"ZAGUAN_API_KEY": "fixture-only"}, clear=True), patch("socket.create_connection", side_effect=AssertionError("unexpected connection")):
                for field, value in [("origin", "http://public.test"), ("origin", "https://user:secret@public.test"), ("origin", "https://public.test/path"), ("connect", "localhost:8443"), ("connect", "127.0.0.1:0"), ("model", "")]:
                    original = getattr(args, field)
                    setattr(args, field, value)
                    with self.assertRaises((ValueError, TypeError)):
                        checker.run(args)
                    setattr(args, field, original)
                    self.assertFalse(output.exists())
                output.write_bytes(b"unchanged")
                with self.assertRaises(FileExistsError):
                    checker.run(args)
                self.assertEqual(output.read_bytes(), b"unchanged")
            with patch.dict(os.environ, {}, clear=True), self.assertRaises(ValueError):
                checker.run(args)


if __name__ == "__main__":
    unittest.main()
