"""Exercise parsed-file coverage without approving omitted source behavior."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_apache_dump import MAX_DUMP, coverage, parse, read  # noqa: E402


DUMP = b"""# In file: /fixture/main.conf
#   3:
<VirtualHost 127.0.0.1:18080>
  #   4:
  ServerName fixture-secret.test
# In file: /fixture/shared.conf
  #   2:
  <FilesMatch "[.]private$"> # retained annotation
    #   3:
    Require all denied
  </FilesMatch>
# In file: /fixture/main.conf
</VirtualHost>
"""


def manifest():
    return [{"source": "/fixture/main.conf", "resolved": "/fixture/main.conf"},
            {"source": "/fixture/link.conf", "resolved": "/fixture/shared.conf"},
            {"source": "/fixture/loaders.conf", "resolved": "/fixture/loaders.conf"}]


class ApacheDumpTests(unittest.TestCase):
    def test_locations_sections_aliases_and_redaction(self):
        entries = parse(DUMP)
        self.assertEqual([(e.line, e.directive, e.block) for e in entries],
                         [(3, "virtualhost", True), (4, "servername", False),
                          (2, "filesmatch", True), (3, "require", False)])
        self.assertEqual(entries[2].file, "/fixture/shared.conf")
        self.assertNotIn("/fixture/", repr(entries))
        self.assertNotIn("fixture-secret", repr(entries))
        result = coverage(DUMP, manifest())
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["parsed_virtualhosts"], 1)
        self.assertEqual(result["parsed_files"], 2)
        self.assertFalse(result["qualifies_policy"])
        self.assertFalse(result["deployable"])
        # An elided loader file is not called inactive or a false condition.
        self.assertNotIn("inactive", json.dumps(result))

    def test_missing_file_is_detected_without_exposing_its_name(self):
        result = coverage(DUMP, manifest()[:1])
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["uncaptured_files"], 1)
        self.assertEqual(len(result["uncaptured_path_sha256"][0]), 64)
        self.assertNotIn("shared.conf", json.dumps(result))
        self.assertNotIn("fixture-secret", json.dumps(result))
        variant = DUMP.replace(b"/fixture/shared.conf", b"/fixture/link/../shared.conf")
        self.assertEqual(coverage(variant, manifest())["uncaptured_files"], 1)

    def test_ambiguous_malformed_and_resource_exhausting_layouts_fail(self):
        for data in [b"", DUMP[:-16], DUMP.replace(b"</VirtualHost>", b"</Directory>"),
                     DUMP.replace(b"#   3:", b"#   0:", 1),
                     DUMP.replace(b"#   3:", b"#1000001:", 1),
                     DUMP.replace(b"#   4:\n", b"#   4:\n#   5:\n"),
                     DUMP.replace(b"  ServerName", b"ServerName"),
                     DUMP.replace(b"/fixture/main.conf", b"relative.conf"),
                     DUMP.replace(b"ServerName", b"\xffServerName"),
                     DUMP.replace(b"ServerName", b"\x00ServerName"),
                     b"x" * (MAX_DUMP + 1), b"\n" * 65_537,
                     b"x" * 16_385]:
            with self.subTest(size=len(data)):
                with self.assertRaises(ValueError):
                    parse(data)
        deep = "# In file: /fixture/main.conf\n"
        for i in range(33):
            deep += f"{'  ' * i}# {i+1}:\n{'  ' * i}<Directory /fixture>\n"
        with self.assertRaisesRegex(ValueError, "depth limit"):
            parse(deep.encode())

    def test_cli_private_create_new_exit_status_and_error_redaction(self):
        script = Path(__file__).resolve().parents[1] / "check_apache_dump.py"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dump, captured, output = root / "dump", root / "manifest", root / "report"
            dump.write_bytes(DUMP)
            captured.write_text(json.dumps(manifest()[:1]))
            command = [sys.executable, str(script), "--dump", str(dump),
                       "--manifest", str(captured), "--output", str(output)]
            result = subprocess.run(command, capture_output=True, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b"/fixture/", result.stdout + result.stderr)
            self.assertNotIn(b"fixture-secret", result.stdout + result.stderr)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            before = output.read_bytes()
            again = subprocess.run(command, capture_output=True, check=False)
            self.assertEqual(again.returncode, 2)
            self.assertEqual(output.read_bytes(), before)
            captured.write_text(json.dumps(manifest()))
            command[-1] = str(root / "complete")
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
            dump.write_bytes(DUMP.replace(b"# In file: ", b"# In file: secret-value", 1))
            command[-1] = str(root / "invalid")
            invalid = subprocess.run(command, capture_output=True)
            self.assertEqual(invalid.returncode, 2)
            self.assertNotIn(b"secret-value", invalid.stderr)
            self.assertFalse((root / "invalid").exists())

    def test_symlink_nonregular_and_oversized_inputs_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = root / "data"
            data.write_bytes(b"12345")
            link = root / "link"
            link.symlink_to(data)
            with self.assertRaises(OSError):
                read(link, 10)
            with self.assertRaises(ValueError):
                read(data, 4)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                read(fifo, 10)


if __name__ == "__main__":
    unittest.main()
