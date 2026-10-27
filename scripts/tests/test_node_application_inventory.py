"""Check metadata confinement, redaction and live-process identity boundaries."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from node_application_inventory import inspect_process, package, read_beneath, start_time  # noqa: E402


class NodeInventoryTests(unittest.TestCase):
    def test_regular_files_and_internal_relative_package_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            real = root / "node_modules/.store/next"
            real.mkdir(parents=True)
            (real / "package.json").write_text('{"name":"next","version":"15.0.0"}')
            (root / "node_modules/next").symlink_to(".store/next")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                data = read_beneath(fd, "node_modules/next/package.json", 1024)
                self.assertEqual(package(data)["version"], "15.0.0")
                self.assertEqual(package(data)["name"], "next")
            finally:
                os.close(fd)

    def test_escape_absolute_links_cycles_nonregular_and_size_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "absolute").symlink_to("/etc/passwd")
            (root / "escape").symlink_to("../outside")
            (root / "cycle").symlink_to("cycle")
            (root / "large").write_bytes(b"x" * 100)
            os.mkfifo(root / "fifo")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                for name in ["absolute", "escape", "cycle", "large", "fifo", "..", "/absolute"]:
                    with self.subTest(name=name):
                        with self.assertRaises((ValueError, OSError)):
                            read_beneath(fd, name, 10)
                with self.assertRaisesRegex(ValueError, "work limit"):
                    read_beneath(fd, "/".join(["a"] * 513), 10)
            finally:
                os.close(fd)

    def test_package_inventory_omits_scripts_environment_and_unknown_values(self):
        data = json.dumps({"name": "fixture-app", "version": "1.0.0",
                           "dependencies": {"next": "15.0.0", "react": "19.0.0", "private-package": "secret"},
                           "scripts": {"start": "TOKEN=fixture-secret node index.js"},
                           "environment": {"KEY": "fixture-secret"}}).encode()
        value = package(data)
        self.assertEqual(value["framework_declarations"]["next"]["dependencies"], "15.0.0")
        self.assertNotIn("fixture-secret", json.dumps(value))
        self.assertNotIn("private-package", json.dumps(value))
        self.assertNotIn("scripts", value)
        with self.assertRaises(ValueError):
            package(b"[]")

    def test_byte_limits_and_total_link_expansion_work_are_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "file").write_bytes(b"bounded")
            # Each expansion fits the pending-component budget individually.
            # A separate total-work budget must stop their combined expansion.
            (root / "first").symlink_to("./" * 300 + "second")
            (root / "second").symlink_to("./" * 300 + "file")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                for limit in [-1, 0, True, 2_097_153]:
                    with self.subTest(limit=limit):
                        with self.assertRaisesRegex(ValueError, "byte limit"):
                            read_beneath(fd, "file", limit)
                with self.assertRaisesRegex(ValueError, "work limit"):
                    read_beneath(fd, "first", 1024)
                self.assertEqual(read_beneath(fd, "file", 1024), b"bounded")
            finally:
                os.close(fd)

    def test_current_process_metadata_is_bound_to_start_and_directory_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            previous = Path.cwd()
            try:
                os.chdir(temporary)
                Path("package.json").write_text('{"name":"fixture-app","dependencies":{"next":"15.0.0"}}')
                Path(".next").mkdir()
                Path(".next/BUILD_ID").write_text("fixture-build")
                pid = os.getpid()
                record = {"pid": pid, "start_time": start_time(pid), "cwd": os.readlink(f"/proc/{pid}/cwd"),
                          "exe": os.readlink(f"/proc/{pid}/exe")}
                result = inspect_process(record)
                self.assertTrue(result["process_stable"])
                self.assertFalse(result["application_code_executed"])
                self.assertEqual(result["files"][".next/BUILD_ID"]["bytes"], 13)
                self.assertNotIn("fixture-build", json.dumps(result))
                record["start_time"] += 1
                with self.assertRaisesRegex(ValueError, "identity changed"):
                    inspect_process(record)
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
