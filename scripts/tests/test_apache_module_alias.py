"""Check identity controls, literal configuration and bounded child cleanup."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import probe_apache_module_alias as probe  # noqa: E402


def spec():
    return {"schema_version": 1, "source_sha256": "a" * 64, "httpd": "/fixture/httpd",
            "source_name": "mod_fixture.c", "symbol": "fixture_module",
            "load_path": "modules/fixture.so", "module": "/fixture/module.so",
            "base_modules": [{"symbol": "prerequisite_module", "module": "/fixture/base.so"}]}


LOG = (b"Define: DUMP_RUN_CFG\nDefine: ZUBIO_ALIAS_BEFORE_ABSENT\n"
       b"Define: ZUBIO_SYMBOL_BEFORE_ABSENT\nDefine: ZUBIO_ALIAS_AFTER_PRESENT\n"
       b"Define: ZUBIO_SYMBOL_AFTER_PRESENT\n")


class AliasProbeTests(unittest.TestCase):
    def test_both_filename_and_symbol_need_absent_before_present_after(self):
        probe.prove(LOG)
        for broken in [LOG.replace(b"ALIAS_BEFORE_ABSENT", b"ALIAS_BEFORE_PRESENT"),
                       LOG.replace(b"ALIAS_AFTER_PRESENT", b"ALIAS_AFTER_ABSENT"),
                       LOG.replace(b"SYMBOL_BEFORE_ABSENT", b"SYMBOL_BEFORE_PRESENT"),
                       LOG.replace(b"SYMBOL_AFTER_PRESENT", b"SYMBOL_AFTER_ABSENT"),
                       LOG + b"Define: ZUBIO_ALIAS_AFTER_PRESENT\n",
                       LOG + b"Define: ZUBIO_UNKNOWN_PRESENT\n"]:
            with self.assertRaises(ValueError):
                probe.prove(broken)

    def test_specification_and_config_paths_cannot_inject_directives(self):
        probe.validate(spec())
        self.assertEqual(probe.quoted('/fixture/a"b\\c'), '"/fixture/a\\"b\\\\c"')
        for value in ["bad\nLoadModule", "bad\x00path", "x" * 4097]:
            with self.assertRaises(ValueError):
                probe.quoted(value)
        cases = [("source_name", "mod_fixture.c>"), ("symbol", "fixture_module\nDefine injected"),
                 ("source_sha256", "bad"), ("schema_version", 2), ("load_path", "${ROOT}/x.so"),
                 ("load_path", ""), ("module", "relative.so"), ("unexpected", True)]
        for field, value in cases:
            v = spec()
            v[field] = value
            with self.assertRaises(ValueError):
                probe.validate(v)
        v = spec()
        v["base_modules"].append(copy.deepcopy(v["base_modules"][0]))
        with self.assertRaises(ValueError):
            probe.validate(v)

    def test_successful_fixture_preserves_hashes_and_removes_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            v = spec()
            for key, filename in [("httpd", "server"), ("module", "module")]:
                p = root / filename
                p.write_bytes(filename.encode())
                v[key] = str(p)
            base = root / "base"
            base.write_bytes(b"base")
            v["base_modules"][0]["module"] = str(base)
            def run(arguments):
                self.assertEqual(arguments[1:4], ["-t", "-D", "DUMP_RUN_CFG"])
                self.assertNotIn("Listen", (root / "fixture.conf").read_text())
                return 0, LOG
            with patch.object(probe, "command", side_effect=run):
                result = probe.probe(v, root)
            self.assertEqual(result["alias_fact"]["load_path"], v["load_path"])
            self.assertEqual(result["alias_fact"]["observation_sha256"], probe.digest(LOG))
            self.assertTrue(result["runtime_namespace_removed"])
            self.assertFalse(list(root.glob("runtime-*")))
            self.assertEqual((root / "observation.log").read_bytes(), LOG)
            changed = root / "changed"
            changed.mkdir(mode=0o700)
            def mutate(arguments):
                Path(v["module"]).write_bytes(b"changed during observation")
                return 0, LOG
            with patch.object(probe, "command", side_effect=mutate):
                with self.assertRaisesRegex(ValueError, "component bytes changed"):
                    probe.probe(v, changed)
            self.assertFalse(list(changed.glob("runtime-*")))

    def test_output_overflow_and_deadline_reap_the_child(self):
        original = subprocess.Popen
        for program, limit, seconds, error in [
            ("import os,time;os.write(1,b'x'*10000);time.sleep(20)", 64, 1, ValueError),
            ("import time;time.sleep(20)", 64, .05, TimeoutError),
            ("import subprocess,sys;subprocess.Popen([sys.executable,'-c','import time;time.sleep(20)'],"
             "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)",
             64, 1, ValueError),
        ]:
            children = []
            def spawn(*args, **kwargs):
                child = original(*args, **kwargs)
                children.append(child)
                return child
            with patch.object(probe.subprocess, "Popen", side_effect=spawn):
                with self.assertRaises(error):
                    probe.command([sys.executable, "-c", program], limit=limit, seconds=seconds)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())
            self.assertTrue(children[0].stdout.closed)

    def test_cli_errors_omit_private_arguments(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            v = spec()
            v["source_name"] = "private-invalid-value"
            source = root / "spec"
            source.write_text(json.dumps(v))
            result = subprocess.run([sys.executable, probe.__file__, "--spec", str(source),
                                     "--output", str(root / "output")], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"private-invalid-value", result.stderr)
            self.assertFalse((root / "output").exists())


if __name__ == "__main__":
    unittest.main()
