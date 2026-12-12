"""Directive availability needs paired branch controls and the exact module inventory."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import probe_apache_directives as probe  # noqa: E402


def spec():
    return {"schema_version": 1, "source_sha256": "a" * 64, "httpd": "/fixture/httpd",
            "loaded_modules": ["core_module", "fixture_module"],
            "modules": [{"symbol": "fixture_module", "module": "/fixture/module.so",
                         "load_path": "modules/fixture.so"}],
            "directives": ["FixtureDirective"]}


LOG = (b"Define: ZUBIO_DIRECTIVE_0_PRESENT\nDefine: ZUBIO_DIRECTIVE_1_ABSENT\n"
       b"Define: ZUBIO_DIRECTIVE_2_PRESENT\n")
INVENTORY = b"Loaded Modules:\n core_module (static)\n fixture_module (shared)\n"


class DirectiveProbeTests(unittest.TestCase):
    def test_paired_controls_prove_present_and_absent_without_guessing(self):
        self.assertEqual(probe.prove(LOG, 1), [True])
        self.assertEqual(probe.prove(LOG.replace(b"2_PRESENT", b"2_ABSENT"), 1), [False])
        for bad in [LOG + LOG, LOG.replace(b"0_PRESENT", b"0_ABSENT"),
                    LOG.replace(b"1_ABSENT", b"1_PRESENT"), b"",
                    LOG + b"Define: ZUBIO_UNEXPECTED\n",
                    LOG.replace(b"2_PRESENT", b"3_PRESENT")]:
            with self.assertRaises(ValueError):
                probe.prove(bad, 1)

    def test_spec_rejects_injection_duplicates_and_incomplete_inventory(self):
        probe.validate(spec())
        for key, value in [("schema_version", True), ("schema_version", 2), ("source_sha256", "bad"),
                           ("directives", []), ("directives", ["!Directive"]),
                           ("directives", ["Bad>\nDefine injected"]),
                           ("directives", ["Repeated"] * 2), ("directives", ["x" * 129]),
                           ("httpd", "relative"), ("loaded_modules", ["core_module"]),
                           ("unknown", True)]:
            value_object = spec()
            value_object[key] = value
            with self.assertRaises(ValueError):
                probe.validate(value_object)
        for key, value in [("load_path", "${EXPAND}"), ("load_path", "bad\npath"),
                           ("load_path", ""), ("module", "relative"), ("unknown", True)]:
            value_object = spec()
            value_object["modules"][0][key] = value
            with self.assertRaises(ValueError):
                probe.validate(value_object)
        value = spec()
        value["modules"].append(copy.deepcopy(value["modules"][0]))
        with self.assertRaises(ValueError):
            probe.validate(value)

    def test_fixture_is_nonserving_identity_bound_and_checks_component_stability(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = spec()
            for name in ["httpd", "module"]:
                (root / name).write_bytes(b"fixture")
            value["httpd"] = str(root / "httpd")
            value["modules"][0]["module"] = str(root / "module")

            def run(arguments):
                config = (root / "fixture.conf").read_text()
                self.assertNotIn("Listen", config)
                self.assertNotIn("Include", config)
                self.assertLess(config.index("LoadModule"), config.index("<IfDirective"))
                return 0, INVENTORY if "-M" in arguments else LOG

            with patch.object(probe, "command", side_effect=run):
                receipt = probe.probe(value, root)
            self.assertTrue(receipt["directive_checks"][0]["present"])
            self.assertEqual(receipt["directive_checks"][0]["module_loads"][0]["load_path"],
                             "modules/fixture.so")
            self.assertFalse(receipt["serving_listener_started"])
            self.assertFalse(list(root.glob("runtime-*")))
            changed = root / "changed"
            changed.mkdir(mode=0o700)

            def mutate(arguments):
                if "-M" in arguments:
                    (root / "module").write_bytes(b"changed during observation")
                    return 0, INVENTORY
                return 0, LOG

            with patch.object(probe, "command", side_effect=mutate):
                with self.assertRaisesRegex(ValueError, "component bytes changed"):
                    probe.probe(value, changed)
            self.assertFalse(list(changed.glob("runtime-*")))

    def test_cli_rejection_omits_private_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = spec()
            value["directives"] = ["private-invalid-identity"]
            source = root / "spec.json"
            source.write_text(json.dumps(value))
            result = subprocess.run([sys.executable, probe.__file__, "--spec", str(source),
                                     "--output", str(root / "output")], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"private-invalid-identity", result.stderr)
            self.assertFalse((root / "output").exists())


if __name__ == "__main__":
    unittest.main()
