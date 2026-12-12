"""Explicit absence witnesses must match the complete observed module inventory."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import probe_apache_module_absence as probe  # noqa: E402


def spec():
    return {"schema_version": 1, "source_sha256": "a" * 64, "httpd": "/fixture/httpd",
            "loaded_modules": ["core_module", "fixture_module"],
            "modules": [{"symbol": "fixture_module", "module": "/fixture/module.so"}],
            "source_names": ["missing_module", "mod_missing.c"]}


LOG = b"Define: ZUBIO_ABSENCE_0_ABSENT\nDefine: ZUBIO_ABSENCE_1_ABSENT\n"
INVENTORY = b"Loaded Modules:\n core_module (static)\n fixture_module (shared)\n"


class AbsenceProbeTests(unittest.TestCase):
    def test_absences_and_inventory_both_need_exact_controls(self):
        probe.prove(LOG, 2)
        probe.prove_inventory(INVENTORY, spec()["loaded_modules"])
        for bad in [LOG.replace(b"0_ABSENT", b"0_PRESENT"), LOG + LOG,
                    LOG.replace(b"1_ABSENT", b"UNKNOWN_ABSENT"), b""]:
            with self.assertRaises(ValueError):
                probe.prove(bad, 2)
        for bad in [INVENTORY.replace(b" core_module (static)\n", b""),
                    INVENTORY + b" unexpected_module (shared)\n",
                    INVENTORY + b" fixture_module (shared)\n", b""]:
            with self.assertRaises(ValueError):
                probe.prove_inventory(bad, spec()["loaded_modules"])

    def test_spec_rejects_injection_duplicates_and_unobserved_components(self):
        probe.validate(spec())
        for key, value in [
            ("schema_version", True), ("schema_version", 2), ("source_sha256", "bad"),
            ("httpd", "relative"), ("httpd", "/path/${EXPANSION}"),
            ("httpd", "/bad\nLoadModule injected"), ("unknown", True),
            ("source_names", []), ("source_names", ["!missing_module"]),
            ("source_names", ["mod_missing.c>\nDefine injected"]),
            ("source_names", ["missing_module"] * 257),
            ("source_names", ["fixture_module"]), ("loaded_modules", []),
            ("loaded_modules", ["core_module"]),
            ("loaded_modules", ["core_module", "core_module"]),
        ]:
            value_object = spec()
            value_object[key] = value
            with self.assertRaises(ValueError, msg=str(key)):
                probe.validate(value_object)
        value = spec()
        value["modules"].append(copy.deepcopy(value["modules"][0]))
        with self.assertRaises(ValueError):
            probe.validate(value)

    def test_fixture_is_nonserving_inventory_matched_and_checks_component_stability(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = spec()
            for path in [root / "httpd", root / "module"]:
                path.write_bytes(b"fixture")
            value["httpd"] = str(root / "httpd")
            value["modules"][0]["module"] = str(root / "module")

            def run(arguments):
                config = (root / "fixture.conf").read_text()
                self.assertNotIn("Listen", config)
                self.assertNotIn("Include", config)
                return 0, INVENTORY if "-M" in arguments else LOG

            with patch.object(probe, "command", side_effect=run):
                receipt = probe.probe(value, root)
            self.assertEqual(len(receipt["absence_facts"]), 2)
            self.assertFalse(receipt["serving_listener_started"])
            self.assertTrue(receipt["runtime_namespace_removed"])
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
            value["source_names"] = ["private-invalid-identity"]
            source = root / "spec.json"
            source.write_text(json.dumps(value))
            result = subprocess.run([sys.executable, probe.__file__, "--spec", str(source),
                                     "--output", str(root / "output")], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"private-invalid-identity", result.stderr)
            self.assertFalse((root / "output").exists())


if __name__ == "__main__":
    unittest.main()
