#!/usr/bin/env python3
"""Observe explicit IfModule absences in a non-serving, inventory-matched fixture."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check_apache_dump import read
from probe_apache_module_alias import command, digest, quoted


def symbol(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,120}_module", value)


def validate(spec):
    if (not isinstance(spec, dict) or set(spec) != {"schema_version", "source_sha256", "httpd",
            "loaded_modules", "modules", "source_names"}
            or type(spec["schema_version"]) is not int or spec["schema_version"] != 1
            or not isinstance(spec["source_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", spec["source_sha256"])
            or not isinstance(spec["loaded_modules"], list)
            or not 1 <= len(spec["loaded_modules"]) <= 256
            or any(not symbol(s) for s in spec["loaded_modules"])
            or len(set(spec["loaded_modules"])) != len(spec["loaded_modules"])
            or not isinstance(spec["modules"], list) or len(spec["modules"]) > 256
            or not isinstance(spec["source_names"], list)
            or not 1 <= len(spec["source_names"]) <= 256):
        raise ValueError("invalid absence probe specification")
    seen = set()
    for module in spec["modules"]:
        if (not isinstance(module, dict) or set(module) != {"symbol", "module"}
                or not symbol(module["symbol"]) or module["symbol"] in seen
                or module["symbol"] not in spec["loaded_modules"]):
            raise ValueError("invalid module inventory")
        seen.add(module["symbol"])
    for path in [spec["httpd"]] + [m["module"] for m in spec["modules"]]:
        if (not isinstance(path, str) or not Path(path).is_absolute()
                or "${" in path or "%{" in path):
            raise ValueError("literal absolute component path required")
        quoted(path)
    seen = set()
    for identity in spec["source_names"]:
        if (not isinstance(identity, str) or len(identity) > 128
                or not re.fullmatch(r"[A-Za-z0-9_]+(?:_module|\.c)", identity)
                or identity in seen or identity in spec["loaded_modules"]):
            raise ValueError("invalid or contradictory absent identity")
        seen.add(identity)


def prove(output, count):
    observed = [line for line in output.decode("utf-8").splitlines()
                if line.startswith("Define: ZUBIO_")]
    expected = {f"Define: ZUBIO_ABSENCE_{i}_ABSENT" for i in range(count)}
    if len(observed) != count or set(observed) != expected:
        raise ValueError("explicit absence controls failed")


def prove_inventory(output, expected):
    lines = output.decode("utf-8").splitlines()
    names = [match[1] for line in lines
             if (match := re.fullmatch(r"\s*([A-Za-z][A-Za-z0-9_]*_module) \((?:shared|static)\)", line))]
    if (lines.count("Loaded Modules:") != 1 or len(names) != len(set(names))
            or set(names) != set(expected)):
        raise ValueError("fixture module inventory differs from source observation")


def component_hashes(paths):
    if sum(p.stat().st_size for p in paths) > 268_435_456:
        raise ValueError("component byte budget exceeded")
    return [digest(read(p, 33_554_432)) for p in paths]


def probe(spec, output):
    if os.geteuid() == 0:
        raise ValueError("probe must run unprivileged")
    validate(spec)
    paths = [Path(spec["httpd"]).resolve(strict=True)]
    paths += [Path(m["module"]).resolve(strict=True) for m in spec["modules"]]
    if len(set(paths)) != len(paths):
        raise ValueError("probe components must be distinct")
    before = component_hashes(paths)
    with tempfile.TemporaryDirectory(prefix="runtime-", dir=output) as temporary:
        root = Path(temporary)
        config = (f"ServerRoot {quoted(root)}\nServerName proof.test\nDocumentRoot {quoted(root)}\n"
                  f"ErrorLog {quoted(root / 'error.log')}\nPidFile {quoted(root / 'pid')}\n"
                  f"DefaultRuntimeDir {quoted(root)}\n")
        for module, path in zip(spec["modules"], paths[1:]):
            config += f"LoadModule {module['symbol']} {quoted(path)}\n"
        for i, identity in enumerate(spec["source_names"]):
            config += (f"<IfModule {identity}>\nDefine ZUBIO_ABSENCE_{i}_PRESENT\n</IfModule>\n"
                       f"<IfModule !{identity}>\nDefine ZUBIO_ABSENCE_{i}_ABSENT\n</IfModule>\n")
        config_path = output / "fixture.conf"
        with config_path.open("x") as stream:
            stream.write(config)
        code, log = command([str(paths[0]), "-t", "-D", "DUMP_RUN_CFG", "-f", str(config_path)])
        with (output / "observation.log").open("xb") as stream:
            stream.write(log)
        if code != 0:
            raise ValueError("absence fixture failed")
        prove(log, len(spec["source_names"]))
        code, inventory_log = command([str(paths[0]), "-t", "-M", "-f", str(config_path)])
        with (output / "module-inventory.log").open("xb") as stream:
            stream.write(inventory_log)
        if code != 0 or before != component_hashes(paths):
            raise ValueError("probe failed or component bytes changed")
        prove_inventory(inventory_log, spec["loaded_modules"])
    inventory = [{"symbol": m["symbol"], "module": str(path), "sha256": sha}
                 for m, path, sha in zip(spec["modules"], paths[1:], before[1:])]
    inventory_hash = digest(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode())
    observation_hash = digest(log + b"\x00zubio-module-inventory\x00" + inventory_log)
    return {"schema_version": 1, "source_sha256": spec["source_sha256"],
            "absence_facts": [{"source_name": name, "server_sha256": before[0],
                               "observation_sha256": observation_hash,
                               "module_inventory_sha256": inventory_hash}
                              for name in spec["source_names"]],
            "module_inventory": inventory, "fixture_sha256": digest(config.encode()),
            "runtime_namespace_removed": True, "serving_listener_started": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        os.umask(0o077)
        spec = json.loads(read(args.spec, 65_536))
        validate(spec)
        parent = args.output.parent.stat()
        if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise ValueError("private output directory required")
        args.output.mkdir(mode=0o700)
        receipt = probe(spec, args.output.resolve(strict=True))
        with (args.output / "receipt.json").open("x") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
        print(json.dumps({"qualified_absences": len(receipt["absence_facts"]),
                          "runtime_namespace_removed": True, "serving_listener_started": False}))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError, TimeoutError, subprocess.SubprocessError):
        print("E_MODULE_ABSENCE: no absences established; inspect private fixture evidence", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
