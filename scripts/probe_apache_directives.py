#!/usr/bin/env python3
"""Observe IfDirective availability in a non-serving ordered-module fixture."""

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
from probe_apache_module_absence import component_hashes, prove_inventory, symbol


def validate(spec):
    if (not isinstance(spec, dict) or set(spec) != {"schema_version", "source_sha256", "httpd",
            "loaded_modules", "modules", "directives"}
            or type(spec["schema_version"]) is not int or spec["schema_version"] != 1
            or not isinstance(spec["source_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", spec["source_sha256"])
            or not isinstance(spec["loaded_modules"], list)
            or not 1 <= len(spec["loaded_modules"]) <= 256
            or any(not symbol(s) for s in spec["loaded_modules"])
            or len(set(spec["loaded_modules"])) != len(spec["loaded_modules"])
            or not isinstance(spec["modules"], list) or len(spec["modules"]) > 256
            or not isinstance(spec["directives"], list) or not 1 <= len(spec["directives"]) <= 64
            or any(not isinstance(s, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,127}", s)
                   for s in spec["directives"])
            or len(set(spec["directives"])) != len(spec["directives"])):
        raise ValueError("invalid directive probe specification")
    seen = set()
    for module in spec["modules"]:
        if (not isinstance(module, dict) or set(module) != {"symbol", "module", "load_path"}
                or not symbol(module["symbol"]) or module["symbol"] in seen
                or module["symbol"] not in spec["loaded_modules"]
                or not isinstance(module["load_path"], str) or not module["load_path"]
                or "${" in module["load_path"] or "%{" in module["load_path"]):
            raise ValueError("invalid ordered module prefix")
        quoted(module["load_path"])
        seen.add(module["symbol"])
    for path in [spec["httpd"]] + [m["module"] for m in spec["modules"]]:
        if (not isinstance(path, str) or not Path(path).is_absolute()
                or "${" in path or "%{" in path):
            raise ValueError("literal absolute component path required")
        quoted(path)


def controls(name, index):
    return (f"<IfDirective {name}>\nDefine ZUBIO_DIRECTIVE_{index}_PRESENT\n</IfDirective>\n"
            f"<IfDirective !{name}>\nDefine ZUBIO_DIRECTIVE_{index}_ABSENT\n</IfDirective>\n")


def prove(output, count):
    lines = [s for s in output.decode("utf-8").splitlines() if s.startswith("Define: ZUBIO_")]
    states = []
    for i in range(count + 2):
        present = f"Define: ZUBIO_DIRECTIVE_{i}_PRESENT"
        absent = f"Define: ZUBIO_DIRECTIVE_{i}_ABSENT"
        if lines.count(present) + lines.count(absent) != 1:
            raise ValueError("ambiguous directive observation")
        states.append(present in lines)
    if len(lines) != count + 2 or states[:2] != [True, False]:
        raise ValueError("directive positive/negative controls failed")
    return states[2:]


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
        names = ["ServerName", "ZubioMissingDirectiveControl_6e7bd39e"] + spec["directives"]
        config += "".join(controls(name, i) for i, name in enumerate(names))
        config_path = output / "fixture.conf"
        with config_path.open("x") as stream:
            stream.write(config)
        code, log = command([str(paths[0]), "-t", "-D", "DUMP_RUN_CFG", "-f", str(config_path)])
        with (output / "observation.log").open("xb") as stream:
            stream.write(log)
        if code != 0:
            raise ValueError("directive fixture failed")
        states = prove(log, len(spec["directives"]))
        code, inventory_log = command([str(paths[0]), "-t", "-M", "-f", str(config_path)])
        with (output / "module-inventory.log").open("xb") as stream:
            stream.write(inventory_log)
        if code != 0 or before != component_hashes(paths):
            raise ValueError("probe failed or component bytes changed")
        prove_inventory(inventory_log, spec["loaded_modules"])
    loads = [{"symbol": m["symbol"], "load_path": m["load_path"], "module_sha256": sha}
             for m, sha in zip(spec["modules"], before[1:])]
    inventory = [{"symbol": m["symbol"], "module": str(path), "sha256": sha}
                 for m, path, sha in zip(spec["modules"], paths[1:], before[1:])]
    inventory_hash = digest(json.dumps({"shared": inventory, "loaded": spec["loaded_modules"]},
                                      sort_keys=True, separators=(",", ":")).encode())
    observation_hash = digest(log + b"\x00zubio-directive-inventory\x00" + inventory_log)
    return {"schema_version": 1, "source_sha256": spec["source_sha256"],
            "directive_checks": [{"name": name, "present": state, "module_loads": loads,
                                  "server_sha256": before[0], "observation_sha256": observation_hash,
                                  "module_inventory_sha256": inventory_hash}
                                 for name, state in zip(spec["directives"], states)],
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
        print(json.dumps({"qualified_directive_checks": len(receipt["directive_checks"]),
                          "runtime_namespace_removed": True, "serving_listener_started": False}))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError, TimeoutError, subprocess.SubprocessError):
        print("E_DIRECTIVE_OBSERVATION: no availability established; inspect private fixture evidence",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
