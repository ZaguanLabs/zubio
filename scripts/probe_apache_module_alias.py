#!/usr/bin/env python3
"""Observe a module's filename alias in an isolated non-serving Apache fixture."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time

from check_apache_dump import read


def digest(data):
    return hashlib.sha256(data).hexdigest()


def quoted(value):
    text = str(value)
    if len(text) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError("invalid literal path")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def controls(operand, phase):
    return (f"<IfModule {operand}>\nDefine ZUBIO_{phase}_PRESENT\n</IfModule>\n"
            f"<IfModule !{operand}>\nDefine ZUBIO_{phase}_ABSENT\n</IfModule>\n")


def command(arguments, limit=65_536, seconds=10):
    """Bound output/time and reap the owned process group on every exit."""
    output = bytearray()
    deadline = time.monotonic() + seconds
    completed = False
    with subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                          "LC_ALL": "C"}, start_new_session=True) as child:
        try:
            os.set_blocking(child.stdout.fileno(), False)
            with selectors.DefaultSelector() as poll:
                poll.register(child.stdout, selectors.EVENT_READ)
                while poll.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("probe deadline")
                    for key, _event in poll.select(min(remaining, .2)):
                        data = os.read(key.fileobj.fileno(), 65_536)
                        if not data:
                            poll.unregister(key.fileobj)
                        elif len(output) + len(data) > limit:
                            raise ValueError("probe output limit")
                        else:
                            output.extend(data)
            code = child.wait(timeout=max(.01, deadline - time.monotonic()))
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                completed = True
            else:
                raise ValueError("probe left a process group")
        finally:
            if not completed:
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    child.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait(timeout=2)
                finally:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
    return code, bytes(output)


def validate(spec):
    if (not isinstance(spec, dict) or set(spec) != {"schema_version", "source_sha256", "httpd",
            "source_name", "symbol", "load_path", "module", "base_modules"}
            or type(spec["schema_version"]) is not int or spec["schema_version"] != 1
            or not isinstance(spec["source_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", spec["source_sha256"])
            or not isinstance(spec["source_name"], str)
            or not re.fullmatch(r"mod_[A-Za-z0-9_]{1,118}\.c", spec["source_name"])
            or not isinstance(spec["symbol"], str)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,120}_module", spec["symbol"])
            or not isinstance(spec["load_path"], str) or not spec["load_path"]
            or "${" in spec["load_path"] or "%{" in spec["load_path"]
            or not isinstance(spec["base_modules"], list) or len(spec["base_modules"]) > 16):
        raise ValueError("invalid probe specification")
    quoted(spec["load_path"])
    symbols = {spec["symbol"]}
    for base in spec["base_modules"]:
        if (not isinstance(base, dict) or set(base) != {"symbol", "module"}
                or not isinstance(base["symbol"], str)
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,120}_module", base["symbol"])
                or base["symbol"] in symbols):
            raise ValueError("invalid prerequisite modules")
        symbols.add(base["symbol"])
    files = [spec["httpd"], spec["module"]] + [b["module"] for b in spec["base_modules"]]
    if any(not isinstance(p, str) or not Path(p).is_absolute() for p in files):
        raise ValueError("explicit absolute tool paths required")


def prove(output):
    observed = [line for line in output.decode("utf-8").splitlines()
                if line.startswith("Define: ZUBIO_")]
    expected = {"Define: ZUBIO_ALIAS_BEFORE_ABSENT", "Define: ZUBIO_ALIAS_AFTER_PRESENT",
                "Define: ZUBIO_SYMBOL_BEFORE_ABSENT", "Define: ZUBIO_SYMBOL_AFTER_PRESENT"}
    if len(observed) != 4 or set(observed) != expected:
        raise ValueError("module identity controls did not establish an alias")


def probe(spec, output):
    if os.geteuid() == 0:
        raise ValueError("probe must run unprivileged")
    validate(spec)
    paths = [Path(spec["httpd"]).resolve(strict=True), Path(spec["module"]).resolve(strict=True)]
    paths += [Path(b["module"]).resolve(strict=True) for b in spec["base_modules"]]
    if len(set(paths)) != len(paths):
        raise ValueError("probe components must be distinct")
    before = [digest(read(p, 33_554_432)) for p in paths]
    with tempfile.TemporaryDirectory(prefix="runtime-", dir=output) as temporary:
        root = Path(temporary)
        config = (f"ServerRoot {quoted(root)}\nServerName proof.test\nDocumentRoot {quoted(root)}\n"
                  f"ErrorLog {quoted(root / 'error.log')}\nPidFile {quoted(root / 'pid')}\n"
                  f"DefaultRuntimeDir {quoted(root)}\n")
        for base, module in zip(spec["base_modules"], paths[2:]):
            config += f"LoadModule {base['symbol']} {quoted(module)}\n"
        config += controls(spec["source_name"], "ALIAS_BEFORE")
        config += controls(spec["symbol"], "SYMBOL_BEFORE")
        config += f"LoadModule {spec['symbol']} {quoted(paths[1])}\n"
        config += controls(spec["source_name"], "ALIAS_AFTER")
        config += controls(spec["symbol"], "SYMBOL_AFTER")
        config_path = output / "fixture.conf"
        with config_path.open("xb") as stream:
            stream.write(config.encode())
        code, log = command([str(paths[0]), "-t", "-D", "DUMP_RUN_CFG", "-f", str(config_path)])
        with (output / "observation.log").open("xb") as stream:
            stream.write(log)
        if code != 0 or before != [digest(read(p, 33_554_432)) for p in paths]:
            raise ValueError("probe failed or component bytes changed")
        prove(log)
    fact = {key: spec[key] for key in ["source_name", "symbol", "load_path"]}
    fact.update(module_sha256=before[1], observation_sha256=digest(log), server_sha256=before[0])
    return {"schema_version": 1, "source_sha256": spec["source_sha256"],
            "alias_fact": fact, "fixture_sha256": digest(config.encode()),
            "base_module_sha256": before[2:], "runtime_namespace_removed": True,
            "serving_listener_started": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        os.umask(0o077)
        spec = json.loads(read(args.spec, 16_384))
        validate(spec)
        parent = args.output.parent.stat()
        if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise ValueError("private output directory required")
        args.output.mkdir(mode=0o700)
        receipt = probe(spec, args.output.resolve(strict=True))
        with (args.output / "receipt.json").open("x") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
        print(json.dumps({"qualified_alias": True, "server_sha256": receipt["alias_fact"]["server_sha256"],
                          "observation_sha256": receipt["alias_fact"]["observation_sha256"],
                          "runtime_namespace_removed": True, "serving_listener_started": False}))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError, TimeoutError, subprocess.SubprocessError):
        print("E_MODULE_ALIAS: no alias established; inspect private fixture evidence", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
