#!/usr/bin/env python3
"""Check positive parsed-file coverage; never approve Apache conditions or policy."""

import argparse
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


MAX_DUMP = 2_097_152
NAME = r"[A-Za-z][A-Za-z0-9_]{0,127}"


@dataclass(frozen=True)
class Entry:
    file: str = field(repr=False)
    line: int
    directive: str
    block: bool


def path(value):
    if (not isinstance(value, str) or not value.startswith("/") or len(value) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError("invalid source path")
    # Do not collapse '..' across a possible symlink. Only recorded logical or
    # resolved spellings establish coverage; other aliases need observation.
    return value


def parse(data):
    if len(data) > MAX_DUMP:
        raise ValueError("dump size limit")
    text = data.decode("utf-8")
    lines = text.splitlines()
    if len(lines) > 65_536:
        raise ValueError("dump line limit")
    filename, pending, stack, entries = None, None, [], []
    for raw in lines:
        if len(raw.encode("utf-8")) > 16_384 or "\x00" in raw:
            raise ValueError("dump line limit")
        if raw.startswith("# In file: "):
            if pending is not None:
                raise ValueError("missing directive")
            filename = path(raw[len("# In file: "):])
            continue
        marker = re.fullmatch(r" *# *([0-9]{1,7}):", raw)
        if marker:
            if pending is not None or not filename or not 1 <= int(marker[1]) <= 1_000_000:
                raise ValueError("invalid location marker")
            pending = int(marker[1])
            continue
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        value = raw[indent:]
        close = re.fullmatch(r"</(" + NAME + r")>", value)
        if close:
            if pending is not None or not stack or close[1].lower() != stack[-1]:
                raise ValueError("unbalanced section")
            stack.pop()
            if indent != 2 * len(stack):
                raise ValueError("invalid section depth")
            continue
        directive = re.match(r"(<?)(" + NAME + r")(?=\s|>|$)", value)
        if (not directive or pending is None or not filename
                or indent != 2 * len(stack)):
            raise ValueError("unsupported dump layout")
        name = directive[2].lower()
        block = bool(directive[1])
        if block:
            if not re.search(r"> *(?:#.*)?$", value) or len(stack) >= 32:
                raise ValueError("invalid section or depth limit")
            stack.append(name)
        entries.append(Entry(filename, pending, name, block))
        pending = None
    if pending is not None or stack or not entries:
        raise ValueError("incomplete dump")
    return entries


def coverage(dump, manifest):
    if not isinstance(manifest, list) or not 1 <= len(manifest) <= 512:
        raise ValueError("invalid manifest")
    known = set()
    for row in manifest:
        if not isinstance(row, dict):
            raise ValueError("invalid manifest")
        known.update((path(row["source"]), path(row["resolved"])))
    entries = parse(dump)
    observed = {entry.file for entry in entries}
    missing = observed - known
    # Positive file presence only. Elided EXEC_ON_READ directives and absent
    # entries cannot establish inactive files, false guards or effective policy.
    return {
        "schema_version": 1,
        "deployable": False,
        "qualifies_policy": False,
        "dump_sha256": hashlib.sha256(dump).hexdigest(),
        "manifest_files": len(manifest),
        "parsed_files": len(observed),
        "parsed_directives": len(entries),
        "parsed_virtualhosts": sum(e.directive == "virtualhost" and e.block for e in entries),
        "coverage_complete": not missing,
        "uncaptured_files": len(missing),
        "uncaptured_path_sha256": sorted(hashlib.sha256(p.encode()).hexdigest() for p in missing),
    }


def read(filename, limit):
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("invalid input file")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("input size limit")
        return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dump", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        dump = read(args.dump, MAX_DUMP)
        manifest = read(args.manifest, 1_048_576)
        report = coverage(dump, json.loads(manifest))
        report["manifest_sha256"] = hashlib.sha256(manifest).hexdigest()
        parent = args.output.parent.stat()
        if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise ValueError("private output directory required")
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
        print(json.dumps({k: v for k, v in report.items() if k != "uncaptured_path_sha256"}, sort_keys=True))
        return 0 if report["coverage_complete"] else 1
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("E_APACHE_DUMP: incompatible or incomplete evidence; no policy qualification", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
