#!/usr/bin/env python3
"""Enforce the production dependency boundary around the web-server package."""

import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {"zubioctl", "zubio-migrate", "zubio-verify", "glob", "sha2",
            "clap", "clap_builder", "clap_derive", "clap_lex", "anstyle", "heck"}


def main():
    if not __debug__:
        raise SystemExit("runtime boundary checks require Python assertions enabled")
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--offline"],
        cwd=ROOT, text=True,
    ))
    packages = {package["id"]: package for package in metadata["packages"]}
    runtime = next(package["id"] for package in packages.values()
                   if Path(package["manifest_path"]) == ROOT / "Cargo.toml")
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    pending, visited = [runtime], set()
    while pending:
        package = pending.pop()
        if package in visited:
            continue
        visited.add(package)
        assert packages[package]["name"] not in EXCLUDED, (
            "operator dependency entered the runtime graph: " + packages[package]["name"]
        )
        for dependency in nodes[package]["deps"]:
            if any(kind["kind"] in (None, "build") for kind in dependency["dep_kinds"]):
                pending.append(dependency["pkg"])
    # Offline tooling must not be pulled back into a runtime module by path.
    for path in (ROOT / "src").rglob("*.rs"):
        source = path.read_text()
        assert not re.search(r"\bmod\s+(?:discovery|migration|verify|doctor)\s*[;{]", source), path
        assert not re.search(r"\b(?:zubio_migrate|zubio_verify|zubioctl)\s*::", source), path
        assert not re.search(r"\bclap\s*::", source), path
        assert "include!(" not in source and "#[path" not in source.replace(
            '#[path = "../tests/common/mod.rs"]', ""
        ), "review new runtime source inclusion: " + str(path)
    print(f"runtime boundary passed: {len(visited)} normal/build packages; no operator tools, clap, glob or sha2")


if __name__ == "__main__":
    main()
