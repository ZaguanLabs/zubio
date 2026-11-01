#!/usr/bin/env python3
"""Check ownership boundaries and demonstrate compiler rejection of unsafe Rust."""

import json
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def run(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=True, **kwargs)


def main():
    metadata = json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1", "--locked", check=True).stdout)
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    assert manifest["workspace"]["lints"]["rust"]["unsafe_code"] == "forbid", "workspace must forbid unsafe_code"
    roots = set()
    for package in metadata["packages"]:
        if package["id"] not in metadata["workspace_members"]:
            continue
        package_manifest = tomllib.loads(Path(package["manifest_path"]).read_text())
        assert package_manifest["lints"]["workspace"] is True, "every package must inherit workspace lints"
        for target in package["targets"]:
            path = Path(target["src_path"])
            assert re.search(r"#!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]", path.read_text()), f"missing forbid attribute: {path}"
            roots.add(path)
    assert roots, "no project targets found"
    fixture = ROOT / "tests/fixtures/forbidden-unsafe.rs.txt"
    with tempfile.TemporaryDirectory(prefix="zubio-safety-") as directory:
        result = run("rustc", "--crate-name", "zubio_negative_control", "--edition=2024", "-Funsafe_code",
                     "--emit=metadata", "--out-dir", directory, str(fixture))
        assert result.returncode != 0 and "unsafe" in result.stderr and "forbid" in result.stderr, "negative control did not demonstrate forbidden unsafe code"
    result = run("cargo", "check", "--workspace", "--all-targets", "--locked", "--offline")
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    print(f"safety checks passed: {len(roots)} owned crate roots; compiler rejected unsafe negative control")
    print("third-party unsafe internals are reviewed dependencies, not covered by this ban")


if __name__ == "__main__":
    main()
