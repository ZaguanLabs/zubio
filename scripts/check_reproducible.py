#!/usr/bin/env python3
"""Build one committed revision twice, offline, with independent build trees."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import time
import tomllib


ROOT = Path(__file__).resolve().parents[1]


def command(arguments, *, cwd=ROOT, env=None, stdout=subprocess.PIPE):
    return subprocess.run(
        arguments, cwd=cwd, env=env, stdout=stdout,
        stderr=subprocess.PIPE, check=True,
    )


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1_048_576), b""):
            value.update(block)
    return value.hexdigest()


def new_file(path, mode=0o600):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb")


def clean_environment():
    # Do not inherit compiler wrappers, ambient build flags, target overrides,
    # credentials or proxy settings. Cargo's existing cache/config stays trusted.
    environment = {
        key: os.environ[key]
        for key in ("PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME")
        if key in os.environ
    }
    environment.update({"LC_ALL": "C", "TZ": "UTC", "CARGO_INCREMENTAL": "0"})
    return environment


def extract(archive, destination):
    with tarfile.open(archive, "r:") as source:
        members = source.getmembers()
        if sum(member.size for member in members) > 67_108_864:
            raise ValueError("source archive exceeds 64 MiB")
        # The committed source set needs no links or special files. Restrict
        # extraction before Cargo can execute any project build instructions.
        if any(not (member.isfile() or member.isdir()) for member in members):
            raise ValueError("source archive contains links or special files")
        source.extractall(destination, members=members, filter="data")


def rust_tools(source, toolchain, environment):
    rustup = shutil.which("rustup", path=environment.get("PATH"))
    if rustup:
        # `which` requires an installed toolchain; do not auto-install one.
        paths = {
            tool: Path(command([rustup, "which", "--toolchain", toolchain, tool], cwd=source, env=environment).stdout.decode().strip()).resolve()
            for tool in ("rustc", "cargo")
        }
    else:
        paths = {}
        for tool in ("rustc", "cargo"):
            path = shutil.which(tool, path=environment.get("PATH"))
            if path is None:
                raise ValueError("pinned Rust tools are unavailable")
            paths[tool] = Path(path).resolve()
    versions = {
        tool: command([str(path), "-Vv" if tool == "rustc" else "--version"], cwd=source, env=environment).stdout.decode().strip()
        for tool, path in paths.items()
    }
    release = next((line.removeprefix("release: ") for line in versions["rustc"].splitlines() if line.startswith("release: ")), None)
    if release != toolchain or versions["cargo"].split()[1] != toolchain:
        raise ValueError("installed Rust tools do not match the exact pinned release")
    return paths, versions


def build(archive, output, label, epoch, environment):
    started = time.monotonic()
    # Keep Cargo's ancestor-config lookup outside the mutable caller checkout.
    temporary = Path(tempfile.gettempdir()).resolve()
    if temporary == ROOT or ROOT in temporary.parents:
        raise ValueError("temporary build directory must be outside the checkout")
    with tempfile.TemporaryDirectory(prefix=f"zubio-repro-{label}-", dir=temporary) as directory:
        work = Path(directory)
        source = work / "source"
        source.mkdir(mode=0o700)
        extract(archive, source)
        toolchain = tomllib.loads((source / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        paths, versions = rust_tools(source, toolchain, environment)
        cargo_home = Path(environment.get("CARGO_HOME", str(Path.home() / ".cargo"))).resolve()
        target = work / "target"
        build_env = environment | {
            "RUSTC": str(paths["rustc"]),
            "RUSTC_WRAPPER": "",
            "RUSTC_WORKSPACE_WRAPPER": "",
            "SOURCE_DATE_EPOCH": str(epoch),
            "CARGO_TARGET_DIR": str(target),
            "CARGO_ENCODED_RUSTFLAGS": "\x1f".join([
                f"--remap-path-prefix={source}=/zubio/source",
                f"--remap-path-prefix={target}=/zubio/target",
                f"--remap-path-prefix={cargo_home}=/zubio/cargo",
            ]),
        }
        # The reviewed native provider uses the host C toolchain. Its paths also
        # need stable identities; reject whitespace instead of guessing quoting
        # semantics in a third-party build script's CFLAGS parser.
        if any(character.isspace() for path in (work, cargo_home) for character in str(path)):
            raise ValueError("build and Cargo-cache paths must not contain whitespace")
        build_env["CFLAGS"] = " ".join([
            f"-ffile-prefix-map={source}=/zubio/source",
            f"-ffile-prefix-map={target}=/zubio/target",
            f"-ffile-prefix-map={cargo_home}=/zubio/cargo",
        ])
        argv = [
            str(paths["cargo"]), "build", "--release",
            "--locked", "--offline", "--jobs", "2", "--workspace", "--bins",
        ]
        with new_file(output / f"{label}.log") as log:
            result = subprocess.run(argv, cwd=source, env=build_env, stdout=log, stderr=log)
        if result.returncode:
            return {"label": label, "passed": False, "exit_code": result.returncode}
        binaries = {}
        for name in ("zubio", "zubioctl", "zubio-migrate", "zubio-verify"):
            binary = target / "release" / name
            destination = output / f"{name}-{label}"
            with binary.open("rb") as reader, new_file(destination, 0o700) as writer:
                shutil.copyfileobj(reader, writer)
            binaries[name] = {"sha256": digest(destination), "bytes": destination.stat().st_size}
        artifact = output / f"zubio-{label}"
        return {
            "label": label, "passed": True, "artifact": artifact.name, "binaries": binaries,
            "sha256": digest(artifact), "bytes": artifact.stat().st_size,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "toolchain": toolchain,
            "rustc": versions["rustc"], "cargo": versions["cargo"],
            "tool_binaries_sha256": {
                tool: digest(path) for tool, path in paths.items()
            },
            "lockfile_sha256": digest(source / "Cargo.lock"),
            "toolchain_file_sha256": digest(source / "rust-toolchain.toml"),
        }


def run(args):
    # Resolve the revision before creating output. Uncommitted files, private
    # evidence and the caller's existing target directory are never inputs.
    revision = command(["git", "rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}"]).stdout.decode().strip()
    epoch = int(command(["git", "show", "-s", "--format=%ct", revision]).stdout)
    output = args.output.absolute()
    output.mkdir(mode=0o700)  # Create-new; no recursive parent creation/overwrite.
    os.chmod(output, 0o700)
    environment = clean_environment()
    report = {
        "report_version": 2, "passed": False, "revision": revision,
        "source_date_epoch": epoch, "checker_sha256": digest(Path(__file__)),
        "builds": [],
        "stage": "source_archive",
        "scope": "two fresh offline release builds on this host; not an independent toolchain or deployment qualification",
        "limits": "two Cargo jobs, no incremental compilation, no shared target artifacts; Cargo cache/config and host toolchain trusted",
    }
    try:
        with new_file(output / "checker.py") as destination:
            destination.write(Path(__file__).read_bytes())
        archive = output / "source.tar"
        with new_file(archive) as destination:
            command(["git", "archive", "--format=tar", revision], stdout=destination)
        report["source_archive_sha256"] = digest(archive)
        report["source_archive_bytes"] = archive.stat().st_size
        report["stage"] = "host_tools"
        report["host"] = {
            "system": os.uname().sysname, "machine": os.uname().machine,
            "kernel": os.uname().release,
        }
        report["native_tools"] = {
            tool: command([tool, "--version"], env=environment).stdout.decode().splitlines()[0]
            for tool in ("cc", "ld", "ar")
        }
        cargo_home = Path(environment.get("CARGO_HOME", str(Path.home() / ".cargo"))).resolve()
        report["cargo_config_sha256"] = {
            name: digest(cargo_home / name)
            for name in ("config", "config.toml") if (cargo_home / name).is_file()
        }
        for label in ("a", "b"):
            report["stage"] = f"build_{label}"
            print(f"Building independent release {label}; output remains private", flush=True)
            result = build(archive, output, label, epoch, environment)
            report["builds"].append(result)
            if not result["passed"]:
                break
        builds = report["builds"]
        report["passed"] = len(builds) == 2 and all(item["passed"] for item in builds) and all(
            builds[0][field] == builds[1][field]
            for field in ("sha256", "bytes", "binaries", "toolchain", "rustc", "cargo", "tool_binaries_sha256", "lockfile_sha256", "toolchain_file_sha256")
        )
        report["stage"] = "comparison" if len(builds) == 2 else report["stage"]
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, tarfile.TarError):
        # Compiler/archive diagnostics belong in private logs, never exception
        # strings that could expose local configuration or credential values.
        report["error"] = "E_REPRODUCIBLE_BUILD"
    finally:
        with new_file(output / "report.json") as destination:
            destination.write((json.dumps(report, indent=2) + "\n").encode())
    print("Reproducibility check passed" if report["passed"] else "Reproducibility check failed; inspect the private report/logs")
    return 0 if report["passed"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", default="HEAD", help="committed Git revision, default HEAD")
    parser.add_argument("--output", required=True, type=Path, help="new private output directory; parent must exist")
    args = parser.parse_args()
    try:
        return run(args)
    except (OSError, ValueError, subprocess.CalledProcessError):
        print("Reproducibility check could not start; verify revision, output path and local tools")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
