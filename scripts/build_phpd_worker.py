#!/usr/bin/env python3
"""Build the experimental C SAPI against an explicitly selected PHP embed install.

Never downloads, installs PHP, changes system configuration, or builds the Rust daemon.
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--php-config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runtime-library-directory", type=Path,
                        help="absolute trusted PHP library directory inside a deployment jail")
    parser.add_argument("--sanitize", action="store_true", help="instrument owned C with ASan/UBSan")
    parser.add_argument("--fortify-level", choices=[2, 3], type=int, default=3,
                        help="explicit target compiler/libc profile; EL9 GCC 11 requires level 2")
    args = parser.parse_args()
    config = args.php_config.resolve(strict=True)
    output = args.output.absolute()
    if output.exists():
        parser.error("output already exists; choose a new artifact path")

    def php_config(option):
        return subprocess.check_output([str(config), option], text=True).strip()

    version = php_config("--version")
    if not version.startswith("8.5."):
        parser.error("prototype requires PHP 8.5")
    try:
        patch = int(version.split(".", 2)[2].split("-", 1)[0])
    except (IndexError, ValueError):
        patch = -1
    if patch < 14:
        print(
            f"warning: PHP {version} predates December 2026 security fixes (upgrade to 8.5.14+)",
            file=sys.stderr,
        )
    prefix = Path(php_config("--prefix"))
    library = next((prefix / directory / "libphp.so" for directory in ['lib', 'lib64']
                    if (prefix / directory / "libphp.so").is_file()), None)
    if library is None:
        parser.error("selected PHP prefix lacks lib[64]/libphp.so; build PHP with --enable-embed=shared")
    source = ROOT / "crates/zubio-phpd/worker/sapi.c"
    runtime_library = args.runtime_library_directory or library.parent
    if not runtime_library.is_absolute() or any(byte in str(runtime_library) for byte in ",:\r\n\x00"):
        parser.error("runtime library directory must be one absolute path without linker separators")
    command = [os.environ.get("CC", "cc"), "-std=c11", "-O2", "-g", "-Wall", "-Wextra",
               "-Werror", "-Wformat=2", "-Wformat-security", "-fstack-protector-strong",
               f"-D_FORTIFY_SOURCE={args.fortify_level}", *shlex.split(php_config("--includes")), str(source),
               str(library), f"-Wl,-rpath,{runtime_library}", "-Wl,-z,relro,-z,now", "-o", str(output)]
    if args.sanitize:
        # ASan reserves a large virtual address range; its test artifact cannot use RLIMIT_AS.
        command[1:1] = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer", "-DZUBIO_PHPD_SANITIZER_TEST"]
    subprocess.run(command, check=True)
    print(f"built experimental SAPI worker against PHP {version}: {output}")


if __name__ == "__main__":
    main()
