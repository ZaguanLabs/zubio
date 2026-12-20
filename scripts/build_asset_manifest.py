#!/usr/bin/env python3
"""Build a new private release directory from explicit, read-only public files."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat


MAX_BYTES = 16 * 1024 * 1024


def stamp(info, data):
    return {
        "dev": info.st_dev, "ino": info.st_ino, "size": info.st_size,
        "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def read_asset(root, name):
    parts = name.split("/")
    if len(name.encode()) > 1024 or any(p in {"", ".", ".."} for p in parts):
        raise ValueError("use normal relative file paths")
    current = os.dup(root)
    try:
        for part in parts:
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            child = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = child
            if os.fstat(current).st_mode & 0o222:
                raise ValueError("asset directories and files must be read-only")
        before = os.fstat(current)
        if not stat.S_ISREG(before.st_mode) or not 1 <= before.st_size <= MAX_BYTES:
            raise ValueError("each input must be a regular file of 1 byte to 16 MiB")
        with os.fdopen(current, "rb", closefd=False) as source:
            data = source.read(MAX_BYTES + 1)
        after = os.fstat(current)
        if (len(data) != before.st_size or before.st_ctime_ns != after.st_ctime_ns
                or before.st_mtime_ns != after.st_mtime_ns):
            raise ValueError("input changed while reading")
        return data, stamp(after, data)
    finally:
        os.close(current)


def write_new(path, data):
    with path.open("xb") as file:
        file.write(data)
        file.flush()
        os.fchmod(file.fileno(), 0o400)
        return stamp(os.fstat(file.fileno()), data)


def build(root, output, names, use_brotli=False, immutable=False):
    codecs = [("gzip", lambda data: gzip.compress(data, compresslevel=9, mtime=0),
               gzip.decompress)]
    if use_brotli:
        import brotli
        codecs.append(("br", lambda data: brotli.compress(data, quality=6),
                       brotli.decompress))
    if not 1 <= len(names) <= 2048 or len(set(names)) != len(names):
        raise ValueError("supply 1 to 2048 distinct paths")
    root = root.absolute()
    output = output.absolute()
    if root.resolve(strict=True) != root or output.resolve() != output:
        raise ValueError("use direct paths without symlinks")
    if output.is_relative_to(root) or root.is_relative_to(output):
        raise ValueError("use a private directory outside the public tree")
    if root.stat().st_mode & 0o222:
        raise ValueError("public release root must be read-only")
    entries = []
    saved = {}
    output.mkdir(mode=0o700)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in sorted(names):
            data, original = read_asset(directory, name)
            if immutable and original["sha256"] not in Path(name).name.split("."):
                raise ValueError("immutable filenames need a full SHA-256 component")
            entry = {"path": name, "identity": original, "immutable": immutable}
            for coding, compress, decompress in codecs:
                encoded = compress(data)
                if decompress(encoded) != data:
                    raise ValueError("compression round trip failed")
                filename = hashlib.sha256(encoded).hexdigest() + "." + coding
                if filename not in saved:
                    saved[filename] = write_new(output / filename, encoded)
                entry[coding] = saved[filename]
            entries.append(entry)
    finally:
        os.close(directory)
    manifest = json.dumps({"version": 1, "entries": entries}, separators=(",", ":")).encode()
    if len(manifest) > 1024 * 1024:
        raise ValueError("manifest exceeds 1 MiB")
    write_new(output / "manifest.json", manifest)
    output.chmod(0o500)
    return len(manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="new directory outside public roots")
    parser.add_argument("--brotli", action="store_true", help="also encode br using Python brotli")
    parser.add_argument("--immutable", action="store_true", help="require content-addressed filenames")
    parser.add_argument("paths", nargs="+", help="selected public files relative to the root")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        size = build(args.root, args.output, args.paths, args.brotli, args.immutable)
    except (OSError, ValueError, ImportError) as error:
        parser.error(str(error))
    print(f"Prepared {len(args.paths)} assets in a {size}-byte manifest")


if __name__ == "__main__":
    main()
