"""Read bounded package/build metadata anchored to a live process working directory."""

from collections import deque
import hashlib
import json
import os
from pathlib import Path
import stat


def read_beneath(root_fd, relative, limit):
    """Follow bounded relative symlinks without leaving the supplied directory."""
    if type(limit) is not int or not 0 < limit <= 2_097_152:
        raise ValueError("metadata byte limit")
    if relative.startswith("/") or len(relative) > 4096:
        raise ValueError("metadata path boundary")
    pending = deque(relative.split("/"))
    if len(pending) > 512:
        raise ValueError("metadata path work limit")
    stack = [os.dup(root_fd)]
    links = 0
    steps = 0
    try:
        while pending:
            steps += 1
            if steps > 512:
                raise ValueError("metadata path work limit")
            name = pending.popleft()
            if name in ("", "."):
                continue
            if name == "..":
                if len(stack) == 1:
                    raise ValueError("metadata path boundary")
                os.close(stack.pop())
                continue
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if pending:
                flags |= os.O_DIRECTORY
            try:
                fd = os.open(name, flags, dir_fd=stack[-1])
            except OSError:
                # readlink fails for non-links. Every subsequent component is
                # still opened relative to an owned directory descriptor.
                target = os.readlink(name, dir_fd=stack[-1])
                links += 1
                if links > 40 or target.startswith("/") or len(target) > 4096:
                    raise ValueError("metadata symlink boundary") from None
                pending.extendleft(reversed(target.split("/")))
                if len(pending) > 512:
                    raise ValueError("metadata path work limit")
                continue
            if pending:
                stack.append(fd)
                continue
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
                    raise ValueError("metadata file limit")
                data = stream.read(limit + 1)
                after = os.fstat(stream.fileno())
                identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
                if len(data) > limit or len(data) != before.st_size or identity(before) != identity(after):
                    raise ValueError("metadata changed during read")
                return data
        raise ValueError("metadata path must name a file")
    finally:
        for fd in reversed(stack):
            os.close(fd)


def package(data):
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("package object required")
    result = {"sha256": hashlib.sha256(data).hexdigest()}
    for key in ["name", "version", "packageManager"]:
        text = value.get(key)
        if isinstance(text, str) and len(text) <= 256:
            result[key] = text
    framework = {}
    for group in ["dependencies", "devDependencies", "peerDependencies"]:
        values = value.get(group, {})
        if not isinstance(values, dict):
            continue
        for name in ["next", "react", "react-dom", "vite", "@sveltejs/kit", "svelte", "express"]:
            version = values.get(name)
            if isinstance(version, str) and len(version) <= 256:
                framework.setdefault(name, {})[group] = version
    result["framework_declarations"] = framework
    return result


def start_time(pid):
    fields = (Path("/proc") / str(pid) / "stat").read_text().rpartition(")")[2].split()
    return int(fields[19])


def inspect_process(record):
    pid = record["pid"]
    if type(pid) is not int or pid <= 0:
        raise ValueError("invalid process identity")
    if record["cwd"] == "/":
        raise ValueError("application working directory required")
    proc = Path("/proc") / str(pid)
    if (start_time(pid) != record["start_time"] or os.readlink(proc / "cwd") != record["cwd"]
            or os.readlink(proc / "exe") != record["exe"]):
        raise ValueError("process identity changed")
    root_fd = os.open(proc / "cwd", os.O_RDONLY | os.O_DIRECTORY)
    try:
        root = os.fstat(root_fd)
        files = {}
        for name in ["package.json", "node_modules/next/package.json",
                     ".next/standalone/package.json", ".next/standalone/node_modules/next/package.json"]:
            try:
                files[name] = {"state": "read", "package": package(read_beneath(root_fd, name, 524_288))}
            except (OSError, ValueError, TypeError, RecursionError):
                files[name] = {"state": "unresolved"}
        for name in [".next/BUILD_ID", "BUILD_ID"]:
            try:
                data = read_beneath(root_fd, name, 4096)
                if not data:
                    raise ValueError("empty build identity")
                files[name] = {"state": "read", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            except (OSError, ValueError):
                files[name] = {"state": "unresolved"}
        current = os.stat(proc / "cwd")
        if (start_time(pid) != record["start_time"] or os.readlink(proc / "exe") != record["exe"]
                or (current.st_dev, current.st_ino) != (root.st_dev, root.st_ino)):
            raise ValueError("process identity changed")
        return {"pid": pid, "start_time": record["start_time"], "cwd": record["cwd"],
                "files": files, "process_stable": True, "application_code_executed": False}
    finally:
        os.close(root_fd)
