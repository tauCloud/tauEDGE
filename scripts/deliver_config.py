#!/usr/bin/env python3
"""Validate and publish one explicitly selected local service configuration."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

PROGRAMS = {"wave": "tauwave", "port-client": "tauport-client", "port-server": "tauport-server"}
LIMIT = 4 * 1024 * 1024


def read_private(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= limit:
        raise ValueError(f"expected a bounded regular file at {path}")
    with path.open("rb") as file:
        data = file.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("file changed while reading")
    return data


@contextmanager
def exclusive(path):
    # The operator owns this directory. A stable per-instance lock survives atomic replacements.
    with path.open("a+b") as handle:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def deliver(bin_dir, config, service, instance, directory, revision_required=None):
    def program(name):
        return bin_dir / (name + (".exe" if os.name == "nt" else ""))

    if service not in PROGRAMS or not re.fullmatch(r"[a-z0-9_-]{1,64}", instance):
        raise ValueError("invalid local service selector")
    destination = directory / f"tauedge-{service}-{instance}.managed.toml"
    with exclusive(destination.with_suffix(".lock")):
        manifest = subprocess.run([program("tauedge"), "deliveries", "-c", config],
                                  check=True, capture_output=True, timeout=30)
        entries = [item for item in json.loads(manifest.stdout)
                   if item["service"] == service and item["instance"] == instance]
        if len(entries) != 1:
            raise ValueError("no unique delivery for the selected local instance")
        entry = entries[0]
        if not re.fullmatch(r"[a-z0-9_-]{1,123}\.toml", entry["source"]):
            raise ValueError("invalid source basename")
        # Only references cross the CLI boundary. Keep TLS and secret paths relative to the service.
        source = directory / entry["source"]
        payload = read_private(source, LIMIT)
        revision = entry["revision"]
        if revision_required is not None and revision != revision_required:
            raise ValueError("local delivery revision mismatch")
        marker = f"# tauedge-managed-v1 {service} {instance} ".encode()
        candidate = marker + str(revision).encode() + b"\n" + payload
        try:
            previous = read_private(destination, LIMIT + 256)
        except FileNotFoundError:
            previous = None
        if previous is not None:
            first = previous.partition(b"\n")[0]
            if not first.startswith(marker) or not first[len(marker):].isdigit():
                raise ValueError("refusing to replace an unmanaged file")
            if candidate == previous:
                return destination, "unchanged"
            if revision <= int(first[len(marker):]):
                raise ValueError("stale or conflicting delivery revision")
        # A service's own check command interprets its TOML. Suppress diagnostics here because a
        # parser error may include a secret. The operator can run check on the source separately.
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".tauedge-", suffix=".tmp",
                                         delete=False) as output:
            temporary = Path(output.name)
            try:
                output.write(candidate)
                output.flush()
                os.fsync(output.fileno())
            except BaseException:
                output.close()
                temporary.unlink(missing_ok=True)
                raise
        try:
            result = subprocess.run([program(PROGRAMS[service]), "check", "-c", temporary],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            if result.returncode:
                raise ValueError(f"{service} rejected the candidate, run its check command on the source")
            if previous is None:
                os.link(temporary, destination)
            elif read_private(destination, LIMIT + 256) == previous:
                os.replace(temporary, destination)
            else:
                raise ValueError("the managed file changed during validation")
        finally:
            temporary.unlink(missing_ok=True)
        return destination, "published"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-c", "--config", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True, help="private directory of this local instance")
    parser.add_argument("--service", choices=PROGRAMS, required=True)
    parser.add_argument("--instance", required=True)
    parser.add_argument("--revision", type=int, help="require this exact locally configured revision")
    args = parser.parse_args()
    try:
        path, status = deliver(args.bin_dir.resolve(strict=True), args.config.resolve(strict=True),
                               args.service, args.instance, args.directory.resolve(strict=True), args.revision)
        print(status, path)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"delivery failed: {error}\n")
