#!/usr/bin/env python3
"""Offline, one-time export of a stopped Python broker's high-water marks. Bump policy revision before starting C++."""
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile


def number(value):
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError("bad revision")
    return value


def migrate(directory):
    database = directory / "mesh.sqlite3"
    if database.is_symlink() or not database.is_file():
        raise ValueError("expected a regular mesh.sqlite3")
    with sqlite3.connect(database, timeout=1) as db:
        db.execute("BEGIN EXCLUSIVE")
        _, epoch, raw = db.execute("SELECT * FROM state WHERE key='policy'").fetchone()
        name, _ = json.loads(raw)
        entries = {}
        for key, rev, raw in db.execute("SELECT * FROM state WHERE key!='policy'"):
            if not re.fullmatch("(lease|object)/[a-z0-9][a-z0-9_-]{0,63}", key):
                raise ValueError("unknown state key")
            data = json.loads(raw)
            version = number(data[0] if key.startswith("lease/") else data)
            if version > epoch:
                raise ValueError("future entry")
            entries[key] = dict(version=number(rev), epoch=version, until=0)
        # Never carry active leases into the new policy. Retain counters, even for deleted services.
        state = dict(node=name, revision=number(epoch), fingerprint="migration", entries=entries)
        with tempfile.NamedTemporaryFile(dir=directory, mode="w") as output:
            json.dump(state, output)
            output.flush()
            os.fsync(output.fileno())
            os.link(output.name, directory / "mesh.state")


if __name__ == "__main__":
    migrate(Path(sys.argv[1]))
