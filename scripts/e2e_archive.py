#!/usr/bin/env python3
"""Check offline billing-period archive and restore with a real, local-only SOCKS node and the tauedge CLI."""

import argparse
import base64
import hashlib
import json
import re
import runpy
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace


# Import the sibling helper by its exact path, including under python -I.
test = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("e2e_management.py"))))
require = test.require
OLD, CURRENT = 202611, 202612


def configure(root, period):
    (root / "node.toml").write_text(f"""
[node]
id = "archive-test"
services = ["proxy"]
[accounting]
state_file = "usage.json"
billing_period = {period}
checkpoint_interval = "100ms"
[[account]]
id = "team"
quota_bytes = 1048576
[[inbound]]
tag = "local"
type = "socks"
listen = "127.0.0.1:0"
[[inbound.users]]
username = "alice"
password = "{test.PASSWORD.decode()}"
account_id = "team"
device_id = "phone"
[[outbound]]
tag = "direct"
type = "direct"
""", encoding="utf-8")


def read_checked(path):
    wire = path.read_bytes()
    test.check_private(wire)
    envelope = json.loads(wire)
    body = wire.split(b',"data":', 1)[1][:-1]
    require(base64.b64decode(envelope["sha256"], validate=True) == hashlib.sha256(body).digest(),
            f"invalid checksum in {path.name}")
    return envelope["data"]


def usage(period, sessions=1):
    count = len(test.PAYLOAD) * sessions
    return {**test.IDENTITY, "period": period, "sessions": sessions, "uplink_bytes": count, "downlink_bytes": count}


@contextmanager
def running(binary, root):
    log = root / "node.log"
    with log.open("wb") as sink:
        proc = subprocess.Popen([binary, "run", "-c", "node.toml"], cwd=root, stdout=sink, stderr=subprocess.STDOUT)
    try:
        def ready():
            require(proc.poll() is None, "node exited before binding SOCKS")
            return re.search(rb"local: socks inbound listening on 127\.0\.0\.1:(\d+)", log.read_bytes())

        proxy = int(test.wait_for(ready, "SOCKS listener")[1])
        yield proxy
        require(proc.poll() is None, "node exited before shutdown")
        proc.terminate()
        require(proc.wait(timeout=10) == 0, "node did not shut down cleanly")
        test.check_private(log.read_bytes())
    except Exception:
        print(log.read_bytes().replace(test.PASSWORD, b"[redacted]").decode(errors="replace"), file=sys.stderr)
        raise
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def exercise(binary, root, target):
    state = root / "usage.json"

    def offline(command, code, *args):
        result = subprocess.run([binary, command, "-c", "node.toml", *args],
                                cwd=root, capture_output=True, timeout=10)
        test.check_private(result.stdout + result.stderr)
        require(result.returncode == code, f"{command} returned {result.returncode} instead of {code}: "
                + result.stderr.decode(errors="replace"))

    def archive(period, output, code):
        offline("archive", code, "--period", str(period), "--output", output)

    def restore(source, code):
        before = state.read_bytes()
        original = (root / source).read_bytes()
        offline("restore", code, "--input", source)
        require((root / source).read_bytes() == original, "restore modified its input")
        if code:
            require(state.read_bytes() == before, "a rejected restore modified usage")

    def rewrap(name, data):
        # Independently recompute the checksum. The ledger receipt must still reject other content.
        body = json.dumps(data, separators=(",", ":")).encode()
        digest = base64.b64encode(hashlib.sha256(body).digest())
        (root / name).write_bytes(b'{"sha256":"' + digest + b'","data":' + body + b'}')
        read_checked(root / name)

    def check_state(period, *records):
        snapshot = read_checked(state)
        require(snapshot["billing_period"] == period, "billing period changed")
        require(snapshot["acknowledged_seq"] == snapshot["pending_seq"] == 0, "local-only ledger produced a batch")
        require([row["total"] for row in snapshot["rows"]] == list(records), "unexpected remaining usage")

    configure(root, OLD)
    with running(binary, root) as proxy, ExitStack() as stack:
        test.socks(stack, proxy, target)
    check_state(OLD, usage(OLD))

    configure(root, CURRENT)
    # Changing only the file must never allow the persisted active period to be discarded.
    archive(OLD, "not-yet.json", 1)
    require(not (root / "not-yet.json").exists(), "configuration alone advanced the ledger")
    with running(binary, root) as proxy, ExitStack() as stack:
        test.socks(stack, proxy, target)
        archive(OLD, "locked.json", 1)
        require(not (root / "locked.json").exists(), "running node lost its exclusive lock")
    check_state(CURRENT, usage(OLD), usage(CURRENT))

    before = state.read_bytes()
    archive("invalid", "bad.json", 2)
    archive(CURRENT, "active.json", 1)
    (root / "exists.json").write_bytes(b"keep")
    archive(OLD, "exists.json", 1)
    require((root / "exists.json").read_bytes() == b"keep", "existing destination overwritten")
    require(not (root / "active.json").exists() and not (root / "bad.json").exists(), "unexpected output")
    require(state.read_bytes() == before, "a rejected archive modified usage")

    archive(OLD, "history.json", 0)
    exported = read_checked(root / "history.json")
    require(exported["node_id"] == "archive-test" and exported["period"] == OLD, "incorrect archive identity")
    require(exported["records"] == [usage(OLD)] and "policy_base64" not in exported, "incorrect archive contents")
    require(exported["version"] == 2 and len(base64.b64decode(exported["archive_id"], validate=True)) == 16,
            "expected a fresh v2 archive ID")
    checksum = json.loads((root / "history.json").read_bytes())["sha256"]
    require(read_checked(state)["archive_receipts"] == [{"period": OLD, "sha256": checksum}],
            "missing export receipt in the source ledger")
    check_state(CURRENT, usage(CURRENT))
    archive(OLD, "duplicate.json", 1)
    require(not (root / "duplicate.json").exists(), "historical records exported twice")
    offline("restore", 2)
    offline("restore", 2, "--input", "history.json", "--period", str(OLD))
    offline("restore", 1, "--input", "missing.json")
    old_format = {**exported, "version": 1}
    del old_format["archive_id"]
    rewrap("legacy.json", old_format)
    restore("legacy.json", 1)
    rewrap("altered.json", {**exported, "records": [usage(OLD, 2)]})
    restore("altered.json", 1)
    (root / "truncated.json").write_bytes((root / "history.json").read_bytes()[:-1])
    restore("truncated.json", 1)
    with running(binary, root) as proxy, ExitStack() as stack:
        restore("history.json", 1)
        test.socks(stack, proxy, target)
    check_state(CURRENT, usage(CURRENT, 2))

    restore("history.json", 0)
    check_state(CURRENT, usage(OLD), usage(CURRENT, 2))
    require("archive_receipts" not in read_checked(state), "receipt was not consumed")
    restore("history.json", 1)
    archive(OLD, "replacement.json", 0)
    require(read_checked(root / "replacement.json")["archive_id"] != exported["archive_id"],
            "a new export reused the old archive ID")
    restore("history.json", 1)
    restore("replacement.json", 0)
    with running(binary, root) as proxy, ExitStack() as stack:
        test.socks(stack, proxy, target)
    check_state(CURRENT, usage(OLD), usage(CURRENT, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tauedge", type=Path)
    binary = parser.parse_args().tauedge.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="tauedge-archive-") as tmp:
        with socketserver.ThreadingTCPServer((test.HOST, 0), test.Echo) as echo:
            echo.daemon_threads = True
            thread = threading.Thread(target=echo.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                exercise(binary, Path(tmp), echo.server_address[1])
            finally:
                echo.shutdown()
                thread.join()
    print("PASS offline archive and restore, receipt binding, locks, refusal cases and restart")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
