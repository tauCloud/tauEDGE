#!/usr/bin/env python3
"""Check offline billing-period archive and restore with a real, local-only SOCKS node and the tauwave CLI."""

import argparse
import base64
import hashlib
import json
import os
import random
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


@contextmanager
def reserve_volume(root, free_blocks):
    # Only the isolated Linux test volume may be exhausted. Never reserve
    # space on a shared temporary directory or on the host filesystem.
    volume = root.parent
    require(sys.platform == "linux" and volume.is_mount(), "expected a dedicated Linux mount")
    kind = subprocess.check_output(["findmnt", "-n", "-o", "FSTYPE", "--target", volume], timeout=5)
    require(kind.strip() == b"tmpfs", "expected tmpfs")
    with tempfile.TemporaryFile(dir=root) as reserved:
        info = os.fstatvfs(reserved.fileno())
        require(0 < info.f_blocks * info.f_frsize <= 1024 * 1024, "expected at most 1 MiB")
        require(info.f_bavail > free_blocks, "insufficient test space")
        os.posix_fallocate(reserved.fileno(), 0, (info.f_bavail - free_blocks) * info.f_frsize)
        require(os.fstatvfs(reserved.fileno()).f_bavail == free_blocks, "unexpected available space")
        yield


def exercise(binary, root, target, restricted_volume):
    state = root / "usage.json"

    def offline(command, code, *args, limit=None, enospc=False):
        argv = [binary, command, "-c", "node.toml", *args]
        if limit is not None:
            # Limit only this subprocess. A Python launcher avoids preexec_fn in the threaded test.
            launcher = """
import os, resource, signal, sys
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (int(sys.argv[1]), resource.getrlimit(resource.RLIMIT_FSIZE)[1]))
os.execv(sys.argv[2], sys.argv[2:])
"""
            argv = [sys.executable, "-I", "-c", launcher, str(limit), *argv]
        result = subprocess.run(argv, cwd=root, capture_output=True, timeout=10,
                                env={**os.environ, "LC_ALL": "C"})
        test.check_private(result.stdout + result.stderr)
        require(result.returncode == code, f"{command} returned {result.returncode} instead of {code}: "
                + result.stderr.decode(errors="replace"))
        if enospc:
            require(b"No space left on device" in result.stderr, "expected ENOSPC during publication")
        if (limit is not None or enospc) and code:
            require(b"ledger: write" in result.stderr or b"ledger: short write" in result.stderr,
                    "expected ledger write failure, not an unrelated failure")
            require(not list(root.glob("*.tmp-*")), "temporary file left behind by a failed write")
        return result.stdout

    def archive(period, output, code):
        offline("archive", code, "--period", str(period), "--output", output)

    def restore(source, code):
        before = state.read_bytes()
        original = (root / source).read_bytes()
        preview = offline("restore", code, "--input", source, "--dry-run")
        require(state.read_bytes() == before and (root / source).read_bytes() == original,
                "a restore preview modified the ledger or the archive")
        offline("restore", code, "--input", source)
        require((root / source).read_bytes() == original, "restore modified its input")
        if code:
            require(state.read_bytes() == before, "a rejected restore modified usage")
        else:
            expected = f"restore preview: period {OLD}, 1 record, {state.stat().st_size} bytes after restore"
            require(expected.encode() in preview, "preview disagrees with the actual restore")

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
    offline("archive", 2, "--period", str(OLD), "--output", "bad.json", "--dry-run")
    if restricted_volume:
        with reserve_volume(root, 0):
            offline("archive", 1, "--period", str(OLD), "--output", "full.json", enospc=True)
        require(not (root / "full.json").exists(), "a full volume published an incomplete archive")
    if sys.platform in ("linux", "darwin"):
        offline("archive", 1, "--period", str(OLD), "--output", "failed.json", limit=64)
        require(not (root / "failed.json").exists(), "a short write published an incomplete archive")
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
    offline("restore", 2, "--input", "history.json", "--dry-run", "--dry-run")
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

    if sys.platform in ("linux", "darwin"):
        before = state.read_bytes()
        original = (root / "history.json").read_bytes()
        if restricted_volume:
            with reserve_volume(root, 0):
                offline("restore", 0, "--dry-run", "--input", "history.json")
                offline("restore", 1, "--input", "history.json", enospc=True)
            require(state.read_bytes() == before and (root / "history.json").read_bytes() == original,
                    "a full volume damaged the ledger or its recovery data")
        offline("restore", 0, "--dry-run", "--input", "history.json", limit=64)
        offline("restore", 1, "--input", "history.json", limit=64)
        require(state.read_bytes() == before and (root / "history.json").read_bytes() == original,
                "a short write damaged the snapshot, consumed a receipt or modified the archive")
    restore("history.json", 0)
    check_state(CURRENT, usage(OLD), usage(CURRENT, 2))
    require("archive_receipts" not in read_checked(state), "receipt was not consumed")
    restore("history.json", 1)
    if sys.platform in ("linux", "darwin"):
        # A second export of this unchanged period has the same encoded length. Let the archive
        # reach disk, but fail the larger ledger replacement, as if storage ran out between writes.
        before = state.read_bytes()
        limit = (root / "history.json").stat().st_size
        if restricted_volume:
            # A single block accepts the archive, leaving none for the new ledger.
            with reserve_volume(root, 1):
                offline("archive", 1, "--period", str(OLD), "--output", "orphan.json", enospc=True)
            require(read_checked(root / "orphan.json")["records"] == [usage(OLD)], "archive was not published")
            require(state.read_bytes() == before, "ENOSPC pruned usage or added an archive receipt")
            restore("orphan.json", 1)
        offline("archive", 1, "--period", str(OLD), "--output", "uncommitted.json", limit=limit)
        require(read_checked(root / "uncommitted.json")["records"] == [usage(OLD)], "archive was not published")
        require(state.read_bytes() == before, "failed replacement pruned usage or added an archive receipt")
        restore("uncommitted.json", 1)
    archive(OLD, "replacement.json", 0)
    require(read_checked(root / "replacement.json")["archive_id"] != exported["archive_id"],
            "a new export reused the old archive ID")
    restore("history.json", 1)
    restore("replacement.json", 0)
    with running(binary, root) as proxy, ExitStack() as stack:
        test.socks(stack, proxy, target)
    check_state(CURRENT, usage(OLD), usage(CURRENT, 3))


def history(binary, root, target):
    state = root / "usage.json"
    periods = [year * 100 + month for year in range(2024, 2027) for month in range(1, 13)]
    live, archived = {}, {}

    def check_rows():
        snapshot = read_checked(state)
        require([row["total"] for row in snapshot["rows"]] ==
                [usage(p, live[p]) for p in sorted(live)], "historical usage mismatch")

    def offline(command, *args, code=0):
        before = state.read_bytes()
        result = subprocess.run([binary, command, "-c", "node.toml", *args], cwd=root, capture_output=True, timeout=10)
        test.check_private(result.stdout + result.stderr)
        require(result.returncode == code, f"{command} unexpected exit {result.returncode}")
        if code or "--dry-run" in args:
            require(state.read_bytes() == before, "dry run or rejection modified the ledger")

    for index, period in enumerate(periods):
        configure(root, period)
        live[period] = 1 + index % 3
        with running(binary, root) as proxy, ExitStack() as stack:
            for _ in range(live[period]):
                test.socks(stack, proxy, target)
        check_rows()
    initial = state.read_bytes()
    sequence = periods[:-1]
    random.Random(42).shuffle(sequence)
    for period in sequence:
        offline("archive", "--period", str(period), "--output", f"{period}.json")
        archived[period] = live.pop(period)
        check_rows()

    # A snapshot from before export must not accept a receipt from the future.
    pruned = state.read_bytes()
    state.write_bytes(initial)
    offline("restore", "--input", f"{sequence[0]}.json", code=1)
    state.write_bytes(pruned)
    random.Random(113).shuffle(sequence)
    for period in sequence:
        filename = f"{period}.json"
        offline("restore", "--input", filename, "--dry-run")
        offline("restore", "--input", filename)
        live[period] = archived.pop(period)
        check_rows()
        offline("restore", "--input", filename, code=1)
    require(state.read_bytes() == initial, "history did not round-trip byte for byte")
    print("PASS 36 billing periods, 72 sessions, 35 shuffled restores and stale backup rejection")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tauwave", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="exercise 36 periods and restore in shuffled order")
    mode.add_argument("--small-tmpfs", type=Path, help="private Linux tmpfs mount of at most 1 MiB")
    args = parser.parse_args()
    binary = args.tauwave.resolve(strict=True)
    features = subprocess.check_output([binary, "--features"], text=True, timeout=10).strip()
    require(features == "tauwave wave tide tun", f"expected standalone WAVE, got {features}")
    with tempfile.TemporaryDirectory(prefix="tauwave-archive-", dir=args.small_tmpfs) as tmp:
        with socketserver.ThreadingTCPServer((test.HOST, 0), test.Echo) as echo:
            echo.daemon_threads = True
            thread = threading.Thread(target=echo.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                if args.history:
                    history(binary, Path(tmp), echo.server_address[1])
                    return
                exercise(binary, Path(tmp), echo.server_address[1], args.small_tmpfs is not None)
            finally:
                echo.shutdown()
                thread.join()
    if args.small_tmpfs:
        print("PASS ENOSPC before export, during restore and between archive and ledger publication")
    print("PASS offline archive, restore preview, failed writes, receipt binding, locks and restart")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
