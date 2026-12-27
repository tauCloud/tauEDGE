"""Test rejection of retired pins and failed writes to a disposable managed directory."""
import argparse
from contextlib import ExitStack
import errno
import json
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_cluster import cert, check, fixture, snapshot, start, status, stop, successful, wait
sys.path.pop(0)


def rotate(edge, root):
    branch, _ = fixture(root, 1)
    cert(root, "next")
    center = root / "a.toml"
    (root / "a.snapshot").write_text(snapshot(1))
    pin = json.loads(check(edge, center, "members"))["membership_pin"]
    old = 'server_name = "localhost"\ncertificate = "a.pem"'
    new = f'server_name = "localhost"\ncertificate = "next.pem"\nmembership_pin = "{pin}"'
    retired = center.read_text()
    current = retired.replace(old, new)
    branch.write_text(branch.read_text().replace(old, new))
    with ExitStack() as stack:
        # Same membership hash and trusted CA, but only the replacement key may authenticate.
        proc = start(stack, edge, "serve", center)
        wait(lambda: "ready a" in center.with_suffix(".log").read_text())
        check(edge, branch, error="no active center")
        stop(proc)
        center.write_text(current)
        check(edge, center, "check", error="wrong center key")
        center.write_text(current.replace('"a.pem"', '"next.pem"').replace('"a.key"', '"next.key"'))
        start(stack, edge, "serve", center)
        wait(lambda: successful(edge, branch))
        assert status(edge, branch)["revision"] == 1
    print("PASS retired voting key rejected, membership preserved")


def limit_output():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024))


def recovery(edge, root, disk):
    branch, target = fixture(root, 1)
    branch.write_text(branch.read_text().replace('"west.managed.toml"', f'"{disk}/west.managed.toml"'))
    target = disk / target.name
    source = root / "a.snapshot"
    source.write_text(snapshot(1))
    with ExitStack() as stack:
        start(stack, edge, "serve", root / "a.toml")
        wait(lambda: successful(edge, branch))
        source.write_text(snapshot(2) + "#" + "a" * 200000)
        args = [edge, "cluster", "sync", "-c", branch]
        if disk == root:
            result = subprocess.run(args, capture_output=True, text=True, timeout=8,
                                    preexec_fn=limit_output, restore_signals=False)
        else:
            # Only the new private 1 MiB tmpfs created below can be filled.
            with (disk / "filler").open("xb", buffering=0) as out:
                try:
                    for _ in range(32):
                        out.write(bytes(65536))
                except OSError as err:
                    if err.errno != errno.ENOSPC:
                        raise
                else:
                    raise RuntimeError("expected ENOSPC on test volume")
            result = subprocess.run(args, capture_output=True, text=True, timeout=8)
            (disk / "filler").unlink()
        assert result.returncode == 1 and "cluster" in result.stderr and "no active center" not in result.stderr, result
        assert target.read_text() == snapshot(1) and not list(disk.glob("*.tmp-*"))
        assert not status(edge, root / "a.toml")["installed"]
        assert check(edge, branch).startswith("installed 2") and target.read_text() == source.read_text()
        assert status(edge, branch)["installed"] and not status(edge, branch)["applied"]
    print("PASS failed publication preserved previous snapshot, retry installed revision 2")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True)
    parser.add_argument("--tmpfs", action="store_true", help="Linux private mount namespace only")
    args = parser.parse_args()
    edge = args.edge.resolve()
    with tempfile.TemporaryDirectory() as directory:
        rotate(edge, Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        recovery(edge, root, root)
    if args.tmpfs:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            disk = root / "private"
            disk.mkdir()
            subprocess.run(["mount", "-t", "tmpfs", "-o", "size=1m,mode=0700", "tmpfs", disk], check=True)
            try:
                recovery(edge, root, disk)
            finally:
                subprocess.run(["umount", disk], check=True)
