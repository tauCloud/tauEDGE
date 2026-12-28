"""Test rejection of retired pins and failed writes to a disposable managed directory."""
import argparse
from contextlib import ExitStack
import errno
import fcntl
import hashlib
import json
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import time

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


def status_contention(edge, root):
    branch, output = fixture(root, 1)
    (root / "a.snapshot").write_text(snapshot(1))
    with ExitStack() as stack:
        start(stack, edge, "serve", root / "a.toml")
        wait(lambda: successful(edge, branch))
        with output.open("rb") as reader:
            fcntl.flock(reader, fcntl.LOCK_SH)
            assert check(edge, branch).startswith("current 1 ")
    cmd = [edge, "cluster", "status", "-c", branch]
    with output.open("rb") as editor:
        fcntl.flock(editor, fcntl.LOCK_EX)
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            time.sleep(.1)
            assert proc.poll() is None, "status must wait for an in-progress publication"
            new = output.with_suffix(".new")
            new.write_text(snapshot(2))
            new.replace(output)
            fcntl.flock(editor, fcntl.LOCK_UN)
            out, err = proc.communicate(timeout=3)
            assert proc.returncode == 0 and json.loads(out)["revision"] == 2, (out, err)
    with output.open("rb") as editor:
        fcntl.flock(editor, fcntl.LOCK_EX)
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=3)
        assert result.returncode == 1 and "lock file" in result.stderr, result
    # A busy receipt can outlive the snapshot it was read alongside. The CLI
    # must repeat the pair, including for the center's per-branch ledger.
    for config, source, marker in [(branch, output, Path(str(output) + ".applied")),
                                   (root / "a.toml", root / "a.snapshot", root / "a.snapshot.receipt")]:
        marker.write_text("pending")
        with marker.open("rb") as editor:
            fcntl.flock(editor, fcntl.LOCK_EX)
            with subprocess.Popen([edge, "cluster", "status", "-c", config],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                time.sleep(.1)
                assert proc.poll() is None, "status must wait for a busy receipt"
                new = root / "next"
                new.write_text(snapshot(3))
                digest = hashlib.sha256(new.read_bytes()).hexdigest()
                new.replace(source)
                receipt = dict(node="west", hash=digest, revision=3, installed=True, applied=True)
                new.write_text(digest if config == branch else json.dumps(receipt))
                new.replace(marker)
                fcntl.flock(editor, fcntl.LOCK_UN)
                out, err = proc.communicate(timeout=3)
                assert proc.returncode == 0 and json.loads(out) == receipt, (out, err)
    (root / "alias").hardlink_to(output)
    check(edge, branch, "status", error="invalid lock file")
    print("PASS branch and center reopen snapshot/receipt pairs and reject persistent locks and hard links")


def rolling_rotation(edge, root):
    """Exercise the full overlap, switch and retirement sequence with a live majority."""
    branch, target = fixture(root, 3)
    centers = {n: root / f"{n}.toml" for n in "abc"}

    def members(path):
        return {row["id"]: row for row in map(json.loads, check(edge, path, "members").splitlines())}

    original = members(branch)
    for n in centers:
        cert(root, f"{n}-next")
    for path in [branch, *centers.values()]:
        text = path.read_text().replace("[[publish]]", "[[publish]]\nreplicate = true")
        for n in centers:
            field = f'server_name = "localhost"\ncertificate = "{n}.pem"'
            text = text.replace(field, field + f'\nalternate_certificate = "{n}-next.pem"')
        path.write_text(text)
    overlap = members(branch)
    assert all(overlap[n]["alternate"] and overlap[n]["alternate"] != original[n]["primary"] for n in centers)

    def retire(path):
        text = path.read_text()
        for n in centers:
            before = f'certificate = "{n}.pem"\nalternate_certificate = "{n}-next.pem"'
            after = f'certificate = "{n}-next.pem"\nmembership_pin = "{original[n]["membership_pin"]}"'
            text = text.replace(before, after)
        path.write_text(text)
        for n, record in members(path).items():
            assert record["primary"] == overlap[n]["alternate"] and not record.get("alternate")
            assert record["membership_pin"] == original[n]["membership_pin"]

    with ExitStack() as stack:
        servers = {n: start(stack, edge, "serve", path) for n, path in centers.items()}
        wait(lambda: any(f"active {n}" in path.with_suffix(".log").read_text()
                         for n, path in centers.items()), 25)
        leader = next(n for n, path in centers.items() if f"active {n}" in path.with_suffix(".log").read_text())
        revision = 0

        def publish():
            nonlocal revision, leader
            revision += 1
            text = snapshot(revision)
            source = root / f"{leader}.snapshot"
            staged = source.with_suffix(".new")
            staged.write_text(text)
            staged.replace(source)
            wait(lambda: all(p.exists() and p.read_text() == text for p in
                             (root / f"{n}.snapshot.replica" for n in centers)), 25)
            wait(lambda: successful(edge, branch), 20)
            assert target.read_text() == text
            leader = check(edge, branch).split()[-1]
            assert all(proc.poll() is None for proc in servers.values())

        publish()
        for retiring in (False, True):
            if retiring:
                retire(branch)
            # Stop followers first. Before any restart, sync through the two survivors.
            for n in sorted(centers, key=lambda name: name == leader):
                path = centers[n]
                stop(servers[n])
                wait(lambda: successful(edge, branch), 25)
                leader = check(edge, branch).split()[-1]
                assert leader != n and target.read_text() == snapshot(revision)
                if retiring:
                    retire(path)
                else:
                    old = f'certificate = "{n}.pem"\nkey = "{n}.key"'
                    new = f'certificate = "{n}-next.pem"\nkey = "{n}-next.key"'
                    assert old in path.read_text()
                    path.write_text(path.read_text().replace(old, new))
                check(edge, path, "check")
                servers[n] = start(stack, edge, "serve", path)
                publish()
    print("PASS all three centers rotated, old pins retired and seven revisions replicated")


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
        status_contention(edge, Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        rotate(edge, Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        rolling_rotation(edge, Path(directory))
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
