"""Local three-center crash recovery and key rotation. Outputs JSON Lines without credentials."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_cluster import cert, check, fixture, snapshot, start, status, stop, successful, wait
from e2e_components import ports
from cluster_load import Traffic
sys.path.pop(0)


def sample(pid):
    proc = Path(f"/proc/{pid}")
    if proc.exists():
        rss = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("VmRSS:"))
        return dict(rss_kib=int(rss.split()[1]), fds=len(list((proc / "fd").iterdir())))
    rss = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], timeout=4)
    lines = subprocess.check_output(["lsof", "-nP", "-a", "-p", str(pid), "-Ff"], timeout=5).splitlines()
    return dict(rss_kib=int(rss), fds=sum(line.startswith(b"f") and line[1:].isdigit() for line in lines))


def run(edge, root, seconds, period, crash_interval, snapshot_kib=0, clients=0):
    binary_sha256 = hashlib.sha256(edge.read_bytes()).hexdigest()
    branch, target = fixture(root, 3)
    nodes = {n: root / f"{n}.toml" for n in "abc"}
    pins = {m["id"]: m["membership_pin"] for m in map(json.loads, check(edge, branch, "members").splitlines())}
    for n in nodes:
        cert(root, n + "-next")
    # Stage overlapping trust on every peer before switching any voter.
    for path in [branch, *nodes.values()]:
        text = path.read_text().replace("[[publish]]", "[[publish]]\nreplicate = true")
        for n in nodes:
            text = text.replace(f'server_name = "localhost"\ncertificate = "{n}.pem"',
                                f'server_name = "localhost"\ncertificate = "{n}.pem"\n'
                                f'alternate_certificate = "{n}-next.pem"')
        path.write_text(text)
    public, = ports(1)
    revision = retries = crashes = 0
    rotated = set()
    begin = time.monotonic()

    def emit(event, **data):
        print(json.dumps(dict(event=event, seconds=round(time.monotonic() - begin, 3), revision=revision,
                              crashes=crashes, sync_retries=retries, **data)), flush=True)

    def sync():
        nonlocal retries
        result = successful(edge, branch)
        retries += int(not result)
        return result

    def publish(leader):
        nonlocal revision
        revision += 1
        port, extra = load.config(revision) if load else (8000 + revision % 1000, "")
        text = snapshot(revision, port).replace(":18080", f":{public}") + extra
        if snapshot_kib:
            text = text.ljust(1024 * snapshot_kib, " ")[:-1] + "\n"
        src = nodes[leader].with_suffix(".snapshot")
        stamp = time.monotonic()
        tmp = src.with_suffix(".new")
        tmp.write_text(text)
        tmp.replace(src)
        wait(lambda: target.exists() and target.read_text() == text, 25)
        installed = time.monotonic()
        try:
            wait(lambda: all(p.exists() and p.read_text() == text for p in
                             (nodes[n].with_suffix(".snapshot.replica") for n in nodes)), 20)
        except RuntimeError:
            for n, path in nodes.items():
                print(n, servers[n].poll(), status(edge, path), path.with_suffix(".log").read_text()[-450:], file=sys.stderr)
            raise
        return stamp, installed

    with ExitStack() as stack:
        load = Traffic(stack, clients) if clients else None
        if load:
            public = load.tcp
        servers = {n: start(stack, edge, "serve", path) for n, path in nodes.items()}
        wait(lambda: any(f"active {n}" in nodes[n].with_suffix(".log").read_text() for n in nodes), 25)
        leader = next(n for n in nodes if f"active {n}" in nodes[n].with_suffix(".log").read_text())
        watcher = start(stack, edge, "watch", branch)
        stamp, installed = publish(leader)
        gateway = subprocess.Popen([edge, "run", "-c", target], stdout=sys.stderr)
        stack.callback(stop, gateway)
        next_crash = 0 if crash_interval else float("inf")
        started = None
        while True:
            def confirmed():
                for config in (branch, nodes[leader]):
                    report = status(edge, config)
                    if report["revision"] != revision or not report["applied"]:
                        return False
                return True

            wait(confirmed, 25)
            if load:
                load.check_route(revision)
                if started is not None:
                    emit("traffic", **load.report())
                else:
                    load.start(stack)
            if started is None:
                started = time.monotonic()
                emit("started", duration=seconds, period=period, crash_interval=crash_interval,
                     snapshot_kib=snapshot_kib, clients=clients, binary_sha256=binary_sha256)
            processes = {**servers, "watch": watcher, "gateway": gateway}
            if any(p.poll() is not None for p in processes.values()):
                raise RuntimeError("unexpected process exit")
            emit("applied", leader=leader, install_ms=round(1000*(installed-stamp)),
                 confirmed_ms=round(1000*(time.monotonic()-stamp)),
                 processes={n: dict(pid=p.pid, **sample(p.pid)) for n, p in processes.items()})
            now = time.monotonic()
            if (crashes or not crash_interval) and now - started >= seconds:
                break
            if now >= next_crash:
                old = leader
                servers[old].kill()
                servers[old].wait(timeout=4)
                crashes += 1
                wait(sync, 25)
                resync_ms = round(1000 * (time.monotonic() - now))
                leader = check(edge, branch).split()[-1]
                if leader == old or status(edge, branch)["revision"] != revision:
                    raise RuntimeError("takeover did not preserve the active revision")
                path = nodes[old]
                if old not in rotated:
                    text = path.read_text().replace(f'certificate = "{old}.pem"\nkey = "{old}.key"',
                                                   f'certificate = "{old}-next.pem"\nkey = "{old}-next.key"')
                    before = f'certificate = "{old}.pem"\nalternate_certificate = "{old}-next.pem"'
                    after = f'certificate = "{old}-next.pem"\nmembership_pin = "{pins[old]}"'
                    path.write_text(text.replace(before, after))
                    branch.write_text(branch.read_text().replace(before, after))
                    check(edge, path, "check")
                    rotated.add(old)
                servers[old] = start(stack, edge, "serve", path)
                emit("takeover", leader=leader, recovered=old, resync_ms=resync_ms,
                     elapsed_ms=round(1000*(time.monotonic()-now)))
                next_crash = time.monotonic() + crash_interval
            else:
                time.sleep(min(period, max(0, seconds - (now-started))))
            stamp, installed = publish(leader)
        if load:
            load.close()
            if load.errors:
                raise RuntimeError(str(load.errors))
        if hashlib.sha256(edge.read_bytes()).hexdigest() != binary_sha256:
            raise RuntimeError("gateway executable changed during the run")
        emit("complete", rotated=sorted(rotated), measured_seconds=int(time.monotonic() - started))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=0, help="minimum duration after the first applied receipt")
    parser.add_argument("--period", type=int, default=30)
    parser.add_argument("--crash-interval", type=int, default=3600, help="0 disables forced crashes")
    parser.add_argument("--snapshot-kib", type=int, default=0, help="0 uses the original unpadded snapshot")
    parser.add_argument("--clients", type=int, default=0, help="persistent TCP streams plus TCP and UDP probes")
    args = parser.parse_args()
    if not 0 <= args.clients <= 64 or (args.clients and not args.seconds and not args.crash_interval):
        parser.error("use 0..64 clients with a positive duration or a crash")
    if not 0 <= args.seconds <= 172800 or args.period < 1 or args.crash_interval < 0 or not 0 <= args.snapshot_kib <= 256:
        parser.error("expected 0..172800 seconds, positive period, nonnegative crash interval and 0..256 KiB")
    # Unwind ExitStack on a requested stop so we reap all child processes.
    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    with tempfile.TemporaryDirectory() as directory:
        run(args.edge.resolve(), Path(directory), args.seconds, args.period, args.crash_interval, args.snapshot_kib, args.clients)
