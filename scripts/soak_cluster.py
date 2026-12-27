"""Local three-center crash recovery and key rotation. Outputs JSON Lines without credentials."""
import argparse
from contextlib import ExitStack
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
sys.path.pop(0)


def sample(pid):
    proc = Path(f"/proc/{pid}")
    if proc.exists():
        rss = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("VmRSS:"))
        return dict(rss_kib=int(rss.split()[1]), fds=len(list((proc / "fd").iterdir())))
    rss = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], timeout=4)
    lines = subprocess.check_output(["lsof", "-nP", "-a", "-p", str(pid), "-Ff"], timeout=5).splitlines()
    return dict(rss_kib=int(rss), fds=sum(line.startswith(b"f") and line[1:].isdigit() for line in lines))


def run(edge, root, seconds, period, crash_interval):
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
        text = snapshot(revision, 8000 + revision % 1000).replace(":18080", f":{public}")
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
        servers = {n: start(stack, edge, "serve", path) for n, path in nodes.items()}
        wait(lambda: any(f"active {n}" in nodes[n].with_suffix(".log").read_text() for n in nodes), 25)
        leader = next(n for n in nodes if f"active {n}" in nodes[n].with_suffix(".log").read_text())
        watcher = start(stack, edge, "watch", branch)
        stamp, installed = publish(leader)
        gateway = subprocess.Popen([edge, "run", "-c", target], stdout=sys.stderr)
        stack.callback(stop, gateway)
        next_crash = 0
        while True:
            wait(lambda: status(edge, branch)["applied"] and status(edge, nodes[leader])["applied"], 20)
            processes = {**servers, "watch": watcher, "gateway": gateway}
            if any(p.poll() is not None for p in processes.values()):
                raise RuntimeError("unexpected process exit")
            emit("applied", leader=leader, install_ms=round(1000*(installed-stamp)),
                 confirmed_ms=round(1000*(time.monotonic()-stamp)),
                 processes={n: sample(p.pid) for n, p in processes.items()})
            now = time.monotonic()
            if crashes and now - begin >= seconds:
                break
            if now >= next_crash:
                old = leader
                servers[old].kill()
                servers[old].wait(timeout=4)
                crashes += 1
                wait(sync, 25)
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
                emit("takeover", leader=leader, recovered=old, elapsed_ms=round(1000*(time.monotonic()-now)))
                next_crash = time.monotonic() + crash_interval
            else:
                time.sleep(min(period, max(0, seconds - (now-begin))))
            stamp, installed = publish(leader)
        emit("complete", rotated=sorted(rotated))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=0, help="minimum duration, always exercises a takeover")
    parser.add_argument("--period", type=int, default=30)
    parser.add_argument("--crash-interval", type=int, default=3600)
    args = parser.parse_args()
    if not 0 <= args.seconds <= 172800 or min(args.period, args.crash_interval) < 1:
        parser.error("expected 0..172800 seconds and positive intervals")
    # Unwind ExitStack on a requested stop so we reap all child processes.
    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    with tempfile.TemporaryDirectory() as directory:
        run(args.edge.resolve(), Path(directory), args.seconds, args.period, args.crash_interval)
