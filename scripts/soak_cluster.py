"""Local three-center crash recovery and key rotation. Outputs JSON Lines without credentials."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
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


def cpu_seconds(pid):
    if sys.platform.startswith("linux"):
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def watch_process(stack, edge, branch, observed):
    # A standalone sync probe can succeed before watch. Timestamp the latter's
    # own successful installs and first successful polls after a sync failure.
    watcher = subprocess.Popen([edge, "cluster", "watch", "-c", branch],
                               stdout=subprocess.PIPE, stderr=sys.stderr, text=True)

    def reader():
        with watcher.stdout:
            for line in watcher.stdout:
                parts = line.split()
                if len(parts) == 3 and parts[0] in ("installed", "current") and parts[1].isdigit():
                    observed.setdefault((parts[2], int(parts[1])), time.monotonic())

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    stack.callback(thread.join, 2)
    stack.callback(stop, watcher)
    return watcher


def read_optional(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def run(edge, root, seconds, period, crash_interval, snapshot_kib=0, clients=0, first_takeover=None,
        sustained=False, watch_ms=3000):
    binary_sha256 = hashlib.sha256(edge.read_bytes()).hexdigest()
    branch, target = fixture(root, 3, "acb" if first_takeover == "c" else "abc")
    nodes = {n: root / f"{n}.toml" for n in "abc"}
    branch.write_text(f"watch_interval_ms = {watch_ms}\n" + branch.read_text())
    observed = {}
    takeover_start = None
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
        nonlocal revision, gateway
        revision += 1
        port, extra = load.config(revision) if load else (8000 + revision % 1000, "")
        text = snapshot(revision, port).replace(":18080", f":{public}") + extra
        if snapshot_kib:
            text = text.ljust(1024 * snapshot_kib, " ")[:-1] + "\n"
        src = nodes[leader].with_suffix(".snapshot")
        payload = text.encode()
        digest = hashlib.sha256(payload).hexdigest()
        marker = target.with_name(target.name + ".applied")
        receipt = src.with_suffix(".snapshot.receipt")
        replicas = {n: path.with_suffix(".snapshot.replica") for n, path in nodes.items()}
        tmp = src.with_suffix(".new")
        tmp.write_bytes(payload)
        stamp = time.monotonic()
        tmp.replace(src)
        timings = {"replica_ms": {}}

        def elapsed():
            return round(1000 * (time.monotonic() - stamp))

        # Observe all files in one pass. Replication can complete before or after
        # application. Do not wait on a lagging former leader to measure the ACK.
        while time.monotonic() - stamp < 45:
            if "install_ms" not in timings and read_optional(target) == payload:
                timings["install_ms"] = elapsed()
                if gateway is None:
                    gateway = subprocess.Popen([edge, "run", "-c", target], stdout=sys.stderr)
                    stack.callback(stop, gateway)
            if "install_ms" in timings and "apply_ms" not in timings and read_optional(marker) == digest.encode():
                timings["apply_ms"] = elapsed()
            if "apply_ms" in timings and "leader_ack_ms" not in timings:
                raw = read_optional(receipt)
                if raw:
                    ack = json.loads(raw)
                    if ack["revision"] == revision and ack["hash"] == digest and ack["applied"]:
                        timings["leader_ack_ms"] = elapsed()
            for name, path in replicas.items():
                if name not in timings["replica_ms"] and read_optional(path) == payload:
                    timings["replica_ms"][name] = elapsed()
            if len(timings["replica_ms"]) == len(replicas):
                timings["replicas_ms"] = max(timings["replica_ms"].values())
            if "leader_ack_ms" in timings and "replicas_ms" in timings:
                if any(read_optional(p) != payload for p in replicas.values()):
                    raise RuntimeError(f"replica regressed after convergence at revision {revision}")
                if takeover_start is not None:
                    # A successful watch poll can precede the next publication.
                    polls = [observed.get((leader, rev)) for rev in (revision-1, revision)]
                    if not any(polls):
                        time.sleep(.02)
                        continue
                    timings["watch_resync_ms"] = round(1000*(min(t for t in polls if t) - takeover_start))
                return stamp, timings
            time.sleep(.02)
        for n, path in nodes.items():
            print(n, servers[n].poll(), status(edge, path), path.with_suffix(".log").read_text()[-450:], file=sys.stderr)
        raise RuntimeError(f"revision {revision} failed to converge: {timings}")

    with ExitStack() as stack:
        load = Traffic(stack, clients, sustained) if clients else None
        if load:
            public = load.tcp
        servers = {n: start(stack, edge, "serve", path) for n, path in nodes.items()}
        wait(lambda: any(f"active {n}" in nodes[n].with_suffix(".log").read_text() for n in nodes), 25)
        leader = next(n for n in nodes if f"active {n}" in nodes[n].with_suffix(".log").read_text())
        watcher = watch_process(stack, edge, branch, observed)
        gateway = None
        next_crash = 0 if crash_interval else float("inf")
        started = None
        while True:
            stamp, timings = publish(leader)

            takeover_start = None

            def confirmed():
                for config in (branch, nodes[leader]):
                    report = status(edge, config)
                    if report["revision"] != revision or not report["applied"]:
                        return False
                return True

            wait(confirmed, 25)
            if load:
                load.check_route(revision)
                core_seconds = cpu_seconds(gateway.pid)
                driver_seconds = time.process_time()
                tick = time.monotonic()
                if started is not None:
                    window = tick - last_tick
                    usage = dict(driver_cores=round((driver_seconds-last_driver)/window, 4))
                    if core_seconds is not None:
                        usage["gateway_cores"] = round((core_seconds-last_cpu)/window, 4)
                    emit("traffic", **usage, **load.report())
                else:
                    load.start(stack)
                last_cpu, last_driver, last_tick = core_seconds, driver_seconds, tick
            if started is None:
                started = time.monotonic()
                emit("started", duration=seconds, period=period, crash_interval=crash_interval,
                     snapshot_kib=snapshot_kib, clients=clients, binary_sha256=binary_sha256,
                     timing_version=2, first_takeover=first_takeover, watch_ms=watch_ms,
                     pressure="sustained" if sustained else "paced")
            processes = {**servers, "watch": watcher, "gateway": gateway}
            if any(p.poll() is not None for p in processes.values()):
                raise RuntimeError("unexpected process exit")
            emit("applied", leader=leader, **timings,
                 confirmed_ms=round(1000*(time.monotonic()-stamp)),
                 processes={n: dict(pid=p.pid, **sample(p.pid)) for n, p in processes.items()})
            now = time.monotonic()
            if (crashes or not crash_interval) and now - started >= seconds:
                break
            if now >= next_crash:
                takeover_start = now
                old = leader
                servers[old].kill()
                servers[old].wait(timeout=4)
                crashes += 1
                wait(sync, 25)
                resync_ms = round(1000 * (time.monotonic() - now))
                leader = check(edge, branch).split()[-1]
                if leader == old or status(edge, branch)["revision"] != revision:
                    raise RuntimeError("takeover did not preserve the active revision")
                if crashes == 1 and first_takeover and (old, leader) != ("a", first_takeover):
                    raise RuntimeError(f"expected a -> {first_takeover}, observed {old} -> {leader}")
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
    parser.add_argument("--sustained", action="store_true", help="send continuously on every verified TCP stream")
    parser.add_argument("--watch-ms", type=int, default=3000, help="idle watch interval for controlled comparisons")
    parser.add_argument("--first-takeover", choices=("b", "c"), help="require A to hand over to this center")
    args = parser.parse_args()
    if not 250 <= args.watch_ms <= 60000 or args.sustained and args.clients < 1:
        parser.error("use 250..60000 ms for watch and positive clients for sustained traffic")
    if args.first_takeover and not (args.crash_interval and args.clients):
        parser.error("a required takeover needs forced crashes and traffic")
    if not 0 <= args.clients <= 64 or (args.clients and not args.seconds and not args.crash_interval):
        parser.error("use 0..64 clients with a positive duration or a crash")
    if not 0 <= args.seconds <= 172800 or args.period < 1 or args.crash_interval < 0 or not 0 <= args.snapshot_kib <= 256:
        parser.error("expected 0..172800 seconds, positive period, nonnegative crash interval and 0..256 KiB")
    # Unwind ExitStack on a requested stop so we reap all child processes.
    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    with tempfile.TemporaryDirectory() as directory:
        run(args.edge.resolve(), Path(directory), args.seconds, args.period, args.crash_interval, args.snapshot_kib,
            args.clients, args.first_takeover, args.sustained, args.watch_ms)
