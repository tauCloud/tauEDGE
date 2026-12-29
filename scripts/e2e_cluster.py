"""Native cluster delivery with disposable mTLS identities and real independent processes."""
import argparse
import json
import hashlib
from contextlib import ExitStack
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mesh_cert import cert
from e2e_components import launch, ports
from tide_peer import PROFILES, peer
sys.path.pop(0)


def stop(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=5)


def start(stack, binary, action, config):
    # The child keeps its own descriptor. Do not retain one per restart for a full day.
    with config.with_suffix(".log").open("a") as log:
        proc = subprocess.Popen([binary, "cluster", action, "-c", config], stdout=log, stderr=log)
    stack.callback(stop, proc)
    return proc


def check(binary, path, action="sync", error=None):
    result = subprocess.run([binary, "cluster", action, "-c", path], capture_output=True, text=True, timeout=8)
    if error:
        assert result.returncode == 1 and error in result.stderr, result
    else:
        assert result.returncode == 0, result
    return result.stdout.strip()


def wait(test, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if test():
            return
        time.sleep(.15)
    raise RuntimeError("cluster state timeout")


def fixture(root, count, order="abc"):
    ids = order[:count]
    for name in ["ca", *ids, "west", "stranger"]:
        cert(root, name)
    endpoints = ports(count)
    centers = "".join(f'''
[[centers]]
id = "{name}"
host = "127.0.0.1"
port = {port}
server_name = "localhost"
certificate = "{name}.pem"
''' for name, port in zip(ids, endpoints))
    for name in [*ids, "west", "stranger"]:
        role = f'''bind = "127.0.0.1"
[[publish]]
node = "west"
certificate = "west.pem"
source = "{name}.snapshot"''' if name in ids else 'output = "west.managed.toml"'
        (root / f"{name}.toml").write_text(f'''cluster = "test"
node = "{name if name != 'stranger' else 'west'}"
ca = "ca.pem"
certificate = "{name}.pem"
key = "{name}.key"
{role}
{centers}''')
    return root / "west.toml", root / "west.managed.toml"


def snapshot(revision, port=8080):
    return f'''# tauedge test west {revision}
[node]
id = "west"
services = ["gateway"]

[[inbound]]
tag = "web"
type = "tcp"
listen = "127.0.0.1:18080"
target = "127.0.0.1:{port}"
'''


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        if self.request.recv(4, socket.MSG_WAITALL) == b"ping":
            self.request.sendall(str(self.server.server_address[1]).encode())


def reached(public, expected):
    try:
        with socket.create_connection(("127.0.0.1", public), timeout=.5) as client:
            client.sendall(b"ping")
            return client.recv(64) == str(expected).encode()
    except OSError:
        return False


def status(binary, path, node="west"):
    return next(x for x in map(json.loads, check(binary, path, "status").splitlines()) if x["node"] == node)


def rollout(binary, root):
    branch, target = fixture(root, 1)
    cert(root, "rotated")
    cert(root, "east")
    center = root / "a.toml"
    center.write_text(center.read_text().replace('source = "a.snapshot"', """source = "a.snapshot"
replicate = true
alternate_certificate = "rotated.pem"
[[publish]]
node = "east"
certificate = "east.pem"
source = "east.snapshot"
batch = 1
replicate = true"""))
    east = root / "east.toml"
    east.write_text(branch.read_text().replace("west", "east"))
    (root / "east.snapshot").write_text(snapshot(1).replace("west", "east"))
    src = root / "a.snapshot"
    public, = ports(1)
    src.write_text(snapshot(1).replace(":18080", f":{public}"))
    with ExitStack() as stack:
        start(stack, binary, "serve", center)
        wait(lambda: successful(binary, branch))
        assert status(binary, center)["installed"] and not status(binary, center)["applied"]
        check(binary, east, error="no active center")
        branch.write_text(branch.read_text().replace("west.pem", "rotated.pem").replace("west.key", "rotated.key"))
        with launch(binary, target):
            wait(lambda: successful(binary, branch) and status(binary, center)["applied"])
            assert check(binary, east).startswith("installed 1")
            # A later batch must not overtake a delayed update of the canary.
            (root / "east.snapshot").write_text(snapshot(2).replace("west", "east"))
            check(binary, east, error="no active center")
            # Valid on disk, but changing dual_stack requires restart.
            src.write_text(src.read_text().replace("west 1", "west 2").replace("[node]", "[node]\ndual_stack = false"))
            assert check(binary, branch).startswith("installed 2")
            time.sleep(1)
            check(binary, branch)
            state = status(binary, center)
            assert state["installed"] and state["revision"] == 2 and not state["applied"], state
            check(binary, east, error="no active center")
    print("PASS batched rollout, overlapping certificate rotation and installed vs applied receipts")


def replication(binary, root):
    branch, target = fixture(root, 3)
    with ExitStack() as stack:
        servers = {}
        for node in "abc":
            conf = root / f"{node}.toml"
            conf.write_text(conf.read_text().replace("[[publish]]", "[[publish]]\nreplicate = true"))
            servers[node] = start(stack, binary, "serve", conf)
        wait(lambda: any("active " + n in (root / f"{n}.log").read_text() for n in servers), 22)
        leader = next(n for n in servers if "active " + n in (root / f"{n}.log").read_text())
        follower = next(n for n in servers if n != leader)
        src = root / f"{leader}.snapshot"
        text = snapshot(1) + "#" + "x" * 240000
        src.write_text(text)
        partial = root / f"{follower}.snapshot.partial"
        wait(partial.exists)
        stop(servers[follower])
        assert partial.read_bytes().startswith(hashlib.sha256(text.encode()).hexdigest().encode())
        wait(lambda: successful(binary, branch))
        assert target.read_text() == text
        servers[follower] = start(stack, binary, "serve", root / f"{follower}.toml")
        copy = root / f"{follower}.snapshot.replica"
        wait(lambda: copy.exists() and not partial.exists())
        assert copy.read_text() == text
        src.write_text(snapshot(1, 1234))
        check(binary, branch, error="no active center")
        assert target.read_text() == text
        stop(servers.pop(leader))
        wait(lambda: successful(binary, branch), 23)
        assert check(binary, branch).startswith("current 1")
        stop(servers.pop(follower))
        survivor = next(iter(servers))
        (root / f"{survivor}.snapshot").write_text(snapshot(2))
        check(binary, branch, error="no active center")
        assert target.read_text() == text
    print("PASS resumable replication, conflict, takeover without operator source and minority isolation")


def watch_receipt(binary, root):
    branch, target = fixture(root, 1)
    center = root / "a.toml"
    config = branch.read_text()
    for interval in (249, 60001):
        branch.write_text(f"watch_interval_ms = {interval}\n" + config)
        check(binary, branch, "check", "watch_interval_ms")
    branch.write_text("watch_interval_ms = 60000\n" + config)
    source = root / "a.snapshot"
    source.write_text(snapshot(1))
    with ExitStack() as stack:
        start(stack, binary, "serve", center)
        wait(lambda: successful(binary, branch))
        marker = Path(str(target) + ".applied")
        marker.write_text(hashlib.sha256(target.read_bytes()).hexdigest())
        source.write_text(snapshot(2))
        start(stack, binary, "watch", branch)
        wait(lambda: target.read_text() == snapshot(2))
        wait(lambda: status(binary, center)["installed"])
        time.sleep(.5)
        assert not status(binary, center)["applied"]
        marker.write_text(hashlib.sha256(target.read_bytes()).hexdigest())
        wait(lambda: status(binary, center)["applied"], 10)
    print("PASS watch ignores stale receipts and confirms before the next idle poll")


def live(binary, root):
    branch, target = fixture(root, 1)
    with ExitStack() as stack:
        first, second, public = ports(3)
        for port in (first, second):
            origin = stack.enter_context(socketserver.TCPServer(("127.0.0.1", port), Origin))
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            stack.callback(origin.shutdown)
        source = root / "a.snapshot"
        source.write_text(snapshot(1, first).replace(":18080", f":{public}"))
        check(binary, root / "a.toml", "check")
        start(stack, binary, "serve", root / "a.toml")
        start(stack, binary, "watch", branch)
        wait(target.exists)
        with launch(binary, target):
            wait(lambda: reached(public, first))
            wait(lambda: status(binary, root / "a.toml")["applied"])
            source.write_text(snapshot(2, second).replace(":18080", f":{public}"))
            wait(lambda: reached(public, second))
            wait(lambda: status(binary, root / "a.toml")["applied"])
    print("PASS native watch reloaded a running gateway and switched its origin")


def native(binary, root):
    branch, target = fixture(root, 3)
    files = {n: root / f"{n}.snapshot" for n in "abc"}
    for p in files.values():
        p.write_text(snapshot(1))
    with ExitStack() as stack:
        servers = {n: start(stack, binary, "serve", root / f"{n}.toml") for n in files}
        watcher = start(stack, binary, "watch", branch)
        wait(target.exists, 23)
        assert target.read_text() == snapshot(1)
        active = check(binary, branch).split()[-1]
        check(binary, root / "stranger.toml", error="no active center")
        files[active].write_text(snapshot(2))
        check(binary, branch, error="no active center")
        assert target.read_text() == snapshot(1)
        for p in files.values():
            p.write_text(snapshot(2))
        wait(lambda: target.read_text() == snapshot(2))
        stop(watcher)
        old = active
        stop(servers.pop(active))
        wait(lambda: any("active " + n in (root / f"{n}.log").read_text() for n in servers))
        wait(lambda: successful(binary, branch))
        active = check(binary, branch).split()[-1]
        assert active in servers
        for content, error in [
            (snapshot(1), "rollback"),
            (snapshot(2, 8081), "conflict"),
            (snapshot(3).replace('id = "west"', 'id = "east"'), "invalid managed"),
            (snapshot(3) + "broken = [", "invalid managed"),
            (snapshot(3).replace("test west", "test east"), "no active center"),
        ]:
            for p in files.values():
                p.write_text(content)
            check(binary, branch, error=error)
            assert target.read_text() == snapshot(2)
        for p in files.values():
            p.write_text(snapshot(3))
        assert check(binary, branch) == f"installed 3 {active}"
        recovered = start(stack, binary, "serve", root / f"{old}.toml")
        time.sleep(8)  # More than a full lease since the old leader restarted.
        assert check(binary, branch) == f"current 3 {active}"
        assert recovered.poll() is None
        stop(recovered)
        other = next(n for n in servers if n != active)
        stop(servers[other])
        files[active].write_text(snapshot(4))
        check(binary, branch, error="no active center")
        assert target.read_text() == snapshot(3)
        target.write_text("[node]\n")
        check(binary, branch, error="wrong snapshot scope")
        assert target.read_text() == "[node]\n"
    print("PASS native cluster election, watch, authorization, fencing and takeover")


def successful(binary, branch):
    result = subprocess.run([binary, "cluster", "sync", "-c", branch], capture_output=True, timeout=8)
    assert result.returncode in (0, 1), result
    return result.returncode == 0


def vpn(binary, root):
    # Run only inside e2e_vpn_outbound.sh's disposable Linux namespaces.
    for n, kind, device in [(1, "wireguard", "wg0"), (2, "ipsec", "sec0")]:
        folder = root / kind
        folder.mkdir()
        branch, target = fixture(folder, 1)
        address = f"10.77.{n}.2"
        center = folder / "a.toml"
        for file in [center, branch]:
            file.write_text(file.read_text().replace("127.0.0.1", address))
        (folder / "a.snapshot").write_text(snapshot(1))
        direct = branch.read_text()
        via = f'\n[via]\ntype = "{kind}"\nbind_interface = "{device}"\n'
        branch.write_text(direct + via)
        with ExitStack() as stack:
            proc = subprocess.Popen(["ip", "netns", "exec", "peer", binary, "cluster", "serve", "-c", center])
            stack.callback(stop, proc)
            wait(lambda: successful(binary, branch))
            assert target.read_text() == snapshot(1)
            branch.write_text(direct + via.replace(device, "left"))
            check(binary, branch, error="no active center")
            assert target.read_text() == snapshot(1)
        print(f"PASS native cluster over {kind}, wrong interface refused")


def relay(args, root):
    branch, target = fixture(root, 1)
    direct = branch.read_text()
    with ExitStack() as stack:
        start(stack, args.edge, "serve", root / "a.toml")
        (root / "a.snapshot").write_text(snapshot(1))
        wait(lambda: successful(args.edge, branch))
        for kind in ("wireguard", "ipsec"):
            branch.write_text(direct + f'\n[via]\ntype = "{kind}"\nbind_interface = "missing0"\n')
            check(args.edge, branch, "check")
            check(args.edge, branch, error="no active center")
        for revision, profile in enumerate(PROFILES, 2):
            port, = ports(1)
            (root / "a.snapshot").write_text(snapshot(revision))
            with peer(args.wave, root, profile, port) as relay:
                branch.write_text(direct + "\n" + relay.via)
                check(args.edge, branch, "check", "TIDE disabled")
                check(args.tide, branch, error="no active center")
                with launch(args.wave, relay.server):
                    wait(lambda: successful(args.tide, branch))
                    assert target.read_text() == snapshot(revision)
                    assert check(args.tide, branch) == f"current {revision} a"
                    branch.write_text(direct + "\n" + relay.via.replace("localhost", "invalid.example"))
                    check(args.tide, branch, error="no active center")
            print(f"PASS native cluster via {profile}, verified peer and no fallback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--edge", type=Path, required=True)
    parser.add_argument("--wave", type=Path)
    parser.add_argument("--tide", type=Path)
    parser.add_argument("--vpn", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        try:
            if args.vpn:
                vpn(args.edge.resolve(), root)
            elif args.tide:
                relay(args, root)
            else:
                native(args.edge, root)
                for case in (replication, rollout, watch_receipt):
                    with tempfile.TemporaryDirectory() as other:
                        case(args.edge, Path(other))
                with tempfile.TemporaryDirectory() as other:
                    live(args.edge, Path(other))
        except Exception:
            for log in root.glob("*.log"):
                print(log.name, log.read_text()[-512:], file=sys.stderr)
            raise
