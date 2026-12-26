#!/usr/bin/env python3
"""Exercise leased registrations, routing and versioned caches on three independent edge processes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

# python -I omits the directory of the script.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_distribution import HOST, CATALOG, get, node
from e2e_management import Management, require, wait_for
sys.path.pop(0)

TLS = Path(__file__).resolve().parents[1] / "examples/tls"
EDGES = range(3)
LEASE = 6
OTHER = "/shared/other.txt"


class Assets(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        path = self.path.partition("?")[0]
        body = self.server.files.get(path, b"asset")
        if path == "/shared/slow":
            self.server.entered.set()
            if not self.server.release.wait(5):
                self.send_error(504)
                return
        self.send_response(503 if path == "/shared/error" else 200)
        self.send_header("Cache-Control", "public, max-age=120")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def origin(stack, name):
    server = stack.enter_context(ThreadingHTTPServer((HOST, 0), Assets))
    server.files = {CATALOG: name, OTHER: b"other-v1"}
    server.entered = threading.Event()
    server.release = threading.Event()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(thread.join, 3)
    stack.callback(server.shutdown)
    return server


def expect(port, path, body=None, hit=None):
    status, data, age = get(port, path)
    if body is None and status == 503:
        return
    if body is None or status != 200 or data != body or (hit is not None and hit != (age is not None)):
        raise AssertionError(f"{port}{path}: expected {str(body)[:60]}, hit={hit}, got {status} {data[:60]!r}, Age={age}")


def settle(port, body=None):
    # Probe the live route without reading or populating a cached object.
    deadline = time.monotonic() + 12
    while True:
        try:
            status, data, _ = get(port, CATALOG + "?live=1")
            if (status == 503 if body is None else (status, data) == (200, body)):
                return
        except ConnectionRefusedError:
            status, data = 0, b""
        if time.monotonic() > deadline:
            raise AssertionError(f"{port} did not converge to {body!r}: received {status} {data[:60]!r}")
        time.sleep(.1)


def wait_closed(ports):
    # An unauthorized announcement must remain unusable even after the first retry.
    for _ in range(12):
        for port in ports:
            expect(port, CATALOG)
        time.sleep(.1)


@contextlib.contextmanager
def partition(publisher):
    # TCP remains established, but the publisher cannot renew its lease.
    publisher.send_signal(signal.SIGSTOP)
    try:
        time.sleep(LEASE + 1)
        yield
    finally:
        publisher.send_signal(signal.SIGCONT)


def metrics(apis, i, name="a"):
    values = {}
    data = apis[i].request("GET", "/api/v1/metrics")
    require(apis[i].key not in data, "management token appeared in metrics")
    for line in data.decode().splitlines():
        key, _, value = line.rpartition(" ")
        if key.endswith(('{site="site"}', f'{{tunnel="{name}-{i}"}}')):
            values[key.partition("{")[0]] = float(value)
    return values


def check_metrics(apis):
    values = metrics(apis, 0)
    hits = values["tauedge_site_cache_hits_total"]
    misses = values["tauedge_site_cache_misses_total"]
    require(hits > 0 and misses > 0, "site cache counters did not advance")
    require(abs(values["tauedge_site_cache_hit_ratio"] - hits / (hits + misses)) < .001, "wrong site hit ratio")
    require(0 < values["tauedge_site_cache_bytes"] <= 65536, "cache memory outside site budget")
    require(values["tauedge_site_cache_entries"] >= 1, "cache occupancy not reported")
    require(values["tauedge_site_upstream_requests_total"] > 0, "missing origin requests")
    require(values["tauedge_site_upstream_seconds_total"] > 0, "missing origin duration")
    for counter in ("upstream_errors_total", "stale_fills_total", "fill_skips_total"):
        require(values["tauedge_site_" + counter] >= 0, "invalid " + counter)
    require(values["tauedge_origin_live"] == 1, "live registration missing")
    require(values["tauedge_origin_revision"] == 3, "wrong snapshot revision")
    require(values["tauedge_origin_site_version"] == 2, "wrong site version")
    require(values["tauedge_origin_latency_seconds"] >= 0, "invalid origin latency")


def edges(binary, root, stack):
    ports, endpoints, apis = [], [], []
    with contextlib.ExitStack() as held:
        def reserve():
            sock = held.enter_context(socket.socket())
            sock.bind((HOST, 0))
            return sock.getsockname()[1]

        for i in EDGES:
            ports.append(reserve())
            endpoints.append(reserve())
            apis.append(Management(reserve(), secrets.token_hex(32).encode()))
            (root / f"admin-{i}.token").write_bytes(apis[i].key)
            config = f'''[node]
id = "edge-{i}"
services = ["gateway", "tunnel"]
[management]
listen = "{HOST}:{apis[i].port}"
token_file = "admin-{i}.token"
[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "{HOST}:{ports[i]}"
[[inbound.routes]]
path = "/shared"
tunnels = ["a-{i}", "b-{i}"]
cache = {{ max_bytes = 65536, max_object_bytes = 49152, ttl_seconds = 120 }}
'''
            # Edge 0 prefers A, edge 1 prefers B, edge 2 compares their announced load.
            for name, priority in zip("ab", [(10, 20), (20, 10), (10, 10)][i]):
                (root / f"{name}-{i}.token").write_text(secrets.token_hex(32))
                grant = f'peer="origin-{name}", account="team", site="assets", lease_seconds={LEASE}'
                config += f'''[[tunnel]]
tag = "{name}-{i}"
role = "server"
endpoint = "{HOST}:{endpoints[i]}"
local = "{HOST}:{reserve()}"
token_file = "{name}-{i}.token"
certificate_path = "{TLS / 'example.pem'}"
key_path = "{TLS / 'example.key'}"
directory = {{ {grant}, region="region-{name}", priority={priority}, max_inflight={1 if i == 1 else 16} }}
'''
            (root / f"edge-{i}.toml").write_text(config)
    for i in EDGES:
        stack.enter_context(node(binary, root / f"edge-{i}.toml"))
        settle(ports[i])
    return ports, endpoints, apis


def exercise(root, binary, stack):
    a, b = origin(stack, b"a-v1"), origin(stack, b"b")
    ports, endpoints, apis = edges(binary, root, stack)

    @contextlib.contextmanager
    def publish(name, revision, site=1, version=1, active=EDGES, withdrawn=False, invalid=False, load=0):
        server = a if name == "a" else b
        config = root / f"{name}.toml"
        text = f'[node]\nid = "origin-{name}"\nservices = ["tunnel"]\n'
        for i in active:
            peer, account, service = f"edge-{i}", "team", "assets"
            if invalid:
                # Use the real token and tag but try to claim a different identity, account or site.
                if i == 0:
                    peer = "wrong-node"
                elif i == 1:
                    account = "other"
                else:
                    service = "another-site"
            grant = f'peer="{peer}", account="{account}", site="{service}", lease_seconds={LEASE}'
            snapshot = f'revision={revision}, site_version={site}, withdrawn={str(withdrawn).lower()}, load_percent={load}'
            text += f'''[[tunnel]]
tag = "{name}-{i}"
role = "client"
endpoint = "{HOST}:{endpoints[i]}"
local = "{HOST}:{server.server_port}"
server_name = "localhost"
ca_file = "{TLS / 'example-ca.pem'}"
token_file = "{name}-{i}.token"
pool_size = 8
directory = {{ {grant}, {snapshot}, objects=[{{path="{CATALOG}", version={version}}}] }}
'''
        config.write_text(text)
        with config.with_suffix(".log").open("ab") as log:
            proc = subprocess.Popen([binary, "run", "-c", config], stdout=log, stderr=subprocess.STDOUT)
            try:
                yield proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
                if proc.returncode:
                    raise RuntimeError(f"{name} exited with {proc.returncode}")

    with publish("a", 50, invalid=True):
        wait_closed(ports)

    with publish("a", 1) as publisher:
        for port in ports:
            settle(port, b"a-v1")
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(expect, port, CATALOG, b"a-v1")
                       for i, port in enumerate(ports) for _ in range(1 if i == 1 else 2)]
            for future in futures:
                future.result()
            for port in ports:
                expect(port, CATALOG, b"a-v1", True)
                expect(port, OTHER, b"other-v1")
                expect(port, OTHER, b"other-v1", True)

            # Keep a real origin request in flight while a second one would exceed the grant.
            slow = pool.submit(expect, ports[1], "/shared/slow", b"asset")
            try:
                if not a.entered.wait(2):
                    raise AssertionError("slow request did not reach the origin")
                values = metrics(apis, 1)
                require(values["tauedge_site_pending"] == 1, "slow request missing from site")
                require(values["tauedge_origin_pending"] == 1, "slow request missing from origin")
                expect(ports[1], "/shared/other-miss")
                expect(ports[0], CATALOG, b"a-v1", True)
            finally:
                a.release.set()
            slow.result()

        with partition(publisher):
            for port in ports:
                expect(port, CATALOG)
            require(metrics(apis, 0)["tauedge_origin_live"] == 0, "expired lease still live")
        for port in ports:
            settle(port, b"a-v1")
    print("PASS scoped advertisements, concurrent cold starts, slow origin, load limit and lease expiry")

    for port in ports:
        settle(port)
    a.files.update({CATALOG: b"a-v2", OTHER: b"other-v2"})
    # Edge 2 misses the invalidation. Reconnect with the complete snapshot, including unchanged versions.
    with publish("a", 2, version=2, active=[0, 1]):
        for port in ports[:2]:
            settle(port, b"a-v2")
            expect(port, CATALOG, b"a-v2", False)
            expect(port, OTHER, b"other-v1", True)
        expect(ports[2], CATALOG)
    with publish("a", 2, version=2):
        for i, port in enumerate(ports):
            settle(port, b"a-v2")
            expect(port, CATALOG, b"a-v2", i < 2)
            expect(port, OTHER, b"other-v1", True)

    with publish("a", 3, site=2, version=2):
        for port in ports:
            settle(port, b"a-v2")
            expect(port, OTHER, b"other-v2", False)
            expect(port, OTHER, b"other-v2", True)
        # Each fits the object limit, but two cannot coexist in a single route budget.
        for path in ("/shared/first", "/shared/second"):
            a.files[path] = secrets.token_bytes(40000)
            expect(ports[0], path, a.files[path], False)
            expect(ports[0], path, a.files[path], True)
        expect(ports[0], "/shared/first", a.files["/shared/first"], False)
        check_metrics(apis)

    with publish("a", 4, site=2, version=2, withdrawn=True):
        for i, port in enumerate(ports):
            wait_for(lambda: metrics(apis, i)["tauedge_origin_revision"] == 4, "withdrawal at edge " + str(i))
            settle(port)
        wait_closed(ports)
    with publish("a", 3, site=2, version=2):
        wait_closed(ports)
    with publish("a", 4, site=2, version=2):
        wait_closed(ports)
    print("PASS duplicate and offline invalidation, cache budget, withdrawal, old and conflicting revisions")

    with publish("a", 5, site=2, version=2, load=90):
        for port in ports:
            settle(port, b"a-v2")
        with publish("b", 1) as publisher:
            for i in EDGES:
                wait_for(lambda: metrics(apis, i, "b")["tauedge_origin_live"] == 1, "second origin on edge " + str(i))
            for port, expected in zip(ports, (b"a-v2", b"b", b"b")):
                settle(port, expected)
                expect(port, CATALOG, expected)
            # Reject a mixed-account pool without touching the existing live registrations.
            policy = root / "edge-2.toml"
            original = policy.read_text()
            api = apis[2]
            generation = api.status()["generation"]
            policy.write_text(original.replace('account="team"', 'account="other"', 1))
            api.request("POST", "/api/v1/config/reload", 422)
            require(api.status()["generation"] == generation, "mixed grant accepted")
            settle(ports[2], b"b")

            # Stage a regional preference on just one edge, then roll it back.
            for text, expected in [(original.replace("[node]", '[node]\nregion="region-a"'), b"a-v2"),
                                   (original, b"b")]:
                generation = api.status()["generation"]
                policy.write_text(text)
                api.request("POST", "/api/v1/config/reload", 202)
                wait_for(lambda: api.status()["generation"] > generation, "regional policy reload")
                settle(ports[2], expected)
                settle(ports[1], b"b")

            # Repeated failures suspend only this origin. Unhealthy requests must not be replayed.
            for _ in range(3):
                status, data, _ = get(ports[1], "/shared/error")
                require(status == 503 and data == b"asset", "unexpected upstream failure response")
            require(metrics(apis, 1, "b")["tauedge_origin_cooldown"] == 1, "missing origin cooldown")
            expect(ports[1], CATALOG, b"a-v2")
            settle(ports[1], b"b")
            with partition(publisher):
                for port in ports:
                    expect(port, CATALOG, b"a-v2")
            for port in ports[1:]:
                settle(port, b"b")
        for port in ports:
            settle(port, b"a-v2")
            expect(port, CATALOG, b"a-v2")
        require(metrics(apis, 1)["tauedge_site_switches_total"] > 0, "failover not counted")
    print("PASS two origins on three independent edge nodes, regional rollout, rollback, load, health and recovery")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        try:
            exercise(root, args.binary.resolve(), stack)
        except Exception:
            for log in sorted(root.glob("*.log")):
                print(log.name, log.read_text(errors="replace")[-2000:])
            raise


if __name__ == "__main__":
    main()
