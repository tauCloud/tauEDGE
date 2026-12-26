#!/usr/bin/env python3
"""Exercise PORT directory leases and explicit EDGE route updates across three separate gateway/server pairs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import signal
import socket
import sys
import tempfile
import threading
import time

# python -I omits the directory of the script.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_distribution import HOST, CATALOG, get, node, programs
from e2e_management import Management, require, wait_for
sys.path.pop(0)

TLS = Path(__file__).resolve().parents[1] / "examples/tls"
EDGES = range(3)
LEASE = 6
PUBLIC = "/public/catalog.txt"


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
        self.send_header("Cache-Control", "public, max-age=120" if path.startswith("/public/") else "no-store")
        # Every lease probe must acquire a fresh work channel from PORT.
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def origin(stack, name):
    server = stack.enter_context(ThreadingHTTPServer((HOST, 0), Assets))
    server.files = {CATALOG: name, PUBLIC: name}
    server.entered = threading.Event()
    server.release = threading.Event()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(thread.join, 3)
    stack.callback(server.shutdown)
    return server


def expect(port, path, body=None, hit=None):
    status, data, age = get(port, path)
    if body is None and status == 502:
        return
    if body is None or status != 200 or data != body or (hit is not None and hit != (age is not None)):
        raise AssertionError(f"{port}{path}: expected {str(body)[:60]}, hit={hit}, got {status} {data[:60]!r}, Age={age}")


def settle(port, body=None):
    # Probe the live route without reading or populating a cached object.
    deadline = time.monotonic() + 12
    while True:
        try:
            status, data, _ = get(port, CATALOG + "?live=1")
            if (status == 502 if body is None else (status, data) == (200, body)):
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


def metrics(apis, i):
    values = {}
    data = apis[i].request("GET", "/api/v1/metrics")
    require(apis[i].key not in data, "management token appeared in metrics")
    for line in data.decode().splitlines():
        key, _, value = line.rpartition(" ")
        if key.endswith('{site="site"}'):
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


def edges(args, root, stack):
    ports, endpoints, apis, handoffs = [], [], [], []
    with contextlib.ExitStack() as held:
        def reserve():
            sock = held.enter_context(socket.socket())
            sock.bind((HOST, 0))
            return sock.getsockname()[1]

        for i in EDGES:
            ports.append(reserve())
            endpoints.append(reserve())
            handoffs.append({name: f"{HOST}:{reserve()}" for name in "ab"})
            apis.append(Management(reserve(), secrets.token_hex(32).encode()))
            (root / f"admin-{i}.token").write_bytes(apis[i].key)
            config = f'''[node]
id = "edge-{i}"
services = ["gateway"]
[management]
listen = "{HOST}:{apis[i].port}"
token_file = "admin-{i}.token"
[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "{HOST}:{ports[i]}"
[[inbound.routes]]
path = "/shared"
target = "{handoffs[i]['a']}"
[[inbound.routes]]
path = "/public"
target = "{handoffs[i]['a']}"
cache = {{ max_bytes = 65536, max_object_bytes = 49152, ttl_seconds = 120 }}
'''
            (root / f"edge-{i}.toml").write_text(config)
            config = f'[node]\nid = "edge-{i}"\n'
            for name in "ab":
                (root / f"{name}-{i}.token").write_text(secrets.token_hex(32))
                grant = f'peer="origin-{name}", account="team", site="assets", lease_seconds={LEASE}'
                config += f'''[[tunnel]]
tag = "{name}-{i}"
role = "server"
endpoint = "{HOST}:{endpoints[i]}"
local = "{handoffs[i][name]}"
token_file = "{name}-{i}.token"
certificate_path = "{TLS / 'example.pem'}"
key_path = "{TLS / 'example.key'}"
directory = {{ {grant} }}
'''
            (root / f"server-{i}.toml").write_text(config)
    for i in EDGES:
        stack.enter_context(node(args.server, root / f"server-{i}.toml"))
        stack.enter_context(node(args.binary, root / f"edge-{i}.toml"))
        settle(ports[i])
    return ports, endpoints, apis, handoffs


def exercise(root, args, stack):
    a, b = origin(stack, b"a-v1"), origin(stack, b"b")
    ports, endpoints, apis, handoffs = edges(args, root, stack)
    policies = [(root / f"edge-{i}.toml").read_text() for i in EDGES]

    def route(i, name):
        # The gateway has no access to PORT's in-memory load and version counters.
        # Change its configured loopback target through the normal management API.
        policy = root / f"edge-{i}.toml"
        api = apis[i]
        generation = api.status()["generation"]
        text = policies[i].replace(handoffs[i]["a"], handoffs[i][name])
        policy.write_text(text)
        api.request("POST", "/api/v1/config/reload", 202)
        wait_for(lambda: api.status()["generation"] > generation, "gateway route change")

    @contextlib.contextmanager
    def publish(name, revision, site=1, version=1, active=EDGES, withdrawn=False, invalid=False):
        server = a if name == "a" else b
        config = root / f"{name}.toml"
        text = f'[node]\nid = "origin-{name}"\n'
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
            snapshot = f'revision={revision}, site_version={site}, withdrawn={str(withdrawn).lower()}'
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
        with node(args.client, config) as proc:
            yield proc

    with publish("a", 50, invalid=True):
        wait_closed(ports)

    with publish("a", 1) as publisher:
        for port in ports:
            settle(port, b"a-v1")
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(expect, port, PUBLIC, b"a-v1") for port in ports for _ in range(2)]
            for future in futures:
                future.result()
            for port in ports:
                expect(port, PUBLIC, b"a-v1", True)
                expect(port, CATALOG, b"a-v1", False)
            slow = pool.submit(expect, ports[1], "/shared/slow", b"asset")
            try:
                require(a.entered.wait(2), "slow request did not reach the origin")
                require(metrics(apis, 1)["tauedge_site_pending"] == 1, "slow request missing from site")
                expect(ports[0], PUBLIC, b"a-v1", True)
            finally:
                a.release.set()
            slow.result()
        with partition(publisher):
            for port in ports:
                expect(port, CATALOG)
        for port in ports:
            settle(port, b"a-v1")
    print("PASS scoped PORT advertisements, concurrent cache fills, slow origin and lease expiry")

    for port in ports:
        settle(port)
    a.files[CATALOG] = b"a-v2"
    # Only the first two servers have seen revision 2. The third receives it on reconnect.
    with publish("a", 2, version=2, active=[0, 1]):
        for port in ports[:2]:
            settle(port, b"a-v2")
        expect(ports[2], CATALOG)
    with publish("a", 2, version=2):
        for port in ports:
            settle(port, b"a-v2")
    with publish("a", 3, version=1):
        wait_closed(ports)  # a later revision cannot regress the object version
    with publish("a", 3, site=2, version=2):
        for port in ports:
            settle(port, b"a-v2")
        for path in ("/public/first", "/public/second"):
            a.files[path] = secrets.token_bytes(40000)
            expect(ports[0], path, a.files[path], False)
            expect(ports[0], path, a.files[path], True)
        expect(ports[0], "/public/first", a.files["/public/first"], False)
        check_metrics(apis)

    with publish("a", 4, site=2, version=2, withdrawn=True):
        wait_closed(ports)
    for revision in (3, 4):
        with publish("a", revision, site=2, version=2):
            wait_closed(ports)
    print("PASS replay, object version rollback, site update, withdrawal, conflicting revisions and cache budget")

    with publish("a", 5, site=2, version=2):
        for port in ports:
            settle(port, b"a-v2")
        with publish("b", 1):
            # Reject an invalid target before moving the two other gateways to a different origin.
            policy = root / "edge-2.toml"
            generation = apis[2].status()["generation"]
            policy.write_text(policies[2].replace(handoffs[2]["a"], "invalid"))
            apis[2].request("POST", "/api/v1/config/reload", 422)
            require(apis[2].status()["generation"] == generation, "invalid route accepted")
            settle(ports[2], b"a-v2")
            for i in (1, 2):
                expect(ports[i], PUBLIC, b"a-v1", True)
                route(i, "b")
                settle(ports[i], b"b")
                expect(ports[i], PUBLIC, b"b", False)
                expect(ports[i], PUBLIC, b"b", True)
                settle(ports[0], b"a-v2")
            status, data, _ = get(ports[1], "/shared/error")
            require(status == 503 and data == b"asset", "upstream error was hidden or replayed")
            route(2, "a")
            settle(ports[2], b"a-v2")
            settle(ports[1], b"b")
        # The dead handoff rejects new uncached requests until the operator redirects it.
        settle(ports[1])
        route(1, "a")
        for port in ports:
            settle(port, b"a-v2")
            expect(port, PUBLIC, b"a-v1")
    print("PASS three gateways, two origins, explicit route switches, cache isolation and rollback")


def main():
    args = programs(argparse.ArgumentParser(description=__doc__))
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        try:
            exercise(root, args, stack)
        except Exception:
            for log in sorted(root.glob("*.log")):
                print(log.name, log.read_text(errors="replace")[-2000:])
            raise


if __name__ == "__main__":
    main()
