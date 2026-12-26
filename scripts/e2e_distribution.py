#!/usr/bin/env python3
"""Verify multi-site distribution and authenticated origin failover on loopback."""

import argparse
import contextlib
import http.client
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time


HOST = "127.0.0.1"
CATALOG = "/shared/catalog.txt"


def configure(root):
    examples = Path(__file__).resolve().parents[1] / "examples"
    site = root / "distribution"
    shutil.copytree(examples / "distribution", site)
    shutil.copytree(examples / "www", root / "www")
    (root / "tls").mkdir()
    for name in ("example.pem", "example.key", "example-ca.pem"):
        shutil.copyfile(examples / "tls" / name, root / "tls" / name)
    for edge in ("east", "west"):
        (site / f"{edge}.token").write_text(secrets.token_hex(32) + "\n")

    ports = {}
    with contextlib.ExitStack() as stack:
        def reserve(match):
            port = int(match[1])
            if port not in ports:
                sock = stack.enter_context(socket.socket())
                sock.bind((HOST, 0))
                ports[port] = sock.getsockname()[1]
            return f"{HOST}:{ports[port]}"

        for config in site.glob("*.toml"):
            data = re.sub(r"127\.0\.0\.1:(\d+)", reserve, config.read_text())
            # A shorter local TTL on west lets us test independent expiry within seconds.
            if config.name == "west.toml":
                data = data.replace("ttl_seconds = 20", "ttl_seconds = 4")
            config.write_text(data)
    return site, ports


@contextlib.contextmanager
def node(binary, config):
    with config.with_suffix(".log").open("ab") as log:
        proc = subprocess.Popen([binary, "run", "-c", config], stdout=log, stderr=subprocess.STDOUT)
        try:
            yield
            if proc.poll() is not None:
                raise RuntimeError(f"{config.name} exited early with {proc.returncode}")
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
        if proc.returncode:
            raise RuntimeError(f"{config.name} exited with {proc.returncode}")


def get(port, path, headers=None):
    with contextlib.closing(http.client.HTTPConnection(HOST, port, timeout=3)) as conn:
        conn.request("GET", path, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read(), response.getheader("Age")


def ready(port, path, expected):
    deadline = time.monotonic() + 15
    while True:
        try:
            result = get(port, path)
        except ConnectionRefusedError:
            result = None
        if result is not None and result[:2] == (200, expected):
            return
        if (result is not None and result[0] != 502) or time.monotonic() > deadline:
            raise RuntimeError(f"{port}{path} did not become ready, received {str(result)[:160]}")
        time.sleep(0.1)


def unavailable(port, path, headers=None):
    status, _, _ = get(port, path, headers)
    if status != 502:
        raise RuntimeError(f"{port}{path} served an unavailable origin with HTTP {status}")


def cached(port, expected):
    status, body, age = get(port, CATALOG)
    if status != 200 or body != expected or not age or not age.isdecimal() or int(age) >= 20:
        raise RuntimeError(f"{port} failed to serve a fresh cache hit, HTTP {status}, Age {age}")


def exercise(binary, root):
    site, ports = configure(root)
    east, west = ports[19100], ports[19200]
    index = (root / "www/index.html").read_bytes()
    catalog = (site / "shared/catalog.txt").read_bytes()
    updated = secrets.token_bytes(8193)
    (site / "shared/new.txt").write_bytes(updated)
    large = secrets.token_bytes(262145)
    (site / "shared/large.bin").write_bytes(large)
    origin = site / "origin.toml"
    original = origin.read_text()
    with node(binary, site / "east.toml"), node(binary, site / "west.toml"):
        for port in (east, west):
            ready(port, "/", index)
            unavailable(port, CATALOG)

        # One registration remains usable while the other presents invalid credentials.
        for good, bad, change in (
            (east, west, ('"west.token"', '"east.token"')),
            (west, east, ('"localhost"', '"wrong.invalid"')),
        ):
            path = f"/shared/auth-{bad}.txt"
            (site / path.lstrip("/")).write_bytes(catalog)
            origin.write_text(original.replace(*change, 1))
            with node(binary, origin):
                ready(good, path, catalog)
                for _ in range(8):
                    time.sleep(0.1)
                    unavailable(bad, path)

        origin.write_text(original)
        with node(binary, origin):
            for port in (east, west):
                ready(port, "/shared/large.bin", large)
                ready(port, CATALOG, catalog)
                cached(port, catalog)
        for port in (east, west):
            cached(port, catalog)
            # A cached public object must not satisfy a personalized request.
            unavailable(port, CATALOG, {"Cookie": "session=demo"})
            unavailable(port, CATALOG, {"Authorization": "Bearer example"})
            unavailable(port, CATALOG, {"Host": "another.invalid"})
            unavailable(port, CATALOG + "?variant=demo")
            unavailable(port, "/shared/large.bin")
            unavailable(port, "/shared/new.txt")
            cached(port, catalog)
            ready(port, "/", index)
        time.sleep(4.1)
        unavailable(west, CATALOG)
        cached(east, catalog)
        with node(binary, origin):
            for port in (east, west):
                ready(port, "/shared/new.txt", updated)


def wait_origin(port, expected):
    # Use an uncached URL while waiting for the edge to notice a disconnection or
    # new registration. A stale cache entry must never stand in for a live link.
    deadline = time.monotonic() + 15
    while True:
        status, body, _ = get(port, CATALOG + "?probe=1")
        if expected is None and status == 503:
            if get(port, CATALOG)[0] != 503:
                raise RuntimeError("served a cached object without a registered origin")
            return
        if expected is not None and (status, body) == (200, expected):
            if get(port, CATALOG)[:2] != (200, expected):
                raise RuntimeError("different origins shared one cache entry")
            cached(port, expected)
            return
        if status not in (200, 502, 503) or time.monotonic() >= deadline:
            raise RuntimeError(f"expected origin {expected!r}, received {status} {body[:80]!r}")
        time.sleep(0.1)


def failover(binary, root):
    site, ports = configure(root)
    port = ports[19100]
    edge = site / "edge.toml"
    route = 'tunnels = ["primary", "secondary"]'
    config = f'''[node]
id = "edge"
services = ["gateway", "tunnel"]
[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "{HOST}:{port}"
files = {{ root = "../www" }}
[[inbound.routes]]
path = "/shared"
{route}
cache = {{ max_bytes = 8388608, max_object_bytes = 262144, ttl_seconds = 20 }}
'''
    for label, name, service_port, handoff, endpoint in (
        ("primary", "east", 19000, 19101, 19102),
        ("secondary", "west", 19200, 19201, 19202),
    ):
        config += f'''[[tunnel]]
tag = "{label}"
role = "server"
endpoint = "{HOST}:{ports[endpoint]}"
local = "{HOST}:{ports[handoff]}"
token_file = "{name}.token"
certificate_path = "../tls/example.pem"
key_path = "../tls/example.key"
'''
        (site / label).mkdir()
        (site / label / "catalog.txt").write_bytes(label.encode())
        (site / f"{label}.toml").write_text(f'''[node]
id = "{label}"
services = ["gateway", "tunnel"]
[[inbound]]
tag = "catalog"
type = "reverse_proxy"
listen = "{HOST}:{ports[service_port]}"
routes = [{{ path = "/shared", files = {{ root = "{label}", cache_control = "public, max-age=30" }} }}]
[[tunnel]]
tag = "{label}"
role = "client"
endpoint = "{HOST}:{ports[endpoint]}"
local = "{HOST}:{ports[service_port]}"
token_file = "{name}.token"
server_name = "localhost"
ca_file = "../tls/example-ca.pem"
pool_size = 4
''')
    for invalid in ('tunnels = ["missing"]', 'tunnels = ["primary", "primary"]',
                    route + '\ntarget = "127.0.0.1:8080"'):
        edge.write_text(config.replace(route, invalid))
        check = subprocess.run([binary, "check", "-c", edge], capture_output=True, timeout=10)
        if check.returncode <= 0:
            raise RuntimeError(f"expected config rejection for {invalid}, got {check.returncode}")
    edge.write_text(config)
    with node(binary, edge):
        ready(port, "/", (root / "www/index.html").read_bytes())
        wait_origin(port, None)
        with node(binary, site / "secondary.toml"):
            wait_origin(port, b"secondary")
            for _ in range(2):
                with node(binary, site / "primary.toml"):
                    wait_origin(port, b"primary")
                wait_origin(port, b"secondary")
        wait_origin(port, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    for test in (exercise, failover):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            try:
                test(args.binary.resolve(), root)
            except Exception:
                for log in root.glob("distribution/*.log"):
                    print(log.name, log.read_text(errors="replace"))
                raise
    print("PASS two edge sites, authenticated origins, offline cache, failover and recovery")


if __name__ == "__main__":
    main()
