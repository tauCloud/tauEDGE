#!/usr/bin/env python3
"""Verify two EDGE sites and an authenticated origin using separate PORT server and client binaries."""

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
            yield proc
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


def programs(parser):
    parser.add_argument("binary", type=Path, help="default tauedge gateway")
    parser.add_argument("--server", type=Path, required=True, help="standalone tauport-server")
    parser.add_argument("--client", type=Path, required=True, help="standalone tauport-client")
    args = parser.parse_args()
    for role in ("binary", "server", "client"):
        setattr(args, role, getattr(args, role).resolve(strict=True))
    return args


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


def exercise(args, root):
    site, ports = configure(root)
    east, west = ports[19100], ports[19200]
    index = (root / "www/index.html").read_bytes()
    catalog = (site / "shared/catalog.txt").read_bytes()
    updated = secrets.token_bytes(8193)
    (site / "shared/new.txt").write_bytes(updated)
    large = secrets.token_bytes(262145)
    (site / "shared/large.bin").write_bytes(large)
    origin = site / "origin-client.toml"
    original = origin.read_text()
    with contextlib.ExitStack() as stack:
        for name in ("east", "west"):
            stack.enter_context(node(args.server, site / f"{name}-server.toml"))
        for name in ("east", "west", "origin"):
            stack.enter_context(node(args.binary, site / f"{name}.toml"))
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
            with node(args.client, origin):
                ready(good, path, catalog)
                for _ in range(8):
                    time.sleep(0.1)
                    unavailable(bad, path)

        origin.write_text(original)
        with node(args.client, origin):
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
        with node(args.client, origin):
            for port in (east, west):
                ready(port, "/shared/new.txt", updated)


def main():
    args = programs(argparse.ArgumentParser(description=__doc__))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            exercise(args, root)
        except Exception:
            for log in root.glob("distribution/*.log"):
                print(log.name, log.read_text(errors="replace")[-2000:])
            raise
    print("PASS separate EDGE and PORT processes, two sites, authenticated origin, offline cache and recovery")


if __name__ == "__main__":
    main()
