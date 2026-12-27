#!/usr/bin/env python3
"""Exercise signed PORT snapshots in the independent gateway, server and publisher processes."""
import argparse
import contextlib
import json
from pathlib import Path
import secrets
import signal
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_directory import PUBLIC, TLS, expect, origin
from e2e_distribution import HOST, get, node, programs
from e2e_management import Management, require, wait_for
sys.path.pop(0)


@contextlib.contextmanager
def paused(process):
    process.send_signal(signal.SIGSTOP)
    try:
        yield
    finally:
        process.send_signal(signal.SIGCONT)


def exercise(root, args, stack):
    origins = {name: origin(stack, name.encode()) for name in "ab"}
    with contextlib.ExitStack() as reserved:
        def reserve():
            sock = reserved.enter_context(socket.socket())
            sock.bind((HOST, 0))
            return sock.getsockname()[1]

        port, endpoint = reserve(), reserve()
        api = Management(reserve(), secrets.token_hex(32).encode())
        handoff = {name: f"{HOST}:{reserve()}" for name in "ab"}

    (root / "admin.key").write_bytes(api.key)
    config = root / "gateway.toml"
    server = root / "server.toml"
    policy = f'''[node]
id = "gateway"
region = "east"
services = ["gateway"]
[management]
listen = "{HOST}:{api.port}"
token_file = "admin.key"
[[inbound]]
tag = "web"
type = "reverse_proxy"
listen = "{HOST}:{port}"
[[inbound.routes]]
path = "/"
cache = {{ max_bytes = 65536, max_object_bytes = 49152, ttl_seconds = 120 }}
'''
    service = '[node]\nid = "receiver"\n'
    for name, region in (("b", "west"), ("a", "east")):
        for suffix in ("token", "key"):
            (root / f"{name}.{suffix}").write_text(secrets.token_hex(32) + "\n")
        policy += f'''[[inbound.routes.origins]]
node = "receiver"
peer = "publisher-{name}"
site = "assets"
account = "team"
tag = "{name}"
target = "{handoff[name]}"
file = "{name}.snapshot"
key_file = "{name}.key"
'''
        service += f'''[[tunnel]]
tag = "{name}"
role = "server"
endpoint = "{HOST}:{endpoint}"
local = "{handoff[name]}"
token_file = "{name}.token"
certificate_path = "{TLS / 'example.pem'}"
key_path = "{TLS / 'example.key'}"
export_file = "{name}.snapshot"
export_key_file = "{name}.key"
directory = {{ peer="publisher-{name}", account="team", site="assets", region="{region}", lease_seconds=6 }}
'''
    server.write_text(service)
    config.write_text(policy)
    stack.enter_context(node(args.binary, config))

    def settle(body=None, path="/public/check"):
        def ready():
            try:
                code, data, _ = get(port, path)
            except ConnectionRefusedError:
                return False
            return code == 503 if body is None else (code, data) == (200, body)
        wait_for(ready, f"directory convergence for {path} to {body!r}")

    def reload(text, valid=True):
        before = api.status()["generation"]
        config.write_text(text)
        api.request("POST", "/api/v1/config/reload", 202 if valid else 422)
        if valid:
            wait_for(lambda: api.status()["generation"] > before, "reload directory")
        else:
            require(before == api.status()["generation"], "invalid grant was published")

    def publish(name, revision, version=1, site=1, load=0, withdrawn=False):
        client = root / f"{name}.toml"
        client.write_text(f'''[node]
id = "publisher-{name}"
[[tunnel]]
tag = "{name}"
role = "client"
endpoint = "{HOST}:{endpoint}"
local = "{HOST}:{origins[name].server_port}"
server_name = "localhost"
ca_file = "{TLS / 'example-ca.pem'}"
token_file = "{name}.token"
pool_size = 8
[tunnel.directory]
peer = "receiver"
account = "team"
site = "assets"
lease_seconds = 6
revision = {revision}
site_version = {site}
load_percent = {load}
withdrawn = {str(withdrawn).lower()}
objects = [{{path="{PUBLIC}", version={version}}}]
''')
        return node(args.client, client)

    settle()
    receiver = stack.enter_context(node(args.server, server))
    with publish("b", 1):
        settle(b"b", PUBLIC)
        with publish("a", 1):
            settle(b"a", PUBLIC)
            expect(port, PUBLIC, b"a", True)
            snapshot = root / "a.snapshot"
            older = snapshot.read_bytes()
            wait_for(lambda: snapshot.read_bytes() != older, "fresh heartbeat")
            with paused(receiver):
                current = snapshot.read_bytes()
                require(json.loads(current.split(b"\n", 1)[1])["available"], "expected a live origin")
                settle(b"a", PUBLIC)
                time.sleep(.04)
                expect(port, PUBLIC, b"a", True)
                try:
                    for invalid in (b"partial", current.replace(b"assets", b"forged"), older):
                        snapshot.write_bytes(invalid)
                        time.sleep(.04)
                        expect(port, PUBLIC, b"b")
                finally:
                    snapshot.write_bytes(current)
                settle(b"a", PUBLIC)
                # A wedged exporter leaves its file intact. Neither warm cache may outlive its heartbeat.
                time.sleep(2.65)
                require(get(port, PUBLIC)[0] == 503, "served a stale signed snapshot")
            settle(b"a", PUBLIC)
            for old, new in ((handoff["a"], "192.0.2.1:8080"), ('account = "team"', 'account = "other"'),
                             ('tag = "b"', 'tag = "a"'), ('key_file = "b.key"', 'key_file = "missing"')):
                reload(policy.replace(old, new, 1), valid=False)
            expect(port, PUBLIC, b"a", True)
            # A perfectly valid snapshot cannot override even one field of the receiver's policy.
            for old, new in (("publisher-a", "other-a"), ("receiver", "unknown"),
                             ('"assets"', '"other"'), (handoff["a"], f"{HOST}:{endpoint}"), ("a.key", "b.key")):
                reload(policy.replace(old, new))
                settle(None if old in ("receiver", '"assets"') else b"b", PUBLIC)
            reload(policy)
            settle(b"a", PUBLIC)
            for _ in range(3):
                require(get(port, "/shared/error")[:2] == (503, b"asset"), "retried a failed exchange")
            expect(port, PUBLIC, b"b")
            settle(b"a", PUBLIC)
        settle(b"b", PUBLIC)
        with publish("a", 2, load=100):
            def overloaded():
                frame = json.loads(snapshot.read_bytes().split(b"\n", 1)[1])
                health = frame["origin"]
                return frame["available"] and health["revision"] == 2 and health["load_percent"] == 100

            wait_for(overloaded, "overloaded publisher registration")
            time.sleep(.04)
            expect(port, PUBLIC, b"b")
        print("PASS grant binding, regional selection, rollback, signature, bounded expiry and health failover")
    settle(None, PUBLIC)
    with publish("a", 3) as client:
        settle(b"a", PUBLIC)
        other = "/public/unchanged"
        settle(b"asset", other)
        origins["a"].files.update({PUBLIC: b"updated", other: b"new-site"})
        # Refresh the existing publication, leaving the work channels and the listener up.
        path = root / "a.toml"
        path.write_text(path.read_text().replace("revision = 3", "revision = 4").replace("version=1", "version=2"))
        client.send_signal(signal.SIGHUP)
        settle(b"updated", PUBLIC)
        expect(port, other, b"asset", True)
        path.write_text(path.read_text().replace("revision = 4", "revision = 5").replace("site_version = 1", "site_version = 2"))
        client.send_signal(signal.SIGHUP)
        settle(b"new-site", other)
        path.write_text(path.read_text().replace("revision = 5", "revision = 6").replace("withdrawn = false", "withdrawn = true"))
        client.send_signal(signal.SIGHUP)
        settle(None, PUBLIC)
    print("PASS independent object and site version invalidation and explicit withdrawal")


def main():
    args = programs(argparse.ArgumentParser(description=__doc__))
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        try:
            exercise(root, args, stack)
        except Exception:
            for log in sorted(root.glob("*.log")):
                print(log.name, log.read_text(errors="replace")[-1800:])
            raise


if __name__ == "__main__":
    main()
