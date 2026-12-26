#!/usr/bin/env python3
"""Loopback backend, billing period and authenticated SOCKS tests. Pass the standalone tauwave binary."""

import argparse
import base64
import hashlib
import hmac
import json
import re
import secrets
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


HOST = "127.0.0.1"
KEY = secrets.token_hex(24).encode()
NEW_KEY = secrets.token_hex(24).encode()
PASSWORD = secrets.token_urlsafe(24)
PAYLOAD = b"loopback through tauWAVE"
PERIOD = 202612
POLICY = {
    "revision": 7,
    "users": {"local": [
        {"username": name, "password": PASSWORD, "account_id": account, "device_id": device}
        for name, account, device in [
            ("alice", "team", "phone"), ("guest", "team", "tablet"), ("blocked", "disabled", "phone")
        ]
    ]},
    "limits": [{"id": "team", "quota_bytes": 1048576}, {"id": "disabled", "blocked": True}],
    "routes": {"final": "deny", "rules": [{"device_id": ["phone"], "outbound": "direct"}]},
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class ControlPlane(HTTPServer):
    def __init__(self):
        super().__init__((HOST, 0), Backend)
        self.lock = threading.Lock()
        self.key = KEY
        self.prefix = "/api/v1"
        self.failure = None
        self.seen = set()
        self.registered = self.healthy = self.revalidated = self.retried = False
        self.committed = {}
        self.sessions = self.upload = self.download = 0
        self.lost_seq = None
        self.killed = threading.Event()
        self.replayed = False

    def traffic(self, data, body):
        # One node. Commit a sequence only once, including when the first receipt is wrong or lost.
        seq = data["seq"]
        if seq in self.committed:
            require(self.committed[seq] == body, "traffic changed before acknowledgement")
            if seq == 1:
                self.retried = True
            if seq == self.lost_seq:
                require(self.killed.is_set(), "expected a retry from the restarted node")
                self.replayed = True
            return 200, {"seq": seq}
        require(seq == len(self.committed) + 1, "traffic sequence gap")
        require(not self.lost_seq or self.replayed, "skipped unacknowledged traffic after restart")
        self.committed[seq] = body
        for record in data["records"]:
            require("period" not in record, "legacy traffic unexpectedly tagged with a billing period")
            if record["user"] == "alice":
                identity = record["account_id"], record["device_id"], record["inbound_tag"]
                require(identity == ("team", "phone", "local"), "incorrect traffic identity")
                self.sessions += record["sessions"]
                self.upload += record["uplink_bytes"]
                self.download += record["downlink_bytes"]
        if seq == 1:
            return 200, {"seq": 2}  # The first receipt deliberately names the wrong sequence.
        # A transfer can span several reports. Lose the receipt only after the second echo is fully booked.
        if not self.lost_seq and self.charged(2):
            self.lost_seq = seq
            return None, None
        return 200, {"seq": seq}

    def charged(self, count):
        return self.sessions == count and self.upload == self.download == count * len(PAYLOAD)

    def synchronized(self):
        return self.registered and self.healthy and self.revalidated


class Backend(BaseHTTPRequestHandler):
    timeout = 3
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def exchange(self, body):
        stamp = self.headers["X-Tau-Timestamp"]
        nonce = self.headers["X-Tau-Nonce"]
        require(abs(time.time() - int(stamp)) < 30, "stale request")
        require(re.fullmatch("[a-f0-9]{32}", nonce) and nonce not in self.server.seen, "invalid or reused nonce")
        message = "\n".join([self.command, self.path, stamp, nonce, hashlib.sha256(body).hexdigest()])
        signature = hmac.new(self.server.key, message.encode(), "sha256").hexdigest()
        require(hmac.compare_digest(signature, self.headers["X-Tau-Signature"]), "bad request signature")
        self.server.seen.add(nonce)
        request = body + bytes(self.headers)
        require(all(value not in request for value in (PASSWORD.encode(), KEY, NEW_KEY)), "leaked credential")
        require(self.path.startswith(self.server.prefix + "/"), "unexpected backend destination")
        path = self.path[len(self.server.prefix):]
        if self.command == "GET":
            require(path == "/edge/test/config" and not body, "unexpected GET")
            if "If-None-Match" in self.headers:
                require(self.headers["If-None-Match"] == '"7"', "incorrect revision tag")
                self.server.revalidated = True
                return 304, None
            require(not self.server.lost_seq, "migrated node could not use the encrypted policy cache")
            return 200, POLICY
        data = json.loads(body)
        if path == "/edge/register":
            require(data["node"] == "test" and data["services"] == ["proxy"], "incorrect registration")
            self.server.registered = True
            return 204, None
        if path == "/edge/test/status":
            require(data["revision"] == 7 and data["sync_ok"], "policy did not apply")
            self.server.healthy = True
            return 204, None
        require(path == "/edge/test/traffic", "unexpected POST")
        return self.server.traffic(data, body)

    def do_POST(self):
        try:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            with self.server.lock:
                code, reply = self.exchange(body)
            if code is None:
                # Keep the response outstanding until the test kills the client. This prevents a retry
                # from the original process racing the restart even on a slow runner.
                self.close_connection = True
                require(self.server.killed.wait(5), "timed out waiting for the simulated crash")
                return
        except Exception as error:
            with self.server.lock:
                self.server.failure = error
            code, reply = 400, None
        self.send_response(code)
        self.send_header("Connection", "close")
        if self.command == "GET":
            self.send_header("ETag", '"7"')
        body = json.dumps(reply).encode() if reply is not None else b""
        if body:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        while True:
            data = self.request.recv(4096)
            if not data:
                break
            self.request.sendall(data)


@contextmanager
def serving(server):
    with server:
        worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def socks(proxy, target, name, password=PASSWORD):
    with socket.create_connection((HOST, proxy), timeout=3) as client, client.makefile("rb") as stream:
        client.sendall(b"\x05\x01\x02")
        require(stream.read(2) == b"\x05\x02", "SOCKS did not negotiate password authentication")
        client.sendall(b"\x01" + bytes([len(name)]) + name.encode() + bytes([len(password)]) + password.encode())
        auth = stream.read(2)
        if password != PASSWORD:
            require(len(auth) == 2 and auth[0] == 1 and auth[1] != 0, "wrong password was not rejected")
            return
        require(auth == b"\x01\x00", "managed credentials failed")
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + target.to_bytes(2, "big"))
        # SOCKS acknowledges CONNECT before routing. A blocked stream must then close without an echo.
        reply = stream.read(10)
        require(len(reply) == 10 and reply[:4] == b"\x05\x00\x00\x01", "invalid SOCKS reply")
        try:
            client.sendall(PAYLOAD)
            echoed = stream.read(len(PAYLOAD))
        except (ConnectionResetError, BrokenPipeError):
            echoed = b""
        require(echoed == (PAYLOAD if name == "alice" else b""), f"unexpected routing for {name}")


def exercise(binary, root, target, backend=None, recovering=False):
    phase = "online" if backend else "offline"
    log = root / ("recover.log" if recovering else phase + ".log")
    state = root / "usage.json"
    lock = backend.lock if backend else nullcontext()

    def ledger():
        return json.loads(state.read_bytes())["data"]

    with log.open("wb") as output:
        proc = subprocess.Popen([binary, "run", "-c", "node.toml"], cwd=root, stdout=output, stderr=subprocess.STDOUT)
    try:
        def wait_for(test, label):
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                require(proc.poll() is None, "tauwave exited before " + label)
                with lock:
                    if backend and backend.failure:
                        raise backend.failure
                    result = test()
                if result:
                    return result
                time.sleep(0.025)
            raise RuntimeError("timed out waiting for " + label)

        pattern = rb"local: socks inbound listening on 127\.0\.0\.1:(\d+)"
        port = int(wait_for(lambda: re.search(pattern, log.read_bytes()), "SOCKS listener")[1])
        if not recovering:
            socks(port, target, "alice", "incorrect")
            for user in ("alice", "guest", "blocked"):
                socks(port, target, user)
        if recovering:
            def recovered():
                snapshot = ledger()
                return (backend.synchronized() and backend.replayed and snapshot["acknowledged_seq"] == backend.lost_seq
                        and not snapshot["pending_seq"])

            wait_for(recovered, "byte-identical replay and durable receipt after SIGKILL")
            require(ledger().get("billing_period") == PERIOD, "new billing period not durable before first session")
        elif backend:
            def confirmed():
                return (backend.synchronized() and backend.retried
                        and backend.charged(1) and ledger()["acknowledged_seq"] == len(backend.committed))

            wait_for(confirmed, "heartbeat, ETag revalidation and durable traffic receipt")
            socks(port, target, "alice")
            lost_seq = wait_for(lambda: backend.lost_seq, "backend commit without a receipt")
            snapshot = ledger()
            require(snapshot["pending_seq"] == lost_seq == snapshot["acknowledged_seq"] + 1,
                    "lost batch was not durable before the crash")
        if backend and not recovering:
            proc.kill()
            require(proc.wait(timeout=5) == -signal.SIGKILL, "temporary node did not exit via SIGKILL")
            with lock:
                backend.registered = backend.healthy = backend.revalidated = False
            backend.killed.set()
        else:
            proc.terminate()
            require(proc.wait(timeout=8) == 0, "nonzero exit after SIGTERM")
        cached = base64.b64decode(ledger()["policy_base64"], validate=True)
        require(cached, "missing policy cache")
        for data in (cached, state.read_bytes(), log.read_bytes()):
            require(all(value not in data for value in (PASSWORD.encode(), KEY, NEW_KEY)), "credential written in plaintext")
        return ledger()["acknowledged_seq"]
    except Exception:
        message = log.read_text(errors="replace")
        for secret in (PASSWORD, KEY.decode(), NEW_KEY.decode()):
            message = message.replace(secret, "[redacted]")
        print(message)
        raise
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def migrate(binary, root, next_config, code, *flags):
    (root / "next.toml").write_text(next_config, encoding="utf-8")
    ledger = root / "usage.json"
    before = ledger.read_bytes()
    proc = subprocess.run([binary, "migrate-backend", "-c", "node.toml", "--to", "next.toml", *flags],
                          cwd=root, capture_output=True, timeout=10)
    output = proc.stdout + proc.stderr
    after = ledger.read_bytes()
    for secret in (PASSWORD.encode(), KEY, NEW_KEY):
        require(secret not in output and secret not in after, "migration disclosed a credential")
    require(proc.returncode == code, "unexpected migration result: " + output.decode(errors="replace"))
    if code or "--dry-run" in flags:
        require(before == after, "preview or rejection changed ledger")
    else:
        old, new = (json.loads(data)["data"] for data in (before, after))
        require(old.pop("policy_base64") != new.pop("policy_base64"), "cache was not re-encrypted")
        for value in (old, new):
            del value["reporting_url_sha256"]
        require(old == new, "migration changed accounting state")
    return output


def migrate_and_recover(binary, root, target, backend):
    # Rotate the key after losing the receipt but before replaying the committed batch.
    (root / "token.next").write_bytes(NEW_KEY)
    current = root / "node.toml"
    rotated = current.read_text().replace('token_file = "token"', 'token_file = "token.next"')
    migrate(binary, root, rotated.replace("/api/v1/", "/api/v2/"), 1, "--dry-run")
    migrate(binary, root, rotated, 1, "--ack-seq", str(backend.lost_seq))
    preview = migrate(binary, root, rotated, 0, "--dry-run")
    require(f"pending_seq={backend.lost_seq}".encode() in preview, "lost pending batch in preview")
    migrate(binary, root, rotated, 0)
    require(b"authenticate" in migrate(binary, root, rotated, 1), "old token could still open the cache")
    with backend.lock:
        backend.key = NEW_KEY
    configure(root, backend.server_port, PERIOD, rotated=True)
    exercise(binary, root, target, backend, recovering=True)
    print("PASS key rotation with a pending batch and byte-identical replay under the new signature")
    destination = current.read_text().replace("/api/v1/", "/api/v2/")
    migrate(binary, root, destination, 1)
    migrate(binary, root, destination, 1, "--ack-seq", str(backend.lost_seq - 1))
    migrate(binary, root, destination, 0, "--dry-run")
    migrate(binary, root, destination, 0, "--ack-seq", str(backend.lost_seq))
    rejected_startup(binary, root, b"destination changed")
    with backend.lock:
        backend.prefix = "/api/v2"
        backend.registered = backend.healthy = backend.revalidated = False
    configure(root, backend.server_port, PERIOD, rotated=True, moved=True)
    exercise(binary, root, target, backend, recovering=True)
    print("PASS endpoint migration after reconciliation, authenticated restart and policy revalidation")


def configure(root, backend_port, period=None, listen_port=0, *, rotated=False, moved=False):
    token_file = "token.next" if rotated else "token"
    prefix = "/api/v2" if moved else "/api/v1"
    billing = f"billing_period = {period}" if period is not None else ""
    (root / "node.toml").write_text(f"""
[node]
id = "test"
services = ["proxy"]
[accounting]
state_file = "usage.json"
checkpoint_interval = "100ms"
{billing}
[backend]
enabled = true
url = "http://127.0.0.1:{backend_port}{prefix}/"
token_file = "{token_file}"
managed = ["users", "routes", "limits"]
sync_interval = "60s"
report_interval = "100ms"
[[inbound]]
tag = "local"
type = "socks"
listen = "127.0.0.1:{listen_port}"
[[account]]
id = "team"
blocked = true
[[outbound]]
tag = "direct"
type = "direct"
[[outbound]]
tag = "deny"
type = "block"
[route]
final = "deny"
""", encoding="utf-8")


def rejected_startup(binary, root, reason):
    state = root / "usage.json"
    before = state.read_bytes()
    result = subprocess.run([binary, "run", "-c", "node.toml"], cwd=root, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=10)
    require(result.returncode == 1 and reason in result.stdout.lower(), f"expected startup failure for {reason!r}")
    require(state.read_bytes() == before, f"failed startup for {reason!r} changed the ledger")


def check_periods(root):
    snapshot = json.loads((root / "usage.json").read_bytes())["data"]
    require(snapshot.get("billing_period") == PERIOD, "wrong billing period after offline restart")
    alice = [row["total"] for row in snapshot["rows"] if row["total"]["user"] == "alice"]
    require(len(alice) == 2 and "period" not in alice[0] and alice[1].get("period") == PERIOD,
            "expected separate historical and current totals for alice")
    for record, count in zip(alice, (2, 1)):
        require(record["sessions"] == count
                and record["uplink_bytes"] == record["downlink_bytes"] == count * len(PAYLOAD),
                "traffic crossed the billing period boundary")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tauwave", type=Path)
    binary = parser.parse_args().tauwave.resolve(strict=True)
    features = subprocess.check_output([binary, "--features"], text=True, timeout=10).strip()
    require(features == "tauwave wave tide tun", f"expected standalone WAVE, got {features}")
    with tempfile.TemporaryDirectory(prefix="tauwave-backend-") as tmp:
        root = Path(tmp)
        (root / "token").write_bytes(KEY + b"\n")
        with serving(socketserver.TCPServer((HOST, 0), Echo)) as echo:
            target = echo.server_address[1]
            with serving(ControlPlane()) as backend:
                configure(root, backend.server_port)
                exercise(binary, root, target, backend)
                print("PASS signed backend, managed SOCKS, routing, limits and traffic retry")
                migrate_and_recover(binary, root, target, backend)
            if backend.failure:
                raise backend.failure
            require(backend.charged(2), "duplicate traffic charge after restart")
            print("PASS SIGKILL recovery, byte-identical replay, deduplication and durable receipt")
            ack = exercise(binary, root, target)
            require(ack == backend.lost_seq, "durable receipt changed during offline restart")
            check_periods(root)
            print("PASS offline restart with encrypted cache, separate billing periods and clean SIGTERM shutdown")
            configure(root, backend.server_port, 202611, rotated=True, moved=True)
            rejected_startup(binary, root, b"billing period")
            # The echo server still occupies this port, so advancing the period must fail without a commit.
            configure(root, backend.server_port, 202701, listen_port=target, rotated=True, moved=True)
            rejected_startup(binary, root, b"bind")
            print("PASS rollback and failed listener bind leave the ledger unchanged")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
