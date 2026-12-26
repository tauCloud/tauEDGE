#!/usr/bin/env python3
"""Exercise the signed management API and real SOCKS connections using only loopback sockets."""

import argparse
import hashlib
import hmac
import http.client
import json
import os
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
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path


HOST = "127.0.0.1"
TOKEN = secrets.token_hex(32).encode()
READ_ONLY_TOKEN = secrets.token_hex(32).encode()
NEW_ADMIN = secrets.token_hex(32).encode()
NEW_READER = secrets.token_hex(32).encode()
PASSWORD = secrets.token_urlsafe(24).encode()
PAYLOAD = b"tauWAVE management\x00echo"
PHONE = {"account_id": "team", "device_id": "phone"}
IDENTITY = {**PHONE, "inbound_tag": "local", "user": "alice"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_private(data):
    require(all(key not in data for key in (TOKEN, READ_ONLY_TOKEN, PASSWORD, NEW_ADMIN, NEW_READER)),
            "credential disclosed by the API or process log")


def wait_for(predicate, label):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.025)
    raise RuntimeError("timed out waiting for " + label)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def check_echo(client, stream):
    client.sendall(PAYLOAD)
    require(stream.read(len(PAYLOAD)) == PAYLOAD, "SOCKS echo failed")


def socks(stack, proxy, target, name=b"alice"):
    client = stack.enter_context(socket.create_connection((HOST, proxy), timeout=4))
    stream = stack.enter_context(client.makefile("rb"))
    client.sendall(b"\x05\x01\x02")
    require(stream.read(2) == b"\x05\x02", "expected SOCKS password authentication")
    client.sendall(b"\x01" + bytes([len(name)]) + name + bytes([len(PASSWORD)]) + PASSWORD)
    require(stream.read(2) == b"\x01\x00", "SOCKS authentication failed")
    client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + target.to_bytes(2, "big"))
    reply = stream.read(10)
    require(len(reply) == 10 and reply[:4] == b"\x05\x00\x00\x01", "SOCKS CONNECT failed")
    check_echo(client, stream)
    return client, stream


def check_closed(connection):
    try:
        require(connection[1].read(1) == b"", "cancelled session still returned data")
    except ConnectionResetError:
        pass


def sign(method, path, body=b"", age=0, key=TOKEN, nonce=None):
    stamp = str(int(time.time()) - age)
    nonce = nonce or secrets.token_hex(16)
    message = "\n".join((method, path, stamp, nonce, hashlib.sha256(body).hexdigest()))
    return {
        "X-Tau-Timestamp": stamp,
        "X-Tau-Nonce": nonce,
        "X-Tau-Signature": hmac.new(key, message.encode(), "sha256").hexdigest(),
    }


class Management:
    def __init__(self, port, key=TOKEN):
        self.port = port
        self.key = key

    def request(self, method, path, expected=200, body=b"", headers=None):
        if headers is None:
            headers = sign(method, path, body, key=self.key)
        conn = http.client.HTTPConnection(HOST, self.port, timeout=4)
        try:
            conn.request(method, path, body, {**headers, "Content-Type": "application/json", "Connection": "close"})
            response = conn.getresponse()
            data = response.read()
            check_private(bytes(response.headers) + data)
            require(response.status == expected, f"{method} {path} returned {response.status}, expected {expected}")
            require(response.getheader("Cache-Control") == "no-store", "management response allowed caching")
            return data
        finally:
            conn.close()

    def items(self, path):
        page = json.loads(self.request("GET", "/api/v1/" + path))
        require(page["total"] == len(page["items"]), "unexpected pagination or inconsistent item count")
        return page["items"]

    def status(self):
        status = json.loads(self.request("GET", "/api/v1/status"))
        require("totals" in status and status["generation"] >= 1, "missing status fields")
        return status


def authentication(api):
    path = "/api/v1/status"
    api.request("GET", path, 401, headers={})
    bad = sign("GET", path)
    bad["X-Tau-Signature"] = "0" * 64
    api.request("GET", path, 401, headers=bad)
    for age in (3600, -3600):
        api.request("GET", path, 401, headers=sign("GET", path, age=age))
    api.request("GET", path, 401, headers=sign("GET", "/api/v1/metrics"))
    api.request("GET", path, 401, headers=sign("POST", path))
    headers = sign("GET", path)
    api.request("GET", path, headers=headers)
    api.request("GET", path, 401, headers=headers)
    api.request("GET", "/api/v1/unknown", 404)


def is_phone(row):
    return all(row[key] == value for key, value in IDENTITY.items())


def read_only(api, session, generation):
    reader = Management(api.port, READ_ONLY_TOKEN)
    require(reader.status()["generation"] == generation, "read-only status unavailable")
    require(b"tauedge_active_sessions 2" in reader.request("GET", "/api/v1/metrics"),
            "read-only metrics unavailable")
    require(any(map(is_phone, reader.items("stats/users"))), "missing read-only user traffic")
    require(any(item["id"] == session for item in reader.items("connections")), "missing read-only session")
    path = f"/api/v1/connections/{session}"
    headers = sign("DELETE", path, key=READ_ONLY_TOKEN)
    reader.request("DELETE", path, 403, headers=headers)
    reader.request("DELETE", path, 401, headers=headers)
    # Both roles reject a live nonce, even after a request was denied and re-signed by the other key.
    api.request("DELETE", path, 401, headers=sign("DELETE", path, nonce=headers["X-Tau-Nonce"]))
    reader.request("POST", "/api/v1/users/kick", 403, json.dumps(PHONE).encode())
    reader.request("POST", "/api/v1/config/reload", 403)
    api.request("POST", "/api/v1/private-canary", 404)
    active = api.items("connections")
    require(len(active) == 2 and not any(item["cancel_requested"] for item in active),
            "a denied write cancelled a session")
    require(api.status()["generation"] == generation, "denied reload changed the generation")


def listeners(api, proxy):
    reader = Management(api.port, READ_ONLY_TOKEN)
    page = json.loads(reader.request("GET", "/api/v1/listeners"))
    require(page == {"total": 1, "items": [{
        "tag": "local", "type": "socks", "network": "tcp", "address": f"{HOST}:{proxy}",
        "state": "serving", "failures": 0, "last_failure_at": 0}]}, "incorrect listener status")
    beyond = json.loads(reader.request("GET", "/api/v1/listeners?offset=5"))
    require(beyond == {"total": 1, "items": []}, "incorrect listener page")
    api.request("GET", "/api/v1/listeners?period=0", 400)
    metrics = reader.request("GET", "/api/v1/metrics")
    for line in (b"tauedge_listeners 1", b"tauedge_listeners_down 0", b"tauedge_listener_failures_total 0"):
        require(line in metrics.splitlines(), "missing listener metric")


def audit(log):
    entries = []
    for line in log.splitlines():
        if b"management audit" not in line:
            continue
        match = re.fullmatch(
            rb"\S+ INFO\s+management audit operation=(users\.kick|config\.reload|connections\.delete|unknown) "
            rb"role=(admin|read_only) status=(\d{3})", line)
        require(match, "management audit contains unexpected fields or values")
        entries.append(match.groups())
    expected = [(b"connections.delete", b"read_only", b"403"), (b"users.kick", b"read_only", b"403"),
                (b"config.reload", b"read_only", b"403"), (b"unknown", b"admin", b"404"),
                (b"connections.delete", b"admin", b"204"), (b"connections.delete", b"admin", b"404"),
                *[(b"users.kick", b"admin", b"400")] * 3, (b"users.kick", b"admin", b"200"),
                (b"config.reload", b"admin", b"422"), (b"config.reload", b"admin", b"202")]
    require(entries == expected, "unexpected management write audit sequence")


def exercise(api, proxy, target, config):
    authentication(api)
    original = api.status()["generation"]
    with ExitStack() as stack:
        first = socks(stack, proxy, target)
        tablet = socks(stack, proxy, target, b"bob")
        active = api.items("connections")
        require(len(active) == 2, "missing active sessions")
        page = json.loads(api.request("GET", "/api/v1/connections?offset=1"))
        require(page["total"] == 2 and [item["id"] for item in page["items"]] == [active[1]["id"]],
                "incorrect signed page offset")
        phone, = filter(is_phone, active)
        require(isinstance(phone["id"], int) and phone["id"] > 0, "invalid connection id")
        metrics = api.request("GET", "/api/v1/metrics")
        require(re.search(rb"(?m)^tauedge_active_sessions\s+2(?:\.0+)?\s*$", metrics), "incorrect active gauge")

        read_only(api, phone["id"], original)
        path = f"/api/v1/connections/{phone['id']}"
        api.request("DELETE", path, 204)
        check_closed(first)
        wait_for(lambda: len(api.items("connections")) == 1, "session removal")
        api.request("DELETE", path, 404)
        check_echo(*tablet)

        # A device kick must close both matching connections and leave the other device on this account alive.
        phones = [socks(stack, proxy, target) for _ in range(2)]
        path = "/api/v1/users/kick"
        body = json.dumps(PHONE).encode()
        api.request("POST", path, 401, body, sign("POST", path, b"{}"))
        live = api.items("connections")
        require(len(live) == 3, "invalid signature changed the active sessions")
        carriers = {item["connection_id"] for item in live}
        require(len(carriers) == 3 and min(carriers) > 0, "connections using shared credentials were merged")
        # A missing device means all devices. Malformed selectors must never broaden the cancellation.
        for invalid in ({"account_id": "team", "device_id": None}, {"account_id": None},
                        {"account_id": "team", "device": "phone"}):
            api.request("POST", path, 400, json.dumps(invalid).encode())
            remaining = api.items("connections")
            require(len(remaining) == 3 and not any(item["cancel_requested"] for item in remaining),
                    "invalid kick selector cancelled a session")
        result = json.loads(api.request("POST", path, body=body))
        require(result["cancelled"] == 2, "kick did not isolate the requested device")
        for connection in phones:
            check_closed(connection)
        check_echo(*tablet)

        reconnected = socks(stack, proxy, target)
        phone, = filter(is_phone, api.items("stats/users"))
        require(api.status()["billing_period"] == phone["period"] == 202612, "incorrect active period")
        require(not api.items("stats/users?period=0"), "unexpected legacy traffic")
        require(not api.items("stats/users?period=202611"), "unexpected historical traffic")
        current = api.items("stats/users?period=202612&offset=0")
        require(len(current) == 2 and phone in current, "missing current-period usage")
        page = json.loads(api.request("GET", "/api/v1/stats/users?offset=1&period=202612"))
        require(page["total"] == 2 and page["items"] == current[1:], "incorrect filtered page")
        for query in ("period=-1", "period=1&period=2", "offset=1&offset=2", "period=18446744073709551616"):
            api.request("GET", "/api/v1/stats/users?" + query, expected=400)
        require(phone["sessions"] == 4, "unexpected cumulative session count")
        require(phone["uplink_bytes"] == phone["downlink_bytes"] == len(PAYLOAD) * 4,
                "incorrect cumulative payload counters")

        # Rejected changes must preserve the active generation, including the management listener.
        text = config.read_text(encoding="utf-8")
        config.write_text(text.replace('lookup = "team-lan"', 'lookup = "missing"'), encoding="utf-8")
        api.request("POST", "/api/v1/config/reload", 422)
        require(api.status()["generation"] == original, "rejected configuration was published")
        check_echo(*reconnected)
        config.write_text(text.replace("max_sessions = 8", "max_sessions = 9"), encoding="utf-8")
        api.request("POST", "/api/v1/config/reload", 202)
        wait_for(lambda: api.status()["generation"] > original, "valid reload")
        check_echo(*reconnected)


def rotate_keys(root, proc, api, log):
    path = "/api/v1/status"
    old_reader = Management(api.port, READ_ONLY_TOKEN)
    new_admin = Management(api.port, NEW_ADMIN)
    new_reader = Management(api.port, NEW_READER)
    old_request = sign("GET", path)
    api.request("GET", path, headers=old_request)

    def rotate(admin, reader, outcome):
        start = log.stat().st_size
        (root / "admin.token").write_bytes(admin + b"\n")
        (root / "reader.token").write_bytes(reader + b"\n")
        proc.send_signal(signal.SIGHUP)
        wait_for(lambda: outcome in log.read_bytes()[start:].partition(b"received SIGHUP")[2], "key rotation")

    rotate(NEW_ADMIN, b"too short", b"configuration reload rejected")
    api.status()
    old_reader.status()
    new_admin.request("GET", path, 401)
    # Two otherwise valid files must not silently exchange the previous roles.
    rotate(READ_ONLY_TOKEN, TOKEN, b"configuration not applied")
    api.status()
    old_reader.status()
    rotate(NEW_ADMIN, NEW_READER, b"configuration applied")
    api.request("GET", path, 401)
    old_reader.request("GET", path, 401)
    new_admin.status()
    new_reader.status()
    new_admin.request("GET", path, 401, headers=sign("GET", path, key=NEW_ADMIN,
                                                    nonce=old_request["X-Tau-Nonce"]))
    rotate(TOKEN, READ_ONLY_TOKEN, b"configuration applied")
    api.request("GET", path, 401, headers=old_request)
    api.status()
    old_reader.status()
    new_admin.request("GET", path, 401)
    require(log.read_bytes().count(b"management listening on") == 1, "rotation restarted the listener")


def run(binary, root, target):
    config = root / "node.toml"
    (root / "admin.token").write_bytes(TOKEN + b"\n")
    (root / "reader.token").write_bytes(READ_ONLY_TOKEN + b"\n")
    config.write_text(f"""
[node]
id = "management-test"
services = ["proxy"]
[accounting]
state_file = "history.json"
billing_period = 202612
[management]
listen = "127.0.0.1:0"
token_file = "admin.token"
read_only_token_file = "reader.token"
[[account]]
id = "team"
max_sessions = 8
[[inbound]]
tag = "local"
type = "socks"
listen = "127.0.0.1:0"
[[inbound.users]]
username = "alice"
password = "{PASSWORD.decode()}"
account_id = "team"
device_id = "phone"
[[inbound.users]]
username = "bob"
password = "{PASSWORD.decode()}"
account_id = "team"
device_id = "tablet"
[[outbound]]
tag = "direct"
type = "direct"
[[outbound]]
tag = "deny"
type = "block"
[route]
final = "deny"
[[route.rules]]
account_id = ["team"]
lookup = "team-lan"
[[route.rules]]
table = "team-lan"
ip_cidr = ["127.0.0.1/32"]
outbound = "direct"
""", encoding="utf-8")
    with running(binary, root, config) as (api, proxy, proc, log):
        listeners(api, proxy)
        exercise(api, proxy, target, config)
        if hasattr(signal, "SIGHUP"):
            rotate_keys(root, proc, api, log)
        require(proc.poll() is None, "tauwave exited before shutdown")
        proc.terminate()
        code = proc.wait(timeout=10)
        require(code == 0 or os.name == "nt", "nonzero exit after SIGTERM")
        check_private(log.read_bytes())
        audit(log.read_bytes())


@contextmanager
def running(binary, root, config):
    log = root / "node.log"
    with log.open("wb") as output:
        proc = subprocess.Popen([binary, "run", "-c", config.name], cwd=root, stdout=output, stderr=subprocess.STDOUT)
    try:
        def listeners():
            require(proc.poll() is None, "tauwave exited during startup")
            data = log.read_bytes()
            check_private(data)
            admin = re.search(rb"management listening on 127\.0\.0\.1 port (\d+)", data)
            proxy = re.search(rb"local: socks inbound listening on 127\.0\.0\.1:(\d+)", data)
            if admin and proxy:
                return Management(int(admin[1])), int(proxy[1])

        api, proxy = wait_for(listeners, "management and SOCKS listeners")
        yield api, proxy, proc, log
        check_private(log.read_bytes())
    except Exception:
        redacted = log.read_bytes()
        for key in (TOKEN, READ_ONLY_TOKEN, PASSWORD, NEW_ADMIN, NEW_READER):
            redacted = redacted.replace(key, b"[redacted]")
        print(redacted.decode(errors="replace"), file=sys.stderr)
        raise
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def idempotency(binary, root, target):
    config = root / "node.toml"
    text = config.read_text(encoding="utf-8").replace("[management]", "[management]\nrequire_operation_id = true")
    config.write_text(text, encoding="utf-8")
    path = "/api/v1/operations/next"
    kick = "/api/v1/users/kick"
    reload = "/api/v1/config/reload"
    body = json.dumps(PHONE).encode()

    def issue(client):
        value = json.loads(client.request("GET", path))["operation_id"]
        require(re.fullmatch("[0-9a-f]{64}", value), "invalid operation ID")
        return "?operation_id=" + value

    with running(binary, root, config) as (api, proxy, proc, log), ExitStack() as stack:
        reader = Management(api.port, READ_ONLY_TOKEN)
        reader.request("GET", path, 403)
        first = socks(stack, proxy, target)
        op = issue(api)
        signed = sign("POST", kick + op, body)
        for suffix in ("", "?operation_id=1", op + op):
            api.request("POST", kick + suffix, 400, body)
        api.request("POST", kick + "?operation_id=" + "0" * 64, 401, body, signed)
        reader.request("POST", kick + op, 403, body)
        require(issue(api) == op, "denied requests consumed a write")
        check_echo(*first)
        result = api.request("POST", kick + op, 200, body, signed)
        require(json.loads(result)["cancelled"] == 1, "first kick failed")
        check_closed(first)
        api.request("POST", kick + op, 401, body, signed)
        wait_for(lambda: not api.items("connections"), "session deletion")
        second = socks(stack, proxy, target)
        session = api.items("connections")[0]["id"]
        delete = f"/api/v1/connections/{session}" + issue(api)
        with ThreadPoolExecutor(2) as workers:
            list(workers.map(lambda _: api.request("DELETE", delete, 204), range(2)))
        check_closed(second)
        third = socks(stack, proxy, target)
        require(api.request("POST", kick + op, 200, body) == result, "lost kick receipt")
        api.request("POST", kick + op, 409, body + b" ")
        api.request("POST", reload + op, 409)
        reader.request("POST", kick + op, 403, body)
        check_echo(*third)

        change = reload + issue(api)
        original = api.status()["generation"]
        config.write_text(text.replace("max_sessions = 9", "max_sessions = 10"), encoding="utf-8")
        accepted = api.request("POST", change, 202)
        wait_for(lambda: api.status()["generation"] > original, "signed reload")
        config.write_text("invalid config", encoding="utf-8")
        api.request("POST", reload + issue(api), 422)
        require(api.request("POST", change, 202) == accepted, "retry reread the changed file")
        config.write_text(text, encoding="utf-8")
        for _ in range(64):
            api.request("DELETE", "/api/v1/connections/999999" + issue(api), 404)
        api.request("POST", kick + op, 409, body)
        check_echo(*third)
        used = kick + issue(api)
        api.request("POST", used, 200, body)
        check_closed(third)
        pending = issue(api)
        # running() kills the process without a graceful shutdown.

    with running(binary, root, config) as (api, proxy, proc, log), ExitStack() as stack:
        client = socks(stack, proxy, target)
        api.request("POST", used, 409, body)
        api.request("POST", kick + pending, 409, body)
        api.request("DELETE", delete, 409)
        check_echo(*client)
        if hasattr(signal, "SIGHUP"):
            used = reload + issue(api)
            api.request("POST", used, 202)
            pending = issue(api)
            (root / "admin.token").write_bytes(NEW_ADMIN + b"\n")
            proc.send_signal(signal.SIGHUP)
            wait_for(lambda: b"management signing keys rotated" in log.read_bytes(), "authority revocation")
            api.request("POST", used, 401)
            new = Management(api.port, NEW_ADMIN)
            new.request("POST", used, 409)
            new.request("POST", kick + pending, 409, body)
            require(issue(new) != pending, "pending ID survived rotation")
            check_echo(*client)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tauwave", type=Path)
    binary = parser.parse_args().tauwave.resolve(strict=True)
    features = subprocess.check_output([binary, "--features"], text=True, timeout=10).strip()
    require(features == "tauwave wave tide tun", f"expected standalone WAVE, got {features}")
    with tempfile.TemporaryDirectory(prefix="tauwave-management-") as tmp:
        with socketserver.ThreadingTCPServer((HOST, 0), Echo) as echo:
            echo.daemon_threads = True
            worker = threading.Thread(target=echo.serve_forever, args=(0.05,), daemon=True)
            worker.start()
            try:
                run(binary, Path(tmp), echo.server_address[1])
                idempotency(binary, Path(tmp), echo.server_address[1])
            finally:
                echo.shutdown()
                worker.join()
    print("PASS management operation IDs across restarts, roles, key rotation, replay protection, audit log, session and device cancellation, traffic and reload")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
