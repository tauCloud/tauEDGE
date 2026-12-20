"""Offline Realms v1 interop. All sockets, including STUN, stay on loopback."""
import contextlib
import http.server
import json
import queue
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HOST = "127.0.0.1"


class Rendezvous(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data=None):
        self.send_response(204 if data is None else 200)
        self.end_headers()
        if data is not None:
            self.wfile.write(json.dumps(data).encode())

    def do_DELETE(self):
        self.reply()

    def do_GET(self):
        assert self.headers["Authorization"] == "Bearer session"
        assert self.path == "/v1/test/events"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.server.ready.set()
        while True:
            event = self.server.events.get()
            if event is None:
                return
            self.wfile.write(f"event: punch\r\ndata: {json.dumps(event)}\r\n\r\n".encode())

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        op = self.path.removeprefix("/v1/test")
        token = "token" if op in ("", "/connect") else "session"
        if self.headers["Authorization"] != "Bearer " + token:
            self.server.denied.set()
            self.send_error(403)
            return
        if op == "":
            self.reply(dict(session_id="session", ttl=3))
        elif op == "/heartbeat":
            self.server.heartbeat.set()
            if self.server.remapped in data["addresses"]:
                assert self.server.original not in data["addresses"]
                self.server.refreshed.set()
            self.reply(dict(ttl=3))
        elif op == "/connect":
            response = queue.Queue()
            self.server.pending[data["nonce"]] = response
            self.server.events.put(data)
            data.update(response.get(timeout=10))
            self.reply(data)
        else:
            self.server.pending.pop(op.removeprefix("/connects/")).put(data)
            self.reply()


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        if isinstance(self.request, tuple):
            data, sock = self.request
            if data[4:8] == bytes.fromhex("2112a442"):
                ip, port = self.client_address
                if self.server.peer is None:
                    self.server.peer = self.client_address
                if self.client_address == self.server.peer:
                    port = self.server.mapping
                mapped = struct.unpack("!I", socket.inet_aton(ip))[0]
                data = (struct.pack("!HH", 257, 12) + data[4:20] +
                        struct.pack("!HHHHI", 32, 8, 1, port ^ 0x2112, mapped ^ 0x2112a442))
            sock.sendto(data, self.client_address)
        else:
            self.request.sendall(self.request.recv(512))


def probe(port, tcp, udp):
    def header(cmd, dest):
        return bytes([5, cmd, 0, 1]) + socket.inet_aton(HOST) + struct.pack("!H", dest)

    for cmd in (1, 3):
        with socket.create_connection((HOST, port), 10) as control:
            control.sendall(b"\5\1\0")
            assert control.recv(2, socket.MSG_WAITALL) == b"\5\0"
            control.sendall(header(cmd, tcp if cmd == 1 else 0))
            head = control.recv(4, socket.MSG_WAITALL)
            assert head[:2] == b"\5\0", head
            control.recv(4 if head[3] == 1 else 16, socket.MSG_WAITALL)
            relay = struct.unpack("!H", control.recv(2, socket.MSG_WAITALL))[0]
            if cmd == 1:
                control.sendall(b"realms")
                assert control.recv(6, socket.MSG_WAITALL) == b"realms"
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(5)
                    sock.sendto(b"\0" + header(0, udp)[1:] + b"realms", (HOST, relay))
                    assert sock.recv(512)[10:] == b"realms"


def run(root, server, tcp, stun, official_server):
    udp = stun.server_address[1]
    stun.peer = False if official_server else None
    stun.mapping = server.old_port
    server.refreshed = threading.Event()
    server.original = f"{HOST}:{stun.mapping}"
    server.remapped = f"{HOST}:{server.new_port}"
    server.events = queue.Queue()
    server.pending = {}
    server.ready = threading.Event()
    server.heartbeat = threading.Event()
    server.denied = threading.Event()
    endpoint = f"{HOST}:{server.server_port}"
    realm = f'endpoint="{endpoint}", id="test", token_file="token", allow=["127.0.0.1"], stun=["{HOST}:{udp}"]'
    uri = f"realm+http://token@{endpoint}/test"
    common = f'realm:\n  ipMode: v4\n  stunServers: ["{HOST}:{udp}"]\n'
    tau = '[node]\nid="realm"\nroles=["ROLE"]\n[log]\nlevel="debug"\n'
    if official_server:
        config = common + f"""listen: {uri}
tls:
  cert: cert.pem
  key: key.pem
auth:
  type: password
  password: password
"""
    else:
        config = tau.replace("ROLE", "server") + f"""
[[inbound]]
tag="hy"
type="hysteria2"
listen="{HOST}:0/udp"
users=[{{name="user",password="password"}}]
realm={{ {realm} }}
tls={{certificate_path="cert.pem",key_path="key.pem"}}
[[outbound]]
tag="direct"
type="direct"
"""

    @contextlib.contextmanager
    def launch(role, text, official):
        path = root / (role + (".yaml" if official else ".toml"))
        path.write_text(text)
        cmd = [str(Path(sys.argv[2 if official else 1]).resolve()), role if official else "run", "-c", str(path)]
        if official:
            cmd.append("--disable-update-check")
        with tempfile.TemporaryFile() as log:
            proc = subprocess.Popen(cmd, cwd=root, stdout=log, stderr=log)
            try:
                yield proc
            except BaseException:
                log.seek(0)
                print(log.read().decode()[-2000:], flush=True)
                raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=6)

    with launch("server", config, official_server):
        assert server.ready.wait(10), "registration"
        if not official_server:
            assert server.heartbeat.wait(5)
            server.ready.clear()
            server.events.put(None)
            assert server.ready.wait(8), "re-registration"
            stun.mapping = server.new_port
        for invalid in ([True, False] if official_server else [False, False]):
            (root / "token").write_text("bad" if invalid else "token")
            with socket.socket() as sock:
                sock.bind((HOST, 0))
                port = sock.getsockname()[1]
            if official_server:
                client = tau.replace("ROLE", "client") + f"""
[[inbound]]
tag="mixed"
type="mixed"
listen="{HOST}:{port}"
[[outbound]]
tag="proxy"
type="hysteria2"
server="{HOST}:443"
password="password"
realm={{ {realm}, bind="{HOST}:0" }}
tls={{server_name="localhost",certificate_path="cert.pem"}}
"""
            else:
                client = common + f"""server: {uri}
auth: password
tls:
  sni: localhost
  ca: cert.pem
socks5:
  listen: {HOST}:{port}
"""
            with launch("client", client, not official_server) as proc:
                for _ in range(150):
                    assert proc.poll() is None
                    try:
                        with socket.create_connection((HOST, port), 1):
                            break
                    except OSError:
                        time.sleep(.05)
                if invalid:
                    try:
                        probe(port, tcp, udp)
                    except (OSError, AssertionError):
                        assert server.denied.is_set()
                    else:
                        raise AssertionError("bad token accepted")
                else:
                    probe(port, tcp, udp)
                    if not official_server and not server.refreshed.is_set():
                        assert server.refreshed.wait(20), "no live STUN refresh on the registered port"
                        probe(port, tcp, udp)
                        print("PASS Realms mapping replaced during active QUIC session")
        server.events.put(None)
    print("PASS Realms TCP/UDP with official", "server" if official_server else "client")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
        root = Path(directory)
        (root / "token").write_text("token")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", "key.pem", "-out", "cert.pem"], cwd=root, check=True)
        def start(kind, handler):
            service = stack.enter_context(kind((HOST, 0), handler))
            threading.Thread(target=service.serve_forever, daemon=True).start()
            return service
        api = start(http.server.ThreadingHTTPServer, Rendezvous)
        tcp = start(socketserver.ThreadingTCPServer, Echo).server_address[1]
        udp = start(socketserver.UDPServer, Echo)
        # Keep the two synthetic mappings local and silent. The real host candidate carries QUIC.
        def unused_port():
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((HOST, 0))
            return sock.getsockname()[1]
        api.old_port, api.new_port = unused_port(), unused_port()
        for official in (False, True):
            run(root, api, tcp, udp, official)
