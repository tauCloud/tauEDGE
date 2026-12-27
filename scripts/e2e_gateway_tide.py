"""Check opt-in TIDE egress against a separate WAVE peer on loopback."""
import argparse
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time


sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_components as test
from tide_peer import PROFILES, peer
sys.path.pop(0)


class Origin(socketserver.StreamRequestHandler):
    timeout = 3

    def handle(self):
        self.server.reached.set()
        if self.rfile.read(len(b"component-check")) == b"component-check":
            self.wfile.write(b"component-reply")


class DatagramOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if data == b"component-check":
            sock.sendto(b"component-reply", self.client_address)


def rejected(command, config, reason):
    result = subprocess.run([command, "check", "-c", config], capture_output=True, text=True, timeout=20)
    if result.returncode <= 0 or reason not in result.stderr:
        raise RuntimeError(f"expected rejection for {reason}, got {result.returncode}: {result.stderr}")


def expect_disconnect(port):
    # A failed peer handshake must close a live gateway connection. A startup
    # failure or an unresponsive gateway does not count as a successful test.
    deadline = time.monotonic() + 8
    while True:
        try:
            client = socket.create_connection((test.HOST, port), timeout=5)
            break
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise
            time.sleep(.1)
    with client:
        try:
            client.sendall(b"component-check")
            if client.recv(1):
                raise RuntimeError("gateway forwarded through an unverified peer")
        except (ConnectionResetError, BrokenPipeError):
            pass


def exercise(args, root, profile, relay):
    key, secret = relay.field, relay.secret
    public, denied, origin = test.ports(3)
    protocol = relay.protocol
    config = f"""
[node]
id = "gateway"
services = ["gateway"]
[[inbound]]
tag = "tcp"
type = "tcp"
listen = "127.0.0.1:{public}"
target = "127.0.0.1:{origin}"
[[inbound]]
tag = "datagrams"
type = "udp"
listen = "127.0.0.1:{public}"
target = "127.0.0.1:{origin}"
""" + relay.outbound
    gateway = test.fixture(root, "gateway", config)
    rejected(args.edge, gateway, "gateway-only")
    for old, new, field in [
        (f'{key} = "{secret}"', '', key),
        ('[outbound.tls]', '[outbound.tls]\nenabled = false', 'tls.enabled'),
        ('[outbound.tls]', '[outbound.tls]\ninsecure = true', 'tls.insecure'),
        (f'type = "{protocol}"', 'type = "socks"', 'type'),
    ]:
        bad = test.fixture(root, "invalid", config.replace(old, new))
        rejected(args.tide, bad, "outbound[0]." + field)
    if profile == "reality":
        bad = test.fixture(root, "bad-key", config.replace('public_key = "', 'public_key = "!'))
        rejected(args.tide, bad, "outbound[0].tls.reality")
    if profile == "hysteria2":
        bad = test.fixture(root, "hopping", config.replace('tag = "peer"', 'tag = "peer"\nserver_ports = ["8443"]'))
        rejected(args.tide, bad, "fixed Hysteria 2 endpoint")
    wrong_host = config.replace(f"127.0.0.1:{public}", f"127.0.0.1:{denied}").replace("localhost", "wrong.invalid")
    wrong = test.fixture(root, "wrong-host", wrong_host)

    with socketserver.TCPServer((test.HOST, origin), Origin) as server, \
            socketserver.UDPServer((test.HOST, origin), DatagramOrigin) as udp, test.launch(args.wave, relay.server):
        server.reached = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        udp_thread = threading.Thread(target=udp.serve_forever, daemon=True)
        udp_thread.start()
        thread.start()
        try:
            with test.launch(args.tide, gateway):
                test.exchange(public)
                test.exchange(public)
                test.exchange(public, udp=True)
                server.reached.clear()
                with test.launch(args.tide, wrong):
                    expect_disconnect(denied)
                if server.reached.is_set():
                    raise RuntimeError("wrong-name peer reached the origin")
        finally:
            server.shutdown()
            udp.shutdown()
            udp_thread.join(3)
            thread.join(3)
    print(f"PASS gateway {profile} egress, standalone WAVE and certificate verification", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True, help="default gateway without TIDE")
    parser.add_argument("--tide", type=Path, required=True, help="gateway built with --tide=y")
    parser.add_argument("--wave", type=Path, required=True, help="standalone tauwave")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for profile in PROFILES:
            proxy, = test.ports(1)
            with peer(args.wave, root, profile, proxy) as relay:
                exercise(args, root, profile, relay)
