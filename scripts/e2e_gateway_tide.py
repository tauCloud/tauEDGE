"""Check opt-in AnyTLS egress against a separate WAVE peer on loopback."""
import argparse
from pathlib import Path
import runpy
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace

# Load only the sibling helpers, even under python -I.
test = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("e2e_components.py"))))


class Origin(socketserver.StreamRequestHandler):
    timeout = 3

    def handle(self):
        self.server.reached.set()
        if self.rfile.read(len(b"component-check")) == b"component-check":
            self.wfile.write(b"component-reply")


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


def exercise(args, root):
    proxy, public, denied, origin = test.ports(4)
    wave = test.fixture(root, "wave", f'''[node]
id = "peer"
services = ["proxy"]
[[inbound]]
tag = "peer"
type = "anytls"
listen = "127.0.0.1:{proxy}"
[[inbound.users]]
name = "alice"
password = "change-me-alice"
[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
[[outbound]]
tag = "direct"
type = "direct"
''')
    example = (test.TLS.parent / "gateway-anytls.toml").read_text(encoding="utf-8")
    config = (example.replace("127.0.0.1:18080", f"127.0.0.1:{public}")
              .replace("127.0.0.1:8080", f"127.0.0.1:{origin}")
              .replace("127.0.0.1:8443", f"127.0.0.1:{proxy}"))
    gateway = test.fixture(root, "gateway", config)
    rejected(args.edge, gateway, "gateway-only")
    for old, new, field in [
        ('password = "change-me-alice"', '', 'password'),
        ('[outbound.tls]', '[outbound.tls]\nenabled = false', 'tls.enabled'),
        ('[outbound.tls]', '[outbound.tls]\ninsecure = true', 'tls.insecure'),
        ('type = "anytls"', 'type = "vless"', 'type'),
    ]:
        bad = test.fixture(root, "invalid", config.replace(old, new))
        rejected(args.tide, bad, "outbound[0]." + field)
    wrong_host = config.replace(f"127.0.0.1:{public}", f"127.0.0.1:{denied}").replace("localhost", "wrong.invalid")
    wrong = test.fixture(root, "wrong-host", wrong_host)

    with socketserver.TCPServer((test.HOST, origin), Origin) as server, test.launch(args.wave, wave):
        server.reached = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with test.launch(args.tide, gateway):
                test.exchange(public)
                test.exchange(public)
                server.reached.clear()
                with test.launch(args.tide, wrong):
                    expect_disconnect(denied)
                if server.reached.is_set():
                    raise RuntimeError("wrong-name peer reached the origin")
        finally:
            server.shutdown()
            thread.join(3)
    print("PASS gateway AnyTLS egress, standalone WAVE and certificate verification", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True, help="default gateway without TIDE")
    parser.add_argument("--tide", type=Path, required=True, help="gateway built with --tide=y")
    parser.add_argument("--wave", type=Path, required=True, help="standalone tauwave")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        shutil.copytree(test.TLS, root / "tls")
        exercise(args, root)
