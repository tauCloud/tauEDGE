#!/usr/bin/env python3
"""Exercise the tunnel examples with independent tauedge processes and loopback TCP/UDP echo services."""

import argparse
import concurrent.futures
import contextlib
import errno
import secrets
import shutil
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path


HOST = "127.0.0.1"
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        while data := self.request.recv(65536):
            self.request.sendall(data)


class EchoDatagram(socketserver.BaseRequestHandler):
    def handle(self):
        payload, server = self.request
        server.sendto(payload, self.client_address)


class TaggedEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        self.request.sendall(b"second:")
        while data := self.request.recv(65536):
            self.request.sendall(data)


def configure(root, service_port, udp=False, frp=False, mux=False):
    (root / "tls").mkdir()
    for name in ("example.pem", "example.key", "example-ca.pem"):
        shutil.copyfile(EXAMPLES / "tls" / name, root / "tls" / name)
    (root / "tls" / "example-tunnel.token").write_text(secrets.token_hex(32) + "\n")
    with contextlib.ExitStack() as stack:
        ports = {8080: service_port}
        for port in (18080, 18081, 18443):
            kind = socket.SOCK_DGRAM if udp and port != 18443 else socket.SOCK_STREAM
            listener = stack.enter_context(socket.socket(socket.AF_INET, kind))
            listener.bind((HOST, 0))
            ports[port] = listener.getsockname()[1]
        for role in ("client", "server"):
            name = f"tunnel-{role}.toml"
            example = "frp" if frp else "tunnel-udp" if udp else "tunnel"
            data = (EXAMPLES / f"{example}-{role}.toml").read_text()
            if frp:
                if mux:
                    data = data.replace('protocol = "frp"', 'protocol = "frp"\ntcp_mux = true')
                shutil.copyfile(root / "tls/example-tunnel.token", root / f"{role}.token")
                data = data.replace("tls/example-tunnel.token", f"{role}.token")
                data = data.replace("remote_port = 18081", f"remote_port = {ports[18081]}")
            for original, port in ports.items():
                data = data.replace(f"{HOST}:{original}\"", f"{HOST}:{port}\"")
            (root / name).write_text(data)
    return ports[18080]


@contextlib.contextmanager
def node(binary, root, role):
    with (root / f"{role}.log").open("wb") as log:
        proc = subprocess.Popen([binary, "run", "-c", root / f"tunnel-{role}.toml"],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            yield proc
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
        raise RuntimeError(f"{role} exited with {proc.returncode}")


def transfer_stream(stream, size, prefix=b""):
    payload = secrets.token_bytes(size)
    stream.sendall(payload)
    try:
        stream.shutdown(socket.SHUT_WR)
    except OSError as error:
        # Linux can see the reset from a rejected work connection between
        # sendall and shutdown. Keep it fatal outside explicit rejection/retry checks.
        if error.errno != errno.ENOTCONN:
            raise
        raise ConnectionError("work connection closed before half-close") from error
    response = bytearray()
    while chunk := stream.recv(65536):
        response.extend(chunk)
        if len(response) > size + len(prefix):
            raise RuntimeError("unexpected trailing bytes")
    if not response:
        raise ConnectionError("no ready work connection")
    if response != prefix + payload:
        raise RuntimeError(f"wrong echo, expected {size + len(prefix)} bytes, received {len(response)}")


def transfer(port, size, prefix=b""):
    with socket.create_connection((HOST, port), timeout=5) as stream:
        transfer_stream(stream, size, prefix)


def wait_ready(port, peers, prefix=b""):
    deadline = time.monotonic() + 20
    while True:
        if any(peer.poll() is not None for peer in peers):
            raise RuntimeError("node exited before readiness")
        try:
            transfer(port, 64, prefix)
            return
        except (ConnectionError, TimeoutError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def test(binary, root, service_port):
    port = configure(root, service_port)
    # Start the dialer first, as it must recover if the server is unavailable at boot.
    with node(binary, root, "client") as client, node(binary, root, "server") as server:
        # Each dialer reconnects independently. Keep three proven relays open before the concurrent
        # payload phase. Only the one-byte readiness probe can retry, never the actual transfer.
        deadline = time.monotonic() + 20
        with contextlib.ExitStack() as stack, concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            streams = []
            while len(streams) < 3:
                if client.poll() is not None or server.poll() is not None:
                    raise RuntimeError("node exited before all three relays were ready")
                stream = None
                try:
                    stream = stack.enter_context(socket.create_connection((HOST, port), timeout=5))
                    stream.sendall(b"!")
                    probe = stream.recv(1)
                    if not probe:
                        raise ConnectionError("no ready work connection")
                    if probe != b"!":
                        raise RuntimeError("incorrect readiness echo")
                    streams.append(stream)
                except (ConnectionError, TimeoutError):
                    if stream is not None:
                        stream.close()
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            tasks = [pool.submit(transfer_stream, stream, 262144 + i) for i, stream in enumerate(streams)]
            for task in tasks:
                task.result()


def test_frp_rotation(binary, root, service_port, mux=False):
    port = configure(root, service_port, frp=True, mux=mux)
    with node(binary, root, "client") as client, node(binary, root, "server") as server:
        wait_ready(port, (server, client))
        token = secrets.token_hex(32) + "\n"
        with socket.create_connection((HOST, port), timeout=5) as stream:
            stream.sendall(b"!")
            if stream.recv(1) != b"!":
                raise RuntimeError("frp connection not established before rotation")
            (root / "server.token").write_text(token)
            server.send_signal(signal.SIGHUP)
            try:
                if stream.recv(1):
                    raise RuntimeError("revoked frp relay sent unexpected data")
            except ConnectionResetError:
                pass
        try:
            transfer(port, 32)
        except ConnectionError:
            pass
        else:
            raise RuntimeError("registered with the revoked frp token")
        (root / "client.token").write_text(token)
        client.send_signal(signal.SIGHUP)
        wait_ready(port, (server, client))
        transfer(port, 262145)


def test_registration(binary, root, service_port, registrations):
    with socketserver.ThreadingTCPServer((HOST, 0), TaggedEcho) as other:
        with socket.socket() as handoff:
            handoff.bind((HOST, 0))
            local = handoff.getsockname()[1]
            public = configure(root, service_port)
        (root / "tls/other.token").write_text(secrets.token_hex(32) + "\n")
        server = root / "tunnel-server.toml"
        document = server.read_text()
        table = "[[tunnel]]" + document.split("[[tunnel]]", 1)[1]
        second = table.replace('tag = "home"', 'tag = "other"').replace("example-tunnel.token", "other.token")
        second = "\n".join(f'local = "{HOST}:{local}"' if s.startswith("local = ") else s
                           for s in second.splitlines())
        server.write_text(document + "\n" + second + "\n")
        client = (root / "tunnel-client.toml").read_text().replace('tag = "home"', 'tag = "other"')
        client = client.replace(f"{HOST}:{service_port}", f"{HOST}:{other.server_address[1]}")
        (root / "tunnel-wrong.toml").write_text(client)
        (root / "tunnel-other.toml").write_text(client.replace("example-tunnel.token", "other.token"))
        thread = threading.Thread(target=other.serve_forever, daemon=True)
        thread.start()
        try:
            with node(binary, root, "server") as edge, node(binary, root, "client") as first:
                wait_ready(public, (edge, first))
                # A valid service token for "home" must not authorize "other" at the same endpoint.
                with node(binary, root, "wrong") as wrong:
                    for _ in range(6):
                        time.sleep(0.1)
                        if wrong.poll() is not None:
                            raise RuntimeError("wrong-token client exited instead of retrying")
                        try:
                            transfer(local, 64, b"second:")
                        except (ConnectionError, TimeoutError):
                            continue
                        raise RuntimeError("cross-service registration was accepted")
                with socket.create_connection((HOST, public), timeout=5) as pinned:
                    def check_pinned():
                        probe = secrets.token_bytes(8)
                        pinned.sendall(probe)
                        received = bytearray()
                        while len(received) < len(probe):
                            data = pinned.recv(len(probe) - len(received))
                            if not data:
                                break
                            received.extend(data)
                        if received != probe:
                            raise RuntimeError("unrelated registration disturbed the existing service")

                    check_pinned()
                    for _ in range(registrations):
                        with node(binary, root, "other") as registered:
                            wait_ready(local, (edge, first, registered), b"second:")
                            check_pinned()
                            wait_ready(public, (edge, first, registered))
                        check_pinned()
                        wait_ready(public, (edge, first))
        finally:
            other.shutdown()
            thread.join()


def test_udp(binary, root, service_port):
    port = configure(root, service_port, udp=True)
    with node(binary, root, "client") as client, node(binary, root, "server") as server, contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in range(3)]
        for sock in sockets:
            sock.settimeout(0.4)
            deadline = time.monotonic() + 15
            while True:
                if client.poll() is not None or server.poll() is not None:
                    raise RuntimeError("UDP node exited before readiness")
                sock.sendto(b"ready", (HOST, port))
                try:
                    if sock.recvfrom(65536) != (b"ready", (HOST, port)):
                        raise RuntimeError("unexpected datagram during readiness")
                    break
                except socket.timeout:
                    if time.monotonic() >= deadline:
                        raise
            sock.settimeout(5)
        for size in (1, 1200, 4096, 0, 37):
            packets = [secrets.token_bytes(size) for _ in sockets]
            for sock, packet in zip(sockets, packets):
                sock.sendto(packet, (HOST, port))
            for sock, packet in reversed(list(zip(sockets, packets))):
                if sock.recvfrom(65536) != (packet, (HOST, port)):
                    raise RuntimeError("wrong datagram boundary, contents or client mapping")


def exercise(binary, server_type, handler, test_case):
    with tempfile.TemporaryDirectory() as temp, server_type((HOST, 0), handler) as service:
        root = Path(temp)
        thread = threading.Thread(target=service.serve_forever, daemon=True)
        thread.start()
        try:
            test_case(binary, root, service.server_address[1])
        except Exception:
            for log in root.glob("*.log"):
                print(log.name, log.read_text(errors="replace"))
            raise
        finally:
            service.shutdown()
            thread.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--registrations", type=int, default=2, help="shared listener registration cycles")
    args = parser.parse_args()
    if args.registrations < 1:
        parser.error("--registrations must be positive")
    exercise(args.binary.resolve(), socketserver.ThreadingTCPServer, Echo, test)
    print("PASS gateway, reverse TCP tunnel, concurrent binary streams, half-close and clean shutdown")
    exercise(args.binary.resolve(), socketserver.UDPServer, EchoDatagram, test_udp)
    print("PASS reverse UDP tunnel, three independent endpoint mappings and datagram boundaries")
    exercise(args.binary.resolve(), socketserver.ThreadingTCPServer, Echo,
             lambda *case: test_registration(*case, args.registrations))
    print("PASS shared TLS endpoint, per-service authorization and independent client re-registration")
    exercise(args.binary.resolve(), socketserver.ThreadingTCPServer, Echo, test_frp_rotation)
    print("PASS frp live relay revocation, credential rotation and re-registration")
    exercise(args.binary.resolve(), socketserver.ThreadingTCPServer, Echo,
             lambda *case: test_frp_rotation(*case, mux=True))
    print("PASS frp multiplexed relay revocation, credential rotation and re-registration")


if __name__ == "__main__":
    main()
