#!/usr/bin/env python3
"""Exercise a local Gateway at its 1,024-source UDP limit, then verify idle reclamation."""

import argparse
import contextlib
from pathlib import Path
import re
import resource
import selectors
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

HOST = "127.0.0.1"
# On Darwin a wildcard dual-stack socket can be assigned a port already
# occupied by an IPv4 client. Keep the large client set on IPv6 loopback,
# separate from local IPv4 services. The backend always uses IPv4.
CLIENT_HOST = "::1" if sys.platform == "darwin" else HOST
FRONT = "[::1]" if CLIENT_HOST == "::1" else HOST
LIMIT = 1024


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sample(node, label):
    require(node.poll() is None, "node exited during test")
    proc = Path(f"/proc/{node.pid}/fd")
    if proc.is_dir():
        count = len(list(proc.iterdir()))
    else:
        listing = subprocess.check_output(["lsof", "-nP", "-a", "-p", str(node.pid), "-Ff"],
                                          text=True, timeout=5)
        count = sum(line.startswith("f") and line[1:].isdigit() for line in listing.splitlines())
    rss = int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(node.pid)], timeout=5))
    print(f"{label}: {count} descriptors, RSS {rss} KiB", flush=True)
    return count


def udp_socket(stack, address):
    family = socket.AF_INET6 if address == "::1" else socket.AF_INET
    sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
    sock.bind((address, 0))
    sock.settimeout(1)
    return sock


def udp_backend(sock, done):
    sock.settimeout(0.2)
    while not done.is_set():
        try:
            data, peer = sock.recvfrom(2048)
        except socket.timeout:
            continue
        # Only probes elicit a reply. Load traffic must not fill client receive queues.
        if data.startswith(b"?"):
            sock.sendto(data, peer)


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(1):
            self.request.sendall(self.server.identity)


def origins(stack):
    ports = []
    for identity in (b"A", b"B"):
        service = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Origin))
        service.daemon_threads = True
        service.identity = identity
        runner = threading.Thread(target=service.serve_forever, daemon=True)
        runner.start()
        stack.callback(service.server_close)
        stack.callback(runner.join)
        stack.callback(service.shutdown)
        ports.append(service.server_address[1])
    return ports


def configure(path, tcp_port, udp_port):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(f"""[node]
id = "capacity"
services = ["gateway"]
[[inbound]]
type = "udp"
tag = "packets"
listen = "{FRONT}:0"
target = "{HOST}:{udp_port}"
[[inbound]]
type = "tcp"
tag = "stream"
listen = "{HOST}:0"
target = "{HOST}:{tcp_port}"
""", encoding="ascii")
    temporary.replace(path)


def wait_for(node, log, pattern, offset=0):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        require(node.poll() is None, "node exited before " + pattern)
        with log.open("rb") as stream:
            stream.seek(offset)
            match = re.search(pattern, stream.read().decode(errors="replace"))
        if match:
            return match
        time.sleep(0.02)
    raise TimeoutError(pattern)


def check_tcp(sock, index):
    sock.sendall(b"?")
    require(sock.recv(1) == (b"A", b"B")[index], "wrong TCP origin after reload")


def check_udp(sock, dest, payload):
    sock.sendto(payload, dest)
    received, address = sock.recvfrom(2048)
    require(address[:2] == dest, f"UDP reply from {address[:2]}, expected {dest}")
    require(received == payload, "unexpected UDP payload")


def exercise(node, log, path, ports, backend_port, cycles, reloads):
    def port(protocol, address):
        match = wait_for(node, log, protocol + " inbound listening on " + re.escape(address) + r":(\d+)")
        return int(match[1])

    dest = CLIENT_HOST, port("udp", FRONT)
    front = HOST, port("tcp", HOST)
    with contextlib.ExitStack() as stack:
        pinned = stack.enter_context(socket.create_connection(front, timeout=4))
        check_tcp(pinned, 0)
        baseline = sample(node, "baseline")
        clients = [udp_socket(stack, CLIENT_HOST) for _ in range(LIMIT + 32)]
        current = 0
        for cycle in range(1, cycles + 1):
            for i, sock in enumerate(clients[:LIMIT]):
                check_udp(sock, dest, b"?" + i.to_bytes(2, "big"))
            with selectors.DefaultSelector() as excess:
                for sock in clients[LIMIT:]:
                    excess.register(sock, selectors.EVENT_READ)
                    sock.sendto(b"?full", dest)
                require(not excess.select(timeout=0.4), "source admitted above the UDP limit")
            sample(node, f"cycle {cycle} at capacity")
            for _ in range(reloads):
                current ^= 1
                start = log.stat().st_size
                configure(path, ports[current], backend_port)
                node.send_signal(signal.SIGHUP)
                wait_for(node, log, "configuration applied", start)
                with socket.create_connection(front, timeout=4) as fresh:
                    check_tcp(fresh, current)
                check_tcp(pinned, 0)
                for sock in clients:
                    sock.sendto(b"x" * 384, dest)
                time.sleep(0.35)
                check_udp(clients[0], dest, b"?live")
            sample(node, f"cycle {cycle} after {reloads} reloads")
            # The default UDP idle timeout is one minute. The allocator may
            # retain pages, so check descriptor reclamation and report RSS.
            time.sleep(63)
            drained = sample(node, f"cycle {cycle} drained")
            require(drained <= baseline + 3, "UDP descriptors remained open after the idle timeout")
            clients[0], clients[-1] = clients[-1], clients[0]
            check_udp(clients[0], dest, b"?recovered")
            check_tcp(pinned, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cycles", type=int, default=1)
    parser.add_argument("--reloads", type=int, default=20)
    args = parser.parse_args()
    if args.cycles < 1 or args.reloads < 1:
        parser.error("cycles and reloads must be positive")
    soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and soft < LIMIT + 128:
        parser.error("requires at least 1152 open files per process")
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="tauedge-capacity-") as root, contextlib.ExitStack() as stack:
        back = udp_socket(stack, HOST)
        done = threading.Event()
        runner = threading.Thread(target=udp_backend, args=(back, done), daemon=True)
        runner.start()
        stack.callback(runner.join)
        stack.callback(done.set)
        ports = origins(stack)
        path = Path(root) / "node.toml"
        log = Path(root) / "node.log"
        backend_port = back.getsockname()[1]
        configure(path, ports[0], backend_port)
        with log.open("wb") as sink:
            node = subprocess.Popen([binary, "run", "-c", path], stdout=sink, stderr=sink)
        try:
            exercise(node, log, path, ports, backend_port, args.cycles, args.reloads)
            node.terminate()
            require(node.wait(timeout=8) == 0, "unclean shutdown")
        finally:
            if node.poll() is None:
                node.kill()
                node.wait(timeout=5)
    print("PASS UDP admission, reload isolation, descriptor reclamation and recovery")


if __name__ == "__main__":
    main()
