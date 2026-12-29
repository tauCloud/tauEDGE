"""Bounded loopback workload for the real managed gateway, including live origin changes."""
from collections import Counter
from contextlib import ExitStack
import math
import socket
import socketserver
import threading
import time

from bench_download import HOST, exact
from bench_gateway import Echo, TCP
from e2e_components import ports


class Reflect(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request as peer:
            peer.settimeout(10)
            peer.sendall(self.server.server_address[1].to_bytes(2, "big"))
            while data := peer.recv(65536):
                peer.sendall(data)


class Traffic:
    def __init__(self, stack: ExitStack, clients, sustained=False):
        self.sustained = sustained
        self.clients = clients
        self.tcp, = ports(1)
        with socket.socket(type=socket.SOCK_DGRAM) as probe:
            probe.bind((HOST, 0))
            self.udp = probe.getsockname()[1]
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.errors = []
        self.totals = dict(bytes=0, probes=0, datagrams=0)
        self.timings = Counter()
        self.maximum = 0.0
        self.progress = set()
        self.origins = []
        for kind, handler in [(TCP, Reflect), (TCP, Reflect), (socketserver.UDPServer, Echo)]:
            server = stack.enter_context(kind((HOST, 0), handler))
            self.origins.append(server.server_address[1])
            threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
            stack.callback(server.shutdown)

    def config(self, revision):
        return self.origins[revision % 2], f'''
[[inbound]]
tag = "echo"
type = "udp"
listen = "{HOST}:{self.udp}"
target = "{HOST}:{self.origins[2]}"
'''

    def record(self, key, size, start, index=None):
        with self.lock:
            self.totals[key] += size
            if index is not None:
                self.progress.add(index)
            # Use 10 us buckets through 100 ms, then 1 ms buckets.
            # Keep the exact maximum without retaining every observation.
            ms = 1000 * (time.monotonic() - start)
            self.maximum = max(ms, self.maximum)
            self.timings[math.ceil(ms * 100) if ms <= 100 else math.ceil(ms)*100] += 1

    def connect(self):
        sock = socket.create_connection((HOST, self.tcp), timeout=4)
        try:
            origin = int.from_bytes(exact(sock, 2), "big")
            if origin not in self.origins[:2]:
                raise RuntimeError("unknown origin")
            return sock, origin
        except BaseException:
            sock.close()
            raise

    def check_route(self, revision):
        sock, origin = self.connect()
        sock.close()
        if origin != self.origins[revision % 2]:
            raise RuntimeError("new connection used stale origin after applied receipt")

    def worker(self, index):
        try:
            if index == -2:
                with socket.socket(type=socket.SOCK_DGRAM) as sock:
                    sock.connect((HOST, self.udp))
                    sock.settimeout(4)
                    while not self.stop.is_set():
                        start = time.monotonic()
                        data = time.monotonic_ns().to_bytes(8, "big") + bytes(1192)
                        sock.send(data)
                        if sock.recv(1201) != data:
                            raise RuntimeError("UDP payload mismatch")
                        self.record("datagrams", 1, start)
                        self.stop.wait(.005 if self.sustained else .05)
            elif index == -1:
                while not self.stop.is_set():
                    start = time.monotonic()
                    sock, _ = self.connect()
                    sock.close()
                    self.record("probes", 1, start)
                    self.stop.wait(.01 if self.sustained else .1)
            else:
                sock, _ = self.connect()
                with sock:
                    # Keep each stream open across every reload and election.
                    # Sustained mode is paced only by the verified echo.
                    block = bytes([index]) * 32760
                    while not self.stop.is_set():
                        start = time.monotonic()
                        data = time.monotonic_ns().to_bytes(8, "big") + block
                        sock.sendall(data)
                        if exact(sock, len(data)) != data:
                            raise RuntimeError("TCP payload mismatch")
                        self.record("bytes", len(data), start, index)
                        if not self.sustained:
                            self.stop.wait(.005 if (start - self.started) % 60 < 3 else .1)
        except Exception as error:
            if not self.stop.is_set():
                self.errors.append(f"worker {index}: {error}")
                self.stop.set()

    def start(self, stack):
        self.last = self.started = time.monotonic()
        self.workers = [threading.Thread(target=self.worker, args=(i,), daemon=True)
                        for i in range(-2, self.clients)]
        for thread in self.workers:
            thread.start()
        stack.callback(self.close)

    def close(self):
        self.stop.set()
        for thread in self.workers:
            thread.join(timeout=5)

    def report(self):
        with self.lock:
            if self.errors:
                raise RuntimeError(str(self.errors))
            now = time.monotonic()
            elapsed = now - self.last
            self.last = now
            timings, self.timings = self.timings, Counter()
            maximum, self.maximum = self.maximum, 0.0
            transferred = self.totals["bytes"]
            if len(self.progress) != self.clients:
                raise RuntimeError(f"no TCP progress for workers {sorted(set(range(self.clients)) - self.progress)}")
            self.progress.clear()
            if transferred == 0 or not timings:
                raise RuntimeError("load stopped making progress")
            self.totals["bytes"] = 0
            count = sum(timings.values())
            rank = math.ceil(.95 * count)
            for bucket, size in sorted(timings.items()):
                rank -= size
                if rank <= 0:
                    break
            return dict(operations=count, window_seconds=round(elapsed, 3), verified_bytes=transferred,
                        echo_mib_s=round(transferred / (1024**2 * elapsed), 3),
                        operation_p95_ms=min(bucket / 100, round(maximum, 3)),
                        operation_max_ms=round(maximum, 3), total_probes=self.totals["probes"],
                        total_datagrams=self.totals["datagrams"], errors=0)
