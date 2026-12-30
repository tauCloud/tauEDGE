#!/usr/bin/env python3
"""Loopback gateway matrix. Measure TCP setup, sustained aggregate goodput, UDP RTT and cluster updates."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import functools
import json
import math
import platform
from pathlib import Path
import socket
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_download import BLOCK, HOST, exact, run
from e2e_cluster import fixture, snapshot, start, successful, wait
from e2e_components import ports
from tide_peer import PROFILES, peer
sys.path.pop(0)

clock = time.perf_counter
MIB = 1024 * 1024


@functools.lru_cache(None)
def expected(count):
    crc = 0
    for _ in range(count):
        crc = zlib.crc32(BLOCK, crc)
    return crc


def send(sock, count):
    for _ in range(count):
        sock.sendall(BLOCK)


def receive(sock, count):
    left, crc = len(BLOCK) * count, 0
    buf = memoryview(bytearray(len(BLOCK)))
    while left:
        n = sock.recv_into(buf, min(left, len(buf)))
        if not n:
            raise RuntimeError(f"short transfer, missing {left} bytes")
        crc = zlib.crc32(buf[:n], crc)
        left -= n
    if crc != expected(count):
        raise RuntimeError("payload checksum mismatch")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(60)
        mode = exact(sock, 1)
        sock.sendall(b"!")
        if mode == b"P":
            return
        count = int.from_bytes(exact(sock, 4), "big")
        if mode == b"D":
            send(sock, count)
        elif mode == b"U":
            receive(sock, count)
            sock.sendall(b"!")


class TCP(socketserver.ThreadingTCPServer):
    request_queue_size = 128
    daemon_threads = True


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if observe := getattr(self.server, "observe", None):
            observe(data)
        sock.sendto(data, self.client_address)


@contextmanager
def origin(observe_udp=None):
    with TCP((HOST, 0), Handler) as tcp, socketserver.UDPServer((HOST, 0), Echo) as udp:
        udp.observe = observe_udp
        for server in (tcp, udp):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield tcp.server_address[1], udp.server_address[1]
        finally:
            tcp.shutdown()
            udp.shutdown()


def ping(port, timeout=8, trace=None):
    begin = clock()
    phase = "connect"
    with socket.socket() as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((HOST, port))
            if trace is not None:
                trace.update(local_port=sock.getsockname()[1], connect_us=round((clock()-begin)*1e6))
            phase = "send"
            sock.sendall(b"P")
            phase = "receive"
            reply = exact(sock, 1)
            phase = "validate"
            if reply != b"!":
                raise RuntimeError("invalid probe")
            phase = "complete"
            return (clock() - begin) * 1000
        except (OSError, RuntimeError) as exc:
            if trace is not None:
                if "local_port" not in trace:
                    try:
                        trace["local_port"] = sock.getsockname()[1]
                    except OSError:
                        trace["local_port"] = 0
                trace.update(errno=getattr(exc, "errno", None), error_type=type(exc).__name__)
            raise
        finally:
            if trace is not None:
                trace.update(phase=phase, elapsed_us=round((clock()-begin)*1e6), timeout_ms=round(timeout*1000))


def datagrams(port, samples):
    durations = []
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.connect((HOST, port))
        sock.settimeout(5)
        for i in range(samples + 1):
            data = i.to_bytes(4, "big") + BLOCK[:1196]
            begin = clock()
            sock.send(data)
            if sock.recv(1201) != data:
                raise RuntimeError("UDP echo mismatch")
            if i:
                durations.append((clock() - begin) * 1000)
    return durations


def bulk(port, clients, mib, mode, timing=None):
    count, remainder = divmod(mib * MIB, len(BLOCK) * clients)
    if remainder or count < 1:
        raise ValueError("total size must be a whole number of 256 KiB blocks per client")
    expected(count)
    times = []
    ready = threading.Barrier(clients, action=lambda: times.append(clock()), timeout=30)

    def worker(_):
        try:
            with socket.create_connection((HOST, port), timeout=60) as sock:
                sock.sendall(mode)
                if exact(sock, 1) != b"!":
                    raise RuntimeError("missing acknowledgement")
                ready.wait()
                sock.sendall(count.to_bytes(4, "big"))
                if mode == b"D":
                    receive(sock, count)
                else:
                    send(sock, count)
                    if exact(sock, 1) != b"!":
                        raise RuntimeError("upload checksum not confirmed")
                return clock()
        except Exception:
            ready.abort()
            raise

    start = clock()
    with ThreadPoolExecutor(clients) as pool:
        end = max(pool.map(worker, range(clients)))
    if timing is not None:
        timing.update(setup_ms=round((times[0] - start) * 1000, 3),
                      end_to_end_mib_s=round(mib / (end - start), 4))
    return mib / (end - times[0])


def metrics(values):
    return {"p50": round(statistics.median(values), 3),
            "p95": round(sorted(values)[math.ceil(.95 * len(values)) - 1], 3),
            "samples": [round(x, 3) for x in values]}


class Listeners(NamedTuple):
    tcp: int
    udp: int
    proxy: int
    management: int
    site: int


def listeners(profile):
    # Hold all reservations together until the full fixture has been assigned.
    # The management API and the REALITY TLS site also listen on loopback.
    with ExitStack() as stack:
        selected = set()

        def reserve(kind):
            while True:
                sock = stack.enter_context(socket.socket(type=kind))
                sock.bind((HOST, 0))
                port = sock.getsockname()[1]
                if port not in selected:
                    selected.add(port)
                    return port

        return Listeners(reserve(socket.SOCK_STREAM), reserve(socket.SOCK_DGRAM),
                         reserve(socket.SOCK_DGRAM if profile == "hysteria2" else socket.SOCK_STREAM),
                         reserve(socket.SOCK_STREAM), reserve(socket.SOCK_STREAM))


@contextmanager
def gateway(args, root, profile, endpoints, observe=None, management=None, logs=None, *, binds=None):
    if profile == "raw":
        yield endpoints
        return
    with ExitStack() as stack:
        binds = binds or listeners(profile)
        tcp, udp, proxy = binds.tcp, binds.udp, binds.proxy
        conf = '[node]\nid = "bench"\nservices = ["gateway"]\n[log]\nlevel = "error"\n'
        if logs:
            conf = conf.replace('level = "error"', 'level = "debug"')
        if management:
            conf += management
        for kind, bind, dest in zip(("tcp", "udp"), (tcp, udp), endpoints):
            conf += f'''[[inbound]]
tag = "{kind}"
type = "{kind}"
listen = "{HOST}:{bind}"
target = "{HOST}:{dest}"
'''
        if profile != "direct":
            relay = stack.enter_context(peer(args.wave, root, profile, proxy, site_port=binds.site))
            server = relay.server.read_text()
            if logs:
                server += '\n[log]\nlevel = "debug"\n'
            wave = stack.enter_context(run(args.wave, server, diagnostic_log=logs and logs["wave"]))
            conf += relay.outbound
        edge = stack.enter_context(run(args.edge, conf, diagnostic_log=logs and logs["edge"]))
        if observe:
            observe(edge, wave if profile != "direct" else None, proxy)
        yield tcp, udp


def cluster(args, root, count):
    branch, target = fixture(root, count)
    sources = [root / f"{name}.snapshot" for name in "abc"[:count]]

    def publish(revision, kib):
        head = snapshot(revision) + "#"
        data = head + "x" * (kib * 1024 - len(head))
        for source in sources:
            source.write_text(data)
        return data

    with ExitStack() as stack:
        publish(1, 1)
        for path in sources:
            start(stack, args.edge, "serve", path.with_suffix(".toml"))
        wait(lambda: successful(args.edge, branch), 20)
        rev = 1
        for size in (0, 4, 128):
            times = []
            for _ in range(args.samples):
                if size:
                    rev += 1
                    data = publish(rev, size)
                begin = clock()
                if not successful(args.edge, branch):
                    raise RuntimeError("sync failed")
                times.append((clock() - begin) * 1000)
                if size and target.read_text() != data:
                    raise RuntimeError("wrong snapshot")
            emit(centers=count, update_kib=size, sync_ms=metrics(times))


def emit(**fields):
    print(json.dumps(fields), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True, help="release tauedge built with --tide=y")
    parser.add_argument("--wave", type=Path, required=True)
    parser.add_argument("--mib", type=int, default=64, help="aggregate per run and direction")
    parser.add_argument("--clients", type=int, nargs="+", default=[1, 8, 32])
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--samples", type=int, default=30)
    profiles = ["raw", "direct", *PROFILES, "cluster"]
    parser.add_argument("--profiles", choices=profiles, nargs="+", default=profiles)
    args = parser.parse_args()
    if min(args.runs, args.samples, args.mib, *args.clients) < 1:
        parser.error("counts must be positive")
    emit(host=platform.system(), release=platform.release(), arch=platform.machine(),
         mib=args.mib, runs=args.runs, samples=args.samples,
         edge=subprocess.check_output([args.edge, "--features"], text=True).strip())
    with tempfile.TemporaryDirectory() as work, origin() as endpoints:
        root = Path(work)
        for profile in args.profiles:
            if profile == "cluster":
                for count in (1, 3):
                    directory = root / str(count)
                    directory.mkdir()
                    cluster(args, directory, count)
                continue
            with gateway(args, root, profile, endpoints) as (tcp, udp):
                cold = ping(tcp)
                emit(profile=profile, first_ms=round(cold, 3),
                     tcp_ms=metrics([ping(tcp) for _ in range(args.samples)]),
                     udp_ms=metrics(datagrams(udp, args.samples)))
                for clients in args.clients:
                    down, up = [], []
                    for _ in range(args.runs):
                        down.append(bulk(tcp, clients, args.mib, b"D"))
                        up.append(bulk(tcp, clients, args.mib, b"U"))
                    emit(profile=profile, clients=clients, down_mib_s=metrics(down), up_mib_s=metrics(up))


if __name__ == "__main__":
    main()
