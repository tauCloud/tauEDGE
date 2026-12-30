#!/usr/bin/env python3
"""Measure aggregate SOCKS downloads over loopback with the same sing-box client for every server."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time

HOST = "127.0.0.1"
TLS = Path(__file__).resolve().parents[1] / "examples" / "tls"
BLOCK = b"Z" * (256 * 1024)
UUID = "fa925c66-523d-42d4-930d-362df18484c1"


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise RuntimeError("unexpected EOF")
        data.extend(part)
    return data


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        for _ in range(int.from_bytes(exact(self.request, 4), "big")):
            self.request.sendall(BLOCK)


class Source(socketserver.ThreadingTCPServer):
    request_queue_size = 32
    daemon_threads = True


def free_port(udp=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


class StartupError(RuntimeError):
    def __init__(self, binary, code, log):
        # Never include raw debug lines or configuration values in evidence.
        log.seek(0)
        output = log.read(65536).lower()
        reason = "unknown"
        if b"address already in use" in output:
            reason = "address_in_use"
        elif b"bind failed" in output or b"failed to bind" in output:
            reason = "bind_failed"
        elif b"permission denied" in output:
            reason = "permission_denied"
        elif b"invalid configuration" in output or b"configuration error" in output:
            reason = "configuration"
        name = Path(binary).name
        self.details = dict(program=name, exit_code=code, reason=reason)
        super().__init__(f"{name} stopped during startup (exit={code}, reason={reason})")


@contextmanager
def run(binary, config, *, diagnostic_log=None):
    with tempfile.TemporaryDirectory(prefix="edge-download-") as directory:
        path = Path(directory) / ("node.json" if isinstance(config, dict) else "node.toml")
        path.write_text(json.dumps(config) if isinstance(config, dict) else config)
        with (diagnostic_log.open("w+b") if diagnostic_log else tempfile.TemporaryFile()) as log:
            proc = subprocess.Popen([binary, "run", "-c", path], stdout=log, stderr=log)
            try:
                time.sleep(0.4)
                if proc.poll() is not None:
                    raise StartupError(binary, proc.returncode, log)
                yield proc
            except StartupError:
                raise
            except Exception:
                if diagnostic_log is None:
                    log.seek(0)
                    print(log.read().decode(errors="replace")[-1600:], file=sys.stderr)
                raise
            finally:
                running = proc.poll() is None
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                if running and proc.returncode:
                    raise RuntimeError(f"{binary} exited with status {proc.returncode}")


def configs(proto, server, local, sing_server):
    account = {"uuid": UUID} if proto == "vless" else {"password": "test-download"}
    cert = dict(certificate_path=str(TLS / "example.pem"), key_path=str(TLS / "example.key"))
    trust = dict(enabled=True, server_name="localhost", certificate_path=str(TLS / "example-ca.pem"))
    client = dict(log=dict(level="warn"), inbounds=[dict(type="mixed", listen=HOST, listen_port=local)],
                  outbounds=[dict(type=proto, server=HOST, server_port=server, tls=trust, **account)])
    if sing_server:
        inbound = dict(type=proto, listen=HOST, listen_port=server, users=[dict(name="test", **account)],
                       tls=dict(enabled=True, **cert))
        return dict(log=dict(level="warn"), inbounds=[inbound], outbounds=[dict(type="direct")]), client
    listen = f"{HOST}:{server}" + ("/udp" if proto == "hysteria2" else "")
    config = ('[node]\nid="download"\nroles=["server"]\n[[inbound]]\ntag="test"\n'
              f'type="{proto}"\nlisten="{listen}"\n[[inbound.users]]\nname="test"\n')
    for table, fields in [("", account), ("[inbound.tls]\n", cert)]:
        config += table + "".join(f"{key}={json.dumps(value)}\n" for key, value in fields.items())
    return config + '[[outbound]]\ntag="direct"\ntype="direct"\n', client


def trial(local, origin, concurrency, mib):
    # Complete SOCKS setup first, then transfer the same total byte count at both concurrencies.
    def mark_start():
        nonlocal begin
        begin = time.perf_counter()

    begin = 0.0
    start = threading.Barrier(concurrency + 1, action=mark_start, timeout=20)
    blocks = mib * 4 // concurrency

    def download():
        with socket.create_connection((HOST, local), timeout=20) as sock:
            sock.sendall(b"\x05\x01\x00")
            if exact(sock, 2) != b"\x05\x00":
                raise RuntimeError("SOCKS handshake failed")
            sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + origin.to_bytes(2, "big"))
            reply = exact(sock, 4)
            if reply[:3] != b"\x05\x00\x00" or reply[3] not in (1, 4):
                raise RuntimeError(f"SOCKS connect failed {reply!r}")
            exact(sock, 6 if reply[3] == 1 else 18)
            buf = bytearray(len(BLOCK))
            start.wait()
            sock.sendall(blocks.to_bytes(4, "big"))
            left = blocks * len(BLOCK)
            while left:
                n = sock.recv_into(buf)
                if not n or n > left or buf[0] != BLOCK[0] or buf[n - 1] != BLOCK[-1]:
                    raise RuntimeError(f"invalid download with {left} bytes remaining")
                left -= n

    with ThreadPoolExecutor(concurrency) as pool:
        tasks = [pool.submit(download) for _ in range(concurrency)]
        def unblock(task):
            if task.exception() is not None:
                start.abort()
        for task in tasks:
            task.add_done_callback(unblock)
        try:
            start.wait()
        except threading.BrokenBarrierError:
            for task in tasks:
                if task.done() and task.exception() and not isinstance(task.exception(), threading.BrokenBarrierError):
                    task.result()
            raise
        for task in tasks:
            task.result()
        return mib / (time.perf_counter() - begin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tauwave", type=Path)
    parser.add_argument("sing_box", type=Path)
    parser.add_argument("--baseline", type=Path, help="previous release build for comparison")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--rounds", type=int, default=1,
                        help="alternate server order and pool the samples across this many rounds")
    args = parser.parse_args()
    if args.runs < 1 or args.rounds < 1:
        parser.error("--runs and --rounds must be positive")
    servers = [("sing-box", args.sing_box), ("tauwave", args.tauwave)]
    if args.baseline:
        servers.insert(1, ("baseline", args.baseline))
    with Source((HOST, 0), Origin) as host:
        threading.Thread(target=host.serve_forever, daemon=True).start()
        try:
            print("protocol server concurrency median_MiB/s samples", flush=True)
            results = {}
            for index in range(args.rounds):
                order = servers if index % 2 == 0 else servers[::-1]
                for proto in ("vless", "anytls", "hysteria2"):
                    for name, binary in order:
                        port = free_port(proto == "hysteria2")
                        local = free_port()
                        while local == port:
                            local = free_port()
                        server, client = configs(proto, port, local, name == "sing-box")
                        print(f"round {index + 1}: {proto} {name}", file=sys.stderr, flush=True)
                        with run(binary.resolve(), server), run(args.sing_box.resolve(), client):
                            for n in (1, 8):
                                trial(local, host.server_address[1], n, 8)
                                mib = 64 if proto == "hysteria2" else 256
                                samples = [round(trial(local, host.server_address[1], n, mib), 2)
                                           for _ in range(args.runs)]
                                results.setdefault((proto, name, n), []).extend(samples)
            for (proto, name, n), samples in results.items():
                print(proto, name, n, statistics.median(samples), samples, flush=True)
        finally:
            host.shutdown()


if __name__ == "__main__":
    main()
