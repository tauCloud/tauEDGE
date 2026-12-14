#!/usr/bin/env python3
"""Linux kernel WireGuard peers talking to tauEDGE in three disposable network namespaces."""

import argparse
import base64
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


INTERNET = ("192.0.2.7", "2001:db8::7")
MTU = 1420
ENDPOINT = "127.0.0.1:51820"
ADDRESSES = {"phone": ("10.23.0.1", "fd23::1"), "laptop": ("10.23.0.2", "fd23::2")}


def run(*args):
    return subprocess.run(args, check=True, timeout=5, text=True, stdout=subprocess.PIPE).stdout.strip()


def configure(binary, root):
    def keypair(name):
        pair = dict(line.split() for line in run(binary, "generate", "wireguard-keypair").splitlines())
        (root / name).write_text(pair["PrivateKey:"] + "\n", encoding="ascii")
        return pair["PublicKey:"]

    public = keypair("server")
    config = f"""[node]
id = "kernel-test"
services = ["vpn", "vnet", "proxy"]
[wireguard]
listen = "{ENDPOINT}/udp"
private_key_file = "server"
mtu = {MTU}
"""
    for name, (v4, v6) in ADDRESSES.items():
        psk = base64.b64encode(secrets.token_bytes(32))
        (root / f"{name}.psk").write_bytes(psk + b"\n")
        config += f"""
[[wireguard.peers]]
account_id = "home"
device_id = "{name}"
address = ["{v4}", "{v6}"]
public_key = "{keypair(name)}"
preshared_key_file = "{name}.psk"
"""
        if name == "phone":
            config += 'egress_tag = "phone-router"\nnode_routes = ["0.0.0.0/0", "::/0"]\n'
    # A reserved test destination port must never fall through to direct when
    # the proxy is down. Port 1 has no listener in this fresh network namespace.
    config += """
[[outbound]]
tag = "internet"
type = "direct"
[[outbound]]
tag = "unavailable"
type = "socks"
server = "127.0.0.1:1"
[route]
final = "internet"
[[route.rules]]
inbound = ["phone-router"]
port = [12345]
outbound = "unavailable"
"""
    (root / "node.toml").write_text(config, encoding="ascii")
    run(binary, "check", "-c", root / "node.toml")
    return public


def wait_for(node, ready, what):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if node.poll() is not None:
            raise RuntimeError(f"tauedge exited before {what} (status {node.returncode})")
        if ready():
            return
        time.sleep(0.1)
    raise TimeoutError(what)


@contextmanager
def server(binary, root):
    log = root / "node.log"
    with log.open("wb") as sink:
        node = subprocess.Popen([binary, "run", "-c", "node.toml"], cwd=root, stdout=sink, stderr=sink)
    try:
        wait_for(node, lambda: b"WireGuard listening" in log.read_bytes(), "WireGuard listener")
        yield node
        if node.poll() is not None:
            raise RuntimeError("tauedge stopped during the test")
        node.terminate()
        if node.wait(timeout=5) != 0:
            raise RuntimeError("tauedge did not shut down cleanly")
    finally:
        if node.poll() is None:
            node.kill()
            node.wait(timeout=5)


def isolate():
    os.unshare(os.CLONE_NEWNET)


@contextmanager
def peer(root, public, name, other):
    # Only create devices in the isolated outer namespace. WireGuard's UDP socket
    # stays there when the interface moves. Each inner namespace sees one peer.
    run("ip", "link", "add", name, "type", "wireguard")
    # The harness is single-threaded. Popen returns after unshare and exec.
    # EOF on this pipe releases the namespace even if the harness exits early.
    with subprocess.Popen(["cat"], stdin=subprocess.PIPE, preexec_fn=isolate) as keeper:
        pid = str(keeper.pid)
        if os.path.samefile(f"/proc/{pid}/ns/net", "/proc/self/ns/net"):
            raise RuntimeError("client network namespace was not isolated")

        def inside(*args):
            return run("nsenter", "--target", pid, "--net", "--", *args)

        run("ip", "link", "set", name, "netns", pid)
        inside("ip", "link", "set", "lo", "up")
        dst4, dst6 = ADDRESSES[other]
        inside("wg", "set", name, "private-key", root / name, "peer", public,
               "preshared-key", root / f"{name}.psk", "endpoint", ENDPOINT,
               "allowed-ips", f"{dst4}/32,{dst6}/128,{INTERNET[0]}/32,{INTERNET[1]}/128", "persistent-keepalive", "1")
        inside("ip", "link", "set", name, "mtu", str(MTU), "up")
        src4, src6 = ADDRESSES[name]
        inside("ip", "-4", "addr", "add", f"{src4}/32", "dev", name)
        inside("ip", "-6", "addr", "add", f"{src6}/128", "dev", name, "nodad")
        inside("ip", "-4", "route", "add", f"{dst4}/32", "dev", name, "src", src4)
        inside("ip", "-6", "route", "add", f"{dst6}/128", "dev", name, "src", src6)
        for ip in INTERNET:
            inside("ip", "route", "add", ip, "dev", name)
        yield inside


def wait_for_handshake(node, public, inside, name):
    def connected():
        key, stamp = inside("wg", "show", name, "latest-handshakes").split()
        return key == public and int(stamp) > 0

    wait_for(node, connected, f"{name} handshake")


def verify(inside, name, other):
    for family, destination, overhead in zip(("-4", "-6"), ADDRESSES[other], (28, 48)):
        # One small packet with padding and one full inner MTU without fragmentation.
        for size in (57, MTU - overhead):
            inside("ping", family, "-n", "-M", "do", "-c", "2", "-i", "0.2", "-W", "2",
                   "-s", str(size), destination)
    print(f"PASS kernel WireGuard {name} -> tauedge -> {other} (IPv4, IPv6, MTU {MTU})")


def verify_exit(phone, laptop):
    # Both endpoints are in the disposable outer namespace. No host routes or external traffic.
    probe = """
import socket, sys
with socket.socket(int(sys.argv[1]), int(sys.argv[2])) as sock:
    sock.settimeout(2)
    sock.connect((sys.argv[3], int(sys.argv[4])))
    sock.sendall(b'userspace')
    if len(sys.argv) == 5 and sock.recv(32) != b'userspace':
        raise RuntimeError("wrong reply")
"""
    for family, ip in zip((socket.AF_INET, socket.AF_INET6), INTERNET):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as target:
                target.settimeout(3)
                target.bind((ip, 0))
                if kind == socket.SOCK_STREAM:
                    target.listen()
                args = (sys.executable, "-I", "-c", probe, str(int(family)), str(int(kind)),
                        ip, str(target.getsockname()[1]))
                # Serve a single request in a child with the already bound socket.
                code = """
import socket, sys
with socket.socket(fileno=int(sys.argv[1])) as sock:
    sock.settimeout(4)
    if sock.type == socket.SOCK_STREAM:
        with sock.accept()[0] as conn:
            conn.settimeout(2)
            conn.sendall(conn.recv(32))
    else:
        data, peer = sock.recvfrom(32)
        sock.sendto(data, peer)
"""
                with subprocess.Popen([sys.executable, "-I", "-c", code, str(target.fileno())],
                                      pass_fds=(target.fileno(),)) as echo:
                    phone(*args)
                    if echo.wait(timeout=5):
                        raise RuntimeError("echo failed")
                if kind == socket.SOCK_DGRAM:
                    laptop(*args, "send-only")
                    target.settimeout(0.3)
                    try:
                        target.recvfrom(32)
                    except TimeoutError:
                        pass
                    else:
                        raise RuntimeError("unauthorized peer used node egress")
        with socket.socket(family, socket.SOCK_DGRAM) as blocked:
            blocked.bind((ip, 12345))
            blocked.settimeout(0.5)
            phone(sys.executable, "-I", "-c", probe, str(int(family)), str(int(socket.SOCK_DGRAM)),
                  ip, "12345", "send-only")
            try:
                blocked.recvfrom(32)
            except TimeoutError:
                pass
            else:
                raise RuntimeError("unavailable SOCKS outbound leaked a direct datagram")
    print("PASS WireGuard node egress: IPv4/IPv6 TCP and UDP, unauthorized peer and failed proxy denied")


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    if sys.platform != "linux" or not hasattr(os, "unshare"):
        parser.error("Linux with Python 3.12+ and network namespace support required")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    signal.alarm(60)
    os.umask(0o077)
    original = os.stat("/proc/self/ns/net")
    isolate()
    if os.path.samestat(original, os.stat("/proc/self/ns/net")) or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected a fresh loopback-only network namespace")
    run("ip", "link", "set", "lo", "up")
    run("ip", "addr", "add", INTERNET[0] + "/32", "dev", "lo")
    run("ip", "-6", "addr", "add", INTERNET[1] + "/128", "dev", "lo", "nodad")
    with tempfile.TemporaryDirectory(prefix="tauedge-kernel-wg-") as directory:
        root = Path(directory)
        public = configure(binary, root)
        with (server(binary, root) as node,
              peer(root, public, "phone", "laptop") as phone,
              peer(root, public, "laptop", "phone") as laptop):
            wait_for_handshake(node, public, phone, "phone")
            wait_for_handshake(node, public, laptop, "laptop")
            verify(phone, "phone", "laptop")
            verify(laptop, "laptop", "phone")
            verify_exit(phone, laptop)
    signal.alarm(0)
    print("PASS kernel WireGuard clean shutdown")


if __name__ == "__main__":
    main()
