#!/usr/bin/env python3
"""Check effective wildcard bindings with TCP and UDP round trips on both loopbacks."""

import argparse
import sys
import re
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path


def exercise(binary, config, host, node, override, families, interface=None):
    with ExitStack() as stack:
        origins = {}
        content = '[node]\nid="dual"\nservices=["gateway"]\n' + node + '\n'
        for kind, protocol in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
            sock = stack.enter_context(socket.socket(socket.AF_INET, protocol))
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(3)
            if kind == "tcp":
                sock.listen()
            origins[kind] = sock
            content += f'''[[inbound]]
tag="{kind}"
type="{kind}"
listen="{host}:0"
target="127.0.0.1:{sock.getsockname()[1]}"
{override}
'''
        if interface:
            content += f'\n[[outbound]]\ntag="direct"\ntype="direct"\nbind_interface="{interface}"\n'
        config.write_text(content)
        log = config.with_suffix(".log")
        process = subprocess.Popen([binary, "run", "-c", config], stdout=stack.enter_context(log.open("wb")),
                                   stderr=subprocess.STDOUT)
        try:
            for _ in range(300):
                ports = dict(re.findall(r"(tcp|udp) inbound listening on [^\s]+:(\d+)", log.read_text()))
                if len(ports) == 2 or process.poll() is not None:
                    break
                time.sleep(0.01)
            if len(ports) != 2:
                raise RuntimeError(log.read_text())
            for family, addr in ((4, "127.0.0.1"), (6, "::1")):
                try:
                    client = socket.create_connection((addr, int(ports["tcp"])), timeout=2)
                except ConnectionRefusedError:
                    if family in families:
                        raise
                else:
                    with client:
                        if family not in families:
                            raise AssertionError("unexpected TCP binding")
                        client.sendall(b'x')
                        with origins["tcp"].accept()[0] as upstream:
                            upstream.settimeout(2)
                            upstream.sendall(upstream.recv(1))
                            if client.recv(1) != b'x':
                                raise AssertionError("TCP echo mismatch")
                with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(2)
                    udp.sendto(b'x', (addr, int(ports["udp"])))
                    origins["udp"].settimeout(2 if family in families else 0.15)
                    try:
                        data, source = origins["udp"].recvfrom(10)
                    except socket.timeout:
                        if family in families:
                            raise
                        continue
                    if family not in families:
                        raise AssertionError("unexpected UDP binding")
                    origins["udp"].sendto(data, source)
                    if udp.recv(10) != b'x':
                        raise AssertionError("UDP echo mismatch")
        finally:
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tauedge", type=Path)
    binary = parser.parse_args().tauedge.resolve(strict=True)
    features = subprocess.check_output([binary, "--features"], text=True, timeout=10).strip()
    if features != "tauedge gateway":
        raise RuntimeError(f"expected standalone gateway, got {features}")
    with tempfile.TemporaryDirectory() as directory:
        for address, family in (("0.0.0.0", 4), ("[::]", 6)):
            for node, local, allowed in [("", "", {4, 6}), ("dual_stack=false", "", {family}),
                                         ("dual_stack=false", "dual_stack=true", {4, 6}),
                                         ("", "dual_stack=false", {family})]:
                exercise(binary, Path(directory) / "node.toml", address, node, local, allowed)
        for address, family in (("127.0.0.1", 4), ("[::1]", 6)):
            exercise(binary, Path(directory) / "node.toml", address, "", "", {family})
        print("10 binding policies passed for TCP and UDP")
        if sys.platform == "darwin":
            exercise(binary, Path(directory) / "node.toml", "[::]", "", "", {4, 6}, interface="lo0")
            print("PASS PACE dual-stack UDP interface binding via lo0")
