"""Serve HTTPS and forward AnyTLS and Hysteria 2 to a standalone WAVE on loopback."""
import argparse
import concurrent.futures
import contextlib
import http.server
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace


test = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name('e2e_components.py'))))


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', str(len(self.path)))
        self.end_headers()
        self.wfile.write(self.path.encode())


@contextlib.contextmanager
def node(binary, config, port):
    with test.launch(binary, config) as proc:
        for _ in range(200):
            if proc.poll() is not None:
                raise RuntimeError(f'{binary} exited before listening')
            try:
                socket.create_connection((test.HOST, port), timeout=.5).close()
                break
            except ConnectionRefusedError:
                time.sleep(.025)
        else:
            raise TimeoutError(f'{binary} did not listen on {port}')
        yield


def exercise(edge, wave, directory, origin):
    for binary, expected in ((edge, 'tauedge gateway'), (wave, 'tauwave wave tide tun')):
        features = subprocess.check_output([binary, '--features'], text=True, timeout=10).strip()
        if features != expected:
            raise RuntimeError(f'expected {expected}, got {features}')

    shutil.copytree(test.TLS, directory / 'tls')
    front, site, proxy, tcp_client, udp_client = test.ports(5)
    with socket.socket(type=socket.SOCK_DGRAM) as reserved, socket.socket(type=socket.SOCK_DGRAM) as backend:
        reserved.bind((test.HOST, front))
        backend.bind((test.HOST, 0))
        quic = backend.getsockname()[1]

    # The test certificate covers localhost and 127.0.0.1. The AnyTLS client
    # sends SNI, while HTTPS connects by IP and uses the default route.
    gateway = test.fixture(directory, 'gateway', f'''[node]
id = "gateway"
services = ["gateway"]
[[inbound]]
tag = "front"
type = "tls_passthrough"
listen = "127.0.0.1:{front}"
target = "127.0.0.1:{site}"
routes = [{{host = "localhost", target = "127.0.0.1:{proxy}"}}]
[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:{site}"
target = "127.0.0.1:{origin}"
[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
alpn = ["h2", "http/1.1"]
[[inbound]]
tag = "datagrams"
type = "udp"
listen = "127.0.0.1:{front}"
target = "127.0.0.1:{quic}"
''')
    server = test.fixture(directory, 'server', f'''[node]
id = "proxy-server"
services = ["proxy"]
[[inbound]]
tag = "proxy"
type = "anytls"
listen = "127.0.0.1:{proxy}"
users = [{{name = "alice", password = "change-me-tcp"}}]
[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
[[inbound]]
tag = "quic"
type = "hysteria2"
listen = "127.0.0.1:{quic}/udp"
users = [{{name = "alice", password = "change-me-udp"}}]
[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
''')
    website = (['--noproxy', '*', '--cacert', str(directory / 'tls/example-ca.pem')],
               f'https://127.0.0.1:{front}', '/site')

    def check(request):
        args, url, path = request
        data = subprocess.check_output(['curl', '-4fsS', '--max-time', '10', *args, url + path])
        if data != path.encode():
            raise RuntimeError(f'unexpected response for {path}')

    with node(edge, gateway, front):
        check(website)
        with node(wave, server, proxy), contextlib.ExitStack() as clients:
            requests = [website]
            for protocol, port, password in [
                    ('anytls', tcp_client, 'change-me-tcp'), ('hysteria2', udp_client, 'change-me-udp')]:
                config = test.fixture(directory, protocol, f'''[node]
id = "{protocol}"
services = ["proxy"]
[[inbound]]
tag = "local"
type = "mixed"
listen = "127.0.0.1:{port}"
[[outbound]]
tag = "proxy"
type = "{protocol}"
server = "127.0.0.1:{front}"
password = "{password}"
[outbound.tls]
server_name = "localhost"
certificate_path = "tls/example-ca.pem"
''')
                clients.enter_context(node(wave, config, port))
                requests.append((['--noproxy', '', '-x', f'socks5h://127.0.0.1:{port}'],
                                 f'http://127.0.0.1:{origin}', '/' + protocol))
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                list(pool.map(check, requests))
        # WAVE can stop independently without interrupting website access.
        check(website)
    print('PASS independent EDGE HTTPS, WAVE AnyTLS and Hysteria 2 on one numeric port')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tauedge', type=Path)
    parser.add_argument('tauwave', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer((test.HOST, 0), Origin) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            exercise(args.tauedge.resolve(strict=True), args.tauwave.resolve(strict=True), Path(tmp), server.server_port)
        finally:
            server.shutdown()
