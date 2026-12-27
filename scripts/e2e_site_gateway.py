"""Share one TCP/UDP port between standalone EDGE and WAVE using the site examples."""
import argparse
import concurrent.futures
import contextlib
import http.server
import os
from pathlib import Path
import re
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


def anytls_certificate(directory):
    # The sample website certificate only covers localhost and loopback IPs. Give
    # the AnyTLS test client its own trust anchor for the second SNI route.
    config = directory / 'proxy.cnf'
    config.write_text('''[req]
distinguished_name=dn
x509_extensions=server
[dn]
[server]
subjectAltName=DNS:proxy.example.org
extendedKeyUsage=serverAuth
''', encoding='utf-8')
    subprocess.run(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout',
                    '-out', 'tls/proxy.key'], cwd=directory, check=True, timeout=10)
    subprocess.run(['openssl', 'req', '-config', config, '-new', '-x509', '-key', 'tls/proxy.key',
                    '-subj', '/CN=proxy.example.org', '-days', '1', '-sha256', '-out', 'tls/proxy.pem'],
                   cwd=directory, check=True, timeout=10)


def exercise(edge, wave, directory, origin):
    for binary, expected in ((edge, 'tauedge gateway'), (wave, 'tauwave wave tide tun')):
        features = subprocess.check_output([binary, '--features'], text=True, timeout=10).strip()
        if features != expected:
            raise RuntimeError(f'expected {expected}, got {features}')

    shutil.copytree(test.TLS, directory / 'tls')
    anytls_certificate(directory)
    front, site, proxy, shared, tcp_client, udp_client = test.ports(6)
    with socket.socket(type=socket.SOCK_DGRAM) as reserved, socket.socket(type=socket.SOCK_DGRAM) as backend:
        reserved.bind((test.HOST, front))
        backend.bind((test.HOST, 0))
        quic = backend.getsockname()[1]

    # Start the shipped examples with private ports and an identity for each SNI.
    ports = {18443: front, 18444: site, 18445: proxy, 18446: shared, 18447: quic, 8080: origin}

    def example(name):
        text = (test.TLS.parent / (name + '.toml')).read_text(encoding='utf-8')
        return re.sub(r'\b(1844[3-7]|8080)\b', lambda match: str(ports[int(match[0])]), text)

    gateway = test.fixture(directory, 'gateway', example('site-and-gateway'))
    wave_config = example('site-wave').replace('tls/example.pem', 'tls/proxy.pem', 1)
    server = test.fixture(directory, 'server', wave_config.replace('tls/example.key', 'tls/proxy.key', 1))
    curl = os.environ.get('CURL_BIN', 'curl')
    features = subprocess.check_output([curl, '-V'], text=True, timeout=10).split()
    website = ['--noproxy', '*', '--cacert', str(directory / 'tls/example-ca.pem')]
    url = f'https://localhost:{front}'

    def check(args, address, path, version=None):
        data = subprocess.check_output([curl, '-4fsS', '--max-time', '10', '-D', '-', *args, address + path])
        headers, _, body = data.partition(b'\r\n\r\n')
        if body != path.encode():
            raise RuntimeError(f'unexpected response for {path}: {data[:512]!r}')
        if version and not headers.startswith(f'HTTP/{version} 200'.encode()):
            raise RuntimeError(f'unexpected HTTP version for {path}: {headers!r}')
        if version in ('1.1', '2') and f'alt-svc: h3=":{front}"'.encode() not in headers.lower():
            raise RuntimeError(f'missing HTTP/3 advertisement on {front}: {headers!r}')

    def rejected(path, *args):
        # The HTTP origin answers GET with 200 and an unexpected POST with 501.
        status = subprocess.check_output([curl, '-4sS', '--max-time', '10', *website, *args,
                                          '-o', os.devnull, '-w', '%{http_code}', url + path], text=True)
        if status != '404':
            raise RuntimeError(f'unexpected status for {path}: {status}')

    https = (website + ['--http1.1'], url, '/site', '1.1')
    with node(edge, gateway, front):
        check(*https)
        rejected('/private', '--http1.1', '-H', 'Host: other.example')
        with node(wave, server, proxy), contextlib.ExitStack() as clients:
            requests = [https]
            if 'HTTP2' in features:
                requests.append((website + ['--http2'], url, '/site-h2', '2'))
            if 'HTTP3' in features:
                rejected('/private', '--http3-only', '-H', 'Host: other.example')
                rejected('/auth', '--http3-only', '-X', 'POST', '-H', 'Host: hysteria',
                         '-H', 'Hysteria-Auth: invalid')
                requests.append((website + ['--http3-only'], url, '/site-h3?q=1', '3'))
            else:
                print('SKIP curl lacks HTTP/3. Use CURL_BIN with HTTP3 support or run TestWaveSharedHTTP3.')
            for protocol, port, password, name, ca in [
                    ('anytls', tcp_client, 'change-me-tcp', 'proxy.example.org', 'proxy.pem'),
                    ('hysteria2', udp_client, 'change-me-udp', 'localhost', 'example-ca.pem')]:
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
server_name = "{name}"
certificate_path = "tls/{ca}"
''')
                clients.enter_context(node(wave, config, port))
                requests.append((['--noproxy', '', '-x', f'socks5h://127.0.0.1:{port}'],
                                 f'http://127.0.0.1:{origin}', '/' + protocol))
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(requests)) as pool:
                futures = [pool.submit(check, *request) for request in requests]
                for future in futures:
                    future.result()
        # Only the TCP site stays available when WAVE stops.
        check(*https)
    print('PASS independent EDGE and WAVE on one TCP/UDP port:', ', '.join(r[2] for r in requests))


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
