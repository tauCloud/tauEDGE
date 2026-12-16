"""Exercise the combined site and proxy sample using only loopback services."""
import concurrent.futures
import contextlib
import http.server
import re
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', str(len(self.path)))
        self.end_headers()
        self.wfile.write(self.path.encode())


@contextlib.contextmanager
def node(path, config, port):
    path.write_text(config)
    with subprocess.Popen([sys.argv[1], 'run', '-c', path]) as proc:
        try:
            for _ in range(200):
                assert proc.poll() is None
                try:
                    socket.create_connection(('127.0.0.1', port), timeout=.5).close()
                    break
                except ConnectionRefusedError:
                    time.sleep(.025)
            yield
        finally:
            proc.terminate()
            try:
                assert proc.wait(timeout=5) == 0
            except subprocess.TimeoutExpired:
                proc.kill()
                raise


def main(directory, origin):
    root = Path(__file__).resolve().parents[1] / 'examples'
    config = (root / 'site-and-gateway.toml').read_text().replace('"tls/', f'"{root}/tls/')
    with contextlib.ExitStack() as stack:
        reserve = contextlib.ExitStack()
        with reserve:
            ports = []
            for _ in range(5):
                s = reserve.enter_context(socket.socket())
                s.bind(('127.0.0.1', 0))
                ports.append(s.getsockname()[1])
            datagram = reserve.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            datagram.bind(('127.0.0.1', ports[0]))
        front = ports[0]
        mapping = dict(zip(('18443', '18444', '18445'), map(str, ports)))
        config = re.sub(r'(?<=:)1844[345]\b', lambda m: mapping[m[0]], config)
        config = config.replace('127.0.0.1:8080', f'127.0.0.1:{origin.server_port}')
        stack.enter_context(node(directory / 'site.toml', config, front))
        requests = [(['--noproxy', '*', '--cacert', str(root / 'tls/example-ca.pem'),
                      '--resolve', f'localhost:{front}:127.0.0.1'], f'https://localhost:{front}', '/site')]
        for protocol, port, password, tls in [
                # Only the local test certificate lacks the proxy SNI.
                ('anytls', ports[3], 'change-me-tcp', 'server_name="proxy.example.org"\ninsecure=true'),
                ('hysteria2', ports[4], 'change-me-udp',
                 f'server_name="localhost"\ncertificate_path="{root}/tls/example-ca.pem"')]:
            config = f'''[node]
id="{protocol}"
roles=["client"]
[[inbound]]
tag="local"
type="mixed"
listen="127.0.0.1:{port}"
[[outbound]]
tag="proxy"
type="{protocol}"
server="127.0.0.1:{front}"
password="{password}"
[outbound.tls]
{tls}
'''
            stack.enter_context(node(directory / (protocol + '.toml'), config, port))
            requests.append((['--noproxy', '', '-x', f'socks5h://127.0.0.1:{port}'],
                             f'http://127.0.0.1:{origin.server_port}', '/' + protocol))

        def check(request):
            args, url, path = request
            data = subprocess.check_output(['curl', '-4fsS', '--max-time', '10', *args, url + path])
            assert data == path.encode(), path

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(check, requests))
    print('PASS HTTPS site, AnyTLS and Hysteria 2 on one numeric port')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            main(Path(tmp), server)
        finally:
            server.shutdown()
