"""Exercise the separately packaged PORT, WAVE and EDGE binaries on loopback."""
import argparse
import contextlib
import http.client
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time

TLS = Path(__file__).resolve().parents[1] / 'examples/tls'
HOST = '127.0.0.1'


def ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind((HOST, 0))
        return [sock.getsockname()[1] for sock in sockets]


def check(command, file):
    subprocess.run([command, 'check', '-c', file], check=True, timeout=20)


@contextlib.contextmanager
def launch(command, file):
    check(command, file)
    process = subprocess.Popen([command, 'run', '-c', file])
    try:
        yield process
        if process.poll() is not None:
            raise RuntimeError(f'{command} exited unexpectedly ({process.returncode})')
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise


def exchange(port, udp=False):
    deadline = time.monotonic() + 14
    while True:
        try:
            with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
                sock.settimeout(1)
                sock.connect((HOST, port))
                sock.sendall(b'component-check')
                if sock.recv(128) == b'component-reply':
                    return
        except OSError:
            pass
        if time.monotonic() > deadline:
            raise TimeoutError(f'no reply on {port}')
        time.sleep(.15)


def fixture(root, name, data):
    path = root / (name + '.toml')
    path.write_text(data, encoding='utf-8')
    return path


def exercise(args, root, mode):
    udp = mode == 'udp'
    tide = mode == 'anytls'
    frp = mode == 'frp'
    control, handoff, public, website, proxy, origin = ports(6)
    with contextlib.ExitStack() as stack:
        listener = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
        listener.bind((HOST, origin))
        if not udp:
            listener.listen()
        listener.settimeout(.2)
        stop = threading.Event()

        def echo():
            while not stop.is_set():
                try:
                    if udp:
                        data, client = listener.recvfrom(128)
                        if data == b'component-check':
                            listener.sendto(b'component-reply', client)
                    else:
                        with listener.accept()[0] as client:
                            client.settimeout(1)
                            if client.recv(128) == b'component-check':
                                client.sendall(b'component-reply')
                except OSError:
                    continue

        worker = threading.Thread(target=echo, daemon=True)
        worker.start()
        stack.callback(worker.join, 2)
        stack.callback(stop.set)
        if tide:
            wave = fixture(root, 'wave', f'''[node]
id = "wave"
services = ["proxy"]
[[inbound]]
tag = "private"
type = "anytls"
listen = "127.0.0.1:{proxy}"
[[inbound.users]]
name = "loop"
password = "example-only"
[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
[[outbound]]
tag = "direct"
type = "direct"
''')
            stack.enter_context(launch(args.wave, wave))
        network = 'udp' if udp else 'tcp'
        common = f'''[[tunnel]]
tag = "home"
network = "{network}"
protocol = "{'frp' if frp else 'tauedge'}"
endpoint = "127.0.0.1:{control}"
token_file = "tls/example-tunnel.token"
'''
        server = fixture(root, 'server', common + f'''role = "server"
local = "127.0.0.1:{handoff}"
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
''')
        client = fixture(root, 'client', common + f'''role = "client"
local = "127.0.0.1:{origin}"
ca_file = "tls/example-ca.pem"
server_name = "localhost"
''' + (f'remote_port = {handoff}\n' if frp else '') + (f'''[anytls]
server = "127.0.0.1:{proxy}"
server_name = "localhost"
password_file = "password"
ca_file = "tls/example-ca.pem"
''' if tide else ''))
        running = stack.enter_context(launch(args.server, server))
        stack.enter_context(launch(args.tide_client if tide else args.client, client))
        if args.edge:
            edge = fixture(root, 'edge', f'''[node]
id = "edge"
services = ["gateway"]
[[inbound]]
tag = "published"
type = "{network}"
listen = "127.0.0.1:{public}"
target = "127.0.0.1:{handoff}"
[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:{website}"
files = {{ root = "public", index = "index.html" }}
''')
            stack.enter_context(launch(args.edge, edge))
        target = public if args.edge else handoff
        exchange(target, udp)
        if args.edge:
            conn = http.client.HTTPConnection(HOST, website, timeout=4)
            try:
                conn.request('GET', '/')
                response = conn.getresponse()
                if response.status != 200 or response.read() != b'site':
                    raise RuntimeError('concurrent site unavailable')
            finally:
                conn.close()
        if mode == 'tcp' and hasattr(signal, 'SIGHUP'):
            original = server.read_text()
            server.write_text('invalid = [')
            running.send_signal(signal.SIGHUP)
            time.sleep(.3)
            exchange(target)
            server.write_text(original)
            running.send_signal(signal.SIGHUP)
            time.sleep(.3)
            exchange(target)
        print('PASS', mode, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for arg in ('server', 'client', 'wave', 'tide-client', 'edge'):
        parser.add_argument('--' + arg, type=lambda value: Path(value).resolve(), required=arg in ('server', 'client'))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        shutil.copytree(TLS, root / 'tls')
        (root / 'public').mkdir()
        (root / 'public/index.html').write_bytes(b'site')
        (root / 'password').write_text('example-only')
        for mode in ['tcp', 'udp', 'frp'] + (['anytls'] if args.tide_client and args.wave else []):
            exercise(args, root, mode)
