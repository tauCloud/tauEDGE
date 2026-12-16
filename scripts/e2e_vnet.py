"""Independent TLS client, and optionally a native TUN client in an isolated Linux netns."""
import concurrent.futures
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

TLS = Path(__file__).resolve().parents[1] / 'examples' / 'tls'
BIN = Path(sys.argv[1]).resolve()
NETWORK = '10.77.0.0/24'
HOST = '127.0.0.1'
ALPN = 'tau-vnet/1'


def exact(s, size):
    data = bytearray()
    while len(data) < size:
        chunk = s.recv(size - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


def frame(s, packet=b''):
    s.sendall(struct.pack('!H', len(packet)) + packet)


def packet(s):
    return exact(s, struct.unpack('!H', exact(s, 2))[0])


def udp(src, dst, payload, port=12345):
    body = struct.pack('!HHHH', 12345, port, len(payload) + 8, 0) + payload
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, len(body) + 20, 1, 0, 64, 17, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    checksum = sum(struct.unpack('!10H', header))
    while checksum > 65535:
        checksum = (checksum >> 16) + (checksum & 65535)
    return header[:10] + struct.pack('!H', checksum ^ 65535) + header[12:] + body


def login(port, token):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(TLS / 'example-ca.pem'))
    ctx.set_alpn_protocols([ALPN])
    with socket.create_connection((HOST, port), timeout=3) as raw:
        s = ctx.wrap_socket(raw, server_hostname='localhost')
    try:
        assert s.selected_alpn_protocol() == ALPN
        nonce = exact(s, 32)
        data = f'{ALPN}/{NETWORK}/'.encode() + nonce
        s.sendall(hmac.new(token, data, hashlib.sha256).digest())
        return s, socket.inet_ntoa(exact(s, 4))
    except BaseException:
        s.close()
        raise


def refused(port, token):
    try:
        s, _ = login(port, token)
    except (EOFError, ConnectionResetError, ssl.SSLEOFError):
        return
    s.close()
    raise AssertionError('unexpected admission')


@contextlib.contextmanager
def start(directory, action, settings):
    path = directory / (action + '.json')
    path.write_text(json.dumps(settings))
    with subprocess.Popen([BIN, 'vnet', action, path]) as proc:
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            assert code == 0, (action, code)


def test_hub(port, alice, bob):
    refused(port, secrets.token_bytes(32))
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        (a, first), (b, second) = pool.map(lambda _: login(port, alice), range(2))
    c, other = login(port, bob)
    with a, b, c:
        assert sorted((first, second)) == ['10.77.0.11', '10.77.0.12']
        assert other == '10.77.0.11'
        refused(port, alice)
        # A heartbeat is a barrier on one reader/writer, including all earlier sends.
        frame(c, udp(other, '10.77.0.12', b'foreign'))
        frame(c)
        assert packet(c) == b''
        for x, src, y, dst in [(a, first, b, second), (b, second, a, first)]:
            msg = udp(src, dst, b'ok')
            frame(x, udp('10.77.0.90', dst, b'wrong-source'))
            frame(x, msg)
            assert packet(y) == msg
        frame(c)
        assert packet(c) == b''
        for i in range(32):
            frame(a, udp(first, second, b'old'))
        frame(a)
        assert packet(a) == b''
        b.close()
        for _ in range(100):
            try:
                fresh, address = login(port, alice)
                break
            except (EOFError, ConnectionResetError, ssl.SSLEOFError):
                time.sleep(.02)
        else:
            raise AssertionError("slot not released")
        with fresh:
            assert address == second
            frame(fresh)
            assert packet(fresh) == b''
            msg = udp(first, address, b'new')
            frame(a, msg)
            assert packet(fresh) == msg
            fresh.sendall(b'\x05\x79')  # 1401, over MTU
            try:
                assert not fresh.recv(1)
            except ConnectionResetError:
                pass
    print('PASS TLS VNet concurrency, authentication, isolation, bidirectional IP and address reuse')


def expiry(port, token):
    stale, old = login(port, token)
    with stale:
        stale.settimeout(55)
        started = time.monotonic()
        assert stale.recv(1) == b''
        assert time.monotonic() - started >= 40
        fresh, new = login(port, token)
        with fresh:
            assert new == old
            frame(fresh)
            assert packet(fresh) == b''
    print('PASS silent client expiration and slot recovery')


def native(directory, settings, token):
    # Different account to make the test independent of TCP teardown above.
    peer, address = login(settings['port'], token)
    local = '10.77.0.12'
    with peer, start(directory, 'join', settings) as proc, socket.socket(type=socket.SOCK_DGRAM) as sock:
        for _ in range(150):
            assert proc.poll() is None
            if local in subprocess.check_output(['ip', '-4', 'addr'], text=True):
                break
            time.sleep(.02)
        sock.settimeout(3)
        sock.bind((local, 0))
        sock.sendto(b'native', (address, 12345))
        data = packet(peer)
        assert data[12:20] == socket.inet_aton(local) + socket.inet_aton(address)
        assert data[28:] == b'native'
        frame(peer, udp(address, local, b'reply', sock.getsockname()[1]))
        assert sock.recvfrom(100) == (b'reply', (address, 12345))
    assert local not in subprocess.check_output(['ip', '-4', 'addr'], text=True)
    print('PASS native TUN join, both UDP directions and interface cleanup')


def main(directory):
    with socket.socket() as temp:
        temp.bind((HOST, 0))
        port = temp.getsockname()[1]
    common = dict(host=HOST, port=port, subnet=NETWORK)
    tokens = {name: secrets.token_hex(32).encode() for name in ('alice', 'bob', 'native', 'idle')}
    accounts = []
    for name, token in tokens.items():
        (directory / name).write_bytes(token + b'\n')
        accounts.append(dict(id=name, token_file=name, capacity=2))
    server = dict(**common, accounts=accounts, certificate_file=str(TLS / 'example.pem'),
                  key_file=str(TLS / 'example.key'))
    with start(directory, 'serve', server) as proc:
        for _ in range(100):
            assert proc.poll() is None
            try:
                socket.create_connection((HOST, port), timeout=.5).close()
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        test_hub(port, tokens['alice'], tokens['bob'])
        if '--expiry' in sys.argv:
            expiry(port, tokens['idle'])
        if '--tun' in sys.argv:
            native(directory, dict(**common, server_name='localhost', ca_file=str(TLS / 'example-ca.pem'),
                                   token_file='native'), tokens['native'])


if __name__ == '__main__':
    if '--tun' in sys.argv:
        os.unshare(os.CLONE_NEWNET)
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp))
