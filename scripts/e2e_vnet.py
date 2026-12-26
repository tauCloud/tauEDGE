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


def login(port, token, alpn=ALPN, window=None, network=NETWORK):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(TLS / 'example-ca.pem'))
    ctx.set_alpn_protocols([alpn])
    with socket.socket() as raw:
        raw.settimeout(3)
        if window:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, window)
        raw.connect((HOST, port))
        s = ctx.wrap_socket(raw, server_hostname='localhost')
    try:
        assert s.selected_alpn_protocol() == alpn
        nonce = exact(s, 32)
        data = f'{alpn}/{network}/'.encode() + nonce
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


def congested(directory, port):
    """A full data queue may drop IP packets, but never control frames, the connection or other devices."""
    slow, _ = login(port, (directory / 'slow').read_bytes(), 'tau-vnet/2', window=32768)
    fast, _ = login(port, (directory / 'fast').read_bytes(), 'tau-vnet/2')
    other, _ = login(port, (directory / 'other').read_bytes(), 'tau-vnet/2')
    with slow, fast, other:
        slow.settimeout(10)
        frame(slow, b'\1' + secrets.token_bytes(32))
        data = udp('10.77.0.31', '10.77.0.30', bytes(1300))
        block = (struct.pack('!H', len(data)) + data) * 64
        # Stay below the 15 second write deadline while several probes meet a full queue.
        until = time.monotonic() + 5
        while time.monotonic() < until:
            fast.sendall(block)
            time.sleep(.01)
        frame(slow)
        probes = 0
        while probes < 3:
            probes += packet(slow)[:1] == b'\2'

        # Send as fast as possible. Another account must still be served.
        done = time.monotonic() + 3
        def flood():
            while time.monotonic() < done:
                fast.sendall(block)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            sending = pool.submit(flood)
            time.sleep(.5)
            other.settimeout(1.5)
            frame(other)
            assert packet(other) == b''
            sending.result()
    print('PASS full gateway queue keeps control frames, the slow device and other accounts alive')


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


def fixed(directory, ids, name, base=20, metered=False):
    devices = []
    for offset, identity in enumerate(ids):
        (directory / identity).write_text(secrets.token_hex(32))
        devices.append(dict(id=identity, token_file=identity, host=base+offset,
                            revoked_file=identity+'.revoked'))
    return dict(id=name, direct=True, gateway_metered=metered, devices=devices)


def discovery(directory, port):
    def key(name):
        return (directory / name).read_bytes()

    def register(stack, name, address):
        stream, actual = login(port, key(name), 'tau-vnet/2')
        stack.enter_context(stream)
        assert actual == '10.77.0.' + str(address)
        public = secrets.token_bytes(32)
        frame(stream, b'\1' + public)
        sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        return stream, sock, public

    def wait(peer, kind):
        for _ in range(10):
            data = packet(peer[0])
            if data[0] == 2:
                peer[1].sendto(data[1:], (HOST, port))
            if data[0] == kind:
                return data
        raise AssertionError('missing v2 frame')

    with contextlib.ExitStack() as stack:
        a = register(stack, 'phone', 20)
        b = register(stack, 'pc', 21)
        foreign = register(stack, 'other', 20)
        wait(a, 2)
        wait(b, 2)
        wait(foreign, 2)
        for peer, remote, host in ((a, b, 21), (b, a, 20)):
            offer = wait(peer, 3)
            assert offer == struct.pack('!BBH', 3, host, remote[1].getsockname()[1]) + remote[2] + socket.inet_aton(HOST)
        frame(a[0], b'\5' + struct.pack('!Q', 99))
        refused(port, key('pc'))
        frame(foreign[0])
        while data := packet(foreign[0]):
            assert data[0] == 2, 'cross-account discovery'
        marker = directory / 'pc.revoked'
        marker.touch()
        assert wait(a, 4) == b'\4\x15'
        refused(port, key('pc'))
        marker.unlink()
        fresh = register(stack, 'pc', 21)
        wait(fresh, 2)
        assert wait(a, 3)[4:36] == fresh[2]
        billed = register(stack, 'billed', 20)
        frame(billed[0])
        assert packet(billed[0]) == b''
        legacy, ip = login(port, key('legacy'))
        with legacy:
            assert ip == '10.77.0.21'
            message = udp('10.77.0.20', ip, b'metered')
            frame(billed[0], message)
            assert packet(legacy) == message
            frame(billed[0])
            assert packet(billed[0]) == b''
    print('PASS device proofs, accounts, revocation, stable reconnect, gateway-only billing and v1 compatibility')


def native_pair(directory, settings):
    """Called only inside the private network namespace created below."""
    def run(*args):
        subprocess.run(args, check=True, timeout=6)

    def wait(path, text, proc, count=1):
        for _ in range(140):
            if path.read_text().count(text) >= count:
                return
            assert proc.poll() is None, path.read_text()
            time.sleep(.1)
        raise AssertionError((text, path.read_text()))

    def stop(child):
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=5)

    with contextlib.ExitStack() as stack:
        Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
        peers = []
        for idx, name in enumerate(('left', 'right')):
            ns = subprocess.Popen(['unshare', '--net', 'sleep', '100'])
            stack.callback(stop, ns)
            pid = str(ns.pid)
            for _ in range(100):
                if os.readlink('/proc/self/ns/net') != os.readlink(f'/proc/{pid}/ns/net'):
                    break
                time.sleep(.01)
            else:
                raise AssertionError('could not isolate peer')
            inside = ['nsenter', '-t', pid, '-n']
            link = 'wire' + str(idx)
            router = f'192.0.2.{idx*4+1}'
            ip = f'192.0.2.{idx*4+2}'
            run('ip', 'link', 'add', link, 'type', 'veth', 'peer', 'name', 'uplink', 'netns', pid)
            run('ip', 'addr', 'add', router+'/30', 'dev', link)
            run('ip', 'link', 'set', link, 'up')
            run(*inside, 'ip', 'link', 'set', 'lo', 'up')
            run(*inside, 'ip', 'addr', 'add', ip+'/30', 'dev', 'uplink')
            run(*inside, 'ip', 'link', 'set', 'uplink', 'up')
            run(*inside, 'ip', 'route', 'add', 'default', 'via', router)
            config = directory / (name + '.json')
            config.write_text(json.dumps(dict(**settings, host='192.0.2.1', token_file=name, direct=True)))
            log = directory / (name + '.log')
            proc = subprocess.Popen([*inside, BIN, 'vnet', 'join', config],
                                    stdout=stack.enter_context(log.open('wb')), stderr=subprocess.STDOUT)
            stack.callback(stop, proc)
            peers.append((inside, ip, log, proc))
        for _, _, log, proc in peers:
            wait(log, 'via WireGuard', proc)
        def ping():
            run(*peers[0][0], 'ping', '-c', '2', '-W', '1', '10.77.0.21')
        ping()
        for i, (inside, _, _, _) in enumerate(peers):
            run(*inside, 'ip', 'route', 'add', 'blackhole', peers[1-i][1]+'/32')
        for _, _, log, proc in peers:
            wait(log, 'via gateway', proc)
        ping()
        for i, (inside, _, _, _) in enumerate(peers):
            run(*inside, 'ip', 'route', 'del', 'blackhole', peers[1-i][1]+'/32')
        for _, _, log, proc in peers:
            wait(log, 'via WireGuard', proc, 2)
        ping()
    print('PASS native WireGuard paths, packet loss fallback and recovery')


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
    accounts.extend([fixed(directory, ['phone','pc'], 'fixed'), fixed(directory, ['other'], 'foreign'),
                     fixed(directory, ['billed','legacy'], 'paid', metered=True),
                     fixed(directory, ['left','right'], 'native-pair'),
                     fixed(directory, ['slow','fast'], 'congested', base=30)])
    server = dict(**common, accounts=accounts, certificate_file=str(TLS / 'example.pem'),
                  key_file=str(TLS / 'example.key'))
    if '--tun' in sys.argv:
        server['host'] = '0.0.0.0'
    with start(directory, 'serve', server) as proc:
        for _ in range(100):
            assert proc.poll() is None
            try:
                socket.create_connection((HOST, port), timeout=.5).close()
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        test_hub(port, tokens['alice'], tokens['bob'])
        discovery(directory, port)
        congested(directory, port)
        if '--expiry' in sys.argv:
            expiry(port, tokens['idle'])
        if '--tun' in sys.argv:
            native(directory, dict(**common, server_name='localhost', ca_file=str(TLS / 'example-ca.pem'),
                                   token_file='native'), tokens['native'])
            native_pair(directory, dict(port=port, subnet=NETWORK, server_name='localhost',
                                        ca_file=str(TLS / 'example-ca.pem')))


if __name__ == '__main__':
    if '--tun' in sys.argv:
        os.unshare(os.CLONE_NEWNET)
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp))
