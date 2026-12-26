#!/usr/bin/env python3
"""Three independent VNet servers and unmodified tau-vnet/1 clients on loopback."""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

# CI runs with python -I, which omits the script directory.
if len(sys.argv) < 2 or sys.argv[2:] not in ([], ['--tun']):
    raise SystemExit('usage: python3 -I -B scripts/e2e_vnet_mesh.py /path/to/tauedge [--tun]')
sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_vnet import BIN, HOST, NETWORK, TLS, frame, login, packet, refused, start, udp
sys.path.pop(0)


def server(root, name, port, accounts):
    directory = root / name
    directory.mkdir()
    users = []
    for account, hosts in accounts.items():
        devices = []
        for host in hosts:
            identity = f'{account}-{host}'
            (directory / identity).write_text(secrets.token_hex(32))
            devices.append(dict(id=identity, host=host, token_file=identity))
        users.append(dict(id=account, devices=devices))
    return dict(host=HOST, port=port, subnet=NETWORK, node_id=name, accounts=users, links=[],
                certificate_file=str(TLS / 'example.pem'), key_file=str(TLS / 'example.key'))


def link(root, west, other, account, remote_host):
    name = f"{other['node_id']}-{account}.token"
    token = secrets.token_hex(32)
    for node in (west, other):
        (root / node['node_id'] / name).write_text(token)
    west['links'].append(dict(peer=other['node_id'], account=account, token_file=name,
                              local_hosts=[20], remote_hosts=[remote_host]))
    other['links'].append(dict(peer='west', account=account, token_file=name,
                               local_hosts=[remote_host], remote_hosts=[20],
                               host=HOST, port=west['port'], server_name='localhost',
                               ca_file=str(TLS / 'example-ca.pem')))
    if west['subnet'] != other['subnet']:
        west['links'][-1]['remote_subnet'] = other['subnet']
        other['links'][-1]['remote_subnet'] = west['subnet']
    return name


def invalid(root, west, **changes):
    first, *rest = west['links']
    path = root / 'west' / 'invalid.json'
    path.write_text(json.dumps(dict(west, links=[{**first, **changes}, *rest])))
    result = subprocess.run([BIN, 'vnet', 'serve', path], timeout=5)
    assert result.returncode == 1, (changes, result.returncode)


def connect(stack, root, node):
    directory = root / node['node_id']
    proc = stack.enter_context(start(directory, 'serve', node))
    clients = {}
    for user in node['accounts']:
        for device in user['devices']:
            key = (directory / device['token_file']).read_bytes()
            deadline = time.monotonic() + 5
            while True:
                assert proc.poll() is None, node['node_id']
                try:
                    stream, address = login(node['port'], key, network=node['subnet'])
                    break
                except ConnectionRefusedError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(.05)
            stack.enter_context(stream)
            assert address == str(ipaddress.ip_network(node['subnet'])[device['host']])
            clients[device['id']] = stream, address
    return proc, clients


def send(src, dst, data, spoof=None):
    msg = udp(spoof or src[1], dst[1], data)
    frame(src[0], msg)
    return msg


def exchange(src, dst):
    # Link setup/reconnect is asynchronous. Retry only until the first packet;
    # any other payload (including a denied packet) is a test failure.
    deadline = time.monotonic() + 15
    dst[0].settimeout(.5)
    try:
        while True:
            msg = send(src, dst, secrets.token_bytes(16))
            try:
                assert packet(dst[0]) == msg
                break
            except socket.timeout:
                if time.monotonic() >= deadline:
                    raise
    finally:
        dst[0].settimeout(3)
    reply = send(dst, src, secrets.token_bytes(16))
    assert packet(src[0]) == reply


def heartbeat(*clients):
    for stream, _ in clients:
        frame(stream)
        assert packet(stream) == b'', 'unexpected delivery outside a grant'


def check_directory(root, stack, node, east_proc, west, east):
    # Stall one authenticated process without closing TCP. A packet to an expired
    # host must not be queued on the peer socket and delivered when it wakes.
    east_proc.send_signal(signal.SIGSTOP)
    try:
        time.sleep(8)
        send(west, east, b'expired route')
        heartbeat(west)
    finally:
        east_proc.send_signal(signal.SIGCONT)
    exchange(west, east)

    # The operator revokes only this peer/account, keeping both local devices online.
    marker = root / 'west' / 'east.revoked'
    marker.touch()
    time.sleep(1.5)
    send(west, east, b'revoked link')
    send(east, west, b'revoked link')
    time.sleep(.15)
    heartbeat(west, east)
    marker.unlink()
    exchange(west, east)

    # Withdraw and re-announce the same fixed device on the live node link.
    marker = root / 'east' / 'phone.revoked'
    marker.touch()
    try:
        assert east[0].recv(1) == b''
    except (ConnectionResetError, ssl.SSLEOFError):
        pass
    key = (root / 'east' / 'alice-21').read_bytes()
    refused(node['port'], key)
    marker.unlink()
    stream, address = login(node['port'], key)
    stack.enter_context(stream)
    assert address == east[1]
    exchange(west, (stream, address))
    print('PASS VNet directory lease expiry on a silent link, peer and device withdrawal and recovery')
    return stream, address


def main(root):
    with contextlib.ExitStack() as stack:
        ports = []
        for _ in range(3):
            s = stack.enter_context(socket.socket())
            s.bind((HOST, 0))
            ports.append(s.getsockname()[1])
    west = server(root, 'west', ports[0], {'alice': [20, 23], 'bob': [20]})
    east = server(root, 'east', ports[1], {'alice': [21], 'bob': [21]})
    north = server(root, 'north', ports[2], {'alice': [22]})
    north['subnet'] = '10.77.1.0/24'
    alice_key = link(root, west, east, 'alice', 21)
    west['links'][0].update(directory=True, revoked_file='east.revoked')
    east['links'][0]['directory'] = True
    east['accounts'][0]['devices'][0]['revoked_file'] = 'phone.revoked'
    bob_key = link(root, west, east, 'bob', 21)
    link(root, west, north, 'alice', 22)
    west['links'][-1]['directory'] = True
    north['links'][-1]['directory'] = True
    invalid(root, west, remote_hosts=[23])  # local address
    invalid(root, west, remote_subnet=north['subnet'], remote_hosts=[22])  # duplicate route
    invalid(root, west, remote_subnet='192.0.2.0/24')
    invalid(root, west, remote_subnet='10.77.1.0/16')
    invalid(root, west, token_file='alice-20')  # device credential
    invalid(root, west, revoked_file='bad\0marker')
    (root / 'west' / bob_key).write_text(secrets.token_hex(32))

    with contextlib.ExitStack() as remotes:
        with contextlib.ExitStack() as hub:
            _, w = connect(hub, root, west)
            refused(west['port'], (root / 'west' / alice_key).read_bytes())
            # Bob still accepts v1 on this listener. Even with the correct grant and token,
            # North must not negotiate a v1 session for Alice's directory-only link.
            legacy = dict(north, links=[dict(north['links'][0], directory=False)])
            with contextlib.ExitStack() as mismatch:
                _, old = connect(mismatch, root, legacy)
                for _ in range(5):
                    send(old['alice-22'], w['alice-20'], b'downgraded')
                    time.sleep(.1)
                heartbeat(w['alice-20'])
            east_proc, e = connect(remotes, root, east)
            _, northern = connect(remotes, root, north)
            n = northern['alice-22']
            a, b = w['alice-20'], e['alice-21']
            exchange(a, b)
            exchange(a, n)
            # Both accounts reuse the same IP pair. Only Alice has a valid link.
            for _ in range(5):
                send(w['bob-20'], e['bob-21'], b'wrong key')
                send(e['bob-21'], w['bob-20'], b'wrong key')
                send(w['alice-23'], b, b'local only')
                send(b, w['alice-23'], b'not exported')
                send(b, a, b'wrong source', spoof=n[1])
                send(b, n, b'no transit')
                time.sleep(.1)
            exchange(a, b)
            exchange(a, n)
            heartbeat(w['bob-20'], e['bob-21'], w['alice-23'])
            print('PASS VNet federation across two subnets, invalid grants, account isolation, bad key and single-hop policy')
            e['alice-21'] = check_directory(root, remotes, east, east_proc, a, b)

        # Restart just the passive node with Bob's correct key. The other servers
        # and their client sessions must recover without reauthentication by users.
        (root / 'west' / bob_key).write_bytes((root / 'east' / bob_key).read_bytes())
        with contextlib.ExitStack() as hub:
            _, w = connect(hub, root, west)
            exchange(w['alice-20'], e['alice-21'])
            exchange(w['alice-20'], n)
            exchange(w['bob-20'], e['bob-21'])
            heartbeat(w['alice-20'], e['alice-21'], w['bob-20'], e['bob-21'])
            print('PASS VNet link recovery and simultaneous account-scoped routes with identical addresses')


def native(root):
    # The CI runner invokes this only inside a fresh Linux network namespace.
    with socket.socket() as left, socket.socket() as right:
        left.bind((HOST, 0))
        right.bind((HOST, 0))
        west = server(root, 'west', left.getsockname()[1], {'alice': [20]})
        east = server(root, 'east', right.getsockname()[1], {'alice': [21]})
    east['subnet'] = '10.77.1.0/24'
    link(root, west, east, 'alice', 21)
    local, remote = '10.77.0.20', '10.77.1.21'
    cfg = dict(host=HOST, port=west['port'], subnet=NETWORK, server_name='localhost',
               ca_file=str(TLS / 'example-ca.pem'), token_file='alice-20', peer_routes=[remote])
    with contextlib.ExitStack() as stack:
        running = stack.enter_context(start(root / 'west', 'serve', west))
        for _ in range(100):
            assert running.poll() is None
            try:
                socket.create_connection((HOST, west['port']), timeout=.5).close()
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        _, clients = connect(stack, root, east)
        peer, address = clients['alice-21']
        assert address == remote
        with start(root / 'west', 'join', cfg) as proc, socket.socket(type=socket.SOCK_DGRAM) as sock:
            for _ in range(100):
                assert proc.poll() is None
                if remote in subprocess.check_output(['ip', '-4', 'route'], text=True):
                    break
                time.sleep(.05)
            sock.bind((local, 0))
            sock.settimeout(3)
            peer.settimeout(.25)
            for _ in range(20):
                sock.sendto(b'cross-site', (remote, 12345))
                try:
                    request = packet(peer)
                    break
                except socket.timeout:
                    continue
            else:
                raise AssertionError('no packet from remote TUN')
            assert request[12:20] == socket.inet_aton(local) + socket.inet_aton(remote)
            assert request[28:] == b'cross-site'
            frame(peer, udp(remote, local, b'reply', sock.getsockname()[1]))
            assert sock.recvfrom(100) == (b'reply', (remote, 12345))
        assert remote not in subprocess.check_output(['ip', '-4', 'route'], text=True)
    print('PASS native VNet host route, bidirectional cross-site traffic and route cleanup')


if __name__ == '__main__':
    if '--tun' in sys.argv:
        os.unshare(os.CLONE_NEWNET)
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        with tempfile.TemporaryDirectory() as tmp:
            native(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp))
