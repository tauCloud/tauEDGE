#!/usr/bin/env python3
"""Helpers for scripts/interop.sh: local targets and test clients on 127.0.0.1, nothing on the Internet.

  interop_tool.py delayed-hops PORT PORT_FILE
      forward each client UDP socket separately and delay replies after the first hop.
  interop_tool.py free-port tcp|udp
      prints a port nobody listens on (bound to 127.0.0.1 and released).
  interop_tool.py http-server DIR PORT_FILE
      serves DIR over HTTP/1.1 on 127.0.0.1 (threads), writes the port to PORT_FILE.
  interop_tool.py tls-server CERT KEY PORT_FILE [PORT]
      a TLS 1.3 server (the library's default groups) that answers every HTTP request with "reality-dest-ok": the REALITY dest.
  interop_tool.py udp-echo PORT PORT_FILE
      a UDP echo on 127.0.0.1:PORT (0: any). A datagram "REPLY <n>" is answered with <n> bytes of a pattern
      instead, to test replies larger than one QUIC datagram.
  interop_tool.py socks-udp PROXY_PORT TARGET_HOST TARGET_PORT [REPLY_SIZE]
      SOCKS5 UDP ASSOCIATE through 127.0.0.1:PROXY_PORT to the UDP echo: once a first datagram is answered, sends
      a short one, a 1000-byte one and one asking for a REPLY_SIZE-byte reply, three times each. Exit status 0
      when every answer came back intact (nothing is lost on loopback).
"""

from collections import deque
import http.server
import os
import selectors
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time


def pattern(size):
    return bytes((i * 7 + 3) & 0xFF for i in range(size))


def write_port(path, port):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(f"{port}\n")
    os.replace(tmp, path)


def delayed_hops(port, port_file):
    # Keep the original destination for every reply, even when a newer route becomes active.
    # A single backend socket would hide the client's port changes from sing-box.
    routes = {}
    route_count = 0
    pending = deque()
    with selectors.DefaultSelector() as selector, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as front:
        front.bind(("127.0.0.1", 0))
        selector.register(front, selectors.EVENT_READ)
        write_port(port_file, front.getsockname()[1])
        while True:
            now = time.monotonic()
            while pending and pending[0][0] <= now:
                _, client, data = pending.popleft()
                front.sendto(data, client)
            timeout = max(0, pending[0][0] - now) if pending else None
            for key, _ in selector.select(timeout):
                if key.fileobj.fileno() < 0:
                    continue  # retired while processing this batch
                data, source = key.fileobj.recvfrom(65536)
                if key.fileobj is front:
                    if source not in routes:
                        # Retain over three seconds of paths at 100 ms per hop. Delayed packets
                        # already read from these sockets still go to their original destinations.
                        if len(routes) >= 32:
                            oldest = routes.pop(next(iter(routes)))
                            selector.unregister(oldest)
                            oldest.close()
                        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        upstream.connect(("127.0.0.1", port))
                        routes[source] = upstream
                        selector.register(upstream, selectors.EVENT_READ, source)
                        route_count += 1
                        print("route", route_count, source[1], flush=True)
                    # Hopping only starts after authentication. Further QUIC long headers indicate a reconnect.
                    if len(routes) > 1 and data and data[0] & 0x80:
                        print("new handshake", flush=True)
                    routes[source].send(data)
                elif len(routes) == 1:
                    front.sendto(data, key.data)
                else:
                    # Exceed the 100 ms hop interval, including for retransmissions.
                    pending.append((time.monotonic() + 0.185, key.data, data))


def free_port(kind):
    sock_type = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, sock_type) as s:
        s.bind(("127.0.0.1", 0))
        print(s.getsockname()[1])


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("http: " + (fmt % args) + "\n")


class LocalHTTPServer(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer.server_bind() looks up the host's FQDN, which can hang for seconds without DNS.
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]


def http_server(directory, port_file):
    handler = lambda *a, **kw: QuietHandler(*a, directory=directory, **kw)  # noqa: E731
    server = LocalHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    write_port(port_file, server.server_address[1])
    server.serve_forever()


def tls_server(cert, key, port_file, port=0):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    # With a server name callback OpenSSL acknowledges the client's SNI in EncryptedExtensions, as Go servers do.
    # REALITY pads its own handshake records to the dest's: a dest that sends EncryptedExtensions in a record of
    # its own must make it at least as large as REALITY's, which carries the acknowledgement (the reference fails
    # the same way otherwise).
    context.sni_callback = lambda tls_socket, server_name, ssl_context: None
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(64)
    write_port(port_file, listener.getsockname()[1])

    def serve(conn):
        try:
            conn.settimeout(10)
            tls = context.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
            if data:
                body = b"reality-dest-ok\n"
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
            tls.close()
        except (OSError, ssl.SSLError) as e:
            sys.stderr.write(f"tls-server: {e}\n")
            conn.close()

    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


def udp_echo(port, port_file):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    write_port(port_file, sock.getsockname()[1])
    while True:
        data, peer = sock.recvfrom(65535)
        if data.startswith(b"REPLY "):
            try:
                reply = pattern(int(data[6:].split()[0]))
            except ValueError:
                reply = data
        else:
            reply = data
        sock.sendto(reply, peer)


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError("SOCKS5 server closed the connection")
        data += chunk
    return data


def socks_udp(proxy_port, target_host, target_port, reply_size):
    control = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    control.sendall(b"\x05\x01\x00")
    if recv_exact(control, 2) != b"\x05\x00":
        raise OSError("SOCKS5 server refused no-auth")
    control.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack("!H", 0))
    head = recv_exact(control, 4)
    if head[1] != 0:
        raise OSError(f"UDP ASSOCIATE failed with reply {head[1]}")
    if head[3] == 1:
        relay_host = socket.inet_ntoa(recv_exact(control, 4))
    elif head[3] == 4:
        relay_host = socket.inet_ntop(socket.AF_INET6, recv_exact(control, 16))
    else:
        relay_host = recv_exact(control, recv_exact(control, 1)[0]).decode()
    relay_port = struct.unpack("!H", recv_exact(control, 2))[0]
    if relay_host in ("0.0.0.0", "::"):
        relay_host = "127.0.0.1"
    family = socket.AF_INET6 if ":" in relay_host else socket.AF_INET
    udp = socket.socket(family, socket.SOCK_DGRAM)
    udp.settimeout(2)
    try:
        packed_host = b"\x01" + socket.inet_aton(target_host)
    except OSError:
        packed_host = b"\x03" + bytes([len(target_host)]) + target_host.encode()
    header = b"\x00\x00\x00" + packed_host + struct.pack("!H", target_port)

    def exchange(payload, expected):
        """Sends one datagram; True when the expected answer arrives within 2 s."""
        udp.sendto(header + payload, (relay_host, relay_port))
        deadline = time.monotonic() + 2
        try:
            while time.monotonic() < deadline:
                udp.settimeout(max(0.01, deadline - time.monotonic()))
                data = udp.recv(70000)
                # Skip the SOCKS5 UDP header (RSV RSV FRAG ATYP ADDR PORT).
                atyp = data[3]
                offset = 4 + (4 if atyp == 1 else 16 if atyp == 4 else 1 + data[4]) + 2
                if data[offset:] == expected:
                    return True
                sys.stderr.write(f"socks-udp: unexpected {len(data) - offset}-byte datagram\n")
        except socket.timeout:
            pass
        return False

    # The first datagram may need retries while the session comes up; after that every datagram must be answered:
    # nothing is lost on loopback, so a missing answer is a bug.
    greeting = b"hello interop " + os.urandom(8).hex().encode()
    for attempt in range(5):
        if exchange(greeting, greeting):
            break
        sys.stderr.write(f"socks-udp: no answer to the first datagram (attempt {attempt + 1})\n")
    else:
        raise OSError("no answer to the first datagram in 5 attempts")
    probes = [(b"echo " + os.urandom(8).hex().encode(), None), (pattern(1000), None)]
    if reply_size:
        probes.append((b"REPLY %d" % reply_size, pattern(reply_size)))
    lost = []
    for payload, expected in probes:
        expected = payload if expected is None else expected
        answered = sum(1 for _ in range(3) if exchange(payload, expected))
        print(f"socks-udp: {len(payload)}-byte datagram, {len(expected)}-byte answer: {answered}/3 answered")
        if answered != 3:
            lost.append(f"{3 - answered}/3 {len(expected)}-byte answers lost")
    if lost:
        raise OSError(", ".join(lost))
    control.close()


def main(argv):
    command = argv[1] if len(argv) > 1 else ""
    try:
        if command == "delayed-hops":
            delayed_hops(int(argv[2]), argv[3])
        elif command == "free-port":
            free_port(argv[2])
        elif command == "http-server":
            http_server(argv[2], argv[3])
        elif command == "tls-server":
            tls_server(argv[2], argv[3], argv[4], int(argv[5]) if len(argv) > 5 else 0)
        elif command == "udp-echo":
            udp_echo(int(argv[2]), argv[3])
        elif command == "socks-udp":
            socks_udp(int(argv[2]), argv[3], int(argv[4]), int(argv[5]) if len(argv) > 5 else 0)
        else:
            sys.stderr.write(__doc__)
            return 2
    except OSError as e:
        sys.stderr.write(f"{command}: {e}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
