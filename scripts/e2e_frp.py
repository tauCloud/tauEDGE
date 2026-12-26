#!/usr/bin/env python3
"""Test frp v1 in both directions. Pass the full tauedge binary and a directory containing frpc and frps."""

import argparse
import concurrent.futures
import contextlib
import http.client
import os
import queue
import secrets
import select
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


HOST = "127.0.0.1"
PROJECT = Path(__file__).resolve().parents[1]
TLS = PROJECT / "examples" / "tls"
ORIGIN_TLS = PROJECT / "deps" / "src" / "tau_tide" / "tau_proxy" / "tests" / "hysteria2" / "data"
WEB = ("http", "https")
WEB_PATH = "/echo/bytes?value=123"


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        # The caller waits for this signal before opening any other visitors.
        if self.server.resume is not None and not self.server.received.is_set():
            self.request.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            self.server.received.set()
            if not self.server.resume.wait(15):
                return
        self.request.settimeout(120 if self.server.keepalive else 15 if self.server.resume else 5)
        while data := self.request.recv(65536):
            self.server.received.set()
            self.request.sendall(data)


class Transport(socketserver.BaseRequestHandler):
    """Forward opaque TLS over loopback so the test can interrupt the shared TCP connection."""

    def handle(self):
        with socket.create_connection((HOST, self.server.endpoint), timeout=5) as upstream:
            self.server.connections.put(self.request)
            peers = {upstream: self.request, self.request: upstream}
            readers = list(peers)
            try:
                while True:
                    for source in select.select(readers, [], [])[0]:
                        data = source.recv(65536)
                        if not data:
                            return
                        if self.request is not self.server.discard:
                            peers[source].sendall(data)
            except ConnectionError:
                return


class EchoDatagram(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        self.server.received.set()
        sock.sendto(payload, self.client_address)


class EchoWeb(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 5

    def setup(self):
        self.server.received.set()
        if self.server.tls:
            self.request.settimeout(self.timeout)
            self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Origin-Host", self.headers["Host"])
        self.send_header("X-Origin-Path", self.path)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def ports(network):
    with contextlib.ExitStack() as stack:
        result = []
        for kind in ("tcp", network, network):
            socktype = socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM
            sock = stack.enter_context(socket.socket(socket.AF_INET, socktype))
            sock.bind((HOST, 0))
            result.append(sock.getsockname()[1])
        return result


def configure(root, edge_server, network, service, failure, mux, relay):
    endpoint, published, spare = ports(network)
    if relay:
        relay.endpoint = endpoint
    dial = relay.server_address[1] if relay else endpoint
    requested = spare if failure == "port" else published
    handoff = spare if edge_server and network in WEB else published
    server_name = "wrong.invalid" if failure == "hostname" else "localhost"
    for name in ("example.pem", "example.key", "example-ca.pem"):
        shutil.copyfile(TLS / name, root / name)
    if failure == "CA":
        shutil.copyfile(ORIGIN_TLS / "ca.pem", root / "example-ca.pem")
    token = secrets.token_hex(32)
    for role in ("server", "client"):
        key = secrets.token_hex(32) if role == "client" and failure == "token" else token
        (root / f"{role}.token").write_text(key + "\n", encoding="ascii")

    edge_role = "server" if edge_server else "client"
    peer_role = "client" if edge_server else "server"
    services = '"gateway", "tunnel"' if edge_server and network in WEB else '"tunnel"'
    edge = f"""
[node]
id = "interop"
services = [{services}]
[[tunnel]]
tag = "echo"
protocol = "frp"
role = "{edge_role}"
network = "{network}"
endpoint = "{HOST}:{endpoint if edge_server else dial}"
local = "{HOST}:{handoff if edge_server else service}"
token_file = "{edge_role}.token"
"""
    if network in WEB:
        edge += 'domain = "localhost"\n'
    if mux:
        edge += 'tcp_mux = true\n'
    frp = f"""
auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "{peer_role}.token"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
log.to = "console"
log.level = "info"
log.disablePrintColor = true
"""
    # Exercise the official default, including the absence of application-level heartbeats.
    if not mux:
        frp += 'transport.tcpMux = false\n'
    if edge_server:
        edge += """
certificate_path = "example.pem"
key_path = "example.key"
"""
        frp += f"""
serverAddr = "{HOST}"
serverPort = {dial}
loginFailExit = false
transport.protocol = "tcp"
transport.wireProtocol = "v1"
transport.poolCount = 0
transport.tls.enable = true
transport.tls.disableCustomTLSFirstByte = true
transport.tls.trustedCaFile = "example-ca.pem"
transport.tls.serverName = "{server_name}"
[[proxies]]
name = "echo"
type = "{network}"
localIP = "{HOST}"
localPort = {service}
transport.useEncryption = {str(failure == "useEncryption").lower()}
transport.useCompression = {str(failure == "useCompression").lower()}
"""
        if failure == "server bandwidth limit":
            frp += 'transport.bandwidthLimit = "1MB"\ntransport.bandwidthLimitMode = "server"\n'
        if failure == "http auth":
            frp += 'httpUser = "example"\nhttpPassword = "test-only"\n'
        if network in WEB:
            domain = "wrong.invalid" if failure == "domain" else "localhost"
            frp += f'customDomains = ["{domain}"]\n'
            gateway = "reverse_proxy" if network == "http" else "tls_passthrough"
            edge += f"""
[[inbound]]
tag = "web"
type = "{gateway}"
listen = "{HOST}:{published}"
routes = [{{ host = "localhost", target = "{HOST}:{handoff}" }}]
"""
        else:
            frp += f"remotePort = {requested}\n"
    else:
        edge += f"""
server_name = "{server_name}"
ca_file = "example-ca.pem"
"""
        frp += f"""
bindAddr = "{HOST}"
bindPort = {endpoint}
proxyBindAddr = "{HOST}"
transport.tls.force = true
transport.tls.certFile = "example.pem"
transport.tls.keyFile = "example.key"
"""
        if network in WEB:
            frp += f"vhost{network.upper()}Port = {published}\n"
        else:
            edge += f"remote_port = {requested}\n"
            frp += f"allowPorts = [{{ single = {published} }}]\n"
    (root / f"{edge_role}.toml").write_text(edge, encoding="utf-8")
    (root / f"{peer_role}.toml").write_text(frp, encoding="utf-8")
    return published, requested, handoff


@contextlib.contextmanager
def process(binary, root, role, edge):
    # frpc otherwise inherits a proxy even for the local control connection.
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    command = [binary, "run"] if edge else [binary]
    with (root / f"{role}.log").open("wb") as log:
        proc = subprocess.Popen([*command, "-c", f"{role}.toml"], cwd=root, env=env,
                                stdout=log, stderr=subprocess.STDOUT)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
    if proc.returncode and (edge or proc.returncode != -signal.SIGTERM):
        raise RuntimeError(f"{binary.name} exited with code {proc.returncode}")


def wait_log(root, role, marker, *peers, count=1, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(peer.poll() is not None for peer in peers):
            raise RuntimeError(f"a process exited before {role} reported {marker!r}")
        if (root / f"{role}.log").read_text(errors="replace").count(marker) >= count:
            return
        time.sleep(0.025)
    raise RuntimeError(f"timed out waiting for {role} to report {marker!r}")


def exchange_tcp(stream, payload):
    stream.sendall(payload)
    expect_tcp(stream, payload)


def expect_tcp(stream, payload):
    remaining = memoryview(payload)
    while remaining:
        chunk = stream.recv(min(65536, len(remaining)))
        if not chunk:
            raise ConnectionError("stream closed before the full echo")
        if chunk != remaining[:len(chunk)]:
            raise RuntimeError("concurrent streams mixed or corrupted")
        remaining = remaining[len(chunk):]


def interrupt_mux(port, echo, relay):
    with contextlib.ExitStack() as stack:
        slow = stack.enter_context(socket.create_connection((HOST, port), timeout=12))
        slow.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        if not echo.received.wait(5):
            raise RuntimeError("slow stream did not reach the origin")
        other = stack.enter_context(socket.create_connection((HOST, port), timeout=5))
        exchange_tcp(other, b"before backpressure")
        # Wait until the visitor's TCP send buffer actually stalls. The amount
        # accepted depends on OS buffers and the version of the peer.
        payload = bytearray()
        slow.settimeout(0.3)
        while len(payload) < 32 * 1024 * 1024:
            chunk = secrets.token_bytes(65536)
            try:
                sent = slow.send(chunk)
            except socket.timeout:
                break
            if not sent:
                raise ConnectionError("slow stream closed before backpressure")
            payload.extend(chunk[:sent])
        else:
            raise RuntimeError("slow reader did not exert backpressure after 32 MiB")
        if len(payload) < 256 * 1024:
            raise RuntimeError("writer stalled before filling the initial yamux window")
        exchange_tcp(other, b"existing stream during backpressure")
        with socket.create_connection((HOST, port), timeout=5) as new:
            exchange_tcp(new, b"new stream during backpressure")
        echo.resume.set()
        slow.settimeout(8)
        expect_tcp(slow, payload)
        exchange_tcp(slow, b"restored flow control")
        transport = relay.connections.get(timeout=1)
        if not relay.connections.empty():
            raise RuntimeError("the streams did not share a single transport")
        transport.shutdown(socket.SHUT_RDWR)
        for stream in (slow, other):
            stream.settimeout(5)
            try:
                if stream.recv(1):
                    raise RuntimeError("old stream received unexpected data after disconnect")
            except ConnectionResetError:
                pass


def check_capacity(port):
    # Only the tauEDGE server controls visitor admission. Keep 128 distinct
    # requests live and prove the rejected 129th cannot displace a working one.
    with contextlib.ExitStack() as stack:
        streams = []
        for index in range(128):
            client = stack.enter_context(socket.create_connection((HOST, port), timeout=5))
            exchange_tcp(client, index.to_bytes(2, "big"))
            streams.append(client)
        with socket.create_connection((HOST, port), timeout=3) as extra:
            try:
                extra.sendall(b"over capacity")
                if extra.recv(1):
                    raise RuntimeError("129th work stream was admitted")
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass
        for index, client in enumerate(streams):
            exchange_tcp(client, b"live" + index.to_bytes(2, "big"))
        streams.pop().close()
        deadline = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection((HOST, port), timeout=3) as replacement:
                    exchange_tcp(replacement, b"slot reused")
                break
            except ConnectionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)


def descriptors(node):
    if node.poll() is not None:
        raise RuntimeError("node exited during stress test")
    directory = Path(f"/proc/{node.pid}/fd")
    if directory.is_dir():
        return len(list(directory.iterdir()))
    files = subprocess.check_output(["lsof", "-nP", "-a", "-p", str(node.pid), "-Ff"],
                                    text=True, timeout=5)
    return sum(line.startswith("f") and line[1:].isdigit() for line in files.splitlines())


def stress_mux(root, port, echo, relay, registered, listener, dialer, edge_server, rounds):
    node = listener if edge_server else dialer
    baseline = descriptors(node)
    if edge_server:
        echo.resume.set()
        check_capacity(port)
    for cycle in range(1, rounds + 1):
        echo.received.clear()
        echo.resume.clear()
        interrupt_mux(port, echo, relay)
        # Official frpc increases its retry interval to 20 seconds under sustained churn.
        wait_log(root, "client", registered, listener, dialer, count=cycle + 1, timeout=35)
        with socket.create_connection((HOST, port), timeout=5) as fresh:
            exchange_tcp(fresh, b"after reconnect " + str(cycle).encode())
        deadline = time.monotonic() + 4
        while descriptors(node) > baseline + 2:
            if time.monotonic() >= deadline:
                raise RuntimeError("work descriptors did not drain after reconnect")
            time.sleep(0.1)

    # Drop all bytes on this transport without sending FIN or RST. New
    # connections must still work after yamux detects the missed Ping.
    with socket.create_connection((HOST, port), timeout=5) as old:
        exchange_tcp(old, b"before outage")
        relay.discard = relay.connections.get(timeout=1)
        wait_log(root, "client", registered, listener, dialer, count=rounds + 2, timeout=100)
        try:
            if old.recv(1):
                raise RuntimeError("data appeared on a retired stream")
        except ConnectionResetError:
            pass
        with socket.create_connection((HOST, port), timeout=5) as fresh:
            exchange_tcp(fresh, b"after outage")
    print(f"PASS tauedge {'server' if edge_server else 'client'}: {rounds} reconnects, "
          "descriptor recovery and silent transport loss", flush=True)


def concurrent_echo(network, port, mux):
    with contextlib.ExitStack() as stack:
        if network == "tcp":
            streams = [stack.enter_context(socket.create_connection((HOST, port), timeout=6)) for _ in range(3)]
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                # Cross both the initial 256 KiB and frp's expanded 6 MiB flow-control windows.
                for _ in range(50 if mux else 1):
                    tasks = [pool.submit(exchange_tcp, stream, secrets.token_bytes(131072 + i))
                             for i, stream in enumerate(streams)]
                    for task in tasks:
                        task.result()
            if mux:
                streams[0].close()
                with socket.create_connection((HOST, port), timeout=6) as replacement:
                    exchange_tcp(replacement, b"new work stream")
                    exchange_tcp(streams[1], b"previous stream is still active")
            return
        clients = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in range(3)]
        for client in clients:
            client.bind((HOST, 0))
            client.settimeout(4)
        for size in (1, 1200, 37):
            packets = [bytes([i]) + secrets.token_bytes(size - 1) for i in range(len(clients))]
            for client, packet in zip(clients, packets):
                client.sendto(packet, (HOST, port))
            for client, packet in reversed(list(zip(clients, packets))):
                if client.recvfrom(65536) != (packet, (HOST, port)):
                    raise RuntimeError("wrong UDP packet boundary or source mapping")


def web_request(network, port, domain, body):
    with contextlib.ExitStack() as stack:
        stream = stack.enter_context(socket.create_connection((HOST, port), timeout=5))
        if network == "https":
            # The backend and the control socket have different CAs, even though both use localhost.
            context = ssl.create_default_context(cafile=str(ORIGIN_TLS / "ca.pem"))
            stream = stack.enter_context(context.wrap_socket(stream, server_hostname=domain))
            expected = ssl.PEM_cert_to_DER_cert((ORIGIN_TLS / "localhost.pem").read_text())
            if stream.getpeercert(binary_form=True) != expected:
                raise RuntimeError("visitor TLS did not terminate at the origin")
        header = (f"POST {WEB_PATH} HTTP/1.1\r\nHost: {domain}:{port}\r\n"
                  f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
        stream.sendall(header.encode("ascii") + body)
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            return (response.status, response.getheader("X-Origin-Host"),
                    response.getheader("X-Origin-Path"), response.read())


def denied_web(network, port, domain):
    try:
        status, _, _, _ = web_request(network, port, domain, b"denied")
    except ssl.SSLCertVerificationError:
        raise RuntimeError("a rejected SNI reached a TLS endpoint") from None
    except (ConnectionError, ssl.SSLError):
        if network == "https":
            return
        raise
    expected = 404 if domain != "localhost" else 502
    if network != "http" or status != expected:
        raise RuntimeError(f"unexpected response to a rejected web request: {status}")


def web_echo(echo, edge_server, network, published, handoff):
    denied_web(network, published, "wrong.invalid")
    if echo.received.wait(0.1):
        raise RuntimeError("unexpected Host or SNI reached the origin")
    # Gateway reverse_proxy rewrites Host to the selected target. frps HTTP and TLS passthrough preserve it.
    host = f"{HOST}:{handoff}" if edge_server and network == "http" else f"localhost:{published}"
    for size in (17, 32769):
        payload = secrets.token_bytes(size)
        result = web_request(network, published, "localhost", payload)
        if result != (200, host, WEB_PATH, payload):
            raise RuntimeError(f"wrong status, Host, target or body from origin: {result[:3]!r}")


def denied(network, port):
    try:
        if network == "tcp":
            with socket.create_connection((HOST, port), timeout=0.4) as stream:
                stream.sendall(b"denied")
                if not stream.recv(1):
                    return
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(0.4)
                client.sendto(b"denied", (HOST, port))
                client.recvfrom(65536)
    except (ConnectionError, socket.timeout):
        return
    raise RuntimeError("traffic passed through a rejected registration")


def run_pair(binary, frp, root, echo, edge_server, network, failure, mux, relay):
    published, requested, handoff = configure(root, edge_server, network, echo.server_address[1], failure, mux, relay)
    server = binary if edge_server else frp / "frps"
    client = frp / "frpc" if edge_server else binary
    with process(server, root, "server", edge_server) as listener:
        wait_log(root, "server", "echo: started reverse tunnel" if edge_server else "frps tcp listen on", listener)
        with process(client, root, "client", not edge_server) as dialer:
            registered = "start proxy success" if edge_server else f"frp {network} service registered"
            if not failure:
                wait_log(root, "client", registered, listener, dialer)
                if relay and relay.rounds:
                    stress_mux(root, published, echo, relay, registered, listener, dialer, edge_server, relay.rounds)
                elif relay:
                    interrupt_mux(published, echo, relay)
                    wait_log(root, "client", registered, listener, dialer, count=2)
                    with socket.create_connection((HOST, published), timeout=5) as fresh:
                        exchange_tcp(fresh, b"fresh stream after automatic re-registration")
                elif echo.keepalive:
                    with socket.create_connection((HOST, published), timeout=6) as stream:
                        exchange_tcp(stream, b"before idle")
                        # Cross three yamux ping intervals and the non-multiplexed control deadline.
                        time.sleep(95)
                        exchange_tcp(stream, b"after idle")
                        with socket.create_connection((HOST, published), timeout=6) as other:
                            exchange_tcp(other, b"new stream after idle")
                    if (root / "client.log").read_text(errors="replace").count(registered) != 1:
                        raise RuntimeError("the client registered again instead of keeping the session alive")
                elif network in WEB:
                    web_echo(echo, edge_server, network, published, handoff)
                else:
                    concurrent_echo(network, published, mux)
            else:
                # A silent port alone is insufficient evidence that an invalid registration was attempted.
                if edge_server:
                    errors = {"hostname": "certificate", "CA": "certificate", "token": "connect to server error"}
                    marker = errors.get(failure, "proxy not permitted")
                    wait_log(root, "client", marker, listener, dialer)
                elif failure in ("hostname", "CA"):
                    wait_log(root, "client", "frp control session unavailable", listener, dialer)
                else:
                    marker = "token in login" if failure == "token" else "port not allowed"
                    wait_log(root, "server", marker, listener, dialer)
                if network in WEB:
                    denied_web(network, published, "localhost")
                else:
                    for port in {published, requested}:
                        denied(network, port)
                if echo.received.wait(0.1):
                    raise RuntimeError("a rejected registration reached the local service")
                if registered in (root / "client.log").read_text(errors="replace"):
                    raise RuntimeError("client reported a successful registration despite invalid settings")
            if listener.poll() is not None or dialer.poll() is not None:
                raise RuntimeError("peer stopped during the test")


@contextlib.contextmanager
def serve(server):
    worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    worker.start()
    try:
        yield
    finally:
        server.shutdown()
        worker.join()


def exercise(binary, frp, edge_server, network, failure, mux=False, keepalive=False, interrupt=False, rounds=0):
    if network in WEB:
        service, handler = ThreadingHTTPServer, EchoWeb
    elif network == "udp":
        service, handler = socketserver.UDPServer, EchoDatagram
    else:
        service, handler = socketserver.ThreadingTCPServer, Echo
    with tempfile.TemporaryDirectory(prefix="tauedge-frp-") as directory, service((HOST, 0), handler) as echo:
        root = Path(directory)
        echo.received = threading.Event()
        echo.resume = threading.Event() if interrupt else None
        echo.keepalive = keepalive or bool(rounds)
        echo.tls = None
        if network == "https":
            echo.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            echo.tls.load_cert_chain(ORIGIN_TLS / "localhost.pem", ORIGIN_TLS / "localhost.key")
        try:
            with contextlib.ExitStack() as stack:
                stack.enter_context(serve(echo))
                relay = None
                if interrupt:
                    relay = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Transport))
                    relay.connections = queue.Queue()
                    relay.discard = None
                    relay.rounds = rounds
                    stack.enter_context(serve(relay))
                    stack.callback(echo.resume.set)
                run_pair(binary, frp, root, echo, edge_server, network, failure, mux, relay)
        except Exception:
            for log in sorted(root.glob("*.log")):
                text = log.read_text(errors="replace")
                for key in root.glob("*.token"):
                    text = text.replace(key.read_text().strip(), "[redacted]")
                print(log.name, text[-2000:])
            raise


class Stun(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        if len(query) < 20 or query[4:8] != bytes.fromhex("2112a442"):
            return
        ip, port = self.client_address
        if self.server.remap:
            # The visitor gathers first. Only its second STUN observation changes.
            if self.server.visitor is None:
                self.server.visitor = port
            if self.server.visitor == port:
                port = self.server.remap
        if self.server.blackhole:
            port = self.server.blackhole
        address = struct.unpack("!I", socket.inet_aton(ip))[0]
        response = (struct.pack("!HH", 257, 24) + query[4:20] +
                    struct.pack("!HHHHI", 32, 8, 1, port ^ 0x2112, address ^ 0x2112a442) +
                    struct.pack("!HHHHI", 0x802c, 8, 1, self.server.other, address))
        sock.sendto(response, self.client_address)


def private_case(binary, frp, root, network, edge, tcp, stun, failure):
    endpoint, port, _ = ports("tcp")
    token = secrets.token_hex(32)
    secret = secrets.token_hex(32)
    visitor_key = secrets.token_hex(32) if failure == "secret" else secret
    (root / "token").write_text(token)
    for name in ("example.pem", "example.key", "example-ca.pem"):
        shutil.copyfile(TLS / name, root / name)
    with contextlib.ExitStack() as stack:
        peers = []
        for role in ("server", "client", "visitor"):
            sk = visitor_key if role == "visitor" else secret
            (root / role).write_text(sk)
            local = tcp if role == "client" else port
            use_edge = role == edge or edge == "all"
            if use_edge:
                text = f"""[node]
id = "private"
services = ["tunnel"]
[log]
level = "debug"
[[tunnel]]
protocol = "frp"
tag = "echo"
role = "{role}"
network = "{network}"
endpoint = "{HOST}:{endpoint}"
token_file = "token"
secret_file = "{role}"
tcp_mux = true
"""
                if edge == "all":
                    text += 'xtcp_random_ports=true\n'
                if role == "server" or (role == "client" and network == "xtcp"):
                    text += 'certificate_path="example.pem"\nkey_path="example.key"\n'
                if role != "server":
                    text += f'local="{HOST}:{local}"\nca_file="example-ca.pem"\nserver_name="localhost"\n'
                    if network == "xtcp":
                        text += f'bind="{HOST}"\nallow=["{HOST}"]\nstun=["{HOST}:{stun[0]}","{HOST}:{stun[1]}"]\n'
                        if role == "visitor" and edge != "all":
                            text += 'xtcp_native_tls=true\nfallback="backup"\n'
            else:
                text = f"""auth.method = "token"
auth.token = "{token}"
auth.additionalScopes = ["HeartBeats","NewWorkConns"]
log.level = "debug"
log.disablePrintColor = true
"""
                if role == "server":
                    text += f"""bindAddr = "{HOST}"
bindPort = {endpoint}
transport.tls.force = true
transport.tls.certFile = "example.pem"
transport.tls.keyFile = "example.key"
"""
                else:
                    text += f"""serverAddr = "{HOST}"
serverPort = {endpoint}
natHoleStunServer = "{HOST}:{stun[0]}"
transport.wireProtocol = "v1"
transport.tls.enable = true
transport.tls.trustedCaFile = "example-ca.pem"
transport.tls.serverName = "localhost"
"""
                    if role == "client":
                        text += f"""[[proxies]]
name = "echo"
type = "{network}"
secretKey = "{sk}"
localIP = "{HOST}"
localPort = {tcp}
"""
                        if edge == "visitor" and network == "xtcp":
                            text += f"""[[proxies]]
name = "backup"
type = "stcp"
secretKey = "{visitor_key}"
localIP = "{HOST}"
localPort = {tcp}
"""
                    else:
                        text += f"""[[visitors]]
name = "visit"
serverName = "echo"
type = "{network}"
secretKey = "{sk}"
bindAddr = "{HOST}"
bindPort = {port}
"""
                        if network == "xtcp":
                            text += 'protocol = "quic"\n'
            (root / f"{role}.toml").write_text(text)
            executable = binary if use_edge else frp / ("frps" if role == "server" else "frpc")
            peers.append(stack.enter_context(process(executable, root, role, use_edge)))
            if role == "server":
                wait_log(root, role, "started reverse tunnel" if use_edge else "frps started", *peers)
            if role == "client":
                wait_log(root, role, "service registered" if use_edge else "start proxy success", *peers)
        time.sleep(.45)
        assert all(p.poll() is None for p in peers)
        with socket.create_connection((HOST, port), timeout=18) as visitor:
            if failure == "secret":
                visitor.sendall(b"denied")
                try:
                    assert not visitor.recv(1)
                except ConnectionResetError:
                    pass
            else:
                exchange_tcp(visitor, secrets.token_bytes(32768))
        if edge == "all":
            assert "negotiated random ports as sender" in (root / "visitor.log").read_text()
            assert "negotiated random ports as receiver" in (root / "client.log").read_text()
        if network == "xtcp" and edge == "visitor":
            log = (root / "visitor.log").read_text()
            assert ("direct path timed out" in log) == (failure in ("timeout", "stun"))
            assert ("no STUN response" in log) == (failure == "stun")
            if not failure:
                assert "punched UDP path" in log
    print("PASS", network, edge, failure or "transfer", flush=True)


def private_cases(binary, frp):
    with contextlib.ExitStack() as stack:
        echo = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Echo))
        echo.resume, echo.keepalive, echo.received = None, False, threading.Event()
        blackhole = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        blackhole.bind((HOST, 0))
        servers = [stack.enter_context(socketserver.UDPServer((HOST, 0), Stun)) for _ in range(2)]
        stun = [item.server_address[1] for item in servers]
        for i, server in enumerate(servers):
            server.other = stun[1-i]
        for service in [echo, *servers]:
            threading.Thread(target=service.serve_forever, daemon=True).start()
        for network in ("stcp", "xtcp"):
            roles = ["server", "client", "visitor"]
            if network == "xtcp":
                roles.append("all")
            for edge in roles:
                cases = [None, "secret"] if edge == "visitor" else [None]
                if edge == "visitor" and network == "xtcp":
                    cases += ["timeout", "stun"]
                for failure in cases:
                    for server in servers:
                        server.visitor = None
                        server.remap = blackhole.getsockname()[1] if edge == "all" and server == servers[1] else None
                        server.blackhole = blackhole.getsockname()[1] if failure == "timeout" else None
                    with tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        try:
                            observers = [blackhole.getsockname()[1]] * 2 if failure == "stun" else stun
                            private_case(binary, frp, root, network, edge, echo.server_address[1], observers, failure)
                        except BaseException:
                            for file in root.glob("*.log"):
                                print(file.name, file.read_text(errors="replace")[-1500:])
                            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tauedge", type=Path)
    parser.add_argument("frp_dir", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stress", type=int, metavar="N", help="exercise capacity, N reconnects and silent loss")
    mode.add_argument("--keepalive", action="store_true", help="run only the 95-second idle multiplexing checks")
    mode.add_argument("--private", action="store_true")
    args = parser.parse_args()
    binary = args.tauedge.resolve(strict=True)
    frp = args.frp_dir.resolve(strict=True)
    if args.private:
        return private_cases(binary, frp)
    if args.stress is not None:
        if args.stress < 1:
            parser.error("--stress must be positive")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            cases = [pool.submit(exercise, binary, frp, server, "tcp", None, mux=True,
                                 interrupt=True, rounds=args.stress) for server in (False, True)]
            for case in cases:
                case.result()
        return
    if args.keepalive:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            cases = [pool.submit(exercise, binary, frp, server, "tcp", None, mux=True, keepalive=True)
                     for server in (False, True)]
            for case in cases:
                case.result()
        print("PASS both yamux sessions kept their original streams and accepted new work after 95 seconds idle")
        return
    for edge_server in (False, True):
        direction = "frpc -> tauedge" if edge_server else "tauedge -> frps"
        for network in ("tcp", "udp", *WEB):
            exercise(binary, frp, edge_server, network, None, mux=True)
            print(f"PASS {direction} {network}: default frp TCP multiplexing")
        exercise(binary, frp, edge_server, "tcp", None, mux=True, interrupt=True)
        print(f"PASS {direction} tcp: isolated backpressure and re-registered after shared transport loss")
        exercise(binary, frp, edge_server, "tcp", "token", mux=True)
        print(f"PASS {direction} tcp: rejected invalid token with multiplexing")
        for network in ("tcp", "udp"):
            cases = [None, "hostname", "CA", "token", "port"]
            if edge_server:
                cases.extend(["useEncryption", "useCompression", "server bandwidth limit"])
            for failure in cases:
                exercise(binary, frp, edge_server, network, failure)
                result = f"rejected {failure}" if failure else "concurrent echoes"
                print(f"PASS {direction} {network}: {result}")
        for network in WEB:
            exercise(binary, frp, edge_server, network, None)
            print(f"PASS {direction} {network}: routed origin, preserved body and rejected unmatched domain")
            if edge_server:
                exercise(binary, frp, edge_server, network, "domain")
                print(f"PASS {direction} {network}: rejected unauthorized custom domain")
                if network == "http":
                    exercise(binary, frp, edge_server, network, "http auth")
                    print(f"PASS {direction} {network}: rejected unsupported HTTP authentication")


if __name__ == "__main__":
    main()
