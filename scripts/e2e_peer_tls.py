#!/usr/bin/env python3
"""Two standalone gateways using PACE mutual TLS, without a tunnel or a proxy service."""
import argparse
import contextlib
import http.client
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

# python -I omits the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_distribution import HOST, get, node, ready, unavailable
from e2e_management import wait_for
sys.path.pop(0)

TLS = Path(__file__).resolve().parents[1] / "examples/tls"
ASSET = "/peer.txt"


def client_identity(root, name, issuer=None):
    # Use throwaway client roots independent of the sample server's root.
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, stdout=subprocess.DEVNULL)

    (root / "ca.cnf").write_text("""[req]
distinguished_name=dn
x509_extensions=ca
[dn]
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
""")
    (root / "client.cnf").write_text("""basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
""")
    for key in ([f"{name}.key"] if issuer else [f"{name}.key", f"{name}-ca.key"]):
        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
    if not issuer:
        issuer = name
        openssl("req", "-config", "ca.cnf", "-new", "-x509", "-key", f"{name}-ca.key",
                "-subj", f"/CN={name}-ca", "-days", "1", "-sha256", "-out", f"{name}-ca.pem")
    openssl("req", "-new", "-key", f"{name}.key", "-subj", f"/CN={name}", "-out", f"{name}.csr")
    openssl("x509", "-req", "-days", "1", "-sha256", "-in", f"{name}.csr", "-CA", f"{issuer}-ca.pem",
            "-CAkey", f"{issuer}-ca.key", "-set_serial", "2" if issuer == name else "3", "-extfile", "client.cnf", "-out", f"{name}.pem")


def run(binary, root):
    with contextlib.ExitStack() as reserve:
        def port():
            sock = reserve.enter_context(socket.socket())
            sock.bind((HOST, 0))
            return sock.getsockname()[1]

        origin, https, h2, missing, wrong, untrusted, other = (port() for _ in range(7))
    for name in ("east", "west"):
        client_identity(root, name)
    client_identity(root, "north", "east")
    trust = root / "clients.pem"
    trust.write_bytes((root / "east-ca.pem").read_bytes())
    (root / "www").mkdir()
    (root / "www/peer.txt").write_bytes(b"shared")
    origin_config = root / "origin.toml"
    origin_config.write_text(f"""[node]
id="origin"
services=["gateway"]
[[inbound]]
tag="site"
type="reverse_proxy"
listen="{HOST}:{origin}"
client_ca_file="clients.pem"
files={{root="www"}}
[inbound.tls]
certificate_path="{TLS}/example.pem"
key_path="{TLS}/example.key"
""")

    def listener(port, peer, protocol="https", ca=TLS / "example-ca.pem"):
        text = f'''[[inbound]]
tag="site-{port}"
type="reverse_proxy"
listen="{HOST}:{port}"
upstream_ca_file="{ca}"
'''
        if peer:
            text += f'''upstream_certificate_path="{peer}.pem"
upstream_key_path="{peer}.key"
'''
        if protocol == "h2":
            text += '[[inbound.routes]]\npath="/"\n'
        return text + f'target="{protocol}://{HOST}:{origin}"\n'

    config = root / "edge.toml"
    config.write_text('[node]\nid="edge"\nservices=["gateway"]\n' +
                      listener(https, "east") + listener(h2, "east", "h2") + listener(missing, None) +
                      listener(wrong, "west") + listener(untrusted, "east", ca="east-ca.pem") +
                      listener(other, "north", "h2"))
    # Every route on a restricted listener needs an explicit read grant.
    base = origin_config.read_text().replace('files={root="www"}', '')
    grant = 'readers=[{node="east",certificate_path="east.pem"}]'
    north = grant.replace("east", "north")
    def route(path, readers):
        return f'[[inbound.routes]]\npath="{path}"\nfiles={{root="www"}}\n{readers}\n'

    restricted = base + route("/", grant) + route("/north", north)
    for bad in (base + route("/", "readers=[]"), base + route("/", grant) + route("/north", ""),
                restricted.replace('client_ca_file="clients.pem"', ''),
                restricted.replace('north.pem', 'east.pem'), restricted.replace('east.pem', 'missing.pem')):
        invalid = root / "invalid.toml"
        invalid.write_text(bad)
        if not subprocess.run([binary, "check", "-c", invalid], capture_output=True).returncode:
            raise RuntimeError("invalid peer grant accepted")
    for settings in [origin_config, config]:
        subprocess.run([binary, "check", "-c", settings], check=True)
    with subprocess.Popen([binary, "run", "-c", origin_config]) as proc:
        try:
            with node(binary, config):
                ready(https, ASSET, b"shared")
                ready(h2, ASSET, b"shared")
                for port in [missing, wrong, untrusted]:
                    unavailable(port, ASSET)
                # Keep the visitor connection open so EDGE reuses its authenticated HTTP/2 session
                # to the origin. Both ends of the peer hop use PACE, including on systems whose
                # Python TLS library lacks TLS 1.3 support.
                with contextlib.closing(http.client.HTTPConnection(HOST, h2, timeout=3)) as conn:
                    conn.request("GET", ASSET)
                    response = conn.getresponse()
                    if response.status != 200 or response.read() != b"shared" or conn.sock is None:
                        raise RuntimeError("authenticated TLS session failed")
                    previous = conn.sock
                    trust.write_bytes((root / "west-ca.pem").read_bytes())
                    proc.send_signal(signal.SIGHUP)
                    ready(wrong, ASSET, b"shared")
                    conn.request("GET", ASSET)
                    response = conn.getresponse()
                    if response.status != 403 or previous is not conn.sock:
                        raise RuntimeError(f"stale peer connection returned HTTP {response.status} instead of 403")
                    response.read()
                unavailable(https, ASSET)
                unavailable(h2, ASSET)
                trust.write_bytes((root / "east-ca.pem").read_bytes())
                origin_config.write_text(restricted)
                proc.send_signal(signal.SIGHUP)
                wait_for(lambda: get(https, ASSET)[0] == 200, "reader pin activation")
                ready(h2, ASSET, b"shared")
                ready(other, "/north/peer.txt", b"shared")
                for port, path in [(other, ASSET), (h2, "/north/peer.txt"), (https, "/north/peer.txt")]:
                    if get(port, path, {"X-Node-ID": "east"})[0] != 403:
                        raise RuntimeError("same-CA peer crossed the selected route")
                with contextlib.closing(http.client.HTTPConnection(HOST, https, timeout=3)) as conn:
                    for method, status in [("HEAD", 200), ("POST", 403)]:
                        conn.request(method, ASSET)
                        response = conn.getresponse()
                        response.read()
                        if response.status != status:
                            raise RuntimeError(f"{method} returned {response.status}")
                expired = grant.replace('node=', 'expires_at=1,node=')
                origin_config.write_text(base + route("/", expired) + route("/north", north))
                proc.send_signal(signal.SIGHUP)
                wait_for(lambda: get(h2, ASSET)[0] == 403, "expired grant rejection")
                if get(https, ASSET)[0] != 403:
                    raise RuntimeError("expired grant remained active")
                ready(other, "/north/peer.txt", b"shared")
                print("PASS same-CA public key bindings, route isolation, expiry and read-only methods")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
        if proc.returncode:
            raise RuntimeError(f"origin exited with {proc.returncode}")
    print("PASS direct HTTPS and h2, missing and untrusted credentials, CA rotation and stale connection")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    with tempfile.TemporaryDirectory() as directory:
        run(parser.parse_args().binary.resolve(), Path(directory))
