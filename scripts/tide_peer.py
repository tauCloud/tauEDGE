"""Generate matching, local-only WAVE and EDGE fixtures for tests and benchmarks."""
from contextlib import contextmanager
from pathlib import Path
import subprocess
from types import SimpleNamespace

from e2e_components import HOST, TLS, ports

PROFILES = ("anytls", "vless", "vision", "reality", "hysteria2")
FLOW = 'flow = "xtls-rprx-vision"'


@contextmanager
def peer(wave, root, profile, port, *, site_port=None):
    """REALITY uses an ephemeral key and a loopback TLS 1.3 site."""
    protocol = "vless" if profile in ("vision", "reality") else profile
    field, secret = (("uuid", "b831381d-6324-4d53-ad4f-8cda48b30811")
                     if protocol == "vless" else ("password", "change-me-alice"))
    flow = FLOW if profile in ("vision", "reality") else ""
    server_tls = f'''[inbound.tls]
certificate_path = "{TLS / 'example.pem'}"
key_path = "{TLS / 'example.key'}"'''
    ca = TLS / "example-ca.pem"
    gateway_tls = f'certificate_path = "{ca}"'
    branch_tls = f'ca = "{ca}"'
    site = None
    if profile == "reality":
        for name in ("example.pem", "example.key"):
            if not (TLS / name).is_file():
                raise RuntimeError(f"missing loopback TLS fixture: {name}")
        keys = dict(row.split(": ", 1) for row in subprocess.check_output(
            [wave, "generate", "reality-keypair"], text=True, timeout=10).splitlines())
        if site_port is None:
            site_port, = ports(1)
        server_tls = f'''[inbound.reality]
dest = "{HOST}:{site_port}"
server_names = ["localhost"]
private_key = "{keys['PrivateKey']}"
short_id = ["{keys['ShortId']}"]'''
        branch_tls = f'''public_key = "{keys['PublicKey']}"
short_id = "{keys['ShortId']}"'''
        gateway_tls = '[outbound.tls.reality]\n' + branch_tls
        openssl = Path("/opt/homebrew/opt/openssl/bin/openssl")
        site = subprocess.Popen([openssl if openssl.exists() else "openssl", "s_server", "-quiet", "-www",
                                 "-accept", f"{HOST}:{site_port}", "-alpn", "h2,http/1.1",
                                 "-cert", TLS / "example.pem", "-key", TLS / "example.key"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        server = root / "wave.toml"
        server.write_text(f'''[node]
id = "peer"
services = ["proxy"]
[[inbound]]
tag = "peer"
type = "{protocol}"
listen = "{HOST}:{port}"
[[inbound.users]]
name = "alice"
{field} = "{secret}"
{flow}
{server_tls}
[[outbound]]
tag = "direct"
type = "direct"
''')
        secret_path = root / "secret"
        secret_path.write_text(secret + "\n")
        via = f'''[via]
type = "{protocol}"
host = "{HOST}"
port = {port}
server_name = "localhost"
{flow}
{branch_tls}
secret_file = "secret"
'''
        outbound = f'''[[outbound]]
tag = "peer"
type = "{protocol}"
server = "{HOST}:{port}"
{field} = "{secret}"
{flow}
[outbound.tls]
server_name = "localhost"
{gateway_tls}
[route]
final = "peer"
'''
        yield SimpleNamespace(protocol=protocol, server=server, secret=secret, field=field,
                              via=via, outbound=outbound)
        if site and site.poll() is not None:
            raise RuntimeError("local TLS site stopped unexpectedly")
    finally:
        if site:
            site.terminate()
            site.wait(timeout=5)
