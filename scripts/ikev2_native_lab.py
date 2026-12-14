#!/usr/bin/env python3
"""Generate a disposable two-device certificate lab. Never installs a profile or modifies the host VPN."""

import argparse
import ipaddress
import os
from pathlib import Path
import plistlib
import re
import secrets
import subprocess
import tempfile
import uuid


def payload(kind, label, **values):
    uid = str(uuid.uuid4()).upper()
    return dict(PayloadType=kind, PayloadUUID=uid, PayloadVersion=1, PayloadDisplayName=label,
                PayloadIdentifier="test.tauedge.lab." + uid, **values)


def apple_profile(root, device, user, server, address, issuer):
    ca = payload("com.apple.security.root", issuer, PayloadContent=(root / "ca.cer").read_bytes())
    # Keep the PKCS#12 password separate so the file alone cannot unlock the private key.
    identity = payload("com.apple.security.pkcs12", user, PayloadContent=(device / "device.p12").read_bytes())
    algorithms = dict(EncryptionAlgorithm="AES-256", IntegrityAlgorithm="SHA2-256", DiffieHellmanGroup=19)
    ike = dict(RemoteAddress=address, RemoteIdentifier=server, LocalIdentifier=user,
               AuthenticationMethod="Certificate", CertificateType="ECDSA256",
               PayloadCertificateUUID=identity["PayloadUUID"], ExtendedAuthEnabled=0,
               ServerCertificateIssuerCommonName=issuer, ServerCertificateCommonName=server,
               IKESecurityAssociationParameters=algorithms, ChildSecurityAssociationParameters=algorithms,
               EnablePFS=0, DisableMOBIKE=0, DisableRedirect=1)
    name = "tauEDGE lab " + user
    vpn = payload("com.apple.vpn.managed", name, UserDefinedName=name, VPNType="IKEv2", IKEv2=ike,
                  IPv4={"OverridePrimary": 0})
    profile = payload("Configuration", name, PayloadContent=[ca, identity, vpn])
    (device / "lab.mobileconfig").write_bytes(plistlib.dumps(profile))


def generate(args):
    root = args.directory.resolve()
    root.mkdir(mode=0o700)
    node = root / "node"
    node.mkdir()
    issuer = "tauEDGE lab " + secrets.token_hex(6)
    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        def openssl(*params):
            subprocess.run([args.openssl, *params], cwd=tmp, check=True, stdin=subprocess.DEVNULL)

        openssl("req", "-x509", *key, "-days", "2", "-sha256", "-subj", "/CN=" + issuer,
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign",
                "-keyout", "ca.key", "-out", "ca.pem")
        openssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", root / "ca.cer")
        config = f'''[node]
id = "native-lab"
services = ["vpn", "vnet"]

[ikev2]
listen = "0.0.0.0:4500/udp"
dual_stack = false
init_port = 500
auth = "certificate"
cipher = "aes-cbc-sha256"
aes_bits = 256
id_type = "fqdn"
responder_id = "{args.server}"
certificate_path = "edge.pem"
key_path = "edge.key"
mobike = true
dpd_interval = "15s"
child_rekey_interval = "2m"
ike_rekey_interval = "4m"
'''
        for serial, name in enumerate(("edge", "alice", "bob"), 1):
            dns = args.server if name == "edge" else name + ".lab.test"
            usage = "serverAuth" if name == "edge" else "clientAuth"
            private = node / "edge.key" if name == "edge" else Path(tmp) / (name + ".key")
            leaf = node / (name + ".pem")
            openssl("req", "-new", *key, "-subj", "/CN=" + dns, "-keyout", private, "-out", "leaf.csr")
            (Path(tmp) / "leaf.ext").write_text(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                f"extendedKeyUsage={usage},1.3.6.1.5.5.8.2.2\nsubjectAltName=DNS:{dns}\n", encoding="ascii")
            openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-set_serial", str(serial), "-days", "2", "-sha256", "-extfile", "leaf.ext", "-out", leaf)
            openssl("verify", "-CAfile", "ca.pem", "-verify_hostname", dns, leaf)
            if name == "edge":
                continue
            device = root / name
            device.mkdir()
            password = root / (name + ".password")
            password.write_text(secrets.token_urlsafe(24) + "\n", encoding="ascii")
            openssl("pkcs12", "-export", "-inkey", private, "-in", leaf, "-name", dns,
                    "-passout", "file:" + str(password), "-out", device / "device.p12")
            apple_profile(root, device, dns, args.server, args.address, issuer)
            partner = "alice" if name == "bob" else "bob"
            config += f'''
[[ikev2.peers]]
account_id = "lab"
device_id = "{name}"
key_id = "{dns}"
certificate_path = "{name}.pem"
partner = "{partner}"
address = "10.23.0.{serial - 1}"
'''
        (node / "node.toml").write_text(config, encoding="ascii")
    subprocess.run([args.binary, "check", "-c", "node.toml"], cwd=node, check=True)
    print("Generated lab files in", root)
    print("Only node/ belongs on the gateway. Keep passwords separate from device files.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("directory", type=Path, help="new private directory outside the repository")
    parser.add_argument("--server", default="vpn.lab.test", help="DNS name used for gateway authentication")
    parser.add_argument("--address", required=True, help="test gateway IPv4 address")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3 executable")
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}", args.server) or (
            len(args.server) > 253 or args.server in ("alice.lab.test", "bob.lab.test") or args.server.endswith("-")):
        parser.error("expected a distinct lower-case gateway DNS name")
    args.address = str(ipaddress.IPv4Address(args.address))
    if Path(__file__).resolve().parents[1] in args.directory.resolve().parents:
        parser.error("keep private keys outside this checkout")
    if os.name != "posix":
        parser.error("generate the files on a POSIX host with private file permissions")
    os.umask(0o077)
    generate(args)


if __name__ == "__main__":
    main()
