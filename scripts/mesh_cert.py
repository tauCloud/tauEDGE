"""Throwaway identities for mesh and configuration cluster tests."""
import hashlib
import ssl
import subprocess


def cert(root, name):
    def run(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True)

    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", name + ".key")
    base = ["req", "-new", "-key", name + ".key", "-subj", "/CN=" + name]
    if name == "ca":
        (root / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=root\n[dn]\n[root]\n"
                                     "basicConstraints=critical,CA:TRUE\nsubjectKeyIdentifier=hash\nkeyUsage=critical,keyCertSign,cRLSign\n")
        run(*base, "-x509", "-sha256", "-days", "1", "-config", "ca.cnf", "-out", "ca.pem")
    else:
        run(*base, "-out", "req")
        (root / "leaf.cnf").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                       "authorityKeyIdentifier=keyid:always\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost\n")
        run("x509", "-req", "-in", "req", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-sha256", "-days", "1", "-extfile", "leaf.cnf", "-out", name + ".pem")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / (name + ".pem")).read_text())).hexdigest()
