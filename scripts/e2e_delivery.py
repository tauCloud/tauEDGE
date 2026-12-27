#!/usr/bin/env python3
"""Check explicit configuration handoff using four independently built executables."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def exercise(binary, directory):
    config = directory / "edge.toml"
    shutil.copytree(EXAMPLES / "tls", directory / "tls")
    sources = {"wave": "site-wave", "port-server": "tunnel-server", "port-client": "tunnel-client"}
    for source in sources.values():
        shutil.copyfile(EXAMPLES / (source + ".toml"), directory / (source + ".toml"))

    def configure(version, extra=""):
        lines = [(EXAMPLES / "gateway.toml").read_text()]
        for service, source in sources.items():
            lines.append(f'[[delivery]]\nservice="{service}"\ninstance="west"\n'
                         f'revision={version}\nsource="{source}.toml"\n')
        config.write_text("\n".join(lines) + extra)

    def publish(service, valid=True, instance="west"):
        result = subprocess.run([sys.executable, "-I", ROOT / "scripts/deliver_config.py", "-c", config,
                                 "--bin-dir", binary, "--directory", directory, "--service", service,
                                 "--instance", instance], timeout=40, capture_output=True)
        if valid != (result.returncode == 0):
            raise RuntimeError(f"unexpected {service} delivery result: {result.stderr!r}")
        if b"change-me" in result.stdout + result.stderr:
            raise RuntimeError("reported service credentials")
        return directory / f"tauedge-{service}-{instance}.managed.toml"

    configure(1)
    publish("wave", False, "unknown")
    publish("wave", False, "../bad")
    subprocess.run([binary / "tauedge", "check", "-c", config], check=True)
    for service, source in sources.items():
        original = directory / (source + ".toml")
        data = original.read_bytes()
        output = publish(service)
        if output.read_bytes().partition(b"\n")[2] != data or original.read_bytes() != data:
            raise RuntimeError("delivery changed the source or payload")
        before = output.stat().st_mtime_ns
        publish(service)
        if output.stat().st_mtime_ns != before:
            raise RuntimeError("same revision replaced an identical configuration")

    wave = directory / "site-wave.toml"
    managed = directory / "tauedge-wave-west.managed.toml"
    previous = managed.read_bytes()
    content = wave.read_bytes()
    wave.write_bytes(content + b"\n# conflict\n")
    publish("wave", False)
    configure(2)
    wave.write_bytes(b'[invalid\npassword="change-me"\n')
    publish("wave", False)
    if managed.read_bytes() != previous:
        raise RuntimeError("bad candidate replaced the working configuration")
    wave.write_bytes(content + b"\n# updated\n")
    publish("wave")
    current = managed.read_bytes()
    if not current.endswith(b"# updated\n"):
        raise RuntimeError("new configuration not published")
    configure(1)
    publish("wave", False)
    if managed.read_bytes() != current:
        raise RuntimeError("rolled back to an older revision")
    configure(3, '[[delivery]]\nservice="wave"\ninstance="west"\nrevision=3\nsource="bad.toml"\n')
    publish("wave", False)
    configure(3)
    config.write_text(config.read_text().replace("site-wave.toml", "../site-wave.toml"))
    publish("wave", False)
    configure(3)
    managed.write_bytes(b"# owned by the administrator\n")
    publish("wave", False)
    if managed.read_bytes() != b"# owned by the administrator\n":
        raise RuntimeError("overwrote an unmanaged file")
    print("PASS independent WAVE and PORT validation, explicit delivery, idempotence and rollback protection")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary_directory", type=Path)
    with tempfile.TemporaryDirectory() as root:
        exercise(parser.parse_args().binary_directory.resolve(strict=True), Path(root))
