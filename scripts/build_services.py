#!/usr/bin/env python3
"""Build the standalone services with native Xmake and stage the executables for process tests."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "deps" / "src"
BIN = ROOT / "build-services" / "bin"


def build(project, mode, out, names, flags):
    # Windows Git Bash sets MSYSTEM and Xmake then selects MSYS instead of MSVC.
    # Run the native executable directly, even when this script is launched under Bash.
    environment = os.environ.copy()
    if os.name == "nt":
        environment.pop("MSYSTEM", None)
        flags = ["-p", "windows", *flags]
    for args in (["f", "-c", "-m", mode, "-o", out, "-y", "--tests=n", *flags], ["build", "-y"]):
        subprocess.run(["xmake", *args], cwd=project, env=environment, check=True)
    for name in names:
        filename = name + (".exe" if os.name == "nt" else "")
        binary, = (project / out).glob(f"*/*/{mode}/{filename}")
        dest = BIN / filename
        shutil.copy2(binary, dest)
        subprocess.run([dest, "--version"], check=True)


def main(mode, flags):
    if mode not in ("release", "debug"):
        raise SystemExit("expected release or debug")
    subprocess.run([sys.executable, "-I", ROOT / "scripts/check_components.py"], check=True)
    if (SRC / "PROFILE").read_text() != "all":
        raise SystemExit("Reconfigure deps with --components=all")
    BIN.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for src, name in (("tau_tun", "tauFIN"), ("tau_tide", "tauTIDE"), ("tau_wave", "tauWAVE")):
            shutil.copytree(SRC / src, work / name)
        # Build before staging PORT to verify WAVE has no implicit dependency on it.
        build(work / "tauWAVE", mode, "build", ["tauwave"], ["--port_dir=unavailable", *flags])
        shutil.copytree(SRC / "tau_port", work / "tauPORT")
        build(work / "tauPORT", mode, "build", ["tauport-server", "tauport-client"],
              ["--tide_dir=unavailable", *flags])
    build(ROOT, mode, "build-gateway", ["tauedge"], flags)
    for name, expected in (("tauedge", "tauedge gateway"), ("tauwave", "tauwave wave tide tun")):
        path = BIN / (name + (".exe" if os.name == "nt" else ""))
        features = subprocess.check_output([path, "--features"], text=True).strip()
        if features != expected:
            raise SystemExit(f"{name}: expected {expected!r}, got {features!r}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: build_services.py {release|debug} [Xmake toolchain flags]")
    main(sys.argv[1], sys.argv[2:])
