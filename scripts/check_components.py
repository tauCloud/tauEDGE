"""Verify the staged tauCloud source distributions, including their license files."""
import argparse
import hashlib
import json
import re
from pathlib import Path

DEPS = Path(__file__).resolve().parents[1] / "deps"


def digest(root):
    result = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        rel = path.relative_to(root)
        if rel.parts[0] in {".xmake", "build"} or path.name == ".DS_Store":
            continue
        if path.is_symlink():
            raise ValueError(f"unexpected symlink {path}")
        if path.is_file():
            data = path.read_bytes()
            if b"\0" not in data:
                data = data.replace(b"\r\n", b"\n")
            result.update(rel.as_posix().encode() + b"\0" + hashlib.sha256(data).digest())
    return result.hexdigest()


def verify(deps):
    lock, = deps.glob("*.lock")
    manifest = json.loads(lock.read_text(encoding="utf-8"))
    src = deps / "src"
    if set(manifest["components"]) != {"tau_tun", "tau_port", "tau_tide", "tau_wave"}:
        raise ValueError("incomplete component manifest")
    profile = (src / "PROFILE").read_text()
    if profile not in ("gateway", "all"):
        raise ValueError("unknown component profile")
    if (src / "VERSION").read_text() != lock.stem or not (src / f"{lock.stem}.{profile}.ready").is_file():
        raise ValueError("stale component packages")
    wanted = set(manifest["components"])
    if profile == "gateway":
        wanted.clear()
        for name in ("network", "contracts"):
            if not (deps.parent / "gateway" / name / "LICENSE").is_file():
                raise ValueError(f"missing gateway/{name}/LICENSE")
    if {p.name for p in src.iterdir() if p.is_dir()} != wanted:
        raise ValueError("component set does not match profile")
    for name in sorted(wanted):
        entry = manifest["components"][name]
        root = src / name
        for notice in entry["notices"]:
            if not (root / notice).is_file():
                raise ValueError(f"missing {name}/{notice}")
        if digest(root) != entry["sha256"]:
            raise ValueError(f"{name} differs from {entry['revision']}")
        print(entry["repo"], entry["revision"][:12], entry["license"])


def release_version(project, directory):
    build = (directory / "xmake.lua").read_text(encoding="utf-8")
    pattern = r'^local edge_version = "([^"]+)"' if project == "tauEDGE" else r'^\s*set_version\("([^"]+)"\)'
    version, = re.findall(pattern, build, re.MULTILINE)
    title = (directory / "RELEASE_NOTES.md").read_text(encoding="utf-8").splitlines()[0]
    if title != f"# {project} {version.replace('-alpha.', ' Alpha ')}":
        raise ValueError(f"{project} release notes disagree with {version}")
    return version


def verify_release(deps, cli):
    lock, = deps.glob("*.lock")
    manifest = json.loads(lock.read_text(encoding="utf-8"))
    for name, entry in manifest["components"].items():
        if (deps / "src/PROFILE").read_text() == "gateway":
            continue
        release_version(entry["repo"], deps / "src" / name)
    version = release_version("tauEDGE", deps.parent)
    if cli != f"tauedge {version}":
        raise ValueError(f"expected tauedge {version}, got {cli!r}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", metavar="CLI_VERSION", help="also verify release notes and the CLI version string")
    arguments = parser.parse_args()
    verify(DEPS)
    if arguments.release is not None:
        verify_release(DEPS, arguments.release)
