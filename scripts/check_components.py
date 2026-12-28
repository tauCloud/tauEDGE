"""Verify the staged tauCloud source distributions, including their license files."""
import argparse
import hashlib
import json
import re
import subprocess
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
    lock = deps / "components.lock"
    manifest = json.loads(lock.read_text(encoding="utf-8"))
    fingerprint = hashlib.sha256(lock.read_bytes()).hexdigest()
    for rev in [manifest["tauRepo"], *(entry["revision"] for entry in manifest["components"].values())]:
        if not re.fullmatch("[0-9a-f]{40}", rev):
            raise ValueError("expected a full Git commit")
    src = deps / "src"
    if set(manifest["components"]) != {"tau_tun", "tau_port", "tau_tide", "tau_wave"}:
        raise ValueError("incomplete component manifest")
    profile = (src / "PROFILE").read_text()
    if profile not in ("gateway", "all"):
        raise ValueError("unknown component profile")
    if (src / "VERSION").read_text() != fingerprint or not (src / f"{fingerprint}.{profile}.ready").is_file():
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
    label = version.replace("-alpha.", " Alpha ").replace("-beta.", " Beta ")
    if title != f"# {project} {label}":
        raise ValueError(f"{project} release notes disagree with {version}")
    return version


def verify_release(deps, cli):
    lock = deps / "components.lock"
    manifest = json.loads(lock.read_text(encoding="utf-8"))
    for name, entry in manifest["components"].items():
        if (deps / "src/PROFILE").read_text() == "gateway":
            continue
        release_version(entry["repo"], deps / "src" / name)
    version = release_version("tauEDGE", deps.parent)
    if cli != f"tauedge {version}":
        raise ValueError(f"expected tauedge {version}, got {cli!r}")


def gateway_manifest(deps, binary):
    root = deps.parent
    if binary.name not in ("tauedge", "tauedge.exe"):
        raise ValueError("expected tauedge or tauedge.exe")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    pace, = re.findall(r'add_requires\("pace ([0-9.]+)"', (root / "xmake.lua").read_text(encoding="utf-8"))
    lock = deps / "components.lock"
    return {
        "commit": commit, "cli": "tauedge " + release_version("tauEDGE", root),
        "features": "tauedge gateway", "pace": pace,
        "filename": binary.name, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "components_lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
    }


def archive_checksums(info, manifest):
    return (f"{info['sha256']}  {info['filename']}\n"
            f"{hashlib.sha256(manifest.read_bytes()).hexdigest()}  {manifest.name}\n").encode()


def verify_archive(deps, directory):
    """Compare an extracted artifact with this checkout without executing its contents."""
    files = list(directory.iterdir())
    if len(files) != 3 or any(f.is_symlink() or not f.is_file() for f in files):
        raise ValueError("expected exactly three regular gateway files")
    binary, = [f for f in files if f.name in ("tauedge", "tauedge.exe")]
    manifest = directory / "manifest.json"
    info = gateway_manifest(deps, binary)
    if json.loads(manifest.read_bytes()) != info:
        raise ValueError("gateway manifest disagrees with binary or checkout")
    if (directory / "SHA256SUMS").read_bytes() != archive_checksums(info, manifest):
        raise ValueError("gateway checksum list mismatch")
    print(f"Verified {binary.name} at {info['commit']} ({info['sha256']})")


def archive_gateway(deps, binary):
    """Describe the staged, runnable default gateway, independently of optional sources."""
    binary = binary.resolve(strict=True)
    info = gateway_manifest(deps, binary)
    cli = subprocess.check_output([binary, "--version"], text=True, timeout=15).strip()
    verify_release(deps, cli)
    features = subprocess.check_output([binary, "--features"], text=True, timeout=15).strip()
    if features != info["features"]:
        raise ValueError(f"unexpected gateway features: {features}")
    manifest = binary.with_name("manifest.json")
    manifest.write_bytes((json.dumps(info, indent=2, sort_keys=True) + "\n").encode())
    binary.with_name("SHA256SUMS").write_bytes(archive_checksums(info, manifest))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", metavar="CLI_VERSION", help="also verify release notes and the CLI version string")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--archive-gateway", type=Path, metavar="BINARY",
                      help="check a trusted staged gateway and write manifest.json and SHA256SUMS alongside it")
    mode.add_argument("--verify-archive", type=Path, metavar="DIRECTORY",
                      help="check an extracted gateway against this checkout without running it or staging dependencies")
    arguments = parser.parse_args()
    if arguments.verify_archive is not None:
        if arguments.release is not None:
            parser.error("--release requires staged dependencies and cannot be used with --verify-archive")
        verify_archive(DEPS, arguments.verify_archive)
        raise SystemExit(0)
    verify(DEPS)
    if arguments.release is not None:
        verify_release(DEPS, arguments.release)
    if arguments.archive_gateway is not None:
        archive_gateway(DEPS, arguments.archive_gateway)
