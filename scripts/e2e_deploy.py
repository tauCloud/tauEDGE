"""Install, upgrade and roll back two different real gateway builds in a disposable prefix."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile


def digest(binary):
    return hashlib.sha256(binary.read_bytes()).hexdigest()


def exercise(root, edge, tide, previous=None):
    prefix = root / "isolated gateway"
    current = prefix / "current"
    binary = current / "tauedge"
    toml = root / "gateway.toml"
    source = Path(__file__).resolve().parents[1]
    tool = source / "scripts/deploy_gateway.sh"
    config = (source / "examples/gateway.toml").read_bytes()
    toml.write_bytes(config)

    def run(action, *args, fail=False):
        result = subprocess.run([tool, action, prefix, *args], text=True, capture_output=True, timeout=30)
        assert (result.returncode == 0) != fail, result
        return result.stdout

    first, second = digest(edge), digest(tide)
    assert first != second
    if previous:
        prior = digest(previous)
        assert prior != first
        run("install", previous, prior, toml)
        run("upgrade", edge, first)
        assert digest(binary) == first and toml.read_bytes() == config
        run("rollback")
        assert digest(binary) == prior and toml.read_bytes() == config
        print("PASS previous gateway upgrade and rollback with unchanged configuration")
        prefix = root / "fresh gateway"
        current = prefix / "current"
        binary = current / "tauedge"
    run("install", edge, first, toml)
    initial = current.resolve(strict=True)
    assert initial.parent == prefix / "releases" and digest(binary) == first
    assert "features=tauedge gateway\n" in run("status")
    run("install", tide, second, toml, fail=True)
    run("rollback", fail=True)
    run("upgrade", tide, first, fail=True)
    toml.write_text("invalid = [")
    run("upgrade", tide, second, fail=True)
    assert current.resolve() == initial and digest(binary) == first
    toml.write_bytes(config)
    assert list((prefix / "releases").iterdir()) == [initial]
    # Leftover activation after abrupt termination must not silently take over.
    lock = prefix / ".deploy.lock"
    lock.mkdir()
    (lock / "next").symlink_to("releases/incomplete")
    run("upgrade", tide, second, fail=True)
    assert current.resolve() == initial
    (lock / "next").unlink()
    lock.rmdir()
    run("upgrade", tide, second)
    assert digest(binary) == second and "anytls-outbound" in run("status")
    assert run("upgrade", tide, second).startswith("unchanged ")
    toml.write_text("invalid = [")
    run("rollback", fail=True)
    assert digest(binary) == second
    toml.write_bytes(config)
    run("rollback")
    assert current.resolve(strict=True) == initial and digest(binary) == first and toml.read_bytes() == config
    print("PASS fresh install, staged validation, interrupted activation, upgrade and rollback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True)
    parser.add_argument("--tide", type=Path, required=True)
    parser.add_argument("--previous", type=Path, help="also exercise an earlier default gateway binary")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        exercise(Path(work).resolve(), args.edge.resolve(), args.tide.resolve(), args.previous)
