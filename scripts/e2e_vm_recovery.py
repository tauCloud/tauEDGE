"""Two disposable Linux kernels and a host voter on an isolated TAP bridge. No external route."""
import argparse
from contextlib import ExitStack
import gzip
import lzma
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_cluster import cert, check, fixture, snapshot, start, successful, wait
sys.path.pop(0)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=45, **kwargs)


def bridge():
    # Only run in the freshly unshared, empty CI network namespace.
    if socket.if_nameindex() != [(1, "lo")] or Path("/proc/self/ns/net").samefile("/proc/1/ns/net"):
        raise RuntimeError("run with unshare --net")
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "lan", "type", "bridge")
    run("ip", "address", "add", "192.0.2.1/24", "dev", "lan")
    run("ip", "link", "set", "lan", "up")
    for node in "bc":
        run("ip", "tuntap", "add", "dev", node, "mode", "tap")
        run("ip", "link", "set", "dev", node, "master", "lan")
        run("ip", "link", "set", "dev", node, "up")


def prepare(root, edge, version):
    tree = root / "ram"
    for name in ("proc", "sys", "dev", "bin", "data", "etc", "tmp"):
        (tree / name).mkdir(parents=True)
    shutil.copy2(edge, tree / "tauedge")
    shutil.copy2(shutil.which("busybox"), tree / "bin/busybox")
    (tree / "bin/sh").symlink_to("busybox")
    for line in subprocess.check_output(["ldd", edge], text=True).splitlines():
        for path in line.split():
            if path.startswith("/"):
                dest = tree / path.lstrip("/")
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest)
    drivers = []
    for module in ("virtio_pci", "virtio_blk", "virtio_net", "virtio_rng", "ext4"):
        deps = subprocess.check_output(["modprobe", "-S", version, "--show-depends", module], text=True)
        for line in deps.splitlines():
            if not line.startswith("insmod "):
                continue
            source = Path(line.split()[1])
            name = source.name.split(".ko")[0] + ".ko"
            if name in drivers:
                continue
            drivers.append(name)
            target = tree / name
            if source.suffix == ".zst":
                target.write_bytes(subprocess.check_output(["zstd", "-dc", source]))
            elif source.suffix in (".xz", ".gz"):
                decode = lzma.decompress if source.suffix == ".xz" else gzip.decompress
                target.write_bytes(decode(source.read_bytes()))
            else:
                shutil.copy2(source, target)
    return tree, "\n".join(f"insmod /{name}" for name in drivers)


def ramdisk(root, tree, drivers, node, rotated):
    # Only the guest's own private key is included, and no host filesystem is mounted.
    for pem in root.glob("*.pem"):
        shutil.copy2(pem, tree / pem.name)
    identity = "replacement" if rotated else node
    shutil.copy2(root / f"{identity}.key", tree / "identity.key")
    config = (root / f"{node}.toml").read_text()
    config = config.replace(f'certificate = "{node}.pem"\nkey = "{node}.key"',
                            f'certificate = "{identity}.pem"\nkey = "identity.key"')
    config = config.replace(f'source = "{node}.snapshot"', 'source = "/data/state"')
    (tree / "center.toml").write_text(config)
    init = tree / "init"
    init.write_text(f"""#!/bin/sh
set -eu
export PATH=/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc
mount -t sysfs sysfs /sys
{drivers}
sleep 1
mount -t ext4 /dev/vda /data
ip link set lo up
ip addr add 192.0.2.{2 if node == "b" else 3}/24 dev eth0
ip link set eth0 up
if test -s /data/state.partial; then echo RESUMING; fi
(
    while ! test -s /data/state.partial && ! test -s /data/state.replica; do sleep 0.05; done
    if test -s /data/state.partial; then echo PARTIAL; fi
    while ! test -s /data/state.replica; do sleep 0.1; done
    echo REPLICATED
) &
exec /tauedge cluster serve -c /center.toml
""")
    init.chmod(0o755)
    archive = root / f"{node}.cpio"
    names = b"".join(str(path.relative_to(tree)).encode() + b"\0" for path in tree.rglob("*"))
    with archive.open("wb") as output:
        run("cpio", "--null", "-o", "-H", "newc", cwd=tree, input=names, stdout=output)
    return archive


def exercise(root, edge, kernel):
    bridge()
    branch, target = fixture(root, 3)
    cert(root, "replacement")
    for node in ("a", "b", "c", "west"):
        path = root / f"{node}.toml"
        text = path.read_text().replace("[[publish]]", "[[publish]]\nreplicate = true")
        if node != "west":
            text = text.replace('bind = "127.0.0.1"', 'bind = "0.0.0.0"')
        for i, n in enumerate("abc", 1):
            text = text.replace(f'id = "{n}"\nhost = "127.0.0.1"', f'id = "{n}"\nhost = "192.0.2.{i}"')
        pin = 'server_name = "localhost"\ncertificate = "b.pem"'
        if text.count(pin) != 1:
            raise ValueError("missing center pin")
        path.write_text(text.replace(pin, pin + '\nalternate_certificate = "replacement.pem"'))
    tree, drivers = prepare(root, edge, kernel.name.removeprefix("vmlinuz-"))
    for name in "bc":
        disk = root / f"{name}.img"
        with disk.open("xb") as file:
            file.truncate(64 * 1024 * 1024)
        run("mkfs.ext4", "-q", "-F", disk)

    def boot(node, rotated=False):
        archive = ramdisk(root, tree, drivers, node, rotated)
        log = root / f"{node}-{'new' if rotated else 'first'}.serial"
        accel = "kvm" if Path("/dev/kvm").exists() else "tcg"
        proc = subprocess.Popen([
            "qemu-system-x86_64", "-nodefaults", "-no-reboot", "-accel", accel, "-m", "512",
            "-kernel", kernel, "-initrd", archive, "-append", "console=ttyS0 quiet panic=1",
            "-display", "none", "-serial", f"file:{log}", "-device", "virtio-rng-pci",
            "-netdev", f"tap,id=net,ifname={node},script=no,downscript=no",
            "-device", f"virtio-net-pci,netdev=net,mac=52:54:00:12:34:0{2 if node == 'b' else 3}",
            "-drive", f"file={root}/{node}.img,format=raw,if=virtio,cache=none"])
        stack.callback(proc.wait, timeout=10)
        stack.callback(proc.kill)

        def expect(marker):
            if proc.poll() is not None:
                raise RuntimeError(f"VM {node} exited before {marker}")
            return log.exists() and marker in log.read_text(errors="replace")

        wait(lambda: expect("ready " + node), 75)
        if rotated and not expect("RESUMING"):
            raise RuntimeError("durable partial replica was not recovered")
        return proc, expect

    with ExitStack() as stack:
        host = start(stack, edge, "serve", root / "a.toml")
        b, expect = boot("b")
        wait(lambda: "active a" in (root / "a.log").read_text(), 30)
        boot("c")
        data = snapshot(1) + "#" + "x" * 240000
        (root / "a.snapshot").write_text(data)
        wait(lambda: expect("PARTIAL"), 30)
        b.kill()
        b.wait(timeout=10)
        wait(lambda: successful(edge, branch), 35)
        assert target.read_text() == data
        _, restored = boot("b", rotated=True)
        wait(lambda: restored("REPLICATED"), 35)
        host.kill()
        host.wait(timeout=5)
        wait(lambda: successful(edge, branch), 45)
        assert check(edge, branch).startswith("current 1 ") and target.read_text() == data
        print("PASS VM hard stop, ext4 recovery, key rotation and independent voter takeover")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", required=True, type=Path)
    parser.add_argument("--kernel", required=True, type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        try:
            exercise(Path(temp), options.edge.resolve(), options.kernel.resolve())
        except Exception:
            for file in Path(temp).glob("*.serial"):
                print(file.name, file.read_text(errors="replace")[-1400:], file=sys.stderr)
            raise
