"""Linux kernel link matrix. The parent always creates a disposable network namespace."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import platform
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_gateway import HOST, PROFILES, bulk, emit, gateway, metrics, origin, ping
from soak_cluster import sample
sys.path.pop(0)

# One way delay and variation in milliseconds, Mbit/s, loss and reordering in percent.
CASES = {"clean": (0, 0, 0, 0, 0), "delay": (80, 0, 100, 0, 0),
         "weak": (45, 10, 8, 0, 0), "loss": (30, 3, 30, 2, 0), "reorder": (30, 0, 30, 0, 5)}


def queue_limit(case):
    # Include in-flight packets and 250 ms of full-size queueing per direction.
    # A constant 4096 packets adds over six seconds per hop at 8 Mbit/s.
    delay, jitter, rate, _, _ = CASES[case]
    return math.ceil(rate * 1000 * (delay + jitter + 250) / (8 * 1500))


def command(*args):
    return subprocess.check_output(args, text=True, timeout=8)


@contextmanager
def link(case, selectors):
    if case == "clean":
        yield
        return
    delay, jitter, rate, loss, reorder = CASES[case]
    options = ["delay", f"{delay}ms"]
    if jitter:
        options += [f"{jitter}ms"]
    if loss:
        options += ["loss", f"{loss}%"]
    if reorder:
        options += ["reorder", f"{reorder}%"]
    # Only the gateway-to-peer leg is impaired. All competing flows share
    # one queue per direction. Never shape the local test driver as well.
    command("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio",
            "bands", "3", "priomap", *(["0"] * 16))
    try:
        for band, direction in [(2, "dst_port"), (3, "src_port")]:
            command("tc", "qdisc", "add", "dev", "lo", "parent", f"1:{band}", "handle", f"{band}0:",
                    "netem", "limit", str(queue_limit(case)), *options, "rate", f"{rate}mbit")
            for i, (protocol, port) in enumerate(selectors):
                command("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip",
                        "pref", str(10 * band + i), "flower", "ip_proto", protocol,
                        direction, str(port), "flowid", f"1:{band}")
        yield
    finally:
        command("tc", "qdisc", "del", "dev", "lo", "root")


def counters():
    data = json.loads(command("tc", "-j", "-s", "qdisc", "show", "dev", "lo"))
    return {q["handle"]: {k: q[k] for k in ("bytes", "packets", "drops")}
            for q in data if q["kind"] == "netem"}


def udp_counters():
    if not sys.platform.startswith("linux"):
        return {}
    lines = [line.split()[1:] for line in Path("/proc/net/snmp").read_text().splitlines()
             if line.startswith("Udp:")]
    keys, values = lines
    return {k: int(v) for k, v in zip(keys, values)
            if k in ("InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts")}


def udp_load(port, count):
    times = {}
    received = {}
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.connect((HOST, port))
        due = time.monotonic()
        end = due + 4 + count * .005
        while len(received) < count and time.monotonic() < end:
            if len(times) < count and time.monotonic() >= due:
                seq = len(times)
                times[seq] = time.monotonic()
                sock.send(seq.to_bytes(4, "big") + bytes(1196))
                due = times[seq] + .005
            remaining = max(0, due - time.monotonic()) if len(times) < count else .1
            if select.select([sock], [], [], remaining)[0]:
                data = sock.recv(1201)
                seq = int.from_bytes(data[:4], "big")
                if seq not in times or len(data) != 1200 or any(data[4:]):
                    raise RuntimeError("invalid datagram")
                received.setdefault(seq, 1000 * (time.monotonic() - times[seq]))
    if not received:
        raise RuntimeError("all UDP echoes lost")
    return dict(sent=len(times), received=len(received), missing=sorted(times.keys() - received.keys()),
                rtt_ms=metrics(list(received.values())))


def measure(args, root, profile, endpoints, case):
    procs = {}
    selectors = [("tcp", endpoints[0]), ("udp", endpoints[1])]

    def observe(edge, wave, proxy):
        procs["edge"] = edge
        if wave:
            procs["wave"] = wave
            selectors[:] = [("udp" if profile == "hysteria2" else "tcp", proxy)]

    emit(profile=profile, case=case, queue_limit_packets=queue_limit(case))
    with gateway(args, root, profile, endpoints, observe) as (tcp, udp), link(case, selectors):
        first = ping(tcp)
        for clients in args.clients:
            short, up, down, loads = [], [], [], []
            with ThreadPoolExecutor(2) as pool:
                for _ in range(args.runs):
                    for mode, values in [(b"D", down), (b"U", up)]:
                        before = udp_counters()
                        stream = pool.submit(bulk, tcp, clients, args.mib, mode)
                        datagrams = pool.submit(udp_load, udp, args.datagrams)
                        while True:
                            try:
                                short.append(ping(tcp, timeout=8 if case == 'clean' else 60))
                            except (OSError, RuntimeError) as exc:
                                emit(profile=profile, case=case, mode=mode.decode(), clients=clients,
                                     probe_error=str(exc), cumulative_queues=counters() if case != "clean" else {})
                                raise
                            loads.append({k: sample(p.pid) for k, p in procs.items()})
                            if stream.done():
                                break
                            time.sleep(.05)
                        values.append(stream.result())
                        udp_stats = datagrams.result()
                        errors = {k: v-before[k] for k, v in udp_counters().items()}
                        emit(profile=profile, case=case, clients=clients, mode=mode.decode(),
                             udp=udp_stats, kernel_udp_errors=errors)
                        if udp_stats["sent"] != args.datagrams:
                            raise RuntimeError("driver missed the UDP send deadline")
                        if case == "clean" and udp_stats["missing"]:
                            raise RuntimeError(f"missing clean datagrams {udp_stats['missing']}, kernel {errors}")
            queues = counters() if case != "clean" else {}
            if case != "clean" and (len(queues) != 2 or any(q["packets"] == 0 for q in queues.values())):
                raise RuntimeError("both netem queues must carry traffic")
            peak = {k: {field: max(row[k][field] for row in loads) for field in ("rss_kib", "fds")} for k in procs}
            emit(profile=profile, case=case, clients=clients, first_ms=round(first, 3), probe_ms=metrics(short),
                 probes_over_8s=sum(t > 8000 for t in short), up_mib_s=metrics(up), down_mib_s=metrics(down), peak=peak, cumulative_queues=queues)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path)
    parser.add_argument("--wave", type=Path)
    parser.add_argument("--profiles", nargs="+", choices=["raw", "direct", *PROFILES], default=["raw"])
    parser.add_argument("--cases", nargs="+", choices=list(CASES), default=list(CASES))
    parser.add_argument("--clients", type=int, nargs="+", default=[1, 8])
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--mib", type=int, default=2)
    parser.add_argument("--datagrams", type=int, default=64)
    parser.add_argument("--isolate", action="store_true", help="use an isolated Linux loopback even for clean-only runs")
    parser.add_argument("--keep-going", action="store_true", help="collect independent cases before failing the job")
    args = parser.parse_args()
    isolated = args.isolate or any(c != "clean" for c in args.cases)
    if isolated and (not sys.platform.startswith("linux") or not shutil.which("tc")):
        parser.error("Linux with iproute2 required")
    if any(p != "raw" for p in args.profiles) and not args.edge:
        parser.error("supply --edge")
    if any(p in PROFILES for p in args.profiles) and not args.wave:
        parser.error("supply --wave")
    if min(*args.clients, args.runs, args.mib, args.datagrams) < 1 or any(4*args.mib % n for n in args.clients):
        parser.error("positive counts and whole 256 KiB blocks per stream required")
    if isolated:
        ns = os.readlink("/proc/self/ns/net")
        if "TAU_NETEM_PARENT" not in os.environ:
            flags = [] if os.geteuid() == 0 else ["--map-root-user"]
            os.execvpe("unshare", ["unshare", *flags, "--net", sys.executable, "-I", "-B", *sys.argv],
                       dict(os.environ, TAU_NETEM_PARENT=ns))
        if (ns == os.environ["TAU_NETEM_PARENT"] or socket.if_nameindex() != [(1, "lo")]
                or "UP" in json.loads(command("ip", "-j", "link", "show", "lo"))[0]["flags"]):
            raise RuntimeError("refusing to modify a non-isolated interface")
        command("ip", "link", "set", "lo", "mtu", "1500", "up")
        if shutil.which("ethtool"):
            command("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    emit(kernel=platform.release(), cases=CASES, runs=args.runs, mib=args.mib, offloads_disabled=isolated and bool(shutil.which("ethtool")))
    failures = []
    with tempfile.TemporaryDirectory() as tmp, origin() as endpoints:
        for profile in args.profiles:
            for case in args.cases:
                try:
                    measure(args, Path(tmp), profile, endpoints, case)
                except (RuntimeError, OSError) as exc:
                    if not args.keep_going:
                        raise
                    emit(profile=profile, case=case, error=str(exc))
                    failures.append(f"{profile}/{case}: {exc}")
    if failures:
        raise RuntimeError("failed cases: " + ", ".join(failures))


if __name__ == "__main__":
    main()
