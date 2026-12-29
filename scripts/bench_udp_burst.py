"""Exercise new UDP mappings during TCP handshakes and interleaved QUIC fragments on loopback."""
import argparse
import asyncio
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_gateway import HOST, PROFILES, datagrams, emit, origin, peer, ping, ports, run
from bench_links import Link
from bench_netem import udp_load
sys.path.pop(0)


class BurstLink(Link):
    connections = 0

    async def connect(self, reader, writer):
        self.connections += 1
        # The loopback SYN exchange is immediate. Delay the first TLS flight by one RTT.
        await asyncio.sleep(self.rtt / 1000)
        await super().connect(reader, writer)

    def delivery(self, direction, size):
        when = super().delivery(direction, size)
        if self.reorder and self.rng.random() < .05:
            return when - .03
        return when


async def measure(args, root, target, profile, reorder):
    proxy, udp = ports(2)
    link = BurstLink(proxy, "delay", args.seed, reorder)
    if reorder:
        link.rtt, link.rate = 60, 30
    port = await link.start(profile == "hysteria2")
    missing = 0
    try:
        with peer(args.wave, root, profile, proxy) as relay, run(args.wave, relay.server.read_text()):
            config = f'''[node]
id = "burst"
services = ["gateway"]
[[inbound]]
tag = "udp"
type = "udp"
listen = "{HOST}:{udp}"
target = "{HOST}:{target}"
''' + relay.outbound.replace(f"{HOST}:{proxy}", f"{HOST}:{port}")
            with run(args.edge, config):
                await asyncio.sleep(.3)
                for i in range(args.runs):
                    sample = await asyncio.to_thread(udp_load, udp, 64)
                    emit(profile=profile, case="reorder" if reorder else "delay", run=i + 1, **sample)
                    missing += 64 - sample["on_time"]
    finally:
        await link.stop()
    return missing


async def check_pool(args, root, targets, profile, limit=None):
    """Observe the number of physical peer connections after TCP, UDP, TCP."""
    proxy, tcp, udp = ports(3)
    link = BurstLink(proxy, "delay", args.seed, False)
    link.rtt = 20
    port = await link.start(profile == "hysteria2")
    try:
        with peer(args.wave, root, profile, proxy) as relay, run(args.wave, relay.server.read_text()):
            config = '[node]\nid = "pool"\nservices = ["gateway"]\n'
            for kind, bind, target in zip(("tcp", "udp"), (tcp, udp), targets):
                config += (f'[[inbound]]\ntag = "{kind}"\ntype = "{kind}"\n'
                           f'listen = "{HOST}:{bind}"\ntarget = "{HOST}:{target}"\n')
            config += relay.outbound.replace(f"{HOST}:{proxy}", f"{HOST}:{port}")
            if limit:
                config = config.replace("[outbound.tls]", f"quic_connections = {limit}\n[outbound.tls]")
            with run(args.edge, config):
                counts = []
                for request, params in [(ping, (tcp,)), (datagrams, (udp, 1)), (ping, (tcp,))]:
                    await asyncio.sleep(.3)
                    await asyncio.to_thread(request, *params)
                    counts.append(link.connections if profile == "anytls" else len(link.flows))
                # Reuse the idle path for UDP. Its association is still live when the last TCP arrives.
                expected = [1, 1, 1 if limit == 1 else 2]
                if counts != expected:
                    raise RuntimeError(f"{profile} limit={limit}: expected {expected}, got {counts}")
                emit(profile=profile, limit=limit, peer_connections=counts)
    finally:
        await link.stop()


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True)
    parser.add_argument("--wave", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=4)
    parser.add_argument("--seed", type=int, default=123)
    parser.add_argument("--check-pools", action="store_true", help="check TCP and UDP reuse instead of bursts")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("expected a positive number of runs")
    with tempfile.TemporaryDirectory() as directory, origin() as targets:
        if args.check_pools:
            for profile, limit in [("anytls", None), ("hysteria2", 1), ("hysteria2", 2)]:
                await check_pool(args, Path(directory), targets, profile, limit)
            return
        _, target = targets
        root = Path(directory)
        missing = 0
        for profile in PROFILES:
            missing += await measure(args, root, target, profile, False)
        missing += await measure(args, root, target, "hysteria2", True)
        if missing:
            raise SystemExit(f"{missing} missing UDP echoes without injected loss")


if __name__ == "__main__":
    asyncio.run(main())
