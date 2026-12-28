"""Exercise new UDP mappings during TCP handshakes and interleaved QUIC fragments on loopback."""
import argparse
import asyncio
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_gateway import HOST, PROFILES, emit, origin, peer, ports, run
from bench_links import Link
from bench_netem import udp_load
sys.path.pop(0)


class BurstLink(Link):
    async def connect(self, reader, writer):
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
                    missing += 64 - sample["received"]
    finally:
        await link.stop()
    return missing


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True)
    parser.add_argument("--wave", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=4)
    parser.add_argument("--seed", type=int, default=123)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("expected a positive number of runs")
    with tempfile.TemporaryDirectory() as directory, origin() as (_, target):
        root = Path(directory)
        missing = 0
        for profile in PROFILES:
            missing += await measure(args, root, target, profile, False)
        missing += await measure(args, root, target, "hysteria2", True)
        if missing:
            raise SystemExit(f"{missing} missing UDP echoes without injected loss")


if __name__ == "__main__":
    asyncio.run(main())
