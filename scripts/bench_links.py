"""Local link emulator for the encrypted EDGE-to-WAVE leg. Only UDP loses packets."""
import argparse
import asyncio
from pathlib import Path
import random
import socket
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_gateway import HOST, PROFILES, bulk, emit, metrics, origin, peer, ping, ports, run
sys.path.pop(0)

# RTT ms, aggregate Mbit/s per direction, jitter ms per direction, datagram loss probability
CASES = {"delay": (160, 100, 0, 0), "weak": (90, 8, 10, 0), "loss": (60, 30, 3, .02)}


class Link:
    def __init__(self, target, case, seed, reorder):
        self.target = (HOST, target)
        self.rtt, self.rate, self.jitter, self.loss = CASES[case]
        self.rng = random.Random(seed)
        self.free = [0., 0.]
        self.queue_peak = [0., 0.]
        self.last = [0., 0.]
        self.reorder = reorder
        self.sent = self.dropped = 0
        self.flows = {}
        self.tasks = set()
        self.loop = asyncio.get_running_loop()

    def delivery(self, direction, size):
        now = self.loop.time()
        start = max(self.free[direction], now)
        self.queue_peak[direction] = max(self.queue_peak[direction], start - now)
        self.free[direction] = start + size * 8 / (self.rate * 1e6)
        return self.free[direction] + (.5*self.rtt + self.rng.uniform(-self.jitter, self.jitter)) / 1000

    async def pump(self, src, dst, direction):
        # Pipeline bytes in flight. Keep TCP byte order even when jitter varies.
        queue = asyncio.Queue(64)

        async def schedule():
            while True:
                try:
                    data = await src.read(16384)
                except OSError:
                    data = b""
                await queue.put((self.delivery(direction, len(data)), data))
                if not data:
                    return

        sender = asyncio.create_task(schedule())
        try:
            while True:
                when, data = await queue.get()
                await asyncio.sleep(max(0, when-self.loop.time()))
                if not data:
                    dst.write_eof()
                    return
                dst.write(data)
                await dst.drain()
        finally:
            sender.cancel()
            await asyncio.gather(sender, return_exceptions=True)

    async def connect(self, reader, writer):
        self.tasks.add(asyncio.current_task())
        remote = None
        try:
            server, remote = await asyncio.open_connection(*self.target)
            pumps = [asyncio.create_task(self.pump(reader, remote, 0)),
                     asyncio.create_task(self.pump(server, writer, 1))]
            try:
                await asyncio.gather(*pumps)
            finally:
                for task in pumps:
                    task.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        except OSError:
            pass
        finally:
            self.tasks.discard(asyncio.current_task())
            if remote:
                remote.close()
            writer.close()

    def forward(self, sock, data, dest, direction):
        self.sent += 1
        when = self.delivery(direction, len(data))
        if self.rng.random() < self.loss:
            self.dropped += 1
            return
        if not self.reorder:
            # Separate delay variation from packet reordering. Do not create
            # hundreds of spurious QUIC loss events on a congested link.
            when = max(self.last[direction] + 1e-7, when)
            self.last[direction] = when
        self.loop.call_at(when, lambda: None if sock.is_closing() else sock.sendto(data, dest))

    @staticmethod
    def enlarge(transport):
        sock = transport.get_extra_info("socket")
        for size in (4 << 20, 1 << 20, 256 << 10):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
                return
            except OSError:
                continue

    async def flow(self, address, queue):
        link = self

        class Return(asyncio.DatagramProtocol):
            def datagram_received(self, data, _):
                link.forward(link.listener, data, address, 1)

        sock, _ = await self.loop.create_datagram_endpoint(Return, remote_addr=self.target)
        self.enlarge(sock)
        try:
            while True:
                self.forward(sock, await queue.get(), None, 0)
        finally:
            sock.close()

    async def start(self, udp):
        if not udp:
            self.listener = await asyncio.start_server(self.connect, HOST, 0)
            return self.listener.sockets[0].getsockname()[1]
        link = self

        class Forward(asyncio.DatagramProtocol):
            def datagram_received(self, data, address):
                if address not in link.flows:
                    queue = link.flows[address] = asyncio.Queue()
                    link.tasks.add(asyncio.create_task(link.flow(address, queue)))
                link.flows[address].put_nowait(data)

        self.listener, _ = await self.loop.create_datagram_endpoint(Forward, local_addr=(HOST, 0))
        self.enlarge(self.listener)
        return self.listener.get_extra_info("sockname")[1]

    async def stop(self):
        self.listener.close()
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)


async def measure(args, root, target, profile, case):
    proxy, tcp = ports(2)
    link = Link(proxy, case, args.seed, args.reorder)
    port = await link.start(profile == "hysteria2")
    try:
        with peer(args.wave, root, profile, proxy) as relay, run(args.wave, relay.server.read_text()):
            config = f'''[node]
id = "links"
services = ["gateway"]
[[inbound]]
tag = "tcp"
type = "tcp"
listen = "{HOST}:{tcp}"
target = "{HOST}:{target}"
''' + relay.outbound.replace(f"{HOST}:{proxy}", f"{HOST}:{port}")
            if profile == "hysteria2" and args.quic_connections:
                config = config.replace("[outbound.tls]", f"quic_connections = {args.quic_connections}\n[outbound.tls]")
            with run(args.edge, config):
                first = await asyncio.to_thread(ping, tcp)
                for n in args.clients:
                    fields = {}
                    link.queue_peak = [0., 0.]
                    for mode, key in [(b"D", "down"), (b"U", "up")]:
                        rates, latencies = [], []
                        for _ in range(args.runs):
                            transfer = asyncio.create_task(asyncio.to_thread(bulk, tcp, n, args.mib, mode))
                            try:
                                if args.probes:
                                    while not transfer.done():
                                        await asyncio.sleep(.05)
                                        if not transfer.done():
                                            latencies.append(await asyncio.to_thread(ping, tcp, 10))
                            except (OSError, RuntimeError) as exc:
                                emit(profile=profile, case=case, clients=n, mode=key, probe_error=str(exc),
                                     queue_peak_ms=[round(t * 1000, 3) for t in link.queue_peak])
                                raise
                            finally:
                                rates.append(await transfer)
                        if latencies:
                            fields[key+"_probe_ms"] = metrics(latencies)
                        fields[key+"_mib_s"] = metrics(rates)
                    if args.quic_connections and profile == "hysteria2":
                        if len(link.flows) > args.quic_connections:
                            raise RuntimeError("QUIC connection budget exceeded")
                        fields["paths"] = len(link.flows)
                    emit(profile=profile, case=case, clients=n, first_ms=round(first, 2),
                         queue_peak_ms=[round(t * 1000, 3) for t in link.queue_peak],
                         cumulative_datagrams=link.sent, cumulative_drops=link.dropped, **fields)
    finally:
        await link.stop()


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("edge", "wave"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--profiles", nargs="+", choices=PROFILES, default=PROFILES)
    parser.add_argument("--cases", nargs="+", choices=CASES, default=list(CASES))
    parser.add_argument("--probes", action="store_true", help="open short TCP sessions during bulk transfers")
    parser.add_argument("--seed", type=int, default=37)
    parser.add_argument("--clients", type=int, nargs="+", default=[1, 8])
    parser.add_argument("--mib", type=int, default=2)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--quic-connections", type=int, choices=range(1, 5))
    parser.add_argument("--reorder", action="store_true", help="allow jitter to reorder QUIC datagrams")
    args = parser.parse_args()
    if min(args.runs, args.mib, *args.clients) <= 0:
        parser.error("runs, payload size and clients must be positive")
    if args.cases == ["loss"] and "hysteria2" not in args.profiles:
        parser.error("loss injection requires a UDP transport (hysteria2)")
    emit(seed=args.seed, reorder=args.reorder, cases=CASES, mib=args.mib, runs=args.runs)
    with tempfile.TemporaryDirectory() as work, origin() as endpoints:
        for case in args.cases:
            for profile in args.profiles:
                if case != "loss" or profile == "hysteria2":
                    await measure(args, Path(work), endpoints[0], profile, case)


if __name__ == "__main__":
    asyncio.run(main())
