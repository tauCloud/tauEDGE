"""Regression coverage for Release and endurance evidence checks."""
import json
import io
import socket
from contextlib import ExitStack
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_netem as netem
from reality_trace import ProbeTrace
import netem_report as links
import soak_report as soak
import check_components as components
sys.path.pop(0)


def fixture():
    resources = {p: dict(fds=10, rss_kib=16000) for p in ("a", "b", "c", "watch", "gateway")}
    return [
        dict(event="started", seconds=0, duration=20, clients=16, period=5, crash_interval=900, snapshot_kib=0),
        dict(event="applied", seconds=1, revision=1, leader="a", confirmed_ms=300, processes=resources),
        dict(event="takeover", seconds=8, revision=1, recovered="a", leader="b", crashes=1, elapsed_ms=6000),
        dict(event="traffic", seconds=19, revision=2, errors=0, verified_bytes=100, total_probes=2, total_datagrams=2),
        dict(event="applied", seconds=20, revision=2, leader="b", confirmed_ms=510, processes=resources),
        dict(event="complete", seconds=20.5, revision=2, crashes=1, rotated=["a"], measured_seconds=20),
    ]


def write(path, rows):
    path.write_text("".join(json.dumps({"sync_retries": 0, **row}) + "\n" for row in rows))
    return path


class Evidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_listener_reservations(self):
        for profile in netem.PROFILES:
            binds = netem.listeners(profile)
            self.assertEqual(len(set(binds)), len(binds))
            with ExitStack() as held:
                for name, port in binds._asdict().items():
                    udp = name == "udp" or (name == "proxy" and profile == "hysteria2")
                    sock = held.enter_context(socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
                    sock.bind((netem.HOST, port))

    def test_startup_diagnostics(self):
        for message, reason in [(b"bind: Address already in use", "address_in_use"), (b"other", "unknown")]:
            log = io.BytesIO(b"private fixture\n" + message)
            log.seek(0, 2)
            error = netem.StartupError("/tmp/tauedge", 1, log)
            self.assertEqual(error.details, dict(program="tauedge", exit_code=1, reason=reason))
            self.assertNotIn("private", str(error))

    def test_load(self):
        path = write(self.root / "sample.jsonl", fixture())
        stats = soak.validate(path, 20)
        self.assertEqual((stats["crashes"], stats["p95_confirmation_ms"]), (1, 510))
        with self.assertRaises(ValueError):
            soak.segments([path, write(self.root / "copy.jsonl", fixture())], 20)
        with self.assertRaises(ValueError):
            soak.segments([path], 17280, "failover")

    def test_phases_and_first_takeover(self):
        rows = fixture()
        rows[0].update(timing_version=1, first_takeover="c")
        rows[2]["leader"] = rows[4]["leader"] = "c"
        rows[1].update(install_ms=100, apply_ms=120, leader_ack_ms=180, replicas_ms=80)
        rows[4].update(install_ms=90, apply_ms=190, leader_ack_ms=280, replicas_ms=500)
        path = self.root / "phases"
        result = soak.validate(write(path, rows), 20)
        self.assertEqual(result["first_takeover"], "c")
        self.assertEqual(result["phase_p95_ms"], dict(install_ms=100, apply_ms=190, leader_ack_ms=280,
                                                       replicas_ms=500))
        for index, key, value in [(0, "first_takeover", "b"), (1, "apply_ms", 50), (4, "leader_ack_ms", None),
                                  (4, "replicas_ms", 511), (4, "apply_ms", 290), (1, "install_ms", -1)]:
            with self.subTest(key=key):
                invalid = [r.copy() for r in rows]
                invalid[index][key] = value
                with self.assertRaises(ValueError):
                    soak.validate(write(path, invalid), 20)

    def test_sustained_samples(self):
        rows = fixture()
        rows[0].update(timing_version=2, watch_ms=3000, pressure="sustained", binary_sha256="a"*64)
        rows[2].update(resync_ms=5890)
        for i in (1, 4):
            rows[i].update(install_ms=80, apply_ms=140, leader_ack_ms=151, replicas_ms=200,
                           replica_ms={"a": 200, "b": 90, "c": 140})
            rows[i]["processes"] = {name: dict(sample, pid=idx)
                                    for idx, (name, sample) in enumerate(rows[i]["processes"].items(), 1)}
        rows[4]["watch_resync_ms"] = 6900
        rows[3].update(window_seconds=18, operations=100, gateway_cores=.7, driver_cores=2.2)
        path = self.root/"load"
        out = soak.validate(write(path, rows), 20)["diagnostics"]
        self.assertEqual(out["watch_resync_p95_ms"], 6900)
        self.assertEqual(out["confirm_p95"]["first"]["confirmed_ms"], 510)
        self.assertEqual(out["rejoin_p95_ms"], 200)
        self.assertEqual(out["mean_cores"]["gateway_cores"], .7)
        for i, field, val in [(4, "replica_ms", {"b": 200}), (4, "watch_resync_ms", 20000),
                              (3, "gateway_cores", -1), (3, "operations", 0), (0, "pressure", "other")]:
            invalid = [r.copy() for r in rows]
            invalid[i][field] = val
            with self.assertRaises(ValueError):
                soak.validate(write(path, invalid), 20)
        alternative = [r.copy() for r in rows]
        alternative[0]["pressure"] = "paced"
        with self.assertRaisesRegex(ValueError, "mixed pressure"):
            soak.segments([write(path, rows), write(self.root/"paced", alternative)], 20)

    def test_post_warmup_trend(self):
        rows = [dict(seconds=n*60, processes={"gateway": dict(fds=20+(n==65), rss_kib=8000+n*10)})
                for n in range(121)]
        self.assertIsNone(soak.resource_trend(rows[:40], "gateway"))
        stats = soak.resource_trend(rows, "gateway")
        self.assertEqual((stats["rss_kib_per_hour"], stats["fd_delta"]), (600, 0))

    def test_inconsistent_series(self):
        for index, field, value in [(0, "duration", 15), (2, "recovered", "b"), (3, "total_probes", 0),
                                    (4, "revision", 3), (5, "seconds", 10), (5, "rotated", [])]:
            with self.subTest(field=field):
                rows = fixture()
                rows[index][field] = value
                with self.assertRaises(ValueError):
                    soak.validate(write(self.root / "sample.jsonl", rows), 20)

    def test_process_lifetimes(self):
        rows = fixture()
        rows[0]["binary_sha256"] = "a" * 64
        rows[2]["resync_ms"] = 5400
        for i in (1, 4):
            rows[i]["processes"] = {key: dict(stats, pid=n) for n, (key, stats) in
                                    enumerate(rows[i]["processes"].items(), 10)}
        rows[4]["processes"]["a"].update(pid=91, rss_kib=3000)
        path = write(self.root / "first", rows)
        result = soak.validate(path, 20)
        self.assertEqual(result["slowest_resync_ms"], 5400)
        rows[2]["resync_ms"] = 6100
        with self.assertRaisesRegex(ValueError, "resync"):
            soak.validate(write(self.root / "late", rows), 20)
        rows[2]["resync_ms"] = 5400
        self.assertEqual([s["rss_kib"]["last"] for s in result["resources"]["a"]], [16000, 3000])
        self.assertEqual(len(result["resources"]["gateway"]), 1)
        rows[0]["binary_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "executable identity"):
            soak.segments([path, write(self.root / "second", rows)], 20)
        for name in ("gateway", "watch", "b"):
            process = rows[4]["processes"][name]
            old = process["pid"]
            process["pid"] = 99
            with self.assertRaisesRegex(ValueError, "unexpected .* restart"):
                soak.validate(write(self.root / "changed", rows), 20)
            process["pid"] = old

    def test_continuous_evidence(self):
        path = self.root / "continuous.jsonl"
        resources = {key: dict(pid=n, fds=10, rss_kib=16000) for n, key in
                     enumerate(("a", "b", "c", "watch", "gateway"), 1)}
        rows = [dict(event="started", seconds=0, duration=86400, clients=4, period=60,
                     crash_interval=0, snapshot_kib=0, binary_sha256="a" * 64)]
        for i in range(1441):
            if i:
                rows.append(dict(event="traffic", seconds=i*60, revision=i+1, errors=0, verified_bytes=100,
                                 total_probes=i, total_datagrams=i))
            rows.append(dict(event="applied", seconds=i*60, leader="a", revision=i+1, confirmed_ms=100,
                             processes=resources))
        rows.append(dict(event="complete", revision=1441, crashes=0, rotated=[], measured_seconds=86400,
                         seconds=86400))
        write(path, rows)
        self.assertEqual(soak.segments([path], 86400, "steady", continuous=True)[0]["max_receipt_gap_s"], 60)
        with self.assertRaises(ValueError):
            soak.segments([path, path], 86400, "steady", continuous=True)
        with self.assertRaises(ValueError):
            soak.segments([path], 86400, "steady")
        with self.assertRaisesRegex(ValueError, "receipt coverage"):
            soak.validate(write(path, rows[:2] + [dict(rows[-3], revision=2), dict(rows[-2], revision=2),
                                                  dict(rows[-1], revision=2)]), 86400)
        del rows[0]["binary_sha256"]
        with self.assertRaisesRegex(ValueError, "executable identity"):
            soak.segments([write(path, rows)], 86400, "steady", continuous=True)

    def test_reality_log_isolation(self):
        paths = {k: self.root / k for k in ("edge", "wave")}
        edge = ("DEBUG reality_dial session=72 client_port=40101 local_port=40202 phase=tls result=timeout "
                "category=generic code=110 timeout_ms=10000 tcp_us=1000 tls_us=9999000 request_us=-1 elapsed_us=10000000\n")
        wave = "DEBUG reality_accept peer_port=40202 phase=tls result=error elapsed_us=9000 code=54\n"
        paths["edge"].write_text(edge)
        paths["wave"].write_text(wave)
        trace = ProbeTrace(paths)
        trace.probe.update(local_port=40101)
        self.assertEqual(trace.result()["join"], "unmatched")
        with paths["edge"].open("a") as out:
            out.write(edge.replace("result=timeout", "result=pending"))
        self.assertEqual(trace.result()["edge"]["result"], "pending")
        with paths["edge"].open("a") as out:
            out.write(edge.replace("40101", "50000") + "private_key=hidden\n" + edge)
        with paths["wave"].open("a") as out:
            out.write(wave.replace("40202", "50000") + wave + "user=hidden\n")
        result = trace.result()
        self.assertEqual(result["edge"]["session"], 72)
        self.assertEqual([r["peer_port"] for r in result["wave"]], [40202])
        self.assertNotIn("hidden", json.dumps(result))
        with paths["edge"].open("a") as out:
            out.write(edge)
        self.assertEqual(trace.result()["join"], "ambiguous")

    def test_udp_deadline(self):
        trace = netem.EchoTrace()
        trace.begin(b"abcdefgh")
        trace.record(bytes(4) + b"previous")
        self.assertEqual(trace.snapshot(), {})
        trace.record(bytes(4) + b"abcdefgh")
        self.assertEqual(list(trace.snapshot()), [0])
        times = [i*5_000_000 for i in range(64)]
        origins = {i: t+1000 for i, t in enumerate(times)}
        replies = {i: t+1000 for i, t in origins.items() if i != 3}
        deadline = 4_320_000_000
        replies[0], replies[1] = deadline+1, deadline
        udp = netem.udp_result(0, deadline, deadline+4_000_000_000, times, replies, origins)
        self.assertEqual((udp["on_time"], udp["late"], udp["missing"]), (62, [0], [3]))
        row = dict(udp=udp, profile="anytls", clients=8, case="weak", kernel_udp_errors=dict(NoPorts=0, RcvbufErrors=0),
                   gateway_udp=dict(received=64, dropped=0, queue_drops=0, client_limit_drops=0))
        links.validate_trace(row)
        for invalid in (dict(row, case="clean"), dict(row, clients=32),
                        dict(row, gateway_udp=dict(row["gateway_udp"], received=0)),
                        dict(row, udp=dict(udp, late=[])),
                        dict(row, gateway_udp=dict(row["gateway_udp"], queue_drops=1))):
            with self.assertRaises(ValueError):
                links.validate_trace(invalid)
        udp["packets"][0]["origin_us"] = None
        with self.assertRaises(ValueError):
            links.validate_trace(row)

    def test_anytls_repeat(self):
        keys = dict(profile="anytls", case="weak", clients=32)
        times = [i*5_000_000 for i in range(64)]
        origins = {i: t+1000 for i, t in enumerate(times)}
        udp = netem.udp_result(0, 4_320_000_000, 8_320_000_000, times, origins, origins)
        rates = dict(samples=[1]*5)
        rows = [dict(cases=links.CASES, runs=5, mib=16, offloads_disabled=True, udp_trace_version=1),
                dict(**keys, queue_limit_packets=links.queue_limit("weak"))]
        rows.extend(dict(**keys, mode=m, udp=udp, kernel_udp_errors=dict(NoPorts=0, RcvbufErrors=0),
                         gateway_udp=dict(received=64, dropped=0, queue_drops=0, client_limit_drops=0))
                    for m in "DU"*5)
        rows.append(dict(**keys, down_mib_s=rates, up_mib_s=rates, probe_ms=dict(samples=[1, 2]),
                         peak=dict(edge=dict(fds=1, rss_kib=100)),
                         cumulative_queues={i: dict(packets=10) for i in (20, 30)}))
        path = self.root / "repeat.jsonl"
        record, = links.matrix([write(path, rows)], anytls_weak=True)
        self.assertEqual((record["sent"], record["lost"], record["late"]), (640, 0, 0))
        with self.assertRaises(ValueError):
            links.matrix([write(path, rows[:2]+rows[3:])], anytls_weak=True)
        rows[2]["kernel_udp_errors"]["NoPorts"] = 1
        with self.assertRaisesRegex(ValueError, "AnyTLS weak-link"):
            links.matrix([write(path, rows)], anytls_weak=True)
        rows[2]["kernel_udp_errors"]["NoPorts"] = 0
        del rows[0]["udp_trace_version"]
        with self.assertRaises(ValueError):
            links.matrix([write(path, rows)], anytls_weak=True)

    def test_release(self):
        meta = dict(cases=links.CASES, runs=3, mib=16, offloads_disabled=True)
        udp = dict(sent=64, received=64, missing=[], rtt_ms=dict(samples=[1]*64))
        rows = [meta]
        for profile in links.PROFILES:
            for case in links.CASES:
                rows.append(dict(profile=profile, case=case, queue_limit_packets=links.queue_limit(case)))
                for clients in links.CLIENTS:
                    keys = dict(profile=profile, case=case, clients=clients)
                    rows.extend(dict(**keys, mode=m, udp=udp, kernel_udp_errors=dict(RcvbufErrors=0))
                                for m in "DUDUDU")
                    rates = dict(samples=[10, 20, 15])
                    rows.append(dict(**keys, down_mib_s=rates, up_mib_s=rates, probe_ms=dict(samples=[1, 2]),
                                     peak=dict(edge=dict(fds=1, rss_kib=100)),
                                     cumulative_queues={i: dict(packets=10) for i in (20, 30)}))
        path = self.root / "samples.jsonl"
        records = links.matrix([write(path, rows)])
        self.assertEqual((len(records), records[0]["down"]), (75, 15))
        loss = next(r for r in rows if r.get("case") == "loss" and "udp" in r)
        loss["udp"] = dict(sent=64, received=62, missing=[1, 3], rtt_ms=dict(samples=[1]*62))
        normal, injected = links.delivery(links.matrix([write(path, rows)]))
        self.assertIn("23,040/23,040", normal)
        self.assertIn("5,758/5,760", injected)
        for invalid in ([1, 1], [-1, 1], [1, 64]):
            loss["udp"]["missing"] = invalid
            with self.assertRaisesRegex(ValueError, "invalid UDP"):
                links.matrix([write(path, rows)])
        loss["udp"] = udp
        for invalid in (rows[:-1], rows + [rows[-1]], rows[:2] + rows[3:]):
            with self.assertRaises(ValueError):
                links.matrix([write(path, invalid)])
        rows[2]["udp"] = dict(sent=64, received=63, missing=[2], rtt_ms=dict(samples=[1]*63))
        with self.assertRaises(ValueError):
            links.matrix([write(path, rows)])

    def test_gateway_archive(self):
        # The offline verifier must also work for foreign binaries.
        binary = self.root / "tauedge.exe"
        binary.write_bytes(b"fixture")
        manifest = self.root / "manifest.json"
        sums = self.root / "SHA256SUMS"
        info = components.gateway_manifest(components.DEPS, binary)

        def stage(fields):
            manifest.write_text(json.dumps(fields))
            sums.write_bytes(components.archive_checksums(fields, manifest))

        stage(info)
        components.verify_archive(components.DEPS, self.root)
        sums.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "checksum"):
            components.verify_archive(components.DEPS, self.root)
        for field in ("commit", "features", "cli", "pace", "components_lock_sha256"):
            stage({**info, field: "other"})
            with self.assertRaisesRegex(ValueError, "manifest"):
                components.verify_archive(components.DEPS, self.root)
        stage(info)
        binary.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "manifest"):
            components.verify_archive(components.DEPS, self.root)


if __name__ == "__main__":
    unittest.main()
