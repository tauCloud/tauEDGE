"""Regression coverage for Release and endurance evidence checks."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import netem_report as links
import soak_report as soak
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

    def test_load(self):
        path = write(self.root / "sample.jsonl", fixture())
        stats = soak.validate(path, 20)
        self.assertEqual((stats["crashes"], stats["p95_confirmation_ms"]), (1, 510))
        with self.assertRaises(ValueError):
            soak.segments([path, write(self.root / "copy.jsonl", fixture())], 20)
        with self.assertRaises(ValueError):
            soak.segments([path], 17280, "failover")

    def test_inconsistent_series(self):
        for index, field, value in [(0, "duration", 15), (2, "recovered", "b"), (3, "total_probes", 0),
                                    (4, "revision", 3), (5, "seconds", 10), (5, "rotated", [])]:
            with self.subTest(field=field):
                rows = fixture()
                rows[index][field] = value
                with self.assertRaises(ValueError):
                    soak.validate(write(self.root / "sample.jsonl", rows), 20)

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
        for invalid in (rows[:-1], rows + [rows[-1]], rows[:2] + rows[3:]):
            with self.assertRaises(ValueError):
                links.matrix([write(path, invalid)])
        rows[2]["udp"] = dict(sent=64, received=63, missing=[2], rtt_ms=dict(samples=[1]*63))
        with self.assertRaises(ValueError):
            links.matrix([write(path, rows)])


if __name__ == "__main__":
    unittest.main()
