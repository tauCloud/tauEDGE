"""Verify load, failover and resource samples without joining independent process lifetimes."""
import argparse
import hashlib
import json
import math
from pathlib import Path

PROFILES = {"steady": (4, 60, 0, 0), "failover": (16, 30, 900, 0), "snapshots": (32, 45, 3600, 240)}
SEGMENTS = 5
SEGMENT_SECONDS = 86400 // SEGMENTS


def resource_stats(applied):
    result = {}
    for process in ("a", "b", "c", "watch", "gateway"):
        result[process] = {}
        for key in ("fds", "rss_kib"):
            values = [row["processes"][process][key] for row in applied]
            if min(values) <= 0:
                raise ValueError(f"invalid {process} {key} sample")
            result[process][key] = dict(first=values[0], last=values[-1], peak=max(values))
    return result


def validate(path, seconds):
    raw = path.read_bytes()
    events = [json.loads(line) for line in raw.splitlines()]
    if not events or events[0]["event"] != "started" or events[-1]["event"] != "complete":
        raise ValueError(f"{path}: incomplete segment")
    start, end = events[0], events[-1]
    elapsed = end["seconds"] - start["seconds"]
    if (seconds <= 0 or start["duration"] != seconds or end["measured_seconds"] < seconds
            or not math.isclose(elapsed, end["measured_seconds"], abs_tol=1.001)):
        raise ValueError(f"{path}: inconsistent segment duration")
    if any(x["seconds"] > y["seconds"] or x["sync_retries"] > y["sync_retries"]
           for x, y in zip(events, events[1:])):
        raise ValueError(f"{path}: non-monotonic time or retry count")

    receipts, traffic, changes = [], [], []
    probes = datagrams = 0
    leader = None
    for row in events[1:-1]:
        kind = row["event"]
        revision = len(receipts) + 1
        if kind == "applied":
            if (row["revision"] != revision or len(traffic) != revision - 1 or row["leader"] not in ("a", "b", "c")
                    or leader is not None and leader != row["leader"]):
                raise ValueError(f"{path}: missing sample or unexpected leader at revision {revision}")
            leader = row["leader"]
            receipts.append(row)
        elif kind == "traffic":
            if (revision < 2 or row["revision"] != revision or len(traffic) != revision - 2
                    or row["errors"] or row["verified_bytes"] <= 0
                    or row["total_probes"] <= probes or row["total_datagrams"] <= datagrams):
                raise ValueError(f"{path}: invalid or stalled traffic at revision {revision}")
            probes, datagrams = row["total_probes"], row["total_datagrams"]
            traffic.append(row)
        elif kind == "takeover":
            if (not receipts or row["revision"] != len(receipts) or row["recovered"] != leader
                    or row["leader"] == leader or row["leader"] not in ("a", "b", "c")
                    or row["crashes"] != len(changes) + 1):
                raise ValueError(f"{path}: inconsistent takeover")
            leader = row["leader"]
            changes.append(row)
        else:
            raise ValueError(f"{path}: unexpected event")
    if not traffic or len(traffic) + 1 != len(receipts) or len(receipts) != end["revision"]:
        raise ValueError(f"{path}: missing final receipt")
    if (bool(start["crash_interval"]) != bool(changes) or end["crashes"] != len(changes)
            or sorted({x["recovered"] for x in changes}) != end["rotated"]):
        raise ValueError(f"{path}: inconsistent crash or rotation record")
    resources = resource_stats(receipts)
    latencies = sorted(x["confirmed_ms"] for x in receipts)
    return dict(profile=(start["clients"], start["period"], start["crash_interval"], start["snapshot_kib"]),
                sha256=hashlib.sha256(raw).hexdigest(), seconds=end["measured_seconds"], revisions=len(receipts),
                crashes=len(changes), sync_retries=end["sync_retries"], rotated=end["rotated"],
                slowest_takeover_ms=max((x["elapsed_ms"] for x in changes), default=0),
                p95_confirmation_ms=latencies[math.ceil(len(receipts)*.95)-1], slowest_confirmation_ms=latencies[-1],
                total_bytes=sum(t["verified_bytes"] for t in traffic), probes=probes, datagrams=datagrams,
                peak_gateway_rss_kib=resources["gateway"]["rss_kib"]["peak"],
                peak_gateway_fds=resources["gateway"]["fds"]["peak"], resources=resources)


def segments(paths, seconds, profile=None):
    if profile:
        expected = {f"soak-{profile}-{i}" for i in range(1, SEGMENTS + 1)}
        if seconds != SEGMENT_SECONDS or len(paths) != SEGMENTS or {p.parent.name for p in paths} != expected:
            raise ValueError(f"{profile}: expected five numbered segments")
    results = [validate(path, seconds) for path in sorted(paths)]
    if len({r["sha256"] for r in results}) != len(results):
        raise ValueError("duplicate segment contents")
    if len({r["profile"] for r in results}) != 1 or profile and results[0]["profile"] != PROFILES[profile]:
        raise ValueError("unexpected load profile")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", type=Path, nargs="+")
    parser.add_argument("--seconds", required=True, type=int)
    parser.add_argument("--profile", choices=PROFILES, help="require a full numbered 24-hour CI set")
    args = parser.parse_args()
    results = segments(args.paths, args.seconds, args.profile)
    print(f"### Verified load ({args.profile or 'individual samples'})")
    print()
    print(f"Total {sum(r['seconds'] for r in results)} s across {len(results)} fresh deployments. "
          f"Longest single deployment {max(r['seconds'] for r in results)} s.")
    print()
    print("| Segment | Revisions | Takeovers | Retries | Confirm p95 ms | Max takeover ms | GiB | TCP probes | UDP |")
    print("|---|---|---|---|---|---|---|---|---|")
    for i, r in enumerate(results, 1):
        print(f"| {i} | {r['revisions']} | {r['crashes']} | {r['sync_retries']} | {r['p95_confirmation_ms']} |"
              f" {r['slowest_takeover_ms']} | {r['total_bytes']/2**30:.2f} | {r['probes']} | {r['datagrams']} |")
    print("\n<details><summary>Per-process RSS and descriptor counts, sample digests</summary>\n\n```json")
    print(json.dumps(results, indent=2))
    print("```\n</details>\n")
