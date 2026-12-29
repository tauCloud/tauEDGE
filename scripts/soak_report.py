"""Verify load, failover and resource samples without joining independent process lifetimes."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
from statistics import median

PROFILES = {"steady": (4, 60, 0, 0), "failover": (16, 30, 900, 0), "snapshots": (32, 45, 3600, 240)}
PHASES = ("install_ms", "apply_ms", "leader_ack_ms", "replicas_ms")
SEGMENTS = 5
SEGMENT_SECONDS = 86400 // SEGMENTS


def resource_stats(applied, changes, require_pids):
    # Only the center deliberately stopped at a takeover may get a new PID.
    # Historical CI samples have no PIDs, but do record each restart boundary.
    restarted = {row["revision"]: row["recovered"] for row in changes}
    result = {}
    for row in applied:
        pids = [row["processes"][name].get("pid") for name in ("a", "b", "c", "watch", "gateway")]
        if require_pids or any(pid is not None for pid in pids):
            if any(type(pid) is not int or pid <= 0 for pid in pids) or len(set(pids)) != 5:
                raise ValueError("missing or invalid process identity")
    for process in ("a", "b", "c", "watch", "gateway"):
        lifetimes = []
        for row in applied:
            revision = row["revision"]
            sample = row["processes"][process]
            pid = sample.get("pid")
            if not lifetimes or restarted.get(revision - 1) == process:
                lifetimes.append(dict(first_revision=revision, pid=pid))
            current = lifetimes[-1]
            if current["pid"] != pid:
                raise ValueError(f"unexpected {process} restart at revision {revision}")
            current["last_revision"] = revision
            for key in ("fds", "rss_kib"):
                value = sample[key]
                if type(value) is not int or value <= 0:
                    raise ValueError(f"invalid {process} {key} sample")
                stats = current.setdefault(key, dict(first=value, peak=value))
                stats.update(last=value, peak=max(stats["peak"], value))
        result[process] = lifetimes
    return result


def p95(values):
    samples = sorted(values)
    return samples[math.ceil(len(samples)*.95)-1] if samples else None


def resource_trend(rows, name):
    # Compare two 10-minute medians in the same PID, after a 30-minute warmup.
    # Keep the exact final FD count as well as the robust trend.
    start, end = rows[0]["seconds"], rows[-1]["seconds"]
    if end - start < 3000:
        return None
    early = [r for r in rows if 1800 <= r["seconds"] - start < 2400]
    late = [r for r in rows if end - r["seconds"] < 600]
    if not early or not late:
        return None
    hours = (median(r["seconds"] for r in late) - median(r["seconds"] for r in early)) / 3600

    def delta(field):
        return (median(r["processes"][name][field] for r in late)
                - median(r["processes"][name][field] for r in early))

    return dict(rss_delta_kib=delta("rss_kib"), rss_kib_per_hour=round(delta("rss_kib")/hours, 2),
                fd_delta=delta("fds"), final_fds=rows[-1]["processes"][name]["fds"])


def diagnostics(receipts, changes, traffic):
    by_revision = {c["revision"]: c for c in changes}
    groups = {"first": [], "second": [], "normal": []}
    watch, rejoin = [], []
    for r in receipts[1:]:
        n = r["revision"]
        if n-1 in by_revision:
            group = "first"
            watch.append(r["watch_resync_ms"])
            rejoin.append(r["replica_ms"][by_revision[n-1]["recovered"]])
        else:
            group = "second" if n-2 in by_revision else "normal"
        groups[group].append(r)
    buckets = {k: dict(count=len(v), **{field: p95(r[field] for r in v)
                                       for field in ("install_ms", "replicas_ms", "confirmed_ms")})
               for k, v in groups.items()}
    seconds = sum(t["window_seconds"] for t in traffic)
    cpu = {k: round(sum(t[k]*t["window_seconds"] for t in traffic) / seconds, 3)
           for k in ("gateway_cores", "driver_cores") if all(k in t for t in traffic)}
    return dict(confirm_p95=buckets, watch_resync_p95_ms=p95(watch), rejoin_p95_ms=p95(rejoin),
                mean_cores=cpu, echo_mib_s=round(sum(t["verified_bytes"] for t in traffic)/seconds/2**20, 2),
                trends={name: resource_trend(receipts, name) for name in ("gateway", "watch")})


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
    binary = start.get("binary_sha256")
    if binary is not None and not re.fullmatch(r"[0-9a-f]{64}", binary):
        raise ValueError(f"{path}: invalid executable digest")
    if any(not math.isfinite(row["seconds"]) for row in events) or any(
           x["seconds"] > y["seconds"] or x["sync_retries"] > y["sync_retries"]
           for x, y in zip(events, events[1:])):
        raise ValueError(f"{path}: non-monotonic time or retry count")

    timing_version = start.get("timing_version")
    if timing_version not in (None, 1, 2):
        raise ValueError(f"{path}: unknown timing format")
    if timing_version == 2 and (start.get("pressure") not in ("paced", "sustained")
                                or not 250 <= start.get("watch_ms", 0) <= 60000 or binary is None):
        raise ValueError(f"{path}: missing pressure or timing settings")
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
            if timing_version:
                times = [row.get(key) for key in (*PHASES, "confirmed_ms")]
                if any(type(t) is not int or t < 0 for t in times):
                    raise ValueError(f"{path}: missing or invalid phase timing")
                install, apply, ack, replicas, confirmed = times
                if not (install <= apply <= ack <= confirmed and replicas <= confirmed):
                    raise ValueError(f"{path}: inconsistent phase timing")
            if timing_version == 2:
                copies = row.get("replica_ms", {})
                if (set(copies) != set("abc") or any(type(t) is not int or t < 0 for t in copies.values())
                        or max(copies.values()) != replicas):
                    raise ValueError(f"{path}: invalid replica timestamps")
                if changes and changes[-1]["revision"] == revision - 1:
                    watch = row.get("watch_resync_ms")
                    limit = 1000*(row["seconds"] - receipts[-1]["seconds"]) + 2
                    if type(watch) is not int or not 0 < watch <= limit:
                        raise ValueError(f"{path}: invalid watch recovery time")
                elif "watch_resync_ms" in row:
                    raise ValueError(f"{path}: unexpected watch recovery")
            receipts.append(row)
        elif kind == "traffic":
            if (revision < 2 or row["revision"] != revision or len(traffic) != revision - 2
                    or row["errors"] or row["verified_bytes"] <= 0
                    or row["total_probes"] <= probes or row["total_datagrams"] <= datagrams):
                raise ValueError(f"{path}: invalid or stalled traffic at revision {revision}")
            probes, datagrams = row["total_probes"], row["total_datagrams"]
            if timing_version == 2:
                fields = [row.get("driver_cores", -1), row.get("gateway_cores", 0)]
                window = row.get("window_seconds", 0)
                if (not math.isfinite(window) or window <= 0 or row.get("operations", 0) <= 0
                        or any(not math.isfinite(v) or v < 0 for v in fields)):
                    raise ValueError(f"{path}: invalid traffic or CPU sample")
            traffic.append(row)
        elif kind == "takeover":
            if (not receipts or len(traffic) != len(receipts) - 1
                    or changes and changes[-1]["revision"] == row["revision"]
                    or row["revision"] != len(receipts) or row["recovered"] != leader
                    or row["leader"] == leader or row["leader"] not in ("a", "b", "c")
                    or row["crashes"] != len(changes) + 1):
                raise ValueError(f"{path}: inconsistent takeover")
            if binary is not None and not 0 < row.get("resync_ms", 0) <= row["elapsed_ms"]:
                raise ValueError(f"{path}: inconsistent resync time")
            leader = row["leader"]
            changes.append(row)
        else:
            raise ValueError(f"{path}: unexpected event")
    if not traffic or len(traffic) + 1 != len(receipts) or len(receipts) != end["revision"]:
        raise ValueError(f"{path}: missing final receipt")
    if (bool(start["crash_interval"]) != bool(changes) or end["crashes"] != len(changes)
            or sorted({x["recovered"] for x in changes}) != end["rotated"]):
        raise ValueError(f"{path}: inconsistent crash or rotation record")
    expected = start.get("first_takeover")
    if expected is not None and (expected not in ("b", "c") or not changes
                                 or changes[0]["recovered"] != "a" or changes[0]["leader"] != expected):
        raise ValueError(f"{path}: unexpected first takeover")
    timeline = [start, *receipts, end]
    gap = max(b["seconds"] - a["seconds"] for a, b in zip(timeline, timeline[1:]))
    # Bound missing evidence even if the timestamps and final duration agree.
    # Allow for takeover, three publication waits and process sampling.
    if start["period"] <= 0 or gap > start["period"] + 120 or end["seconds"] - receipts[-1]["seconds"] > 10:
        raise ValueError(f"{path}: missing receipt coverage")
    if changes:
        interval = start["crash_interval"]
        if changes[0]["revision"] != 1 or changes[-1]["revision"] >= len(receipts):
            raise ValueError(f"{path}: missing initial takeover or post-takeover receipt")
        # A crash is scheduled from the preceding recovery, after the next
        # publication. Do not accept a single crash followed by hours of inactivity.
        delays = [b["seconds"] - a["seconds"] for a, b in zip(changes, changes[1:])]
        if (any(d + .001 < interval for d in delays)
                or max([*delays, end["seconds"] - changes[-1]["seconds"]]) > interval + start["period"] + 120):
            raise ValueError(f"{path}: inconsistent takeover schedule")
    resources = resource_stats(receipts, changes, binary is not None)
    latencies = sorted(x["confirmed_ms"] for x in receipts)
    p95 = math.ceil(len(receipts) * .95) - 1
    phases = {key: sorted(row[key] for row in receipts)[p95] for key in PHASES} if timing_version else None
    return dict(profile=(start["clients"], start["period"], start["crash_interval"], start["snapshot_kib"]),
                pressure=start.get("pressure"), watch_ms=start.get("watch_ms"),
                diagnostics=diagnostics(receipts, changes, traffic) if timing_version == 2 else None,
                phase_p95_ms=phases, first_takeover=changes[0]["leader"] if changes else None,
                binary_sha256=binary, max_receipt_gap_s=round(gap, 3),
                sha256=hashlib.sha256(raw).hexdigest(), seconds=end["measured_seconds"], revisions=len(receipts),
                crashes=len(changes), sync_retries=end["sync_retries"], rotated=end["rotated"],
                slowest_resync_ms=max((x["resync_ms"] for x in changes if "resync_ms" in x), default=None),
                slowest_takeover_ms=max((x["elapsed_ms"] for x in changes), default=0),
                p95_confirmation_ms=latencies[p95], slowest_confirmation_ms=latencies[-1],
                total_bytes=sum(t["verified_bytes"] for t in traffic), probes=probes, datagrams=datagrams,
                peak_gateway_rss_kib=resources["gateway"][0]["rss_kib"]["peak"],
                peak_gateway_fds=resources["gateway"][0]["fds"]["peak"], resources=resources)


def segments(paths, seconds, profile=None, continuous=False):
    if continuous:
        if not profile or seconds != 86400 or len(paths) != 1:
            raise ValueError("continuous qualification requires one 86400s sample and a load profile")
    elif profile:
        expected = {f"soak-{profile}-{i}" for i in range(1, SEGMENTS + 1)}
        if seconds != SEGMENT_SECONDS or len(paths) != SEGMENTS or {p.parent.name for p in paths} != expected:
            raise ValueError(f"{profile}: expected five numbered segments")
    results = [validate(path, seconds) for path in sorted(paths)]
    if len({bool(r["phase_p95_ms"]) for r in results}) > 1:
        raise ValueError("mixed timing formats")
    if len({(r["pressure"], r["watch_ms"]) for r in results}) > 1:
        raise ValueError("mixed pressure or watch settings")
    binaries = {r["binary_sha256"] for r in results}
    if len(binaries) != 1 or continuous and None in binaries:
        raise ValueError("missing or inconsistent executable identity")
    if len({r["sha256"] for r in results}) != len(results):
        raise ValueError("duplicate segment contents")
    if len({r["profile"] for r in results}) != 1 or profile and results[0]["profile"] != PROFILES[profile]:
        raise ValueError("unexpected load profile")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", type=Path, nargs="+")
    parser.add_argument("--seconds", required=True, type=int)
    parser.add_argument("--profile", choices=PROFILES, help="require 24 hours of the selected load profile")
    parser.add_argument("--continuous", action="store_true", help="require one 24-hour deployment with PID evidence")
    parser.add_argument("--require-sustained", action="store_true", help="require sustained Linux CPU evidence")
    parser.add_argument("--sha256", help="require this exact gateway binary")
    args = parser.parse_args()
    results = segments(args.paths, args.seconds, args.profile, args.continuous)
    for result in results:
        if args.sha256 and result["binary_sha256"] != args.sha256:
            parser.error("sample executable differs from archive")
        if args.require_sustained and (result["pressure"] != "sustained" or not result["diagnostics"]
                                       or result["diagnostics"]["mean_cores"].get("gateway_cores", 0) <= 0):
            parser.error("expected sustained traffic with measured gateway CPU")
    mode = "continuous 24h" if args.continuous else "segmented 24h" if args.profile else "individual samples"
    print(f"### Verified load ({mode}{' / ' + args.profile if args.profile else ''})")
    print()
    print(f"Total {sum(r['seconds'] for r in results)} s across {len(results)} fresh deployments. "
          f"Longest single deployment {max(r['seconds'] for r in results)} s.")
    if results[0]["binary_sha256"]:
        print(f"Executable SHA-256 `{results[0]['binary_sha256']}`")
    else:
        print("Legacy samples lack executable and PID evidence. They cannot qualify as a continuous run.")
    print()
    print("| Segment | Revisions | Takeovers | Retries | Confirm p95 ms | Max resync ms | Max takeover ms | GiB | TCP probes | UDP |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for i, r in enumerate(results, 1):
        print(f"| {i} | {r['revisions']} | {r['crashes']} | {r['sync_retries']} | {r['p95_confirmation_ms']} |"
              f" {r['slowest_resync_ms'] or '–'} | {r['slowest_takeover_ms']} | {r['total_bytes']/2**30:.2f} |"
              f" {r['probes']} | {r['datagrams']} |")
    if results[0]["phase_p95_ms"]:
        print("\n| Segment | First takeover | Install p95 ms | Apply p95 ms | Leader ACK p95 ms | Replicas p95 ms |")
        print("|---|---|---|---|---|---|")
        for i, r in enumerate(results, 1):
            values = " | ".join(str(r["phase_p95_ms"][key]) for key in PHASES)
            print(f"| {i} | {r['first_takeover'] or '–'} | {values} |")
    if results[0]["diagnostics"]:
        print(f"\nLoad: {results[0]['pressure']}, watch: {results[0]['watch_ms']} ms. "
              "CPU in mean logical cores. P95 in ms. First/second refer to publications after a takeover.")
        print("\n| Segment | Gateway CPU | Driver CPU | Echo MiB/s | Watch recovery | Rejoined replica | First | Second | Normal |")
        print("|---|---|---|---|---|---|---|---|---|")
        for i, r in enumerate(results, 1):
            d = r["diagnostics"]
            cells = [d["mean_cores"].get("gateway_cores"), d["mean_cores"]["driver_cores"], d["echo_mib_s"],
                     d["watch_resync_p95_ms"], d["rejoin_p95_ms"]]
            cells.extend(d["confirm_p95"][k]["confirmed_ms"] for k in ("first", "second", "normal"))
            print(f"| {i} | " + " | ".join(str(x) if x is not None else "–" for x in cells) + " |")
        if results[0]["diagnostics"]["trends"]["gateway"]:
            print("\nAfter 30 min warmup, 10 min medians within one PID.")
            print("\n| Segment | Process | RSS delta KiB | KiB/h | FD delta | Final FDs |")
            print("|---|---|---|---|---|---|")
            for i, r in enumerate(results, 1):
                for name, v in r["diagnostics"]["trends"].items():
                    if v:
                        print(f"| {i} | {name} | {v['rss_delta_kib']} | {v['rss_kib_per_hour']} |"
                              f" {v['fd_delta']} | {v['final_fds']} |")
    print("\n| Segment | Longest receipt gap (s) | Gateway RSS KiB (first / last / peak) | Gateway FDs (first / last / peak) |")
    print("|---|---|---|---|")
    for i, r in enumerate(results, 1):
        gateway = r["resources"]["gateway"][0]
        cells = [" / ".join(str(gateway[key][field]) for field in ("first", "last", "peak"))
                 for key in ("rss_kib", "fds")]
        print(f"| {i} | {r['max_receipt_gap_s']} | {cells[0]} | {cells[1]} |")
    print("\n<details><summary>Per-process RSS and descriptor counts, sample digests</summary>\n\n```json")
    print(json.dumps(results, indent=2))
    print("```\n</details>\n")
