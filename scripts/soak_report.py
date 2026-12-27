"""Verify and summarize completed independent gateway load segments."""
import argparse
import json
from pathlib import Path


def validate(path, seconds):
    events = [json.loads(line) for line in path.read_text().splitlines()]
    if not events or events[0]["event"] != "started" or events[-1]["event"] != "complete":
        raise ValueError(f"{path}: incomplete segment")
    start, end = events[0], events[-1]
    if start["duration"] != seconds or end["measured_seconds"] < seconds:
        raise ValueError(f"{path}: short segment")
    applied = [row for row in events if row["event"] == "applied"]
    traffic = [row for row in events if row["event"] == "traffic"]
    changes = [row for row in events if row["event"] == "takeover"]
    if [r["revision"] for r in applied] != list(range(1, end["revision"] + 1)):
        raise ValueError(f"{path}: missing receipt")
    if not traffic or [r["revision"] for r in traffic] != list(range(2, end["revision"] + 1)):
        raise ValueError(f"{path}: missing load sample")
    if bool(start["crash_interval"]) != bool(changes) or end["crashes"] != len(changes):
        raise ValueError(f"{path}: missing takeover or unexpected crash")
    probes = datagrams = 0
    for row in traffic:
        if row["errors"] or not row["verified_bytes"] or row["total_probes"] <= probes or row["total_datagrams"] <= datagrams:
            raise ValueError(f"{path}: service stalled or returned invalid payloads")
        probes, datagrams = row["total_probes"], row["total_datagrams"]
    return dict(profile=(start["clients"], start["period"], start["crash_interval"], start["snapshot_kib"]),
                seconds=end["measured_seconds"], revisions=len(applied), crashes=len(changes),
                slowest_takeover_ms=max((x["elapsed_ms"] for x in changes), default=0),
                slowest_confirmation_ms=max(x["confirmed_ms"] for x in applied),
                total_bytes=sum(t["verified_bytes"] for t in traffic), probes=probes, datagrams=datagrams,
                peak_gateway_rss_kib=max(x["processes"]["gateway"]["rss_kib"] for x in applied),
                peak_gateway_fds=max(x["processes"]["gateway"]["fds"] for x in applied))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", type=Path, nargs="+")
    parser.add_argument("--seconds", required=True, type=int)
    args = parser.parse_args()
    if len(set(path.resolve() for path in args.paths)) != len(args.paths):
        parser.error("duplicate segment")
    results = [validate(path, args.seconds) for path in args.paths]
    if len({r["profile"] for r in results}) != 1:
        parser.error("cannot aggregate unlike profiles")
    print("### Verified independent load segments")
    print()
    print(f"Total {sum(r['seconds'] for r in results)} s across {len(results)} fresh deployments. "
          f"Longest single deployment {max(r['seconds'] for r in results)} s.")
    print()
    for result in results:
        print(f"- `{json.dumps(result)}`")
