"""Check and summarize a complete Release link matrix from Actions artifacts."""
import argparse
import json
import math
from pathlib import Path
import statistics
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_netem import CASES, PROFILES, queue_limit
sys.path.pop(0)

CLIENTS = (1, 8, 32)


def summary(key, samples):
    protocol, case, clients = key
    *bursts, end = samples
    if [r.get("mode") for r in bursts] != ["D", "U"] * 3 or "up_mib_s" not in end:
        raise ValueError(f"{key}: missing or duplicated sample")
    if case != "clean":
        queues = end["cumulative_queues"]
        if len(queues) != 2 or any(q["packets"] <= 0 for q in queues.values()):
            raise ValueError(f"{key}: idle queue")
    for row in bursts:
        udp = row["udp"]
        missing = udp["missing"]
        timings = udp["rtt_ms"]["samples"]
        if (udp["sent"] != 64 or not 0 < udp["received"] <= 64
                or udp["received"] != len(timings)
                or any(not math.isfinite(t) or t < 0 for t in timings)
                or udp["received"] + len(missing) != 64
                or any(type(i) is not int or not 0 <= i < 64 for i in missing)
                or len(set(missing)) != len(missing) or case == "clean" and missing):
            raise ValueError(f"{key}: invalid UDP sample")
    if any(len(end[k]["samples"]) != 3 or any(not math.isfinite(x) or x <= 0 for x in end[k]["samples"])
           for k in ("up_mib_s", "down_mib_s")):
        raise ValueError(f"{key}: expected three positive rates in each direction")
    probes = sorted(end["probe_ms"]["samples"])
    if not probes or any(not math.isfinite(x) or x <= 0 for x in probes):
        raise ValueError(f"{key}: invalid short request timing")
    return dict(protocol=protocol, case=case, clients=clients,
                down=statistics.median(end["down_mib_s"]["samples"]),
                up=statistics.median(end["up_mib_s"]["samples"]),
                p95_ms=probes[math.ceil(.95*len(probes))-1],
                probes=len(probes), over_8s=sum(x > 8000 for x in probes),
                sent=sum(b["udp"]["sent"] for b in bursts),
                lost=sum(len(b["udp"]["missing"]) for b in bursts),
                rcvbuf_errors=sum(b["kernel_udp_errors"]["RcvbufErrors"] for b in bursts),
                rss_kib=end["peak"]["edge"]["rss_kib"], fds=end["peak"]["edge"]["fds"])


def matrix(paths):
    groups = {}
    seen = set()
    wanted = {name: list(values) for name, values in CASES.items()}
    for path in paths:
        first, *rows = [json.loads(line) for line in path.read_text().splitlines()]
        if first["runs"] != 3 or first["mib"] != 16 or first["cases"] != wanted or not first["offloads_disabled"]:
            raise ValueError(f"{path}: unexpected Release settings")
        current = None
        for row in rows:
            pair = row["profile"], row["case"]
            if "error" in row or "probe_error" in row:
                raise ValueError(f"{path}: failed {pair}")
            if "queue_limit_packets" in row:
                if pair in seen or row["queue_limit_packets"] != queue_limit(pair[1]):
                    raise ValueError(f"{path}: duplicate or inconsistent queue settings")
                seen.add(pair)
                current = pair
                continue
            if pair != current:
                raise ValueError(f"{path}: missing scenario header")
            groups.setdefault((*pair, row["clients"]), []).append(row)
    keys = [(profile, case, count) for profile in PROFILES for case in CASES for count in CLIENTS]
    if set(groups) != set(keys):
        raise ValueError(f"incomplete Release matrix, expected {len(keys)} combinations, found {len(groups)}")
    return [summary(key, groups[key]) for key in keys]


def delivery(records):
    # Classify by the configured packet loss, independently of observed delivery.
    for injected, label in [(False, "No loss injected"), (True, "Loss injected")]:
        rows = [r for r in records if bool(CASES[r["case"]][3]) == injected]
        sent = sum(r["sent"] for r in rows)
        missed = sum(r["lost"] for r in rows)
        yield (f"- {label} — {sent - missed:,}/{sent:,} UDP echoes, {missed:,} missing, "
               f"{sum(r['rcvbuf_errors'] for r in rows):,} RcvbufErrors, "
               f"{sum(r['probes'] for r in rows):,} short requests "
               f"({sum(r['over_8s'] for r in rows):,} over 8 s).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args()
    records = matrix(args.paths)
    print("### Linux Release — 3 × 16 MiB per direction, 384 UDP datagrams per row\n")
    print(*delivery(records), sep="\n", end="\n\n")
    print("| Protocol | Link | Streams | Down MiB/s | Up MiB/s | Probe p95 ms | >8s | UDP missing | "
          "RcvbufErrors | EDGE RSS KiB | FDs |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in records:
        print("| {protocol} | {case} | {clients} | {down:.3f} | {up:.3f} | {p95_ms:.2f} | {over_8s} | "
              "{lost} | {rcvbuf_errors} | {rss_kib} | {fds} |".format(**r))
