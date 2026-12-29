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


def validate_trace(row):
    udp, counts = row["udp"], row["gateway_udp"]
    if (udp["deadline_us"], udp["stop_us"]) != (4_320_000, 8_320_000) or len(udp["packets"]) != 64:
        raise ValueError("invalid UDP observation window")
    if (any(type(counts.get(k)) is not int or counts[k] < 0
            for k in ("received", "queue_drops", "client_limit_drops", "dropped"))
            or not counts["queue_drops"] + counts["client_limit_drops"] <= counts["dropped"] <= counts["received"]
            or not udp["received"] <= counts["received"] - counts["dropped"] <= udp["sent"]
            or any(type(row["kernel_udp_errors"].get(k)) is not int or row["kernel_udp_errors"][k] < 0
                   for k in ("NoPorts", "RcvbufErrors"))):
        raise ValueError("invalid UDP counters")
    missing, late, timings = [], [], []
    previous = -1
    for i, packet in enumerate(udp["packets"]):
        sent, origin, reply = (packet[k] for k in ("send_us", "origin_us", "reply_us"))
        if (packet["seq"] != i or type(sent) is not int or not previous < sent <= udp["deadline_us"]
                or origin is not None and (type(origin) is not int or origin < sent)):
            raise ValueError("invalid UDP sequence or origin timestamp")
        previous = sent
        if reply is None:
            missing.append(i)
            continue
        if type(reply) is not int or origin is None or not origin <= reply <= udp["stop_us"]:
            raise ValueError("invalid UDP reply timestamp")
        if reply > udp["deadline_us"]:
            late.append(i)
        timings.append((reply-sent)/1000)
    if (row["profile"] == "anytls" and row["case"] == "weak" and row["clients"] == 32
            and (missing or late or counts["dropped"] or row["kernel_udp_errors"]["NoPorts"]
                 or row["kernel_udp_errors"]["RcvbufErrors"])):
        raise ValueError("AnyTLS weak-link regression: inspect per-burst timestamps and drop counters")
    samples = udp["rtt_ms"]["samples"]
    if (missing != udp["missing"] or late != udp["late"] or udp["on_time"] != 64-len(late)-len(missing)
            or not udp["on_time"] or row["case"] == "clean" and (missing or late)
            or len(samples) != len(timings) or any(abs(t-v) > .0011 for t, v in zip(timings, samples))):
        raise ValueError("inconsistent UDP classifications or RTT")


def summary(key, samples, runs=3, traced=False):
    protocol, case, clients = key
    *bursts, end = samples
    if [r.get("mode") for r in bursts] != ["D", "U"] * runs or "up_mib_s" not in end:
        raise ValueError(f"{key}: missing or duplicated sample")
    if case != "clean":
        queues = end["cumulative_queues"]
        if len(queues) != 2 or any(q["packets"] <= 0 for q in queues.values()):
            raise ValueError(f"{key}: idle queue")
    for row in bursts:
        if traced:
            validate_trace(row)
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
    if any(len(end[k]["samples"]) != runs or any(not math.isfinite(x) or x <= 0 for x in end[k]["samples"])
           for k in ("up_mib_s", "down_mib_s")):
        raise ValueError(f"{key}: expected {runs} positive rates in each direction")
    probes = sorted(end["probe_ms"]["samples"])
    if not probes or any(not math.isfinite(x) or x <= 0 for x in probes):
        raise ValueError(f"{key}: invalid short request timing")
    return dict(protocol=protocol, case=case, clients=clients,
                down=statistics.median(end["down_mib_s"]["samples"]),
                up=statistics.median(end["up_mib_s"]["samples"]),
                p95_ms=probes[math.ceil(.95*len(probes))-1],
                probes=len(probes), over_8s=sum(x > 8000 for x in probes),
                sent=sum(b["udp"]["sent"] for b in bursts),
                late=sum(len(b["udp"]["late"]) for b in bursts) if traced else None,
                queue_drops=sum(b["gateway_udp"]["queue_drops"] for b in bursts) if traced else None,
                no_ports=sum(b["kernel_udp_errors"].get("NoPorts", 0) for b in bursts),
                udp_p95_ms=statistics.quantiles(
                    [v for b in bursts for v in b["udp"]["rtt_ms"]["samples"]], n=100, method="inclusive")[94],
                lost=sum(len(b["udp"]["missing"]) for b in bursts),
                rcvbuf_errors=sum(b["kernel_udp_errors"]["RcvbufErrors"] for b in bursts),
                rss_kib=end["peak"]["edge"]["rss_kib"], fds=end["peak"]["edge"]["fds"])


def matrix(paths, anytls_weak=False):
    runs = 5 if anytls_weak else 3
    versions = set()
    groups = {}
    seen = set()
    wanted = {name: list(values) for name, values in CASES.items()}
    for path in paths:
        first, *rows = [json.loads(line) for line in path.read_text().splitlines()]
        versions.add(first.get("udp_trace_version"))
        if first["runs"] != runs or first["mib"] != 16 or first["cases"] != wanted or not first["offloads_disabled"]:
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
    if anytls_weak:
        keys = [("anytls", "weak", 32)]
    if versions != {1} and (anytls_weak or versions != {None}):
        raise ValueError("inconsistent UDP trace versions")
    if set(groups) != set(keys):
        raise ValueError(f"incomplete Release matrix, expected {len(keys)} combinations, found {len(groups)}")
    return [summary(key, groups[key], runs, versions == {1}) for key in keys]


def delivery(records):
    # Classify by the configured packet loss, independently of observed delivery.
    for injected, label in [(False, "No loss injected"), (True, "Loss injected")]:
        rows = [r for r in records if bool(CASES[r["case"]][3]) == injected]
        if not rows:
            continue
        sent = sum(r["sent"] for r in rows)
        missed = sum(r["lost"] for r in rows)
        extra = ""
        if rows[0]["late"] is not None:
            late = sum(r["late"] for r in rows)
            extra = (f"{sent-missed-late:,} on time, {late:,} late, "
                     f"{sum(r['queue_drops'] for r in rows):,} queue drops, ")
        yield (f"- {label} — {sent - missed:,}/{sent:,} UDP echoes, {extra}{missed:,} missing, "
               f"{sum(r['no_ports'] for r in rows):,} NoPorts, "
               f"{sum(r['rcvbuf_errors'] for r in rows):,} RcvbufErrors, "
               f"{sum(r['probes'] for r in rows):,} short requests "
               f"({sum(r['over_8s'] for r in rows):,} over 8 s).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--anytls-weak", action="store_true", help="verify the separate 32-stream repeat series")
    args = parser.parse_args()
    records = matrix(args.paths, args.anytls_weak)
    runs = 5 if args.anytls_weak else 3
    print(f"### Linux Release — {runs} × 16 MiB per direction, {runs*128} UDP datagrams per row\n")
    print(*delivery(records), sep="\n", end="\n\n")
    print("| Protocol | Link | Streams | Down MiB/s | Up MiB/s | Probe p95 ms | >8s | UDP p95 ms | Late | Missing | NoPorts | Queue drops | "
          "RcvbufErrors | EDGE RSS KiB | FDs |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in records:
        r = {k: "–" if v is None else v for k, v in r.items()}
        print("| {protocol} | {case} | {clients} | {down:.3f} | {up:.3f} | {p95_ms:.2f} | {over_8s} | "
              "{udp_p95_ms:.2f} | {late} | {lost} | {no_ports} | {queue_drops} | {rcvbuf_errors} | {rss_kib} | {fds} |".format(**r))
