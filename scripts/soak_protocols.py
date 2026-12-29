"""Alternate complete, isolated Linux Release bursts and retain every round including failures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from netem_report import summary
sys.path.pop(0)


def check(path, profile, case, clients):
    header, scenario, *rows = map(json.loads, path.read_text().splitlines())
    if (header.get("udp_trace_version") != 1 or not header["offloads_disabled"]
            or header["runs"] != 1 or header["mib"] != 16
            or (scenario["profile"], scenario["case"]) != (profile, case)
            or any((r["profile"], r["case"], r["clients"]) != (profile, case, clients) for r in rows)):
        raise ValueError("inconsistent protocol or test settings")
    result = summary((profile, case, clients), rows, runs=1, traced=True)
    if profile == "reality":
        for row in rows[:-1]:
            t = row["first_probe"]
            edge = t["edge"]
            if (t["probe"]["phase"] != "complete" or edge["phase"] != "ready" or edge["result"] != "ok"
                    or t["probe"]["local_port"] != edge["client_port"] or not edge["local_port"]
                    or not any(w["peer_port"] == edge["local_port"] and w["result"] == "ok" for w in t["wave"])):
                raise ValueError("unmatched REALITY trace")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seconds", type=int, required=True)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 86400:
        parser.error("expected 1..86400 seconds")
    args.out.mkdir()
    edge, wave = [args.bin.resolve()/name for name in ("tauedge", "tauwave")]
    manifest = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (edge, wave)}
    start = time.monotonic()
    with (args.out/"summary.jsonl").open("x") as output:
        def emit(**fields):
            line = json.dumps(dict(seconds=round(time.monotonic()-start, 3), **fields))
            print(line, flush=True)
            print(line, file=output, flush=True)
        emit(event="start", binaries=manifest, duration=args.seconds)
        i = 0
        while not i or time.monotonic()-start < args.seconds:
            i += 1
            for profile, case, clients in (("reality", "loss", 1), ("anytls", "weak", 32)):
                path = args.out/f"{i:04d}-{profile}.jsonl"
                with path.open("x") as out:
                    subprocess.run([sys.executable, "-I", "-B", HERE/"bench_netem.py", "--edge", edge,
                                    "--wave", wave, "--isolate", "--profiles", profile, "--cases", case,
                                    "--clients", str(clients), "--mib", "16", "--runs", "1"],
                                   stdout=out, timeout=1200, check=True)
                emit(event="burst", cycle=i, **check(path, profile, case, clients))
        if any(hashlib.sha256(p.read_bytes()).hexdigest() != manifest[p.name] for p in (edge, wave)):
            raise ValueError("binary changed during protocol soak")
        emit(event="complete", cycles=i)


if __name__ == "__main__":
    main()
