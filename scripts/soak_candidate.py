"""Run a verified gateway archive under continuous load, or smoke-test the same path in CI."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check_components import DEPS, verify_archive
from soak_report import PROFILES, segments
sys.path.pop(0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="extracted gateway artifact from this commit")
    parser.add_argument("output", type=Path, help="new directory for evidence")
    parser.add_argument("--profile", choices=PROFILES, default="failover")
    parser.add_argument("--sustained", action="store_true", help="continuous TCP traffic with measured Linux CPU")
    parser.add_argument("--smoke", action="store_true", help="28-second preflight, never counts as qualification")
    args = parser.parse_args()
    verify_archive(DEPS, args.archive)
    manifest = args.archive / "manifest.json"
    info = json.loads(manifest.read_bytes())
    edge = args.archive.resolve() / "tauedge"
    edge.chmod(edge.stat().st_mode | 0o100)
    subprocess.run([edge, "--features"], check=True, timeout=15)
    clients, period, interval, kib = PROFILES[args.profile]
    seconds = 86400
    if args.smoke:
        seconds, period, interval = 28, 4, 12 if interval else 0
    args.output.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(manifest, args.output / "manifest.json")
    sample = args.output / "sample.jsonl"
    python = [sys.executable, "-I", "-B"]
    run = [*python, HERE / "soak_cluster.py", "--edge", edge, "--seconds", str(seconds),
           "--period", str(period), "--clients", str(clients), "--snapshot-kib", str(kib),
           "--crash-interval", str(interval)]
    if args.sustained:
        run.append("--sustained")
    if interval:
        run.extend(["--first-takeover", "c"])
    with sample.open("x") as out:
        subprocess.run(run, stdout=out, check=True)
    verify_archive(DEPS, args.archive)
    result, = segments([sample], seconds, None if args.smoke else args.profile, continuous=not args.smoke)
    if (result["binary_sha256"] != info["sha256"] or not result["phase_p95_ms"]
            or interval and result["first_takeover"] != "c"):
        raise ValueError("missing candidate, phase or takeover evidence")
    report = [*python, HERE / "soak_report.py", sample, "--seconds", str(seconds)]
    if not args.smoke:
        report.extend(["--continuous", "--profile", args.profile])
    report.extend(["--sha256", info["sha256"]])
    if args.sustained:
        report.append("--require-sustained")
    summary = subprocess.check_output(report, text=True)
    title = "Smoke check" if args.smoke else "Continuous qualification"
    (args.output / "report.md").write_text(f"## {title} · {info['commit']} · PACE {info['pace']}\n\n{summary}")


if __name__ == "__main__":
    main()
