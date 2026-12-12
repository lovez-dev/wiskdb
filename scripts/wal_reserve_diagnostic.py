#!/usr/bin/env python3
"""Paired WAL-length experiment; never substitutes for the Rust performance gate."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time

from benchmark import WORKLOADS, validate

BASELINE = "0e693036304b01c3fca360338de59625973d4126"


def capture(command):
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    return result.stdout.strip()


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("out/wal-reserve"))
    parser.add_argument("--pairs", type=int, default=7)
    args = parser.parse_args()
    if args.pairs < 3:
        parser.error("at least three pairs are required")
    args.output.mkdir(parents=True, exist_ok=False)
    binaries = {name: getattr(args, name).resolve() for name in ("baseline", "candidate")}
    affinity = sorted(os.sched_getaffinity(0))[:4]
    os.sched_setaffinity(0, affinity)
    environment = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": platform.platform(), "python": platform.python_version(),
        "cpu": capture(["lscpu"]), "filesystem": capture(["df", "-T", str(args.output)]),
        "zig": capture(["zig", "version"]), "affinity": affinity,
        "baseline_source": BASELINE, "candidate_source": capture(["git", "rev-parse", "HEAD"]),
        "git_status": capture(["git", "status", "--porcelain"]),
        "binary_sha256": {name: digest(binary) for name, binary in binaries.items()},
        "pairs": args.pairs, "count": 4096, "value_size": 128, "durability": "sync",
        "reservation_bytes": 32 * 1024 * 1024, "optimization": "fast",
        "warning": "Timing and replay checks do not certify crash or power-loss safety.",
    }
    (args.output / "environment.json").write_text(json.dumps(environment, indent=2) + "\n")
    samples = {workload: {label: [] for label in binaries} for workload in WORKLOADS}
    wall_samples = {label: [] for label in binaries}
    with (args.output / "processes.jsonl").open("w") as raw:
        for pair in range(args.pairs):
            order = ("baseline", "candidate") if pair % 2 == 0 else ("candidate", "baseline")
            for label in order:
                print(f"pair {pair + 1}/{args.pairs}: {label}", flush=True)
                with tempfile.TemporaryDirectory(prefix=f"{label}-", dir=args.output) as fixture:
                    command = [str(binaries[label]), str(Path(fixture).resolve() / "db"),
                               "4096", "128", "sync"]
                    started = time.perf_counter_ns()
                    result = subprocess.run(command, capture_output=True, text=True, timeout=300)
                    wall_ns = time.perf_counter_ns() - started
                    raw.write(json.dumps({"pair": pair, "label": label, "command": command,
                                          "exit_code": result.returncode, "wall_ns": wall_ns,
                                          "stdout": result.stdout, "stderr": result.stderr}) + "\n")
                    raw.flush()
                    if result.returncode:
                        raise RuntimeError(f"{label} failed: {result.stderr}")
                    rows = [json.loads(line) for line in result.stdout.splitlines()]
                    validate(rows, "wiskdb", 4096, 128)
                    for row in rows:
                        samples[row["workload"]][label].append(row["elapsed_ns"])
                    wall_samples[label].append(wall_ns)
    summaries = []
    for workload, times in samples.items():
        summaries.append({"workload": workload, "samples_ns": times,
                          "median_ns": {label: statistics.median(t) for label, t in times.items()},
                          "min_ns": {label: min(t) for label, t in times.items()},
                          "max_ns": {label: max(t) for label, t in times.items()},
                          "baseline_over_candidate": statistics.median(times["baseline"]) /
                                                     statistics.median(times["candidate"]),
                          "separated": max(times["candidate"]) < min(times["baseline"])})
    report = {"environment": environment, "workloads": summaries, "wall_ns": wall_samples}
    (args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    lines = ["# WAL logical-length reservation diagnostic", "",
             f"Baseline `{BASELINE}`; candidate `{environment['candidate_source']}`.", "",
             "Seven alternating-order pairs, sync/128B/4096 keys, identical fast builds.",
             "Every process ran the unchanged seven-workload benchmark and full verification.",
             "This measures performance only; it does not certify crash safety.", "",
             "| Workload | Baseline median (ms) [range] | Candidate median (ms) [range] | Ratio | Separated |",
             "| --- | ---: | ---: | ---: | --- |"]
    for row in summaries:
        cells = []
        for label in binaries:
            cells.append(f"{row['median_ns'][label] / 1e6:.3f} "
                         f"[{row['min_ns'][label] / 1e6:.3f}, {row['max_ns'][label] / 1e6:.3f}]")
        lines.append(f"| {row['workload']} | {cells[0]} | {cells[1]} | "
                     f"{row['baseline_over_candidate']:.4f} | {row['separated']} |")
    for label, times in wall_samples.items():
        lines.extend(["", f"Whole process {label}: median {statistics.median(times) / 1e9:.3f}s "
                      f"[{min(times) / 1e9:.3f}, {max(times) / 1e9:.3f}]."])
    (args.output / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
