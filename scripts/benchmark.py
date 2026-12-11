#!/usr/bin/env python3
"""Run matched KV workloads and fail unless every cell beats the fastest Rust result."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import tempfile

ENGINES = ("wiskdb", "fjall", "redb", "sled", "surrealkv")
WORKLOADS = ("fillseq", "readrandom", "readmissing", "scan100", "update", "delete", "writebatch")
MASK64 = (1 << 64) - 1


def value_sample(key_id, size):
    def byte_at(offset):
        mixed = (key_id * 0x9E3779B97F4A7C15 + offset * 0xBF58476D1CE4E5B9) & MASK64
        return (mixed >> ((offset % 8) * 8)) & 255

    return byte_at(0) + byte_at(size - 1) + size


def expected_rows(count, size):
    scan_checksum = 0
    for scan in range(128):
        first = (scan * 2654435761) % (count - 100)
        scan_checksum += sum(value_sample(i, size) for i in range(first, first + 100))
    return {
        name: {
            "operations": 128 if name == "scan100" else count // 2 if name == "delete" else count,
            "checksum": (
                sum(value_sample(i, size) for i in range(count))
                if name == "readrandom" else scan_checksum if name == "scan100" else 0
            ),
        }
        for name in WORKLOADS
    }


def capture(command):
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return {"command": command, "exit_code": result.returncode, "stdout": result.stdout,
            "stderr": result.stderr}


def executable_digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def validate(rows, engine, count, size):
    expected = expected_rows(count, size)
    if [row.get("workload") for row in rows] != list(WORKLOADS):
        raise ValueError(f"{engine}: incomplete, duplicate or reordered workload output")
    for row in rows:
        if row.get("engine") != engine:
            raise ValueError(f"{engine}: wrong engine identity")
        for field, value in expected[row["workload"]].items():
            if type(row.get(field)) is not int or row[field] != value:
                raise ValueError(f"{engine}/{row['workload']}: incorrect {field}")
        if type(row.get("elapsed_ns")) is not int or row["elapsed_ns"] <= 0:
            raise ValueError(f"{engine}: invalid elapsed time")


def summarize(measurements, engines, runs):
    groups = {}
    for row in measurements:
        key = (row["durability"], row["value_size"], row["count"], row["workload"])
        groups.setdefault(key, {}).setdefault(row["engine"], []).append(row["elapsed_ns"])
    results = []
    for key, times in sorted(groups.items()):
        if set(times) != set(engines) or any(len(samples) != runs for samples in times.values()):
            raise ValueError(f"incomplete measurements for {key}")
        medians = {engine: statistics.median(samples) for engine, samples in times.items()}
        competitors = [engine for engine in engines if engine != "wiskdb"]
        if not competitors or "wiskdb" not in medians:
            raise ValueError("acceptance requires wiskdb and at least one Rust engine")
        fastest = min(competitors, key=medians.get)
        ratio = medians[fastest] / medians["wiskdb"]
        # Strict sample separation prevents a noisy median from counting as acceptance.
        separated = max(times["wiskdb"]) < min(min(times[e]) for e in competitors)
        results.append({
            "durability": key[0], "value_size": key[1], "count": key[2], "workload": key[3],
            "fastest_rust": fastest, "speedup": ratio, "passed": ratio > 1 and separated,
            "median_ns": medians,
            "min_ns": {e: min(t) for e, t in times.items()},
            "max_ns": {e: max(t) for e, t in times.items()},
        })
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wiskdb", type=Path, default=Path("zig-out/bin/wiskdb-bench"))
    parser.add_argument("--rust", type=Path,
                        default=Path("benchmarks/rust/target/release/rust-kv-bench"))
    parser.add_argument("--output", type=Path, default=Path("out/benchmarks"))
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--async-count", type=int, default=65536)
    parser.add_argument("--sync-count", type=int, default=4096)
    parser.add_argument("--values", type=int, nargs="+", default=[128, 4096])
    parser.add_argument("--engines", nargs="+", choices=ENGINES, default=list(ENGINES))
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--no-gate", action="store_true", help="diagnostic run, never acceptance")
    args = parser.parse_args()
    if args.runs < 1 or (not args.no_gate and args.runs < 3):
        parser.error("acceptance needs at least three repetitions")
    if not args.no_gate and set(args.engines) != set(ENGINES):
        parser.error("acceptance requires every configured Rust competitor")
    if len(set(args.engines)) != len(args.engines):
        parser.error("duplicate engines")
    if not args.no_gate and (
        args.async_count < 65536 or args.sync_count < 4096 or
        not {128, 4096}.issubset(args.values)
    ):
        parser.error("acceptance requires the full dataset sizes and both value sizes")
    for count in (args.async_count, args.sync_count):
        if count < 256 or count & (count - 1):
            parser.error("counts must be powers of two >= 256")
    if any(size < 16 for size in args.values):
        parser.error("values must be at least 16 bytes")
    args.output.mkdir(parents=True, exist_ok=False)
    binaries = {"wiskdb": args.wiskdb.resolve(), "rust": args.rust.resolve()}
    used_binaries = {"wiskdb" if e == "wiskdb" else "rust" for e in args.engines}
    environment = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": platform.platform(), "python": sys.version,
        "cpu_count": os.cpu_count(), "seed": 731,
        "configuration": {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
        "binaries_sha256": {key: executable_digest(binaries[key]) for key in used_binaries},
        "git": capture(["git", "rev-parse", "HEAD"]),
        "git_status": capture(["git", "status", "--porcelain"]),
        "zig": capture(["zig", "version"]),
    }
    if "rust" in used_binaries:
        environment["rustc"] = capture(["rustc", "--version", "--verbose"])
        environment["cargo"] = capture(["cargo", "--version"])
        environment["cargo_lock_sha256"] = executable_digest(Path("benchmarks/rust/Cargo.lock"))
    if sys.platform.startswith("linux"):
        environment["cpu"] = capture(["lscpu"])
        environment["filesystem"] = capture(["df", "-T", str(args.output)])
        # One caller thread, engine worker threads allowed on the same four CPUs.
        cpus = sorted(os.sched_getaffinity(0))[:4]
        os.sched_setaffinity(0, cpus)
        environment["affinity"] = cpus
    (args.output / "environment.json").write_text(json.dumps(environment, indent=2) + "\n")
    jobs = [
        (rep, durability, count, size, engine)
        for rep in range(args.runs)
        for durability, count in (("async", args.async_count), ("sync", args.sync_count))
        for size in args.values
        for engine in args.engines
    ]
    random.Random(731).shuffle(jobs)
    measurements = []
    with (args.output / "processes.jsonl").open("w") as processes, \
            (args.output / "measurements.jsonl").open("w") as raw:
        for index, (rep, durability, count, size, engine) in enumerate(jobs):
            print(f"[{index + 1}/{len(jobs)}] {engine} {durability} {size}B run {rep + 1}", flush=True)
            with tempfile.TemporaryDirectory(prefix="kv-bench-", dir=args.output) as temporary:
                db_path = str(Path(temporary).resolve() / "db")
                command = [str(binaries["wiskdb"] if engine == "wiskdb" else binaries["rust"])]
                if engine != "wiskdb":
                    command.append(engine)
                command.extend([db_path, str(count), str(size), durability])
                try:
                    result = subprocess.run(command, capture_output=True, text=True,
                                            timeout=args.timeout)
                except subprocess.TimeoutExpired as error:
                    def decoded(value):
                        return value.decode(errors="replace") if isinstance(value, bytes) else value

                    processes.write(json.dumps({"command": command, "repetition": rep,
                                               "timed_out": True, "timeout_s": args.timeout,
                                               "stdout": decoded(error.stdout),
                                               "stderr": decoded(error.stderr)}) + "\n")
                    processes.flush()
                    raise
                processes.write(json.dumps({"command": command, "repetition": rep,
                                           "exit_code": result.returncode,
                                           "stdout": result.stdout, "stderr": result.stderr}) + "\n")
                processes.flush()
                if result.returncode:
                    raise RuntimeError(f"{engine} failed: {result.stderr}")
                rows = [json.loads(line) for line in result.stdout.splitlines()]
                validate(rows, engine, count, size)
                for row in rows:
                    row.update(repetition=rep, durability=durability, count=count, value_size=size)
                    measurements.append(row)
                    raw.write(json.dumps(row) + "\n")
                raw.flush()
    if set(args.engines) == {"wiskdb"} and args.no_gate:
        print("Diagnostic wiskdb verification passed; no comparison acceptance performed.")
        return
    results = summarize(measurements, args.engines, args.runs)
    (args.output / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    lines = ["| Mode | Value | Workload | Fastest Rust | Speedup | Gate |",
             "| --- | ---: | --- | --- | ---: | --- |"]
    for row in results:
        lines.append(f"| {row['durability']} | {row['value_size']} | {row['workload']} | "
                     f"{row['fastest_rust']} | {row['speedup']:.3f}x | "
                     f"{'PASS' if row['passed'] else 'FAIL'} |")
    report = "\n".join(lines) + "\n"
    (args.output / "summary.md").write_text(report)
    print(report)
    if not args.no_gate and not all(row["passed"] for row in results):
        raise SystemExit("Performance acceptance failed; see raw measurements and summary.json")


if __name__ == "__main__":
    main()
