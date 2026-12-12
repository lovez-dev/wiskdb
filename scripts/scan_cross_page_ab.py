#!/usr/bin/env python3
"""Same-host paired diagnostic; this never performs Rust performance acceptance."""

import hashlib
from datetime import datetime
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import threading
import time

import benchmark

BASE = "2bcfe64db67582583b132ec81d1b8078533e5f46"
OUT = Path("out/scan-cross-page-ab").resolve()
CONFIGS = (("async", 65536, 128), ("async", 65536, 4096),
           ("sync", 4096, 128), ("sync", 4096, 4096))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def capture(command):
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return {"command": command, "exit_code": result.returncode,
            "stdout": result.stdout, "stderr": result.stderr}


def source_manifest(root):
    tracked = subprocess.check_output(
        ["git", "-C", str(root), "ls-files"], text=True).splitlines()
    files = [root / name for name in tracked if name.startswith(("src/", "benchmarks/"))
             or name in ("build.zig", "build.zig.zon", "scripts/benchmark.py")]
    return {str(path.relative_to(root)): digest(path) for path in sorted(files)}


def proc_cmdlines():
    records = []
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            records.append({"pid": int(path.parent.name),
                            "cmdline": path.read_bytes().replace(b"\0", b" ").decode(errors="replace")})
            try:
                fields = (path.parent / "stat").read_text().rsplit(")", 1)[1].split()
                records[-1]["cpu_ticks"] = int(fields[11]) + int(fields[12])
                records[-1]["start_ticks"] = int(fields[19])
            except (OSError, ValueError, IndexError):
                pass
        except (OSError, ValueError):
            continue
    return records


def assert_local_exclusive():
    unexpected = []
    expected_pid = globals().get("BENCHMARK_PID")
    for path in Path("/proc").glob("[0-9]*/comm"):
        try:
            pid = int(path.parent.name)
            name = path.read_text().strip()
        except (OSError, ValueError):
            continue
        if name in {"zig", "rustc", "cargo", "cc", "cc1", "clang", "gcc", "ld.lld"}:
            unexpected.append({"pid": pid, "comm": name})
        if name == "wiskdb-bench" and pid != expected_pid:
            unexpected.append({"pid": pid, "comm": name})
    if unexpected:
        raise RuntimeError(f"Unexpected local compilation or benchmark: {unexpected}")


def assert_actions_exclusive():
    result = subprocess.run([
        "gh", "run", "list", "--repo", "lovez-dev/wiskdb", "--limit", "100",
        "--json", "databaseId,status,workflowName,headSha,headBranch,createdAt,updatedAt"
    ], capture_output=True, text=True, check=True, timeout=10)
    runs = json.loads(result.stdout)
    started = globals().get("TIMING_START_NS")
    active = [run for run in runs if (run["status"] != "completed" or (
        started is not None and datetime.fromisoformat(
            run["updatedAt"].replace("Z", "+00:00")).timestamp() * 1e9 >= started))
              and str(run["databaseId"]) != os.environ["GITHUB_RUN_ID"]]
    with (OUT / "actions-isolation.jsonl").open("a") as stream:
        stream.write(json.dumps({"time_ns": time.time_ns(), "other_active": active,
                                 "runs": runs}) + "\n")
    if active:
        raise RuntimeError(f"Concurrent Actions invalidate timing: {active}")
    assert_local_exclusive()


def telemetry(stop, interference):
    with (OUT / "telemetry.jsonl").open("w") as stream:
        next_sample = time.monotonic()
        while not stop.is_set():
            try:
                assert_actions_exclusive()
            except Exception as error:
                interference.append(str(error))
                stop.set()
            stat = Path("/proc/stat").read_text().splitlines()
            record = {"monotonic_ns": time.monotonic_ns(), "time_ns": time.time_ns(),
                      "cpu_counters": [line for line in stat if line.startswith("cpu")],
                      "loadavg": Path("/proc/loadavg").read_text().strip(),
                      "processes": capture(["ps", "-eo", "pid,ppid,comm,args"]),
                      "proc_cmdlines": proc_cmdlines()}
            stream.write(json.dumps(record) + "\n")
            stream.flush()
            next_sample += 1
            stop.wait(max(0, next_sample - time.monotonic()))


def main():
    root = Path.cwd()
    baseline = root.parent / "scan-cross-page-base"
    affinity = [0, 1, 2, 3]
    assert set(affinity) <= os.sched_getaffinity(0)
    os.sched_setaffinity(0, affinity)
    candidate = root.parent / "scan-cross-page-candidate"
    manifests = {"baseline": source_manifest(baseline), "candidate": source_manifest(candidate)}
    differences = [path for path in manifests["baseline"]
                   if manifests["baseline"][path] != manifests["candidate"].get(path)]
    assert differences == ["src/cache/block_cache.zig", "src/vlog/reader.zig"]
    expected_hashes = {
        "src/cache/block_cache.zig": "70f61793130b245eac7e4963dfb40a5d2b37b6780ad5bb6f2cb431586f1c76dd",
        "src/vlog/reader.zig": "0f534331b406b5a5b4281a4761370f3af4d5263acff66a7f3866c53a51d593e8",
    }
    for path, expected in expected_hashes.items():
        assert manifests["candidate"][path] == expected
    seed = 731
    rng = random.Random(seed)
    orders = {}
    for config in CONFIGS:
        firsts = ["baseline"] * 4 + ["candidate"] * 3
        rng.shuffle(firsts)
        orders[config] = firsts
    schedule = []
    for pair in range(7):
        configs = list(CONFIGS)
        rng.shuffle(configs)
        for durability, count, size in configs:
            first = orders[(durability, count, size)][pair]
            second = "candidate" if first == "baseline" else "baseline"
            schedule.append({"pair": pair, "durability": durability, "count": count,
                             "value_size": size, "order": [first, second]})
    (OUT / "schedule.json").write_text(json.dumps(schedule, indent=2) + "\n")
    compiler_path = Path(shutil.which("zig")).resolve()
    environment = {
        "diagnostic_only": True, "base": BASE, "candidate": capture(["git", "rev-parse", "HEAD"]),
        "git_status": capture(["git", "status", "--porcelain"]),
        "candidate_checkout_status": capture(["git", "-C", str(candidate), "status", "--porcelain"]),
        "candidate_checkout_head": capture(["git", "-C", str(candidate), "rev-parse", "HEAD"]),
        "affinity": affinity, "benchmark_affinity": [0], "platform": platform.platform(), "cpu": capture(["lscpu"]),
        "compiler": capture(["zig", "version"]), "build_flags": "bench -Doptimize=fast -j2",
        "filesystem": capture(["df", "-T", str(OUT)]), "source_manifests": manifests,
        "binary_sha256": {name: digest(OUT / name) for name in ("baseline", "candidate")},
        "candidate_production_ref": "044550b3121664b7669b70ba53737b3488ddc13c",
        "toolchain_sha256": digest(compiler_path),
        "cargo_lock_sha256": digest(candidate / "benchmarks/rust/Cargo.lock"),
        "harness_sha256": digest(Path(__file__).resolve()),
        "pairs": 7, "configs": CONFIGS, "schedule_seed": seed,
        "baseline_git_status": capture(["git", "-C", str(baseline), "status", "--porcelain"]),
        "baseline_head": capture(["git", "-C", str(baseline), "rev-parse", "HEAD"]),
    }
    environment["cpu_affinity_sha256"] = hashlib.sha256(json.dumps(
        {"cpu": environment["cpu"], "affinity": affinity}, sort_keys=True).encode()).hexdigest()
    assert environment["git_status"]["stdout"] == ""
    assert environment["candidate_checkout_status"]["stdout"] == ""
    assert environment["candidate_checkout_head"]["stdout"].strip() == "044550b3121664b7669b70ba53737b3488ddc13c"
    assert environment["baseline_git_status"]["stdout"] == ""
    assert environment["baseline_head"]["stdout"].strip() == BASE
    assert environment["compiler"]["stdout"].strip() == "0.17.1"
    assert set(manifests["baseline"]) == set(manifests["candidate"])
    (OUT / "environment.json").write_text(json.dumps(environment, indent=2) + "\n")
    (OUT / "databases").mkdir(exist_ok=True)
    samples = []
    stop = threading.Event()
    interference = []
    global TIMING_START_NS
    TIMING_START_NS = time.time_ns()
    (OUT / "timing-start.json").write_text(json.dumps({
        "time_ns": TIMING_START_NS, "monotonic_ns": time.monotonic_ns(),
    }) + "\n")
    assert_actions_exclusive()
    monitor = threading.Thread(target=telemetry, args=(stop, interference), daemon=True)
    monitor.start()
    try:
        with (OUT / "processes.jsonl").open("w") as processes, \
                (OUT / "measurements.jsonl").open("w") as measurements:
            for entry in schedule:
                pair, durability, count, size = (entry[k] for k in
                                                 ("pair", "durability", "count", "value_size"))
                for variant in entry["order"]:
                    label = f"p{pair}-{durability}-{size}-{variant}"
                    database = OUT / "databases" / label
                    command = ["taskset", "-c", "0", str(OUT / variant), str(database),
                               str(count), str(size), durability]
                    assert_actions_exclusive()
                    assert not interference, interference
                    started = time.monotonic_ns()
                    try:
                        process = subprocess.Popen(command, stdout=subprocess.PIPE,
                                                   stderr=subprocess.PIPE, text=True)
                        global BENCHMARK_PID
                        BENCHMARK_PID = process.pid
                        deadline = time.monotonic() + 600
                        while process.poll() is None:
                            if interference:
                                process.terminate()
                                stdout, stderr = process.communicate(timeout=15)
                                (OUT / f"{label}.stdout").write_text(stdout)
                                (OUT / f"{label}.stderr").write_text(stderr)
                                processes.write(json.dumps({
                                    "label": label, "command": command, "valid": False,
                                    "exit_code": process.returncode, "stdout": stdout,
                                    "stderr": stderr, "start_monotonic_ns": started,
                                    "end_monotonic_ns": time.monotonic_ns(),
                                }) + "\n")
                                processes.flush()
                                raise RuntimeError(interference)
                            if time.monotonic() > deadline:
                                process.kill()
                                process.communicate()
                                raise subprocess.TimeoutExpired(command, 600)
                            time.sleep(0.2)
                        stdout, stderr = process.communicate()
                        result = subprocess.CompletedProcess(command, process.returncode,
                                                             stdout, stderr)
                        BENCHMARK_PID = None
                    except subprocess.TimeoutExpired as error:
                        (OUT / f"{label}.stdout").write_text((error.stdout or b"").decode())
                        (OUT / f"{label}.stderr").write_text((error.stderr or b"").decode())
                        processes.write(json.dumps({"label": label, "command": command,
                                                   "exit_code": "timeout"}) + "\n")
                        processes.flush()
                        raise
                    record = {"label": label, "pair": pair, "variant": variant,
                              "durability": durability, "count": count, "value_size": size,
                              "command": command, "exit_code": result.returncode,
                              "start_monotonic_ns": started, "end_monotonic_ns": time.monotonic_ns(),
                              "stdout": result.stdout, "stderr": result.stderr}
                    (OUT / f"{label}.stdout").write_text(result.stdout)
                    (OUT / f"{label}.stderr").write_text(result.stderr)
                    processes.write(json.dumps(record) + "\n")
                    processes.flush()
                    assert result.returncode == 0, record
                    assert result.stderr == "", record
                    rows = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
                    benchmark.validate(rows, "wiskdb", count, size)
                    for row in rows:
                        sample = {**row, "variant": variant, "pair": pair, "durability": durability,
                                  "value_size": size, "count": count}
                        samples.append(sample)
                        measurements.write(json.dumps(sample) + "\n")
                    measurements.flush()
                    print(f"{label}: verified seven stages", flush=True)
                    shutil.rmtree(database)
    except BaseException as error:
        (OUT / "invalid.json").write_text(json.dumps({
            "valid": False, "error": repr(error), "interference": interference,
            "time_ns": time.time_ns(),
        }, indent=2) + "\n")
        raise
    finally:
        stop.set()
        monitor.join()
    assert_actions_exclusive()
    (OUT / "timing-end.json").write_text(json.dumps({
        "time_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns(),
    }) + "\n")
    assert not interference, interference
    assert len(samples) == 392
    assert sum(1 for _ in (OUT / "processes.jsonl").open()) == 56
    results = []
    table = ["Diagnostic only: seven randomized balanced pairs, original full executables.", "",
             "| Mode | Value | Stage | Base median ms | Candidate median ms | Paired speedup median [min,max] | Base range ms | Candidate range ms |",
             "|---|---:|---|---:|---:|---|---|---|"]
    for durability, count, size in CONFIGS:
        for stage in benchmark.WORKLOADS:
            times = {variant: [next(row["elapsed_ns"] for row in samples
                                   if row["variant"] == variant and row["pair"] == pair
                                   and row["durability"] == durability and row["value_size"] == size
                                   and row["workload"] == stage) for pair in range(7)]
                     for variant in ("baseline", "candidate")}
            ratios = [a / b for a, b in zip(times["baseline"], times["candidate"])]
            medians = {variant: statistics.median(values) for variant, values in times.items()}
            result = {"durability": durability, "count": count, "value_size": size, "stage": stage,
                      "samples_ns": times, "median_ns": medians, "paired_speedups": ratios,
                      "paired_median": statistics.median(ratios),
                      "candidate_faster_pairs": sum(ratio > 1 for ratio in ratios),
                      "material_regression": statistics.median(ratios) < 0.95,
                      "ranges_overlap": not (max(times["candidate"]) < min(times["baseline"])
                                              or max(times["baseline"]) < min(times["candidate"])),
                      "candidate_all_faster": max(times["candidate"]) < min(times["baseline"]),
                      "candidate_all_slower": max(times["baseline"]) < min(times["candidate"])}
            results.append(result)
            table.append(f"| {durability} | {size} | {stage} | {medians['baseline']/1e6:.3f} | "
                         f"{medians['candidate']/1e6:.3f} | {statistics.median(ratios):.3f} "
                         f"[{min(ratios):.3f},{max(ratios):.3f}] | "
                         f"{min(times['baseline'])/1e6:.3f}–{max(times['baseline'])/1e6:.3f} | "
                         f"{min(times['candidate'])/1e6:.3f}–{max(times['candidate'])/1e6:.3f} |")
    (OUT / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    (OUT / "summary.md").write_text("\n".join(table) + "\n")
    assert manifests == {"baseline": source_manifest(baseline), "candidate": source_manifest(candidate)}
    assert environment["binary_sha256"] == {
        name: digest(OUT / name) for name in ("baseline", "candidate")}
    (OUT / "identity-after.json").write_text(json.dumps({
        "source_manifests": {"baseline": source_manifest(baseline),
                             "candidate": source_manifest(candidate)},
        "binary_sha256": {name: digest(OUT / name) for name in ("baseline", "candidate")},
        "git_status": capture(["git", "status", "--porcelain"]),
        "baseline_git_status": capture(["git", "-C", str(baseline), "status", "--porcelain"]),
        "candidate_git_status": capture(["git", "-C", str(candidate), "status", "--porcelain"]),
        "valid": True,
    }, indent=2) + "\n")


if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        OUT.mkdir(parents=True, exist_ok=True)
        if not (OUT / "invalid.json").exists():
            (OUT / "invalid.json").write_text(json.dumps({
                "valid": False, "error": repr(error), "time_ns": time.time_ns(),
            }, indent=2) + "\n")
        raise