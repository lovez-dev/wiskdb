"""Bounded current-source diagnostics; not performance acceptance evidence."""
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time

BASE = "3e4691b3f6c9915e247f2847f662f06535745d24"
OUT = Path("tmp/3e4691b-profile")
OUT.mkdir(parents=True, exist_ok=True)
PERF = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))[-1]
BINARY = Path("zig-out/bin/wiskdb-bench").resolve()
CPU = min(os.sched_getaffinity(0))
commands = []


def run(label, command, timeout=900):
    with (OUT / (label + ".stdout")).open("w") as stdout:
        with (OUT / (label + ".stderr")).open("w") as stderr:
            result = subprocess.run(command, stdout=stdout, stderr=stderr,
                                    timeout=timeout, check=False)
    commands.append({"label": label, "command": command,
                     "returncode": result.returncode})
    (OUT / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
    if result.returncode:
        raise RuntimeError(f"{label}: exit {result.returncode}")


def resources(label, stop):
    # Raw ticks retain idle, iowait and steal for independent interval deltas.
    with (OUT / (label + "-resources.jsonl")).open("w") as output:
        while not stop.is_set():
            row = {"monotonic_ns": time.monotonic_ns(), "unix_ns": time.time_ns(),
                   "affinity": sorted(os.sched_getaffinity(0))}
            for name in ("stat", "loadavg", "meminfo", "diskstats"):
                row[name] = Path("/proc/" + name).read_text()
            row["processes"] = subprocess.check_output(
                ["ps", "-eo", "pid,ppid,psr,pcpu,pmem,args", "--sort=-pcpu"], text=True)
            output.write(json.dumps(row) + "\n")
            output.flush()
            stop.wait(0.2)


run("production-diff", ["git", "diff", BASE, "--", "src", "build.zig", "build.zig.zon"])
assert not (OUT / "production-diff.stdout").read_text()
run("worktree-status", ["git", "status", "--porcelain=v1"])
assert not (OUT / "worktree-status.stdout").read_text()
run("source-head", ["git", "rev-parse", "HEAD"])
run("source-trees", ["git", "ls-tree", "HEAD", "src", "build.zig", "build.zig.zon"])
run("base-trees", ["git", "ls-tree", BASE, "src", "build.zig", "build.zig.zon"])
assert (OUT / "source-trees.stdout").read_bytes() == (OUT / "base-trees.stdout").read_bytes()
run("diagnostic-diff", ["git", "diff", BASE, "--", "benchmarks/wiskdb.zig"])
run("diagnostic-files", ["git", "diff", "--name-only", BASE, "HEAD"])
for label, command in [("cpu", ["lscpu"]), ("uname", ["uname", "-a"]),
                       ("zig", ["zig", "version"]), ("toolchain", ["zig", "env"]),
                       ("perf", [PERF, "version"]),
                       ("binary-build-id", ["readelf", "-n", str(BINARY)])]:
    run(label, command)
(OUT / "identity.json").write_text(json.dumps({
    "source_base": BASE, "cpu": CPU,
    "binary_sha256": hashlib.sha256(BINARY.read_bytes()).hexdigest(),
    "scope": "Unchanged engine; original single pass and 64-repeat steady phases separately",
    "sampling": "cpu-clock user+kernel 1999 Hz, CLOCK_MONOTONIC, DWARF 8192 bytes",
    "warning": "Diagnostic repetition warms caches; never acceptance evidence",
}, indent=2) + "\n")
run("perf-stat-probe", ["sh", "-c",
    f"sudo -n {PERF} stat -x, -e task-clock,context-switches,cpu-migrations,page-faults,cycles,instructions -- true; exit 0"])
run("disassembly", ["objdump", "-d", "-l", "--demangle", str(BINARY)])
run("symbols", ["nm", "-n", "-S", "-C", str(BINARY)])

for mode, repeats, durability, count in [
        ("original", 1, "sync", 4096), ("original", 1, "async", 65536),
        ("steady", 64, "sync", 4096), ("steady", 64, "async", 65536)]:
    label = f"{mode}-{durability}-{count}-4096"
    data = OUT / (label + ".data")
    stop = threading.Event()
    monitor = threading.Thread(target=resources, args=(label, stop))
    monitor.start()
    try:
        run(label + "-record", [
            "sudo", "-n", PERF, "record", "--clockid", "mono", "-e", "cpu-clock",
            "-F", "1999", "--call-graph", "dwarf,8192", "-o", str(data), "--",
            "timeout", "--kill-after=10s", "840s", "taskset", "-c", str(CPU),
            PERF, "stat", "-I", "50", "-x,", "-e",
            "task-clock,context-switches,cpu-migrations,page-faults",
            "-o", str(OUT / (label + "-stat.csv")), "--",
            "/usr/bin/time", "-v", "-o", str(OUT / (label + "-time.txt")),
            str(BINARY), str(Path("tmp/db-" + label).resolve()), str(count), "4096",
            durability, str(repeats)])
    finally:
        stop.set()
        monitor.join()
    run(label + "-access", ["sudo", "-n", "chmod", "a+r", str(data)])
    stderr = (OUT / (label + "-record.stderr")).read_text()
    windows = {}
    for phase, boundary, stamp in re.findall(
            r"PROFILE (readrandom|scan100) (start|end) (\d+\.\+?\d+)", stderr):
        seconds, ns = stamp.replace("+", "").split(".")
        windows.setdefault(phase, {})[boundary] = seconds + "." + ns.zfill(9)
    assert len(windows) == 2 and all(len(w) == 2 for w in windows.values()), stderr
    (OUT / (label + "-windows.json")).write_text(json.dumps(windows, indent=2) + "\n")
    results = [json.loads(line) for line in
               (OUT / (label + "-record.stdout")).read_text().splitlines()]
    for phase in ("readrandom", "scan100"):
        rows = [row for row in results if row["workload"] == phase]
        assert len(rows) == repeats and len({row["checksum"] for row in rows}) == 1
        assert all(row["operations"] == (count if phase == "readrandom" else 128) for row in rows)
        assert all(row["elapsed_ns"] > 0 for row in rows)
    for phase, window in windows.items():
        interval = window["start"] + "," + window["end"]
        run(label + "-" + phase + "-samples", [
            "sudo", "-n", PERF, "script", "-f", "--ns", "--hide-call-graph",
            "--time", interval, "-i", str(data), "-F", "time,ip,sym,dso,srcline,period"])
        common = ["sudo", "-n", PERF, "report", "-f", "--stdio", "--inline",
                  "--time", interval, "-i", str(data)]
        run(label + "-" + phase + "-self", common + [
            "--show-nr-samples", "--no-children", "--call-graph", "none",
            "--percent-limit", "0.5"])
        run(label + "-" + phase + "-lines", common + [
            "--show-nr-samples", "--no-children", "--call-graph", "none",
            "--sort", "symbol,srcline", "--percent-limit", "0.5"])
        run(label + "-" + phase + "-callgraph", common + [
            "--children", "--call-graph", "graph,1,caller", "--percent-limit", "1"])

(OUT / "README.txt").write_text(
    "Diagnostic only; no Rust matrix or performance acceptance.\n"
    "Production source/build byte-identical to " + BASE + ".\n"
    "Original single pass retains acceptance ordering and checks.\n"
    "64-repeat steady variants retain checks but warm caches differently.\n"
    "Monotonic phase filters exclude setup, writes and full verification.\n"
    "cpu-clock samples include user and kernel CPU but exclude blocked I/O wait.\n"
    "Exact binary, hashes, symbols, raw data and interference counters retained.\n")