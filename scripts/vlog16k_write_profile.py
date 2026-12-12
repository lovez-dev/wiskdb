"""Bounded same-runner diagnostics for page-size write regressions; no acceptance gate."""
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time

BASE = "87b582eab7e84a96528a3ce7d979c6f7700fc01f"
CAND = "76fe8e8fbe359102a7addbd846462d28548ad6e2"
OUT = Path("out/vlog16k-write-profile").resolve()
OUT.mkdir(parents=True, exist_ok=True)
PERF = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))[-1]
AFFINITY = sorted(os.sched_getaffinity(0))[:4]
os.sched_setaffinity(0, AFFINITY)
COMMANDS = []


def run(label, command, timeout=900):
    with (OUT / (label + ".stdout")).open("w") as stdout:
        with (OUT / (label + ".stderr")).open("w") as stderr:
            result = subprocess.run(command, stdout=stdout, stderr=stderr,
                                    timeout=timeout, check=False)
    COMMANDS.append({"label": label, "command": command, "returncode": result.returncode})
    (OUT / "commands.json").write_text(json.dumps(COMMANDS, indent=2) + "\n")
    if result.returncode:
        raise RuntimeError(f"{label}: exit {result.returncode}")


def telemetry(label, stop):
    with (OUT / (label + "-resources.jsonl")).open("w") as output:
        while not stop.is_set():
            row = {"monotonic_ns": time.monotonic_ns(), "unix_ns": time.time_ns()}
            for name in ("stat", "loadavg", "meminfo", "diskstats"):
                row[name] = Path("/proc/" + name).read_text()
            processes = []
            for path in Path("/proc").glob("[0-9]*/cmdline"):
                try:
                    command = path.read_bytes().replace(b"\0", b" ").decode(errors="replace")
                    if not command:
                        continue
                    item = {"pid": int(path.parent.name), "cmdline": command}
                    if "wiskdb-bench" in command:
                        for name in ("stat", "status", "io", "smaps_rollup"):
                            try:
                                item[name] = (path.parent / name).read_text()
                            except OSError:
                                pass
                    processes.append(item)
                except OSError:
                    continue
            row["processes"] = processes
            output.write(json.dumps(row) + "\n")
            output.flush()
            stop.wait(0.04)


def verify_output(label):
    text = (OUT / (label + ".stdout")).read_text()
    rows = [json.loads(line) for line in text.splitlines()]
    assert [row["workload"] for row in rows] == [
        "fillseq", "readrandom", "readmissing", "scan100", "update", "delete", "writebatch"]
    assert all(row["elapsed_ns"] > 0 for row in rows)
    assert [row["operations"] for row in rows] == [65536, 65536, 65536, 128, 65536, 32768, 65536]
    stamps = re.findall(r"PROFILE (update|writebatch) (start|end) (\d+)\.\+?(\d+) PID (\d+)",
                        (OUT / (label + ".stderr")).read_text())
    windows = {}
    for phase, boundary, sec, ns, pid in stamps:
        windows.setdefault(phase, {})[boundary] = f"{sec}.{ns.zfill(9)}"
        windows[phase]["pid"] = int(pid)
    print(label, (OUT / (label + ".stderr")).read_text(), flush=True)
    assert len(stamps) == 4
    (OUT / (label + "-windows.json")).write_text(json.dumps(windows, indent=2) + "\n")
    return rows, windows


identity = {"diagnostic_only": True, "base": BASE, "candidate": CAND,
            "affinity": AFFINITY, "sources": {}, "binaries": {},
            "note": "Unchanged full seven phases and correctness checks; two sampled passes per variant, one syscall pass"}
run("head", ["git", "rev-parse", "HEAD"])
for label, command in [("cpu", ["lscpu"]), ("uname", ["uname", "-a"]),
                       ("zig", ["zig", "env"]), ("perf", [PERF, "version"]),
                       ("filesystem", ["df", "-T", str(OUT)])]:
    run(label, command)
for name, ref in [("baseline", BASE), ("candidate", CAND)]:
    root = Path("../vlog16k-write-" + name).resolve()
    run(name + "-production-diff", ["git", "-C", str(root), "diff", ref, "--", "src", "build.zig", "build.zig.zon"])
    assert not (OUT / (name + "-production-diff.stdout")).read_bytes()
    run(name + "-trees", ["git", "-C", str(root), "ls-tree", ref, "src", "build.zig", "build.zig.zon"])
    binary = OUT / (name + "-wiskdb-bench")
    identity["binaries"][name] = hashlib.sha256(binary.read_bytes()).hexdigest()
    files = list((root / "src").rglob("*.zig")) + [root / p for p in ("build.zig", "build.zig.zon", "benchmarks/wiskdb.zig")]
    identity["sources"][name] = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    run(name + "-symbols", ["nm", "-n", "-S", "-C", str(binary)])
    run(name + "-disassembly", ["objdump", "-d", "-l", "--demangle", str(binary)])
(OUT / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")
results = {}
# Both builds finish before any sampling. Reverse pair order limits order bias.
for number, name in enumerate(("baseline", "candidate", "candidate", "baseline")):
    label = f"p{number}-{name}"
    binary = OUT / (name + "-wiskdb-bench")
    data = OUT / (label + ".data")
    stop = threading.Event()
    monitor = threading.Thread(target=telemetry, args=(label, stop))
    monitor.start()
    try:
        run(label, ["sudo", "-n", PERF, "record", "--clockid", "mono", "-e", "cpu-clock",
                    "-F", "1999", "--call-graph", "dwarf,8192", "-o", str(data), "--",
                    "taskset", "-c", ",".join(map(str, AFFINITY)), PERF, "stat", "-I", "20", "-x,",
                    "-e", "task-clock,context-switches,cpu-migrations,page-faults,minor-faults,major-faults",
                    "-o", str(OUT / (label + "-stat.csv")), "--",
                    "/usr/bin/time", "-v", "-o", str(OUT / (label + "-time.txt")),
                    str(binary), str(OUT / (label + "-db")), "65536", "4096", "async"])
    finally:
        stop.set()
        monitor.join()
    run(label + "-access", ["sudo", "-n", "chmod", "a+r", str(data)])
    rows, windows = verify_output(label)
    results[label] = rows
    for phase, window in windows.items():
        interval = window["start"] + "," + window["end"]
        common = ["sudo", "-n", PERF, "report", "-f", "--stdio", "--inline", "--time", interval, "-i", str(data)]
        run(label + "-" + phase + "-self", common + ["--show-nr-samples", "--no-children", "--call-graph", "none", "--percent-limit", "0.3"])
        run(label + "-" + phase + "-lines", common + ["--show-nr-samples", "--no-children", "--call-graph", "none", "--sort", "symbol,srcline", "--percent-limit", "0.3"])
        run(label + "-" + phase + "-callgraph", common + ["--children", "--call-graph", "graph,1,caller", "--percent-limit", "1"])
        run(label + "-" + phase + "-samples", ["sudo", "-n", PERF, "script", "-f", "--ns", "--hide-call-graph", "--time", interval,
                                              "-i", str(data), "-F", "time,ip,sym,dso,srcline,period"])
# Syscall tracing is deliberately separate from timing/profiling to avoid ptrace distortion.
for name in ("baseline", "candidate"):
    label = "trace-" + name
    stop = threading.Event()
    monitor = threading.Thread(target=telemetry, args=(label, stop))
    monitor.start()
    try:
        run(label, ["strace", "-f", "-ttt", "-T", "-e", "trace=mmap,munmap,mremap,brk,madvise",
                    "-o", str(OUT / (label + "-syscalls.txt")),
                    "taskset", "-c", ",".join(map(str, AFFINITY)),
                    str(OUT / (name + "-wiskdb-bench")), str(OUT / (label + "-db")), "65536", "4096", "async"])
    finally:
        stop.set()
        monitor.join()
    rows, windows = verify_output(label)
    results[label] = rows
(OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
checksums = [[(row["workload"], row["checksum"], row["operations"]) for row in rows] for rows in results.values()]
assert all(row == checksums[0] for row in checksums)
(OUT / "complete.json").write_text(json.dumps({"processes": len(results), "measurements": sum(map(len, results.values())), "checksums_match": True}) + "\n")
