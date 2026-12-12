"""Profile exact original read phases; this is not performance acceptance."""
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time

from benchmark import WORKLOADS, expected_rows

BASE = "2bcfe64db67582583b132ec81d1b8078533e5f46"
OUT = Path("tmp/profile-2bcfe64-evidence")
OUT.mkdir(parents=True, exist_ok=True)
PERF = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))[-1]
BINARY = Path("zig-out/bin/wiskdb-bench").resolve()
CPU = min(os.sched_getaffinity(0))
COMMANDS = []


def run(label, command, timeout=900, required=True):
    with (OUT / (label + ".stdout")).open("w") as stdout:
        with (OUT / (label + ".stderr")).open("w") as stderr:
            result = subprocess.run(command, stdout=stdout, stderr=stderr,
                                    timeout=timeout, check=False)
    COMMANDS.append({"label": label, "command": command,
                     "returncode": result.returncode})
    (OUT / "commands.json").write_text(json.dumps(COMMANDS, indent=2) + "\n")
    if required and result.returncode:
        raise RuntimeError(f"{label}: exit {result.returncode}")
    return result.returncode


def resources(label, stop):
    with (OUT / (label + "-resources.jsonl")).open("w") as output:
        while not stop.is_set():
            row = {"monotonic_ns": time.monotonic_ns(), "unix_ns": time.time_ns()}
            for name in ("stat", "loadavg", "meminfo", "diskstats"):
                row[name] = Path("/proc/" + name).read_text()
            row["pressure"] = {
                name: Path("/proc/pressure/" + name).read_text()
                for name in ("cpu", "memory", "io")
            }
            processes = []
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    processes.append({
                        "pid": int(entry.name),
                        "stat": (entry / "stat").read_text(),
                        "cmdline": (entry / "cmdline").read_bytes().replace(b"\0", b" ")
                        .decode(errors="replace"),
                    })
                except (FileNotFoundError, PermissionError, ProcessLookupError):
                    continue
            row["processes"] = processes
            output.write(json.dumps(row) + "\n")
            output.flush()
            stop.wait(0.1)


def verify_source():
    run("production-diff", ["git", "diff", BASE, "--", "src", "build.zig",
                            "build.zig.zon", "benchmarks/wiskdb.zig", "scripts/benchmark.py",
                            ".github/workflows/performance.yml"])
    assert not (OUT / "production-diff.stdout").read_text()
    run("worktree-status", ["git", "status", "--porcelain=v1"])
    assert not (OUT / "worktree-status.stdout").read_text()
    run("source-head", ["git", "rev-parse", "HEAD"])
    run("diagnostic-files", ["git", "diff", "--name-only", BASE, "HEAD"])
    run("source-trees", ["git", "ls-tree", "HEAD", "src", "build.zig", "build.zig.zon"])
    run("base-trees", ["git", "ls-tree", BASE, "src", "build.zig", "build.zig.zon"])
    assert (OUT / "source-trees.stdout").read_bytes() == (OUT / "base-trees.stdout").read_bytes()
    diagnostic = Path("benchmarks/profile_2bcfe64.zig").read_text()
    diagnostic = re.sub(r"// Diagnostic timestamps.*?\n}\n\n", "", diagnostic, flags=re.S)
    diagnostic = re.sub(
        r'    profileMarker\("(?:readrandom|scan100)", "(?:start|end)"\);\n', "", diagnostic)
    assert diagnostic == Path("benchmarks/wiskdb.zig").read_text()
    build = Path("profile.build.zig").read_text().replace(
        "benchmarks/profile_2bcfe64.zig", "benchmarks/wiskdb.zig")
    assert build == Path("build.zig").read_text()


verify_source()
for label, command in [("cpu", ["lscpu"]), ("uname", ["uname", "-a"]),
                       ("zig", ["zig", "version"]), ("zig-env", ["zig", "env"]),
                       ("perf", [PERF, "version"]),
                       ("binary-build-id", ["readelf", "-n", str(BINARY)]),
                       ("symbols", ["nm", "-n", "-S", "-C", str(BINARY)]),
                       ("disassembly", ["objdump", "-d", "-l", "--demangle", str(BINARY)])]:
    run(label, command)

events = ["task-clock", "context-switches", "cpu-migrations", "page-faults"]
for event in ("cycles", "instructions"):
    label = "probe-" + event
    if run(label, ["sudo", "-n", PERF, "stat", "-x,", "-e", event, "--", "true"],
           required=False) == 0 and "<not" not in (OUT / (label + ".stderr")).read_text():
        events.append(event)
identity = {
    "source_base": BASE,
    "head": (OUT / "source-head.stdout").read_text().strip(),
    "binary_sha256": hashlib.sha256(BINARY.read_bytes()).hexdigest(),
    "benchmark_sha256": hashlib.sha256(Path("benchmarks/wiskdb.zig").read_bytes()).hexdigest(),
    "diagnostic_sha256": hashlib.sha256(Path("benchmarks/profile_2bcfe64.zig").read_bytes()).hexdigest(),
    "cpu": CPU, "affinity": sorted(os.sched_getaffinity(0)), "stat_events": events,
    "scope": "Original seven-stage workloads; single readrandom and scan100 passes",
    "sampling": "cpu-clock user+kernel 3999Hz; CLOCK_MONOTONIC; DWARF 8192",
    "limits": "Profiler overhead, one CPU and finite samples affect timing. "
              "Markers include Reporter emit; CPU samples exclude blocked I/O wait. "
              "Stat counters cover whole process, not isolated phase.",
}
(OUT / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")

# Processes and profiles are strictly sequential, using formal counts and sizes.
for durability, count, value_size in [("sync", 4096, 128), ("sync", 4096, 4096),
                                      ("async", 65536, 4096)]:
    label = f"original-{durability}-{count}-{value_size}"
    data = OUT / (label + ".data")
    stop = threading.Event()
    monitor = threading.Thread(target=resources, args=(label, stop))
    monitor.start()
    try:
        run(label + "-record", [
            "sudo", "-n", PERF, "record", "--clockid", "mono", "-e", "cpu-clock",
            "-F", "3999", "--call-graph", "dwarf,8192", "-o", str(data), "--",
            "timeout", "--kill-after=10s", "840s", "taskset", "-c", str(CPU),
            PERF, "stat", "-I", "20", "-x,", "-e", ",".join(events),
            "-o", str(OUT / (label + "-stat.csv")), "--",
            "/usr/bin/time", "-v", "-o", str(OUT / (label + "-time.txt")),
            str(BINARY), str(Path("tmp/db-2bcfe64-" + label).resolve()),
            str(count), str(value_size), durability,
        ])
    finally:
        stop.set()
        monitor.join()
    run(label + "-access", ["sudo", "-n", "chmod", "a+r", str(data)])
    stderr = (OUT / (label + "-record.stderr")).read_text()
    matches = re.findall(r"PROFILE (readrandom|scan100) (start|end) (\d+\.\+?\d+)", stderr)
    windows = {stage: {} for stage in ("readrandom", "scan100")}
    for stage, boundary, stamp in matches:
        seconds, nanos = stamp.replace("+", "").split(".")
        windows[stage][boundary] = seconds + "." + nanos.zfill(9)
    assert len(matches) == 4 and all(set(w) == {"start", "end"} for w in windows.values()), stderr
    (OUT / (label + "-windows.json")).write_text(json.dumps(windows, indent=2) + "\n")
    rows = [json.loads(line) for line in (OUT / (label + "-record.stdout")).read_text().splitlines()]
    expected = expected_rows(count, value_size)
    assert [row["workload"] for row in rows] == list(WORKLOADS)
    for row in rows:
        assert row["engine"] == "wiskdb" and row["elapsed_ns"] > 0
        assert row["operations"] == expected[row["workload"]]["operations"]
        assert row["checksum"] == expected[row["workload"]]["checksum"]
    for stage, window in windows.items():
        phase_label = label + "-" + stage
        interval = window["start"] + "," + window["end"]
        common = ["sudo", "-n", PERF, "report", "-f", "--stdio", "--inline",
                  "--time", interval, "-i", str(data)]
        run(phase_label + "-samples", ["sudo", "-n", PERF, "script", "-f", "--ns",
            "--hide-call-graph", "--time", interval, "-i", str(data),
            "-F", "time,ip,sym,dso,srcline,period"])
        run(phase_label + "-stacks", ["sudo", "-n", PERF, "script", "-f", "--ns",
            "--time", interval, "-i", str(data)])
        run(phase_label + "-self", common + ["--show-nr-samples", "--no-children", "--call-graph",
                                           "none", "--percent-limit", "0.5"])
        run(phase_label + "-lines", common + ["--show-nr-samples", "--no-children", "--call-graph",
                                            "none", "--sort", "symbol,srcline", "--percent-limit", "0.5"])
        run(phase_label + "-callgraph", common + ["--children", "--call-graph", "graph,1,caller",
                                                "--percent-limit", "1"])

verify_source()
(OUT / "README.txt").write_text(
    "Diagnostic profiles only, not Rust comparison or performance acceptance.\n"
    "Production src/build/benchmark/gate byte-identical to " + BASE + ".\n"
    "Copy adds only monotonic start/end markers around original readrandom and scan100.\n"
    "Exact formal counts and sizes; all seven stages and complete verification retained.\n"
    "No warm-repeat substitution. Phase reports filter out setup and writes.\n"
    "Stat intervals cover the whole process; raw perf, stacks, binary and telemetry retained.\n")
