"""Collect two diagnostic CPU profiles and split unchanged read workloads by timestamps."""
import glob
import hashlib
import json
import os
import pathlib
import re
import subprocess

BASE = "c03b619e41ece585b48f85faaa5e9304abd31d96"
output = pathlib.Path("tmp/post-cache-profile")
output.mkdir(parents=True, exist_ok=True)
perf = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))[-1]
binary = pathlib.Path("zig-out/bin/wiskdb-bench").resolve()
cpu = min(os.sched_getaffinity(0))
commands = []


def run(label, command, timeout=900):
    with (output / (label + ".stdout")).open("w") as stdout:
        with (output / (label + ".stderr")).open("w") as stderr:
            completed = subprocess.run(command, stdout=stdout, stderr=stderr,
                                       timeout=timeout, check=False)
    commands.append({"label": label, "command": command,
                     "returncode": completed.returncode})
    (output / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
    if completed.returncode:
        raise RuntimeError(f"{label} failed: {completed.returncode}")


run("source-base", ["git", "diff", BASE, "--", "src", "build.zig", "build.zig.zon"])
assert not (output / "source-base.stdout").read_text(), "Production source differs from baseline"
run("diagnostic-diff", ["git", "diff", BASE, "--", "benchmarks/wiskdb.zig"])
run("source-head", ["git", "rev-parse", "HEAD"])
run("cpu", ["lscpu"])
run("uname", ["uname", "-a"])
run("zig", ["zig", "version"])
run("perf-version", [perf, "version"])
identity = {"source_base": BASE, "cpu": cpu,
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "scope": "engine source unchanged; four phase markers outside timing",
            "sampling": "cpu-clock:u at 9999 Hz; monotonic clock; DWARF 16 KiB"}
(output / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")

for durability, count in [("async", 65536), ("sync", 4096)]:
    label = f"{durability}-{count}-4096"
    data = output / (label + ".data")
    run(label + "-record", ["sudo", "-n", perf, "record", "--clockid", "mono",
                           "-e", "cpu-clock:u", "-F", "9999", "--call-graph",
                           "dwarf,16384", "-o", str(data), "--", "timeout",
                           "--kill-after=10s", "840s", "taskset", "-c", str(cpu),
                           str(binary), str(pathlib.Path("tmp/db-" + label).resolve()),
                           str(count), "4096", durability])
    run(label + "-access", ["sudo", "-n", "chmod", "a+r", str(data)])
    stderr = (output / (label + "-record.stderr")).read_text()
    markers = {}
    for phase, boundary, timestamp in re.findall(
            r"PROFILE (readrandom|scan100) (start|end) (\d+\.\+?\d+)", stderr):
        seconds, nanoseconds = timestamp.replace("+", "").split(".")
        markers.setdefault(phase, {})[boundary] = seconds + "." + nanoseconds.zfill(9)
    assert len(markers) == 2 and all(len(x) == 2 for x in markers.values()), stderr
    (output / (label + "-windows.json")).write_text(json.dumps(markers, indent=2) + "\n")
    for phase, window in markers.items():
        common = ["sudo", "-n", perf, "report", "-f", "--stdio", "--inline",
                  "--time", window["start"] + "," + window["end"], "-i", str(data)]
        run(label + "-" + phase + "-self", common + ["--no-children", "--call-graph",
                                                    "none", "--percent-limit", "0.5"])
        run(label + "-" + phase + "-lines", common + ["--no-children", "--call-graph",
                                                     "none", "--sort", "symbol,srcline",
                                                     "--percent-limit", "0.5"])
        run(label + "-" + phase + "-callgraph", common + ["--children", "--call-graph",
                                                         "graph,1,caller", "--percent-limit", "1"])

(output / "README.md").write_text(
    "Diagnostic evidence only; no acceptance or comparative claim.\n"
    f"Production source is byte-identical to {BASE}.\n"
    "Only benchmark phase markers are added outside timed read and scan loops.\n"
    "Two whole-process recordings are filtered by matching CLOCK_MONOTONIC windows.\n"
    "Each invocation uses baseline count, 4KiB values, durability, cache budget,\n"
    "validation and reopen semantics. All seven workload outputs are retained.\n"
    "Reports use the exact sampled binary retained in this artifact.\n"
    "CPU self percentages exclude kernel/I/O waiting; scan includes freeScan.\n")
