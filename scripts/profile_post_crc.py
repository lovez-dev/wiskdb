"""Post-CRC diagnostic profiles; repeated phases are not acceptance measurements."""
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

BASE = "7a8b4932e86a7a84af54759b05473f0e88742645"
OUT = Path("tmp/post-crc-profile")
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


run("production-diff", ["git", "diff", BASE, "--", "src", "build.zig", "build.zig.zon"])
assert not (OUT / "production-diff.stdout").read_text()
run("diagnostic-diff", ["git", "diff", BASE, "--", "benchmarks/wiskdb.zig"])
run("source-head", ["git", "rev-parse", "HEAD"])
for label, command in [("cpu", ["lscpu"]), ("uname", ["uname", "-a"]),
                       ("zig", ["zig", "version"]), ("perf", [PERF, "version"])]:
    run(label, command)
(OUT / "identity.json").write_text(json.dumps({
    "source_base": BASE, "cpu": CPU,
    "binary_sha256": hashlib.sha256(BINARY.read_bytes()).hexdigest(),
    "scope": "Engine unchanged; 64 repetitions of checked readrandom/scan100 loops",
    "sampling": "cpu-clock:u 1999 Hz, CLOCK_MONOTONIC, DWARF 8192 bytes",
    "warning": "Diagnostic repetitions warm caches; never acceptance evidence",
}, indent=2) + "\n")
run("disassembly", ["objdump", "-d", "-l", "--demangle", str(BINARY)])
run("symbols", ["nm", "-n", "-S", "-C", str(BINARY)])

for durability, count, value_size in [("async", 65536, 4096), ("sync", 4096, 4096),
                                       ("sync", 4096, 128)]:
    label = f"{durability}-{count}-{value_size}"
    data = OUT / (label + ".data")
    run(label + "-record", ["sudo", "-n", PERF, "record", "--clockid", "mono",
                           "-e", "cpu-clock:u", "-F", "1999", "--call-graph", "dwarf,8192",
                           "-o", str(data), "--", "timeout", "--kill-after=10s", "840s",
                           "taskset", "-c", str(CPU), str(BINARY),
                           str(Path("tmp/db-" + label).resolve()),
                           str(count), str(value_size), durability])
    run(label + "-access", ["sudo", "-n", "chmod", "a+r", str(data)])
    stderr = (OUT / (label + "-record.stderr")).read_text()
    windows = {}
    for phase, boundary, stamp in re.findall(
            r"PROFILE (readrandom|scan100) (start|end) (\d+\.\+?\d+)", stderr):
        seconds, ns = stamp.replace("+", "").split(".")
        windows.setdefault(phase, {})[boundary] = seconds + "." + ns.zfill(9)
    assert len(windows) == 2 and all(len(w) == 2 for w in windows.values()), stderr
    (OUT / (label + "-windows.json")).write_text(json.dumps(windows, indent=2) + "\n")
    for phase, window in windows.items():
        common = ["sudo", "-n", PERF, "report", "-f", "--stdio", "--inline",
                  "--time", window["start"] + "," + window["end"], "-i", str(data)]
        run(label + "-" + phase + "-self", common + ["--no-children", "--call-graph", "none",
                                                    "--percent-limit", "0.5"])
        run(label + "-" + phase + "-lines", common + ["--no-children", "--call-graph", "none",
                                                     "--sort", "symbol,srcline", "--percent-limit", "0.5"])
        run(label + "-" + phase + "-callgraph", common + ["--children", "--call-graph",
                                                         "graph,1,caller", "--percent-limit", "1"])

(OUT / "README.txt").write_text(
    "Diagnostic only: no Rust comparison or performance acceptance.\n"
    "Production source byte-identical to " + BASE + ".\n"
    "Read/scan loops repeated 64 times with all original sample checks; full verify remains.\n"
    "All phases, original counts, sizes, durability and 64MiB cache budget preserved.\n"
    "Phase reports exclude setup/write/verification by monotonic time filtering.\n"
    "Percentages measure user CPU only; I/O wait and kernel time are absent.\n"
    "Exact sampled binary, SHA256, raw perf.data, symbols and disassembly retained.\n")
