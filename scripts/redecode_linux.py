"""Decode retained profiles with exact nanosecond padding; never resample."""
import glob
import hashlib
import json
import pathlib
import re
import subprocess

output = pathlib.Path("tmp/post-cache-profile")
perf = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))[-1]
binary = pathlib.Path("zig-out/bin/wiskdb-bench").resolve()
identity = json.loads((output / "identity.json").read_text())
assert hashlib.sha256(binary.read_bytes()).hexdigest() == identity["binary_sha256"]
commands = []
for label in ["async-65536-4096", "sync-4096-4096"]:
    stderr = (output / (label + "-record.stderr")).read_text()
    markers = {}
    for phase, boundary, seconds, nanoseconds in re.findall(
            r"PROFILE (readrandom|scan100) (start|end) (\d+)\.\+?(\d+)", stderr):
        markers.setdefault(phase, {})[boundary] = seconds + "." + nanoseconds.zfill(9)
    assert len(markers) == 2 and all(len(x) == 2 for x in markers.values())
    assert float(markers["readrandom"]["end"]) < float(markers["scan100"]["start"])
    (output / (label + "-corrected-windows.json")).write_text(json.dumps(markers, indent=2) + "\n")
    for phase, window in markers.items():
        common = ["sudo", "-n", perf, "report", "-f", "--stdio", "--inline",
                  "--time", window["start"] + "," + window["end"], "-i",
                  str(output / (label + ".data"))]
        for suffix, arguments in [
                ("self", ["--no-children", "--call-graph", "none", "--percent-limit", "0.5"]),
                ("lines", ["--no-children", "--call-graph", "none", "--sort", "symbol,srcline",
                           "--percent-limit", "0.5"]),
                ("callgraph", ["--children", "--call-graph", "graph,1,caller", "--percent-limit", "1"])]:
            name = label + "-" + phase + "-corrected-" + suffix
            command = common + arguments
            with (output / (name + ".stdout")).open("w") as stdout:
                with (output / (name + ".stderr")).open("w") as stderr:
                    result = subprocess.run(command, stdout=stdout, stderr=stderr, check=True)
            commands.append({"name": name, "command": command, "returncode": result.returncode})
(output / "corrected-commands.json").write_text(json.dumps(commands, indent=2) + "\n")
