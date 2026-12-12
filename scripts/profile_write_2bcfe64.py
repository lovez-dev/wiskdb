"""Write-stage diagnostics only; never use these timings for performance acceptance."""
import argparse
from decimal import Decimal
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import threading
import time

from benchmark import WORKLOADS, expected_rows

BASE = "2bcfe64db67582583b132ec81d1b8078533e5f46"
OUT = Path("tmp/profile-write-2bcfe64-evidence")
DIAGNOSTIC = Path("benchmarks/profile_write_2bcfe64.zig")
BINARY = Path("zig-out/bin/wiskdb-bench").resolve()
CONFIGS = (("sync", 4096, 128), ("sync", 4096, 4096), ("async", 65536, 4096))
MARKER = re.compile(r"WRITE_PROFILE (\w+) (start|end) (\d+)\.\+?(\d+) (\d+)\.\+?(\d+)")
SYSCALLS = (
    "pwrite64", "pwritev", "pwritev2", "fsync", "fdatasync", "ftruncate", "fallocate",
    "open", "openat", "openat2", "close", "dup", "dup2", "dup3", "fcntl",
)
COMMANDS = []


def save(name, value):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(value, indent=2) + "\n")


def digest(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def invalidate(reason):
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "invalid.jsonl").open("a") as output:
        output.write(json.dumps({"unix_ns": time.time_ns(), "reason": reason}) + "\n")


def guard_once():
    """Fail closed; retain every API page, including failures, without logging credentials."""
    repository = os.environ["GITHUB_REPOSITORY"]
    own_run = int(os.environ["GITHUB_RUN_ID"])
    snapshot = {"unix_ns": time.time_ns(), "own_run": own_run, "queries": []}
    foreign = []
    try:
        for status in ("in_progress", "queued", "pending", "waiting", "requested"):
            page = 1
            while True:
                endpoint = (f"repos/{repository}/actions/runs?status={status}"
                            f"&per_page=100&page={page}")
                result = subprocess.run(
                    ["gh", "api", endpoint], capture_output=True, text=True, timeout=30,
                )
                record = {"endpoint": endpoint, "returncode": result.returncode,
                          "stdout": result.stdout, "stderr": result.stderr}
                snapshot["queries"].append(record)
                if result.returncode:
                    raise RuntimeError(f"Actions API failed: {result.returncode}")
                runs = json.loads(result.stdout)["workflow_runs"]
                foreign.extend(run for run in runs if run["id"] != own_run)
                if len(runs) < 100:
                    break
                page += 1
        if foreign:
            raise RuntimeError("Other active repository runs: " +
                               ",".join(str(run["id"]) for run in foreign))
    except Exception as error:
        invalidate(str(error))
        raise
    finally:
        OUT.mkdir(parents=True, exist_ok=True)
        with (OUT / "actions-api.jsonl").open("a") as output:
            output.write(json.dumps(snapshot) + "\n")
    if (OUT / "invalid.jsonl").exists():
        raise RuntimeError("Isolation invalidated earlier; retain evidence and arrange a new run")

def audit_run_history():
    """Catch short workflows that started and ended between live API snapshots."""
    repository = os.environ["GITHUB_REPOSITORY"]
    own_run = int(os.environ["GITHUB_RUN_ID"])
    own = subprocess.run(
        ["gh", "api", f"repos/{repository}/actions/runs/{own_run}"],
        capture_output=True, text=True, timeout=30,
    )
    save("own-run-api.json", {"stdout": own.stdout, "stderr": own.stderr,
                              "returncode": own.returncode})
    if own.returncode:
        invalidate("Cannot establish retrospective Actions interval")
        return
    created = json.loads(own.stdout)["created_at"]
    pages = []
    foreign = []
    page = 1
    while True:
        endpoint = (f"repos/{repository}/actions/runs?per_page=100&page={page}"
                    f"&created=%3E%3D{created}")
        result = subprocess.run(["gh", "api", endpoint], capture_output=True,
                                text=True, timeout=30)
        pages.append({"endpoint": endpoint, "stdout": result.stdout,
                      "stderr": result.stderr, "returncode": result.returncode})
        save("actions-history-api.json", pages)
        if result.returncode:
            invalidate("Retrospective Actions API failed")
            return
        runs = json.loads(result.stdout)["workflow_runs"]
        foreign.extend(run["id"] for run in runs if run["id"] != own_run)
        if len(runs) < 100:
            break
        page += 1
    if foreign:
        invalidate("Foreign runs created during this diagnostic workflow: " +
                   ",".join(str(run_id) for run_id in foreign))



def monitor_actions():
    try:
        while not (OUT / "stop-monitor").exists():
            try:
                guard_once()
            except Exception:
                # Once invalid, retain API history until explicit workflow cleanup.
                pass
            for _ in range(30):
                if (OUT / "stop-monitor").exists():
                    return
                time.sleep(1)
    finally:
        (OUT / "monitor-stopped").touch()


def run(label, command, timeout=1800, required=True):
    OUT.mkdir(parents=True, exist_ok=True)
    record = {"label": label, "command": command, "start_unix_ns": time.time_ns(),
              "start_monotonic_ns": time.monotonic_ns()}
    try:
        with (OUT / (label + ".stdout")).open("w") as stdout:
            with (OUT / (label + ".stderr")).open("w") as stderr:
                process = subprocess.Popen(command, stdout=stdout, stderr=stderr,
                                           start_new_session=True)
                try:
                    code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    # Kill the owned timeout wrapper; it signals its profiler and benchmark group.
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                    raise
        record["returncode"] = code
    except Exception as error:
        record["error"] = repr(error)
        raise
    finally:
        record["end_unix_ns"] = time.time_ns()
        record["end_monotonic_ns"] = time.monotonic_ns()
        COMMANDS.append(record)
        save("commands.json", COMMANDS)
    if required and code:
        raise RuntimeError(f"{label}: exit {code}")
    return code


def verify_source(label):
    protected = ["src", "build.zig", "build.zig.zon", "benchmarks/wiskdb.zig",
                 "scripts/benchmark.py", ".github/workflows/performance.yml"]
    run(label + "-production-diff", ["git", "diff", BASE, "--", *protected])
    if (OUT / (label + "-production-diff.stdout")).read_bytes():
        raise RuntimeError("Production input differs from exact baseline")
    run(label + "-status", ["git", "status", "--porcelain=v1"])
    if (OUT / (label + "-status.stdout")).read_bytes():
        raise RuntimeError("Worktree is not clean")
    original = Path("benchmarks/wiskdb.zig").read_bytes()
    diagnostic = DIAGNOSTIC.read_bytes()
    stripped, helpers = re.subn(
        rb"// BEGIN WRITE PROFILE MARKERS\n.*?// END WRITE PROFILE MARKERS\n\n",
        b"", diagnostic, flags=re.S,
    )
    stripped, calls = re.subn(
        rb'    writeProfileMarker\("\w+", "(?:start|end)"\);\n', b"", stripped,
    )
    if helpers != 1 or calls != 14 or stripped != original:
        raise RuntimeError("Removing exactly fourteen markers must restore original bytes")
    build = Path("profile.build.zig").read_bytes().replace(
        b"benchmarks/profile_write_2bcfe64.zig", b"benchmarks/wiskdb.zig",
    )
    if build != Path("build.zig").read_bytes():
        raise RuntimeError("Diagnostic build must differ only by benchmark path")
    tracked = subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")
    hashes = {os.fsdecode(path): digest(os.fsdecode(path)) for path in tracked if path}
    if BINARY.exists():
        hashes[str(BINARY)] = digest(BINARY)
    save(label + "-hashes.json", hashes)
    run(label + "-head", ["git", "rev-parse", "HEAD"])
    run(label + "-changes", ["git", "diff", "--name-status", BASE, "HEAD"])
    allowed = {
        ".github/workflows/profile-write-2bcfe64.yml",
        "benchmarks/profile_write_2bcfe64.zig", "profile.build.zig",
        "scripts/profile_write_2bcfe64.py", "scripts/README-profile-write.md",
    }
    changes = (OUT / (label + "-changes.stdout")).read_text().splitlines()
    if any(line.split("\t", 1)[0] != "A" or line.split("\t", 1)[1] not in allowed
           for line in changes):
        raise RuntimeError("Only the five new diagnostic inputs may differ from baseline")


def resources(label, stop):
    """Capture raw 100ms host/child I/O and process identity for independent attribution."""
    with (OUT / (label + "-resources.jsonl")).open("w") as output:
        while not stop.is_set():
            row = {"monotonic_ns": time.monotonic_ns(), "unix_ns": time.time_ns()}
            for name in ("stat", "loadavg", "meminfo", "diskstats"):
                row[name] = Path("/proc", name).read_text()
            row["pressure"] = {}
            for name in ("cpu", "memory", "io"):
                try:
                    row["pressure"][name] = Path("/proc/pressure", name).read_text()
                except OSError as error:
                    row["pressure"][name] = repr(error)
            row["processes"] = []
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                process = {"pid": int(entry.name)}
                try:
                    process["stat"] = (entry / "stat").read_text()
                    process["cmdline"] = (entry / "cmdline").read_bytes().replace(
                        b"\0", b" ").decode(errors="replace")
                    for name in ("io", "status"):
                        try:
                            process[name] = (entry / name).read_text()
                        except OSError as error:
                            process[name] = repr(error)
                    row["processes"].append(process)
                except (FileNotFoundError, PermissionError, ProcessLookupError):
                    continue
            output.write(json.dumps(row) + "\n")
            output.flush()
            stop.wait(0.1)


def marker_windows(stderr):
    matches = MARKER.findall(stderr)
    expected = [(stage, boundary) for stage in WORKLOADS for boundary in ("start", "end")]
    if [(match[0], match[1]) for match in matches] != expected:
        raise RuntimeError("Missing, duplicate or out-of-order stage markers")
    windows = {}
    previous = -1
    for stage, boundary, mono_sec, mono_ns, real_sec, real_ns in matches:
        mono = int(mono_sec) * 10**9 + int(mono_ns)
        real = int(real_sec) * 10**9 + int(real_ns)
        if mono <= previous:
            raise RuntimeError("Nonmonotonic stage marker")
        previous = mono
        windows.setdefault(stage, {})[boundary] = {"monotonic_ns": mono, "unix_ns": real}
    return windows


def verify_output(label, count, size):
    rows = [json.loads(line) for line in (OUT / (label + ".stdout")).read_text().splitlines()]
    expected = expected_rows(count, size)
    if [row["workload"] for row in rows] != list(WORKLOADS):
        raise RuntimeError("Not all seven original workloads completed")
    for row in rows:
        contract = expected[row["workload"]]
        if (row["engine"] != "wiskdb" or row["elapsed_ns"] <= 0 or
                row["operations"] != contract["operations"] or
                row["checksum"] != contract["checksum"]):
            raise RuntimeError("Benchmark content/operations/checksum validation failed")
    windows = marker_windows((OUT / (label + ".stderr")).read_text())
    save(label + "-windows.json", windows)
    return windows


def phase_at(stamp_ns, windows):
    for stage, window in windows.items():
        if window["start"]["unix_ns"] <= stamp_ns <= window["end"]["unix_ns"]:
            return stage
    stages = list(WORKLOADS)
    if stamp_ns < windows[stages[0]]["start"]["unix_ns"]:
        return "setup"
    if stamp_ns > windows[stages[-1]]["end"]["unix_ns"]:
        return "post-writebatch-validation-sync-close-reopen"
    for previous, following in zip(stages, stages[1:]):
        if windows[previous]["end"]["unix_ns"] < stamp_ns < windows[following]["start"]["unix_ns"]:
            if previous == "fillseq":
                return "after-fillseq-sync-close-reopen"
            return "after-" + previous + "-validation-or-preparation"
    return "unclassified-boundary"


def parse_trace_line(line, unfinished):
    """Join -f unfinished/resumed lines by TID; retain failures and unmatched raw lines."""
    match = re.match(r"^(\d+)\s+(\d+\.\d+)\s+(.*)$", line.strip())
    if not match:
        return None
    tid, stamp, body = match.groups()
    if "<unfinished ...>" in body:
        unfinished[tid] = (stamp, body.replace("<unfinished ...>", ""))
        return None
    resumed = re.match(r"<\.\.\. (\w+) resumed>(.*)", body)
    if resumed:
        pending = unfinished.pop(tid, None)
        if pending is None:
            return None
        stamp, prefix = pending
        body = prefix + resumed[2]
    call = re.match(r"(\w+)\((.*)\)\s+=\s+(.*?)\s+<(\d+\.\d+)>$", body)
    if not call:
        return None
    name, arguments, result, elapsed = call.groups()
    return {"tid": int(tid), "unix_ns": int(Decimal(stamp) * 10**9),
            "syscall": name, "arguments": arguments, "result": result,
            "elapsed_ns": int(Decimal(elapsed) * 10**9)}


def trace_summary(label, trace, windows):
    aggregates = {}
    unfinished = {}
    unparsed = 0
    records = 0
    with trace.open() as source:
        with (OUT / (label + "-syscalls.jsonl")).open("w") as parsed:
            for line in source:
                record = parse_trace_line(line, unfinished)
                if record is None:
                    unparsed += 1
                    continue
                records += 1
                phase = phase_at(record["unix_ns"], windows)
                arguments = record["arguments"]
                file_class = ("WAL" if "/WAL/" in arguments else
                              "VLog" if "/VLOG/" in arguments else "other-or-unresolved")
                record["phase"] = phase
                record["file_class"] = file_class
                end_phase = phase_at(record["unix_ns"] + record["elapsed_ns"], windows)
                record["crosses_phase_boundary"] = end_phase != phase
                key = (phase, file_class, record["syscall"])
                stats = aggregates.setdefault(key, {"count": 0, "total_ns": 0,
                                                    "max_ns": 0, "errors": 0,
                                                    "cross_boundary_calls": 0})
                stats["count"] += 1
                stats["total_ns"] += record["elapsed_ns"]
                stats["max_ns"] = max(stats["max_ns"], record["elapsed_ns"])
                stats["errors"] += record["result"].startswith("-1 ")
                stats["cross_boundary_calls"] += record["crosses_phase_boundary"]
                parsed.write(json.dumps(record) + "\n")
    save(label + "-syscall-summary.json", {
        "classification": "By syscall entry realtime and decoded -yy argument paths; "
                          "cross-window calls flagged, elapsed times include tracing overhead. "
                          "Inter-stage and final regions include validation, sync, close and reopen.",
        "parsed_calls": records, "unparsed_lines": unparsed,
        "unfinished_tids": unfinished,
        "cells": [{"phase": key[0], "file_class": key[1], "syscall": key[2], **stats}
                  for key, stats in sorted(aggregates.items())],
    })
    if not records or unfinished:
        raise RuntimeError("Incomplete syscall trace; keep raw evidence")
    with trace.open("rb") as source:
        with gzip.open(str(trace) + ".gz", "wb") as target:
            shutil.copyfileobj(source, target)
    # Only the exact raw trace owned by this pass is removed after a successful gzip copy.
    trace.unlink()


def perf_reports(label, data, windows, perf):
    for stage, window in windows.items():
        start = Decimal(window["start"]["monotonic_ns"]) / 10**9
        end = Decimal(window["end"]["monotonic_ns"]) / 10**9
        interval = f"{start:.9f},{end:.9f}"
        common = ["sudo", "-n", perf, "report", "-f", "--stdio", "--inline",
                  "--time", interval, "-i", str(data)]
        for suffix, extra in (
            ("self", ["--show-nr-samples", "--no-children", "--call-graph", "none"]),
            ("lines", ["--show-nr-samples", "--no-children", "--call-graph", "none",
                       "--sort", "symbol,srcline"]),
            ("callgraph", ["--children", "--call-graph", "graph,1,caller"]),
        ):
            run(label + "-" + stage + "-" + suffix,
                common + extra + ["--percent-limit", "0.5"], required=False)
        run(label + "-" + stage + "-stacks", [
            "sudo", "-n", perf, "script", "-f", "--ns", "--time", interval,
            "-i", str(data),
        ], required=False)


def profile():
    guard_once()
    verify_source("before")
    for label, command in (("cpu", ["lscpu"]), ("uname", ["uname", "-a"]),
                           ("zig", ["zig", "version"]), ("zig-env", ["zig", "env"]),
                           ("strace-version", ["strace", "--version"])):
        run(label, command, required=False)
    allowed = sorted(os.sched_getaffinity(0))
    if 0 not in allowed:
        raise RuntimeError("CPU0 unavailable; do not silently change affinity")
    perf_candidates = sorted(Path("/usr/lib/linux-tools").glob("*/perf"))
    perf = str(perf_candidates[-1]) if perf_candidates else shutil.which("perf")
    if not perf:
        save("perf-unavailable.json", {"error": "perf not installed"})
    events = ["task-clock", "context-switches", "cpu-migrations", "page-faults"]
    if perf:
        run("perf-version", [perf, "version"], required=False)
        for event in ("cycles", "instructions"):
            name = "probe-" + event
            code = run(name, ["sudo", "-n", perf, "stat", "-e", event, "--", "true"],
                       required=False)
            if code == 0 and "<not" not in (OUT / (name + ".stderr")).read_text():
                events.append(event)
    save("identity.json", {
        "source_base": BASE, "head": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True).strip(),
        "binary_sha256": digest(BINARY), "cpu": 0, "allowed_affinity": allowed,
        "configs": CONFIGS, "events": events, "run_id": os.environ["GITHUB_RUN_ID"],
        "scope": "Independent CPU and syscall processes; original seven stages and datasets",
        "limits": "Not acceptance. CPU samples exclude blocked waits; perf/strace/100ms "
                  "telemetry alter execution. Syscall durations are summed across threads "
                  "and can exceed wall time; marker windows include Reporter emission. "
                  "Live API snapshots poll every 30s; final history audit also rejects shorter foreign runs.",
    })
    run("binary-build-id", ["readelf", "-n", str(BINARY)], required=False)
    run("disassembly", ["objdump", "-d", "-l", "--demangle", str(BINARY)], required=False)
    failures = []
    for durability, count, size in CONFIGS:
        for kind in ("cpu", "syscalls"):
            guard_once()
            label = f"{durability}-{count}-{size}-{kind}"
            database = (OUT / (label + "-database")).resolve()
            if database.exists():
                raise RuntimeError("Diagnostic database must be exclusively new")
            command = ["taskset", "-c", "0", str(BINARY), str(database),
                       str(count), str(size), durability]
            data = OUT / (label + ".perf.data")
            trace = OUT / (label + ".strace")
            if kind == "cpu":
                if not perf:
                    failures.append(label + ": perf unavailable")
                    continue
                command = ["sudo", "-n", perf, "record", "--clockid", "mono",
                           "-e", "cpu-clock", "-F", "3999", "--call-graph", "dwarf,8192",
                           "-o", str(data), "--", perf, "stat", "-x,", "-e", ",".join(events),
                           "-o", str(OUT / (label + "-stat.csv")), "--",
                           "sudo", "-n", "-u", "#" + str(os.getuid()), *command]
            else:
                if not shutil.which("strace"):
                    save(label + "-unavailable.json", {"error": "strace unavailable"})
                    failures.append(label + ": strace unavailable")
                    continue
                command = ["strace", "-f", "-ttt", "-T", "-yy", "-s", "512",
                           "-e", "trace=" + ",".join(SYSCALLS), "-o", str(trace), *command]
            command = ["timeout", "--signal=TERM", "--kill-after=10s", "1500s", *command]
            stop = threading.Event()
            monitor = threading.Thread(target=resources, args=(label, stop))
            monitor.start()
            try:
                code = run(label, command, timeout=1530, required=False)
            finally:
                stop.set()
                monitor.join()
            if kind == "cpu" and data.exists():
                run(label + "-readable", ["sudo", "-n", "chmod", "a+r", str(data)],
                    required=False)
            guard_once()
            if code:
                failures.append(f"{label}: exit {code}")
                continue
            windows = verify_output(label, count, size)
            if kind == "cpu":
                perf_reports(label, data, windows, perf)
            else:
                trace_summary(label, trace, windows)
    verify_source("after")
    if (OUT / "before-hashes.json").read_bytes() != (OUT / "after-hashes.json").read_bytes():
        raise RuntimeError("Source/binary hashes changed during profiling")
    save("profile-result.json", {"complete": not failures, "failures": failures,
                                  "acceptance": False})
    if failures:
        raise RuntimeError("Some diagnostic passes unavailable or failed; raw evidence retained")


def finish():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "stop-monitor").touch()
    try:
        audit_run_history()
    except Exception as error:
        invalidate("Retrospective history could not be audited: " + repr(error))
    if (OUT / "actions-monitor.pid").exists() and not (OUT / "monitor-stopped").exists():
        invalidate("Actions monitor did not stop cleanly before evidence finalization")
    # Include all raw evidence and logs, but exclude the explicitly named database directories.
    files = {str(path.relative_to(OUT)): {"size": path.stat().st_size,
                                        "sha256": digest(path)}
             for path in OUT.rglob("*") if path.is_file() and
             not any(part.endswith("-database") for part in path.relative_to(OUT).parts) and
             path.name != "artifact-manifest.json"}
    save("artifact-manifest.json", {"head": os.environ.get("GITHUB_SHA"), "files": files})
    if (OUT / "invalid.jsonl").exists():
        raise RuntimeError("Isolation failed; all measurements are invalid")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("guard", "monitor", "verify", "profile", "finish"))
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if args.action == "guard":
        guard_once()
    elif args.action == "monitor":
        monitor_actions()
    elif args.action == "verify":
        verify_source("pre-build")
    elif args.action == "finish":
        finish()
    else:
        profile()


if __name__ == "__main__":
    main()
