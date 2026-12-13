"""Write-stage diagnostics only; never use these timings for performance acceptance."""
import argparse
import csv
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
MARKER = re.compile(r"WRITE_PROFILE (\w+) (start|end) (\d+)\.(\d{9}) (\d+)\.(\d{9})")
SYSCALLS = (
    "pwrite64", "pwritev", "pwritev2", "fsync", "fdatasync", "ftruncate", "fallocate",
    "open", "openat", "openat2", "close", "dup", "dup2", "dup3", "fcntl",
)
COMMANDS = []
OWNED = {}
CANCELLED = False
STARTING = False
PROCESS_RECORD = f"owned-processes-{os.getpid()}.json"
PROCESSES = {}
FAILURES = []
SUPERVISOR_SERIAL = 0
HOST_REQUIRED = ("stat", "loadavg", "meminfo", "diskstats")
PRESSURE_REQUIRED = ("cpu", "memory", "io")
PROCESS_REQUIRED = ("stat", "cmdline", "io", "status")
# No perf analysis stderr is currently known to be harmless for this pinned invocation.
ANALYSIS_STDERR_ALLOWLIST = ()
RAW_PRIVILEGED = tuple(
    OUT / f"{durability}-{count}-{size}-cpu{suffix}"
    for durability, count, size in CONFIGS
    for suffix in (".perf.data", "-stat.csv")
) + tuple(OUT / f"probe-{event}-stat.csv" for event in ("cycles", "instructions"))

class DiagnosticCancelled(BaseException):
    pass


def process_start(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except FileNotFoundError:
        return None


def process_is_live(fields):
    # /proc stat starts here at field 3; flags is field 9. PF_EXITING can precede Z
    # while exit_mm has already removed exe/cmdline and made io inaccessible.
    return fields[0] not in ("Z", "X", "x") and not (int(fields[6]) & 0x00000004)


def verify_process_lifecycle():
    for state, flags, expected in (
        ("R", 4194312, True), ("S", 4194312, True), ("t", 4194312, True),
        ("R", 4194316, False), ("S", 4194316, False),
        ("Z", 4194312, False), ("X", 4194312, False), ("x", 4194312, False),
    ):
        fields = [state, "0", "0", "0", "0", "0", str(flags)]
        if process_is_live(fields) != expected:
            raise RuntimeError(f"Incorrect process lifecycle classification: {state}, {flags}")


def supervise(receipt, command):
    """Root subreaper: retain ownership even when sudo changes sessions or process groups."""
    import ctypes

    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "Cannot enable diagnostic child subreaper")
    stopping = False

    def request_stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    receipt = Path(receipt)

    def record(state):
        temporary = receipt.with_suffix(".pending")
        temporary.write_text(json.dumps({"pid": os.getpid(), "start": process_start(os.getpid()),
                                         "state": state}) + "\n")
        temporary.chmod(0o644)
        temporary.replace(receipt)

    record("running")
    child = subprocess.Popen(command)
    result = None
    deadline = None
    while True:
        stopping = stopping or receipt.with_suffix(".stop").exists()
        no_children = False
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                no_children = True
                break
            if pid == 0:
                break
            if pid == child.pid:
                result = os.waitstatus_to_exitcode(status)
                child.returncode = result
                stopping = True
        if no_children:
            record("closed")
            return result if result is not None and result >= 0 else 130
        if stopping:
            if deadline is None:
                deadline = time.monotonic() + 3
            signum = signal.SIGKILL if time.monotonic() >= deadline else signal.SIGTERM
            # Only direct children of this dedicated subreaper are signaled. Orphaned
            # grandchildren are adopted here and handled on the next iteration.
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                descriptor = None
                try:
                    # pidfd pins the identity while checking parentage; PID reuse must
                    # never turn cancellation into a signal to an unrelated process.
                    descriptor = os.pidfd_open(int(entry.name))
                    fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
                    if int(fields[1]) == os.getpid():
                        signal.pidfd_send_signal(descriptor, signum)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                finally:
                    if descriptor is not None:
                        os.close(descriptor)
        time.sleep(0.02)


def supervisor_closed(record):
    receipt = Path(record["supervisor"])
    if not receipt.exists():
        return False
    state = json.loads(receipt.read_text())
    return (state["state"] == "closed" and
            process_start(state["pid"]) != state["start"])


def stop_supervisor(record):
    # A private control file avoids signaling a potentially reused numeric PID.
    Path(record["supervisor"]).with_suffix(".stop").touch()


def signal_group(pid, signum):
    privileged = "sudo" in OWNED.get(pid, {}).get("command", [])
    try:
        os.killpg(pid, signum)
    except ProcessLookupError:
        return
    except PermissionError:
        privileged = True
    # killpg may succeed for a user-owned wrapper while leaving root-owned perf children.
    if privileged and group_alive(pid):
        subprocess.run(["sudo", "-n", "kill", "-s", signal.Signals(signum).name,
                        "--", f"-{pid}"], check=True, timeout=10)


def group_alive(pid):
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            if int(fields[2]) == pid and fields[0] != "Z":
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    return False


def stop_owned(process):
    record = OWNED[process.pid]
    # A privileged supervisor reaps regrouped descendants before its closed receipt.
    if "supervisor" in record:
        deadline = time.monotonic() + 20
        while not supervisor_closed(record) and time.monotonic() < deadline:
            stop_supervisor(record)
            process.poll()
            time.sleep(0.05)
        if not supervisor_closed(record):
            raise RuntimeError("Supervisor did not prove all owned descendants exited")
        process.wait(timeout=10)
        if group_alive(process.pid):
            raise RuntimeError("Supervisor wrapper group still active after descendant closure")
        PROCESSES.pop(process.pid, None)
        OWNED.pop(process.pid, None)
        save(PROCESS_RECORD, list(OWNED.values()))
        return
    signal_group(process.pid, signal.SIGTERM)
    deadline = time.monotonic() + 5
    while group_alive(process.pid) and time.monotonic() < deadline:
        process.poll()
        time.sleep(0.05)
    signal_group(process.pid, signal.SIGKILL)
    process.wait(timeout=10)
    if group_alive(process.pid):
        raise RuntimeError("Owned process group did not exit; raw files remain incomplete")
    PROCESSES.pop(process.pid, None)
    OWNED.pop(process.pid, None)
    save(PROCESS_RECORD, list(OWNED.values()))


def start_owned(command, **kwargs):
    global STARTING, SUPERVISOR_SERIAL
    STARTING = True
    try:
        metadata = {"command": command}
        if "sudo" in command or "strace" in command:
            SUPERVISOR_SERIAL += 1
            receipt = OUT / f"supervisor-{os.getpid()}-{SUPERVISOR_SERIAL}.json"
            metadata["supervisor"] = str(receipt)
            if "sudo" not in command:
                # Syscall tracing still runs as the runner user, not the root supervisor.
                command = ["sudo", "-n", "-u", "#" + str(os.getuid()), *command]
            command = ["sudo", "-n", "python3", "-B", str(Path(__file__).resolve()),
                       "supervise", str(receipt), *command]
        process = subprocess.Popen(command, start_new_session=True, **kwargs)
        PROCESSES[process.pid] = process
        OWNED[process.pid] = {"pid": process.pid, "start": process_start(process.pid), **metadata}
        save(PROCESS_RECORD, list(OWNED.values()))
    finally:
        STARTING = False
    if CANCELLED:
        raise DiagnosticCancelled("Interrupted while registering a child")
    return process


def capture(command, timeout=30, capture_output=True, text=True):
    process = start_owned(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
    finally:
        stop_owned(process)


def capture_output(command, text=False):
    result = capture(command)
    result.check_returncode()
    return result.stdout if text else result.stdout.encode()


def cancel(signum, _frame):
    global CANCELLED
    CANCELLED = True
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if STARTING:
        return
    raise DiagnosticCancelled(f"Interrupted by {signal.Signals(signum).name}")


def save(name, value):
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / name
    temporary = OUT / (name + f".{os.getpid()}.pending")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(target)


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
                result = capture(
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
    own = capture(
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
        result = capture(["gh", "api", endpoint], capture_output=True,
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
                pass
            for _ in range(30):
                if (OUT / "stop-monitor").exists():
                    return
                time.sleep(1)
    finally:
        for process in list(PROCESSES.values()):
            stop_owned(process)
        (OUT / "monitor-stopped").touch()


def run(label, command, timeout=1800, required=True):
    OUT.mkdir(parents=True, exist_ok=True)
    record = {"label": label, "command": command, "start_unix_ns": time.time_ns(),
              "start_monotonic_ns": time.monotonic_ns()}
    try:
        with (OUT / (label + ".stdout")).open("w") as stdout:
            with (OUT / (label + ".stderr")).open("w") as stderr:
                process = start_owned(command, stdout=stdout, stderr=stderr,
                                      env={**os.environ, "LC_ALL": "C"})
                try:
                    code = process.wait(timeout=timeout)
                finally:
                    stop_owned(process)
        record["returncode"] = code
    except BaseException as error:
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
    verify_process_lifecycle()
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
    stripped, preparations = re.subn(
        rb"    const missing_keys = try profileMissingKeys\(allocator, count\);\n"
        rb"    defer allocator.free\(missing_keys\);\n", b"", stripped,
    )
    stripped, probes = re.subn(
        rb"    try profileMissingReads\(&db, allocator, missing_keys, 16_777_216 / count\);\n",
        b"", stripped,
    )
    if helpers != 1 or calls != 16 or preparations != 1 or probes != 1 or stripped != original:
        raise RuntimeError("Removing diagnostic markers and miss probe must restore original bytes")
    build = Path("profile.build.zig").read_bytes().replace(
        b"benchmarks/profile_write_2bcfe64.zig", b"benchmarks/wiskdb.zig",
    )
    if build != Path("build.zig").read_bytes():
        raise RuntimeError("Diagnostic build must differ only by benchmark path")
    tracked = capture_output(["git", "ls-files", "-z"]).split(b"\0")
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


def resources(label, stop, ready):
    """Required host and live benchmark fields fail closed; external details are optional."""
    targets = {}
    with (OUT / (label + "-resources.jsonl")).open("w") as output:
        while True:
            final_sample = stop.is_set()
            row = {"monotonic_ns": time.monotonic_ns(), "unix_ns": time.time_ns(),
                   "errors": [], "target_identities": [], "processes": [], "pressure": {}}

            def read_field(path, destination, name, required):
                try:
                    destination[name] = path.read_text()
                    if required and not destination[name].strip():
                        row["errors"].append({"path": str(path), "error": "Empty required field",
                                              "required": True})
                except OSError as error:
                    row["errors"].append({"path": str(path), "error": repr(error),
                                          "required": required})

            for name in HOST_REQUIRED:
                read_field(Path("/proc", name), row, name, True)
            for name in PRESSURE_REQUIRED:
                read_field(Path("/proc/pressure", name), row["pressure"], name, True)
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                process = {"pid": pid}
                local_errors = []
                for name in PROCESS_REQUIRED:
                    try:
                        raw = (entry / name).read_bytes()
                        process[name] = raw.replace(b"\0", b" ").decode(errors="replace")
                        if name == "cmdline":
                            process["argv"] = [os.fsdecode(arg) for arg in raw.split(b"\0") if arg]
                    except OSError as error:
                        local_errors.append({"path": str(entry / name), "error": repr(error)})
                try:
                    process["exe"] = os.readlink(entry / "exe")
                except OSError as error:
                    local_errors.append({"path": str(entry / "exe"), "error": repr(error)})
                fields = process.get("stat", "").rsplit(")", 1)[-1].split()
                start = fields[19] if len(fields) > 19 else None
                candidate = (process.get("exe") == str(BINARY) or
                             process.get("argv", [None])[0:1] == [str(BINARY)] or pid in targets or
                             process.get("stat", "").split("(", 1)[-1].split(")", 1)[0] == BINARY.name)
                if candidate:
                    try:
                        final_stat = (entry / "stat").read_text().rsplit(")", 1)[1].split()
                        final_start = final_stat[19]
                        process["final_stat"] = final_stat
                        process["exiting"] = not process_is_live(final_stat)
                        # A missing initial stat is a required-field failure, not evidence
                        # that a still-live target disappeared during collection.
                        reused = start is not None and final_start != start
                        if pid in targets and final_start != targets[pid]:
                            reused = True
                        live = not reused and process_is_live(final_stat)
                    except (FileNotFoundError, ProcessLookupError):
                        live = False
                    except OSError as error:
                        live = True
                        local_errors.append({"path": str(entry / "stat"), "error": repr(error)})
                    if live:
                        targets[pid] = start
                        if process.get("exe") != str(BINARY):
                            local_errors.append({"path": str(entry / "exe"),
                                                 "error": "Benchmark executable identity mismatch"})
                        if not start or any(not process.get(name) for name in PROCESS_REQUIRED):
                            local_errors.append({"path": str(entry),
                                                 "error": "Missing required live benchmark field"})
                        row["target_identities"].append({"pid": pid, "start": start,
                                                         "exe": process.get("exe")})
                    process["identity_race"] = not live
                    required = live
                else:
                    required = False
                for error in local_errors:
                    row["errors"].append({**error, "required": required, "pid": pid,
                                          "start": start, "target": candidate,
                                          "identity_race": process.get("identity_race", False)})
                row["processes"].append(process)
            output.write(json.dumps(row) + "\n")
            output.flush()
            ready.set()
            if final_sample:
                return
            stop.wait(0.1)


def marker_windows(stderr):
    matches = MARKER.findall(stderr)
    expected = [(stage, boundary) for stage in WORKLOADS for boundary in ("start", "end")]
    expected.extend(("readmissing_probe", boundary) for boundary in ("start", "end"))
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


def perf_number(value, context):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", value):
        raise RuntimeError(f"{context}: invalid numeric counter {value!r}")
    number = Decimal(value)
    if not number.is_finite() or number < 0:
        raise RuntimeError(f"{context}: nonfinite or negative counter")
    return number


def verify_perf_stat(path, events):
    """Validate whole-pass perf stat -x, output; interval/aggregate layouts are not used."""
    if not path.is_file() or not path.stat().st_size:
        raise RuntimeError(f"{path}: missing or empty perf stat output")
    counters = {}
    with path.open(newline="") as source:
        for row in csv.reader(source, strict=True):
            if not row or (len(row) == 1 and not row[0].strip()):
                continue
            if row[0].startswith("#"):
                if len(row) != 1 or not row[0].startswith("# started on "):
                    raise RuntimeError(f"{path}: unexpected perf stat comment {row!r}")
                continue
            # perf emits five base columns and optionally a metric value/unit pair.
            # Empty unit columns are significant, including on <not counted> rows.
            if len(row) not in (5, 7):
                raise RuntimeError(f"{path}: malformed perf stat CSV {row!r}")
            value, unit, event, runtime, percentage = (field.strip() for field in row[:5])
            if event not in events or event in counters:
                raise RuntimeError(f"{path}: unexpected or duplicate event {event!r}")
            count = perf_number(value, event)
            running_ns = perf_number(runtime, event + " runtime")
            running_percent = perf_number(percentage, event + " running percentage")
            if running_ns <= 0 or not 0 < running_percent <= 100:
                raise RuntimeError(f"{path}: event was not counted: {event}")
            if event == "task-clock":
                if unit != "msec" or count <= 0:
                    raise RuntimeError(f"{path}: invalid task-clock value/unit")
            elif unit or count != count.to_integral_value():
                raise RuntimeError(f"{path}: invalid integer event value/unit for {event}")
            if len(row) == 7:
                metric, metric_unit = (field.strip() for field in row[5:])
                if bool(metric) != bool(metric_unit):
                    raise RuntimeError(f"{path}: incomplete metric columns for {event}")
                if metric:
                    perf_number(metric, event + " metric")
            counters[event] = {"value": value, "unit": unit, "runtime_ns": runtime,
                               "running_percent": percentage}
    if set(counters) != set(events):
        raise RuntimeError(f"{path}: missing events {sorted(set(events) - set(counters))!r}")
    return counters


def verify_cpu_stderr(label):
    """Accept complete marker lines and only the pinned perf record success summaries."""
    markers = []
    summaries = set()
    data_path = re.escape(str(OUT / (label + ".perf.data")))
    patterns = (
        r"\[ perf record: Woken up [0-9]+ times to write data \]",
        r"\[ perf record: Captured and wrote [0-9]+(?:\.[0-9]+)? MB " + data_path +
        r" \([0-9]+ samples\) \]",
    )
    for line in (OUT / (label + ".stderr")).read_text().splitlines():
        if MARKER.fullmatch(line):
            markers.append(line)
            continue
        if not line.strip():
            continue
        summary = next((index for index, pattern in enumerate(patterns)
                        if re.fullmatch(pattern, line)), None)
        if summary is None or summary in summaries:
            raise RuntimeError(f"{label}: unexpected CPU capture stderr: {line!r}")
        summaries.add(summary)
    # Validate marker order and uniqueness independently of diagnostic stderr lines.
    return marker_windows("\n".join(markers))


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
    if label.endswith("-cpu"):
        windows = verify_cpu_stderr(label)
    else:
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
                file_class = trace_file_class(arguments)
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


def perf_reports(label, data, windows, perf, failures):
    def analyze(suffix, args):
        name = label + "-" + suffix
        code = run(name, ["sudo", "-n", perf, *args], required=False)
        stderr = (OUT / (name + ".stderr")).read_text()
        unexpected = [line for line in stderr.splitlines() if line.strip() and not any(
            re.fullmatch(pattern, line) for pattern in ANALYSIS_STDERR_ALLOWLIST)]
        if code or unexpected:
            failures.append(f"{name}: analysis exit {code}; unexpected stderr: {unexpected!r}")
            return code or 1
        return 0

    # Count raw samples independently from human-readable percentages and retain lost records.
    script_name = label + "-all-stacks"
    code = analyze("all-stacks", ["script", "-f", "--ns", "--show-lost-events",
                                 "-F", "comm,pid,tid,cpu,time,event,ip,sym,dso",
                                 "-i", str(data)])
    samples = []
    lost = 0
    parse_errors = []
    if not code:
        for line in (OUT / (script_name + ".stdout")).read_text().splitlines():
            if "PERF_RECORD_LOST" in line:
                match = re.search(r"lost\s+(\d+)|(\d+)\s+lost", line, re.I)
                if not match:
                    parse_errors.append("Unrecognized lost-event record: " + line)
                else:
                    lost += int(match[1] or match[2])
            elif "cpu-clock" in line:
                match = re.search(r"\s(\d+\.\d+):\s+(?:\d+\s+)?cpu-clock:", line)
                if not match:
                    parse_errors.append("Unrecognized sample header: " + line)
                else:
                    samples.append(int(Decimal(match[1]) * 10**9))
    script_errors = (OUT / (script_name + ".stderr")).read_text()
    if re.search(r"\blost\b", script_errors, re.I):
        parse_errors.append("perf script reported sample loss on stderr; inspect raw evidence")
    failures.extend(f"{label}: {error}" for error in parse_errors)
    profile_windows = dict(windows)
    original_missing_window = profile_windows["readmissing"]
    profile_windows["readmissing"] = profile_windows.pop("readmissing_probe")
    counts = {}
    for stage, window in profile_windows.items():
        start_ns = window["start"]["monotonic_ns"]
        end_ns = window["end"]["monotonic_ns"]
        count = sum(start_ns <= stamp <= end_ns for stamp in samples)
        minimum_samples = 50 if stage == "readmissing" else 1
        profile_window = "readmissing_probe" if stage == "readmissing" else stage
        counts[stage] = {"samples": count, "lost_samples_whole_pass": lost,
                         "profile_window": profile_window,
                         "complete": not code and not parse_errors and
                                     count >= minimum_samples and lost == 0}
        if stage == "readmissing":
            original_start = original_missing_window["start"]["monotonic_ns"]
            original_end = original_missing_window["end"]["monotonic_ns"]
            counts[stage]["original_benchmark_window_samples"] = sum(
                original_start <= stamp <= original_end for stamp in samples)
        if count < minimum_samples:
            failures.append(f"{label}-{stage}: fewer than {minimum_samples} CPU samples")
        elif code or parse_errors or lost:
            failures.append(f"{label}-{stage}: missing, lost or unparseable CPU samples")
        interval = f"{Decimal(start_ns) / 10**9:.9f},{Decimal(end_ns) / 10**9:.9f}"
        common = ["report", "-f", "--stdio", "--inline", "--time", interval,
                  "-i", str(data)]
        for suffix, extra in (
            ("self", ["--show-nr-samples", "--no-children", "--call-graph", "none"]),
            ("lines", ["--show-nr-samples", "--no-children", "--call-graph", "none",
                       "--sort", "symbol,srcline"]),
            ("callgraph", ["--children", "--call-graph", "graph,1,caller"]),
        ):
            name = stage + "-" + suffix
            report_code = analyze(name, common + extra + ["--percent-limit", "0"])
            if not report_code:
                report = (OUT / (label + "-" + name + ".stdout")).read_text()
                header_present = any(header in report for header in ("Overhead", "Children"))
                if ("# Samples:" not in report or not header_present or
                        not re.search(r"\d+\.\d+%", report)):
                    failures.append(f"{label}-{name}: malformed or empty perf report")
        stack_code = analyze(stage + "-stacks", ["script", "-f", "--ns", "--time", interval,
                                                "-i", str(data)])
        if (not stack_code and not
                (OUT / (label + "-" + stage + "-stacks.stdout")).read_text().strip()):
            failures.append(f"{label}-{stage}: empty phase stack report")
        counts[stage]["complete"] = counts[stage]["complete"] and not any(
            failure.startswith(f"{label}-{stage}") for failure in failures)
    save(label + "-sample-counts.json", {"stages": counts, "total_samples": len(samples),
                                         "lost_samples": lost, "parse_errors": parse_errors})


def trace_file_class(arguments):
    # A directory fsync names /WAL itself, while file I/O names /WAL/<number>.
    for name, domain in (("WAL", "WAL"), ("VLOG", "VLog")):
        if f"/{name}/" in arguments:
            return domain + "-file"
        if re.search(r"/" + name + r'(?:>|["\s,)]|$)', arguments):
            return domain + "-directory"
    return "other-or-unresolved"


def resource_worker(label, stop, ready, errors):
    try:
        resources(label, stop, ready)
    except BaseException as error:
        errors.append(repr(error))
        ready.set()


def verify_resources(label, errors):
    if errors:
        raise RuntimeError("Resource telemetry failed: " + "; ".join(errors))
    rows = [json.loads(line) for line in
            (OUT / (label + "-resources.jsonl")).read_text().splitlines()]
    command = next(record for record in COMMANDS if record["label"] == label)
    stamps = [row["monotonic_ns"] for row in rows]
    if (len(stamps) < 2 or stamps[0] > command["start_monotonic_ns"] or
            stamps[-1] < command["end_monotonic_ns"] or
            any(b <= a or b - a > 2_000_000_000 for a, b in zip(stamps, stamps[1:]))):
        raise RuntimeError("Resource telemetry does not continuously cover the full pass")
    required_errors = [error for row in rows for error in row.get("errors", [])
                       if error["required"]]
    observed = [identity for row in rows for identity in row.get("target_identities", [])]
    if required_errors:
        raise RuntimeError("Required telemetry fields failed: " + repr(required_errors))
    if not observed:
        raise RuntimeError("No live benchmark PID/start/executable identity was observed")
    if any(identity["exe"] != str(BINARY) or not identity["start"] for identity in observed):
        raise RuntimeError("Invalid target benchmark identity")


def collect_profiles():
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
        raise RuntimeError("perf not installed; raw evidence retained")
    events = ["task-clock", "context-switches", "cpu-migrations", "page-faults"]
    optional_events = {}
    run("perf-version", [perf, "version"], required=False)
    for event in ("cycles", "instructions"):
        name = "probe-" + event
        stat_path = OUT / (name + "-stat.csv")
        code = run(name, ["sudo", "-n", perf, "stat", "-x,", "-e", event,
                          "-o", str(stat_path), "--", "true"], required=False)
        if stat_path.exists():
            readable = run(name + "-readable", ["sudo", "-n", "chmod", "a+r", "--",
                                               str(stat_path)], required=False)
        else:
            readable = 1
        # Probes have no benchmark markers or perf record summaries on stderr.
        try:
            if code:
                raise RuntimeError(f"Probe exit {code}")
            if readable:
                raise RuntimeError("Hardware counter probe CSV is missing or unreadable")
            if (OUT / (name + ".stderr")).read_text().strip():
                raise RuntimeError("Unexpected hardware counter probe stderr")
            counters = verify_perf_stat(stat_path, [event])
        except Exception as error:
            optional_events[event] = {"included": False, "reason": repr(error),
                                      "returncode": code, "stat_file": str(stat_path),
                                      "stderr_file": name + ".stderr"}
        else:
            events.append(event)
            optional_events[event] = {"included": True, "counters": counters,
                                      "stat_file": str(stat_path)}
    save("optional-hardware-events.json", optional_events)
    save("identity.json", {
        "source_base": BASE, "head": capture_output(
            ["git", "rev-parse", "HEAD"], text=True).strip(),
        "binary_sha256": digest(BINARY), "cpu": 0, "allowed_affinity": allowed,
        "configs": CONFIGS, "events": events, "run_id": os.environ["GITHUB_RUN_ID"],
        "optional_hardware_events": optional_events,
        "scope": "Original seven stages plus separately marked missing-read sampling after final verification",
        "missing_read_sample": {"operations": 16_777_216, "window": "readmissing_probe"},
        "limits": "Not acceptance. Original benchmark stage times and output remain unchanged; "
                  "the supplemental sample is repeated hot-key-path work, not the single-pass "
                  "stage timing. CPU samples exclude blocked waits; perf/strace/100ms telemetry "
                  "alter execution. Syscall durations are summed across threads and can exceed "
                  "wall time; marker windows include Reporter emission. Live API snapshots poll "
                  "every 30s; final history audit also rejects shorter foreign runs.",
    })
    run("binary-build-id", ["readelf", "-n", str(BINARY)], required=False)
    run("disassembly", ["objdump", "-d", "-l", "--demangle", str(BINARY)], required=False)
    failures = FAILURES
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
                command = ["sudo", "-n", perf, "record", "--clockid", "mono", "--sample-cpu",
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
            command = ["timeout", "--foreground", "--signal=TERM", "--kill-after=10s",
                       "1500s", *command]
            stop = threading.Event()
            ready = threading.Event()
            telemetry_errors = []
            monitor = threading.Thread(target=resource_worker, daemon=True,
                                       args=(label, stop, ready, telemetry_errors))
            monitor.start()
            try:
                if not ready.wait(timeout=10) or telemetry_errors:
                    raise RuntimeError("Resource telemetry failed to start")
                code = run(label, command, timeout=1530, required=False)
            finally:
                stop.set()
                monitor.join(timeout=15)
                if monitor.is_alive():
                    raise RuntimeError("Resource telemetry failed to stop")
            try:
                verify_resources(label, telemetry_errors)
            except Exception as error:
                failures.append(f"{label}: {error}")
            if kind == "cpu":
                for raw_path in (data, OUT / (label + "-stat.csv")):
                    if raw_path.exists() and run(
                        label + "-readable-" + raw_path.name,
                        ["sudo", "-n", "chmod", "a+r", "--", str(raw_path)], required=False,
                    ):
                        failures.append(label + ": cannot make raw CPU output readable")
            guard_once()
            if code:
                failures.append(f"{label}: exit {code}")
                continue
            try:
                windows = verify_output(label, count, size)
                if kind == "cpu":
                    counters = verify_perf_stat(OUT / (label + "-stat.csv"), events)
                    save(label + "-stat-validation.json", {"events": counters})
                    perf_reports(label, data, windows, perf, failures)
                else:
                    trace_summary(label, trace, windows)
            except Exception as error:
                failures.append(f"{label}: analysis failed: {error!r}")
    verify_source("after")
    if (OUT / "before-hashes.json").read_bytes() != (OUT / "after-hashes.json").read_bytes():
        raise RuntimeError("Source/binary hashes changed during profiling")
    save("profile-result.json", {"complete": not failures, "failures": failures,
                                  "acceptance": False})
    if failures:
        raise RuntimeError("Some diagnostic passes unavailable or failed; raw evidence retained")


def profile():
    save("profile-active.json", {"pid": os.getpid(), "start": process_start(os.getpid()),
                                 "active": True})
    save("profile-result.json", {"complete": False, "failures": ["Collection in progress"],
                                  "acceptance": False})
    try:
        collect_profiles()
    except BaseException as error:
        result = json.loads((OUT / "profile-result.json").read_text())
        result["complete"] = False
        result["failures"] = list(FAILURES) + [repr(error)]
        result["cancelled"] = CANCELLED
        save("profile-result.json", result)
        raise
    finally:
        try:
            for process in list(PROCESSES.values()):
                stop_owned(process)
        except BaseException as error:
            result = json.loads((OUT / "profile-result.json").read_text())
            result["complete"] = False
            result["failures"].append("Cleanup failed: " + repr(error))
            save("profile-result.json", result)
            raise
        save("profile-active.json", {"pid": os.getpid(), "start": process_start(os.getpid()),
                                     "active": False})


def finish():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "artifacts-ready").unlink(missing_ok=True)
    (OUT / "stop-monitor").touch()
    try:
        audit_run_history()
    except Exception as error:
        invalidate("Retrospective history could not be audited: " + repr(error))
    if (OUT / "actions-monitor.pid").exists() and not (OUT / "monitor-stopped").exists():
        invalidate("Actions monitor did not stop cleanly before evidence finalization")
    # A canceled profile must finish cleanup before any manifest hashes live raw files.
    active_path = OUT / "profile-active.json"
    if active_path.exists():
        active = json.loads(active_path.read_text())
        if active["active"] and process_start(active["pid"]) == active["start"]:
            raise RuntimeError("Profiler still active; retain partial raw files without a manifest")
    if (OUT / "actions-monitor.pid").exists() and not (OUT / "monitor-stopped").exists():
        raise RuntimeError("Monitor still active; raw files are not ready to hash")
    for receipt in OUT.glob("supervisor-*.json"):
        if not supervisor_closed({"supervisor": str(receipt)}):
            raise RuntimeError(f"Owned descendant closure not proven before hashing: {receipt}")
    # A stale readiness marker must never survive a failed repeat finalization.
    (OUT / "artifacts-ready").unlink(missing_ok=True)
    for record_path in OUT.glob("owned-processes-*.json"):
        if json.loads(record_path.read_text()):
            raise RuntimeError("Owned processes not reaped; retain partial raw files unhashed")
    result_path = OUT / "profile-result.json"
    if not result_path.exists():
        save("profile-result.json", {"complete": False, "failures": ["Collection never started"],
                                      "acceptance": False})
    if (OUT / "invalid.jsonl").exists():
        result = json.loads(result_path.read_text())
        result["complete"] = False
        result["failures"].append("Isolation or monitor audit failed")
        save("profile-result.json", result)
    if (OUT / "commands.json").exists():
        COMMANDS.extend(json.loads((OUT / "commands.json").read_text()))
    final_errors = []
    # The allowlist is constructed from the configured CPU passes, never a recursive chmod.
    for path in RAW_PRIVILEGED:
        if not path.exists():
            continue
        try:
            if path.is_symlink():
                raise RuntimeError("Raw diagnostic path is a symlink")
            code = run("normalize-" + path.name,
                       ["sudo", "-n", "chmod", "a+r", "--", str(path)], required=False)
            if code:
                raise RuntimeError(f"chmod exit {code}")
        except Exception as error:
            final_errors.append({"path": str(path), "operation": "normalize",
                                 "error": repr(error)})
    # A closed receipt is emitted only after waitpid(-1) proves the subreaper has no children.
    # Never finalize if a crashed/killed supervisor cannot provide that proof.
    for receipt in OUT.glob("supervisor-*.json"):
        if not supervisor_closed({"supervisor": str(receipt)}):
            raise RuntimeError(f"Unclosed owned descendant supervisor: {receipt}")
    for record_path in OUT.glob("owned-processes-*.json"):
        if json.loads(record_path.read_text()):
            raise RuntimeError("Cleanup incomplete after permission normalization")
    files = {}
    readable = []
    for path in OUT.rglob("*"):
        relative = path.relative_to(OUT)
        if (any(part.endswith("-database") for part in relative.parts) or
                path.name in ("artifact-manifest.json", "artifacts-ready")):
            continue
        try:
            if not path.is_file():
                continue
            if path.is_symlink():
                raise RuntimeError("Evidence symlink is not uploadable")
            files[str(relative)] = {"size": path.stat().st_size, "sha256": digest(path)}
            readable.append(path)
        except (OSError, RuntimeError) as error:
            entry = {"path": str(relative), "operation": "read/hash", "error": repr(error)}
            files[str(relative)] = {"error": repr(error)}
            final_errors.append(entry)
    for error in final_errors:
        relative = (str(Path(error["path"]).relative_to(OUT))
                    if error["operation"] == "normalize" else error["path"])
        files.setdefault(relative, {}).setdefault("errors", []).append(error)
    # Upload only a private staging tree containing readable copies. An inaccessible root
    # file remains on the runner and is represented by an explicit error in the manifest.
    staging = OUT.with_name(OUT.name + "-upload")
    staging.mkdir(exist_ok=False)
    for path in readable:
        if path.name == "profile-result.json":
            continue
        relative = path.relative_to(OUT)
        try:
            target = staging / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        except OSError as error:
            final_errors.append({"path": str(relative), "operation": "stage", "error": repr(error)})
            files[str(relative)]["upload_error"] = repr(error)
    if final_errors:
        result = json.loads(result_path.read_text())
        result["complete"] = False
        result["failures"].extend(final_errors)
        save("profile-result.json", result)
    files["profile-result.json"] = {"size": result_path.stat().st_size,
                                     "sha256": digest(result_path)}
    shutil.copyfile(result_path, staging / "profile-result.json")
    manifest = {"head": os.environ.get("GITHUB_SHA"), "files": files,
                "finalization_errors": final_errors,
                "limits": "Unreadable originals stay on runner; their explicit errors are uploaded"}
    save("artifact-manifest.json", manifest)
    shutil.copyfile(OUT / "artifact-manifest.json", staging / "artifact-manifest.json")
    (OUT / "artifacts-ready").touch()
    if final_errors or (OUT / "invalid.jsonl").exists():
        raise RuntimeError("Diagnostic incomplete; readable partial evidence is ready for upload")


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
    import sys

    if len(sys.argv) >= 4 and sys.argv[1] == "supervise":
        # Bypass the collector's signal handlers and finalizers in this root-only helper.
        raise SystemExit(supervise(sys.argv[2], sys.argv[3:]))
    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)
    try:
        main()
    except (DiagnosticCancelled, KeyboardInterrupt) as error:
        save("interrupted.json", {"complete": False, "error": repr(error),
                                  "acceptance": False})
        raise SystemExit(130)
    finally:
        for process in list(PROCESSES.values()):
            stop_owned(process)
