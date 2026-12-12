# Write-stage diagnostic profiles

This manual-only workflow profiles the production source at
`2bcfe64db67582583b132ec81d1b8078533e5f46`. It does not provide performance acceptance
or change the Rust comparison protocol. No diagnostic task starts on branch push.

Before dispatch, wait until every other workflow in this repository has finished.
A runtime guard rejects other active or queued runs, retains complete paginated API
responses, and monitors throughout setup, builds and measurement. A final history
query also rejects short foreign runs missed between snapshots. Any overlap or API
failure writes `invalid.jsonl`; retain the artifact and arrange a separate run rather
than selecting individual samples. Avoid dispatching unrelated work until upload ends.

After scheduling approval, dispatch the prepared ref explicitly:

```sh
gh workflow run profile-write-2bcfe64.yml --ref perf/profile-write-2bcfe64 --repo lovez-dev/wiskdb
```

The workflow first checks formatting, runs the original two Safe benchmark validation
tests, and builds Fast. The diagnostic benchmark adds fourteen start/end markers and
one timestamp helper. Removing exactly those additions restores the original benchmark
byte for byte. Replacing its path in `profile.build.zig` restores `build.zig` exactly.
Production source, original benchmark, build configuration, harness, dependencies and
formal performance workflow must remain identical to the baseline. Both source and
binary hashes are captured before and after collection.

Three configurations execute strictly sequentially: sync/4096 operations/128B,
sync/4096/4096B, and async/65536/4096B. Every configuration gets a distinct CPU-profile
process and a distinct syscall-trace process, each retaining all original seven stages,
full content verification, and final close/reopen verification. Each process uses a
fresh exclusively created database on the runner workspace filesystem and CPU0; an
unavailable CPU0 is an explicit failure. No warm repetitions or reduced datasets are
substituted. Process commands, exits and wall/monotonic boundaries are retained.

CPU passes collect user and kernel `cpu-clock` samples with DWARF stacks and
CLOCK_MONOTONIC windows for every stage. Whole-process perf counters include faults,
context switches and migrations; hardware counters are included only when available,
with unsuccessful probes retained. CPU samples exclude blocked waits. Phase reports
include raw stacks, self attribution, source-line attribution and inclusive callgraphs.
Missing tools or restricted events remain explicit failure evidence, never zero samples
presented as a successful measurement.

Independent `strace -f -ttt -T -yy` passes collect positional writes, file syncs,
truncation/allocation and file descriptor open/close/dup/fcntl lifecycles. Realtime
markers correlate syscall entries to all seven stages, setup, post-fill close/reopen,
interstage verification/preparation, and final validation/sync/close/reopen. Summaries
report count, cumulative duration, maximum duration, errors and cross-boundary calls
for each stage/file class/syscall. WAL and VLog paths are classified from decoded `-yy`
arguments; unknown paths remain explicit. Raw unfinished/resumed lines are joined by
TID. Raw compressed traces remain authoritative, including unparsed lines. Aggregated
syscall time can exceed wall time across threads and includes substantial tracing
overhead; it cannot be compared directly to untraced formal benchmark times. Final
verification and close share a region because production benchmark operations remain
unchanged apart from stage markers.

100ms telemetry retains `/proc/stat`, memory Dirty/Writeback counters, disk stats,
CPU/memory/I/O pressure, all visible process identities, per-process I/O and affinity
status. Preserve observed external processes and CPU steal when interpreting results.
Sampling overhead, finite sample sizes, tracing slowdown and the VM environment limit
causal conclusions about storage hardware or blocked I/O.

Artifacts retain the exact executable, diagnostic inputs, build/self-test logs, full API
records, raw perf/strace data, stdout/stderr, identities and SHA256 manifest. Database
directories are excluded from upload. Oversized raw traces are gzip-compressed only
after parsing and retained under their exact original pass names. The workflow does
not delete unrelated files or processes.
