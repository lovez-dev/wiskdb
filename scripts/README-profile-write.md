# Write-stage diagnostic profiles

Every perf analysis command retains stdout/stderr. Its stderr allowlist is empty;
unknown output, nonzero exits, malformed reports, lost events and zero-sample stages
mark collection incomplete. Per-stage counts retain a conservative whole-pass lost
count. Raw perf data and stacks remain authoritative.

Every CPU pass also validates the whole-process `perf stat -x,` CSV: each configured
counter must occur exactly once with a finite nonnegative numeric count, a positive
runtime and a running percentage in (0, 100]. Missing or empty files, malformed rows,
unknown or duplicate events, `<not counted>`, `<not supported>` and invalid metric
columns make collection incomplete. The four software counters are required.
`cycles` and `instructions` are optional only during the separate capability probes:
a failed or malformed probe omits that event, records the reason in
`optional-hardware-events.json` and the identity record, and retains raw probe output.
Once admitted, a hardware event is required in every CPU pass; later loss is a failure.

CPU capture stderr is checked separately from perf analysis stderr. Exactly sixteen
complete, unique, ordered `WRITE_PROFILE` lines must pass strict timestamp and stage
validation. The original seven workload windows keep their unamplified bounds; a separate
`readmissing_probe` performs 16,777,216 lookups using prebuilt keys outside the workload
range after final
verification. The readmissing stacks use that probe, while sample counts also retain the
original short window's count. Only the precise `perf record` wakeup and captured-data
summaries for that pass's raw data path are allowed beside those markers (at most once
each). Other nonblank capture output makes collection incomplete. Commands use the C
locale for stable CSV units and diagnostics. Raw CSV and complete original stderr files
remain unchanged; parsed counter summaries are additional evidence only.

Privileged commands and syscall-tracing passes run below a dedicated root Linux child
subreaper. It signals only its own children through PID handles, adopts regrouped
orphans, and records closure only after waitpid proves no descendants remain. Missing
closure receipts or unreaped owners prevent
artifacts-ready and upload. Forced runner termination or SIGKILL can therefore leave
partial evidence unavailable; the workflow never claims those files are closed.

After cleanup, only the six exact perf data/stat paths configured for the three CPU
passes and the two optional hardware-probe CSV paths are normalized for reading.
Hash/read/permission failures are explicit manifest
entries and make the result incomplete. Readable partial evidence is copied into a
separate upload tree; inaccessible originals stay on the runner and are not silently
counted as retained raw data. Disk exhaustion or inability to write the final result
and manifest prevents readiness. No recursive permission changes are performed.

Required host fields are stat, loadavg, meminfo, diskstats and all three pressure files.
A live benchmark must be observed by exact executable path plus PID/start identity,
with stat, command line, io and status. Required read failures and coverage gaps make
the pass incomplete. PID disappearance/reuse/zombie and Linux PF_EXITING races are recorded explicitly;
external-process permission/transience errors remain optional structured evidence.
Short-lived external activity between snapshots cannot be excluded.
WAL/VLog directories are classified separately from files, including directory fsync.

This branch-scoped workflow profiles the production source at
`2bcfe64db67582583b132ec81d1b8078533e5f46`. It does not provide performance acceptance
or change the Rust comparison protocol. Pushes affecting the five diagnostic inputs
start it only on `perf/profile-write-2bcfe64`. Keep prepared commits local until all
other workflows finish; the authorized push is the initial execution entry point.

Before dispatch, wait until every other workflow in this repository has finished.
A runtime guard rejects other active or queued runs, retains complete paginated API
responses, and monitors throughout setup, builds and measurement. A final history
query also rejects short foreign runs missed between snapshots. Any overlap or API
failure writes `invalid.jsonl`; retain the artifact and arrange a separate run rather
than selecting individual samples. Avoid dispatching unrelated work until upload ends.

Initial scheduling uses a push of the prepared local diagnostic commit, after the
measurement owner confirms there is no other active run. `workflow_dispatch` remains
available once GitHub knows this workflow on the default branch; it cannot bootstrap
a workflow that exists only on this non-default branch. Do not rely on manual dispatch
for the initial execution.

The workflow first checks formatting, runs the original two Safe benchmark validation
tests, and builds Fast. The diagnostic benchmark adds sixteen marker lines, a timestamp
helper, and a supplemental missing-read helper/pass after final verification. Removing the
helper block, sixteen marker calls, and one probe call restores the original benchmark
byte for byte. Replacing its path in `profile.build.zig` restores `build.zig` exactly.
Production source, original benchmark, build configuration, harness, dependencies and
formal performance workflow must remain identical to the baseline. Both source and
binary hashes are captured before and after collection.

Three configurations execute strictly sequentially: sync/4096 operations/128B,
sync/4096/4096B, and async/65536/4096B. Every configuration gets a distinct CPU-profile
process and a distinct syscall-trace process, each retaining all original seven stages,
full content verification, and final close/reopen verification. After final verification,
each process performs a separately marked 16,777,216 absent-key lookup probe. It is outside
all original workload timers and leaves the seven reported benchmark rows unchanged. Each
process uses a fresh exclusively created database on the runner workspace filesystem and
CPU0; an unavailable CPU0 is an explicit failure. No warm repetitions or reduced datasets
replace the original seven stages. Process commands, exits and wall/monotonic boundaries
are retained.

CPU passes collect user and kernel `cpu-clock` samples with DWARF stacks, recorded CPU
attributes, and CLOCK_MONOTONIC windows for every stage. The original one-pass readmissing
window is retained separately; its phase report uses samples from the appended repeated
hot-miss probe because the original 4096-operation window is shorter than the sample period.
Whole-process perf counters include faults, context switches and migrations; hardware
counters are included only when available, with unsuccessful probes retained. CPU samples
exclude blocked waits. Phase reports include raw stacks, self attribution, source-line
attribution and inclusive callgraphs. Missing tools or restricted events remain explicit
failure evidence, never zero samples presented as a successful measurement.

Independent `strace -f -ttt -T -yy` passes collect positional writes, file syncs,
truncation/allocation and file descriptor open/close/dup/fcntl lifecycles. Realtime
markers correlate syscall entries to all seven stages and the supplemental missing-read probe.
Setup, post-fill close/reopen, interstage validation/preparation, and final validation/sync/
close/reopen remain separate regions. Summaries report count, cumulative duration, maximum
duration, errors and cross-boundary calls for each phase/file class/syscall. WAL and VLog
paths are classified from decoded `-yy` arguments; unknown paths remain explicit. Raw
unfinished/resumed lines are joined by TID. Raw compressed traces remain authoritative,
including unparsed lines. Aggregated syscall time can exceed wall time across threads and
includes substantial tracing overhead; it cannot be compared directly to untraced formal
benchmark times. The original seven timers and reported rows are unchanged; the supplemental
probe and final verification occur outside them.

Telemetry targets 100ms intervals and records actual timestamps; collection overhead
can lengthen them. Required host data includes memory Dirty/Writeback counters, disk
stats and CPU/memory/I/O pressure. All visible process identities are retained with
structured optional errors for external per-process details. Live target benchmark
I/O and affinity status are required. Preserve observed external processes and CPU
steal; snapshots cannot rule out short-lived activity between observations. Sampling
overhead, finite sample sizes, tracing slowdown and the VM environment limit causal
conclusions about storage hardware or blocked I/O.

Artifacts retain the exact executable, diagnostic inputs, build/self-test logs, full API
records, raw perf/strace data, stdout/stderr, identities and SHA256 manifest. Database
directories are excluded from upload. Oversized raw traces are gzip-compressed only
after parsing and retained under their exact original pass names. The workflow does
not delete unrelated files or processes.
