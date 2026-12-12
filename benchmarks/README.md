# KV performance comparison

Build the Zig benchmark and four Rust comparators, then run the same workloads on one host:

```sh
zig build bench -Doptimize=fast
cargo build --release --locked --manifest-path benchmarks/rust/Cargo.toml
python3 scripts/benchmark.py
```

Timed builds use Zig `fast` and Rust `release` with thin LTO. Correctness CI still tests Zig
`debug` and `safe`; benchmark validation tests also run in `safe`.

The `Performance` GitHub workflow runs this comparison on `ubuntu-24.04`. Engine versions are
pinned in [Cargo.toml](rust/Cargo.toml); the dependency lockfile and compiler versions are retained
with the raw measurements. Run the correctness CI separately before accepting engine changes.

## Workloads and semantics

Each fresh database runs seven phases in order: individual sequential inserts, permuted existing
reads, missing reads, bounded scans of 100 rows, permuted updates, deletion of half the original
keys, and insertion of new keys in atomic batches of 256. Keys are 16 bytes. Values are generated
from the key ID and byte offset, with a separate generation for updates. Generation happens before
timing. Point reads and scans return owned copies in every adapter.

The matrix contains 128-byte and 4096-byte values in both modes:

- `async`: 65,536 initial records; commits may return before a storage barrier.
- `sync`: 4,096 initial records; each individual commit completes its storage barrier before
  returning. Each atomic batch requires one commit barrier. This uses wiskdb `sync`, Fjall
  `SyncAll`, redb `Immediate`, sled `flush`, and SurrealKV `Immediate`.

Every adapter persists, closes, and reopens after initial population, outside timings. Reads
therefore exercise persistent data, which may still be in the operating system cache. There is no
claim of cold-device I/O. Full values and deleted keys are verified outside timing, including
another close/reopen after all phases. During reads, the measured code also checks value length
and samples; the Python runner independently checks operation counts and checksums.

The sled adapter retries only transient lock contention during untimed open/reopen: at most
999 waits of 5 ms. This includes sled 0.34.7's exact wrapped OS lock error for the expected
`db` file; unrelated I/O errors fail immediately, and exhausted retries return the original error.

All engines use a 64 MiB configured cache. Cache accounting and ancillary memory differ across
engines; this is not an equal-RSS experiment. Other algorithms and compression use engine defaults.
An async mode describes acknowledgement durability, not the same internal representation: redb
uses copy-on-write pages, while the log-structured engines use their native journals. Every engine
gets one calling thread and the same CPU affinity; native background workers remain enabled.

## Acceptance and evidence

Five fresh-process repetitions run in deterministic shuffled order. The runner compares each
matrix cell with the fastest measured Rust competitor for that cell, rather than choosing one
engine that loses on that workload. Acceptance requires both a faster median and sample separation:
the slowest wiskdb sample must beat the fastest sample from every competitor. There is no automatic
rerun to hide failures. A missing phase, wrong result, process failure, or slower/overlapping cell
fails the workflow. All 28 cells must pass.

Artifacts include every subprocess's stdout/stderr and exit code, raw measurements, medians and
ranges, binary hashes, compiler versions, dependency lock, commit ID, CPU, filesystem, affinity,
and the final table. Shared GitHub runners still vary; compare ratios within a run and inspect
raw evidence before drawing conclusions. Passing these workloads establishes superiority over the
four pinned competitors under this protocol, not a universal ranking of every Rust database on
every possible workload or hardware.

For a quick correctness-only smoke run (never performance acceptance):

```sh
python3 scripts/benchmark.py --engines wiskdb --no-gate --runs 1 \
  --async-count 256 --sync-count 256 --output out/benchmark-smoke
```

Output directories must be fresh. The runner creates and cleans its own isolated database
subdirectories. `--no-gate` is diagnostic only; CI always uses the full strict gate.
