# wiskdb

Embedded key-value storage with an LSM-tree index, a separate value log, and write-ahead logging for recovery.

## Install

Requires **Zig 0.17.1**.

```sh
zig fetch --save "git+https://github.com/lovez-dev/wiskdb#main"
```

Add the module to your executable in `build.zig`:

```zig
const dep = b.dependency("wiskdb", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("wiskdb", dep.module("wiskdb"));
```

## Usage

```zig
const std = @import("std");
const wiskdb = @import("wiskdb");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;

    var db = try wiskdb.openPath(
        allocator,
        .{ .backend = init.io },
        "data",
        .{
            .create_if_missing = true,
            .db = .{ .durability = .sync },
        },
    );
    defer db.deinit();

    try db.put("hello", "world");
    if (try db.get("hello")) |value| {
        defer allocator.free(value);
        std.debug.print("{s}\n", .{value});
    }
    try db.delete("hello");
    try db.close();
}
```

`get` returns owned memory; free it with the same allocator. `getInto` uses a caller-owned buffer; its returned slice borrows that buffer and must not be freed separately. Call `close()` to observe persistence errors, and keep the deferred `deinit()` for cleanup on early returns.

`Io.backend` borrows the application’s `std.Io` backend; it must outlive the database and all
concurrent calls. Pass `init.io` from `std.process.Init` as shown above.

Durability modes are `.sync`, `.interval` (the default), and `.async`. The example uses synchronous commits.

Cleanup failures are silent by default. Set `Io.diagnostics` to receive filenames and errors
without replacing the main operation result. The callback is synchronous, may run on
background threads while locks are held, and must not call database operations. Its context
must outlive the database; filenames are borrowed only until the callback returns.

## Examples

```sh
zig build examples
./zig-out/bin/wiskdb-basic
```

The [examples](examples/) cover basic operations, atomic batches, reopening a database, collections, and crash recovery.

## Build

```sh
zig build fmt
zig build test
zig build test -Doptimize=safe
```

Run tests whose names contain a substring with the same build entry point:

```sh
zig build test -Dtest-filter="recovery:"
zig build test -Dtest-filter="memory stats exclude caller results and drain on close"
```

## Performance comparison

See the [benchmark protocol](benchmarks/README.md) for matched comparisons with Fjall, redb,
sled, and SurrealKV. The `Performance` workflow retains raw results and fails if any workload
fails correctness checks or does not beat the fastest measured Rust competitor.

## License

[MIT](LICENSE)
