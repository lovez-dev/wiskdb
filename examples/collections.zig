//! Hash and sorted-set operations with caller-owned query results.

const std = @import("std");

const wiskdb = @import("wiskdb");
const Io = wiskdb.Io;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = Io{ .backend = init.io };

    var db = try wiskdb.openPath(
        allocator,
        io,
        "out/example-collections",
        .{
            .create_if_missing = true,
            .db = .{ .durability = .sync },
        },
    );
    defer db.deinit();

    var collections = wiskdb.Collections.init(&db, "example");
    try collections.hashSet("users", "alice", "Alice");
    try collections.hashSet("users", "bob", "Bob");
    const hash = try collections.hashScan("users");
    defer collections.freeHash(hash);

    try collections.zsetAdd("scores", "alice", 100);
    try collections.zsetAdd("scores", "bob", 90);
    try collections.zsetAdd("scores", "carol", 100);
    const ranked = try collections.zsetRange("scores", null, null);
    defer collections.freeZ(ranked);
    const top = try collections.zsetQuery(
        "scores",
        null,
        null,
        null,
        true,
        2,
    );
    defer collections.freeZ(top);

    var stdout_buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writerStreaming(init.io, &stdout_buffer);
    const stdout = &stdout_writer.interface;
    for (ranked) |item| {
        try stdout.print("{s}={d}\n", .{ item.member, item.score });
    }
    try stdout.writeAll("top:\n");
    for (top) |item| {
        try stdout.print("{s}={d}\n", .{ item.member, item.score });
    }
    try stdout.flush();
    const report = try collections.verifyZset("scores");
    if (report.missing + report.stale + report.malformed != 0) {
        _ = try collections.rebuildZset("scores");
    }
    // Rebuild refuses malformed member scores with error.InvalidScore.
    try db.close();
}
