//! Atomic write batches and reads of the resulting database state.

const std = @import("std");

const wiskdb = @import("wiskdb");
const Io = wiskdb.Io;

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const io = Io{ .backend = init.io };

    var db = try wiskdb.openPath(
        alloc,
        io,
        "out/example-batch",
        .{
            .create_if_missing = true,
            .db = .{ .durability = .sync },
        },
    );
    defer db.deinit();

    const operations = [_]wiskdb.Op{
        .{ .put = .{ .key = "account:1", .value = "active" } },
        .{ .put = .{ .key = "account:2", .value = "pending" } },
        .{ .del = "account:3" },
    };
    try db.writeBatch(&operations);

    const account = (try db.get("account:2")) orelse return error.MissingKey;
    defer alloc.free(account);
    var stdout_buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writerStreaming(init.io, &stdout_buffer);
    const stdout = &stdout_writer.interface;
    try stdout.writeAll(account);
    try stdout.writeAll("\n");
    try stdout.flush();
    try db.close();
}
