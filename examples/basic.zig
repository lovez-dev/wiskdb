//! Basic key-value operations, atomic batches and explicit database shutdown.

const std = @import("std");

const wiskdb = @import("wiskdb");
const Io = wiskdb.Io;

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const io = Io{ .backend = init.io };

    var db = try wiskdb.openPath(
        alloc,
        io,
        "out/example-basic",
        .{
            .create_if_missing = true,
            .db = .{ .durability = .sync },
        },
    );
    defer db.deinit();

    try db.put("language", "Zig");

    const batch = [_]wiskdb.Op{
        .{ .put = .{ .key = "engine", .value = "wiskdb" } },
        .{ .put = .{ .key = "version", .value = "0.1" } },
    };
    try db.writeBatch(&batch);

    const value = (try db.get("language")) orelse return error.MissingKey;
    defer alloc.free(value);
    var stdout_buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writerStreaming(init.io, &stdout_buffer);
    const stdout = &stdout_writer.interface;
    try stdout.writeAll(value);
    try stdout.writeAll("\n");
    try stdout.flush();

    try db.delete("language");
    if (try db.get("language")) |unexpected| {
        alloc.free(unexpected);
        return error.DeleteFailed;
    }
    try db.close();
}
