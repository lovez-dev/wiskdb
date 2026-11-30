//! Close and reopen a database while preserving its stored values.

const std = @import("std");

const wiskdb = @import("wiskdb");
const Io = wiskdb.Io;

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const io = Io{ .backend = init.io };

    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(init.io, "out/example-reopen");
    const dir = try cwd.openDir(init.io, "out/example-reopen", .{ .iterate = true });
    defer dir.close(init.io);

    {
        var db = try wiskdb.Db.open(alloc, io, dir, .{});
        defer db.deinit();
        const value: [600]u8 = @splat('v');
        try db.put("large-value", &value);
        try db.put("durable", "reopen me");
        try db.close();
    }
    var db = try wiskdb.Db.open(alloc, io, dir, .{});
    defer db.deinit();
    const value = (try db.get("large-value")) orelse return error.MissingKey;
    defer alloc.free(value);
    const message = (try db.get("durable")) orelse return error.MissingKey;
    defer alloc.free(message);
    var stdout_buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writerStreaming(init.io, &stdout_buffer);
    const stdout = &stdout_writer.interface;
    try stdout.writeAll(message);
    try stdout.writeAll("\n");
    try stdout.flush();
    if (value.len != 600) {
        return error.InvalidValueLength;
    }
    try db.close();
}
