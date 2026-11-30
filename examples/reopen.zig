//! Close and reopen a database while preserving its stored values.

const std = @import("std");

const wiskdb = @import("wiskdb");
const Io = wiskdb.Io;

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();

    const alloc = gpa.allocator();
    const io = Io{};

    const cwd = std.fs.cwd();
    try cwd.makePath("out/example-reopen");
    var dir = try cwd.openDir("out/example-reopen", .{ .iterate = true });
    defer dir.close();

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
    const stdout = std.io.getStdOut();
    try stdout.writeAll(message);
    try stdout.writeAll("\n");
    if (value.len != 600) {
        return error.InvalidValueLength;
    }
    try db.close();
}
