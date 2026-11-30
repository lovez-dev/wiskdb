//! Atomic write batches and reads of the resulting database state.

const std = @import("std");

const wiskdb = @import("wiskdb");
const Io = wiskdb.Io;

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();

    const alloc = gpa.allocator();
    const io = Io{};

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
    const stdout = std.io.getStdOut();
    try stdout.writeAll(account);
    try stdout.writeAll("\n");
    try db.close();
}
