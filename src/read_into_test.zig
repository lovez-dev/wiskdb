//! Caller-buffer read semantics and allocation-failure regression tests.

const std = @import("std");

const Db = @import("db.zig").Db;
const Io = @import("io/io.zig").Io;

fn expectValue(
    db: *Db,
    key: []const u8,
    expected: []const u8,
    buffer: []u8,
) !void {
    const result = (try db.getInto(key, buffer)) orelse return error.MissingValue;
    try std.testing.expectEqualStrings(expected, result);
    try std.testing.expectEqual(@intFromPtr(buffer.ptr), @intFromPtr(result.ptr));
}

test "getInto: inline and external results survive flush reopen overwrite and delete" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var output: [65536]u8 = undefined;
    const value = try allocator.alloc(u8, output.len);
    defer allocator.free(value);
    for (value, 0..) |*byte, i| {
        byte.* = @truncate(i * 17 + 31);
    }
    {
        var db = try Db.open(
            allocator,
            Io{ .backend = std.testing.io },
            tmp.dir,
            .{ .automatic_gc = false },
        );
        defer db.deinit();

        try std.testing.expect((try db.getInto("missing", output[0..0])) == null);
        try db.put("empty", "");
        try expectValue(&db, "empty", "", output[0..0]);
        try db.put("inline", "small result");

        try db.put("large", value);
        try expectValue(&db, "inline", "small result", &output);
        try expectValue(&db, "large", value, &output);
        try db.flush();
        try expectValue(&db, "inline", "small result", &output);
        try expectValue(&db, "large", value, &output);
    }

    var db = try Db.open(
        allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .automatic_gc = false },
    );
    defer db.deinit();

    try expectValue(&db, "large", value, &output);
    try db.put("large", "replacement");
    try expectValue(&db, "large", "replacement", &output);
    try db.delete("large");
    try std.testing.expect((try db.getInto("large", &output)) == null);
    try expectValue(&db, "inline", "small result", &output);
    const held = output[0.."small result".len];

    try db.close();
    try std.testing.expectEqualStrings("small result", held);

    try std.testing.expectError(error.DbClosed, db.getInto("inline", &output));
}

test "getInto: short output does not mutate the caller buffer" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, Io{ .backend = std.testing.io }, tmp.dir, .{});
    defer db.deinit();

    var output: [8]u8 = @splat(0xaa);
    try db.put("inline", "a longer inline value");
    const large: [16384]u8 = @splat(0x7e);
    try db.put("external", &large);

    for ([_][]const u8{ "inline", "external" }) |key| {
        try std.testing.expectError(error.BufferTooSmall, db.getInto(key, &output));
        for (output) |byte| {
            try std.testing.expectEqual(@as(u8, 0xaa), byte);
        }
    }
    try db.flush();
    for ([_][]const u8{ "inline", "external" }) |key| {
        try std.testing.expectError(error.BufferTooSmall, db.getInto(key, &output));
        for (output) |byte| {
            try std.testing.expectEqual(@as(u8, 0xaa), byte);
        }
    }

    @memcpy(output[0..3], "key");
    try std.testing.expectError(error.AliasedBuffer, db.getInto(output[0..3], &output));
}

test "getInto: caller result allocator is not used" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, Io{ .backend = std.testing.io }, tmp.dir, .{});
    defer db.deinit();
    try db.put("inline", "result");
    const large: [16384]u8 = @splat(0x5c);
    try db.put("external", &large);
    try db.flush();
    const original = db.allocator;
    var failing = std.testing.FailingAllocator.init(original, .{ .fail_index = 0 });
    db.allocator = failing.allocator();
    defer db.allocator = original;
    var output: [large.len]u8 = undefined;
    try std.testing.expectError(error.OutOfMemory, db.get("inline"));
    try expectValue(&db, "inline", "result", &output);
    try expectValue(&db, "external", &large, &output);
}

test "getInto: megabyte search keys do not need a query-key allocation" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        a,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .automatic_gc = false },
    );
    defer db.deinit();

    const key = try a.alloc(u8, 1024 * 1024);
    defer a.free(key);
    @memset(key, 0xff);
    key[0] = 0;

    try db.put(key, "old");
    try db.put(key, "newest");
    try db.flush();

    var output: [16]u8 = undefined;
    try expectValue(&db, key, "newest", &output);
    const original = db.internal_allocator;
    var failing = std.testing.FailingAllocator.init(original, .{ .fail_index = 0 });

    db.internal_allocator = failing.allocator();
    {
        defer db.internal_allocator = original;
        try expectValue(&db, key, "newest", &output);
        key[key.len - 1] = 0xfe;
        try std.testing.expect((try db.getInto(key, &output)) == null);
    }
    key[key.len - 1] = 0xff;
    try db.delete(key);
    try db.flush();
    try std.testing.expect((try db.getInto(key, &output)) == null);
}

test "SST short index keys: adjacent long users remain readable" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        a,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .automatic_gc = false },
    );
    defer db.deinit();

    const key_bytes = 65536;
    const storage = try a.alloc(u8, 4 * key_bytes);
    defer a.free(storage);
    @memset(storage, 0x7b);

    for (0..4) |id| {
        const key = storage[id * key_bytes ..][0..key_bytes];
        std.mem.writeInt(u64, key[0..8], id, .big);
        try db.put(key, "value");
    }

    try db.flush();
    const file = db.vs.by_level.get(0).?.items[0].file_id;

    {
        const held = try db.tables.acquire(db.sst_dir, file);
        defer held.release();
        try std.testing.expectEqual(@as(usize, 4), held.data.point_index.len);
        var bytes: usize = 0;
        for (held.data.point_index) |entry| {
            bytes += entry.key.len;
        }
        try std.testing.expect(bytes < 256);
    }

    var output: [16]u8 = undefined;
    for (0..4) |id| {
        try expectValue(&db, storage[id * key_bytes ..][0..key_bytes], "value", &output);
    }
    try db.close();

    var reopened = try Db.open(
        a,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .automatic_gc = false },
    );
    defer reopened.deinit();

    for (0..4) |id| {
        try expectValue(&reopened, storage[id * key_bytes ..][0..key_bytes], "value", &output);
    }
}
