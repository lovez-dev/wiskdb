//! Deterministic, checked workloads shared with benchmarks/rust.
//! Dataset generation and verification are outside operation timing.
const std = @import("std");
const kv = @import("wiskdb");

const Dataset = struct {
    keys: [][16]u8,
    original: []u8,
    updated: []u8,
    count: usize,
    value_size: usize,

    fn init(allocator: std.mem.Allocator, count: usize, value_size: usize) !Dataset {
        const keys = try allocator.alloc([16]u8, count * 2);
        errdefer allocator.free(keys);
        const original = try allocator.alloc(u8, count * 2 * value_size);
        errdefer allocator.free(original);
        const updated = try allocator.alloc(u8, count * value_size);
        errdefer allocator.free(updated);
        for (keys, 0..) |*key, id| {
            key.* = @splat(0);
            std.mem.writeInt(u64, key[0..8], @intCast(id), .big);
            makeValue(id, 0, original[id * value_size ..][0..value_size]);
            if (id < count) {
                makeValue(id, 17, updated[id * value_size ..][0..value_size]);
            }
        }
        return .{
            .keys = keys,
            .original = original,
            .updated = updated,
            .count = count,
            .value_size = value_size,
        };
    }

    fn deinit(self: Dataset, allocator: std.mem.Allocator) void {
        allocator.free(self.keys);
        allocator.free(self.original);
        allocator.free(self.updated);
    }

    fn value(self: Dataset, id: usize, updated: bool) []const u8 {
        const bytes = if (updated) self.updated else self.original;
        return bytes[id * self.value_size ..][0..self.value_size];
    }
};

fn makeValue(id: usize, salt: u64, out: []u8) void {
    for (out, 0..) |*byte, j| {
        const mixed = @as(u64, @intCast(id)) *% 0x9e3779b97f4a7c15 +%
            @as(u64, @intCast(j)) *% 0xbf58476d1ce4e5b9 +% salt;
        byte.* = @truncate(mixed >> @as(u6, @intCast((j % 8) * 8)));
    }
}

fn permute(i: usize, count: usize) usize {
    return (i *% 2654435761) & (count - 1);
}

fn sample(value: []const u8) u64 {
    return @as(u64, value[0]) + value[value.len - 1] + value.len;
}

fn matchesSample(value: []const u8, expected: []const u8) bool {
    return value.len == expected.len and value[0] == expected[0] and
        value[value.len - 1] == expected[expected.len - 1];
}

const Reporter = struct {
    io: std.Io,
    writer: *std.Io.Writer,

    fn now(self: Reporter) std.Io.Timestamp {
        return .now(self.io, .awake);
    }

    fn emit(
        self: Reporter,
        workload: []const u8,
        start: std.Io.Timestamp,
        operations: usize,
        checksum: u64,
    ) !void {
        const elapsed = start.durationTo(self.now()).toNanoseconds();
        if (elapsed <= 0) return error.InvalidClock;
        try self.writer.print(
            "{{\"engine\":\"wiskdb\",\"workload\":\"{s}\",\"operations\":{d}," ++
                "\"elapsed_ns\":{d},\"checksum\":{d}}}\n",
            .{ workload, operations, elapsed, checksum },
        );
        try self.writer.flush();
    }
};

// BEGIN WRITE PROFILE MARKERS
// Bracket measured stages and a supplemental hot-miss pass without changing benchmark timers.
noinline fn writeProfileMarker(stage: []const u8, boundary: []const u8) void {
    var monotonic: std.os.linux.timespec = undefined;
    var realtime: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &monotonic);
    _ = std.os.linux.clock_gettime(.REALTIME, &realtime);
    const monotonic_sec: u64 = @intCast(monotonic.sec);
    const monotonic_nsec: u64 = @intCast(monotonic.nsec);
    const realtime_sec: u64 = @intCast(realtime.sec);
    const realtime_nsec: u64 = @intCast(realtime.nsec);
    std.debug.print("WRITE_PROFILE {s} {s} {d}.{d:0>9} {d}.{d:0>9}\n", .{
        stage, boundary, monotonic_sec, monotonic_nsec, realtime_sec, realtime_nsec,
    });
}

fn profileMissingKeys(
    allocator: std.mem.Allocator,
    count: usize,
) ![][16]u8 {
    const keys = try allocator.alloc([16]u8, count);
    errdefer allocator.free(keys);
    const first_id = try std.math.mul(usize, count, 2);
    for (keys, 0..) |*key, offset| {
        key.* = @splat(0);
        const key_id = try std.math.add(usize, first_id, offset);
        std.mem.writeInt(u64, key[0..8], @intCast(key_id), .big);
    }
    return keys;
}

noinline fn profileMissingReads(
    db: *kv.Db,
    allocator: std.mem.Allocator,
    keys: [][16]u8,
    repetitions: usize,
) !void {
    for (0..repetitions) |_| {
        for (keys) |*key| {
            if (try db.get(key)) |unexpected| {
                allocator.free(unexpected);
                return error.UnexpectedKey;
            }
        }
    }
}
// END WRITE PROFILE MARKERS

fn verify(
    db: *kv.Db,
    allocator: std.mem.Allocator,
    data: Dataset,
    stage: enum { original, updated, final },
) !void {
    const deleted = try allocator.alloc(bool, data.count);
    defer allocator.free(deleted);
    @memset(deleted, false);
    if (stage == .final) {
        for (0..data.count / 2) |i| deleted[permute(i, data.count)] = true;
    }
    const end = if (stage == .final) data.count * 2 else data.count;
    for (0..end) |id| {
        const got = try db.get(&data.keys[id]);
        defer if (got) |value| allocator.free(value);
        if (id < data.count and deleted[id]) {
            if (got != null) return error.DeletedKeyPresent;
        } else {
            const expected = data.value(id, stage != .original and id < data.count);
            if (!std.mem.eql(u8, got orelse return error.MissingKey, expected)) {
                return error.ValueMismatch;
            }
        }
    }
}

fn validateScan(items: []const kv.Db.ScanItem, data: Dataset, first: usize) !void {
    if (items.len != 100) return error.ScanCountMismatch;
    for (items, 0..) |item, offset| {
        const id = first + offset;
        if (!std.mem.eql(u8, item.key, &data.keys[id]) or
            !std.mem.eql(u8, item.value, data.value(id, false)))
        {
            return error.ScanValueMismatch;
        }
    }
}

fn verifyScans(db: *kv.Db, data: Dataset) !void {
    for (0..128) |i| {
        const first = (i *% 2654435761) % (data.count - 100);
        const items = try db.scan(&data.keys[first], &data.keys[first + 100]);
        defer db.freeScan(items);
        try validateScan(items, data, first);
    }
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 5) return error.ExpectedPathCountValueSizeDurability;
    const path = args[1];
    const count = try std.fmt.parseInt(usize, args[2], 10);
    const value_size = try std.fmt.parseInt(usize, args[3], 10);
    if (count < 256 or !std.math.isPowerOfTwo(count) or value_size < 16) {
        return error.InvalidDataset;
    }
    const key_count = try std.math.mul(usize, count, 2);
    _ = try std.math.mul(usize, key_count, @sizeOf([16]u8));
    _ = try std.math.mul(usize, try std.math.mul(usize, count, 3), value_size);
    const durability: kv.Durability = if (std.mem.eql(u8, args[4], "sync"))
        .sync
    else if (std.mem.eql(u8, args[4], "async"))
        .async
    else
        return error.InvalidDurability;
    const io = kv.Io{ .backend = init.io };
    // Exclusive creation refuses reused databases and leaves parent setup to the runner.
    try std.Io.Dir.cwd().createDir(init.io, path, .default_dir);
    const data = try Dataset.init(allocator, count, value_size);
    defer data.deinit(allocator);

    const options = kv.OpenOptions{ .db = .{
        .durability = durability,
        .block_cache_size = 64 * 1024 * 1024,
    } };
    var db = try kv.openPath(allocator, io, path, options);
    var opened = true;
    defer if (opened) db.deinit();
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writerStreaming(init.io, &stdout_buffer);
    const report = Reporter{ .io = init.io, .writer = &stdout_writer.interface };

    writeProfileMarker("fillseq", "start");
    var start = report.now();
    for (0..count) |id| try db.put(&data.keys[id], data.value(id, false));
    try report.emit("fillseq", start, count, 0);
    writeProfileMarker("fillseq", "end");

    try db.sync();
    try db.close();
    db.deinit();
    opened = false;
    db = try kv.openPath(allocator, io, path, options);
    opened = true;

    var checksum: u64 = 0;
    writeProfileMarker("readrandom", "start");
    start = report.now();
    for (0..count) |i| {
        const id = permute(i, count);
        const got = (try db.get(&data.keys[id])) orelse return error.MissingKey;
        defer allocator.free(got);
        if (!matchesSample(got, data.value(id, false))) {
            return error.ValueMismatch;
        }
        checksum +%= sample(got);
    }
    try report.emit("readrandom", start, count, checksum);
    writeProfileMarker("readrandom", "end");
    try verify(&db, allocator, data, .original);

    writeProfileMarker("readmissing", "start");
    start = report.now();
    for (count..count * 2) |id| {
        if (try db.get(&data.keys[id])) |unexpected| {
            allocator.free(unexpected);
            return error.UnexpectedKey;
        }
    }
    try report.emit("readmissing", start, count, 0);
    writeProfileMarker("readmissing", "end");

    checksum = 0;
    writeProfileMarker("scan100", "start");
    start = report.now();
    for (0..128) |i| {
        const first = (i *% 2654435761) % (count - 100);
        const items = try db.scan(&data.keys[first], &data.keys[first + 100]);
        defer db.freeScan(items);
        if (items.len != 100) return error.ScanCountMismatch;
        for (items, 0..) |item, j| {
            if (!std.mem.eql(u8, item.key, &data.keys[first + j]) or
                !matchesSample(item.value, data.value(first + j, false)))
            {
                return error.ScanValueMismatch;
            }
            checksum +%= sample(item.value);
        }
    }
    try report.emit("scan100", start, 128, checksum);
    writeProfileMarker("scan100", "end");
    try verifyScans(&db, data);

    writeProfileMarker("update", "start");
    start = report.now();
    for (0..count) |i| {
        const id = permute(i, count);
        try db.put(&data.keys[id], data.value(id, true));
    }
    try report.emit("update", start, count, 0);
    writeProfileMarker("update", "end");
    try verify(&db, allocator, data, .updated);

    writeProfileMarker("delete", "start");
    start = report.now();
    for (0..count / 2) |i| try db.delete(&data.keys[permute(i, count)]);
    try report.emit("delete", start, count / 2, 0);
    writeProfileMarker("delete", "end");

    // Prebuild descriptors so all engines time only their batch API work.
    const ops = try allocator.alloc(kv.Op, count);
    defer allocator.free(ops);
    for (ops, count..) |*op, id| {
        op.* = .{ .put = .{ .key = &data.keys[id], .value = data.value(id, false) } };
    }
    writeProfileMarker("writebatch", "start");
    start = report.now();
    var batch_at: usize = 0;
    while (batch_at < count) : (batch_at += 256) {
        try db.writeBatch(ops[batch_at..][0..256]);
    }
    try report.emit("writebatch", start, count, 0);
    writeProfileMarker("writebatch", "end");

    try verify(&db, allocator, data, .final);
    try db.sync();
    try db.close();
    db.deinit();
    opened = false;
    db = try kv.openPath(allocator, io, path, options);
    opened = true;
    try verify(&db, allocator, data, .final);
    const missing_keys = try profileMissingKeys(allocator, count);
    defer allocator.free(missing_keys);
    writeProfileMarker("readmissing_probe", "start");
    try profileMissingReads(&db, allocator, missing_keys, 16_777_216 / count);
    writeProfileMarker("readmissing_probe", "end");
    try db.close();
}

test "benchmark validation rejects updates masked by later deletes" {
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{ .iterate = true });
    defer temporary.cleanup();
    var db = try kv.Db.open(allocator, .{ .backend = std.testing.io }, temporary.dir, .{
        .durability = .async,
    });
    defer db.deinit();
    const data = try Dataset.init(allocator, 256, 128);
    defer data.deinit(allocator);
    const skipped = permute(0, data.count);
    for (0..data.count) |id| {
        try db.put(&data.keys[id], data.value(id, id != skipped));
    }
    try std.testing.expectError(error.ValueMismatch, verify(&db, allocator, data, .updated));
    try db.put(&data.keys[skipped], data.value(skipped, true));
    try verify(&db, allocator, data, .updated);
    try db.close();
}

test "benchmark validation rejects scan corruption with unchanged sampled bytes" {
    const allocator = std.testing.allocator;
    const data = try Dataset.init(allocator, 256, 128);
    defer data.deinit(allocator);
    var items: [100]kv.Db.ScanItem = undefined;
    for (&items, 0..) |*item, id| {
        item.* = .{ .key = &data.keys[id], .value = data.value(id, false) };
    }
    try validateScan(&items, data, 0);
    var damaged: [128]u8 = undefined;
    @memcpy(&damaged, data.value(0, false));
    damaged[64] ^= 1;
    items[0].value = &damaged;
    try std.testing.expect(matchesSample(&damaged, data.value(0, false)));
    try std.testing.expectError(error.ScanValueMismatch, validateScan(&items, data, 0));
}
