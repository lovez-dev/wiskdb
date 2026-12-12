//! Captures all scan sources together; retains files until decoding completes.

const std = @import("std");

const Io = @import("io/io.zig").Io;
const Db = @import("db.zig").Db;
const MemTable = @import("memtable/memtable.zig").MemTable;
const ik = @import("util/internal_key.zig");
const tr = @import("sstable/table_reader.zig");
const PointView = @import("read.zig").View;
const Manager = @import("vlog/manager.zig").Manager;
const internal_value = @import("util/internal_value.zig");

pub const View = struct {
    pin: PointView,
    tables: []*MemTable.Holder,

    pub fn capture(db: *Db) !View {
        var guard = db.view_capture_profile.lock(&db.write_mutex, db.io);
        defer guard.unlock();
        if (db.closing or db.closed) {
            return error.DbClosed;
        }
        db.startRuntime();
        // Writes and FIFO removals publish under write_mutex; count and acquire
        // therefore describe the same set, including the mutable table.
        const capacity = db.memtables.immutableCount() + 1;
        const tables = try db.internal_allocator.alloc(*MemTable.Holder, capacity);
        errdefer db.internal_allocator.free(tables);
        const count = db.memtables.acquireSet(tables);
        std.debug.assert(count == capacity);
        db.read_version.acquire();
        _ = db.active_reads.fetchAdd(1, .acq_rel);
        return .{
            .tables = tables,
            .pin = .{
                .snapshot = db.last_seq.load(.acquire),
                .version = db.read_version,
            },
        };
    }

    pub fn deinit(self: *View, db: *Db) void {
        for (self.tables) |table| {
            table.release();
        }
        db.internal_allocator.free(self.tables);
        self.pin.deinit(db);
        self.* = undefined;
    }
};

/// Owned key/value bytes; Db.freeScan releases both fields and the result array.
pub const ScanItem = struct { key: []const u8, value: []const u8 };

/// User-key bounds apply before ordering/limit at one acknowledged snapshot.
/// Bounds are borrowed only during the scan; start >= end produces no rows.
pub const ScanOptions = struct {
    /// Inclusive byte-order lower bound; null starts at the first key.
    start: ?[]const u8 = null,
    /// Exclusive byte-order upper bound; null ends after the last key.
    end: ?[]const u8 = null,
    /// Descending user-key order with the same [start, end) bounds.
    reverse: bool = false,
    /// Maximum visible, non-deleted rows; zero is unlimited. This does not cap
    /// iterator/source buffers or the bytes in an individual key/value.
    limit: usize = 0,
};

const Source = struct {
    mem: ?MemTable.Iterator = null,
    sst: ?tr.TableReader.TableIter = null,
    /// Borrows the current iterator key only until move/reposition/deinit.
    /// Sources remain at stable addresses after positioning SST iterators.
    head: ?ik.View = null,
    value: []const u8 = &.{},
    holder: ?*tr.RcTable = null,

    fn refresh(self: *Source) !void {
        self.head = null;
        self.value = &.{};
        if (self.mem) |*it| {
            if (it.valid()) {
                self.head = try ik.decode(it.key());
                self.value = it.value();
            }
        }
        if (self.sst) |*it| {
            if (it.valid()) {
                self.head = try ik.decode(it.key());
                self.value = it.value();
            }
        }
    }

    fn valid(self: *const Source) bool {
        return self.head != null;
    }

    fn move(self: *Source, reverse: bool) !void {
        // SST advancement can overwrite either key buffer or free a block.
        // Clear borrowed state first, including when advancement returns error.
        self.head = null;
        self.value = &.{};
        if (self.mem) |*it| {
            if (reverse) {
                it.prev();
            } else {
                it.next();
            }
        }
        if (self.sst) |*it| {
            if (reverse) {
                try it.prev();
            } else {
                try it.next();
            }
        }
        try self.refresh();
    }

    fn deinit(self: *Source) void {
        self.head = null;
        self.value = &.{};
        if (self.sst) |*it| {
            it.deinit();
        }
        if (self.holder) |holder| {
            holder.release();
        }
    }
};

// Equivalent to comparing the encoded suffix: complemented sequence sorts
// descending, then kind sorts ascending. User bytes use the same comparator.
fn compareHeads(a: ik.View, b: ik.View) std.math.Order {
    const order = @import("util/byte_order.zig").compare(a.user, b.user);
    if (order != .eq) {
        return order;
    }
    if (a.seq != b.seq) {
        return if (a.seq > b.seq) .lt else .gt;
    }
    return std.math.order(@backingInt(a.kind), @backingInt(b.kind));
}

pub fn scan(db: *Db, start: ?[]const u8, end: ?[]const u8) ![]ScanItem {
    return scanWithOptions(db, .{ .start = start, .end = end });
}

pub fn scanWithOptions(db: *Db, options: ScanOptions) ![]ScanItem {
    var view = try View.capture(db);
    defer view.deinit(db);
    return scanCaptured(&view, db, options);
}

/// Stack storage handles common sizes; unusually large groups retain their
/// heap capacity until the scan ends. Returned slices borrow this stable owner.
fn ScanScratch(comptime stack_capacity: usize) type {
    return struct {
        stack: [stack_capacity]u8 = undefined,
        heap: std.ArrayListUnmanaged(u8) = .empty,

        fn copy(self: *@This(), allocator: std.mem.Allocator, bytes: []const u8) ![]const u8 {
            if (bytes.len <= self.stack.len) {
                @memcpy(self.stack[0..bytes.len], bytes);
                return self.stack[0..bytes.len];
            }
            self.heap.clearRetainingCapacity();
            try self.heap.appendSlice(allocator, bytes);
            return self.heap.items;
        }

        fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            self.heap.deinit(allocator);
        }
    };
}

fn scanCaptured(view: *View, db: *Db, options: ScanOptions) ![]ScanItem {
    if (options.start) |start| {
        if (options.end) |end| {
            if (std.mem.order(u8, start, end) != .lt) {
                return db.allocator.alloc(ScanItem, 0);
            }
        }
    }
    // This stack owner is destroyed before scanCaptured returns to its View
    // owner. GC cannot sweep old targets while the View's active_reads is held.
    var vlog_reads = Manager.ScanReadContext{ .manager = &db.vlog };
    defer vlog_reads.deinit();
    const version = view.pin.version.?.data.vs;
    var capacity: usize = view.tables.len;
    for (version.by_level.values()) |files| {
        capacity += files.items.len;
    }
    const sources = try db.internal_allocator.alloc(Source, capacity);
    defer db.internal_allocator.free(sources);
    var count: usize = 0;
    defer {
        for (sources[0..count]) |*source| {
            source.deinit();
        }
    }

    for (view.tables) |table| {
        var it = table.data.iterator();
        if (options.reverse) {
            if (options.end) |end| {
                it.seekBefore(end, std.math.maxInt(u64), .put);
            } else {
                it.seekToLast();
            }
        } else if (options.start) |start| {
            it.seek(start, std.math.maxInt(u64), .put);
        } else {
            it.seekToFirst();
        }
        if (it.valid()) {
            sources[count] = .{ .mem = it };
            try sources[count].refresh();
            count += 1;
        }
    }

    // The encoded bound is immutable and shared by all synchronous SST seeks.
    var seek_target: std.ArrayListUnmanaged(u8) = .empty;
    defer seek_target.deinit(db.internal_allocator);
    for (version.by_level.values()) |files| {
        for (files.items) |file| {
            if (file.min_seq > view.pin.snapshot) {
                continue;
            }
            if (options.start) |start| {
                if (std.mem.order(u8, file.largest, start) == .lt) {
                    continue;
                }
            }
            if (options.end) |end| {
                if (std.mem.order(u8, file.smallest, end) != .lt) {
                    continue;
                }
            }
            const holder = try db.tables.acquire(db.sst_dir, file.file_id);
            const source = &sources[count];
            source.* = .{
                .sst = if (options.limit != 0)
                    tr.TableReader.TableIter.initCached(&holder.data)
                else
                    tr.TableReader.TableIter.initCacheLookup(&holder.data),
                .holder = holder,
            };
            count += 1;
            const it = &source.sst.?;
            const bound = if (options.reverse) options.end else options.start;
            if (bound) |user| {
                if (seek_target.items.len == 0) {
                    const len = std.math.add(usize, user.len, ik.suffix_len) catch
                        return error.OutOfMemory;
                    try seek_target.resize(db.internal_allocator, len);
                    _ = try ik.encode(user, std.math.maxInt(u64), .put, seek_target.items);
                }
                const target = seek_target.items;
                if (options.reverse) {
                    try it.seekBefore(target);
                } else {
                    try it.seek(target);
                }
            } else if (options.reverse) {
                try it.seekToLast();
            } else {
                try it.seekToFirst();
            }
            try source.refresh();
        }
    }

    var user_scratch: ScanScratch(256) = .{};
    defer user_scratch.deinit(db.internal_allocator);
    var winner_scratch: ScanScratch(1024) = .{};
    defer winner_scratch.deinit(db.internal_allocator);

    var out: std.ArrayListUnmanaged(ScanItem) = .empty;
    errdefer {
        for (out.items) |item| {
            db.allocator.free(item.key);
            db.allocator.free(item.value);
        }
        out.deinit(db.allocator);
    }

    while (true) {
        var selected: ?usize = null;
        for (sources[0..count], 0..) |*source, i| {
            if (!source.valid()) {
                continue;
            }
            const order = if (selected) |previous|
                compareHeads(source.head.?, sources[previous].head.?)
            else
                std.math.Order.lt;
            if (selected == null or order == (if (options.reverse)
                std.math.Order.gt
            else
                std.math.Order.lt))
            {
                selected = i;
            }
        }
        const first = selected orelse break;
        const decoded = sources[first].head.?;
        if (options.start) |start| {
            if (std.mem.order(u8, decoded.user, start) == .lt) {
                break;
            }
        }
        if (options.end) |end| {
            if (std.mem.order(u8, decoded.user, end) != .lt) {
                if (!options.reverse) {
                    break;
                }
                try sources[first].move(true);
                continue;
            }
        }

        // Iterators rebuild keys and release blocks when advancing. Copy the
        // group key and every winning value before moving its source; reuse
        // storage across groups without lending it to caller-owned results.
        const user = try user_scratch.copy(db.internal_allocator, decoded.user);
        var winner: []const u8 = &.{};
        var best_seq: u64 = 0;
        var best_deleted = false;
        var have_best = false;

        for (sources[0..count]) |*source| {
            while (source.valid()) {
                const item = source.head.?;
                if (!std.mem.eql(u8, item.user, user)) {
                    break;
                }
                if (item.seq <= view.pin.snapshot and (!have_best or item.seq >
                    best_seq or (item.seq == best_seq and item.kind == .delete)))
                {
                    best_seq = item.seq;
                    best_deleted = item.kind == .delete;
                    winner = if (best_deleted)
                        &.{}
                    else
                        try winner_scratch.copy(db.internal_allocator, source.value);
                    have_best = true;
                }
                try source.move(options.reverse);
            }
        }

        if (have_best and !best_deleted) {
            const key = try db.allocator.dupe(u8, user);
            errdefer db.allocator.free(key);
            const stored = internal_value.View.decode(winner) catch return error.VLogCorrupted;
            const value = if (stored.header.isInline())
                try db.allocator.dupe(u8, stored.inline_bytes)
            else value: {
                if (stored.header.file_id == 0) {
                    return error.VLogCorrupted;
                }
                break :value try vlog_reads.readValueTo(
                    stored.header.file_id,
                    stored.header.offset,
                    user,
                    stored.header.value_len,
                    .{ .allocator = db.allocator },
                    &db.tables.block_cache,
                    db.options.vlog_cache_max_record_size,
                );
            };
            errdefer db.allocator.free(value);
            try out.append(db.allocator, .{ .key = key, .value = value });
            if (options.limit != 0 and out.items.len >= options.limit) {
                break;
            }
        }
    }

    return out.toOwnedSlice(db.allocator);
}

pub fn freeItems(db: *Db, items: []ScanItem) void {
    for (items) |item| {
        db.allocator.free(item.key);
        db.allocator.free(item.value);
    }
    db.allocator.free(items);
}

test "scan heads: decoded ordering matches encoded versions and tombstones" {
    const users = [_][]const u8{ "", "a", "aa", "b", "\x00", "\xff" };
    const sequences = [_]u64{ 0, 1, 255, 256, std.math.maxInt(u64) };
    for (users) |a_user| {
        for (users) |b_user| {
            for (sequences) |a_seq| {
                for (sequences) |b_seq| {
                    for ([_]ik.Kind{ .put, .delete }) |a_kind| {
                        for ([_]ik.Kind{ .put, .delete }) |b_kind| {
                            var a_bytes: [16]u8 = undefined;
                            var b_bytes: [16]u8 = undefined;
                            const a_len = try ik.encode(a_user, a_seq, a_kind, &a_bytes);
                            const b_len = try ik.encode(b_user, b_seq, b_kind, &b_bytes);
                            try std.testing.expectEqual(
                                ik.compare(a_bytes[0..a_len], b_bytes[0..b_len]),
                                compareHeads(
                                    try ik.decode(a_bytes[0..a_len]),
                                    try ik.decode(b_bytes[0..b_len]),
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
}

test "scan heads: refresh rejects malformed keys and clears empty or exhausted sources" {
    var source: Source = .{};
    try source.refresh();
    try std.testing.expect(!source.valid());

    // The synthetic table iterator exposes arbitrary current bytes without
    // bypassing the Source refresh boundary under test. It owns no block.
    source.sst = .{
        .table = undefined,
        .iter = @import("sstable/block_reader.zig").BlockIter.init(std.testing.allocator),
    };
    source.sst.?.done = false;
    for (0..ik.suffix_len) |len| {
        var bytes: [ik.suffix_len]u8 = @splat(0);
        source.sst.?.iter.key = bytes[0..len];
        try std.testing.expectError(error.InvalidInternalKey, source.refresh());
        try std.testing.expect(!source.valid());
    }
    var bytes: [ik.suffix_len]u8 = @splat(0);
    bytes[ik.suffix_len - 1] = 2;
    source.sst.?.iter.key = &bytes;
    try std.testing.expectError(error.InvalidInternalKey, source.refresh());
    bytes[ik.suffix_len - 1] = @backingInt(ik.Kind.put);
    try source.refresh();
    try std.testing.expect(source.valid());
    source.sst.?.done = true;
    try source.move(false);
    try std.testing.expect(!source.valid());
    try std.testing.expectEqual(@as(usize, 0), source.value.len);
    source.sst.?.iter.deinit();
}

test "scan heads: reused prefix buffers refresh before forward and reverse consumption" {
    const builder = @import("sstable/block_builder.zig");
    const reader = @import("sstable/block_reader.zig");
    var block = try builder.BlockBuilder.init(std.testing.allocator);
    defer block.deinit();
    for (0..12) |i| {
        var user: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&user, "shared-prefix-{d:0>2}", .{i});
        var encoded: [64]u8 = undefined;
        const len = try ik.encode(key, 100 - i, .put, &encoded);
        try block.add(encoded[0..len], key);
    }
    try block.finish();
    var source: Source = .{
        .sst = .{
            .table = undefined,
            .iter = reader.BlockIter.init(std.testing.allocator),
        },
    };
    defer source.sst.?.iter.deinit();
    source.sst.?.iter.resetTo(try reader.BlockReader.init(block.data.items));

    for ([_]bool{ false, true }) |reverse| {
        const positioned = if (reverse)
            try source.sst.?.iter.last()
        else
            try source.sst.?.iter.first();
        try std.testing.expect(positioned);
        source.sst.?.done = false;
        try source.refresh();
        for (0..12) |at| {
            const index = if (reverse) 11 - at else at;
            var expected: [32]u8 = undefined;
            const user = try std.fmt.bufPrint(&expected, "shared-prefix-{d:0>2}", .{index});
            try std.testing.expectEqualStrings(user, source.head.?.user);
            try std.testing.expectEqual(@as(u64, 100 - index), source.head.?.seq);
            try std.testing.expectEqualStrings(user, source.value);
            if (at != 11) {
                try source.move(reverse);
            }
        }
        // Exhaustion is modeled without asking the synthetic TableReader to
        // fetch an absent next block; real SST exhaustion is covered below.
        source.sst.?.done = true;
        try source.refresh();
        try std.testing.expect(!source.valid());
    }
}

test "scan heads: equal-sequence deletion wins across sources at a captured snapshot" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, Io{ .backend = std.testing.io }, tmp.dir, .{
        .durability = .async,
        .automatic_gc = false,
    });
    defer db.deinit();
    try db.put("a", "old-a");
    try db.put("b", "old-b");
    try db.put("c", "old-c");
    try db.flush();
    try db.put("a", "new-a");
    try db.delete("b");
    try db.put("d", "new-d");
    db.worker.waitIdle();
    var view = try View.capture(&db);
    defer view.deinit(&db);

    // Separate pinned MemTables model overlapping SST/memory versions,
    // including same-sequence kind ties that the public writer cannot emit.
    const tombstones = try MemTable.create(std.testing.allocator, 123);
    defer tombstones.release();
    try tombstones.data.delete(view.pin.snapshot, "a");
    try tombstones.data.delete(view.pin.snapshot, "d");
    try tombstones.data.put(view.pin.snapshot + 1, "c", "future");
    const empty = try MemTable.create(std.testing.allocator, 456);
    defer empty.release();
    const original = view.tables;
    const tables = try db.internal_allocator.alloc(*MemTable.Holder, original.len + 2);
    defer db.internal_allocator.free(tables);
    @memcpy(tables[0..original.len], original);
    tables[original.len] = tombstones;
    tables[original.len + 1] = empty;
    view.tables = tables;
    defer view.tables = original;

    for ([_]bool{ false, true }) |reverse| {
        const rows = try scanCaptured(&view, &db, .{ .reverse = reverse });
        defer db.freeScan(rows);
        try std.testing.expectEqual(@as(usize, 1), rows.len);
        try std.testing.expectEqualStrings("c", rows[0].key);
        try std.testing.expectEqualStrings("old-c", rows[0].value);
    }
}

test "scan: sorted bounded results merge SST and memory with VLog values" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, Io{ .backend = std.testing.io }, tmp.dir, .{});
    defer db.deinit();

    try db.put("b", "old");
    try db.put("c", "deleted");
    try db.flush();
    try db.put("b", "new");
    try db.delete("c");
    const big: [600]u8 = @splat('x');
    try db.put("d", &big);
    try db.put("z", "excluded");

    const items = try db.scan("b", "z");
    defer db.freeScan(items);
    try std.testing.expectEqual(@as(usize, 2), items.len);
    try std.testing.expectEqualStrings("b", items[0].key);
    try std.testing.expectEqualStrings("new", items[0].value);
    try std.testing.expectEqualStrings("d", items[1].key);
    try std.testing.expectEqualSlices(u8, &big, items[1].value);
}

test "scan view: captures sources and sequence; closed database is rejected" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, Io{ .backend = std.testing.io }, tmp.dir, .{});
    defer db.deinit();
    try db.put("key", "before");

    {
        var view = try View.capture(&db);
        defer view.deinit(&db);
        const captured = view.pin.snapshot;
        try db.put("key", "after");
        try std.testing.expect(db.last_seq.load(.acquire) > captured);

        const snapshot_rows = try scanCaptured(&view, &db, .{});
        defer db.freeScan(snapshot_rows);
        try std.testing.expectEqual(@as(usize, 1), snapshot_rows.len);
        try std.testing.expectEqualStrings("key", snapshot_rows[0].key);
        try std.testing.expectEqualStrings("before", snapshot_rows[0].value);

        const current_rows = try db.scan(null, null);
        defer db.freeScan(current_rows);
        try std.testing.expectEqual(@as(usize, 1), current_rows.len);
        try std.testing.expectEqualStrings("after", current_rows[0].value);
        try std.testing.expect(view.tables.len > 0);
        try std.testing.expectEqual(@as(u32, 1), db.active_reads.load(.acquire));
        try std.testing.expect(view.pin.version != null);
    }

    try std.testing.expectEqual(@as(u32, 0), db.active_reads.load(.acquire));
    try db.close();
    try std.testing.expectError(error.DbClosed, View.capture(&db));
}

test "scan options: reverse limits, bounds, versions, tombstones and captured snapshot" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, Io{ .backend = std.testing.io }, tmp.dir, .{});
    defer db.deinit();

    try db.put("a", "a");
    try db.put("b", "old");
    try db.put("bb", "prefix");
    try db.put("c", "old-c");
    try db.put("d", "d");
    try db.flush();

    try db.put("b", "new");
    try db.delete("c");
    var view = try View.capture(&db);
    defer view.deinit(&db);

    try db.put("b", "future");
    try db.delete("d");
    try db.put("z", "future-z");
    const items = try scanCaptured(&view, &db, .{
        .start = "b",
        .end = "z",
        .reverse = true,
        .limit = 2,
    });
    defer db.freeScan(items);

    try std.testing.expectEqual(@as(usize, 2), items.len);
    try std.testing.expectEqualStrings("d", items[0].key);
    try std.testing.expectEqualStrings("bb", items[1].key);

    const ascending = try scanCaptured(&view, &db, .{
        .start = "b",
        .end = "d",
        .limit = 1,
    });
    defer db.freeScan(ascending);
    try std.testing.expectEqual(@as(usize, 1), ascending.len);
    try std.testing.expectEqualStrings("b", ascending[0].key);
    try std.testing.expectEqualStrings("new", ascending[0].value);
    for ([_]bool{ false, true }) |reverse| {
        const empty = try db.scanWithOptions(.{
            .start = "z",
            .end = "b",
            .reverse = reverse,
        });
        defer db.freeScan(empty);
        try std.testing.expectEqual(@as(usize, 0), empty.len);
        const equal = try db.scanWithOptions(.{
            .start = "b",
            .end = "b",
            .reverse = reverse,
        });
        defer db.freeScan(equal);
        try std.testing.expectEqual(@as(usize, 0), equal.len);
        const all = try scanCaptured(&view, &db, .{ .reverse = reverse });
        defer db.freeScan(all);
        try std.testing.expectEqual(@as(usize, 4), all.len);
        try std.testing.expectEqualStrings(if (reverse) "d" else "a", all[0].key);
    }
}

test "scan options: reverse limit visits only final SST blocks" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, Io{ .backend = std.testing.io }, tmp.dir, .{});
    defer db.deinit();

    for (0..3000) |i| {
        var key: [16]u8 = undefined;
        try db.put(try std.fmt.bufPrint(&key, "key{d:0>4}", .{i}), "v");
    }
    try db.flush();

    var view = try View.capture(&db);
    defer view.deinit(&db);
    const file = view.pin.version.?.data.vs.by_level.values()[0].items[0];
    const holder = try db.tables.acquire(db.sst_dir, file.file_id);
    defer holder.release();

    const before = holder.data.bytes_read.load(.monotonic);
    const items = try scanCaptured(&view, &db, .{ .reverse = true, .limit = 1 });
    defer db.freeScan(items);
    try std.testing.expectEqualStrings("key2999", items[0].key);
    const read = holder.data.bytes_read.load(.monotonic) - before;
    try std.testing.expect(read < file.file_size / 2);
}

test "scan options: limited pages and unlimited scans reuse cached blocks" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .durability = .async, .automatic_gc = false },
    );
    defer db.deinit();

    for (0..200) |i| {
        var key: [16]u8 = undefined;
        try db.put(try std.fmt.bufPrint(&key, "key{d:0>4}", .{i}), "value");
    }
    try db.flush();

    for ([_]bool{ false, true }) |reverse| {
        const first = try db.scanWithOptions(.{ .reverse = reverse, .limit = 10 });
        defer db.freeScan(first);
        const before = db.readStats();
        const second = try db.scanWithOptions(.{ .reverse = reverse, .limit = 10 });
        defer db.freeScan(second);
        const after = db.readStats();
        try std.testing.expectEqual(@as(usize, 10), first.len);
        try std.testing.expectEqual(first.len, second.len);
        for (first, second) |a, b| {
            try std.testing.expectEqualStrings(a.key, b.key);
            try std.testing.expectEqualStrings(a.value, b.value);
        }
        try std.testing.expectEqual(before.data_block_reads, after.data_block_reads);
        try std.testing.expect(after.data_cache_hits > before.data_cache_hits);
    }

    // Warm every block with point reads, then exercise the public unlimited
    // scan path. Cache misses/admission are covered by the TableIter tests.
    for (0..200) |i| {
        var key: [16]u8 = undefined;
        const value = (try db.get(try std.fmt.bufPrint(&key, "key{d:0>4}", .{i}))).?;
        defer db.allocator.free(value);
        try std.testing.expectEqualStrings("value", value);
    }
    const before = db.readStats();
    const all = try db.scan(null, null);
    defer db.freeScan(all);
    const after = db.readStats();
    try std.testing.expectEqual(@as(usize, 200), all.len);
    try std.testing.expectEqual(before.data_block_reads, after.data_block_reads);
    try std.testing.expect(after.data_cache_hits > before.data_cache_hits);
}

test "scan bounds: long boundaries and changing group sizes preserve snapshots through allocation failures" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{
            .durability = .async,
            .automatic_gc = false,
            .value_threshold = 2048,
        },
    );
    defer db.deinit();

    const a: [256]u8 = @splat('a');
    const b: [1024]u8 = @splat('b');
    const c: [300]u8 = @splat('c');
    const end: [1024]u8 = @splat('z');
    const large: [1500]u8 = @splat('v');
    const medium: [1003]u8 = @splat('m');
    try db.put(&a, &medium);
    try db.put(&b, &large);
    try db.put(&c, "deleted");
    try db.put("d", "unchanged");
    try db.flush();

    try db.put(&b, "captured");
    try db.delete(&c);
    try db.put("e", &large);
    var view = try View.capture(&db);
    defer view.deinit(&db);

    try db.put(&b, "future");
    try db.delete("e");

    const probe = struct {
        fn run(
            scan_allocator: std.mem.Allocator,
            target_db: *Db,
            captured: *View,
            start: []const u8,
            finish: []const u8,
            second: []const u8,
            reverse: bool,
            fail_results: bool,
        ) !void {
            const saved_internal = target_db.internal_allocator;
            const saved_results = target_db.allocator;
            if (fail_results) {
                target_db.allocator = scan_allocator;
            } else {
                target_db.internal_allocator = scan_allocator;
            }
            defer {
                target_db.internal_allocator = saved_internal;
                target_db.allocator = saved_results;
            }
            const rows = try scanCaptured(captured, target_db, .{
                .start = start,
                .end = finish,
                .reverse = reverse,
            });
            defer target_db.freeScan(rows);
            try std.testing.expectEqual(@as(usize, 4), rows.len);
            const expected_keys = [_][]const u8{ start, second, "d", "e" };
            for (rows, 0..) |row, i| {
                const index = if (reverse) rows.len - 1 - i else i;
                try std.testing.expectEqualStrings(expected_keys[index], row.key);
                switch (index) {
                    0 => {
                        try std.testing.expectEqual(@as(usize, 1003), row.value.len);
                        for (row.value) |byte| {
                            try std.testing.expectEqual(@as(u8, 'm'), byte);
                        }
                    },
                    1 => try std.testing.expectEqualStrings("captured", row.value),
                    2 => try std.testing.expectEqualStrings("unchanged", row.value),
                    3 => {
                        try std.testing.expectEqual(@as(usize, 1500), row.value.len);
                        for (row.value) |byte| {
                            try std.testing.expectEqual(@as(u8, 'v'), byte);
                        }
                    },
                    else => unreachable,
                }
            }
        }
    };
    for ([_]bool{ false, true }) |reverse| {
        for ([_]bool{ false, true }) |fail_results| {
            try std.testing.checkAllAllocationFailures(
                allocator,
                probe.run,
                .{ &db, &view, &a, &end, &b, reverse, fail_results },
            );
        }
        try std.testing.expectEqual(@as(u32, 1), db.active_reads.load(.acquire));
    }
}

test "scan scratch: temporary allocations stay constant across short and oversized rows" {
    for ([_]bool{ false, true }) |oversized| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var db = try Db.open(
            std.testing.allocator,
            Io{ .backend = std.testing.io },
            tmp.dir,
            .{
                .durability = .async,
                .automatic_gc = false,
                .value_threshold = 2048,
            },
        );
        defer db.deinit();

        var key: [300]u8 = @splat('k');
        const key_len: usize = if (oversized) key.len else 16;
        const value: [1500]u8 = @splat('v');
        const value_len: usize = if (oversized) value.len else 128;
        for (0..64) |i| {
            _ = try std.fmt.bufPrint(key[key_len - 4 .. key_len], "{d:0>4}", .{i});
            try db.put(key[0..key_len], value[0..value_len]);
        }

        var view = try View.capture(&db);
        defer view.deinit(&db);
        const saved = db.internal_allocator;
        defer db.internal_allocator = saved;
        for ([_]bool{ false, true }) |reverse| {
            var allocation_counts: [2]usize = undefined;
            for ([_]usize{ 1, 64 }, 0..) |limit, pass| {
                var tracking = std.testing.FailingAllocator.init(saved, .{});
                db.internal_allocator = tracking.allocator();
                const rows = try scanCaptured(&view, &db, .{
                    .reverse = reverse,
                    .limit = limit,
                });
                defer db.freeScan(rows);
                db.internal_allocator = saved;

                try std.testing.expectEqual(limit, rows.len);
                for (rows, 0..) |row, i| {
                    const index = if (reverse) 63 - i else i;
                    _ = try std.fmt.bufPrint(key[key_len - 4 .. key_len], "{d:0>4}", .{index});
                    try std.testing.expectEqualStrings(key[0..key_len], row.key);
                    try std.testing.expectEqualStrings(value[0..value_len], row.value);
                }
                allocation_counts[pass] = tracking.allocations;
                try std.testing.expectEqual(tracking.allocated_bytes, tracking.freed_bytes);
            }
            // Results retain their own allocator; only scan-temporary storage
            // is counted. Once each size is encountered, further rows reuse it.
            try std.testing.expectEqual(allocation_counts[0], allocation_counts[1]);
            try std.testing.expect(allocation_counts[1] <= 3);
        }
    }
}

test "scan leases: same-file reuse releases pins on limit, read error and result OOM" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var faults: @import("io/io.zig").TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var db = try Db.open(a, io, tmp.dir, .{
        .durability = .async,
        .automatic_gc = false,
        .value_threshold = 0,
        .block_cache_size = 0,
    });
    defer db.deinit();
    try db.put("a", "first");
    try db.put("b", "other");
    try db.put("c", "third");
    const file_id = db.vlog.writer.file_id;

    for ([_]usize{ 1, 0 }) |limit| {
        const before = db.vlog.reader_acquisitions.load(.monotonic);
        const rows = try db.scanWithOptions(.{ .limit = limit });
        defer db.freeScan(rows);
        try std.testing.expectEqual(@as(usize, if (limit == 0) 3 else 1), rows.len);
        try std.testing.expectEqualStrings("first", rows[0].value);
        try std.testing.expectEqual(before + 1, db.vlog.reader_acquisitions.load(.monotonic));
        db.vlog.evictReader(file_id);
        try std.testing.expect(!db.vlog.hasReader(file_id));
        try std.testing.expectEqual(@as(usize, 0), db.active_reads.load(.acquire));
    }

    // One row has been returned internally when the next record read fails.
    faults.read.arm(null, 1);
    try std.testing.expectError(error.InputOutput, db.scan(null, null));
    faults.read.disarm();
    db.vlog.evictReader(file_id);
    try std.testing.expect(!db.vlog.hasReader(file_id));
    try std.testing.expectEqual(@as(usize, 0), db.active_reads.load(.acquire));

    // Exercise allocation failures both before and after obtaining the lease,
    // including value allocation and growth of the owned result array.
    for (0..9) |fail_index| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        db.allocator = failing.allocator();
        defer db.allocator = a;
        if (db.scan(null, null)) |rows| {
            try std.testing.expectEqual(@as(usize, 3), rows.len);
            db.freeScan(rows);
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
        }
        db.allocator = a;
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        db.vlog.evictReader(file_id);
        try std.testing.expect(!db.vlog.hasReader(file_id));
        try std.testing.expectEqual(@as(usize, 0), db.active_reads.load(.acquire));
    }
}

test "scan leases: alternating VLog files reacquire and release in both directions" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var db = try Db.open(std.testing.allocator, io, tmp.dir, .{
        .durability = .async,
        .automatic_gc = false,
        .value_threshold = 0,
        .vlog_file_size = @import("vlog/manager.zig").min_file_size,
        .block_cache_size = 0,
    });
    defer db.deinit();
    const value = try std.testing.allocator.alloc(u8, 300 * 1024);
    defer std.testing.allocator.free(value);
    var ids: [2]u64 = undefined;
    for ([_][]const u8{ "a", "c", "e", "b", "d", "f" }, 0..) |key, i| {
        @memset(value, key[0]);
        try db.put(key, value);
        ids[i / 3] = db.vlog.writer.file_id;
    }
    try std.testing.expect(ids[0] != ids[1]);
    for ([_]bool{ false, true }) |reverse| {
        const before = db.vlog.reader_acquisitions.load(.monotonic);
        const rows = try db.scanWithOptions(.{ .reverse = reverse });
        defer db.freeScan(rows);
        try std.testing.expectEqual(@as(usize, 6), rows.len);
        for (rows, 0..) |row, i| {
            const expected: u8 = @intCast('a' + if (reverse) 5 - i else i);
            try std.testing.expectEqual(expected, row.key[0]);
            try std.testing.expectEqual(value.len, row.value.len);
            for (row.value) |byte| {
                try std.testing.expectEqual(expected, byte);
            }
        }
        try std.testing.expectEqual(before + 6, db.vlog.reader_acquisitions.load(.monotonic));
        for (ids) |id| {
            db.vlog.evictReader(id);
            try std.testing.expect(!db.vlog.hasReader(id));
        }
        try std.testing.expectEqual(@as(usize, 0), db.active_reads.load(.acquire));
    }
}

test "scan leases: captured old targets survive GC before their first reader acquisition" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var db = try Db.open(a, io, tmp.dir, .{
        .durability = .async,
        .automatic_gc = false,
        .l0_compaction_trigger = 100,
    });
    defer db.deinit();
    const old: [600]u8 = @splat('a');
    const newer: [600]u8 = @splat('b');
    try db.put("key", &old);
    try db.flush();
    const old_id = db.vlog.writer.file_id;

    {
        var view = try View.capture(&db);
        defer view.deinit(&db);
        try db.put("key", &newer);
        try db.flush();
        db.options.l0_compaction_trigger = 2;
        try db.collectGarbage();
        try std.testing.expect(!db.vlog.hasReader(old_id));
        try std.testing.expectEqual(@as(usize, 1), db.active_reads.load(.acquire));

        const rows = try scanCaptured(&view, &db, .{});
        defer db.freeScan(rows);
        try std.testing.expectEqual(@as(usize, 1), rows.len);
        try std.testing.expectEqualSlices(u8, &old, rows[0].value);
        db.vlog.evictReader(old_id);
        try std.testing.expect(!db.vlog.hasReader(old_id));
        try std.testing.expectEqual(@as(usize, 1), db.active_reads.load(.acquire));
    }
    try db.collectGarbage();
    var name: [32]u8 = undefined;
    try std.testing.expectError(error.FileNotFound, db.vlog_dir.openFile(
        io.backend,
        try std.fmt.bufPrint(&name, "{d:0>6}.vlog", .{old_id}),
        .{},
    ));
    const current = (try db.get("key")).?;
    defer a.free(current);
    try std.testing.expectEqualSlices(u8, &newer, current);
}
