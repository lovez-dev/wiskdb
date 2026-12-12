//! Serialized writes: VLog append, WAL recording and MemTable publication.

const std = @import("std");

const Io = @import("io/io.zig").Io;
const dbz = @import("db.zig");
const vw = @import("vlog/writer.zig");
const coding = @import("util/coding.zig");
const ivfmt = @import("util/internal_value.zig");
const crc = @import("util/crc.zig");
const file_ids = @import("file_ids.zig");
const replay = @import("replay.zig");
const wf = @import("wal/format.zig");

const Db = dbz.Db;
const Op = dbz.Op;

inline fn beginWriteLocked(db: *Db) !void {
    db.write_mutex.lockUncancelable(db.io);
    errdefer db.write_mutex.unlock(db.io);
    if (db.closing or db.closed) {
        return error.DbClosed;
    }
    db.startRuntime();
    while (db.memtables.immutableCount() >=
        db.options.max_immutable_count and db.background_error == null)
    {
        db.write_cond.waitUncancelable(db.io, &db.write_mutex);
    }
    if (db.background_error) |err| {
        return err;
    }
}

/// Choose one representation for the entire batch before sequence allocation or
/// VLog appends. Full-value WALs are independently recoverable; larger batches
/// retain pointer records and their original VLog-before-WAL barrier.
fn walCoversValues(db: *const Db, ops: []const Op) !bool {
    var full_len: usize = 12;
    var fits = true;
    for (ops) |op| {
        const key = switch (op) {
            .put => |p| p.key,
            .del => |key| key,
        };
        if (key.len > std.math.maxInt(u32)) return error.KeyTooLarge;
        const value_len = switch (op) {
            .put => |p| p.value.len,
            .del => 0,
        };
        if (value_len > std.math.maxInt(u32)) return error.ValueTooLarge;
        const record_len = std.math.add(usize, 28, key.len) catch {
            fits = false;
            continue;
        };
        const len = std.math.add(usize, record_len, value_len) catch {
            fits = false;
            continue;
        };
        full_len = std.math.add(usize, full_len, len) catch {
            fits = false;
            continue;
        };
        fits = fits and full_len <= replay.replay_buf_len;
    }
    return db.options.durability == .sync and fits;
}

inline fn encodeOneLocked(
    db: *Db,
    batch: *std.ArrayListUnmanaged(u8),
    op: Op,
    seq: u64,
    ptr_out: *vw.Pointer,
    checksum_out: *u32,
    grouped: bool,
    registered_vlog: *?u64,
    known_checksum: ?u32,
    wal_covers_values: bool,
) !void {
    if (!grouped) ptr_out.* = .{ .file_id = 0, .offset = 0 };
    var hdr: [28]u8 = @splat(0);
    var key: []const u8 = "";
    var inline_bytes: []const u8 = &.{};
    switch (op) {
        .del => |k| {
            if (k.len > std.math.maxInt(u32)) {
                return error.KeyTooLarge;
            }
            key = k;
            coding.putU32(hdr[0..4], 0b001);
            coding.putU32(hdr[4..8], @intCast(k.len));
        },
        .put => |p| {
            if (p.key.len > std.math.maxInt(u32)) {
                return error.KeyTooLarge;
            }
            if (p.value.len > std.math.maxInt(u32)) {
                return error.ValueTooLarge;
            }
            key = p.key;
            coding.putU32(hdr[4..8], @intCast(p.key.len));
            coding.putU32(hdr[8..12], @intCast(p.value.len));
            const checksum = known_checksum orelse crc.crc32(p.value);
            checksum_out.* = checksum;
            coding.putU32(hdr[24..28], checksum);
            if (wal_covers_values or p.value.len < db.options.value_threshold) {
                // The WAL owns the complete value until SST publication. Keep the
                // same inline representation in memory instead of writing an
                // unused VLog copy and registering a nonexistent reference.
                coding.putU32(hdr[0..4], 0b010);
                inline_bytes = p.value;
            } else {
                if (!grouped) {
                    ptr_out.* = try file_ids.appendVlogLocked(db, seq, 0, p.key, p.value, checksum);
                }
                // Rotation only advances file ids under the write mutex.
                if (registered_vlog.* != ptr_out.*.file_id) {
                    try db.vlog.registerReplayable(db.io, ptr_out.*.file_id, db.wal_id);
                    registered_vlog.* = ptr_out.*.file_id;
                }
                coding.putU64(hdr[12..20], ptr_out.*.file_id);
                coding.putU32(hdr[20..24], @intCast(ptr_out.*.offset));
            }
        },
    }
    try batch.ensureUnusedCapacity(db.internal_allocator, hdr.len + key.len + inline_bytes.len);
    batch.appendSliceAssumeCapacity(&hdr);
    batch.appendSliceAssumeCapacity(key);
    batch.appendSliceAssumeCapacity(inline_bytes);
}

inline fn publishOneLocked(
    db: *Db,
    op: Op,
    seq: u64,
    ptr: vw.Pointer,
    checksum: u32,
    wal_covers_values: bool,
) !void {
    const mt = &db.memtables.current.data;
    switch (op) {
        .del => |k| try mt.delete(seq, k),
        .put => |p| {
            const is_inline = wal_covers_values or p.value.len < db.options.value_threshold;
            var header_buf: [ivfmt.expiry_header_len]u8 = undefined;
            const header = (ivfmt.Header{
                .flags = if (is_inline) ivfmt.inline_value else 0,
                .value_len = @intCast(p.value.len),
                .file_id = if (is_inline) 0 else ptr.file_id,
                .offset = if (is_inline) 0 else ptr.offset,
                .value_crc = checksum,
            }).encode(&header_buf) catch unreachable;
            try mt.putParts(seq, p.key, header, if (is_inline) p.value else &.{});
        },
    }
}

inline fn appendWalLocked(
    db: *Db,
    batch: *const std.ArrayListUnmanaged(u8),
    last: u64,
    wal_covers_values: bool,
) !void {
    const synchronous = db.options.durability == .sync;
    if (synchronous) {
        // Pointer WALs depend on durable VLogs; full-value WALs recover without
        // them. Publication of pointer SSTs has its own unconditional barrier.
        if (!wal_covers_values) try db.vlog.sync(db.io);
        if (batch.items.len <= wf.max_payload_len) {
            return db.wal.appendWithSynced(db.io, batch.items, last);
        }
    }

    if (batch.items.len > wf.max_payload_len) {
        return db.wal.appendBatch(db.io, batch.items, if (synchronous) last else null);
    }
    try db.wal.append(db.io, .full, batch.items);
}

inline fn commitWriteLocked(db: *Db, last: u64) !void {
    if (db.options.durability == .sync) {
        // appendWalLocked emitted a watermark backed by values or durable references.
        // Publish the durable sequence only after MemTable insertion and every
        // persistence barrier succeeds, just as syncThrough does.
        try db.wal.sync(db.io);
        try db.wal.syncDirectoryIfDirty(db.wal_dir, db.io);
        db.durable_seq.store(last, .release);
    }
    db.last_seq.store(last, .release);
    db.write_cond.broadcast(db.io);
    if (db.memtables.current.data.approx_bytes.load(.monotonic) > db.options.write_buffer_size) {
        try db.prepareFlushLocked(last);
        try db.freezeCurrent(last);
    }
}

inline fn writeSingleOpLocked(db: *Db, op: Op, known_checksum: ?u32) !void {
    const wal_covers_values = try walCoversValues(db, &.{op});
    if (db.next_seq.load(.monotonic) > std.math.maxInt(u64) - 1) {
        return error.BatchTooLarge;
    }
    const first = db.next_seq.fetchAdd(1, .monotonic);
    var wal_started = false;
    errdefer if (wal_started) {
        db.background_error = error.WriteFailed;
        db.write_cond.broadcast(db.io);
    };

    // Keep the same per-Db replay-bound retention policy as multi-operation writes.
    const batch = &db.wal_scratch;
    batch.clearRetainingCapacity();
    defer if (batch.capacity > replay.replay_buf_len) {
        batch.deinit(db.internal_allocator);
        batch.* = .empty;
    };
    try batch.appendNTimes(db.internal_allocator, 0, 12);
    std.mem.writeInt(u64, batch.items[0..8], first, .little);
    std.mem.writeInt(u32, batch.items[8..12], 1, .little);

    var ptr: vw.Pointer = undefined;
    var checksum: u32 = 0;
    var registered_vlog: ?u64 = null;
    try encodeOneLocked(
        db,
        batch,
        op,
        first,
        &ptr,
        &checksum,
        false,
        &registered_vlog,
        known_checksum,
        wal_covers_values,
    );
    if (batch.items.len > replay.replay_buf_len) {
        return error.BatchTooLarge;
    }
    wal_started = true;
    try appendWalLocked(db, batch, first, wal_covers_values);
    try publishOneLocked(db, op, first, ptr, checksum, wal_covers_values);
    try commitWriteLocked(db, first);
}

/// Append large values to the VLog, record the batch in the WAL, then publish
/// its MemTable entries. Sync durability waits for persistence before returning;
/// interval and async modes may acknowledge before a later sync.
pub fn writeBatch(db: *Db, ops: []const Op) !void {
    return @import("write_queue.zig").submit(
        db,
        ops,
        db,
        writeUnqueued,
    );
}

fn writeUnqueued(db: *Db, ops: []const Op, prepared_checksums: ?[]const u32) !void {
    try beginWriteLocked(db);
    defer db.write_mutex.unlock(db.io);

    if (ops.len == 0) {
        return;
    }
    if (ops.len > std.math.maxInt(u32)) {
        return error.BatchTooLarge;
    }
    if (ops.len == 1) {
        return writeSingleOpLocked(
            db,
            ops[0],
            if (prepared_checksums) |values| values[0] else null,
        );
    }

    var wal_started = false;
    errdefer if (wal_started) {
        db.background_error = error.WriteFailed;
        db.write_cond.broadcast(db.io);
    };

    const wal_covers_values = try walCoversValues(db, ops);
    if (db.next_seq.load(.monotonic) > std.math.maxInt(u64) - ops.len) {
        return error.BatchTooLarge;
    }
    const first = db.next_seq.fetchAdd(ops.len, .monotonic);
    const my_last = first + ops.len - 1;
    // Collection updates and other small batches need no pointer allocation.
    // Larger batches retain the heap fallback to bound stack usage.

    var pointer_stack: [64]vw.Pointer = undefined;
    const ptrs = if (ops.len <= pointer_stack.len)
        pointer_stack[0..ops.len]
    else
        try db.internal_allocator.alloc(vw.Pointer, ops.len);
    defer {
        if (ops.len > pointer_stack.len) {
            db.internal_allocator.free(ptrs);
        }
    }

    // Reuse each value checksum across WAL encoding and the MemTable mirror.
    var crc_stack: [64]u32 = undefined;
    const checksums = if (ops.len <= crc_stack.len)
        crc_stack[0..ops.len]
    else
        try db.internal_allocator.alloc(u32, ops.len);
    defer {
        if (ops.len > crc_stack.len) {
            db.internal_allocator.free(checksums);
        }
    }

    // Group only external puts that fit without rotating the VLog.
    var records: [256]vw.Writer.Record = undefined;
    var grouped = !wal_covers_values;
    if (grouped) {
        const format = @import("vlog/format.zig");
        var total: u64 = 0;
        for (ops) |op| {
            switch (op) {
                .put => |p| {
                    if (p.value.len < db.options.value_threshold or p.key.len >
                        std.math.maxInt(u32) or p.value.len > std.math.maxInt(u32))
                    {
                        grouped = false;
                        break;
                    }
                    const size = format.entryTotal(@intCast(p.key.len), @intCast(p.value.len));
                    if (size > 65536 or total > std.math.maxInt(u32) - size) {
                        grouped = false;
                        break;
                    }
                    total += size;
                },
                .del => {
                    grouped = false;
                    break;
                },
            }
        }

        // Preflight the entire batch to avoid partial grouping across rotation.
        const writer = &db.vlog.writer;
        grouped = grouped and writer.size <= writer.threshold and
            total <= writer.threshold - writer.size;
        if (grouped) {
            var start: usize = 0;
            while (start < ops.len) {
                var end = start;
                var bytes: usize = 0;
                while (end < ops.len and end - start < records.len) : (end += 1) {
                    const p = ops[end].put;
                    const size = format.entryTotal(@intCast(p.key.len), @intCast(p.value.len));
                    if (size > 65536 - bytes) {
                        break;
                    }
                    records[end - start] = .{
                        .seq = first + end,
                        .key = p.key,
                        .value = p.value,
                    };
                    bytes += size;
                }
                const accepted = try writer.appendGroup(
                    db.io,
                    records[0 .. end - start],
                    ptrs[start..end],
                );
                std.debug.assert(accepted);
                start = end;
            }
        }
    }

    // The write mutex makes scratch reuse safe and avoids per-put allocations.
    // Retain up to the replay bound (2 MiB per Db), including full-value sync batches.
    // Release larger growth/outlier capacity on success or failure.
    const batch = &db.wal_scratch;
    batch.clearRetainingCapacity();
    defer if (batch.capacity > replay.replay_buf_len) {
        batch.deinit(db.internal_allocator);
        batch.* = .empty;
    };

    try batch.appendNTimes(db.internal_allocator, 0, 12); // first_seq + count
    std.mem.writeInt(u64, batch.items[0..8], first, .little);
    std.mem.writeInt(u32, batch.items[8..12], @intCast(ops.len), .little);

    var registered_vlog: ?u64 = null;
    for (ops, 0..) |op, i| {
        try encodeOneLocked(
            db,
            batch,
            op,
            first + i,
            &ptrs[i],
            &checksums[i],
            grouped,
            &registered_vlog,
            if (prepared_checksums) |values| values[i] else null,
            wal_covers_values,
        );
    }

    // Failed VLog appends leave orphaned bytes but no MemTable entries.
    if (batch.items.len > replay.replay_buf_len) {
        return error.BatchTooLarge;
    }

    wal_started = true;
    try appendWalLocked(db, batch, my_last, wal_covers_values);

    for (ops, 0..) |op, i| {
        try publishOneLocked(db, op, first + i, ptrs[i], checksums[i], wal_covers_values);
    }

    try commitWriteLocked(db, my_last);
}

pub fn put(db: *Db, key: []const u8, value: []const u8) !void {
    const ops = [_]Op{.{ .put = .{ .key = key, .value = value } }};
    return writeBatch(db, &ops);
}

pub fn delete(db: *Db, key: []const u8) !void {
    const ops = [_]Op{.{ .del = key }};
    try writeBatch(db, &ops);
}

test "small batches: inline external and mixed writes survive stack and heap boundaries" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    const Mode = enum { inline_values, external_values, mixed };
    for ([_]Mode{ .inline_values, .external_values, .mixed }) |mode| {
        for ([_]usize{ 2, 64, 65 }) |count| {
            var tmp = std.testing.tmpDir(.{ .iterate = true });
            defer tmp.cleanup();

            var keys: [65][2]u8 = undefined;
            var ops: [65]Op = undefined;
            const large: [600]u8 = @splat('v');
            for (ops[0..count], 0..) |*op, i| {
                keys[i] = .{ 0, @intCast(i) };
                op.* = if (mode == .mixed and i % 3 == 0)
                    .{ .del = &keys[i] }
                else
                    .{ .put = .{
                        .key = &keys[i],
                        .value = if (mode == .external_values or (mode == .mixed and i % 3 == 1))
                            &large
                        else
                            "inline",
                    } };
            }

            {
                var db = try Db.open(
                    allocator,
                    io,
                    tmp.dir,
                    .{
                        .durability = .async,
                        .automatic_gc = false,
                    },
                );
                defer db.deinit();
                try writeBatch(&db, ops[0..count]);
                try expectBatch(&db, ops[0..count]);
                try db.flush();
            }

            var reopened = try Db.open(
                allocator,
                io,
                tmp.dir,
                .{
                    .durability = .async,
                    .automatic_gc = false,
                },
            );
            defer reopened.deinit();

            try expectBatch(&reopened, ops[0..count]);
        }
    }
}

fn expectBatch(db: *Db, ops: []const Op) !void {
    for (ops) |op| {
        const key = switch (op) {
            .put => |p| p.key,
            .del => |k| k,
        };
        const value = try db.get(key);
        defer {
            if (value) |bytes| {
                db.allocator.free(bytes);
            }
        }
        switch (op) {
            .put => |p| try std.testing.expectEqualSlices(
                u8,
                p.value,
                value orelse return error.TestUnexpectedResult,
            ),
            .del => try std.testing.expect(value == null),
        }
    }
}

test "small batches: warm inline writes avoid scratch allocation and failed heap fallback stays retryable" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .durability = .async, .automatic_gc = false },
    );
    defer db.deinit();

    var ops: [65]Op = @splat(.{ .put = .{ .key = "same", .value = "warm" } });
    try writeBatch(&db, ops[0..64]);
    db.worker.waitIdle();

    const saved_allocator = db.internal_allocator;
    var failing = std.testing.FailingAllocator.init(saved_allocator, .{ .fail_index = 0 });
    {
        // The MemTable arena already has room; only batch scratch uses this
        // allocator, so this catches a regression to per-batch pointer storage.
        db.internal_allocator = failing.allocator();
        defer db.internal_allocator = saved_allocator;
        try writeBatch(&db, ops[0..64]);
        ops[64] = .{ .put = .{ .key = "not-published", .value = "new" } };
        const before = db.last_seq.load(.acquire);
        try std.testing.expectError(error.OutOfMemory, writeBatch(&db, &ops));
        try std.testing.expectEqual(before, db.last_seq.load(.acquire));
    }

    const unpublished = try db.get("not-published");
    defer {
        if (unpublished) |bytes| {
            db.allocator.free(bytes);
        }
    }

    try std.testing.expect(unpublished == null);
    try writeBatch(&db, &ops);
    try expectBatch(&db, ops[64..]);
}

test "batch replayable refs: grouped writes register again after WAL advance and purge" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .durability = .async, .automatic_gc = false },
    );
    defer db.deinit();

    const value: [600]u8 = @splat('x');
    const grouped = [_]Op{
        .{ .put = .{ .key = "a", .value = &value } },
        .{ .put = .{ .key = "b", .value = &value } },
    };

    try writeBatch(&db, &grouped);
    const vlog_id = db.vlog.writer.file_id;
    const old_wal = db.wal_id;
    try std.testing.expect(db.vlog.replayableProtected(db.io, vlog_id, old_wal));
    try db.flush();

    db.worker.waitIdle();
    try std.testing.expect(db.wal_id > old_wal);
    _ = db.vlog.purgeReplayable(db.io, db.wal_id);
    try std.testing.expect(!db.vlog.replayableProtected(db.io, vlog_id, db.wal_id));

    const mixed = [_]Op{
        .{ .put = .{ .key = "c", .value = &value } },
        .{ .put = .{ .key = "small", .value = "inline" } },
        .{ .del = "a" },
        .{ .put = .{ .key = "d", .value = &value } },
    };
    try writeBatch(&db, &mixed);
    try std.testing.expectEqual(vlog_id, db.vlog.writer.file_id);
    try std.testing.expect(db.vlog.replayableProtected(db.io, vlog_id, db.wal_id));
    try expectBatch(&db, &mixed);
}

test "batch replayable refs: every rotated file stays protected" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{
            .durability = .async,
            .automatic_gc = false,
            .vlog_file_size = @import("vlog/manager.zig").min_file_size,
        },
    );
    defer db.deinit();

    const value = try std.testing.allocator.alloc(u8, @intCast(db.options.vlog_file_size));
    defer std.testing.allocator.free(value);
    @memset(value, 'r');
    const first_vlog = db.vlog.writer.file_id;

    const ops = [_]Op{
        .{ .put = .{ .key = "first", .value = value } },
        .{ .put = .{ .key = "second", .value = value } },
        .{ .put = .{ .key = "third", .value = value } },
    };
    try writeBatch(&db, &ops);

    try std.testing.expect(db.vlog.writer.file_id > first_vlog);
    try std.testing.expectEqual(@as(u32, 3), db.vlog.replayable.count());
    var it = db.vlog.replayable.iterator();
    while (it.next()) |entry| {
        try std.testing.expectEqual(db.wal_id, entry.value_ptr.*);
    }
    try expectBatch(&db, &ops);
}

test "batch replayable refs: registration OOM leaves WAL and MemTable retryable" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .durability = .async, .automatic_gc = false },
    );
    defer db.deinit();

    try db.put("warm", "inline");
    db.worker.waitIdle();
    const before_seq = db.last_seq.load(.acquire);
    const before_wal = db.wal.end;
    const value: [600]u8 = @splat('f');

    const ops = [_]Op{
        .{ .put = .{ .key = "first", .value = &value } },
        .{ .put = .{ .key = "second", .value = &value } },
    };
    const saved_allocator = db.vlog.replayable.allocator;

    var failing = std.testing.FailingAllocator.init(saved_allocator, .{ .fail_index = 0 });
    {
        db.vlog.replayable.allocator = failing.allocator();
        defer db.vlog.replayable.allocator = saved_allocator;
        try std.testing.expectError(error.OutOfMemory, writeBatch(&db, &ops));
    }

    try std.testing.expectEqual(before_seq, db.last_seq.load(.acquire));
    try std.testing.expectEqual(before_wal, db.wal.end);
    try std.testing.expect(db.background_error == null);

    const absent = try db.get("first");
    defer {
        if (absent) |bytes| {
            db.allocator.free(bytes);
        }
    }
    try std.testing.expect(absent == null);
    try writeBatch(&db, &ops);
    try expectBatch(&db, &ops);
    try std.testing.expect(db.vlog.replayableProtected(db.io, db.vlog.writer.file_id, db.wal_id));
}

test "write mirror: inline boundaries own bytes and external values keep only pointers" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(
        std.testing.allocator,
        Io{ .backend = std.testing.io },
        tmp.dir,
        .{ .durability = .async, .automatic_gc = false },
    );
    defer db.deinit();

    var value: [512]u8 = @splat('v');
    const ops = [_]Op{
        .{ .put = .{ .key = "empty", .value = "" } },
        .{ .put = .{ .key = "inline", .value = value[0..511] } },
        .{ .put = .{ .key = "external", .value = &value } },
    };

    try writeBatch(&db, &ops);
    const seq = db.last_seq.load(.acquire);

    for (ops, 0..) |op, i| {
        const iv = db.memtables.current.data.get(
            op.put.key,
            seq,
        ) orelse return error.TestUnexpectedResult;
        const view = try ivfmt.View.decode(iv);
        const is_inline = i < 2;
        try std.testing.expectEqual(is_inline, view.header.isInline());
        try std.testing.expectEqual(ivfmt.header_len + @as(
            usize,
            if (is_inline) op.put.value.len else 0,
        ), iv.len);
        try std.testing.expectEqual(@as(u32, @intCast(op.put.value.len)), view.header.value_len);
    }
    @memset(&value, 'x');
    const expected: [512]u8 = @splat('v');
    const empty = (try db.get("empty")) orelse return error.TestUnexpectedResult;
    defer db.allocator.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
    for ([_][]const u8{ "inline", "external" }, [_]usize{ 511, 512 }) |key, len| {
        const actual = (try db.get(key)) orelse return error.TestUnexpectedResult;
        defer db.allocator.free(actual);
        try std.testing.expectEqualSlices(u8, expected[0..len], actual);
    }
}

test "external writes: supplied value CRC matches the combined VLog entry after reopen" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const value = try allocator.alloc(u8, 64 * 1024);
    defer allocator.free(value);
    for (value, 0..) |*byte, i| {
        byte.* = @truncate(i *% 31 +% (i >> 8) +% 17);
    }

    {
        var db = try Db.open(
            allocator,
            io,
            tmp.dir,
            .{
                .durability = .async,
                .automatic_gc = false,
            },
        );
        defer db.deinit();
        try db.put("combined-crc", value);
        const from_memtable = (try db.get("combined-crc")) orelse return error.TestUnexpectedResult;
        defer allocator.free(from_memtable);
        try std.testing.expectEqualSlices(u8, value, from_memtable);
        try db.flush();
        const from_sst = (try db.get("combined-crc")) orelse return error.TestUnexpectedResult;
        defer allocator.free(from_sst);
        try std.testing.expectEqualSlices(u8, value, from_sst);
        try db.close();
    }

    var reopened = try Db.open(
        allocator,
        io,
        tmp.dir,
        .{
            .durability = .async,
            .automatic_gc = false,
        },
    );
    defer reopened.deinit();
    const after_reopen = (try reopened.get("combined-crc")) orelse
        return error.TestUnexpectedResult;
    defer allocator.free(after_reopen);
    try std.testing.expectEqualSlices(u8, value, after_reopen);
}

test "synchronous WAL: inline external and fragmented batches persist complete watermarks" {
    const disk = @import("io/io.zig");
    const allocator = std.testing.allocator;
    for ([_]usize{ 128, 600, 4096, 20000 }) |len| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var faults: disk.TestFaults = .{};
        const io = Io{ .backend = std.testing.io, .test_faults = &faults };
        var db = try Db.open(allocator, io, tmp.dir, .{
            .durability = .sync,
            .value_threshold = if (len <= 600) 512 else 65536,
            .automatic_gc = false,
        });
        defer db.deinit();
        const value = try allocator.alloc(u8, len);
        defer allocator.free(value);
        @memset(value, 's');
        const ops = [_]Op{
            .{ .put = .{ .key = "a", .value = value } },
            .{ .put = .{ .key = "b", .value = value } },
        };
        try writeBatch(&db, &ops);
        try expectBatch(&db, &ops);
        try std.testing.expectEqual(@as(u64, 2), db.durable_seq.load(.acquire));
        try db.put("external", value);
        const last = db.last_seq.load(.acquire);
        try std.testing.expectEqual(last, db.durable_seq.load(.acquire));
        const buffer = try allocator.alloc(u8, replay.replay_buf_len);
        defer allocator.free(buffer);
        var reader = @import("wal/reader.zig").Replay.init(db.wal.file, buffer);
        var batches: usize = 0;
        var marks: usize = 0;
        while (try reader.next(io)) |item| {
            switch (item) {
                .batch => batches += 1,
                .synced => marks += 1,
            }
        }
        try std.testing.expectEqual(@as(usize, 2), batches);
        try std.testing.expectEqual(@as(usize, 2), marks);
        try std.testing.expectEqual(last, reader.synced_seq);
        try std.testing.expectEqual(db.wal.end, reader.truncate_at);
        try db.flush();
        try expectBatch(&db, &ops);
        try db.put("rotated-generation", value);
        try std.testing.expectEqual(
            db.last_seq.load(.acquire),
            db.durable_seq.load(.acquire),
        );
        const rotated = (try db.get("rotated-generation")) orelse
            return error.TestUnexpectedResult;
        defer allocator.free(rotated);
        try std.testing.expectEqualSlices(u8, value, rotated);
    }
}

test "synchronous WAL: failed barriers never acknowledge or expose a batch" {
    const disk = @import("io/io.zig");
    const Failure = enum { vlog_sync, wal_write, wal_sync, wal_directory };
    for ([_]Failure{ .vlog_sync, .wal_write, .wal_sync, .wal_directory }) |failure| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var faults: disk.TestFaults = .{};
        const io = Io{ .backend = std.testing.io, .test_faults = &faults };
        var db = try Db.open(std.testing.allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
        });
        defer db.deinit();
        const before = db.wal.end;
        switch (failure) {
            .vlog_sync => faults.sync.arm(db.vlog.writer.file.handle, 0),
            .wal_write => faults.write.arm(db.wal.file.handle, 0),
            .wal_sync => faults.sync.arm(db.wal.file.handle, 0),
            .wal_directory => faults.directory_sync.arm(db.wal_dir.handle, 0),
        }
        // Only a batch that cannot fit full values needs the old presync.
        // Keep fault coverage of that fallback rather than weakening the check.
        const len: usize = if (failure == .vlog_sync) replay.replay_buf_len + 1 else 600;
        const value = try std.testing.allocator.alloc(u8, len);
        defer std.testing.allocator.free(value);
        @memset(value, 'v');
        try std.testing.expectError(error.InputOutput, db.put("unacknowledged", value));
        faults.sync.disarm();
        faults.write.disarm();
        faults.directory_sync.disarm();
        try std.testing.expectEqual(@as(u64, 0), db.durable_seq.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), db.last_seq.load(.acquire));
        try std.testing.expectEqual(error.WriteFailed, db.background_error.?);
        if (failure == .vlog_sync or failure == .wal_write) {
            try std.testing.expectEqual(before, db.wal.end);
        }
        const actual = try db.get("unacknowledged");
        defer if (actual) |bytes| db.allocator.free(bytes);
        try std.testing.expect(actual == null);
        try std.testing.expectError(error.WriteFailed, db.put("later", "blocked"));
    }
}

// Preserve the original backend userdata for every callback. This test backend
// completes a vector even on platforms whose native backend writes one slice,
// so TestFaults can fail the second complete group consistently across platforms.
const BatchWriteProbe = struct {
    fn complete(
        raw: ?*anyopaque,
        file: @import("io/io.zig").File,
        header: []const u8,
        buffers: []const []const u8,
        splat: usize,
        offset: u64,
    ) @import("io/io.zig").File.WritePositionalError!usize {
        std.debug.assert(header.len == 0 and splat == 1);
        var written: usize = 0;
        for (buffers) |bytes| {
            var pos: usize = 0;
            while (pos < bytes.len) {
                const n = try std.testing.io.vtable.fileWritePositional(
                    raw,
                    file,
                    &.{},
                    &.{bytes[pos..]},
                    1,
                    offset + written,
                );
                if (n == 0) return error.InputOutput;
                pos += n;
                written += n;
            }
        }
        return written;
    }

    fn cancelLater(
        raw: ?*anyopaque,
        file: @import("io/io.zig").File,
        header: []const u8,
        buffers: []const []const u8,
        splat: usize,
        offset: u64,
    ) @import("io/io.zig").File.WritePositionalError!usize {
        // Only a later group starts with MIDDLE; the first starts with FIRST.
        // Match the complete header shape so unrelated file writes are delegated.
        if (buffers.len > 0 and buffers[0].len == wf.frame_header_len and
            std.mem.eql(u8, buffers[0][0..4], wf.magic) and
            buffers[0][4] == @backingInt(wf.FrameType.middle))
        {
            return error.Canceled;
        }
        return complete(raw, file, header, buffers, splat, offset);
    }
};

fn expectLaterVectorFailure(canceled: bool) !void {
    const disk = @import("io/io.zig");
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var faults: disk.TestFaults = .{};
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = if (canceled) BatchWriteProbe.cancelLater else BatchWriteProbe.complete;
    const io = Io{
        .backend = .{ .userdata = std.testing.io.userdata, .vtable = &vtable },
        .test_faults = &faults,
    };
    var db = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer db.deinit();
    try db.put("confirmed", "old-value");
    db.worker.waitIdle();
    const before = db.wal.end;
    const sequence = db.last_seq.load(.acquire);
    const durable = db.durable_seq.load(.acquire);
    const old_wal_id = db.wal_id;
    const value = try allocator.alloc(u8, 6 * @as(usize, wf.max_payload_len));
    defer allocator.free(value);
    @memset(value, 'f');
    const expected_error = if (canceled) error.Canceled else error.InputOutput;
    if (!canceled) faults.write.arm(db.wal.file.handle, 1);
    try std.testing.expectError(expected_error, db.put("failed-vector", value));
    if (!canceled) try std.testing.expectEqual(@as(usize, 2), faults.write.callCount());
    faults.write.disarm();
    db.worker.waitIdle();

    // EOF may already contain reserved zeros. Inspect bytes at the old append
    // boundary rather than mistaking reserved length for physical write progress.
    var header: [wf.frame_header_len]u8 = undefined;
    try disk.preadAll(db.wal.file, io, &header, before);
    const first = try wf.decodeHeader(&header);
    try std.testing.expectEqual(wf.FrameType.first, first.frame_type);
    try std.testing.expectEqual(wf.max_payload_len, first.payload_len);
    const frame_bytes = @as(u64, wf.frame_header_len) + wf.max_payload_len;
    try disk.preadAll(db.wal.file, io, &header, before + 3 * frame_bytes);
    try std.testing.expectEqual(wf.FrameType.middle, (try wf.decodeHeader(&header)).frame_type);
    try disk.preadAll(db.wal.file, io, &header, before + 4 * frame_bytes);
    try std.testing.expectEqualSlices(u8, &(@as([wf.frame_header_len]u8, @splat(0))), &header);
    try std.testing.expectEqual(before, db.wal.end);
    try std.testing.expectEqual(sequence, db.last_seq.load(.acquire));
    try std.testing.expectEqual(durable, db.durable_seq.load(.acquire));
    try std.testing.expectEqual(error.WriteFailed, db.background_error.?);
    try std.testing.expect((try db.get("failed-vector")) == null);
    try std.testing.expectError(error.WriteFailed, db.put("later", "blocked"));
    try std.testing.expectError(error.WriteFailed, db.close());

    // Terminal cleanup trims the incomplete physical tail to logical end.
    var name_buffer: [32]u8 = undefined;
    const wal_name = try std.fmt.bufPrint(&name_buffer, "WAL/{d:0>6}.wal", .{old_wal_id});
    const old_wal = try tmp.dir.openFile(std.testing.io, wal_name, .{});
    defer old_wal.close(std.testing.io);
    try std.testing.expectEqual(before, try old_wal.length(std.testing.io));
    var reopened = try Db.open(allocator, .{ .backend = std.testing.io }, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer reopened.deinit();
    const confirmed = (try reopened.get("confirmed")) orelse return error.TestUnexpectedResult;
    defer allocator.free(confirmed);
    try std.testing.expectEqualStrings("old-value", confirmed);
    try std.testing.expect((try reopened.get("failed-vector")) == null);
    try std.testing.expect((try reopened.get("later")) == null);
    try reopened.put("after-recovery", "accepted");
}

test "synchronous WAL: second vector group failure retains confirmed data on reopen" {
    try expectLaterVectorFailure(false);
}

test "synchronous WAL: later vector group cancellation retains confirmed data on reopen" {
    try expectLaterVectorFailure(true);
}

test "synchronous WAL: fragmented vector batch barrier failure never publishes" {
    const disk = @import("io/io.zig");
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var db = try Db.open(std.testing.allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer db.deinit();
    const value = try std.testing.allocator.alloc(u8, 5 * @as(usize, wf.max_payload_len));
    defer std.testing.allocator.free(value);
    @memset(value, 'v');
    faults.sync.arm(db.wal.file.handle, 0);
    try std.testing.expectError(error.InputOutput, db.put("unacknowledged-vector", value));
    faults.sync.disarm();
    try std.testing.expectEqual(@as(u64, 0), db.durable_seq.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), db.last_seq.load(.acquire));
    try std.testing.expectEqual(error.WriteFailed, db.background_error.?);
    const actual = try db.get("unacknowledged-vector");
    defer if (actual) |bytes| db.allocator.free(bytes);
    try std.testing.expect(actual == null);
    try std.testing.expectError(error.WriteFailed, db.put("later", "blocked"));
}

test "synchronous WAL: MemTable allocation failure leaves watermark unacknowledged" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var db = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer db.deinit();
    const key = try allocator.alloc(u8, 16384);
    defer allocator.free(key);
    @memset(key, 'k');
    try db.wal_scratch.ensureTotalCapacity(db.internal_allocator, key.len + 64);

    const arena = &db.memtables.current.data.arena;
    const saved = arena.child_allocator;
    var failing = std.testing.FailingAllocator.init(saved, .{ .fail_index = 0 });
    {
        arena.child_allocator = failing.allocator();
        defer arena.child_allocator = saved;
        try std.testing.expectError(error.OutOfMemory, db.put(key, "inline"));
    }
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(@as(u64, 0), db.durable_seq.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), db.last_seq.load(.acquire));
    try std.testing.expectEqual(error.WriteFailed, db.background_error.?);
    try std.testing.expect((try db.get(key)) == null);

    // An errored call may remain replayable, but must not be acknowledged in
    // memory. The watermark still follows only complete, valid WAL batches.
    var buffer: [32768]u8 = undefined;
    var reader = @import("wal/reader.zig").Replay.init(db.wal.file, &buffer);
    try std.testing.expect((try reader.next(io)).? == .batch);
    try std.testing.expectEqual(@as(u64, 1), (try reader.next(io)).?.synced);
    try std.testing.expect((try reader.next(io)) == null);
}

test "full-value WAL: grouped large puts and threshold boundaries stay inline through publication" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const large: [4096]u8 = @splat('g');
    const threshold: [512]u8 = @splat('t');
    const ops = [_]Op{
        .{ .put = .{ .key = "group-a", .value = &large } },
        .{ .put = .{ .key = "group-b", .value = &large } },
        .{ .put = .{ .key = "threshold", .value = &threshold } },
        .{ .put = .{ .key = "below", .value = threshold[0..511] } },
    };
    {
        var db = try Db.open(allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
            .value_threshold = 512,
        });
        defer db.deinit();
        const size = db.vlog.writer.size;
        // The first two puts would take appendGroup without the full-value plan.
        try writeBatch(&db, ops[0..2]);
        try writeBatch(&db, ops[2..]);
        for (ops) |op| {
            const entry = op.put;
            const stored = db.memtables.current.data.get(entry.key, db.last_seq.load(.acquire)).?;
            const header = try ivfmt.Header.decode(stored);
            try std.testing.expect(header.isInline());
            try std.testing.expectEqual(@as(u64, 0), header.file_id);
            try std.testing.expectEqual(@as(u32, 0), header.offset);
            try std.testing.expectEqualSlices(u8, entry.value, stored[ivfmt.header_len..]);
        }
        try std.testing.expectEqual(size, db.vlog.writer.size);
        try std.testing.expectEqual(@as(u32, 0), db.vlog.replayable.count());
        try db.flush();
        try db.collectGarbage();
        try expectBatch(&db, &ops);
        // Another generation exercises merging inline SST entries and tombstones.
        try db.put("group-a", &threshold);
        try db.delete("group-b");
        try db.flush();
        try db.collectGarbage();
        try db.close();
    }
    var reopened = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer reopened.deinit();
    try expectBatch(&reopened, &.{
        .{ .put = .{ .key = "group-a", .value = &threshold } },
        .{ .del = "group-b" },
        ops[2],
        ops[3],
    });
}

test "full-value WAL: large inline publication OOM latches and recovery restores the durable batch" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const value: [32768]u8 = @splat('m');
    {
        var db = try Db.open(allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
        });
        defer db.deinit();
        try db.wal_scratch.ensureTotalCapacity(db.internal_allocator, value.len + 128);
        const arena = &db.memtables.current.data.arena;
        const saved = arena.child_allocator;
        var failing = std.testing.FailingAllocator.init(saved, .{ .fail_index = 0 });
        {
            arena.child_allocator = failing.allocator();
            defer arena.child_allocator = saved;
            try std.testing.expectError(error.OutOfMemory, db.put("large-inline", &value));
        }
        try std.testing.expect(failing.has_induced_failure);
        try std.testing.expectEqual(@as(u64, 0), db.last_seq.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), db.durable_seq.load(.acquire));
        try std.testing.expectEqual(@as(u32, 0), db.vlog.replayable.count());
        try std.testing.expect((try db.get("large-inline")) == null);
        try std.testing.expectError(error.WriteFailed, db.put("retry", "blocked"));
        // An errored write may recover, but cannot be acknowledged at runtime.
        try db.wal.sync(io);
        try std.testing.expectError(error.WriteFailed, db.close());
    }
    var reopened = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer reopened.deinit();
    try expectBatch(&reopened, &.{.{ .put = .{ .key = "large-inline", .value = &value } }});
    try reopened.put("retry", "after-reopen");
    try expectBatch(&reopened, &.{.{ .put = .{ .key = "retry", .value = "after-reopen" } }});
}

test "full-value WAL: sync publishes inline entries without VLog writes or registration" {
    const disk = @import("io/io.zig");
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer db.deinit();
    const value: [4096]u8 = @splat('v');

    const vlog_size = db.vlog.writer.size;
    const vlog_dirty = db.vlog.writer.content_dirty;
    faults.sync.arm(db.vlog.writer.file.handle, 0);
    try db.put("one", &value);
    try std.testing.expectEqual(@as(usize, 0), faults.sync.callCount());
    faults.sync.arm(db.wal.file.handle, std.math.maxInt(usize));
    const ops = [_]Op{
        .{ .put = .{ .key = "two", .value = &value } },
        .{ .put = .{ .key = "inline", .value = "small" } },
        .{ .del = "gone" },
    };
    try writeBatch(&db, &ops);
    try std.testing.expectEqual(@as(usize, 1), faults.sync.callCount());
    faults.sync.disarm();
    try std.testing.expectEqual(vlog_dirty, db.vlog.writer.content_dirty);
    try std.testing.expectEqual(vlog_size, db.vlog.writer.size);
    try std.testing.expectEqual(vlog_size, try db.vlog.writer.file.length(io.backend));
    try std.testing.expectEqual(@as(u32, 0), db.vlog.replayable.count());
    const header = try ivfmt.Header.decode(db.memtables.current.data.get(
        "two",
        db.last_seq.load(.acquire),
    ).?);
    try std.testing.expect(header.isInline());
    try std.testing.expectEqual(@as(u64, 0), header.file_id);
    try std.testing.expectEqual(@as(u32, 0), header.offset);
    try expectBatch(&db, &ops);
    try db.sync();
    try std.testing.expect(!db.vlog.writer.content_dirty);
}

test "full-value WAL: acknowledged mixed batch survives loss of unsynced VLog bytes" {
    const disk = @import("io/io.zig");
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const value: [4096]u8 = @splat('r');
    const ops = [_]Op{
        .{ .put = .{ .key = "external", .value = &value } },
        .{ .put = .{ .key = "inline", .value = "small" } },
        .{ .del = "deleted" },
        .{ .put = .{ .key = "external-two", .value = &value } },
    };
    {
        var db = try Db.open(std.testing.allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
        });
        defer db.deinit();
        try db.put("deleted", "before");
        try writeBatch(&db, &ops);
        try std.testing.expectEqual(@as(u64, 5), db.durable_seq.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), db.vlog.writer.size);
        try std.testing.expectEqual(@as(u32, 0), db.vlog.replayable.count());

        // Explicit power-loss model: discard every unsynced VLog byte while
        // retaining the successfully synced WAL. A kill alone cannot model this.
        try db.vlog.writer.file.setLength(io.backend, 0);
        try disk.fsync(db.vlog.writer.file, io);
        db.worker.waitIdle();
        db.write_mutex.lockUncancelable(io);
        db.background_error = error.WriteFailed;
        db.write_mutex.unlock(io);
        // Terminal cleanup closes handles without syncThrough or SST publication.
        try std.testing.expectError(error.WriteFailed, db.close());
    }
    var reopened = try Db.open(std.testing.allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer reopened.deinit();
    try expectBatch(&reopened, &ops);
    try reopened.flush();
    try reopened.collectGarbage();
    try expectBatch(&reopened, &ops);
}

test "full-value WAL: durable watermark never bypasses VLog publication barriers" {
    const disk = @import("io/io.zig");
    const Barrier = enum { explicit_sync, flush, close };
    for ([_]Barrier{ .explicit_sync, .flush, .close }) |barrier| {
        var faults: disk.TestFaults = .{};
        const io = Io{ .backend = std.testing.io, .test_faults = &faults };
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var db = try Db.open(std.testing.allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
        });
        defer db.deinit();
        const value: [4096]u8 = @splat('b');
        // Preserve coverage of barriers for historical pointer-backed WALs.
        const historical = try std.testing.allocator.alloc(u8, replay.replay_buf_len + 1);
        defer std.testing.allocator.free(historical);
        @memset(historical, 'h');
        try db.put("historical-pointer", historical);
        db.worker.waitIdle();
        {
            db.write_mutex.lockUncancelable(io);
            defer db.write_mutex.unlock(io);
            _ = try file_ids.appendVlogLocked(&db, 1, 0, "unsynced-tail", &value, crc.crc32(&value));
        }
        try db.put("durable", &value);
        try std.testing.expect(db.vlog.writer.content_dirty);
        try std.testing.expect(db.vlog.replayable.count() != 0);
        const wal_end = db.wal.end;
        const manifest_len = try db.manifest_writer.file.length(io.backend);
        var wal_name_buf: [32]u8 = undefined;
        const wal_name = try std.fmt.bufPrint(&wal_name_buf, "{d:0>6}.wal", .{db.wal_id});
        faults.sync.arm(db.vlog.writer.file.handle, 0);
        switch (barrier) {
            .explicit_sync => try std.testing.expectError(error.InputOutput, db.sync()),
            .flush => try std.testing.expectError(error.InputOutput, db.flush()),
            .close => try std.testing.expectError(error.InputOutput, db.close()),
        }
        try std.testing.expectEqual(@as(usize, 1), faults.sync.callCount());
        faults.sync.disarm();
        if (!db.closed) {
            try std.testing.expectEqual(wal_end, db.wal.end);
            try std.testing.expectEqual(
                manifest_len,
                try db.manifest_writer.file.length(io.backend),
            );
            try std.testing.expectEqual(@as(usize, 0), db.memtables.immutableCount());
            // A failed explicit flush remains retryable. Preserve the failed
            // boundary for recovery rather than letting cleanup retry it.
            db.write_mutex.lockUncancelable(io);
            db.background_error = error.InputOutput;
            db.write_mutex.unlock(io);
            try std.testing.expectError(error.InputOutput, db.close());
        }
        var wal_dir = try tmp.dir.openDir(io.backend, "WAL", .{});
        defer wal_dir.close(io.backend);
        try wal_dir.access(io.backend, wal_name, .{});
        var sst_dir = try tmp.dir.openDir(io.backend, "SST", .{ .iterate = true });
        defer sst_dir.close(io.backend);
        var entries = sst_dir.iterate();
        try std.testing.expect((try entries.next(io.backend)) == null);

        var reopened = try Db.open(std.testing.allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
        });
        defer reopened.deinit();
        try expectBatch(&reopened, &.{.{ .put = .{ .key = "durable", .value = &value } }});
        try expectBatch(&reopened, &.{.{ .put = .{ .key = "historical-pointer", .value = historical } }});
    }
}

test "full-value WAL: replay-bounded scratch is reused and both batches recover" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var keys: [512][16]u8 = undefined;
    for (&keys, 0..) |*key, index| {
        coding.putU64(key[0..8], @intCast(index));
        coding.putU64(key[8..16], @intCast(index));
    }
    const values = [2][4096]u8{ @splat('a'), @splat('b') };
    var ops: [256]Op = undefined;
    const encoded_len = 12 + ops.len * (28 + keys[0].len + values[0].len);
    try std.testing.expect(encoded_len > 1024 * 1024);
    try std.testing.expect(encoded_len <= replay.replay_buf_len);

    {
        var db = try Db.open(allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
            .write_buffer_size = 16 * 1024 * 1024,
        });
        defer db.deinit();
        var retained_ptr: [*]u8 = undefined;
        var retained_capacity: usize = 0;
        for (0..2) |round| {
            for (&ops, 0..) |*op, index| {
                op.* = .{ .put = .{
                    .key = &keys[round * ops.len + index],
                    .value = &values[round],
                } };
            }
            try writeBatch(&db, &ops);
            try std.testing.expectEqual(encoded_len, db.wal_scratch.items.len);
            try std.testing.expect(db.wal_scratch.capacity >= encoded_len);
            try std.testing.expect(db.wal_scratch.capacity <= replay.replay_buf_len);
            if (round == 0) {
                retained_ptr = db.wal_scratch.items.ptr;
                retained_capacity = db.wal_scratch.capacity;
            } else {
                try std.testing.expectEqual(retained_ptr, db.wal_scratch.items.ptr);
                try std.testing.expectEqual(retained_capacity, db.wal_scratch.capacity);
            }
            try expectBatch(&db, &ops);
        }
        try db.put("marker", "after-batches");
        try std.testing.expectEqual(retained_ptr, db.wal_scratch.items.ptr);
        try std.testing.expectEqual(retained_capacity, db.wal_scratch.capacity);
        try std.testing.expectEqual(@as(u64, 513), db.durable_seq.load(.acquire));

        // Leave the synced WAL for recovery instead of publishing an SST on close.
        db.worker.waitIdle();
        db.write_mutex.lockUncancelable(io);
        db.background_error = error.WriteFailed;
        db.write_mutex.unlock(io);
        try std.testing.expectError(error.WriteFailed, db.close());
    }
    var reopened = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer reopened.deinit();
    for (0..2) |round| {
        for (&ops, 0..) |*op, index| {
            op.* = .{ .put = .{
                .key = &keys[round * ops.len + index],
                .value = &values[round],
            } };
        }
        try expectBatch(&reopened, &ops);
    }
    try expectBatch(&reopened, &.{.{ .put = .{
        .key = "marker",
        .value = "after-batches",
    } }});
}

test "WAL scratch: oversized encodings and failed growth release outlier capacity" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    const key = try allocator.alloc(u8, replay.replay_buf_len + 1);
    defer allocator.free(key);
    @memset(key, 'k');
    for ([_]usize{ 1, 2 }) |count| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var db = try Db.open(allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
        });
        defer db.deinit();
        const ops = [_]Op{ .{ .del = key }, .{ .del = "also-unpublished" } };
        const wal_end = db.wal.end;
        try std.testing.expectError(error.BatchTooLarge, writeBatch(&db, ops[0..count]));
        try std.testing.expectEqual(@as(usize, 0), db.wal_scratch.capacity);
        db.worker.waitIdle();

        // Seed an outlier so failed growth must free it without publishing a batch.
        try db.wal_scratch.ensureTotalCapacityPrecise(db.internal_allocator, key.len);
        const saved_allocator = db.internal_allocator;
        var failing = std.testing.FailingAllocator.init(saved_allocator, .{
            .fail_index = 0,
            .resize_fail_index = 0,
        });
        {
            db.internal_allocator = failing.allocator();
            defer db.internal_allocator = saved_allocator;
            try std.testing.expectError(error.OutOfMemory, writeBatch(&db, ops[0..count]));
        }
        try std.testing.expect(failing.has_induced_failure);
        try std.testing.expectEqual(@as(usize, 0), db.wal_scratch.capacity);
        try std.testing.expectEqual(wal_end, db.wal.end);
        try std.testing.expectEqual(@as(u64, 0), db.last_seq.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), db.durable_seq.load(.acquire));
        try std.testing.expect(db.background_error == null);
        try db.put("retry", "succeeds");
        try expectBatch(&db, &.{.{ .put = .{ .key = "retry", .value = "succeeds" } }});
    }
}

test "full-value WAL: exact replay capacity fits and oversized batches retain pointer encoding" {
    const disk = @import("io/io.zig");
    const allocator = std.testing.allocator;
    const lengths = [_]usize{
        replay.replay_buf_len - 41,
        replay.replay_buf_len - 40,
        replay.replay_buf_len + 1,
    };
    for (lengths) |len| {
        var faults: disk.TestFaults = .{};
        const io = Io{ .backend = std.testing.io, .test_faults = &faults };
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var db = try Db.open(allocator, io, tmp.dir, .{
            .durability = .sync,
            .automatic_gc = false,
            .write_buffer_size = 16 * 1024 * 1024,
        });
        defer db.deinit();
        const value = try allocator.alloc(u8, len);
        defer allocator.free(value);
        @memset(value, 'l');
        faults.sync.arm(db.vlog.writer.file.handle, std.math.maxInt(usize));
        try db.put("k", value);
        const full = len == replay.replay_buf_len - 41;
        try std.testing.expectEqual(@as(usize, if (full) 0 else 1), faults.sync.callCount());
        faults.sync.disarm();
        const buf = try allocator.alloc(u8, replay.replay_buf_len);
        defer allocator.free(buf);
        var reader = @import("wal/reader.zig").Replay.init(db.wal.file, buf);
        const batch = (try reader.next(io)).?.batch;
        try std.testing.expectEqual(@as(usize, if (full) replay.replay_buf_len else 41), batch.len);
        try std.testing.expectEqual(@as(u8, if (full) 2 else 0), batch[12]);
        try std.testing.expectEqual(
            @as(u64, if (full) 0 else db.vlog.writer.file_id),
            coding.getU64(batch[24..32]),
        );
        try expectBatch(&db, &.{.{ .put = .{ .key = "k", .value = value } }});
        try db.flush();
        try expectBatch(&db, &.{.{ .put = .{ .key = "k", .value = value } }});
    }
}

test "full-value WAL: batch-wide fallback and asynchronous modes preserve pointer records" {
    const allocator = std.testing.allocator;
    for ([_]dbz.Durability{ .sync, .async, .interval }) |mode| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        const io = Io{ .backend = std.testing.io };
        var db = try Db.open(allocator, io, tmp.dir, .{
            .durability = mode,
            .automatic_gc = false,
            .sync_interval_ns = 60 * std.time.ns_per_s,
        });
        defer db.deinit();
        const value = try allocator.alloc(u8, replay.replay_buf_len / 2);
        defer allocator.free(value);
        @memset(value, 'f');
        const ops = [_]Op{
            .{ .put = .{ .key = "a", .value = value } },
            .{ .put = .{ .key = "i", .value = "inline" } },
            .{ .del = "d" },
            .{ .put = .{ .key = "b", .value = value } },
        };
        try writeBatch(&db, &ops);
        var buf: [1024]u8 = undefined;
        var reader = @import("wal/reader.zig").Replay.init(db.wal.file, &buf);
        const batch = (try reader.next(io)).?.batch;
        try std.testing.expectEqual(@as(u8, 0), batch[12]);
        try std.testing.expectEqual(db.vlog.writer.file_id, coding.getU64(batch[24..32]));
        try expectBatch(&db, &ops);
        // Also prove small external values stay pointer-encoded outside sync mode.
        if (mode != .sync) {
            const small = [_]Op{.{ .put = .{ .key = "small", .value = value[0..4096] } }};
            try writeBatch(&db, &small);
            const second = (try reader.next(io)).?.batch;
            try std.testing.expectEqual(@as(u8, 0), second[12]);
        }
    }
}

test "full-value WAL: rotation persists old files and protects real runtime pointers" {
    const disk = @import("io/io.zig");
    const allocator = std.testing.allocator;
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
        .vlog_file_size = 2 * replay.replay_buf_len,
    });
    defer db.deinit();
    const large = try allocator.alloc(u8, @intCast(db.options.vlog_file_size - 100));
    defer allocator.free(large);
    @memset(large, 'o');
    const small: [4096]u8 = @splat('n');
    const ops = [_]Op{
        .{ .put = .{ .key = "old", .value = large } },
        .{ .put = .{ .key = "new", .value = &small } },
    };
    const old_id = db.vlog.writer.file_id;
    faults.sync.arm(db.vlog.writer.file.handle, std.math.maxInt(usize));
    try writeBatch(&db, &ops);
    // The raw handle may be reused by later file or directory syncs after rotation.
    // The failure test below proves the old-file barrier precedes replacement.
    try std.testing.expect(faults.sync.callCount() >= 1);
    faults.sync.disarm();
    try std.testing.expect(db.vlog.writer.file_id > old_id);
    // This batch exceeds the full-value limit, so its pointer WAL presyncs the new file.
    try std.testing.expect(!db.vlog.writer.content_dirty);
    try std.testing.expect(db.vlog.replayableProtected(io, old_id, db.wal_id));
    try std.testing.expect(db.vlog.replayableProtected(io, db.vlog.writer.file_id, db.wal_id));
    for (ops) |op| {
        const entry = op.put;
        const header = try ivfmt.Header.decode(db.memtables.current.data.get(
            entry.key,
            db.last_seq.load(.acquire),
        ).?);
        try std.testing.expect(!header.isInline());
        const expected_id = if (std.mem.eql(u8, entry.key, "old"))
            old_id
        else
            db.vlog.writer.file_id;
        try std.testing.expectEqual(expected_id, header.file_id);
    }
    try expectBatch(&db, &ops);
    try db.flush();
    try std.testing.expect(!db.vlog.writer.content_dirty);
    try expectBatch(&db, &ops);
    try db.collectGarbage();
    try expectBatch(&db, &ops);
    try db.close();
    var reopened = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer reopened.deinit();
    try expectBatch(&reopened, &ops);
}

test "full-value WAL: failed old-file barrier prevents rotation and batch publication" {
    const disk = @import("io/io.zig");
    const allocator = std.testing.allocator;
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
        .vlog_file_size = 2 * replay.replay_buf_len,
    });
    defer db.deinit();
    const confirmed: [4096]u8 = @splat('c');
    try db.put("confirmed", &confirmed);
    db.worker.waitIdle();
    const old_id = db.vlog.writer.file_id;
    const old_file = db.vlog.writer.file;
    const last_seq = db.last_seq.load(.acquire);
    const durable_seq = db.durable_seq.load(.acquire);
    const wal_end = db.wal.end;
    const large = try allocator.alloc(
        u8,
        @intCast(db.options.vlog_file_size - db.vlog.writer.size - 100),
    );
    defer allocator.free(large);
    @memset(large, 'o');
    const small: [4096]u8 = @splat('n');
    const ops = [_]Op{
        .{ .put = .{ .key = "old", .value = large } },
        .{ .put = .{ .key = "new", .value = &small } },
    };

    // Fail the old file's first barrier while its handle still identifies it.
    // Rotation must stop before closing it or creating a replacement file.
    faults.sync.arm(old_file.handle, 0);
    try std.testing.expectError(error.InputOutput, writeBatch(&db, &ops));
    try std.testing.expectEqual(@as(usize, 1), faults.sync.callCount());
    faults.sync.disarm();
    try std.testing.expectEqual(old_id, db.vlog.writer.file_id);
    try std.testing.expectEqual(old_file.handle, db.vlog.writer.file.handle);
    try std.testing.expectEqual(db.vlog.writer.size, try old_file.length(io.backend));
    try std.testing.expect(db.vlog.writer.content_dirty);
    try std.testing.expectEqual(last_seq, db.last_seq.load(.acquire));
    try std.testing.expectEqual(durable_seq, db.durable_seq.load(.acquire));
    try std.testing.expectEqual(wal_end, db.wal.end);
    try std.testing.expect((try db.get("old")) == null);
    try std.testing.expect((try db.get("new")) == null);
    try expectBatch(&db, &.{.{ .put = .{ .key = "confirmed", .value = &confirmed } }});
    {
        var vlog_dir = try tmp.dir.openDir(io.backend, "VLOG", .{ .iterate = true });
        defer vlog_dir.close(io.backend);
        var entries = vlog_dir.iterate();
        try std.testing.expect((try entries.next(io.backend)) != null);
        try std.testing.expect((try entries.next(io.backend)) == null);
    }

    // Preserve the failed boundary: terminal cleanup must not retry persistence
    // or publish an SST containing any part of the unacknowledged batch.
    db.write_mutex.lockUncancelable(io);
    db.background_error = error.WriteFailed;
    db.write_mutex.unlock(io);
    try std.testing.expectError(error.WriteFailed, db.close());
    var reopened = try Db.open(allocator, io, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer reopened.deinit();
    try expectBatch(&reopened, &.{.{ .put = .{ .key = "confirmed", .value = &confirmed } }});
    try std.testing.expect((try reopened.get("old")) == null);
    try std.testing.expect((try reopened.get("new")) == null);
}

test "full-value WAL: invalid lengths fail before sequence allocation and VLog appends" {
    if (@bitSizeOf(usize) <= 32) return;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try Db.open(std.testing.allocator, .{ .backend = std.testing.io }, tmp.dir, .{
        .durability = .sync,
        .automatic_gc = false,
    });
    defer db.deinit();
    // This slice is metadata only: no encoder or checksum may inspect it.
    const byte: u8 = 0;
    const invalid = @as([*]const u8, @ptrCast(&byte))[0 .. @as(usize, std.math.maxInt(u32)) + 1];
    const next = db.next_seq.load(.monotonic);
    const size = db.vlog.writer.size;
    try std.testing.expectError(error.KeyTooLarge, writeUnqueued(&db, &.{
        .{ .put = .{ .key = "valid-first", .value = "small" } },
        .{ .put = .{ .key = invalid, .value = "" } },
    }, null));
    try std.testing.expectError(error.ValueTooLarge, writeUnqueued(&db, &.{
        .{ .put = .{ .key = "bad-value", .value = invalid } },
    }, null));
    try std.testing.expectEqual(next, db.next_seq.load(.monotonic));
    try std.testing.expectEqual(size, db.vlog.writer.size);
    try std.testing.expectEqual(@as(u64, 0), db.wal.end);
    try std.testing.expect(db.background_error == null);
}
