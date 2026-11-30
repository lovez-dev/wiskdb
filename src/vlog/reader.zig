//! Positional VLog reads with CRC validation. The reader retains `io` so
//! its final reference can close the file. Invalid entries return
//! `VLogCorrupted` rather than a missing-key result.

const std = @import("std");

const disk = @import("../io/io.zig");
const Io = @import("../io/io.zig").Io;
const entry = @import("format.zig");
const refcount = @import("../util/refcount.zig");
const BlockCache = @import("../cache/block_cache.zig").BlockCache;
const crc = @import("../util/crc.zig");

pub const ReadResult = struct {
    seq: u64,
    expire_at: u64,
    key: []const u8,
    value: []const u8,
};

pub const Reader = struct {
    allocator: std.mem.Allocator,
    io: Io,
    file: disk.File,
    file_id: u64,

    pub fn open(
        allocator: std.mem.Allocator,
        dir: disk.Dir,
        io: Io,
        file_id: u64,
    ) (disk.File.OpenError || std.fmt.BufPrintError || std.mem.Allocator.Error)!*Holder {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "{d:0>6}.vlog", .{file_id});
        const file = try dir.openFile(io.backend, name, .{ .mode = .read_only });
        errdefer file.close(io.backend);
        return try Holder.create(allocator, .{
            .allocator = allocator,
            .io = io,
            .file = file,
            .file_id = file_id,
        });
    }

    /// `key`/`value` borrow the caller's buffers; inconsistent stored lengths
    /// are rejected before slicing, including in builds without assertions.
    pub fn readAt(
        self: *Reader,
        offset: u64,
        key_buf: []u8,
        val_buf: []u8,
    ) (error{ VLogCorrupted, UnsupportedFormatVersion } || Io.file.ReadPositionalError)!ReadResult {
        return self.readAtImpl(
            offset,
            key_buf,
            val_buf,
            null,
            0,
        );
    }

    /// Cached records own their bytes, not a reader pin. Callers enforce the
    /// file retirement gate before using this path; hits still validate CRCs.
    pub fn readAtCached(
        self: *Reader,
        offset: u64,
        key_buf: []u8,
        val_buf: []u8,
        cache: *BlockCache,
    ) (error{ VLogCorrupted, UnsupportedFormatVersion } || Io.file.ReadPositionalError)!ReadResult {
        return self.readAtImpl(offset, key_buf, val_buf, cache, 8192);
    }

    pub fn readAtCachedLimit(
        self: *Reader,
        offset: u64,
        key_buf: []u8,
        val_buf: []u8,
        cache: *BlockCache,
        max_record_bytes: usize,
    ) (error{ VLogCorrupted, UnsupportedFormatVersion } || Io.file.ReadPositionalError)!ReadResult {
        return self.readAtImpl(offset, key_buf, val_buf, cache, max_record_bytes);
    }

    fn readAtImpl(
        self: *Reader,
        offset: u64,
        key_buf: []u8,
        val_buf: []u8,
        cache: ?*BlockCache,
        max_record_bytes: usize,
    ) (error{ VLogCorrupted, UnsupportedFormatVersion } || Io.file.ReadPositionalError)!ReadResult {
        if (offset % entry.entry_align != 0) {
            return error.VLogCorrupted;
        }

        const payload_len = std.math.add(
            usize,
            key_buf.len,
            val_buf.len,
        ) catch return error.VLogCorrupted;
        const read_len = std.math.add(
            usize,
            payload_len,
            entry.header_len + entry.crc_len,
        ) catch return error.VLogCorrupted;

        const cache_key = @import("../cache/block_cache.zig").Key{
            .file_id = self.file_id,
            .offset = offset,
        };

        const cache_enabled = cache != null and
            max_record_bytes != 0 and read_len <= max_record_bytes;
        if (cache_enabled and cache.?.canStore(cache_key, 1)) {
            if (cache.?.acquire(cache_key)) |cached| {
                var held = cached;
                defer held.release();
                return decodeRecord(held.bytes(), key_buf, val_buf);
            }
        }

        var record: [8192]u8 = undefined;
        if (read_len <= record.len) {
            const got = try self.file.readPositionalAll(self.io.backend, record[0..read_len], offset);
            const result = try decodeRecord(record[0..got], key_buf, val_buf);
            const actual_len = entry.header_len + result.key.len + result.value.len + entry.crc_len;
            if (cache_enabled and actual_len <= max_record_bytes and
                cache.?.canStore(cache_key, actual_len))
            {
                var held = cache.?.insertCopy(cache_key, record[0..actual_len]) catch return result;
                held.release();
            }
            return result;
        }

        if (cache_enabled and read_len <= max_record_bytes and
            cache.?.canStore(cache_key, read_len))
        {
            // Admission is best effort; a temporary allocation failure falls back
            // to streaming into the caller's buffers without growing the stack.
            if (self.allocator.alloc(u8, read_len)) |owned| {
                var transfer = false;
                defer {
                    if (!transfer) {
                        self.allocator.free(owned);
                    }
                }
                const got = try self.file.readPositionalAll(self.io.backend, owned, offset);
                const result = try decodeRecord(owned[0..got], key_buf, val_buf);
                const actual_len = entry.header_len +
                    result.key.len + result.value.len + entry.crc_len;
                transfer = true; // insertOwned consumes owned even on failure.
                var held = cache.?.insertOwned(cache_key, .{
                    .data = owned[0..actual_len],
                    .allocation = owned,
                    .allocator = self.allocator,
                }) catch return result;
                held.release();
                return result;
            } else |_| {}
        }

        return self.readStreaming(offset, key_buf, val_buf);
    }

    fn readStreaming(
        self: *Reader,
        offset: u64,
        key_buf: []u8,
        val_buf: []u8,
    ) (error{
        VLogCorrupted,
        UnsupportedFormatVersion,
    } || Io.file.ReadPositionalError)!ReadResult {
        var hdr: [entry.header_len]u8 = undefined;
        var crc_buf: [entry.crc_len]u8 = undefined;
        var vectors = [_][]u8{ &hdr, key_buf, val_buf, &crc_buf };
        // The index normally supplies exact output lengths, allowing header and
        // payload to share one vectored read without a temporary payload copy.
        // readAtImpl has already checked the capacity sum for overflow.

        const expected = hdr.len + key_buf.len + val_buf.len + crc_buf.len;
        const got = try self.readVectors(&vectors, offset);
        if (got < hdr.len) {
            return error.VLogCorrupted;
        }

        const h = try entry.decodeHeader(&hdr);
        if (h.key_len > key_buf.len or h.val_len > val_buf.len) {
            return error.VLogCorrupted;
        }
        if (h.key_len != key_buf.len or h.val_len != val_buf.len) {
            // Low-level callers can supply spare capacity. Reposition the body
            // using validated header lengths instead of treating capacity as data.
            var body = [_][]u8{ key_buf[0..h.key_len], val_buf[0..h.val_len], &crc_buf };
            const body_len = @as(usize, h.key_len) + h.val_len + crc_buf.len;
            if (try self.readVectors(&body, offset + entry.header_len) != body_len) {
                return error.VLogCorrupted;
            }
        } else if (got != expected) {
            return error.VLogCorrupted;
        }

        if (entry.entryCrc(
            key_buf[0..h.key_len],
            val_buf[0..h.val_len],
        ) != std.mem.readInt(u32, &crc_buf, .little)) {
            return error.VLogCorrupted;
        }

        return .{
            .seq = h.seq,
            .expire_at = h.expire_at,
            .key = key_buf[0..h.key_len],
            .value = val_buf[0..h.val_len],
        };
    }

    /// Fill each slice in order, returning a byte count on EOF. Slice cursors
    /// are consumed locally so partial reads retain the scatter layout.
    fn readVectors(self: *Reader, vectors: [][]u8, offset: u64) Io.file.ReadPositionalError!usize {
        var index: usize = 0;
        var total: usize = 0;
        while (index < vectors.len) {
            if (vectors[index].len == 0) {
                index += 1;
                continue;
            }
            var remaining = try self.file.readPositional(
                self.io.backend,
                vectors[index..],
                offset + total,
            );
            if (remaining == 0) {
                break;
            }
            total += remaining;
            while (remaining >= vectors[index].len) {
                remaining -= vectors[index].len;
                index += 1;
                if (index == vectors.len) {
                    return total;
                }
            }
            vectors[index] = vectors[index][remaining..];
        }
        return total;
    }

    fn decodeRecord(
        record: []const u8,
        key_buf: []u8,
        val_buf: []u8,
    ) (error{ VLogCorrupted, UnsupportedFormatVersion })!ReadResult {
        if (record.len < entry.header_len) {
            return error.VLogCorrupted;
        }
        const h = try entry.decodeHeader(record[0..entry.header_len]);
        if (h.key_len > key_buf.len or h.val_len > val_buf.len) {
            return error.VLogCorrupted;
        }
        const key_end = entry.header_len + @as(usize, h.key_len);
        const value_end = std.math.add(usize, key_end, h.val_len) catch return error.VLogCorrupted;
        if (value_end > record.len or record.len - value_end < entry.crc_len) {
            return error.VLogCorrupted;
        }
        if (crc.crc32(record[entry.header_len..value_end]) != std.mem.readInt(
            u32,
            record[value_end..][0..entry.crc_len],
            .little,
        )) {
            return error.VLogCorrupted;
        }
        @memcpy(key_buf[0..h.key_len], record[entry.header_len..key_end]);
        @memcpy(val_buf[0..h.val_len], record[key_end..value_end]);
        return .{
            .seq = h.seq,
            .expire_at = h.expire_at,
            .key = key_buf[0..h.key_len],
            .value = val_buf[0..h.val_len],
        };
    }

    fn readInto(
        self: *Reader,
        buf: []u8,
        offset: u64,
    ) (error{VLogCorrupted} || Io.file.ReadPositionalError)!void {
        // Raw positional read: a short read is a VALUE here (n < len), not an
        // EOF error — that keeps UnexpectedEof out of every caller's set.
        const n = try self.file.readPositionalAll(self.io.backend, buf, offset);
        if (n != buf.len) {
            return error.VLogCorrupted; // torn under a visible pointer
        }
    }

    fn destroy(self: *Reader) void {
        self.file.close(self.io.backend);
        const holder: *Holder = @fieldParentPtr("data", self);
        self.allocator.destroy(holder);
    }

    pub const Holder = refcount.RefCounted(Reader, destroy);
};

test "reader: unaligned pointers, bit rot, and torn tails are VLogCorrupted" {
    const writer = @import("writer.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };

    var w = try writer.Writer.create(tmp.dir, io, 5, 1 << 20);
    const key = "abcdef";
    const val = "payload-xyz";
    _ = try w.append(
        io,
        7,
        0,
        key,
        val,
        null,
    );
    w.close(io); // release the write handle before the read-only open

    const h = try Reader.open(std.testing.allocator, tmp.dir, io, 5);
    defer h.release();
    var kbuf: [16]u8 = undefined;
    var vbuf: [64]u8 = undefined;

    try std.testing.expectError(
        error.VLogCorrupted,
        h.data.readAt(0, kbuf[0 .. key.len - 1], &vbuf),
    );
    try std.testing.expectError(
        error.VLogCorrupted,
        h.data.readAt(0, &kbuf, vbuf[0 .. val.len - 1]),
    );
    const r = try h.data.readAt(0, &kbuf, &vbuf);
    try std.testing.expectEqual(@as(u64, 7), r.seq);
    try std.testing.expectEqualStrings(key, r.key);
    try std.testing.expectEqualStrings(val, r.value);

    try std.testing.expectError(error.VLogCorrupted, h.data.readAt(1, &kbuf, &vbuf)); // unaligned

    // Bit rot in the value: header stays valid, entry CRC must catch it.
    const f = try tmp.dir.openFile(std.testing.io, "000005.vlog", .{ .mode = .read_write });
    try disk.pwriteAll(f, io, &.{0xFF}, entry.header_len + key.len);
    try std.testing.expectError(error.VLogCorrupted, h.data.readAt(0, &kbuf, &vbuf));

    // Cut the entry in half: the key read comes up short — damage, not EOF.
    try f.setLength(std.testing.io, entry.header_len + 2);
    f.close(std.testing.io);
    try std.testing.expectError(error.VLogCorrupted, h.data.readAt(0, &kbuf, &vbuf));
}

test "reader cache: owned records validate hits and reject undersized buffers" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 41, 1 << 20);
    defer w.close(io);

    const pointer = try w.append(
        io,
        7,
        0,
        "key",
        "value",
        null,
    );

    const holder = try Reader.open(a, tmp.dir, io, 41);
    defer holder.release();
    var cache = BlockCache.init(a, io, 4096);
    defer cache.deinit();

    var key: [8]u8 = undefined;
    var value: [16]u8 = undefined;
    const first = try holder.data.readAtCached(pointer.offset, &key, &value, &cache);
    try std.testing.expectEqualStrings("key", first.key);
    try std.testing.expectEqualStrings("value", first.value);

    // Only the actual record is retained, not output capacities or next bytes.
    try std.testing.expectEqual(@as(
        usize,
        entry.header_len + 3 + 5 + entry.crc_len,
    ), cache.stats().bytes);

    @memset(&key, 0);
    @memset(&value, 0);
    const second = try holder.data.readAtCached(pointer.offset, &key, &value, &cache);
    try std.testing.expectEqualStrings("value", second.value);
    try std.testing.expectEqual(@as(u64, 1), cache.stats().hits);

    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAtCached(pointer.offset, key[0..2], &value, &cache),
    );
    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAtCached(pointer.offset, &key, value[0..4], &cache),
    );
    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAtCached(1, &key, &value, &cache),
    );
    // Disk damage is observable on uncached reads, while verified immutable
    // cache bytes remain a snapshot until eviction or reopen.

    try disk.pwriteAll(w.file, io, "!", entry.header_len + 3);
    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAt(pointer.offset, &key, &value),
    );

    try std.testing.expectEqualStrings("value", (try holder.data.readAtCached(
        pointer.offset,
        &key,
        &value,
        &cache,
    )).value);
    // In-memory damage must still be detected on every cache hit.

    var held = cache.acquire(.{ .file_id = 41, .offset = pointer.offset }).?;
    @constCast(held.bytes())[entry.header_len + 3] ^= 1;
    held.release();

    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAtCached(pointer.offset, &key, &value, &cache),
    );
}

test "reader cache: admission failures remain successful verified reads" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 42, 1 << 20);
    defer w.close(io);
    const pointer = try w.append(
        io,
        1,
        0,
        "key",
        "value",
        null,
    );
    const holder = try Reader.open(a, tmp.dir, io, 42);
    defer holder.release();

    var key: [3]u8 = undefined;
    var value: [5]u8 = undefined;
    for (0..5) |fail_index| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        var cache = BlockCache.init(failing.allocator(), io, 4096);
        defer cache.deinit();

        const result = try holder.data.readAtCached(pointer.offset, &key, &value, &cache);
        try std.testing.expectEqualStrings("value", result.value);
        try std.testing.expectEqualStrings("value", (try holder.data.readAtCached(
            pointer.offset,
            &key,
            &value,
            &cache,
        )).value);
    }
}

test "reader cache: zero small and oversized admission keeps cache empty" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 43, 1 << 20);
    defer w.close(io);

    const small = try w.append(
        io,
        1,
        0,
        "k",
        "value",
        null,
    );

    const large_value: [8192]u8 = @splat('v');
    const large = try w.append(
        io,
        2,
        0,
        "k",
        &large_value,
        null,
    );

    const holder = try Reader.open(a, tmp.dir, io, 43);
    defer holder.release();

    var key: [1]u8 = undefined;
    var value: [8192]u8 = undefined;
    for ([_]usize{ 0, 8 }) |budget| {
        var cache = BlockCache.init(a, io, budget);
        defer cache.deinit();
        try std.testing.expectEqualStrings("value", (try holder.data.readAtCached(
            small.offset,
            &key,
            value[0..5],
            &cache,
        )).value);
        try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    }

    var cache = BlockCache.init(a, io, 8192);
    defer cache.deinit();
    const result = try holder.data.readAtCached(large.offset, &key, &value, &cache);
    try std.testing.expectEqualSlices(u8, &large_value, result.value);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
}

test "reader cache: medium records honor limits and detect cached corruption" {
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var writer = try @import("writer.zig").Writer.create(tmp.dir, io, 51, 1 << 20);
    defer writer.close(io);
    const payload = try a.alloc(u8, 65536);
    defer a.free(payload);
    for (payload, 0..) |*byte, i| {
        byte.* = @truncate(i * 13 + 7);
    }
    const pointer = try writer.append(
        io,
        1,
        0,
        "key",
        payload,
        null,
    );
    const holder = try Reader.open(a, tmp.dir, io, 51);
    defer holder.release();

    var key: [3]u8 = undefined;
    const output = try a.alloc(u8, payload.len);
    defer a.free(output);

    for ([_]usize{ 0, 8192, 256 * 1024 }) |limit| {
        var cache = BlockCache.init(a, io, 512 * 1024);
        defer cache.deinit();

        const result = try holder.data.readAtCachedLimit(
            pointer.offset,
            &key,
            output,
            &cache,
            limit,
        );
        try std.testing.expectEqualSlices(u8, payload, result.value);
        try std.testing.expectEqual(limit >= payload.len, cache.stats().bytes != 0);
        _ = try holder.data.readAtCachedLimit(pointer.offset, &key, output, &cache, limit);

        if (limit < payload.len) {
            try std.testing.expectEqual(@as(u64, 0), cache.stats().misses);
        }
        if (limit >= payload.len) {
            try std.testing.expectEqual(@as(u64, 1), cache.stats().hits);
            var held = cache.acquire(.{ .file_id = 51, .offset = pointer.offset }).?;
            @constCast(held.bytes())[entry.header_len + 3] ^= 1;
            held.release();
            try std.testing.expectError(error.VLogCorrupted, holder.data.readAtCachedLimit(
                pointer.offset,
                &key,
                output,
                &cache,
                limit,
            ));
        }
    }

    try writer.file.setLength(std.testing.io, entry.header_len + 3 + payload.len + entry.crc_len - 1);
    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAt(pointer.offset, &key, output),
    );
}

test "reader cache: medium allocation failure falls back to caller storage" {
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var writer = try @import("writer.zig").Writer.create(tmp.dir, io, 52, 1 << 20);
    defer writer.close(io);

    const payload: [16384]u8 = @splat(0x6d);
    const pointer = try writer.append(
        io,
        1,
        0,
        "key",
        &payload,
        null,
    );

    const holder = try Reader.open(a, tmp.dir, io, 52);
    defer holder.release();
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    holder.data.allocator = failing.allocator();
    defer holder.data.allocator = a;

    var cache = BlockCache.init(a, io, 128 * 1024);
    defer cache.deinit();

    var key: [3]u8 = undefined;
    var output: [payload.len]u8 = undefined;
    const result = try holder.data.readAtCached(pointer.offset, &key, &output, &cache);

    try std.testing.expectEqualSlices(u8, &payload, result.value);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
}

test "reader: vectored large records support exact and spare capacities and reject torn CRCs" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 77, 1 << 20);
    defer w.close(io);

    var payload: [12 * 1024]u8 = undefined;
    for (&payload, 0..) |*byte, i| {
        byte.* = @truncate(i *% 67 +% (i >> 4));
    }

    const pointer = try w.append(
        io,
        91,
        0,
        "key",
        &payload,
        null,
    );
    _ = try w.append(
        io,
        92,
        0,
        "next",
        &payload,
        null,
    );
    const holder = try Reader.open(std.testing.allocator, tmp.dir, io, 77);
    defer holder.release();
    var key: [3]u8 = undefined;
    var exact: [payload.len]u8 = undefined;
    const first = try holder.data.readAt(pointer.offset, &key, &exact);
    try std.testing.expectEqual(@as(u64, 91), first.seq);
    try std.testing.expectEqualStrings("key", first.key);
    try std.testing.expectEqualSlices(u8, &payload, first.value);
    var spare_key: [16]u8 = undefined;
    var spare: [payload.len + 4096]u8 = undefined;
    const second = try holder.data.readAt(pointer.offset, &spare_key, &spare);
    try std.testing.expectEqualStrings("key", second.key);
    try std.testing.expectEqualSlices(u8, &payload, second.value);
    try std.testing.expectError(error.VLogCorrupted, holder.data.readAt(
        pointer.offset,
        &key,
        exact[0 .. exact.len - 1],
    ));
    // The next record does not make an invalid first-record CRC acceptable.
    try disk.pwriteAll(
        w.file,
        io,
        &.{payload[0] ^ 0xff},
        pointer.offset + entry.header_len + key.len,
    );
    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAt(pointer.offset, &key, &exact),
    );
    try disk.pwriteAll(w.file, io, payload[0..1], pointer.offset + entry.header_len + key.len);
    const end = pointer.offset + entry.header_len + key.len + payload.len + entry.crc_len;
    try w.file.setLength(std.testing.io, end - 1);
    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAt(pointer.offset, &key, &exact),
    );
    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.readAt(pointer.offset, &spare_key, &spare),
    );
}

test "reader: positional vectors retain layout across short reads, empty slices, and EOF" {
    const Source = struct {
        bytes: []const u8,
        chunk_len: usize,
        fail_at: ?u64 = null,

        fn read(
            context: ?*anyopaque,
            _: disk.File,
            buffers: []const []u8,
            offset: u64,
        ) Io.file.ReadPositionalError!usize {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.fail_at) |fail_at| {
                if (offset >= fail_at) {
                    return error.InputOutput;
                }
            }
            if (offset >= self.bytes.len) {
                return 0;
            }
            var remaining = @min(self.chunk_len, self.bytes.len - @as(usize, @intCast(offset)));
            var copied: usize = 0;
            for (buffers) |buffer| {
                const count = @min(remaining, buffer.len);
                @memcpy(buffer[0..count], self.bytes[@intCast(offset + copied)..][0..count]);
                copied += count;
                remaining -= count;
                if (remaining == 0) {
                    break;
                }
            }
            return copied;
        }
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "vectors", .{});
    defer file.close(std.testing.io);

    var vtable = std.testing.io.vtable.*;
    vtable.fileReadPositional = Source.read;
    for ([_]usize{ 1, 3, 4, 16 }) |chunk_len| {
        var source = Source{ .bytes = "xxabcdefgh", .chunk_len = chunk_len };
        var reader = Reader{
            .allocator = std.testing.allocator,
            .io = .{ .backend = .{ .userdata = &source, .vtable = &vtable } },
            .file = file,
            .file_id = 0,
        };
        var first: [3]u8 = undefined;
        var last: [5]u8 = undefined;
        var empty: [0]u8 = .{};
        var buffers = [_][]u8{ &empty, &first, &empty, &last, &empty };
        try std.testing.expectEqual(@as(usize, 8), try reader.readVectors(&buffers, 2));
        try std.testing.expectEqualStrings("abc", &first);
        try std.testing.expectEqualStrings("defgh", &last);

        source.bytes = "xxabcdefg";
        buffers = .{ &empty, &first, &empty, &last, &empty };
        try std.testing.expectEqual(@as(usize, 7), try reader.readVectors(&buffers, 2));
        try std.testing.expectEqualStrings("abc", &first);
        try std.testing.expectEqualStrings("defg", last[0..4]);

        source.fail_at = 2;
        buffers = .{ &empty, &first, &empty, &last, &empty };
        try std.testing.expectError(error.InputOutput, reader.readVectors(&buffers, 2));
    }
}
