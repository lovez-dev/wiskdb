//! Byte-budgeted cache of immutable SST blocks, VLog records, and VLog pages.
//! Privately loaded pages track record validation; public raw pages revalidate.
//! Shared concurrent use requires an allocator that supports concurrent calls.

const std = @import("std");

const Io = @import("../io/io.zig").Io;
const lp = @import("../util/lock_profile.zig");
const vlog_format = @import("../vlog/format.zig");
const disk = @import("../io/io.zig");
const coding = @import("../util/coding.zig");
const Target = @import("../util/read_target.zig").Target;

pub const vlog_small_page_bytes = 8192;
pub const vlog_page_bytes = 65536;
const vlog_page_bitmap_bytes = 1024;
pub const vlog_page_allocation_bytes = vlog_page_bytes + vlog_page_bitmap_bytes;
const vlog_page_namespace: u64 = 1 << 63;

pub const Key = struct { file_id: u64, offset: u64 };

// Domains are private to this module. All route by Key and share the same
// shard LRU and retained-allocation budget.
const MapKey = struct {
    file_id: u64,
    offset: u64,
    domain: enum { raw, verified_vlog, checked_vlog_page, checked_vlog_page_small },

    fn raw(key: Key) MapKey {
        return .{ .file_id = key.file_id, .offset = key.offset, .domain = .raw };
    }

    fn verified(key: Key) MapKey {
        return .{ .file_id = key.file_id, .offset = key.offset, .domain = .verified_vlog };
    }

    fn checkedPage(key: Key) MapKey {
        return .{ .file_id = key.file_id, .offset = key.offset, .domain = .checked_vlog_page };
    }

    fn checkedPageSize(key: Key, size: usize) MapKey {
        var result = checkedPage(key);
        if (size == vlog_small_page_bytes) result.domain = .checked_vlog_page_small;
        return result;
    }
};

/// Immutable block bytes and their complete allocation, including any trailer.
/// allocator must remain valid until the cache releases this allocation.
pub const OwnedBytes = struct {
    data: []u8,
    allocation: []u8,
    allocator: std.mem.Allocator,
};

// A detached page is private again: no map entry or pin can observe its bytes.
// Preserve the complete allocation and its original allocator across replacement.
const DetachedPage = struct {
    entry: *Entry,
    owned: OwnedBytes,
};

const Entry = struct {
    key: MapKey,
    verified_header: ?vlog_format.Header = null,
    data: []u8,
    allocation: []u8,
    data_allocator: std.mem.Allocator,
    validation_checks: if (@import("builtin").is_test) std.atomic.Value(usize) else void =
        if (@import("builtin").is_test) .init(0) else {},
    // New pins require the shard mutex. A release publishes the end of data
    // access; removal holds the mutex and observes zero with acquire ordering.
    // This prevents resurrection after detachment while releases stay lock-free.
    refs: std.atomic.Value(usize) = .init(0),
    lru: std.DoublyLinkedList.Node = .{},
};

/// Owns one pin. Transfer between threads requires caller synchronization;
/// copying a handle does not acquire another pin. Release each pin exactly once.
pub const Handle = struct {
    cache: *Shard,
    entry: *Entry,

    pub fn bytes(self: Handle) []const u8 {
        return self.entry.data;
    }

    pub fn release(self: *Handle) void {
        const previous = self.entry.refs.fetchSub(1, .release);
        // The last decrement permits immediate reclamation by another thread.
        // Never touch the entry (or its cache) after publishing it.
        std.debug.assert(previous > 0);
        self.* = undefined;
    }
};

/// One immutable, fully checked record pin. Accessors expose only const slices;
/// callers must still match the requested identity before allocating a result.
pub const VerifiedVlogHandle = struct {
    pin: *opaque {},

    fn fromHandle(held: Handle) VerifiedVlogHandle {
        return .{ .pin = @ptrCast(held.entry) };
    }

    fn pinnedEntry(self: VerifiedVlogHandle) *Entry {
        return @ptrCast(@alignCast(self.pin));
    }

    pub fn header(self: VerifiedVlogHandle) vlog_format.Header {
        return self.pinnedEntry().verified_header.?;
    }

    pub fn record(self: VerifiedVlogHandle) []const u8 {
        return self.pinnedEntry().data;
    }

    pub fn key(self: VerifiedVlogHandle) []const u8 {
        return self.record()[vlog_format.header_len..][0..self.header().key_len];
    }

    pub fn value(self: VerifiedVlogHandle) []const u8 {
        const start = vlog_format.header_len + @as(usize, self.header().key_len);
        return self.record()[start..][0..self.header().val_len];
    }

    pub fn matches(self: VerifiedVlogHandle, expected_key: []const u8, value_len: usize) bool {
        return self.header().val_len == value_len and std.mem.eql(u8, self.key(), expected_key);
    }

    pub fn release(self: *VerifiedVlogHandle) void {
        const previous = self.pinnedEntry().refs.fetchSub(1, .release);
        // No entry access is permitted after the last pin is published.
        std.debug.assert(previous > 0);
        self.* = undefined;
    }
};

/// Pins a privately read immutable page. Each bit trusts only one aligned start,
/// after complete record CRC and request identity validation. Raw public APIs
/// cannot construct this domain or access its mutable validation bitmap.
pub const CheckedVlogPageHandle = struct {
    pin: *opaque {},

    fn fromHandle(held: Handle) CheckedVlogPageHandle {
        return .{ .pin = @ptrCast(held.entry) };
    }

    fn pinnedEntry(self: CheckedVlogPageHandle) *Entry {
        return @ptrCast(@alignCast(self.pin));
    }

    pub fn pinnedSize(self: CheckedVlogPageHandle) usize {
        return self.pinnedEntry().data.len;
    }
    pub fn readValue(
        self: CheckedVlogPageHandle,
        start: usize,
        expected_key: []const u8,
        value_len: usize,
        target: Target,
    ) ![]const u8 {
        const page_size = self.pinnedEntry().data.len;
        if (start >= page_size or start % vlog_format.entry_align != 0) {
            return error.VLogCorrupted;
        }
        const remaining = page_size - start;
        const payload_len = std.math.add(usize, expected_key.len, value_len) catch
            return error.VLogCorrupted;
        const length = std.math.add(
            usize,
            payload_len,
            vlog_format.header_len + vlog_format.crc_len,
        ) catch return error.VLogCorrupted;
        if (length > remaining) return error.VLogCorrupted;
        const pinned = self.pinnedEntry();
        const bytes = pinned.data[start..][0..length];
        const index = start / vlog_format.entry_align;
        const mask: u8 = @as(u8, 1) << @as(u3, @intCast(index % 8));
        comptime {
            std.debug.assert(@sizeOf(std.atomic.Value(u8)) == 1);
            std.debug.assert(@alignOf(std.atomic.Value(u8)) == 1);
        }
        const bit: *std.atomic.Value(u8) = @ptrCast(
            &pinned.allocation[page_size + index / 8],
        );
        if (bit.load(.acquire) & mask == 0) {
            if (comptime @import("builtin").is_test) {
                _ = pinned.validation_checks.fetchAdd(1, .monotonic);
            }
            const decoded = try vlog_format.decodeRecord(bytes);
            if (decoded.value.len != value_len or
                !std.mem.eql(u8, decoded.key, expected_key))
            {
                return error.VLogCorrupted;
            }
            _ = bit.fetchOr(mask, .release);
            return target.copy(decoded.value);
        }

        // The immutable header was validated at this exact start, not a neighbor.
        // Rebind every request before allocation, including a changed extent.
        const key_len = coding.getU32(bytes[24..28]);
        const actual_value_len = coding.getU32(bytes[28..32]);
        if (key_len != expected_key.len or actual_value_len != value_len) {
            return error.VLogCorrupted;
        }
        const key_end = vlog_format.header_len + expected_key.len;
        if (!std.mem.eql(u8, bytes[vlog_format.header_len..key_end], expected_key)) {
            return error.VLogCorrupted;
        }
        return target.copy(bytes[key_end..][0..value_len]);
    }

    /// Test-only instrumentation; it does not exist in production entry storage.
    pub fn testValidationChecks(self: CheckedVlogPageHandle) usize {
        if (comptime !@import("builtin").is_test) @compileError("test-only counter");
        return self.pinnedEntry().validation_checks.load(.monotonic);
    }

    pub fn release(self: *CheckedVlogPageHandle) void {
        const previous = self.pinnedEntry().refs.fetchSub(1, .release);
        // Reclamation may happen immediately; no access follows the decrement.
        std.debug.assert(previous > 0);
        self.* = undefined;
    }
};

pub const VlogHandle = union(enum) {
    raw: Handle,
    verified: VerifiedVlogHandle,
    checked_page: CheckedVlogPageHandle,
    page: Handle,

    pub fn release(self: *VlogHandle) void {
        switch (self.*) {
            inline else => |*held| held.release(),
        }
    }
};

test "block cache adaptive pages: effective shared budget and exact per-shard allocation limit" {
    const io = Io{ .backend = std.testing.io };
    for ([_]usize{ 0, 1, 8319, 8320, 66560, 100001 }) |capacity| {
        for ([_]usize{ 1, 2, 4, 16 }) |count| {
            var cache = BlockCache.initSharded(std.testing.allocator, io, capacity, count);
            defer cache.deinit();
            try std.testing.expectEqual(capacity, cache.capacityBytes());
        }
    }
    const key = Key{ .file_id = 1, .offset = vlog_page_namespace };
    var below = BlockCache.init(std.testing.allocator, io, 8319);
    defer below.deinit();
    try std.testing.expect(!below.canStore(key, 8320));
    var exact = BlockCache.init(std.testing.allocator, io, 8320);
    defer exact.deinit();
    try std.testing.expect(exact.canStore(key, 8320));
    try std.testing.expect(!exact.canStore(key, 66560));
}

test "block cache checked pages: sizes isolate same offset and charge exact allocations" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "sizes", .{ .read = true });
    defer file.close(io.backend);
    var bytes: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "first", &bytes);
    try disk.pwriteAll(file, io, &bytes, 0);
    var cache = BlockCache.init(std.testing.allocator, io, 3 * vlog_page_allocation_bytes);
    defer cache.deinit();
    const key = Key{ .file_id = 8, .offset = vlog_page_namespace };
    var large = try cache.loadVlogPageSized(key, file, io, vlog_page_bytes);
    defer large.release();
    _ = testVlogRecord(2, "key", "other", &bytes);
    try disk.pwriteAll(file, io, &bytes, 0);
    var small = try cache.loadVlogPageSized(key, file, io, vlog_small_page_bytes);
    defer small.release();
    try std.testing.expect(large.pin != small.pin);
    try std.testing.expectEqual(@as(usize, 66560 + 8320), cache.stats().bytes);
    var out: [5]u8 = undefined;
    for (0..2) |_| {
        try std.testing.expectEqualStrings("first", try large.readValue(
            0,
            "key",
            5,
            .{ .buffer = &out },
        ));
        try std.testing.expectEqualStrings("other", try small.readValue(
            0,
            "key",
            5,
            .{ .buffer = &out },
        ));
    }
    try std.testing.expectEqual(@as(usize, 1), large.testValidationChecks());
    try std.testing.expectEqual(@as(usize, 1), small.testValidationChecks());
    for ([_]usize{ vlog_small_page_bytes, vlog_page_bytes }) |size| {
        var selected = cache.acquireVlogSized(.{ .file_id = 8, .offset = 0 }, key, size).?;
        defer selected.release();
        try std.testing.expectEqual(size, selected.checked_page.pinnedSize());
    }
    cache.invalidateFile(8);
    try std.testing.expectEqualStrings("first", try large.readValue(
        0,
        "key",
        5,
        .{ .buffer = &out },
    ));
}

test "block cache checked pages: private domains isolate raw aliases and validate each start" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    var outer_value: [256]u8 = @splat(0);
    _ = testVlogRecord(2, "n", "v", outer_value[25..]);
    _ = testVlogRecord(1, "key", &outer_value, &page);
    _ = testVlogRecord(3, "bad", "broken", page[512..]);
    page[512 + vlog_format.header_len + 3] ^= 1;
    _ = testVlogRecord(4, "two", "second", page[1024..]);
    try disk.pwriteAll(file, io, &page, 0);
    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes * 2);
    defer cache.deinit();
    const key = Key{ .file_id = 7, .offset = vlog_page_namespace };
    var raw = try cache.insertCopy(key, &page);
    var loaded = try cache.loadVlogPage(key, file, io);
    defer loaded.release();
    const pinned = loaded.pinnedEntry();
    try std.testing.expectEqual(@as(usize, vlog_page_bytes), pinned.data.len);
    try std.testing.expectEqual(@as(usize, vlog_page_allocation_bytes), pinned.allocation.len);
    try std.testing.expectEqual(@as(usize, 0), pinned.validation_checks.load(.monotonic));
    // Mutable external aliases remain raw and cannot expose the private bitmap.
    @constCast(raw.bytes())[vlog_format.header_len + 3] ^= 1;
    raw.release();
    var selected = cache.acquireVlog(.{ .file_id = 7, .offset = 0 }, key).?;
    try std.testing.expectEqual(.checked_page, std.meta.activeTag(selected));
    selected.release();
    raw = cache.acquire(key).?;
    try std.testing.expectEqual(.raw, raw.entry.key.domain);
    raw.release();
    var output: [256]u8 = undefined;
    _ = try loaded.readValue(0, "key", 256, .{ .buffer = &output });
    _ = try loaded.readValue(0, "key", 256, .{ .buffer = &output });
    try std.testing.expectEqualSlices(u8, &outer_value, &output);
    try std.testing.expectEqual(@as(usize, 1), pinned.validation_checks.load(.monotonic));
    // Even a valid nested record must establish its own start bit.
    try std.testing.expectEqualStrings("v", try loaded.readValue(64, "n", 1, .{ .buffer = &output }));
    try std.testing.expectEqual(@as(usize, 2), pinned.validation_checks.load(.monotonic));
    for (0..2) |_| {
        try std.testing.expectError(error.VLogCorrupted, loaded.readValue(
            512,
            "bad",
            6,
            .{ .buffer = &output },
        ));
    }
    try std.testing.expectEqual(@as(usize, 4), pinned.validation_checks.load(.monotonic));
    try std.testing.expectEqualStrings("second", try loaded.readValue(
        1024,
        "two",
        6,
        .{ .buffer = &output },
    ));
    try std.testing.expectEqual(@as(usize, 5), pinned.validation_checks.load(.monotonic));
}

test "block cache checked pages: identity and range checks precede allocation on trusted hits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    _ = testVlogRecord(2, "other", "second", page[64..]);
    try disk.pwriteAll(file, io, &page, 0);
    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer cache.deinit();
    var held = try cache.loadVlogPage(.{ .file_id = 1, .offset = vlog_page_namespace }, file, io);
    defer held.release();
    var output: [5]u8 = undefined;
    _ = try held.readValue(0, "key", 5, .{ .buffer = &output });
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    for ([_]usize{ 0, 4, 6, std.math.maxInt(usize) }) |length| {
        try std.testing.expectError(error.VLogCorrupted, held.readValue(
            0,
            "key",
            length,
            .{ .allocator = failing.allocator() },
        ));
    }
    for ([_][]const u8{ "bad", "", "longer" }) |key| {
        try std.testing.expectError(error.VLogCorrupted, held.readValue(
            0,
            key,
            5,
            .{ .allocator = failing.allocator() },
        ));
    }
    for ([_]usize{ 1, vlog_page_bytes - 8, vlog_page_bytes, std.math.maxInt(usize) }) |start| {
        try std.testing.expectError(error.VLogCorrupted, held.readValue(
            start,
            "key",
            5,
            .{ .allocator = failing.allocator() },
        ));
    }
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectError(error.OutOfMemory, held.readValue(
        64,
        "other",
        6,
        .{ .allocator = failing.allocator() },
    ));
    try std.testing.expect(failing.has_induced_failure);
    const checks = held.pinnedEntry().validation_checks.load(.monotonic);
    var larger: [6]u8 = undefined;
    try std.testing.expectEqualStrings("second", try held.readValue(
        64,
        "other",
        6,
        .{ .buffer = &larger },
    ));
    try std.testing.expectEqual(checks, held.pinnedEntry().validation_checks.load(.monotonic));
    try std.testing.expectError(error.BufferTooSmall, held.readValue(
        64,
        "other",
        6,
        .{ .buffer = &output },
    ));
}

test "block cache checked pages: duplicate loads retain winner bitmap and shared allocation budget" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    _ = testVlogRecord(2, "next", "second", page[64..]);
    try disk.pwriteAll(file, io, &page, 0);
    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer cache.deinit();
    const key = Key{ .file_id = 9, .offset = vlog_page_namespace };
    try std.testing.expect(!cache.canStore(key, vlog_page_allocation_bytes + 1));
    var held = try cache.loadVlogPage(key, file, io);
    var output: [6]u8 = undefined;
    _ = try held.readValue(0, "key", 5, .{ .buffer = &output });
    const winner = held.pinnedEntry();
    var duplicate = try cache.loadVlogPage(key, file, io);
    try std.testing.expectEqual(winner, duplicate.pinnedEntry());
    try std.testing.expectEqual(@as(usize, 1), winner.validation_checks.load(.monotonic));
    _ = try duplicate.readValue(0, "key", 5, .{ .buffer = &output });
    _ = try duplicate.readValue(64, "next", 6, .{ .buffer = &output });
    try std.testing.expectEqual(@as(usize, 2), winner.validation_checks.load(.monotonic));
    try std.testing.expectEqual(@as(usize, vlog_page_allocation_bytes), cache.stats().bytes);
    duplicate.release();
    // File invalidation cannot reclaim the still-pinned private page.
    cache.invalidateFile(9);
    try std.testing.expectEqual(@as(usize, vlog_page_allocation_bytes), cache.stats().bytes);
    held.release();
    cache.invalidateFile(9);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    var fresh = try cache.loadVlogPage(key, file, io);
    try std.testing.expectEqual(@as(usize, 0), fresh.pinnedEntry().validation_checks.load(.monotonic));
    fresh.release();
    // A regular raw insertion competes for the same retained-allocation budget.
    var raw = try cache.insertCopy(.{ .file_id = 10, .offset = 0 }, "raw");
    raw.release();
    try std.testing.expectEqual(@as(usize, 3), cache.stats().bytes);
    try std.testing.expect(cache.acquireVlog(.{ .file_id = 9, .offset = 0 }, key) == null);
}

test "block cache small checked pages: recycle private allocation and reset all validation bits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "pages", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_small_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "old", "first", &page);
    try disk.pwriteAll(file, io, &page, 0);
    _ = testVlogRecord(2, "new", "other", &page);
    try disk.pwriteAll(file, io, &page, vlog_small_page_bytes);
    var cache = BlockCache.init(std.testing.allocator, io, (vlog_small_page_bytes + vlog_small_page_bytes / 64));
    defer cache.deinit();
    const old_key = Key{ .file_id = 1, .offset = vlog_page_namespace };
    const new_key = Key{ .file_id = 1, .offset = vlog_page_namespace | vlog_small_page_bytes };
    var first = try cache.loadVlogPageSized(old_key, file, io, vlog_small_page_bytes);
    var output: [5]u8 = undefined;
    _ = try first.readValue(0, "old", 5, .{ .buffer = &output });
    const address = @intFromPtr(first.pinnedEntry().allocation.ptr);
    @memset(first.pinnedEntry().allocation[vlog_small_page_bytes..], 0xff);
    first.release();

    var next = try cache.loadVlogPageSized(new_key, file, io, vlog_small_page_bytes);
    try std.testing.expectEqual(address, @intFromPtr(next.pinnedEntry().allocation.ptr));
    try std.testing.expectEqual(@as(usize, (vlog_small_page_bytes + vlog_small_page_bytes / 64)), cache.stats().bytes);
    try std.testing.expectEqual(@as(u64, 1), cache.stats().evictions);
    try std.testing.expect(cache.acquireVlogSized(.{ .file_id = 1, .offset = 0 }, old_key, vlog_small_page_bytes) == null);
    for (next.pinnedEntry().allocation[vlog_small_page_bytes..]) |byte| {
        try std.testing.expectEqual(@as(u8, 0), byte);
    }
    try std.testing.expectEqualStrings("other", try next.readValue(
        0,
        "new",
        5,
        .{ .buffer = &output },
    ));
    try std.testing.expectEqual(@as(usize, 1), next.testValidationChecks());
    next.release();

    // A corrupt record at the same start must not inherit the previous trust bit.
    page[vlog_format.header_len + 3] ^= 1;
    try disk.pwriteAll(file, io, &page, 2 * vlog_small_page_bytes);
    var corrupt = try cache.loadVlogPageSized(.{
        .file_id = 1,
        .offset = vlog_page_namespace | (2 * vlog_small_page_bytes),
    }, file, io, vlog_small_page_bytes);
    defer corrupt.release();
    try std.testing.expectEqual(address, @intFromPtr(corrupt.pinnedEntry().allocation.ptr));
    try std.testing.expectError(error.VLogCorrupted, corrupt.readValue(
        0,
        "new",
        5,
        .{ .buffer = &output },
    ));
    try std.testing.expectEqual(@as(usize, 1), corrupt.testValidationChecks());
}

test "block cache small checked pages: recycled failures free actual owner and never publish" {
    const CountingAllocator = @import("../util/counting_allocator.zig").CountingAllocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_small_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    try disk.pwriteAll(file, io, &page, 0);
    for ([_]bool{ false, true }) |fail_entry_allocation| {
        var owner = CountingAllocator{ .parent = std.testing.allocator };
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var cache = BlockCache.init(failing.allocator(), io, (vlog_small_page_bytes + vlog_small_page_bytes / 64));
        defer cache.deinit();
        const allocation = try owner.allocator().alloc(u8, (vlog_small_page_bytes + vlog_small_page_bytes / 64));
        @memcpy(allocation[0..vlog_small_page_bytes], &page);
        @memset(allocation[vlog_small_page_bytes..], 0);
        var first = try cache.shards[0].insertDomainOwned(.checkedPageSize(.{
            .file_id = 1,
            .offset = vlog_page_namespace,
        }, vlog_small_page_bytes), .{
            .data = allocation[0..vlog_small_page_bytes],
            .allocation = allocation,
            .allocator = owner.allocator(),
        }, null);
        first.release();
        const next_key = Key{ .file_id = 2, .offset = vlog_page_namespace |
            @as(u64, if (fail_entry_allocation) 0 else vlog_small_page_bytes) };
        if (fail_entry_allocation) {
            failing.fail_index = failing.alloc_index;
            try std.testing.expectError(error.OutOfMemory, cache.loadVlogPageSized(next_key, file, io, vlog_small_page_bytes));
            try std.testing.expect(failing.has_induced_failure);
        } else {
            try std.testing.expectError(error.UnexpectedEof, cache.loadVlogPageSized(next_key, file, io, vlog_small_page_bytes));
        }
        try std.testing.expectEqual(@as(usize, 0), owner.stats().allocated_bytes);
        try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
        try std.testing.expect(cache.acquireVlogSized(.{ .file_id = 2, .offset = 0 }, next_key, vlog_small_page_bytes) == null);
    }
}

test "block cache checked pages: recycle private allocation and reset all validation bits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "pages", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "old", "first", &page);
    try disk.pwriteAll(file, io, &page, 0);
    _ = testVlogRecord(2, "new", "other", &page);
    try disk.pwriteAll(file, io, &page, vlog_page_bytes);
    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer cache.deinit();
    const old_key = Key{ .file_id = 1, .offset = vlog_page_namespace };
    const new_key = Key{ .file_id = 1, .offset = vlog_page_namespace | vlog_page_bytes };
    var first = try cache.loadVlogPage(old_key, file, io);
    var output: [5]u8 = undefined;
    _ = try first.readValue(0, "old", 5, .{ .buffer = &output });
    const address = @intFromPtr(first.pinnedEntry().allocation.ptr);
    @memset(first.pinnedEntry().allocation[vlog_page_bytes..], 0xff);
    first.release();

    var next = try cache.loadVlogPage(new_key, file, io);
    try std.testing.expectEqual(address, @intFromPtr(next.pinnedEntry().allocation.ptr));
    try std.testing.expectEqual(@as(usize, vlog_page_allocation_bytes), cache.stats().bytes);
    try std.testing.expectEqual(@as(u64, 1), cache.stats().evictions);
    try std.testing.expect(cache.acquireVlog(.{ .file_id = 1, .offset = 0 }, old_key) == null);
    for (next.pinnedEntry().allocation[vlog_page_bytes..]) |byte| {
        try std.testing.expectEqual(@as(u8, 0), byte);
    }
    try std.testing.expectEqualStrings("other", try next.readValue(
        0,
        "new",
        5,
        .{ .buffer = &output },
    ));
    try std.testing.expectEqual(@as(usize, 1), next.testValidationChecks());
    next.release();

    // A corrupt record at the same start must not inherit the previous trust bit.
    page[vlog_format.header_len + 3] ^= 1;
    try disk.pwriteAll(file, io, &page, 2 * vlog_page_bytes);
    var corrupt = try cache.loadVlogPage(.{
        .file_id = 1,
        .offset = vlog_page_namespace | (2 * vlog_page_bytes),
    }, file, io);
    defer corrupt.release();
    try std.testing.expectEqual(address, @intFromPtr(corrupt.pinnedEntry().allocation.ptr));
    try std.testing.expectError(error.VLogCorrupted, corrupt.readValue(
        0,
        "new",
        5,
        .{ .buffer = &output },
    ));
    try std.testing.expectEqual(@as(usize, 1), corrupt.testValidationChecks());
}

test "block cache checked pages: pinned pages and other domains cannot be recycled" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "pages", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    try disk.pwriteAll(file, io, &page, 0);
    try disk.pwriteAll(file, io, &page, vlog_page_bytes);
    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer cache.deinit();
    const key = Key{ .file_id = 1, .offset = vlog_page_namespace };
    var held = try cache.loadVlogPage(key, file, io);
    defer held.release();
    const address = held.pinnedEntry().allocation.ptr;
    var other = try cache.loadVlogPage(.{
        .file_id = 1,
        .offset = vlog_page_namespace | vlog_page_bytes,
    }, file, io);
    try std.testing.expect(address != other.pinnedEntry().allocation.ptr);
    try std.testing.expectEqual(@as(usize, 2 * vlog_page_allocation_bytes), cache.stats().bytes);
    var output: [5]u8 = undefined;
    try std.testing.expectEqualStrings("value", try held.readValue(
        0,
        "key",
        5,
        .{ .buffer = &output },
    ));
    other.release();
    cache.invalidateFile(1);
    try std.testing.expectEqual(@as(usize, vlog_page_allocation_bytes), cache.stats().bytes);

    const shard = &cache.shards[0];
    shard.capacity = 3 * vlog_page_allocation_bytes;
    const raw_bytes = try std.testing.allocator.alloc(u8, vlog_page_allocation_bytes);
    @memset(raw_bytes, 0);
    var raw = try cache.insertOwned(.{ .file_id = 2, .offset = 0 }, .{
        .data = raw_bytes,
        .allocation = raw_bytes,
        .allocator = std.testing.allocator,
    });
    raw.release();
    var storage: [128]u8 = undefined;
    const record = testVlogRecord(2, "key", "value", &storage);
    var verified = try cache.insertVerifiedVlogCopy(.{ .file_id = 3, .offset = 0 }, record);
    verified.release();
    shard.mutex.lockUncancelable(io);
    const detached = shard.takeReusableCheckedPageLocked();
    shard.mutex.unlock(io);
    try std.testing.expect(detached == null);
}

test "block cache checked pages: recycling stops at the first unpinned global victim" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    try disk.pwriteAll(file, io, &page, 0);

    for ([_]bool{ false, true }) |verified| {
        for ([_]bool{ false, true }) |keep_pinned| {
            var cache = BlockCache.init(std.testing.allocator, io, 2 * vlog_page_allocation_bytes);
            defer cache.deinit();
            const oldest_key = Key{ .file_id = 2, .offset = 0 };
            var storage: [128]u8 = undefined;
            const record = testVlogRecord(2, "old", "record", &storage);
            var oldest: ?VlogHandle = if (verified)
                .{ .verified = try cache.insertVerifiedVlogCopy(oldest_key, record) }
            else
                .{ .raw = try cache.insertCopy(oldest_key, record) };
            defer if (oldest) |*held| held.release();
            if (!keep_pinned) {
                oldest.?.release();
                oldest = null;
            }

            const page_key = Key{ .file_id = 1, .offset = vlog_page_namespace };
            var loaded = try cache.loadVlogPage(page_key, file, io);
            const checked = loaded.pinnedEntry();
            loaded.release();
            const shard = &cache.shards[0];
            const oldest_map_key = if (verified)
                MapKey.verified(oldest_key)
            else
                MapKey.raw(oldest_key);
            const before = cache.stats();
            const detached = blk: {
                shard.mutex.lockUncancelable(io);
                defer shard.mutex.unlock(io);
                const first: *Entry = @fieldParentPtr("lru", shard.lru.last.?);
                try std.testing.expectEqual(oldest_map_key, first.key);
                break :blk shard.takeReusableCheckedPageLocked();
            };
            defer if (detached) |owned| {
                shard.allocator.destroy(owned.entry);
                owned.owned.allocator.free(owned.owned.allocation);
            };

            if (keep_pinned) {
                // A pinned oldest entry cannot be evicted, so the page is the
                // same next eligible victim that normal eviction would select.
                try std.testing.expect(detached != null);
                try std.testing.expectEqual(checked, detached.?.entry);
                try std.testing.expect(shard.map.get(.checkedPage(page_key)) == null);
                try std.testing.expectEqual(
                    before.bytes - vlog_page_allocation_bytes,
                    cache.stats().bytes,
                );
                try std.testing.expectEqual(before.evictions + 1, cache.stats().evictions);
            } else {
                try std.testing.expect(detached == null);
                try std.testing.expectEqual(checked, shard.map.get(.checkedPage(page_key)).?);
                try std.testing.expectEqual(before.bytes, cache.stats().bytes);
                try std.testing.expectEqual(before.evictions, cache.stats().evictions);
            }
            try std.testing.expect(shard.map.contains(oldest_map_key));
        }
    }
}

test "block cache checked pages: budget pressure evicts the oldest domain before a newer page" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "pages", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    try disk.pwriteAll(file, io, &page, 0);
    try disk.pwriteAll(file, io, &page, vlog_page_bytes);
    var value: [vlog_page_allocation_bytes - vlog_format.header_len - vlog_format.crc_len - 3]u8 =
        @splat(7);
    var storage: [vlog_page_allocation_bytes]u8 = undefined;
    const record = testVlogRecord(2, "old", &value, &storage);
    try std.testing.expectEqual(vlog_page_allocation_bytes, record.len);

    for ([_]bool{ false, true }) |verified| {
        var cache = BlockCache.init(std.testing.allocator, io, 2 * vlog_page_allocation_bytes);
        defer cache.deinit();
        const oldest_key = Key{ .file_id = 2, .offset = 0 };
        var oldest: VlogHandle = if (verified)
            .{ .verified = try cache.insertVerifiedVlogCopy(oldest_key, record) }
        else
            .{ .raw = try cache.insertCopy(oldest_key, record) };
        oldest.release();
        const first_key = Key{ .file_id = 1, .offset = vlog_page_namespace };
        const next_key = Key{ .file_id = 1, .offset = vlog_page_namespace | vlog_page_bytes };
        var first = try cache.loadVlogPage(first_key, file, io);
        const retained = first.pinnedEntry();
        first.release();
        try std.testing.expectEqual(2 * vlog_page_allocation_bytes, cache.stats().bytes);

        // loadVlogPage must decline recycling and let normal insertion evict the
        // oldest raw or verified allocation, retaining the newer checked page.
        var next = try cache.loadVlogPage(next_key, file, io);
        defer next.release();
        const shard = &cache.shards[0];
        const oldest_map_key = if (verified)
            MapKey.verified(oldest_key)
        else
            MapKey.raw(oldest_key);
        try std.testing.expect(!shard.map.contains(oldest_map_key));
        try std.testing.expectEqual(retained, shard.map.get(.checkedPage(first_key)).?);
        try std.testing.expectEqual(2 * vlog_page_allocation_bytes, cache.stats().bytes);
        try std.testing.expectEqual(@as(u64, 1), cache.stats().evictions);
        var found = cache.acquireVlog(.{ .file_id = 1, .offset = 0 }, first_key).?;
        defer found.release();
        var output: [5]u8 = undefined;
        try std.testing.expectEqualStrings("value", try found.checked_page.readValue(
            0,
            "key",
            5,
            .{ .buffer = &output },
        ));
        try std.testing.expectEqualStrings("value", try next.readValue(
            0,
            "key",
            5,
            .{ .buffer = &output },
        ));
    }
}

test "block cache checked pages: recycled failures free actual owner and never publish" {
    const CountingAllocator = @import("../util/counting_allocator.zig").CountingAllocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    try disk.pwriteAll(file, io, &page, 0);
    for ([_]bool{ false, true }) |fail_entry_allocation| {
        var owner = CountingAllocator{ .parent = std.testing.allocator };
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var cache = BlockCache.init(failing.allocator(), io, vlog_page_allocation_bytes);
        defer cache.deinit();
        const allocation = try owner.allocator().alloc(u8, vlog_page_allocation_bytes);
        @memcpy(allocation[0..vlog_page_bytes], &page);
        @memset(allocation[vlog_page_bytes..], 0);
        var first = try cache.shards[0].insertDomainOwned(.checkedPage(.{
            .file_id = 1,
            .offset = vlog_page_namespace,
        }), .{
            .data = allocation[0..vlog_page_bytes],
            .allocation = allocation,
            .allocator = owner.allocator(),
        }, null);
        first.release();
        const next_key = Key{ .file_id = 2, .offset = vlog_page_namespace |
            @as(u64, if (fail_entry_allocation) 0 else vlog_page_bytes) };
        if (fail_entry_allocation) {
            failing.fail_index = failing.alloc_index;
            try std.testing.expectError(error.OutOfMemory, cache.loadVlogPage(next_key, file, io));
            try std.testing.expect(failing.has_induced_failure);
        } else {
            try std.testing.expectError(error.UnexpectedEof, cache.loadVlogPage(next_key, file, io));
        }
        try std.testing.expectEqual(@as(usize, 0), owner.stats().allocated_bytes);
        try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
        try std.testing.expect(cache.acquireVlog(.{ .file_id = 2, .offset = 0 }, next_key) == null);
    }
}

test "block cache checked pages: failed reads after recycling leave no published page" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    const write_only = try tmp.dir.createFile(io.backend, "unreadable", .{});
    defer write_only.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    try disk.pwriteAll(file, io, &page, 0);
    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer cache.deinit();
    var held = try cache.loadVlogPage(.{
        .file_id = 1,
        .offset = vlog_page_namespace,
    }, file, io);
    held.release();
    const next = Key{ .file_id = 2, .offset = vlog_page_namespace };
    if (cache.loadVlogPage(next, write_only, io)) |loaded| {
        var unexpected = loaded;
        unexpected.release();
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expect(err != error.UnexpectedEof);
    }
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    try std.testing.expectEqual(@as(u64, 1), cache.stats().evictions);
    try std.testing.expect(cache.acquireVlog(.{ .file_id = 2, .offset = 0 }, next) == null);
}

test "block cache checked pages: recycled duplicate loser preserves winner bits and owner" {
    const CountingAllocator = @import("../util/counting_allocator.zig").CountingAllocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    try disk.pwriteAll(file, io, &page, 0);
    var owner = CountingAllocator{ .parent = std.testing.allocator };
    var cache = BlockCache.init(std.testing.allocator, io, 2 * vlog_page_allocation_bytes);
    defer cache.deinit();
    const key = Key{ .file_id = 1, .offset = vlog_page_namespace };
    var winner = try cache.loadVlogPage(key, file, io);
    defer winner.release();
    var output: [5]u8 = undefined;
    _ = try winner.readValue(0, "key", 5, .{ .buffer = &output });
    const allocation = try owner.allocator().alloc(u8, vlog_page_allocation_bytes);
    @memcpy(allocation[0..vlog_page_bytes], &page);
    @memset(allocation[vlog_page_bytes..], 0);
    const shard = &cache.shards[0];
    var candidate = try shard.insertDomainOwned(.checkedPage(.{
        .file_id = 2,
        .offset = vlog_page_namespace,
    }), .{
        .data = allocation[0..vlog_page_bytes],
        .allocation = allocation,
        .allocator = owner.allocator(),
    }, null);
    candidate.release();
    shard.mutex.lockUncancelable(io);
    const detached = shard.takeReusableCheckedPageLocked().?;
    shard.mutex.unlock(io);
    shard.allocator.destroy(detached.entry);
    // Simulate a competing publication after detachment but before insertion.
    var duplicate = try shard.insertDomainOwned(.checkedPage(key), detached.owned, null);
    defer duplicate.release();
    try std.testing.expectEqual(winner.pinnedEntry(), duplicate.entry);
    try std.testing.expectEqual(@as(usize, 0), owner.stats().allocated_bytes);
    try std.testing.expectEqual(@as(usize, vlog_page_allocation_bytes), cache.stats().bytes);
    _ = try winner.readValue(0, "key", 5, .{ .buffer = &output });
    try std.testing.expectEqual(@as(usize, 1), winner.testValidationChecks());
}

test "block cache checked pages: admission validates namespace and frees failed private reads" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var empty = BlockCache.init(failing.allocator(), io, vlog_page_allocation_bytes);
    defer empty.deinit();
    for ([_]u64{ 0, vlog_page_namespace | 8, vlog_page_namespace | (@as(u64, 1) << 32) }) |offset| {
        try std.testing.expectError(error.VLogCorrupted, empty.loadVlogPage(
            .{ .file_id = 1, .offset = offset },
            file,
            io,
        ));
    }
    try std.testing.expect(!failing.has_induced_failure);
    const key = Key{ .file_id = 1, .offset = vlog_page_namespace };
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    var short_cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer short_cache.deinit();
    try std.testing.expectError(error.UnexpectedEof, short_cache.loadVlogPage(key, file, io));
    try std.testing.expectEqual(@as(usize, 0), short_cache.stats().bytes);
    try disk.pwriteAll(file, io, &page, 0);
    for (0..5) |fail_index| {
        var oom = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        var cache = BlockCache.init(oom.allocator(), io, vlog_page_allocation_bytes);
        defer cache.deinit();
        if (cache.loadVlogPage(key, file, io)) |loaded| {
            var held = loaded;
            held.release();
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
        }
    }
}

test "block cache checked pages: concurrent validation pins survive eviction and invalidation" {
    const Context = struct {
        cache: *BlockCache,
        file: disk.File,
        io: Io,
        start: *std.atomic.Value(bool),
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            self.check() catch |err| {
                self.failure = err;
            };
        }

        fn check(self: *@This()) !void {
            while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
            for (0..64) |i| {
                var held = try self.cache.loadVlogPage(
                    .{
                        .file_id = 9,
                        .offset = vlog_page_namespace | @as(u64, (i % 2) * vlog_page_bytes),
                    },
                    self.file,
                    self.io,
                );
                defer held.release();
                var output: [5]u8 = undefined;
                try std.testing.expectEqualStrings("value", try held.readValue(
                    0,
                    "key",
                    5,
                    .{ .buffer = &output },
                ));
                // Starts 0 and 48 share one bitmap byte; atomic ORs must retain both.
                try std.testing.expectEqualStrings("other", try held.readValue(
                    48,
                    "two",
                    5,
                    .{ .buffer = &output },
                ));
                self.cache.invalidateFile(9);
                var raw = try self.cache.insertCopy(.{ .file_id = 10, .offset = i }, "evict");
                raw.release();
                try std.testing.expectEqualStrings("value", try held.readValue(
                    0,
                    "key",
                    5,
                    .{ .buffer = &output },
                ));
            }
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    _ = testVlogRecord(2, "two", "other", page[48..]);
    try disk.pwriteAll(file, io, &page, 0);
    try disk.pwriteAll(file, io, &page, vlog_page_bytes);
    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer cache.deinit();
    var start = std.atomic.Value(bool).init(false);
    var contexts: [4]Context = undefined;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    {
        defer {
            start.store(true, .release);
            for (threads[0..started]) |thread| thread.join();
        }
        for (&contexts, 0..) |*context, i| {
            context.* = .{ .cache = &cache, .file = file, .io = io, .start = &start };
            threads[i] = try std.Thread.spawn(.{}, Context.run, .{context});
            started += 1;
        }
    }
    for (contexts) |context| if (context.failure) |err| return err;
    cache.invalidateFile(9);
    cache.invalidateFile(10);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    try std.testing.expect(cache.stats().evictions > 0);
}

test "block cache mixed checked pages: concurrent validation pins survive eviction and invalidation" {
    const Context = struct {
        cache: *BlockCache,
        file: disk.File,
        io: Io,
        start: *std.atomic.Value(bool),
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            self.check() catch |err| {
                self.failure = err;
            };
        }

        fn check(self: *@This()) !void {
            while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
            for (0..64) |i| {
                const size: usize = if (i % 2 == 0) vlog_small_page_bytes else vlog_page_bytes;
                var held = try self.cache.loadVlogPageSized(
                    .{
                        .file_id = 9,
                        .offset = vlog_page_namespace | @as(u64, (i % 2) * vlog_page_bytes),
                    },
                    self.file,
                    self.io,
                    size,
                );
                defer held.release();
                var output: [5]u8 = undefined;
                try std.testing.expectEqualStrings("value", try held.readValue(
                    0,
                    "key",
                    5,
                    .{ .buffer = &output },
                ));
                // Starts 0 and 48 share one bitmap byte; atomic ORs must retain both.
                try std.testing.expectEqualStrings("other", try held.readValue(
                    48,
                    "two",
                    5,
                    .{ .buffer = &output },
                ));
                self.cache.invalidateFile(9);
                var raw = try self.cache.insertCopy(.{ .file_id = 10, .offset = i }, "evict");
                raw.release();
                try std.testing.expectEqualStrings("value", try held.readValue(
                    0,
                    "key",
                    5,
                    .{ .buffer = &output },
                ));
            }
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var page: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &page);
    _ = testVlogRecord(2, "two", "other", page[48..]);
    try disk.pwriteAll(file, io, &page, 0);
    try disk.pwriteAll(file, io, &page, vlog_page_bytes);
    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer cache.deinit();
    var start = std.atomic.Value(bool).init(false);
    var contexts: [4]Context = undefined;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    {
        defer {
            start.store(true, .release);
            for (threads[0..started]) |thread| thread.join();
        }
        for (&contexts, 0..) |*context, i| {
            context.* = .{ .cache = &cache, .file = file, .io = io, .start = &start };
            threads[i] = try std.Thread.spawn(.{}, Context.run, .{context});
            started += 1;
        }
    }
    for (contexts) |context| if (context.failure) |err| return err;
    cache.invalidateFile(9);
    cache.invalidateFile(10);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    try std.testing.expect(cache.stats().evictions > 0);
}

test "block cache checked pages: sharded choices preserve priority lock and hit accounting" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    var bytes: [vlog_page_bytes]u8 = @splat(0);
    _ = testVlogRecord(1, "key", "value", &bytes);
    try disk.pwriteAll(file, io, &bytes, 0);
    for ([_]usize{ 1, 4 }) |count| {
        var cache = BlockCache.initSharded(
            std.testing.allocator,
            io,
            vlog_page_allocation_bytes * count * 2,
            count,
        );
        defer cache.deinit();
        cache.enableProfiling(true);
        const key = Key{ .file_id = 1, .offset = 0 };
        for ([_]bool{ false, true }) |different| {
            if (different and count == 1) continue;
            var page_key = Key{ .file_id = 1, .offset = vlog_page_namespace };
            while ((cache.shardIndex(key) != cache.shardIndex(page_key)) != different) {
                page_key.file_id += 1;
            }
            var loaded = try cache.loadVlogPage(page_key, file, io);
            loaded.release();
            var raw_page = try cache.insertCopy(page_key, &bytes);
            raw_page.release();
            const before = cache.stats();
            const locks = cache.profiles().lookup.acquisitions;
            var choice = cache.acquireVlog(key, page_key).?;
            try std.testing.expectEqual(.checked_page, std.meta.activeTag(choice));
            choice.release();
            try std.testing.expectEqual(before.hits + 1, cache.stats().hits);
            try std.testing.expectEqual(before.misses + 1, cache.stats().misses);
            try std.testing.expectEqual(
                locks + @as(u64, if (different) 2 else 1),
                cache.profiles().lookup.acquisitions,
            );
            var raw_record = try cache.insertCopy(key, "raw");
            raw_record.release();
            choice = cache.acquireVlog(key, page_key).?;
            try std.testing.expectEqual(.raw, std.meta.activeTag(choice));
            choice.release();
            var storage: [64]u8 = undefined;
            var verified = try cache.insertVerifiedVlogCopy(
                key,
                testVlogRecord(1, "key", "value", &storage),
            );
            verified.release();
            choice = cache.acquireVlog(key, page_key).?;
            try std.testing.expectEqual(.verified, std.meta.activeTag(choice));
            choice.release();
            cache.invalidateFile(key.file_id);
            cache.invalidateFile(page_key.file_id);
        }
    }
}

fn testVlogRecord(seq: u64, key: []const u8, value: []const u8, out: []u8) []u8 {
    var header: [vlog_format.header_len]u8 = undefined;
    vlog_format.encodeHeader(&header, seq, 0, @intCast(key.len), @intCast(value.len));
    @memcpy(out[0..header.len], &header);
    const key_end = header.len + key.len;
    const value_end = key_end + value.len;
    @memcpy(out[header.len..key_end], key);
    @memcpy(out[key_end..value_end], value);
    std.mem.writeInt(u32, out[value_end..][0..4], vlog_format.entryCrc(key, value), .little);
    return out[0 .. value_end + 4];
}

test "block cache verified: domains isolate raw bytes and preserve duplicate winner metadata" {
    var cache = BlockCache.init(std.testing.allocator, .{ .backend = std.testing.io }, 1024);
    defer cache.deinit();
    cache.enableProfiling(true);
    const key = Key{ .file_id = 5, .offset = 0 };
    var bytes: [128]u8 = undefined;
    var first = try cache.insertVerifiedVlogCopy(key, testVlogRecord(7, "key", "value", &bytes));
    const retained = first.record().len;
    // A mutable caller buffer does not alias the cache allocation.
    var loser = try cache.insertVerifiedVlogCopy(key, testVlogRecord(8, "other", "x", &bytes));
    try std.testing.expectEqual(@as(u64, 7), loser.header().seq);
    try std.testing.expect(loser.matches("key", 5));
    try std.testing.expect(!loser.matches("other", 1));
    try std.testing.expectEqualStrings("value", loser.value());
    loser.release();
    try std.testing.expectError(error.VLogCorrupted, cache.insertVerifiedVlogCopyExpected(
        key,
        testVlogRecord(9, "other", "x", &bytes),
        "other",
        1,
    ));
    var expected = try cache.insertVerifiedVlogCopyExpected(
        key,
        testVlogRecord(9, "key", "value", &bytes),
        "key",
        5,
    );
    try std.testing.expectEqual(@as(u64, 7), expected.header().seq);
    expected.release();
    try std.testing.expect(cache.acquire(key) == null);
    var raw = try cache.insertCopy(key, "unvalidated");
    const before = cache.profiles().lookup.acquisitions;
    var selected = cache.acquireVlog(key, .{ .file_id = 5, .offset = 1 << 63 }).?;
    try std.testing.expectEqual(.verified, std.meta.activeTag(selected));
    try std.testing.expectEqual(before + 1, cache.profiles().lookup.acquisitions);
    selected.release();
    try std.testing.expectEqual(retained + raw.bytes().len, cache.stats().bytes);
    raw.release();
    cache.invalidateFile(5);
    try std.testing.expect(cache.acquire(key) == null);
    try std.testing.expectEqualStrings("value", first.value());
    // Pinned verified entries survive invalidation, sharing the same LRU budget.
    first.release();
    cache.invalidateFile(5);
    try std.testing.expect(cache.acquireVlog(key, null) == null);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
}

test "block cache direct VLog load: disk validation precedes duplicate winner selection" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    const file = try tmp.dir.createFile(io.backend, "record", .{ .read = true });
    defer file.close(io.backend);
    var storage: [128]u8 = undefined;
    const record = testVlogRecord(3, "key", "value", &storage);
    try disk.pwriteAll(file, io, record, 0);
    var cache = BlockCache.init(a, io, 1024);
    defer cache.deinit();
    const key = Key{ .file_id = 10, .offset = 0 };
    // Model a competing admission after the caller's miss. Its metadata must
    // win, but it cannot bypass this loader's real file read and validation.
    var winner = try cache.insertVerifiedVlogCopy(key, record);
    defer winner.release();
    var duplicate = (try cache.loadVerifiedVlogRecord(key, file, io, "key", 5)).?;
    try std.testing.expectEqual(winner.pin, duplicate.pin);
    duplicate.release();
    faults.read.arm(file.handle, 0);
    try std.testing.expectError(error.InputOutput, cache.loadVerifiedVlogRecord(key, file, io, "key", 5));
    faults.read.disarm();
    try disk.pwriteAll(file, io, "!", vlog_format.header_len + 3);
    try std.testing.expectError(error.VLogCorrupted, cache.loadVerifiedVlogRecord(key, file, io, "key", 5));
    try disk.pwriteAll(file, io, record, 0);
    try file.setLength(io.backend, record.len - 1);
    try std.testing.expectError(error.VLogCorrupted, cache.loadVerifiedVlogRecord(key, file, io, "key", 5));
    try file.setLength(io.backend, record.len);
    try disk.pwriteAll(file, io, record, 0);
    try std.testing.expectError(error.VLogCorrupted, cache.loadVerifiedVlogRecord(key, file, io, "bad", 5));
    try std.testing.expectError(error.VLogCorrupted, cache.loadVerifiedVlogRecord(key, file, io, "key", 4));
    try std.testing.expectEqual(@as(usize, record.len), cache.stats().bytes);

    var other_storage: [128]u8 = undefined;
    const other = testVlogRecord(4, "bad", "value", &other_storage);
    // Valid disk bytes cannot make an incompatible duplicate winner acceptable.
    const second = Key{ .file_id = 11, .offset = 0 };
    var mismatched = try cache.insertVerifiedVlogCopy(second, other);
    mismatched.release();
    try std.testing.expectError(error.VLogCorrupted, cache.loadVerifiedVlogRecord(second, file, io, "key", 5));
    cache.invalidateFile(11);
    try std.testing.expect(cache.acquireVlog(second, null) == null);
}

test "block cache direct VLog load: budget and allocation failures never retain candidates" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "record", .{ .read = true });
    defer file.close(io.backend);
    var storage: [128]u8 = undefined;
    const record = testVlogRecord(1, "key", "value", &storage);
    try disk.pwriteAll(file, io, record, 0);
    const key = Key{ .file_id = 10, .offset = 0 };
    for (0..4) |fail_index| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        var cache = BlockCache.init(failing.allocator(), io, 1024);
        defer cache.deinit();
        if (cache.loadVerifiedVlogRecord(key, file, io, "key", 5)) |loaded| {
            var held = loaded.?;
            try std.testing.expectEqualStrings("value", held.value());
            held.release();
            cache.invalidateFile(10);
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(cache.acquireVlog(key, null) == null);
        }
        try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    }
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var too_small = BlockCache.init(failing.allocator(), io, record.len - 1);
    defer too_small.deinit();
    try std.testing.expect((try too_small.loadVerifiedVlogRecord(key, file, io, "key", 5)) == null);
    try std.testing.expect(!failing.has_induced_failure);
}

test "block cache direct VLog load: concurrent duplicate admissions retain one immutable record" {
    const Context = struct {
        cache: *BlockCache,
        file: disk.File,
        io: Io,
        start: *std.atomic.Value(bool),
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
            self.exercise() catch |err| {
                self.failure = err;
            };
        }

        fn exercise(self: *@This()) !void {
            for (0..32) |_| {
                var held = (try self.cache.loadVerifiedVlogRecord(
                    .{ .file_id = 10, .offset = 0 },
                    self.file,
                    self.io,
                    "key",
                    5,
                )).?;
                defer held.release();
                try std.testing.expectEqualStrings("value", held.value());
                try std.testing.expectEqual(@as(u64, 7), held.header().seq);
            }
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "record", .{ .read = true });
    defer file.close(io.backend);
    var storage: [128]u8 = undefined;
    const record = testVlogRecord(7, "key", "value", &storage);
    try disk.pwriteAll(file, io, record, 0);
    var cache = BlockCache.init(std.testing.allocator, io, 1024);
    defer cache.deinit();
    var start = std.atomic.Value(bool).init(false);
    var contexts: [4]Context = undefined;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    {
        defer {
            start.store(true, .release);
            for (threads[0..started]) |thread| thread.join();
        }
        for (&contexts, 0..) |*context, i| {
            context.* = .{ .cache = &cache, .file = file, .io = io, .start = &start };
            threads[i] = try std.Thread.spawn(.{}, Context.run, .{context});
            started += 1;
        }
    }
    for (contexts[0..started]) |context| {
        if (context.failure) |err| return err;
    }
    try std.testing.expectEqual(@as(usize, record.len), cache.stats().bytes);
    cache.invalidateFile(10);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
}

test "block cache direct VLog load: partial positional reads complete before publication" {
    const Source = struct {
        bytes: []const u8,
        calls: usize = 0,

        fn read(
            context: ?*anyopaque,
            _: disk.File,
            buffers: []const []u8,
            offset: u64,
        ) Io.file.ReadPositionalError!usize {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            if (offset >= self.bytes.len) return 0;
            const position: usize = @intCast(offset);
            var copied: usize = 0;
            const available = @min(@as(usize, 3), self.bytes.len - position);
            for (buffers) |buffer| {
                const count = @min(buffer.len, available - copied);
                @memcpy(buffer[0..count], self.bytes[position + copied ..][0..count]);
                copied += count;
                if (copied == available) break;
            }
            return copied;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "record", .{ .read = true });
    defer file.close(std.testing.io);
    var storage: [128]u8 = undefined;
    const record = testVlogRecord(1, "key", "value", &storage);
    var source = Source{ .bytes = record };
    var vtable = std.testing.io.vtable.*;
    vtable.fileReadPositional = Source.read;
    const io = Io{ .backend = .{ .userdata = &source, .vtable = &vtable } };
    // Cache synchronization keeps its ordinary backend; only the file read is synthetic.
    var cache = BlockCache.init(std.testing.allocator, .{ .backend = std.testing.io }, 1024);
    defer cache.deinit();
    const key = Key{ .file_id = 10, .offset = 0 };
    var held = (try cache.loadVerifiedVlogRecord(key, file, io, "key", 5)).?;
    try std.testing.expectEqualStrings("value", held.value());
    held.release();
    try std.testing.expect(source.calls > 1);
    cache.invalidateFile(10);
    source.bytes = record[0 .. record.len - 1];
    try std.testing.expectError(error.VLogCorrupted, cache.loadVerifiedVlogRecord(key, file, io, "key", 5));
    try std.testing.expect(cache.acquireVlog(key, null) == null);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
}

test "block cache verified: malformed admission precedes allocation and OOM cleans up" {
    const a = std.testing.allocator;
    var storage: [128]u8 = undefined;
    const record = testVlogRecord(1, "key", "value", &storage);
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var cache = BlockCache.init(failing.allocator(), .{ .backend = std.testing.io }, 1024);
    defer cache.deinit();
    const key = Key{ .file_id = 1, .offset = 0 };
    for (0..record.len) |length| {
        try std.testing.expectError(error.VLogCorrupted, cache.insertVerifiedVlogCopy(key, record[0..length]));
    }
    for (0..record.len) |position| {
        var corrupt: [128]u8 = undefined;
        @memcpy(corrupt[0..record.len], record);
        corrupt[position] ^= 1;
        try std.testing.expectError(error.VLogCorrupted, cache.insertVerifiedVlogCopy(key, corrupt[0..record.len]));
    }
    try std.testing.expectError(error.VLogCorrupted, cache.insertVerifiedVlogCopyExpected(key, record, "bad", 5));
    try std.testing.expectError(error.VLogCorrupted, cache.insertVerifiedVlogCopyExpected(key, record, "key", 4));
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectError(error.OutOfMemory, cache.insertVerifiedVlogCopy(key, record));
    try std.testing.expect(failing.has_induced_failure);

    for (0..4) |fail_index| {
        var oom = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        var candidate = BlockCache.init(oom.allocator(), .{ .backend = std.testing.io }, 1024);
        defer candidate.deinit();
        if (candidate.insertVerifiedVlogCopy(key, record)) |held| {
            var pin = held;
            pin.release();
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 0), candidate.stats().bytes);
        }
    }
}

test "block cache verified: both domains share eviction budget and concurrent pins" {
    const Context = struct {
        cache: *BlockCache,
        start: *std.atomic.Value(bool),
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
            self.exercise() catch |err| {
                self.failure = err;
            };
        }

        fn exercise(self: *@This()) !void {
            var storage: [128]u8 = undefined;
            const record = testVlogRecord(1, "key", "value", &storage);
            for (0..128) |i| {
                var held = try self.cache.insertVerifiedVlogCopy(.{ .file_id = 9, .offset = 0 }, record);
                defer held.release();
                self.cache.invalidateFile(9);
                var raw = try self.cache.insertCopy(.{ .file_id = 10, .offset = i }, "evict");
                raw.release();
                var found = self.cache.acquireVlog(.{ .file_id = 9, .offset = 0 }, null).?;
                defer found.release();
                try std.testing.expect(found.verified.matches("key", 5));
                try std.testing.expectEqualStrings("value", held.value());
            }
        }
    };
    var cache = BlockCache.init(std.testing.allocator, .{ .backend = std.testing.io }, 64);
    defer cache.deinit();
    var start = std.atomic.Value(bool).init(false);
    var contexts: [4]Context = undefined;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    {
        defer {
            start.store(true, .release);
            for (threads[0..started]) |thread| thread.join();
        }
        for (&contexts, 0..) |*context, i| {
            context.* = .{ .cache = &cache, .start = &start };
            threads[i] = try std.Thread.spawn(.{}, Context.run, .{context});
            started += 1;
        }
    }
    for (contexts) |context| if (context.failure) |err| return err;
    cache.invalidateFile(9);
    cache.invalidateFile(10);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    try std.testing.expect(cache.stats().evictions > 0);
}

test "block cache verified: combined choices preserve sharding priority and one-lock hits" {
    for ([_]usize{ 1, 4 }) |count| {
        var cache = BlockCache.initSharded(
            std.testing.allocator,
            .{ .backend = std.testing.io },
            4096,
            count,
        );
        defer cache.deinit();
        cache.enableProfiling(true);
        const key = Key{ .file_id = 1, .offset = 0 };
        for ([_]bool{ false, true }) |different| {
            if (different and count == 1) continue;
            var page = Key{ .file_id = 1, .offset = 1 << 63 };
            while ((cache.shardIndex(key) != cache.shardIndex(page)) != different) page.offset += 1;
            cache.invalidateFile(1);
            var raw_page = try cache.insertCopy(page, "page");
            raw_page.release();
            var before = cache.profiles().lookup.acquisitions;
            var stats_before = cache.stats();
            var selected = cache.acquireVlog(key, page).?;
            try std.testing.expectEqual(.page, std.meta.activeTag(selected));
            try std.testing.expectEqual(
                before + @as(u64, if (different) 2 else 1),
                cache.profiles().lookup.acquisitions,
            );
            var stats_after = cache.stats();
            try std.testing.expectEqual(stats_before.hits + 1, stats_after.hits);
            try std.testing.expectEqual(stats_before.misses + 1, stats_after.misses);
            selected.release();

            var storage: [128]u8 = undefined;
            var verified = try cache.insertVerifiedVlogCopy(key, testVlogRecord(1, "key", "value", &storage));
            verified.release();
            before = cache.profiles().lookup.acquisitions;
            stats_before = cache.stats();
            selected = cache.acquireVlog(key, page).?;
            try std.testing.expectEqual(.verified, std.meta.activeTag(selected));
            try std.testing.expect(selected.verified.matches("key", 5));
            try std.testing.expectEqual(before + 1, cache.profiles().lookup.acquisitions);
            stats_after = cache.stats();
            try std.testing.expectEqual(stats_before.hits + 1, stats_after.hits);
            try std.testing.expectEqual(stats_before.misses, stats_after.misses);
            selected.release();

            var raw = try cache.insertCopy(key, "raw");
            raw.release();
            before = cache.profiles().lookup.acquisitions;
            stats_before = cache.stats();
            selected = cache.acquireVlog(key, page).?;
            try std.testing.expectEqual(.verified, std.meta.activeTag(selected));
            try std.testing.expectEqual(before + 1, cache.profiles().lookup.acquisitions);
            stats_after = cache.stats();
            try std.testing.expectEqual(stats_before.hits + 1, stats_after.hits);
            try std.testing.expectEqual(stats_before.misses, stats_after.misses);
            selected.release();

            cache.invalidateFile(1);
            try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
            before = cache.profiles().lookup.acquisitions;
            stats_before = cache.stats();
            try std.testing.expect(cache.acquireVlog(key, page) == null);
            try std.testing.expectEqual(
                before + @as(u64, if (different) 2 else 1),
                cache.profiles().lookup.acquisitions,
            );
            stats_after = cache.stats();
            try std.testing.expectEqual(stats_before.hits, stats_after.hits);
            try std.testing.expectEqual(stats_before.misses + 2, stats_after.misses);
        }
    }
}

pub const Stats = struct { hits: u64, misses: u64, evictions: u64, bytes: usize };

pub const Shard = struct {
    allocator: std.mem.Allocator,
    io: Io,
    capacity: usize,
    used: usize = 0,
    map: std.AutoHashMap(MapKey, *Entry),
    removals_since_rehash: usize = 0,
    lru: std.DoublyLinkedList = .{},
    mutex: Io.Mutex = Io.Mutex.init,
    lookup_profile: lp.Profile = .{},
    insert_profile: lp.Profile = .{},
    release_profile: lp.Profile = .{},
    hits: u64 = 0,
    misses: u64 = 0,
    evictions: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, io: Io, capacity: usize) Shard {
        return .{
            .allocator = allocator,
            .io = io,
            .capacity = @max(capacity, 1),
            .map = std.AutoHashMap(MapKey, *Entry).init(allocator),
        };
    }

    /// All concurrent calls must have finished and all handles must be released.
    /// The cache owns every entry until removal or this final destruction.
    pub fn deinit(self: *Shard) void {
        self.mutex.lockUncancelable(self.io);
        var it = self.map.valueIterator();
        while (it.next()) |entry| {
            std.debug.assert(entry.*.refs.load(.acquire) == 0);
            entry.*.data_allocator.free(entry.*.allocation);
            self.allocator.destroy(entry.*);
        }
        self.mutex.unlock(self.io);
        self.map.deinit();
    }

    pub fn acquire(self: *Shard, key: Key) ?Handle {
        var guard = self.lookup_profile.lock(&self.mutex, self.io);
        defer guard.unlock();
        return self.acquireLocked(key);
    }

    // Caller owns the shard mutex; each attempted key retains normal hit/miss,
    // pinning and LRU semantics even when two lookups share one critical section.
    fn acquireLocked(self: *Shard, key: Key) ?Handle {
        return self.acquireDomainLocked(.raw(key), true);
    }

    fn acquireDomainLocked(self: *Shard, key: MapKey, count_miss: bool) ?Handle {
        if (self.map.get(key)) |entry| {
            self.hits += 1;
            _ = entry.refs.fetchAdd(1, .monotonic);
            self.lru.remove(&entry.lru);
            self.lru.prepend(&entry.lru);
            return .{ .cache = self, .entry = entry };
        }
        if (count_miss) self.misses += 1;
        return null;
    }

    pub fn insertCopy(self: *Shard, key: Key, bytes: []const u8) !Handle {
        const data = try self.allocator.dupe(u8, bytes);
        return self.insertOwned(key, .{
            .data = data,
            .allocation = data,
            .allocator = self.allocator,
        });
    }

    /// Always consumes owned, including allocation failures and duplicate losers.
    /// data must be contained in allocation, which must be the complete slice
    /// returned by owned.allocator. The budget counts retained allocation bytes.
    pub fn insertOwned(self: *Shard, key: Key, owned: OwnedBytes) !Handle {
        return self.insertDomainOwned(.raw(key), owned, null);
    }

    fn insertDomainOwned(
        self: *Shard,
        key: MapKey,
        owned: OwnedBytes,
        verified_header: ?vlog_format.Header,
    ) !Handle {
        const candidate = self.allocator.create(Entry) catch |err| {
            owned.allocator.free(owned.allocation);
            return err;
        };
        candidate.* = .{
            .key = key,
            .verified_header = verified_header,
            .data = owned.data,
            .allocation = owned.allocation,
            .data_allocator = owned.allocator,
            .refs = .init(1),
        };
        var published = false;
        // Registered before the guard: failures and duplicate losers free
        // their private candidate only AFTER releasing the cache mutex.
        defer if (!published) {
            owned.allocator.free(owned.allocation);
            self.allocator.destroy(candidate);
        };
        var retired: std.DoublyLinkedList = .{};
        // The list owns detached, unreferenced entries; no allocation is
        // needed to defer their destruction until after the guard unlocks.
        defer self.destroyRetired(&retired);
        var guard = self.insert_profile.lock(&self.mutex, self.io);
        defer guard.unlock();
        if (self.map.get(key)) |entry| {
            _ = entry.refs.fetchAdd(1, .monotonic);
            return .{ .cache = self, .entry = entry };
        }
        const previous_capacity = self.map.capacity();
        try self.map.put(key, candidate);
        if (self.map.capacity() != previous_capacity) self.removals_since_rehash = 0;
        published = true;
        self.lru.prepend(&candidate.lru);
        self.used += owned.allocation.len;
        self.evictLocked(&retired);
        return .{ .cache = self, .entry = candidate };
    }

    // Caller holds the shard mutex. New pins cannot race detachment; acquire
    // observes the final release before the allocation becomes private again.
    fn takeReusableCheckedPageLocked(self: *Shard) ?DetachedPage {
        return self.takeReusableCheckedPageSizeLocked(vlog_page_bytes);
    }

    fn takeReusableCheckedPageSizeLocked(self: *Shard, page_size: usize) ?DetachedPage {
        var node = self.lru.last;
        while (node) |current| {
            node = current.prev;
            const entry: *Entry = @fieldParentPtr("lru", current);
            if (entry.refs.load(.acquire) != 0) continue;
            // Reuse only the normal global LRU victim. Skipping another domain
            // would evict a newer page instead of the oldest reclaimable entry.
            if (entry.key.domain != MapKey.checkedPageSize(.{ .file_id = 0, .offset = 0 }, page_size).domain or
                entry.allocation.len != page_size + page_size / 64)
            {
                return null;
            }
            self.removeIndexLocked(entry.key);
            self.lru.remove(current);
            self.used -= entry.allocation.len;
            self.evictions += 1;
            return .{
                .entry = entry,
                .owned = .{
                    .data = entry.data,
                    .allocation = entry.allocation,
                    .allocator = entry.data_allocator,
                },
            };
        }
        return null;
    }

    fn evictLocked(self: *Shard, retired: *std.DoublyLinkedList) void {
        while (self.used > self.capacity) {
            var node = self.lru.last orelse break;
            var victim: ?*Entry = null;
            while (true) : (node = node.prev orelse break) {
                const entry: *Entry = @fieldParentPtr("lru", node);
                if (entry.refs.load(.acquire) == 0) {
                    victim = entry;
                    break;
                }
            }
            const entry = victim orelse break;
            self.lru.remove(&entry.lru);
            self.removeIndexLocked(entry.key);
            self.used -= entry.allocation.len;
            self.evictions += 1;
            retired.append(&entry.lru);
        }
    }

    // Count deletions conservatively: reused tombstones may make this an
    // overestimate. Rehash before they can consume the table's empty slots;
    // otherwise misses eventually probe every bucket despite a bounded LRU.
    // This is allocation-free and moves only map slots, never pinned Entries.
    // At most 1/8 of the slots can be tombstones between rebuilds. Combined
    // with HashMap's 80% live-entry limit, this leaves room to stop misses.
    fn removeIndexLocked(self: *Shard, key: MapKey) void {
        const removed = self.map.remove(key);
        std.debug.assert(removed);
        self.removals_since_rehash += 1;
        if (self.removals_since_rehash >= self.map.capacity() / 8) {
            self.map.rehash();
            self.removals_since_rehash = 0;
        }
    }

    fn destroyRetired(self: *Shard, retired: *std.DoublyLinkedList) void {
        while (retired.popLast()) |node| {
            const entry: *Entry = @fieldParentPtr("lru", node);
            entry.data_allocator.free(entry.allocation);
            self.allocator.destroy(entry);
        }
    }

    pub fn stats(self: *Shard) Stats {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return .{
            .hits = self.hits,
            .misses = self.misses,
            .evictions = self.evictions,
            .bytes = self.used,
        };
    }

    /// Remove unpinned entries for this file without allocating. Active handles
    /// stay valid; call again after releasing them to remove the remaining entries.
    pub fn invalidateFile(self: *Shard, file_id: u64) void {
        var retired: std.DoublyLinkedList = .{};
        defer self.destroyRetired(&retired);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        var node = self.lru.first;
        while (node) |current| {
            node = current.next;
            const entry: *Entry = @fieldParentPtr("lru", current);
            if (entry.key.file_id != file_id or entry.refs.load(.acquire) != 0) {
                continue;
            }
            self.lru.remove(current);
            self.removeIndexLocked(entry.key);
            self.used -= entry.allocation.len;
            retired.append(current);
        }
    }
};

test "block cache: last pin release needs no shard lock before immediate invalidation" {
    var cache = Shard.init(std.testing.allocator, .{ .backend = std.testing.io }, 4);
    defer cache.deinit();
    var handle = try cache.insertCopy(.{ .file_id = 1, .offset = 0 }, "data");

    {
        cache.mutex.lockUncancelable(cache.io);
        defer cache.mutex.unlock(cache.io);
        try std.testing.expectEqualStrings("data", handle.bytes());
        handle.release();
    }
    cache.invalidateFile(1);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    try std.testing.expect(cache.acquire(.{ .file_id = 1, .offset = 0 }) == null);
}

test "block cache: concurrent pins survive acquire duplicate insert eviction and invalidation" {
    const Context = struct {
        cache: *Shard,
        start: *std.atomic.Value(bool),
        id: usize,
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
            self.exercise() catch |err| {
                self.failure = err;
            };
        }

        fn exercise(self: *@This()) !void {
            for (0..2048) |i| {
                const offset = (i + self.id) % 16;
                const key = Key{ .file_id = 7, .offset = offset };
                const bytes: [64]u8 = @splat(@as(u8, @intCast(offset)));
                if (self.id < 4) {
                    // Both publication and duplicate insertion race with the last
                    // release, invalidation and eviction of this shared key set.
                    var handle = self.cache.acquire(key) orelse
                        try self.cache.insertCopy(key, &bytes);
                    defer handle.release();
                    var duplicate = try self.cache.insertCopy(key, &bytes);
                    defer duplicate.release();
                    try std.testing.expectEqual(handle.entry, duplicate.entry);
                    try std.testing.expectEqualSlices(u8, &bytes, handle.bytes());
                    self.cache.invalidateFile(7);
                    try std.testing.expectEqualSlices(u8, &bytes, duplicate.bytes());
                } else {
                    self.cache.invalidateFile(7);
                    var pressure = try self.cache.insertCopy(
                        .{ .file_id = 8, .offset = i % 32 },
                        &bytes,
                    );
                    pressure.release();
                    self.cache.invalidateFile(8);
                }
                var held = self.cache.acquire(.{ .file_id = 100, .offset = 0 }).?;
                try std.testing.expectEqualStrings("held", held.bytes());
                held.release();
            }
        }
    };
    var cache = Shard.init(std.testing.allocator, .{ .backend = std.testing.io }, 128);
    defer cache.deinit();
    var pinned = try cache.insertCopy(.{ .file_id = 100, .offset = 0 }, "held");
    var pin_live = true;
    defer if (pin_live) pinned.release();

    // Establish over-budget eviction independently of thread scheduling.
    for (0..2) |offset| {
        const bytes: [64]u8 = @splat(0);
        var seeded = try cache.insertCopy(.{ .file_id = 8, .offset = offset }, &bytes);
        seeded.release();
    }
    cache.invalidateFile(8);
    var start = std.atomic.Value(bool).init(false);
    var contexts: [6]Context = undefined;
    var threads: [6]std.Thread = undefined;
    var started: usize = 0;
    {
        defer {
            start.store(true, .release);
            for (threads[0..started]) |thread| thread.join();
        }
        for (&contexts, 0..) |*ctx, i| {
            ctx.* = .{ .cache = &cache, .start = &start, .id = i };
            threads[i] = try std.Thread.spawn(.{}, Context.run, .{ctx});
            started += 1;
        }
    }
    for (contexts) |ctx| {
        if (ctx.failure) |err| return err;
    }
    try std.testing.expectEqualStrings("held", pinned.bytes());
    try std.testing.expect(cache.stats().evictions > 0);
    cache.invalidateFile(7);
    cache.invalidateFile(8);
    try std.testing.expectEqual(@as(usize, 4), cache.stats().bytes);
    try std.testing.expectEqual(@as(usize, 1), cache.map.count());
    pinned.release();
    pin_live = false;
    cache.invalidateFile(100);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    try std.testing.expectEqual(@as(usize, 0), cache.map.count());
}

test "block cache: sustained churn retains empty index buckets and pinned ownership" {
    for ([_]usize{ 64, 100 }) |live| {
        for ([_]u64{ 152, 4120, 65536 }) |stride| {
            var cache = Shard.init(std.testing.allocator, .{ .backend = std.testing.io }, live * 4);
            defer cache.deinit();
            var pinned = try cache.insertCopy(.{ .file_id = 99, .offset = 0 }, "held");
            defer pinned.release();
            const pinned_entry = pinned.entry;
            for (0..live * 64) |index| {
                const key = Key{ .file_id = 7, .offset = index * stride };
                try std.testing.expect(cache.acquire(key) == null);
                var handle = try cache.insertCopy(key, "data");
                try std.testing.expectEqualStrings("data", handle.bytes());
                handle.release();
                try std.testing.expectEqual(@as(usize, live * 4), cache.capacity);
                try std.testing.expect(cache.used <= cache.capacity);

                // Misses stop at empty buckets. This is a structural bound rather
                // than a timing assertion, including immediately before a rebuild.
                var empty: usize = 0;
                for (cache.map.unmanaged.metadata.?[0..cache.map.capacity()]) |metadata| {
                    empty += @intFromBool(metadata.isFree());
                }
                try std.testing.expect(empty >= cache.map.capacity() / 16);
                try std.testing.expectEqual(pinned_entry, pinned.entry);
                try std.testing.expectEqualStrings("held", pinned.bytes());
            }
            try std.testing.expectEqual(@as(usize, live), cache.map.count());
            try std.testing.expectEqual(@as(usize, live * 4), cache.used);
            try std.testing.expectEqual(@as(u64, live * 64 - live + 1), cache.evictions);
            try std.testing.expect(cache.acquire(.{ .file_id = 7, .offset = 0 }) == null);
            var newest = cache.acquire(.{ .file_id = 7, .offset = (live * 64 - 1) * stride }).?;
            try std.testing.expectEqualStrings("data", newest.bytes());
            newest.release();
        }
    }
}

test "block cache: file invalidation rebuilds index without allocating or moving pinned entries" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var cache = Shard.init(failing.allocator(), .{ .backend = std.testing.io }, 1024);
    defer cache.deinit();
    var pinned = try cache.insertCopy(.{ .file_id = 7, .offset = 0 }, "held");
    const pinned_entry = pinned.entry;
    for (1..129) |index| {
        var handle = try cache.insertCopy(.{ .file_id = 7, .offset = index * 4120 }, "data");
        handle.release();
    }
    failing.fail_index = failing.alloc_index;
    cache.invalidateFile(7);
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 1), cache.map.count());
    try std.testing.expectEqual(@as(usize, 4), cache.used);
    try std.testing.expectEqual(pinned_entry, pinned.entry);
    try std.testing.expectEqualStrings("held", pinned.bytes());
    var duplicate = cache.acquire(.{ .file_id = 7, .offset = 0 }).?;
    try std.testing.expectEqual(pinned_entry, duplicate.entry);
    duplicate.release();
    pinned.release();
    cache.invalidateFile(7);
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), cache.map.count());
    try std.testing.expectEqual(@as(usize, 0), cache.used);
}

/// Independently locked byte-budgeted LRUs. Keep this object at a stable
/// address while any returned handle exists. Hashing never depends on padding.
pub const BlockCache = struct {
    pub const max_shards = 16;
    shards: [max_shards]Shard = undefined,
    shard_count: usize,

    pub fn init(allocator: std.mem.Allocator, io: Io, capacity: usize) BlockCache {
        return initSharded(allocator, io, capacity, 1);
    }

    pub fn initSharded(
        allocator: std.mem.Allocator,
        io: Io,
        capacity: usize,
        count: usize,
    ) BlockCache {
        std.debug.assert(count > 0 and count <= max_shards and std.math.isPowerOfTwo(count));
        var cache = BlockCache{ .shard_count = count };
        for (cache.shards[0..count], 0..) |*shard, i| {
            shard.* = Shard.init(allocator, io, capacity / count);
            shard.capacity = capacity / count + @intFromBool(i < capacity % count);
        }
        return cache;
    }

    /// Effective total byte budget after shard rounding, immutable after initialization.
    pub fn capacityBytes(self: *const BlockCache) usize {
        var total: usize = 0;
        for (self.shards[0..self.shard_count]) |*shard| total += shard.capacity;
        return total;
    }
    fn shardIndex(self: *const BlockCache, key: Key) usize {
        if (self.shard_count == 1) {
            return 0;
        }
        var bytes: [16]u8 = undefined;
        std.mem.writeInt(u64, bytes[0..8], key.file_id, .little);
        std.mem.writeInt(u64, bytes[8..16], key.offset, .little);
        return @intCast(std.hash.Wyhash.hash(0, &bytes) & (self.shard_count - 1));
    }

    pub fn acquire(self: *BlockCache, key: Key) ?Handle {
        return self.shards[self.shardIndex(key)].acquire(key);
    }

    /// Verified records take priority over raw records, checked pages and raw pages.
    /// Same-shard choices share one lock; no two shard locks are held together.
    pub fn acquireVlog(self: *BlockCache, key: Key, page: ?Key) ?VlogHandle {
        return self.acquireVlogSized(key, page, vlog_page_bytes);
    }

    pub fn acquireVlogSized(
        self: *BlockCache,
        key: Key,
        page: ?Key,
        page_size: usize,
    ) ?VlogHandle {
        const shard = &self.shards[self.shardIndex(key)];
        {
            var guard = shard.lookup_profile.lock(&shard.mutex, shard.io);
            defer guard.unlock();
            if (shard.acquireDomainLocked(.verified(key), false)) |held| {
                return .{ .verified = .fromHandle(held) };
            }
            if (shard.acquireDomainLocked(.raw(key), true)) |held| return .{ .raw = held };
            if (page) |page_key| {
                if (self.shardIndex(page_key) == self.shardIndex(key)) {
                    return acquireVlogPageLocked(shard, page_key, page_size);
                }
            }
        }
        if (page) |page_key| {
            const page_shard = &self.shards[self.shardIndex(page_key)];
            var guard = page_shard.lookup_profile.lock(&page_shard.mutex, page_shard.io);
            defer guard.unlock();
            return acquireVlogPageLocked(page_shard, page_key, page_size);
        }
        return null;
    }

    fn acquireVlogPageLocked(shard: *Shard, key: Key, page_size: usize) ?VlogHandle {
        if (shard.acquireDomainLocked(.checkedPageSize(key, page_size), false)) |held| {
            return .{ .checked_page = .fromHandle(held) };
        }
        if (shard.acquireLocked(key)) |held| return .{ .page = held };
        return null;
    }

    /// Read a complete immutable VLog page into cache-owned memory. Callers must
    /// prove the page is fully written and will never change (not an active tail).
    /// No external bytes enter this domain. Its trailing atomic bitmap belongs
    /// to the same allocation and budget; duplicate losers never transfer bits.
    pub fn loadVlogPage(
        self: *BlockCache,
        key: Key,
        file: disk.File,
        io: Io,
    ) !CheckedVlogPageHandle {
        return self.loadVlogPageSized(key, file, io, vlog_page_bytes);
    }

    /// Private checked-page domains include geometry; same-offset pages never alias.
    pub fn loadVlogPageSized(
        self: *BlockCache,
        key: Key,
        file: disk.File,
        io: Io,
        page_size: usize,
    ) !CheckedVlogPageHandle {
        if (page_size != vlog_page_bytes and page_size != vlog_small_page_bytes) {
            return error.VLogCorrupted;
        }
        const allocation_bytes = page_size + page_size / 64;
        const offset = key.offset & ~vlog_page_namespace;
        if (key.offset & vlog_page_namespace == 0 or
            offset % page_size != 0 or offset > std.math.maxInt(u32))
        {
            return error.VLogCorrupted;
        }
        const shard = &self.shards[self.shardIndex(key)];
        var detached: ?DetachedPage = null;
        {
            var guard = shard.insert_profile.lock(&shard.mutex, shard.io);
            defer guard.unlock();
            const needs_room = shard.used > shard.capacity or
                allocation_bytes > shard.capacity - shard.used;
            if (needs_room and !shard.map.contains(.checkedPageSize(key, page_size))) {
                detached = shard.takeReusableCheckedPageSizeLocked(page_size);
            }
        }
        // Entry destruction, file I/O, and allocation cleanup must stay outside
        // the mutex. A recycled allocation keeps its actual backing allocator.
        const owned: OwnedBytes = if (detached) |page| recycled: {
            shard.allocator.destroy(page.entry);
            break :recycled page.owned;
        } else fresh: {
            const allocation = try shard.allocator.alloc(u8, allocation_bytes);
            break :fresh .{
                .data = allocation[0..page_size],
                .allocation = allocation,
                .allocator = shard.allocator,
            };
        };
        var transferred = false;
        defer if (!transferred) owned.allocator.free(owned.allocation);
        const got = try file.readPositionalAll(io.backend, owned.data, offset);
        if (got != owned.data.len) return error.UnexpectedEof;
        @memset(owned.allocation[page_size..], 0);
        transferred = true; // insertDomainOwned consumes both winners and losers.
        return .fromHandle(try shard.insertDomainOwned(.checkedPageSize(key, page_size), .{
            .data = owned.data,
            .allocation = owned.allocation,
            .allocator = owned.allocator,
        }, null));
    }

    /// Read one bounded record directly into private unpublished storage. A miss
    /// caller must have tried the normal cache lookup first. Never consult an
    /// existing winner before reading and validating the requested file bytes:
    /// a concurrent admission must not hide a failed or corrupt disk read.
    /// Null means the record cannot fit this shard or exceeds the small-read bound.
    pub fn loadVerifiedVlogRecord(
        self: *BlockCache,
        key: Key,
        file: disk.File,
        io: Io,
        expected_key: []const u8,
        value_len: usize,
    ) !?VerifiedVlogHandle {
        if (key.offset % vlog_format.entry_align != 0 or
            key.offset > std.math.maxInt(u32) or expected_key.len > std.math.maxInt(u32) or
            value_len > std.math.maxInt(u32))
        {
            return error.VLogCorrupted;
        }
        const payload_len = std.math.add(usize, expected_key.len, value_len) catch
            return error.VLogCorrupted;
        const record_len = std.math.add(
            usize,
            payload_len,
            vlog_format.header_len + vlog_format.crc_len,
        ) catch return error.VLogCorrupted;
        _ = std.math.add(u64, key.offset, record_len) catch return error.VLogCorrupted;
        if (record_len > 8192 or !self.canStore(key, record_len)) return null;

        const shard = &self.shards[self.shardIndex(key)];
        const bytes = try shard.allocator.alloc(u8, record_len);
        var transferred = false;
        defer if (!transferred) shard.allocator.free(bytes);
        disk.preadAll(file, io, bytes, key.offset) catch |err| switch (err) {
            error.UnexpectedEof => return error.VLogCorrupted,
            else => return err,
        };
        const decoded = try vlog_format.decodeRecord(bytes);
        if (decoded.value.len != value_len or !std.mem.eql(u8, decoded.key, expected_key)) {
            return error.VLogCorrupted;
        }

        // insertDomainOwned consumes the private allocation on every path,
        // including OOM and duplicate winners. No mutable alias escapes.
        transferred = true;
        var held = VerifiedVlogHandle.fromHandle(try shard.insertDomainOwned(.verified(key), .{
            .data = bytes,
            .allocation = bytes,
            .allocator = shard.allocator,
        }, decoded.header));
        errdefer held.release();
        if (!held.matches(expected_key, value_len)) return error.VLogCorrupted;
        return held;
    }

    /// Copies a complete record into a private immutable allocation after verifying
    /// its framing and CRC. Duplicate winners retain their own header metadata.
    pub fn insertVerifiedVlogCopy(
        self: *BlockCache,
        key: Key,
        bytes: []const u8,
    ) !VerifiedVlogHandle {
        const decoded = try vlog_format.decodeRecord(bytes);
        return self.insertVerifiedVlogRecord(key, bytes, decoded.header);
    }

    /// As above, additionally binds admission to the SST pointer identity before
    /// any allocation. This allows readers to use admission as their one check.
    pub fn insertVerifiedVlogCopyExpected(
        self: *BlockCache,
        key: Key,
        bytes: []const u8,
        expected_key: []const u8,
        value_len: usize,
    ) !VerifiedVlogHandle {
        const decoded = try vlog_format.decodeRecord(bytes);
        if (decoded.value.len != value_len or !std.mem.eql(u8, decoded.key, expected_key)) {
            return error.VLogCorrupted;
        }
        var held = try self.insertVerifiedVlogRecord(key, bytes, decoded.header);
        errdefer held.release();
        if (!held.matches(expected_key, value_len)) return error.VLogCorrupted;
        return held;
    }

    fn insertVerifiedVlogRecord(
        self: *BlockCache,
        key: Key,
        bytes: []const u8,
        header: vlog_format.Header,
    ) !VerifiedVlogHandle {
        const shard = &self.shards[self.shardIndex(key)];
        const data = try shard.allocator.dupe(u8, bytes);
        return .fromHandle(try shard.insertDomainOwned(.verified(key), .{
            .data = data,
            .allocation = data,
            .allocator = shard.allocator,
        }, header));
    }

    pub const EitherHandle = struct {
        choice: enum { primary, secondary },
        handle: Handle,
    };

    /// Try primary, then secondary only on a miss. The selected handle has the
    /// usual ownership contract. Shared-shard lookups take one mutex; different
    /// shards are visited sequentially, so no two shard locks are held together.
    pub fn acquireEither(self: *BlockCache, primary: Key, secondary: Key) ?EitherHandle {
        const primary_index = self.shardIndex(primary);
        const secondary_index = self.shardIndex(secondary);
        if (primary_index != secondary_index) {
            if (self.shards[primary_index].acquire(primary)) |handle| {
                return .{ .choice = .primary, .handle = handle };
            }
            if (self.shards[secondary_index].acquire(secondary)) |handle| {
                return .{ .choice = .secondary, .handle = handle };
            }
            return null;
        }

        const shard = &self.shards[primary_index];
        var guard = shard.lookup_profile.lock(&shard.mutex, shard.io);
        defer guard.unlock();
        if (shard.acquireLocked(primary)) |handle| {
            return .{ .choice = .primary, .handle = handle };
        }
        if (shard.acquireLocked(secondary)) |handle| {
            return .{ .choice = .secondary, .handle = handle };
        }
        return null;
    }

    /// Immutable shard budgets can be checked without locking. Admission callers
    /// can bypass zero budgets and entries that cannot fit even in an empty shard.
    pub fn canStore(self: *const BlockCache, key: Key, len: usize) bool {
        const capacity = self.shards[self.shardIndex(key)].capacity;
        return capacity > 0 and len <= capacity;
    }

    pub fn insertCopy(self: *BlockCache, key: Key, bytes: []const u8) !Handle {
        return self.shards[self.shardIndex(key)].insertCopy(key, bytes);
    }

    /// Always consumes owned, including on failure; see Shard.insertOwned.
    pub fn insertOwned(self: *BlockCache, key: Key, owned: OwnedBytes) !Handle {
        return self.shards[self.shardIndex(key)].insertOwned(key, owned);
    }

    /// Finish concurrent calls and release every handle before destruction.
    pub fn deinit(self: *BlockCache) void {
        for (self.shards[0..self.shard_count]) |*shard| {
            shard.deinit();
        }
    }

    pub fn invalidateFile(self: *BlockCache, id: u64) void {
        for (self.shards[0..self.shard_count]) |*shard| {
            shard.invalidateFile(id);
        }
    }

    /// Sequential per-shard snapshots; not globally atomic.
    pub fn stats(self: *BlockCache) Stats {
        var total = Stats{
            .hits = 0,
            .misses = 0,
            .evictions = 0,
            .bytes = 0,
        };
        for (self.shards[0..self.shard_count]) |*shard| {
            const s = shard.stats();
            total.hits += s.hits;
            total.misses += s.misses;
            total.evictions += s.evictions;
            total.bytes += s.bytes;
        }
        return total;
    }

    pub fn enableProfiling(self: *BlockCache, enabled: bool) void {
        for (self.shards[0..self.shard_count]) |*shard| {
            shard.lookup_profile.enabled = enabled;
            shard.insert_profile.enabled = enabled;
            shard.release_profile.enabled = enabled;
        }
    }

    pub const Profiles = struct {
        lookup: lp.Stats = .{},
        insert: lp.Stats = .{},
        /// Compatibility field: releasing a pin takes no lock, so these stay zero.
        release: lp.Stats = .{},
    };

    pub fn profiles(self: *BlockCache) Profiles {
        var total = Profiles{};
        for (self.shards[0..self.shard_count]) |*shard| {
            shard.mutex.lockUncancelable(shard.io);
            defer shard.mutex.unlock(shard.io);
            addProfile(&total.lookup, shard.lookup_profile.counters);
            addProfile(&total.insert, shard.insert_profile.counters);
            addProfile(&total.release, shard.release_profile.counters);
        }
        return total;
    }

    fn addProfile(total: *lp.Stats, source: lp.Stats) void {
        inline for (.{
            "acquisitions",
            "wait_ns",
            "hold_ns",
            "wait_ge_1us",
            "wait_ge_10us",
        }) |name| {
            @field(total, name) += @field(source, name);
        }
        total.max_wait_ns = @max(total.max_wait_ns, source.max_wait_ns);
        total.max_hold_ns = @max(total.max_hold_ns, source.max_hold_ns);
    }
};

test "block cache: acquire either preserves priority statistics and shard lock counts" {
    for ([_]usize{ 1, 4 }) |shard_count| {
        var cache = BlockCache.initSharded(
            std.testing.allocator,
            .{ .backend = std.testing.io },
            1024,
            shard_count,
        );
        defer cache.deinit();
        cache.enableProfiling(true);
        const primary = Key{ .file_id = 1, .offset = 0 };
        for ([_]bool{ false, true }) |different| {
            if (different and shard_count == 1) continue;
            var secondary = Key{ .file_id = 2, .offset = 0 };
            while ((cache.shardIndex(primary) != cache.shardIndex(secondary)) != different) {
                secondary.offset += 1;
            }
            cache.invalidateFile(1);
            cache.invalidateFile(2);
            const before = cache.stats();
            const locks_before = cache.profiles().lookup.acquisitions;
            try std.testing.expect(cache.acquireEither(primary, secondary) == null);
            var inserted = try cache.insertCopy(secondary, "secondary");
            inserted.release();
            var second = cache.acquireEither(primary, secondary).?;
            try std.testing.expectEqual(.secondary, second.choice);
            try std.testing.expectEqualStrings("secondary", second.handle.bytes());
            second.handle.release();
            inserted = try cache.insertCopy(primary, "primary");
            inserted.release();
            var first = cache.acquireEither(primary, secondary).?;
            try std.testing.expectEqual(.primary, first.choice);
            try std.testing.expectEqualStrings("primary", first.handle.bytes());
            first.handle.release();
            const after = cache.stats();
            try std.testing.expectEqual(@as(u64, 2), after.hits - before.hits);
            try std.testing.expectEqual(@as(u64, 3), after.misses - before.misses);
            const expected_locks: u64 = if (different) 5 else 3;
            try std.testing.expectEqual(
                expected_locks,
                cache.profiles().lookup.acquisitions - locks_before,
            );
        }
    }
}

test "block cache: acquire either pins and promotes the selected entry" {
    var cache = BlockCache.init(std.testing.allocator, .{ .backend = std.testing.io }, 8);
    defer cache.deinit();
    const first = Key{ .file_id = 1, .offset = 0 };
    const second = Key{ .file_id = 2, .offset = 0 };
    var inserted = try cache.insertCopy(first, "aaaa");
    inserted.release();
    inserted = try cache.insertCopy(second, "bbbb");
    inserted.release();
    var held = cache.acquireEither(.{ .file_id = 0, .offset = 0 }, first).?;
    cache.invalidateFile(1);
    inserted = try cache.insertCopy(.{ .file_id = 3, .offset = 0 }, "cccc");
    inserted.release();
    try std.testing.expect(cache.acquire(second) == null);
    try std.testing.expectEqualStrings("aaaa", held.handle.bytes());
    held.handle.release();
    cache.invalidateFile(1);
    try std.testing.expect(cache.acquire(first) == null);
}

test "block cache: acquire either overlapping shard orders never nest locks" {
    const Context = struct {
        cache: *BlockCache,
        primary: Key,
        secondary: Key,
        start: *std.atomic.Value(bool),
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
            self.exercise() catch |err| {
                self.failure = err;
            };
        }

        fn exercise(self: *@This()) !void {
            for (0..512) |_| {
                var selected = self.cache.acquireEither(self.primary, self.secondary).?;
                defer selected.handle.release();
                try std.testing.expectEqual(.secondary, selected.choice);
                try std.testing.expectEqualStrings("held", selected.handle.bytes());
            }
        }
    };
    var cache = BlockCache.initSharded(
        std.testing.allocator,
        .{ .backend = std.testing.io },
        1024,
        4,
    );
    defer cache.deinit();
    var missing: [2]Key = .{ .{ .file_id = 1, .offset = 0 }, .{ .file_id = 1, .offset = 1 } };
    while (cache.shardIndex(missing[0]) == cache.shardIndex(missing[1])) {
        missing[1].offset += 1;
    }
    var present: [2]Key = undefined;
    for (&present, missing) |*key, absent| {
        key.* = .{ .file_id = 2, .offset = 0 };
        while (cache.shardIndex(key.*) != cache.shardIndex(absent)) key.offset += 1;
        var held = try cache.insertCopy(key.*, "held");
        held.release();
    }
    var start = std.atomic.Value(bool).init(false);
    var contexts: [4]Context = undefined;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    {
        defer {
            start.store(true, .release);
            for (threads[0..started]) |thread| thread.join();
        }
        for (&contexts, 0..) |*context, i| {
            context.* = .{
                .cache = &cache,
                .primary = missing[i % 2],
                .secondary = present[1 - i % 2],
                .start = &start,
            };
            threads[i] = try std.Thread.spawn(.{}, Context.run, .{context});
            started += 1;
        }
    }
    for (contexts[0..started]) |context| {
        if (context.failure) |err| return err;
    }
    try std.testing.expectEqual(@as(u64, 2048), cache.stats().hits);
    try std.testing.expectEqual(@as(u64, 2048), cache.stats().misses);
}

test "cache admission respects zero and per-shard byte budgets" {
    var cache = BlockCache.initSharded(
        std.testing.allocator,
        .{ .backend = std.testing.io },
        3,
        4,
    );
    defer cache.deinit();
    var saw_zero = false;
    var saw_nonzero = false;
    for (0..100) |offset| {
        const key = Key{ .file_id = 1, .offset = offset };
        const capacity = cache.shards[cache.shardIndex(key)].capacity;
        try std.testing.expect(!cache.canStore(key, 2));
        if (capacity == 0) {
            saw_zero = true;
            try std.testing.expect(!cache.canStore(key, 0));
        } else {
            saw_nonzero = true;
            try std.testing.expect(cache.canStore(key, 1));
        }
    }
    try std.testing.expect(saw_zero and saw_nonzero);
}

test "sharded cache: exact total budget routing invalidation and aggregated profiles" {
    var cache = BlockCache.initSharded(
        std.testing.allocator,
        .{ .backend = std.testing.io },
        19,
        4,
    );
    defer cache.deinit();
    cache.enableProfiling(true);

    var budget: usize = 0;
    for (cache.shards[0..4]) |shard| {
        budget += shard.capacity;
    }
    try std.testing.expectEqual(@as(usize, 19), budget);
    var offsets: [4]u64 = undefined;
    var seen: [4]bool = @splat(false);

    for (0..1000) |offset| {
        const index = cache.shardIndex(.{ .file_id = 7, .offset = offset });
        seen[index] = true;
        offsets[index] = offset;
    }
    for (seen) |value| {
        try std.testing.expect(value);
    }

    for (offsets) |offset| {
        const key = Key{ .file_id = 7, .offset = offset };
        var handle = try cache.insertCopy(key, "abcd");
        handle.release();
        var hit = cache.acquire(key).?;
        hit.release();
    }

    try std.testing.expectEqual(@as(usize, 16), cache.stats().bytes);
    try std.testing.expectEqual(@as(u64, 4), cache.stats().hits);
    const profiles = cache.profiles();
    try std.testing.expectEqual(@as(u64, 4), profiles.lookup.acquisitions);
    try std.testing.expectEqual(@as(u64, 4), profiles.insert.acquisitions);
    try std.testing.expectEqual(@as(u64, 0), profiles.release.acquisitions);
    cache.invalidateFile(7);

    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);

    for (offsets) |offset| {
        try std.testing.expect(cache.acquire(.{ .file_id = 7, .offset = offset }) == null);
    }
}

test "sharded cache: tiny budgets never round total capacity upward" {
    var cache = BlockCache.initSharded(
        std.testing.allocator,
        .{ .backend = std.testing.io },
        2,
        16,
    );
    defer cache.deinit();

    var sum: usize = 0;
    for (cache.shards[0..16]) |shard| {
        sum += shard.capacity;
    }
    try std.testing.expectEqual(@as(usize, 2), sum);
}

test "sharded cache: per shard budgets cannot borrow unused capacity" {
    var cache = BlockCache.initSharded(
        std.testing.allocator,
        .{ .backend = std.testing.io },
        16,
        4,
    );
    defer cache.deinit();

    var offsets: [2]u64 = undefined;
    var found: usize = 0;
    for (0..100) |offset| {
        if (cache.shardIndex(.{ .file_id = 1, .offset = offset }) != 0) {
            continue;
        }
        offsets[found] = offset;
        found += 1;
        if (found == offsets.len) {
            break;
        }
    }

    try std.testing.expectEqual(@as(usize, 2), found);

    for (offsets) |offset| {
        var handle = try cache.insertCopy(.{ .file_id = 1, .offset = offset }, "abcd");
        handle.release();
    }
    try std.testing.expectEqual(@as(u64, 1), cache.stats().evictions);
    try std.testing.expectEqual(@as(usize, 4), cache.stats().bytes);
    try std.testing.expect(cache.acquire(.{ .file_id = 1, .offset = offsets[0] }) == null);
    var newest = cache.acquire(.{ .file_id = 1, .offset = offsets[1] }).?;
    newest.release();
}

test "sharded cache: profile totals sum and maxima do not" {
    var cache = BlockCache.initSharded(
        std.testing.allocator,
        .{ .backend = std.testing.io },
        16,
        2,
    );
    defer cache.deinit();

    cache.shards[0].lookup_profile.counters = .{
        .acquisitions = 3,
        .wait_ns = 10,
        .max_wait_ns = 7,
        .max_hold_ns = 4,
    };
    cache.shards[1].lookup_profile.counters = .{
        .acquisitions = 5,
        .wait_ns = 20,
        .max_wait_ns = 11,
        .max_hold_ns = 3,
    };

    const profile = cache.profiles().lookup;
    try std.testing.expectEqual(@as(u64, 8), profile.acquisitions);
    try std.testing.expectEqual(@as(u64, 30), profile.wait_ns);
    try std.testing.expectEqual(@as(u64, 11), profile.max_wait_ns);
    try std.testing.expectEqual(@as(u64, 4), profile.max_hold_ns);
}

fn fillShards(allocator: std.mem.Allocator) !void {
    var cache = BlockCache.initSharded(
        allocator,
        .{ .backend = std.testing.io },
        256,
        4,
    );
    defer cache.deinit();
    for (0..64) |offset| {
        var handle = try cache.insertCopy(.{ .file_id = 1, .offset = offset }, "abcd");
        handle.release();
    }
}

test "sharded cache: all insertion allocation failures release shard state" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, fillShards, .{});
}

test "block cache: handles keep entries alive across eviction" {
    var cache = Shard.init(std.testing.allocator, Io{ .backend = std.testing.io }, 4);
    defer cache.deinit();
    var first = try cache.insertCopy(.{ .file_id = 1, .offset = 0 }, "abcd");
    var second = try cache.insertCopy(.{ .file_id = 1, .offset = 4 }, "efgh");
    try std.testing.expectEqualStrings("abcd", first.bytes());
    try std.testing.expectEqual(@as(usize, 8), cache.stats().bytes);
    first.release();
    second.release();
    var third = try cache.insertCopy(.{ .file_id = 1, .offset = 8 }, "ijkl");
    third.release();
    const stats = cache.stats();
    try std.testing.expect(stats.evictions > 0);
}

test "block cache: misses hits and evictions account for a byte limited workload" {
    var cache = Shard.init(std.testing.allocator, Io{ .backend = std.testing.io }, 4);
    defer cache.deinit();
    const first_key = Key{ .file_id = 1, .offset = 0 };
    try std.testing.expect(cache.acquire(first_key) == null);
    var first = try cache.insertCopy(first_key, "abcd");
    first.release();
    var hit = cache.acquire(first_key).?;
    hit.release();
    var second = try cache.insertCopy(.{ .file_id = 2, .offset = 0 }, "efgh");
    second.release();
    const counters = cache.stats();
    try std.testing.expectEqual(@as(u64, 1), counters.hits);
    try std.testing.expectEqual(@as(u64, 1), counters.misses);
    try std.testing.expectEqual(@as(u64, 1), counters.evictions);
    try std.testing.expectEqual(@as(usize, 4), counters.bytes);
}

fn insertWithFailures(allocator: std.mem.Allocator) !void {
    var cache = Shard.init(allocator, Io{ .backend = std.testing.io }, 4);
    defer cache.deinit();
    for (0..20) |i| {
        var handle = try cache.insertCopy(.{ .file_id = 1, .offset = i }, "abcd");
        defer handle.release();
        try std.testing.expectEqualStrings("abcd", handle.bytes());
    }
}

test "block cache: allocation failures free candidates before and during map publication" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, insertWithFailures, .{});
}

test "block cache: owned slices retain their backing allocator and budget trailers" {
    const CountingAllocator = @import("../util/counting_allocator.zig").CountingAllocator;
    var owner = CountingAllocator{ .parent = std.testing.allocator };
    var cache = BlockCache.init(std.testing.allocator, Io{ .backend = std.testing.io }, 9);
    {
        defer cache.deinit();

        const allocation = try owner.allocator().dupe(u8, "!dataTAIL");
        var first = try cache.insertOwned(.{ .file_id = 1, .offset = 0 }, .{
            .data = allocation[1..5],
            .allocation = allocation,
            .allocator = owner.allocator(),
        });

        defer first.release();
        try std.testing.expectEqual(allocation.ptr + 1, first.bytes().ptr);
        try std.testing.expectEqualStrings("data", first.bytes());
        try std.testing.expectEqual(@as(usize, 9), cache.stats().bytes);

        const ignored = try owner.allocator().dupe(u8, "ignored");
        var duplicate = try cache.insertOwned(.{ .file_id = 1, .offset = 0 }, .{
            .data = ignored,
            .allocation = ignored,
            .allocator = owner.allocator(),
        });
        defer duplicate.release();
        try std.testing.expectEqual(first.entry, duplicate.entry);
        try std.testing.expectEqual(@as(usize, 9), owner.stats().allocated_bytes);

        // Both handles protect the complete allocation, even over budget.
        var other = try cache.insertCopy(.{ .file_id = 2, .offset = 0 }, "other");
        other.release();
        try std.testing.expectEqual(@as(usize, 14), cache.stats().bytes);
        try std.testing.expectEqualStrings("data", first.bytes());
        cache.invalidateFile(1);

        try std.testing.expectEqual(@as(usize, 9), owner.stats().allocated_bytes);
    }

    try std.testing.expectEqual(@as(usize, 0), owner.stats().allocated_bytes);
}

fn ownedWithFailures(allocator: std.mem.Allocator) !void {
    const CountingAllocator = @import("../util/counting_allocator.zig").CountingAllocator;
    var owner = CountingAllocator{ .parent = std.testing.allocator };
    defer std.testing.expectEqual(
        @as(usize, 0),
        owner.stats().allocated_bytes,
    ) catch @panic("owned allocation leaked");
    var cache = Shard.init(allocator, Io{ .backend = std.testing.io }, 9);
    defer cache.deinit();
    for (0..20) |i| {
        const allocation = try owner.allocator().dupe(u8, "dataTAIL");
        var handle = try cache.insertOwned(.{ .file_id = 1, .offset = i }, .{
            .data = allocation[0..4],
            .allocation = allocation,
            .allocator = owner.allocator(),
        });
        handle.release();
    }
}

test "block cache: owned insertion consumes input through every cache allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, ownedWithFailures, .{});
}

test "block cache: concurrent duplicate insertions share one immutable entry" {
    const Context = struct {
        cache: *Shard,
        start: *std.atomic.Value(bool),
        handle: ?Handle = null,
        failure: ?anyerror = null,

        fn run(ctx: *@This()) void {
            while (!ctx.start.load(.acquire)) {
                std.atomic.spinLoopHint();
            }
            ctx.handle = ctx.cache.insertCopy(.{ .file_id = 7, .offset = 0 }, "abcd") catch |err| {
                ctx.failure = err;
                return;
            };
        }
    };
    var cache = Shard.init(std.testing.allocator, Io{ .backend = std.testing.io }, 4);
    defer cache.deinit();

    var start = std.atomic.Value(bool).init(false);
    var contexts: [8]Context = undefined;
    var threads: [8]std.Thread = undefined;
    var started: usize = 0;

    {
        defer {
            start.store(true, .release);
            for (threads[0..started]) |thread| {
                thread.join();
            }
        }
        for (&contexts, 0..) |*ctx, i| {
            ctx.* = .{ .cache = &cache, .start = &start };
            threads[i] = try std.Thread.spawn(.{}, Context.run, .{ctx});
            started += 1;
        }
    }

    defer {
        for (contexts[0..started]) |*ctx| {
            if (ctx.handle) |*handle| {
                handle.release();
            }
        }
    }

    for (contexts[0..started]) |ctx| {
        if (ctx.failure) |err| {
            return err;
        }
    }
    try std.testing.expectEqual(@as(usize, 1), cache.map.count());
    try std.testing.expectEqual(@as(usize, 4), cache.stats().bytes);

    for (contexts[0..started]) |ctx| {
        try std.testing.expectEqual(contexts[0].handle.?.entry, ctx.handle.?.entry);
        try std.testing.expectEqualStrings("abcd", ctx.handle.?.bytes());
    }
    try std.testing.expectEqual(@as(usize, 8), contexts[0].handle.?.entry.refs.load(.acquire));
    // All holders remain valid while a different inserted block exceeds budget.

    var other = try cache.insertCopy(.{ .file_id = 8, .offset = 0 }, "efgh");
    other.release();
    for (contexts[0..started]) |ctx| {
        try std.testing.expectEqualStrings("abcd", ctx.handle.?.bytes());
    }

    for (contexts[0..started]) |*ctx| {
        ctx.handle.?.release();
        ctx.handle = null;
    }

    var final = try cache.insertCopy(.{ .file_id = 9, .offset = 0 }, "ijkl");
    final.release();
    try std.testing.expectEqual(@as(usize, 4), cache.stats().bytes);
    try std.testing.expect(cache.stats().evictions >= 2);
}

test "block cache: candidate allocation duplicate cleanup and victim frees run outside mutex" {
    const WatchingAllocator = struct {
        mutex: *Io.Mutex = undefined,
        allocations: usize = 0,
        check_frees: bool = false,
        frees: usize = 0,
        locked_allocation: bool = false,
        locked_free: bool = false,

        fn alloc(
            ctx: *anyopaque,
            len: usize,
            alignment: std.mem.Alignment,
            ret_addr: usize,
        ) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.allocations < 2) {
                if (self.mutex.tryLock(Io{ .backend = std.testing.io })) {
                    self.mutex.unlock(Io{ .backend = std.testing.io });
                } else {
                    self.locked_allocation = true;
                }
            }
            self.allocations += 1;
            return std.testing.allocator.rawAlloc(len, alignment, ret_addr);
        }

        fn free(
            ctx: *anyopaque,
            bytes: []u8,
            alignment: std.mem.Alignment,
            ret_addr: usize,
        ) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.check_frees) {
                if (self.mutex.tryLock(Io{ .backend = std.testing.io })) {
                    self.mutex.unlock(Io{ .backend = std.testing.io });
                } else {
                    self.locked_free = true;
                }
                self.frees += 1;
            }
            std.testing.allocator.rawFree(bytes, alignment, ret_addr);
        }

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{
                .ptr = self,
                .vtable = &.{
                    .alloc = alloc,
                    .free = free,
                    .resize = std.mem.Allocator.noResize,
                    .remap = std.mem.Allocator.noRemap,
                },
            };
        }
    };
    var watching = WatchingAllocator{};
    var cache = Shard.init(watching.allocator(), Io{ .backend = std.testing.io }, 1024);
    watching.mutex = &cache.mutex;
    defer cache.deinit();
    var first = try cache.insertCopy(.{ .file_id = 1, .offset = 0 }, "original");
    defer first.release();
    try std.testing.expect(!watching.locked_allocation);
    watching.allocations = 0;
    watching.check_frees = true;
    var duplicate = try cache.insertCopy(.{ .file_id = 1, .offset = 0 }, "ignored");
    watching.check_frees = false;
    defer duplicate.release();
    try std.testing.expectEqual(first.entry, duplicate.entry);
    try std.testing.expectEqualStrings("original", duplicate.bytes());
    try std.testing.expectEqual(@as(usize, 2), watching.frees);
    try std.testing.expect(!watching.locked_allocation);
    try std.testing.expect(!watching.locked_free);
    // Keep the original pinned while several other entries accumulate.
    for (2..5) |id| {
        var extra = try cache.insertCopy(.{ .file_id = id, .offset = 0 }, "abcd");
        extra.release();
    }
    cache.capacity = 4;
    watching.frees = 0;
    watching.check_frees = true;
    var last = try cache.insertCopy(.{ .file_id = 5, .offset = 0 }, "efgh");
    watching.check_frees = false;
    defer last.release();
    try std.testing.expectEqual(@as(usize, 6), watching.frees);
    try std.testing.expect(!watching.locked_free);
    try std.testing.expectEqual(@as(u64, 3), cache.stats().evictions);
    try std.testing.expectEqualStrings("original", first.bytes());
    try std.testing.expectEqualStrings("original", duplicate.bytes());
}

test "block cache: concurrent churn keeps pinned bytes valid during detached destruction" {
    const Context = struct {
        cache: *Shard,
        id: u64,
        failure: ?anyerror = null,

        fn run(ctx: *@This()) void {
            ctx.exercise() catch |err| {
                ctx.failure = err;
            };
        }

        fn exercise(ctx: *@This()) !void {
            for (0..200) |i| {
                var bytes: [32]u8 = @splat(@as(u8, @intCast(ctx.id)));
                var handle = try ctx.cache.insertCopy(.{ .file_id = ctx.id, .offset = i }, &bytes);
                defer handle.release();
                try std.testing.expectEqualSlices(u8, &bytes, handle.bytes());
            }
        }
    };
    var cache = Shard.init(std.testing.allocator, Io{ .backend = std.testing.io }, 64);
    defer cache.deinit();
    var contexts: [4]Context = undefined;
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    {
        defer {
            for (threads[0..started]) |thread| {
                thread.join();
            }
        }
        for (&contexts, 0..) |*ctx, i| {
            ctx.* = .{ .cache = &cache, .id = i };
            threads[i] = try std.Thread.spawn(.{}, Context.run, .{ctx});
            started += 1;
        }
    }
    for (contexts) |ctx| {
        if (ctx.failure) |err| {
            return err;
        }
    }
    var last = try cache.insertCopy(.{ .file_id = 100, .offset = 0 }, "final");
    last.release();
    try std.testing.expect(cache.stats().bytes <= 64);
    try std.testing.expect(cache.stats().evictions > 0);
}

test "block cache: invalidation works without allocations and preserves active handles" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var cache = Shard.init(failing.allocator(), .{ .backend = std.testing.io }, 256);
    defer cache.deinit();
    const retired_key = Key{ .file_id = 1, .offset = 0 };
    const pinned_key = Key{ .file_id = 1, .offset = 4 };
    const other_key = Key{ .file_id = 2, .offset = 0 };
    var retired = try cache.insertCopy(retired_key, "gone");
    retired.release();
    var other = try cache.insertCopy(other_key, "keep");
    other.release();

    {
        var pinned = try cache.insertCopy(pinned_key, "held");
        defer pinned.release();
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;

        cache.invalidateFile(1);

        try std.testing.expect(cache.acquire(retired_key) == null);
        try std.testing.expectEqualStrings("held", pinned.bytes());
        try std.testing.expectEqual(@as(usize, 8), cache.stats().bytes);
    }

    cache.invalidateFile(1);

    try std.testing.expect(cache.acquire(pinned_key) == null);
    var remaining = cache.acquire(other_key) orelse return error.TestUnexpectedResult;
    defer remaining.release();
    try std.testing.expectEqualStrings("keep", remaining.bytes());
    try std.testing.expectEqual(@as(usize, 4), cache.stats().bytes);
}

test "block cache checked pages: final bitmap byte trusts a complete page-end record" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "page", .{ .read = true });
    defer file.close(io.backend);
    const start = vlog_page_bytes - 48;
    var page: [vlog_page_bytes]u8 = @splat(0);
    const record = testVlogRecord(1, "k", "edgeval", page[start..]);
    try std.testing.expectEqual(@as(usize, vlog_page_bytes), start + record.len);
    try std.testing.expectEqual(@as(usize, vlog_page_bitmap_bytes - 1), start / 8 / 8);
    try disk.pwriteAll(file, io, &page, 0);

    var cache = BlockCache.init(std.testing.allocator, io, vlog_page_allocation_bytes);
    defer cache.deinit();
    var held = try cache.loadVlogPage(
        .{ .file_id = 111, .offset = vlog_page_namespace },
        file,
        io,
    );
    defer held.release();
    try std.testing.expectEqual(@as(usize, 0), held.testValidationChecks());
    var output: [7]u8 = undefined;
    try std.testing.expectEqualStrings("edgeval", try held.readValue(
        start,
        "k",
        output.len,
        .{ .buffer = &output },
    ));
    try std.testing.expectEqual(@as(usize, 1), held.testValidationChecks());
    for (0..3) |_| {
        try std.testing.expectEqualStrings("edgeval", try held.readValue(
            start,
            "k",
            output.len,
            .{ .buffer = &output },
        ));
    }
    try std.testing.expectEqual(@as(usize, 1), held.testValidationChecks());

    // A trusted last-byte bit must still bind identity and extent before allocation.
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.VLogCorrupted, held.readValue(
        start,
        "x",
        output.len,
        .{ .allocator = failing.allocator() },
    ));
    for ([_]usize{ 0, 6, 8, std.math.maxInt(usize) }) |length| {
        try std.testing.expectError(error.VLogCorrupted, held.readValue(
            start,
            "k",
            length,
            .{ .allocator = failing.allocator() },
        ));
    }
    for ([_]usize{ start + 1, vlog_page_bytes - 8, vlog_page_bytes }) |offset| {
        try std.testing.expectError(error.VLogCorrupted, held.readValue(
            offset,
            "k",
            output.len,
            .{ .allocator = failing.allocator() },
        ));
    }
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 1), held.testValidationChecks());

    try std.testing.expectError(error.OutOfMemory, held.readValue(
        start,
        "k",
        output.len,
        .{ .allocator = failing.allocator() },
    ));
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 1), held.testValidationChecks());
    try std.testing.expectEqualStrings("edgeval", try held.readValue(
        start,
        "k",
        output.len,
        .{ .buffer = &output },
    ));
}
