//! VLog manager: the file set for one db — the active writer, on-demand
//! readers for cross-file reads, the shared-id counter, and the `closing`
//! gate that refuses new reads while a file is being retired.

const std = @import("std");

const disk = @import("../io/io.zig");
const Io = @import("../io/io.zig").Io;
const writer = @import("writer.zig");
const reader = @import("reader.zig");

pub const min_file_size: u64 = 1 << 20; // keeps `< threshold` meaningful and u32-safe

pub const Manager = struct {
    allocator: std.mem.Allocator,
    io: Io,
    readers_mutex: Io.Mutex = .init,
    dir: disk.Dir,
    writer: writer.Writer,
    next_id: u64,
    threshold: u64,
    /// Set from the shared cache before this manager is published to readers.
    cache_budget: ?usize = null,
    /// Retained reader handles keyed by file id; the cache itself is the
    /// "active reader" ref that deletion logic must respect.
    readers: std.AutoHashMap(u64, *reader.Reader.Holder),
    closing: std.AutoHashMap(u64, void),
    /// VLog id → the newest WAL id that points at it. A separate leaf lock lets
    /// the write path register inside its own lock without
    /// inverting order; queries treat `wal_id < log_number` as absent
    /// and the janitor purges those rows lazily.
    replayable: std.AutoHashMap(u64, u64),
    refs_mutex: Io.Mutex = Io.Mutex.init,
    // Test-only observation of the retirement-gated acquisition path.
    reader_acquisitions: if (@import("builtin").is_test) std.atomic.Value(usize) else void =
        if (@import("builtin").is_test) .init(0) else {},

    /// A stack-local lease for one synchronous scan. Do not copy after first
    /// use, share between threads, or retain beyond the captured scan View.
    /// Deinitialize before releasing that View (and before closing Manager).
    /// The View's active-read epoch protects old targets between file switches;
    /// this holder additionally prevents retirement of the currently read file.
    pub const ScanReadContext = struct {
        manager: *Manager,
        holder: ?*reader.Reader.Holder = null,
        page_cursor: reader.ScanPageCursor = .{},

        pub fn deinit(self: *ScanReadContext) void {
            self.page_cursor.clear();
            if (self.holder) |holder| {
                holder.release();
            }
            self.* = undefined;
        }

        pub fn readValueTo(
            self: *ScanReadContext,
            file_id: u64,
            offset: u64,
            expected_key: []const u8,
            value_len: usize,
            target: @import("../util/read_target.zig").Target,
            cache: ?*@import("../cache/block_cache.zig").BlockCache,
            max_record_bytes: usize,
        ) ![]const u8 {
            errdefer self.page_cursor.clear();
            if (self.holder) |holder| {
                if (holder.data.file_id != file_id) {
                    self.page_cursor.clear();
                    holder.release();
                    self.holder = null;
                }
            }
            if (self.holder == null) {
                self.holder = self.manager.acquireReader(file_id) catch |err| switch (err) {
                    error.FileNotFound => return error.VLogCorrupted,
                    else => return err,
                };
            }
            // An acquired lease survives markClosing/retire; retire returns
            // FileBusy until this context releases it. Re-entry after a switch
            // always passes the closing gate again.
            return self.holder.?.data.readScanValueTo(
                offset,
                expected_key,
                value_len,
                target,
                cache,
                max_record_bytes,
                &self.page_cursor,
            );
        }
    };

    pub fn open(
        allocator: std.mem.Allocator,
        dir: disk.Dir,
        io: Io,
        first_id: u64,
        threshold: u64,
    ) (error{InvalidOptions} || disk.File.OpenError ||
        std.fmt.BufPrintError || std.mem.Allocator.Error)!Manager {
        if (threshold < min_file_size or threshold > std.math.maxInt(u32)) {
            return error.InvalidOptions;
        }
        var m = Manager{
            .allocator = allocator,
            .io = io,
            .dir = dir,
            .writer = try writer.Writer.create(dir, io, first_id, threshold),
            .next_id = first_id + 1,
            .threshold = threshold,
            .readers = std.AutoHashMap(u64, *reader.Reader.Holder).init(allocator),
            .closing = std.AutoHashMap(u64, void).init(allocator),
            .replayable = std.AutoHashMap(u64, u64).init(allocator),
        };
        errdefer m.readers.deinit();
        errdefer m.closing.deinit();
        errdefer m.replayable.deinit();
        return m;
    }

    /// `value_crc`, when present, was calculated over the same value bytes.
    pub fn append(
        self: *Manager,
        io: Io,
        seq: u64,
        expire_at: u64,
        key: []const u8,
        value: []const u8,
        value_crc: ?u32,
    ) (Io.file.WritePositionalError || disk.File.OpenError ||
        std.fmt.BufPrintError || Io.file.SyncError)!writer.Pointer {
        const p = try self.writer.append(io, seq, expire_at, key, value, value_crc);
        // The id space is shared with WAL/SST files; a manifest allocator
        // becomes the source once one exists — the local +1 is the bootstrap.
        self.next_id = self.writer.file_id + 1;
        return p;
    }

    /// Persist active values before publishing pointer SSTs or pointer WAL watermarks.
    pub fn sync(self: *Manager, io: Io) disk.DirectorySyncError!void {
        try self.writer.sync(io);
    }

    /// Preflight a referenced record before allocating its output buffers.
    /// Keep the usual retirement gate and pin for the entire header/length read.
    pub fn validateReadAt(
        self: *Manager,
        io: Io,
        file_id: u64,
        offset: u64,
        key_len: usize,
        value_len: usize,
    ) (error{
        FileClosing,
        VLogCorrupted,
        UnsupportedFormatVersion,
    } || Io.file.ReadPositionalError || disk.File.LengthError ||
        disk.File.OpenError || std.fmt.BufPrintError || std.mem.Allocator.Error)!void {
        const holder = self.acquireReader(file_id) catch |err| switch (err) {
            // A visible index pointer to an absent VLog is damaged storage.
            error.FileNotFound => return error.VLogCorrupted,
            else => return err,
        };
        defer holder.release();
        _ = io;
        try holder.data.validateReadAt(offset, key_len, value_len);
    }

    /// Pin once through validation, result allocation and copy. Byte-cache hits
    /// observe the same immutable snapshot as readAtCached, while still passing
    /// the file retirement gate; cache entries themselves never pin a file.
    pub fn readValueTo(
        self: *Manager,
        io: Io,
        file_id: u64,
        offset: u64,
        expected_key: []const u8,
        value_len: usize,
        target: @import("../util/read_target.zig").Target,
        cache: ?*@import("../cache/block_cache.zig").BlockCache,
        max_record_bytes: usize,
    ) ![]const u8 {
        const holder = self.acquireReader(file_id) catch |err| switch (err) {
            error.FileNotFound => return error.VLogCorrupted,
            else => return err,
        };
        defer holder.release();
        _ = io;
        return holder.data.readValueTo(
            offset,
            expected_key,
            value_len,
            target,
            cache,
            max_record_bytes,
        );
    }

    /// All reads pin a separate read-only handle, independent of writer rotation.
    pub fn readAt(
        self: *Manager,
        io: Io,
        file_id: u64,
        offset: u64,
        key_buf: []u8,
        val_buf: []u8,
    ) (error{
        FileClosing,
        VLogCorrupted,
        UnsupportedFormatVersion,
    } || Io.file.ReadPositionalError ||
        disk.File.OpenError || std.fmt.BufPrintError || std.mem.Allocator.Error)!reader.ReadResult {
        const holder = try self.acquireReader(file_id);
        defer holder.release();
        _ = io;
        return holder.data.readAt(offset, key_buf, val_buf);
    }

    /// Cache hits must pass the same closing gate and temporary reader pin as
    /// disk reads. The byte cache never retains a file handle or GC reference.
    pub fn readAtCached(
        self: *Manager,
        io: Io,
        file_id: u64,
        offset: u64,
        key_buf: []u8,
        val_buf: []u8,
        cache: *@import("../cache/block_cache.zig").BlockCache,
    ) (error{
        FileClosing,
        VLogCorrupted,
        UnsupportedFormatVersion,
    } || Io.file.ReadPositionalError ||
        disk.File.OpenError || std.fmt.BufPrintError || std.mem.Allocator.Error)!reader.ReadResult {
        const holder = try self.acquireReader(file_id);
        defer holder.release();
        _ = io;
        return holder.data.readAtCached(offset, key_buf, val_buf, cache);
    }

    pub fn readAtCachedLimit(
        self: *Manager,
        io: Io,
        file_id: u64,
        offset: u64,
        key_buf: []u8,
        val_buf: []u8,
        cache: *@import("../cache/block_cache.zig").BlockCache,
        max_record_bytes: usize,
    ) (error{
        FileClosing,
        VLogCorrupted,
        UnsupportedFormatVersion,
    } || Io.file.ReadPositionalError ||
        disk.File.OpenError || std.fmt.BufPrintError || std.mem.Allocator.Error)!reader.ReadResult {
        const holder = try self.acquireReader(file_id);
        defer holder.release();
        _ = io;
        return holder.data.readAtCachedLimit(offset, key_buf, val_buf, cache, max_record_bytes);
    }

    fn acquireReader(self: *Manager, file_id: u64) !*reader.Reader.Holder {
        self.readers_mutex.lockUncancelable(self.io);
        defer self.readers_mutex.unlock(self.io);
        if (@import("builtin").is_test) {
            _ = self.reader_acquisitions.fetchAdd(1, .monotonic);
        }
        if (self.closing.contains(file_id)) {
            return error.FileClosing;
        }
        const gop = try self.readers.getOrPut(file_id);
        if (!gop.found_existing) {
            errdefer _ = self.readers.remove(file_id);
            gop.value_ptr.* = try reader.Reader.openWithCacheBudget(
                self.allocator,
                self.dir,
                self.io,
                file_id,
                self.cache_budget,
            );
        }
        gop.value_ptr.*.acquire();
        return gop.value_ptr.*;
    }

    /// Drop an idle cached handle so the deletion gate can observe no readers.
    pub fn evictReader(self: *Manager, file_id: u64) void {
        self.readers_mutex.lockUncancelable(self.io);
        defer self.readers_mutex.unlock(self.io);
        if (self.readers.get(file_id)) |holder| {
            if (holder.refCount() == 1) {
                _ = self.readers.remove(file_id);
                holder.release();
            }
        }
    }

    pub fn hasReader(self: *Manager, file_id: u64) bool {
        self.readers_mutex.lockUncancelable(self.io);
        defer self.readers_mutex.unlock(self.io);
        return self.readers.contains(file_id);
    }

    /// Retirement gate: once set, new reads of this file fail with
    /// `FileClosing`; holders already in the cache keep working until the
    /// deletion decision releases them.
    pub fn markClosing(self: *Manager, file_id: u64) !void {
        self.readers_mutex.lockUncancelable(self.io);
        defer self.readers_mutex.unlock(self.io);
        try self.closing.put(file_id, {});
    }

    /// Deletion-gate step before unlink: close the gate and drop the
    /// cached handle so no reader can reach the file again. A read
    /// already past this check is covered by the source pin it holds
    /// for the whole pread.
    pub fn retire(self: *Manager, file_id: u64) !void {
        self.readers_mutex.lockUncancelable(self.io);
        defer self.readers_mutex.unlock(self.io);
        try self.closing.put(file_id, {});
        if (self.readers.get(file_id)) |holder| {
            if (holder.refCount() > 1) {
                return error.FileBusy;
            }
        }
        if (self.readers.fetchRemove(file_id)) |kv| {
            kv.value.release();
        }
    }

    /// Record that `wal_id` references `vlog_id`. The newest WAL wins:
    /// protection must hold while ANY replayable WAL points at the
    /// file, and `wal_id >= log_number` for the newest is exactly that.
    pub fn registerReplayable(
        self: *Manager,
        io: Io,
        vlog_id: u64,
        wal_id: u64,
    ) error{OutOfMemory}!void {
        self.refs_mutex.lockUncancelable(io);
        defer self.refs_mutex.unlock(io);
        const gop = try self.replayable.getOrPut(vlog_id);
        if (!gop.found_existing or gop.value_ptr.* < wal_id) {
            gop.value_ptr.* = wal_id;
        }
    }

    /// True while the newest WAL referencing the file still needs replay.
    /// A stale row reads as absent — its WAL
    /// is already consumed, so there is nothing left to protect.
    pub fn replayableProtected(
        self: *Manager,
        io: Io,
        vlog_id: u64,
        log_number: u64,
    ) bool {
        self.refs_mutex.lockUncancelable(io);
        defer self.refs_mutex.unlock(io);
        const wal_id = self.replayable.get(vlog_id) orelse return false;
        return wal_id >= log_number;
    }

    /// Lazy reclamation on janitor cycles: drop rows whose WAL has been
    /// consumed. Best effort — an OOM mid-pass leaves rows that still
    /// read as absent until the next cycle.
    pub fn purgeReplayable(self: *Manager, io: Io, log_number: u64) usize {
        self.refs_mutex.lockUncancelable(io);
        defer self.refs_mutex.unlock(io);
        var stale: std.ArrayListUnmanaged(u64) = .empty;
        defer stale.deinit(self.allocator);
        var it = self.replayable.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.* < log_number) {
                stale.append(self.allocator, e.key_ptr.*) catch break;
            }
        }
        for (stale.items) |id| {
            _ = self.replayable.remove(id);
        }
        return stale.items.len;
    }

    pub fn close(self: *Manager, io: Io) void {
        self.writer.close(io);
        var it = self.readers.valueIterator();
        while (it.next()) |holder| {
            holder.*.release();
        }
        self.readers.deinit();
        self.closing.deinit();
        self.replayable.deinit();
    }
};

test "manager: options validation refuses tiny or over-u32 thresholds" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    try std.testing.expectError(
        error.InvalidOptions,
        Manager.open(std.testing.allocator, tmp.dir, io, 1, 1024),
    );
    try std.testing.expectError(
        error.InvalidOptions,
        Manager.open(std.testing.allocator, tmp.dir, io, 1, @as(u64, std.math.maxInt(u32)) + 1),
    );
    var m = try Manager.open(std.testing.allocator, tmp.dir, io, 1, min_file_size);
    m.close(io); // no readers, no writers — just releases
}

test "manager: 1 MiB threshold with 32 KiB values rotates; cross-file reads work" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var m = try Manager.open(std.testing.allocator, tmp.dir, io, 1, min_file_size);
    defer m.close(io);

    // 32816 B per entry: 31 fit in 1 MiB, the 32nd rotates — multi-entry
    // batches per file, pre-write rotation, start offsets always below min.
    const value: [32768]u8 = @splat('v');
    var ptrs: [40]writer.Pointer = undefined;
    for (0..40) |i| {
        var kbuf: [16]u8 = undefined;
        const key = try std.fmt.bufPrint(&kbuf, "key{d}", .{i});
        ptrs[i] = try m.append(
            io,
            @intCast(i + 1),
            0,
            key,
            &value,
            null,
        );
        try std.testing.expect(ptrs[i].offset < min_file_size);
        try std.testing.expect(ptrs[i].offset % 8 == 0);
    }
    try std.testing.expect(ptrs[39].file_id >= 2); // rotation really happened

    var kout: [16]u8 = undefined;
    var vout: [32768]u8 = undefined;

    // Old file: goes through the cached read-only handle.
    const old = ptrs[0];
    const r1 = try m.readAt(io, old.file_id, old.offset, &kout, &vout);
    try std.testing.expectEqual(@as(u64, 1), r1.seq);
    try std.testing.expectEqualStrings("key0", r1.key);
    try std.testing.expectEqualSlices(u8, &value, r1.value);

    // The active file also uses an independently owned read handle.
    const last = ptrs[39];
    const r2 = try m.readAt(io, last.file_id, last.offset, &kout, &vout);
    try std.testing.expectEqual(@as(u64, 40), r2.seq);
    try std.testing.expectEqualStrings("key39", r2.key);

    // Retirement gate.
    try m.markClosing(old.file_id);
    try std.testing.expectError(
        error.FileClosing,
        m.readAt(io, old.file_id, old.offset, &kout, &vout),
    );
}

test "manager: retirement waits for pinned reads" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var m = try Manager.open(std.testing.allocator, tmp.dir, io, 1, min_file_size);
    defer m.close(io);

    const p = try m.append(
        io,
        1,
        0,
        "key",
        "value",
        null,
    );
    {
        const held = try m.acquireReader(p.file_id);
        defer held.release();
        try std.testing.expectError(error.FileBusy, m.retire(p.file_id));
        try std.testing.expectError(error.FileClosing, m.acquireReader(p.file_id));
        var key: [3]u8 = undefined;
        var value: [5]u8 = undefined;
        const result = try held.data.readAt(p.offset, &key, &value);
        try std.testing.expectEqualStrings("value", result.value);
    }

    try m.retire(p.file_id);
    try std.testing.expect(!m.hasReader(p.file_id));
}

test "manager cache: retirement gates hits without cache-owned reader pins" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var manager = try Manager.open(a, tmp.dir, io, 1, min_file_size);
    defer manager.close(io);

    var cache = @import("../cache/block_cache.zig").BlockCache.init(a, io, 4096);
    defer cache.deinit();

    const p = try manager.append(
        io,
        1,
        0,
        "key",
        "value",
        null,
    );

    var key: [3]u8 = undefined;
    var value: [5]u8 = undefined;
    _ = try manager.readAtCached(io, p.file_id, p.offset, &key, &value, &cache);
    _ = try manager.readAtCached(io, p.file_id, p.offset, &key, &value, &cache);
    try std.testing.expectEqual(@as(u64, 1), cache.stats().hits);

    try manager.markClosing(p.file_id);
    try std.testing.expectError(error.FileClosing, manager.readAtCached(
        io,
        p.file_id,
        p.offset,
        &key,
        &value,
        &cache,
    ));
    try manager.retire(p.file_id);
    try std.testing.expect(!manager.hasReader(p.file_id));
    try std.testing.expectError(error.FileClosing, manager.readAtCached(
        io,
        p.file_id,
        p.offset,
        &key,
        &value,
        &cache,
    ));
    // Cached copies outlive reader retirement without keeping the file busy.
    try std.testing.expect(cache.stats().bytes > 0);
}

test "manager preflight: reader pins release on success, corruption, and read failures" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var m = try Manager.open(std.testing.allocator, tmp.dir, io, 1, min_file_size);
    defer m.close(io);
    const p = try m.append(io, 1, 0, "key", "value", null);

    try std.testing.expect(!m.hasReader(p.file_id));
    try m.validateReadAt(io, p.file_id, p.offset, 3, 5);
    try std.testing.expect(m.hasReader(p.file_id));
    m.evictReader(p.file_id);
    try std.testing.expect(!m.hasReader(p.file_id));

    try std.testing.expectError(
        error.VLogCorrupted,
        m.validateReadAt(io, p.file_id, p.offset, 3, 4),
    );
    m.evictReader(p.file_id);
    try std.testing.expect(!m.hasReader(p.file_id));

    faults.read.arm(null, 0);
    defer faults.read.disarm();
    try std.testing.expectError(
        error.InputOutput,
        m.validateReadAt(io, p.file_id, p.offset, 3, 5),
    );
    try m.retire(p.file_id);
    try std.testing.expect(!m.hasReader(p.file_id));
    try std.testing.expectError(
        error.FileClosing,
        m.validateReadAt(io, p.file_id, p.offset, 3, 5),
    );
}

test "manager value: result allocation keeps a reader pin and retirement gates cached hits" {
    const DuringAllocation = struct {
        manager: *Manager,
        file_id: u64,
        retirement_error: ?anyerror = null,

        fn alloc(context: *anyopaque, _: usize, _: std.mem.Alignment, _: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.manager.retire(self.file_id) catch |err| {
                self.retirement_error = err;
            };
            return null;
        }

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{
                .ptr = self,
                .vtable = &.{
                    .alloc = alloc,
                    .resize = std.mem.Allocator.noResize,
                    .remap = std.mem.Allocator.noRemap,
                    .free = std.mem.Allocator.noFree,
                },
            };
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var m = try Manager.open(a, tmp.dir, io, 1, min_file_size);
    defer m.close(io);
    const p = try m.append(io, 1, 0, "key", "value", null);
    var cache = @import("../cache/block_cache.zig").BlockCache.init(a, io, 4096);
    defer cache.deinit();
    var output: [5]u8 = undefined;
    try std.testing.expectEqualStrings("value", try m.readValueTo(
        io,
        p.file_id,
        p.offset,
        "key",
        5,
        .{ .buffer = &output },
        &cache,
        8192,
    ));
    var during = DuringAllocation{ .manager = &m, .file_id = p.file_id };
    try std.testing.expectError(error.OutOfMemory, m.readValueTo(
        io,
        p.file_id,
        p.offset,
        "key",
        5,
        .{ .allocator = during.allocator() },
        &cache,
        8192,
    ));
    try std.testing.expectEqual(error.FileBusy, during.retirement_error.?);
    try std.testing.expectError(error.FileClosing, m.readValueTo(
        io,
        p.file_id,
        p.offset,
        "key",
        5,
        .{ .buffer = &output },
        &cache,
        8192,
    ));
    try m.retire(p.file_id);
    try std.testing.expect(!m.hasReader(p.file_id));
    try std.testing.expectError(error.VLogCorrupted, m.readValueTo(
        io,
        99,
        0,
        "key",
        5,
        .{ .buffer = &output },
        &cache,
        8192,
    ));
    try std.testing.expect(!m.hasReader(99));
}

test "manager preflight: missing referenced files are corruption and retirement still gates reads" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var m = try Manager.open(std.testing.allocator, tmp.dir, io, 1, min_file_size);
    defer m.close(io);

    try std.testing.expectError(error.VLogCorrupted, m.validateReadAt(io, 99, 0, 3, 5));
    try std.testing.expect(!m.hasReader(99));
    // Failed open leaves no poisoned cache entry: creating the file permits retry.
    var w = try writer.Writer.create(tmp.dir, io, 99, min_file_size);
    defer w.close(io);
    _ = try w.append(io, 1, 0, "key", "value", null);
    try m.validateReadAt(io, 99, 0, 3, 5);

    {
        const pin = try m.acquireReader(99);
        defer pin.release();
        try std.testing.expectError(error.FileBusy, m.retire(99));
        try std.testing.expectError(error.FileClosing, m.validateReadAt(io, 99, 0, 3, 5));
        try pin.data.validateReadAt(0, 3, 5);
    }
    try m.retire(99);
    try std.testing.expect(!m.hasReader(99));
    try std.testing.expectError(error.FileClosing, m.validateReadAt(io, 99, 0, 3, 5));

    try m.markClosing(100);
    try std.testing.expectError(error.FileClosing, m.validateReadAt(io, 100, 0, 3, 5));
}

test "manager scan: one lease reuses acquisition and switches A to B to A" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var m = try Manager.open(a, tmp.dir, io, 1, min_file_size);
    defer m.close(io);
    const first = try m.append(io, 1, 0, "key", "first", null);
    const second = try m.append(io, 2, 0, "key", "other", null);
    var other = try writer.Writer.create(tmp.dir, io, 99, min_file_size);
    defer other.close(io);
    const third = try other.append(io, 3, 0, "key", "third", null);

    var context = Manager.ScanReadContext{ .manager = &m };
    {
        defer context.deinit();
        var output: [5]u8 = undefined;
        for ([_]writer.Pointer{ first, second, third, first }, 0..) |p, i| {
            const value = try context.readValueTo(
                p.file_id,
                p.offset,
                "key",
                5,
                .{ .buffer = &output },
                null,
                8192,
            );
            const expected = [_][]const u8{ "first", "other", "third", "first" };
            try std.testing.expectEqualStrings(expected[i], value);
            const acquisitions = [_]usize{ 1, 1, 2, 3 };
            try std.testing.expectEqual(acquisitions[i], m.reader_acquisitions.load(.monotonic));
            // Exactly one scan pin, including when switching back to a cached Reader.
            try std.testing.expectEqual(@as(u32, 2), context.holder.?.refCount());
        }
        try std.testing.expectEqual(@as(u32, 1), m.readers.get(third.file_id).?.refCount());
    }
    m.evictReader(first.file_id);
    m.evictReader(third.file_id);
    try std.testing.expect(!m.hasReader(first.file_id));
    try std.testing.expect(!m.hasReader(third.file_id));
}

test "manager scan: closing gates new leases while retirement waits for an in-flight lease" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var m = try Manager.open(std.testing.allocator, tmp.dir, io, 1, min_file_size);
    defer m.close(io);
    const p = try m.append(io, 1, 0, "key", "value", null);
    try m.markClosing(99);
    var output: [5]u8 = undefined;
    var context = Manager.ScanReadContext{ .manager = &m };
    defer context.deinit();

    try std.testing.expectError(error.FileClosing, context.readValueTo(
        99,
        0,
        "key",
        5,
        .{ .buffer = &output },
        null,
        8192,
    ));
    try std.testing.expect(context.holder == null);
    _ = try context.readValueTo(
        p.file_id,
        p.offset,
        "key",
        5,
        .{ .buffer = &output },
        null,
        8192,
    );
    try std.testing.expectError(error.FileBusy, m.retire(p.file_id));
    try std.testing.expectEqualStrings("value", try context.readValueTo(
        p.file_id,
        p.offset,
        "key",
        5,
        .{ .buffer = &output },
        null,
        8192,
    ));
    // Even a failed switch releases the previous lease before acquisition.
    try std.testing.expectError(error.FileClosing, context.readValueTo(
        99,
        0,
        "key",
        5,
        .{ .buffer = &output },
        null,
        8192,
    ));
    try std.testing.expect(context.holder == null);
    try m.retire(p.file_id);
    try std.testing.expect(!m.hasReader(p.file_id));
    try std.testing.expectError(error.FileClosing, context.readValueTo(
        p.file_id,
        p.offset,
        "key",
        5,
        .{ .buffer = &output },
        null,
        8192,
    ));
    try std.testing.expectError(error.VLogCorrupted, context.readValueTo(
        100,
        0,
        "key",
        5,
        .{ .buffer = &output },
        null,
        8192,
    ));
    try std.testing.expect(context.holder == null);
}

test "manager scan: read errors retain only the scoped lease and deinit releases it" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var m = try Manager.open(std.testing.allocator, tmp.dir, io, 1, min_file_size);
    defer m.close(io);
    const p = try m.append(io, 1, 0, "key", "value", null);
    var context = Manager.ScanReadContext{ .manager = &m };
    {
        defer context.deinit();
        var output: [5]u8 = undefined;
        try std.testing.expectError(error.VLogCorrupted, context.readValueTo(
            p.file_id,
            p.offset,
            "bad",
            5,
            .{ .buffer = &output },
            null,
            8192,
        ));
        try std.testing.expectError(error.OutOfMemory, context.readValueTo(
            p.file_id,
            p.offset,
            "key",
            5,
            .{ .allocator = std.testing.failing_allocator },
            null,
            8192,
        ));
        faults.read.arm(null, 0);
        defer faults.read.disarm();
        try std.testing.expectError(error.InputOutput, context.readValueTo(
            p.file_id,
            p.offset,
            "key",
            5,
            .{ .buffer = &output },
            null,
            8192,
        ));
        try std.testing.expectEqual(@as(usize, 1), m.reader_acquisitions.load(.monotonic));
        try std.testing.expectError(error.FileBusy, m.retire(p.file_id));
    }
    try m.retire(p.file_id);
    try std.testing.expect(!m.hasReader(p.file_id));
}

test "manager adaptive pages: actual rotated extents include bitmap cost at fixed cache budget" {
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    const cache_budget: usize = 64 << 20;
    const value: [4096]u8 = @splat(0x61);
    const key = "0123456789abcdef";
    const cases = [_]struct { threshold: u64, extent: u64, page_size: usize }{
        .{ .threshold = min_file_size, .extent = 1046304, .page_size = 65536 },
        .{ .threshold = 16 << 20, .extent = 16774080, .page_size = 65536 },
        .{ .threshold = 64 << 20, .extent = 67108776, .page_size = 8192 },
    };
    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var m = try Manager.open(a, tmp.dir, io, 1, case.threshold);
        defer m.close(io);
        m.cache_budget = cache_budget;
        const first = try m.append(io, 1, 0, key, &value, null);
        var seq: u64 = 2;
        while (m.writer.file_id == first.file_id) : (seq += 1) {
            _ = try m.append(io, seq, 0, key, &value, null);
        }
        const holder = try m.acquireReader(first.file_id);
        defer holder.release();
        const extent = try holder.data.file.length(io.backend);
        try std.testing.expectEqual(case.extent, extent);
        try std.testing.expect(extent < case.threshold);
        try std.testing.expectEqual(@as(?usize, cache_budget), m.cache_budget);
        try std.testing.expectEqual(case.page_size, holder.data.checked_page_bytes);
        try std.testing.expectEqual(extent & ~@as(u64, case.page_size - 1), holder.data.read_ahead_extent);
        var cache = @import("../cache/block_cache.zig").BlockCache.init(a, io, cache_budget);
        defer cache.deinit();
        var cursor: Manager.ScanReadContext = .{ .manager = &m };
        defer cursor.deinit();
        var out: [4096]u8 = undefined;
        try std.testing.expectEqualStrings(&value, try cursor.readValueTo(
            first.file_id,
            first.offset,
            key,
            value.len,
            .{ .buffer = &out },
            &cache,
            8192,
        ));
        const scan_page_size: usize = if (case.page_size == 8192) 16384 else case.page_size;
        try std.testing.expectEqual(scan_page_size, cursor.page_cursor.page_size);
    }
}

test "manager scan cursor: file switches and closing preserve one page and release before retirement" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var m = try Manager.open(a, tmp.dir, io, 1, min_file_size);
    defer m.close(io);
    const first = try m.append(io, 1, 0, "key", "value", null);
    const filler: [4096]u8 = @splat(0x61);
    for (0..17) |i| _ = try m.append(io, i + 2, 0, "pad", &filler, null);
    var other = try writer.Writer.create(tmp.dir, io, 99, min_file_size);
    defer other.close(io);
    const second = try other.append(io, 1, 0, "two", "other", null);
    for (0..17) |i| _ = try other.append(io, i + 2, 0, "pad", &filler, null);
    var cache = @import("../cache/block_cache.zig").BlockCache.init(a, io, 1 << 20);
    defer cache.deinit();
    var context = Manager.ScanReadContext{ .manager = &m };
    var output: [5]u8 = undefined;
    {
        defer context.deinit();
        _ = try context.readValueTo(
            first.file_id,
            first.offset,
            "key",
            5,
            .{ .buffer = &output },
            &cache,
            8192,
        );
        try std.testing.expect(context.page_cursor.page != null);
        try std.testing.expectError(error.FileBusy, m.retire(first.file_id));
        // The captured scan lease may finish even after the closing gate is set.
        _ = try context.readValueTo(
            first.file_id,
            first.offset,
            "key",
            5,
            .{ .buffer = &output },
            &cache,
            8192,
        );
        _ = try context.readValueTo(
            second.file_id,
            second.offset,
            "two",
            5,
            .{ .buffer = &output },
            &cache,
            8192,
        );
        try m.retire(first.file_id);
        cache.invalidateFile(first.file_id);
        try std.testing.expectEqual(
            @as(usize, @import("../cache/block_cache.zig").vlog_page_allocation_bytes),
            cache.stats().bytes,
        );
        // A failed switch clears both the second page and reader before gating A.
        try std.testing.expectError(error.FileClosing, context.readValueTo(
            first.file_id,
            first.offset,
            "key",
            5,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
        try std.testing.expect(context.holder == null);
        try std.testing.expect(context.page_cursor.page == null);
        cache.invalidateFile(second.file_id);
        try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
        _ = try context.readValueTo(
            second.file_id,
            second.offset,
            "two",
            5,
            .{ .buffer = &output },
            &cache,
            8192,
        );
        try std.testing.expectError(error.FileBusy, m.retire(second.file_id));
    }
    try m.retire(second.file_id);
    cache.invalidateFile(second.file_id);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
}
