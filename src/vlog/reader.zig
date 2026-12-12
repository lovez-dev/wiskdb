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
const Target = @import("../util/read_target.zig").Target;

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
    // Snapshot only complete pages at open. Appends remain readable through the
    // record path without stat calls or stale partial-page cache entries.
    read_ahead_extent: u64 = 0,
    // Stop speculative admissions when the observed working set does not reuse
    // pages. Independent atomics affect admission only, never record correctness.
    page_lookups: std.atomic.Value(usize) = .init(0),
    page_hits: std.atomic.Value(usize) = .init(0),
    page_disabled: std.atomic.Value(bool) = .init(false),
    // Approximate sequential-read hint: low 48 bits hold the last aligned end,
    // high 16 bits hold a saturating streak. Races can only change read-ahead
    // admission; cached bytes and requested records are still fully validated.
    sequential_hint: std.atomic.Value(u64) = .init(0),

    // Per-reader test instrumentation: no shared counter and no release overhead.
    validation_checks: if (@import("builtin").is_test) std.atomic.Value(usize) else void =
        if (@import("builtin").is_test) .init(0) else {},

    const page_bytes = 64 * 1024;
    const page_namespace: u64 = 1 << 63;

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
            .read_ahead_extent = (file.length(io.backend) catch 0) &
                ~@as(u64, page_bytes - 1),
        });
    }

    /// Read a value into owned or caller-provided storage after checking its
    /// reference identity and validating stored bytes before result allocation.
    /// Point reads retain the existing cache-admission policy.
    pub fn readValueTo(
        self: *Reader,
        offset: u64,
        expected_key: []const u8,
        value_len: usize,
        target: Target,
        cache: ?*BlockCache,
        max_record_bytes: usize,
    ) ![]const u8 {
        return self.readValueToInternal(offset, expected_key, value_len, target, cache, max_record_bytes, false);
    }

    /// Scans may retain validated large records for subsequent iterations.
    pub fn readValueToForScan(
        self: *Reader,
        offset: u64,
        expected_key: []const u8,
        value_len: usize,
        target: Target,
        cache: ?*BlockCache,
        max_record_bytes: usize,
    ) ![]const u8 {
        return self.readValueToInternal(offset, expected_key, value_len, target, cache, max_record_bytes, true);
    }

    /// Shared implementation; the caller pins the reader and enforces retirement.
    fn readValueToInternal(
        self: *Reader,
        offset: u64,
        expected_key: []const u8,
        value_len: usize,
        target: Target,
        cache: ?*BlockCache,
        max_record_bytes: usize,
        promote_large_scan_values: bool,
    ) ![]const u8 {
        if (offset % entry.entry_align != 0 or offset > std.math.maxInt(u32) or
            expected_key.len > std.math.maxInt(u32) or value_len > std.math.maxInt(u32))
        {
            return error.VLogCorrupted;
        }
        const payload_len = std.math.add(u64, expected_key.len, value_len) catch
            return error.VLogCorrupted;
        const record_len_u64 = std.math.add(
            u64,
            payload_len,
            entry.header_len + entry.crc_len,
        ) catch return error.VLogCorrupted;
        _ = std.math.add(u64, offset, record_len_u64) catch return error.VLogCorrupted;
        const record_len = std.math.cast(usize, record_len_u64) orelse return error.VLogCorrupted;
        // SST and VLog ids share the global file-id space, so this key cannot
        // alias an SST block. Cache admission remains bounded and best effort.
        const cache_key = @import("../cache/block_cache.zig").Key{
            .file_id = self.file_id,
            .offset = offset,
        };
        const cache_enabled = cache != null and max_record_bytes != 0 and
            record_len <= max_record_bytes;
        var record_checked = false;
        if (cache_enabled and record_len <= 8192) {
            switch (try self.readValueFromPage(
                offset,
                expected_key,
                value_len,
                target,
                cache.?,
                promote_large_scan_values,
            )) {
                .value => |value| return value,
                .fallback => record_checked = true,
                .ineligible => {},
            }
        }
        if (!record_checked and cache_enabled and cache.?.canStore(cache_key, 1)) {
            if (cache.?.acquireVlog(cache_key, null)) |cached| {
                var held = cached;
                defer held.release();
                return self.copyCachedValue(held, expected_key, value_len, target);
            }
        }

        var record: [8192]u8 = undefined;
        if (record_len <= record.len) {
            const bytes = record[0..record_len];
            disk.preadAll(self.file, self.io, bytes, offset) catch |err| switch (err) {
                error.UnexpectedEof => return error.VLogCorrupted,
                else => return err,
            };
            // A complete read proves the record extent, without a separate
            // header preflight or stat. No result storage exists before CRCs,
            // exact lengths and key identity have all been checked.
            if (cache_enabled and cache.?.canStore(cache_key, record_len)) {
                self.noteValidation();
                const cached = cache.?.insertVerifiedVlogCopyExpected(
                    cache_key,
                    bytes,
                    expected_key,
                    value_len,
                ) catch |err| switch (err) {
                    error.OutOfMemory => null,
                    else => return err,
                };
                if (cached) |held| {
                    var pinned = held;
                    defer pinned.release();
                    return target.copy(pinned.value());
                }
            }
            const value = try self.validatedValue(bytes, expected_key, value_len);
            return target.copy(value);
        }

        // Large values retain the allocation-safe header/extent preflight and
        // streaming read. Verify the requested key before allocating the value;
        // the streaming reader then verifies the complete payload CRC again.
        try self.validateReadAt(offset, expected_key.len, value_len);
        var key_stack: [256]u8 = undefined;
        const key = if (expected_key.len <= key_stack.len)
            key_stack[0..expected_key.len]
        else
            try self.allocator.alloc(u8, expected_key.len);
        defer if (expected_key.len > key_stack.len) self.allocator.free(key);
        try self.readInto(key, offset + entry.header_len);
        if (!std.mem.eql(u8, key, expected_key)) {
            return error.VLogCorrupted;
        }

        const result = try target.acquire(value_len);
        errdefer target.release(result);
        const read = try self.readAtImpl(offset, key, result, cache, max_record_bytes);
        if (read.value.len != value_len or !std.mem.eql(u8, read.key, expected_key)) {
            return error.VLogCorrupted;
        }
        return result;
    }

    fn observeSequential(self: *Reader, offset: u64, record_len: usize) !bool {
        const end = std.math.add(u64, offset, record_len) catch return error.VLogCorrupted;
        const aligned_end = (std.math.add(u64, end, entry.entry_align - 1) catch
            return error.VLogCorrupted) & ~@as(u64, entry.entry_align - 1);
        const end_mask = (@as(u64, 1) << 48) - 1;
        if (aligned_end > end_mask) return error.VLogCorrupted;
        const previous = self.sequential_hint.load(.monotonic);
        const previous_streak: u16 = @intCast(previous >> 48);
        const streak: u16 = if (previous_streak != 0 and (previous & end_mask) == offset)
            previous_streak +| 1
        else
            1;
        self.sequential_hint.store((@as(u64, streak) << 48) | aligned_end, .monotonic);
        return streak >= 8;
    }

    const PageResult = union(enum) {
        ineligible,
        fallback,
        value: []const u8,
    };

    /// Raw page snapshots occupy the existing cache budget. Only the requested
    /// record is trusted, after header, exact lengths, key and payload CRC checks;
    /// padding, orphan records and other page bytes are never interpreted here.
    /// The high offset bit is disjoint from record offsets (which fit u32), and
    /// global file ids keep both VLog namespaces disjoint from SST cache keys.
    fn readValueFromPage(
        self: *Reader,
        offset: u64,
        expected_key: []const u8,
        value_len: usize,
        target: Target,
        cache: *BlockCache,
        promote_large_scan_values: bool,
    ) !PageResult {
        // Observe crossing records too: their exact-read fallback must not break
        // a real sequential run at a page boundary. Large records never get here.
        const sequential = try self.observeSequential(
            offset,
            entry.header_len + expected_key.len + value_len + entry.crc_len,
        );
        const page_offset = offset & ~@as(u64, page_bytes - 1);
        const start: usize = @intCast(offset - page_offset);
        const record_len = entry.header_len + expected_key.len + value_len + entry.crc_len;
        if (record_len > page_bytes - start or
            page_offset + page_bytes > self.read_ahead_extent)
        {
            return .ineligible;
        }
        const key = @import("../cache/block_cache.zig").Key{
            .file_id = self.file_id,
            .offset = page_namespace | page_offset,
        };
        if (!cache.canStore(key, page_bytes)) return .ineligible;
        var disabled = self.page_disabled.load(.monotonic);
        if (!disabled) {
            const lookups = self.page_lookups.load(.monotonic);
            if (lookups >= 1024 and self.page_hits.load(.monotonic) < lookups / 2) {
                self.page_disabled.store(true, .monotonic);
                disabled = true;
            }
        }
        // A sequential exception is local to this streak. Never globally enable
        // speculative admissions again after a low-reuse working set disables them.
        if (disabled and !sequential) return .ineligible;
        const record_key = @import("../cache/block_cache.zig").Key{
            .file_id = self.file_id,
            .offset = offset,
        };
        // A record hit suppresses the page lookup and its admission counters.
        // The discriminator identifies the byte layout without interpreting data.
        if (cache.acquireVlog(record_key, key)) |cached| {
            var held = cached;
            defer held.release();
            switch (held) {
                .raw => |record_handle| {
                    const value = if (promote_large_scan_values)
                        try self.copyScanRecordToTarget(
                            cache,
                            record_key,
                            record_handle.bytes(),
                            expected_key,
                            value_len,
                            target,
                            true,
                        )
                    else
                        try self.copyCachedValue(held, expected_key, value_len, target);
                    return .{ .value = value };
                },
                .verified => return .{
                    .value = try self.copyCachedValue(held, expected_key, value_len, target),
                },
                .page => |page_handle| {
                    _ = self.page_lookups.fetchAdd(1, .monotonic);
                    _ = self.page_hits.fetchAdd(1, .monotonic);
                    const bytes = page_handle.bytes();
                    if (bytes.len < start + record_len) return .fallback;
                    const value = try self.copyScanRecordToTarget(
                        cache,
                        record_key,
                        bytes[start..][0..record_len],
                        expected_key,
                        value_len,
                        target,
                        promote_large_scan_values,
                    );
                    return .{ .value = value };
                },
            }
        }
        _ = self.page_lookups.fetchAdd(1, .monotonic);

        const page = self.allocator.alloc(u8, page_bytes) catch return .fallback;
        var transferred = false;
        defer if (!transferred) self.allocator.free(page);
        // Read-ahead is best effort: a fault outside the requested record must
        // not become a new read failure. The normal record read below determines
        // whether the requested extent itself is readable. Test fault injection
        // stays on that requested read, rather than on speculative extra bytes.
        if (comptime @import("builtin").is_test) {
            // Charge one requested read to the existing fault gate without
            // making speculative bytes part of its failure contract.
            try disk.preadAll(self.file, self.io, &.{}, offset);
        }
        const got = self.file.readPositionalAll(self.io.backend, page, page_offset) catch
            return .fallback;
        if (got != page.len) return .fallback;
        const result = try self.copyScanRecordToTarget(
            cache,
            record_key,
            page[start..][0..record_len],
            expected_key,
            value_len,
            target,
            promote_large_scan_values,
        );
        transferred = true; // insertOwned consumes page on errors and duplicate races.
        var held = cache.insertOwned(key, .{
            .data = page,
            .allocation = page,
            .allocator = self.allocator,
        }) catch return .{ .value = result };
        held.release();
        return .{ .value = result };
    }

    fn copyScanRecordToTarget(
        self: *Reader,
        cache: *BlockCache,
        record_key: @import("../cache/block_cache.zig").Key,
        record: []const u8,
        expected_key: []const u8,
        value_len: usize,
        target: Target,
        promote_large_scan_values: bool,
    ) ![]const u8 {
        if (promote_large_scan_values and value_len >= 4096 and cache.canStore(record_key, record.len)) {
            self.noteValidation();
            const verified = cache.insertVerifiedVlogCopyExpected(
                record_key,
                record,
                expected_key,
                value_len,
            ) catch |err| switch (err) {
                error.OutOfMemory => null,
                else => return err,
            };
            if (verified) |held| {
                var pinned = held;
                defer pinned.release();
                return target.copy(pinned.value());
            }
        }
        return target.copy(try self.validatedValue(record, expected_key, value_len));
    }

    fn copyCachedValue(
        self: *Reader,
        cached: @import("../cache/block_cache.zig").VlogHandle,
        expected_key: []const u8,
        value_len: usize,
        target: Target,
    ) ![]const u8 {
        const value = switch (cached) {
            .raw => |held| try self.validatedValue(held.bytes(), expected_key, value_len),
            .verified => |held| blk: {
                if (!held.matches(expected_key, value_len)) return error.VLogCorrupted;
                break :blk held.value();
            },
            .page => unreachable,
        };
        return target.copy(value);
    }

    fn noteValidation(self: *Reader) void {
        if (comptime @import("builtin").is_test) {
            _ = self.validation_checks.fetchAdd(1, .monotonic);
        }
    }

    fn validatedValue(
        self: *Reader,
        record: []const u8,
        expected_key: []const u8,
        value_len: usize,
    ) error{ VLogCorrupted, UnsupportedFormatVersion }![]const u8 {
        self.noteValidation();
        const decoded = try entry.decodeRecord(record);
        if (decoded.value.len != value_len or !std.mem.eql(u8, decoded.key, expected_key)) {
            return error.VLogCorrupted;
        }
        return decoded.value;
    }

    /// Validate an index pointer before allocating its key/value buffers. This
    /// reads only the fixed header; readAt still verifies the payload CRC.
    /// Lengths must match exactly, unlike readAt's spare-capacity buffers.
    pub fn validateReadAt(
        self: *Reader,
        offset: u64,
        key_len: usize,
        value_len: usize,
    ) (error{ VLogCorrupted, UnsupportedFormatVersion } ||
        Io.file.ReadPositionalError || disk.File.LengthError)!void {
        if (offset % entry.entry_align != 0 or offset > std.math.maxInt(u32) or
            key_len > std.math.maxInt(u32) or value_len > std.math.maxInt(u32))
        {
            return error.VLogCorrupted;
        }

        var hdr: [entry.header_len]u8 = undefined;
        disk.preadAll(self.file, self.io, &hdr, offset) catch |err| switch (err) {
            error.UnexpectedEof => return error.VLogCorrupted,
            else => |other| return other,
        };
        const h = try entry.decodeHeader(&hdr);
        if (h.key_len != key_len or h.val_len != value_len) {
            return error.VLogCorrupted;
        }

        const payload_len = std.math.add(u64, key_len, value_len) catch
            return error.VLogCorrupted;
        const record_len = std.math.add(u64, payload_len, entry.header_len + entry.crc_len) catch
            return error.VLogCorrupted;
        const record_end = std.math.add(u64, offset, record_len) catch
            return error.VLogCorrupted;
        // Only the pointer offset is u32; a complete record and its file may
        // extend beyond u32. Validate their extent using checked u64 arithmetic.
        // Readers have never required trailing alignment padding, but the key,
        // value and footer CRC must all exist even when the header agrees.
        if (record_end > try self.file.length(self.io.backend)) {
            return error.VLogCorrupted;
        }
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

test "reader verified cache: trusted hits skip CRC but raw records and pages revalidate" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var writer = try @import("writer.zig").Writer.create(tmp.dir, io, 109, 1 << 20);
    defer writer.close(io);
    const pointer = try writer.append(io, 7, 0, "key", "value", null);
    const holder = try Reader.open(a, tmp.dir, io, 109);
    defer holder.release();
    var cache = BlockCache.init(a, io, 1 << 20);
    defer cache.deinit();
    cache.enableProfiling(true);
    var result: [5]u8 = undefined;
    _ = try holder.data.readValueTo(pointer.offset, "key", 5, .{ .buffer = &result }, &cache, 8192);
    const checks = holder.data.validation_checks.load(.monotonic);
    try std.testing.expectEqual(@as(usize, 1), checks);
    const locks = cache.profiles().lookup.acquisitions;
    _ = try holder.data.readValueTo(pointer.offset, "key", 5, .{ .buffer = &result }, &cache, 8192);
    try std.testing.expectEqualStrings("value", &result);
    try std.testing.expectEqual(checks, holder.data.validation_checks.load(.monotonic));
    try std.testing.expectEqual(locks + 1, cache.profiles().lookup.acquisitions);

    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    for ([_][]const u8{ "bad", "keys" }) |wrong_key| {
        try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
            pointer.offset,
            wrong_key,
            5,
            .{ .allocator = failing.allocator() },
            &cache,
            8192,
        ));
    }
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        pointer.offset,
        "key",
        4,
        .{ .allocator = failing.allocator() },
        &cache,
        8192,
    ));
    try std.testing.expect(!failing.has_induced_failure);

    const key = @import("../cache/block_cache.zig").Key{ .file_id = 109, .offset = 0 };
    try std.testing.expect(cache.acquire(key) == null);
    var trusted = cache.acquireVlog(key, null).?;
    var trusted_record: [128]u8 = undefined;
    const trusted_len = trusted.verified.record().len;
    @memcpy(trusted_record[0..trusted_len], trusted.verified.record());
    trusted.release();
    var raw = try cache.insertCopy(key, trusted_record[0..trusted_len]);
    raw.release();
    const before_both = holder.data.validation_checks.load(.monotonic);
    _ = try holder.data.readValueTo(0, "key", 5, .{ .buffer = &result }, &cache, 8192);
    try std.testing.expectEqual(before_both, holder.data.validation_checks.load(.monotonic));

    cache.invalidateFile(109);
    raw = try cache.insertCopy(key, trusted_record[0..trusted_len]);
    raw.release();
    const before_raw = holder.data.validation_checks.load(.monotonic);
    _ = try holder.data.readValueTo(0, "key", 5, .{ .buffer = &result }, &cache, 8192);
    try std.testing.expectEqual(before_raw + 1, holder.data.validation_checks.load(.monotonic));
    raw = cache.acquire(key).?;
    @constCast(raw.bytes())[entry.header_len + 3] ^= 1;
    raw.release();
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        0,
        "key",
        5,
        .{ .allocator = failing.allocator() },
        &cache,
        8192,
    ));
    try std.testing.expect(!failing.has_induced_failure);
    cache.invalidateFile(109);

    var cache_oom_allocator = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var cache_oom = BlockCache.init(cache_oom_allocator.allocator(), io, 1 << 20);
    defer cache_oom.deinit();
    const before_oom = holder.data.validation_checks.load(.monotonic);
    _ = try holder.data.readValueTo(pointer.offset, "key", 5, .{ .buffer = &result }, &cache_oom, 8192);
    try std.testing.expectEqual(before_oom + 2, holder.data.validation_checks.load(.monotonic));
    try std.testing.expect(cache_oom_allocator.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), cache_oom.stats().bytes);

    // Raw pages never inherit verification from any neighboring record.
    var page: [Reader.page_bytes]u8 = @splat(0);
    try disk.preadAll(writer.file, io, page[0..48], 0);
    raw = try cache.insertCopy(.{ .file_id = 109, .offset = Reader.page_namespace }, &page);
    raw.release();
    holder.data.read_ahead_extent = Reader.page_bytes;
    const before_page = holder.data.validation_checks.load(.monotonic);
    for (0..2) |_| {
        _ = try holder.data.readValueTo(0, "key", 5, .{ .buffer = &result }, &cache, 8192);
    }
    try std.testing.expectEqual(before_page + 2, holder.data.validation_checks.load(.monotonic));
    raw = cache.acquire(.{ .file_id = 109, .offset = Reader.page_namespace }).?;
    @constCast(raw.bytes())[entry.header_len + 3] ^= 1;
    raw.release();
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        0,
        "key",
        5,
        .{ .allocator = failing.allocator() },
        &cache,
        8192,
    ));
    try std.testing.expect(!failing.has_induced_failure);
}

test "reader scan cache: promote validated page records for repeated scans" {
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 99, 1 << 20);
    defer w.close(io);

    const payload: [4096]u8 = @splat(0x5a);
    var pointers: [32]@import("writer.zig").Pointer = undefined;
    for (&pointers, 0..) |*pointer, i| {
        pointer.* = try w.append(io, i + 1, 0, "key", &payload, null);
    }
    const holder = try Reader.open(a, tmp.dir, io, 99);
    defer holder.release();
    var cache = BlockCache.init(a, io, 4 << 20);
    defer cache.deinit();
    var output: [payload.len]u8 = undefined;

    var checks = holder.data.validation_checks.load(.monotonic);
    try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueToForScan(
        pointers[0].offset,
        "key",
        payload.len,
        .{ .buffer = &output },
        &cache,
        8192,
    ));
    try std.testing.expectEqual(checks + 1, holder.data.validation_checks.load(.monotonic));
    // A page miss admits both the raw page and the fully validated requested record.
    try std.testing.expectEqual(@as(usize, 1), holder.data.page_lookups.load(.monotonic));
    checks = holder.data.validation_checks.load(.monotonic);
    _ = try holder.data.readValueToForScan(
        pointers[0].offset,
        "key",
        payload.len,
        .{ .buffer = &output },
        &cache,
        8192,
    );
    try std.testing.expectEqual(checks, holder.data.validation_checks.load(.monotonic));

    // A resident raw page promotes its requested record, never its neighbors.
    cache.invalidateFile(99);
    var page: [Reader.page_bytes]u8 = undefined;
    try disk.preadAll(w.file, io, &page, 0);
    var cached_page = try cache.insertCopy(.{
        .file_id = 99,
        .offset = Reader.page_namespace,
    }, &page);
    cached_page.release();
    checks = holder.data.validation_checks.load(.monotonic);
    _ = try holder.data.readValueToForScan(
        pointers[1].offset,
        "key",
        payload.len,
        .{ .buffer = &output },
        &cache,
        8192,
    );
    try std.testing.expectEqual(checks + 1, holder.data.validation_checks.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), holder.data.page_hits.load(.monotonic));
    checks = holder.data.validation_checks.load(.monotonic);
    _ = try holder.data.readValueToForScan(
        pointers[1].offset,
        "key",
        payload.len,
        .{ .buffer = &output },
        &cache,
        8192,
    );
    try std.testing.expectEqual(checks, holder.data.validation_checks.load(.monotonic));
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueToForScan(
        pointers[1].offset,
        "bad",
        payload.len,
        .{ .buffer = &output },
        &cache,
        8192,
    ));
    try std.testing.expectEqual(checks, holder.data.validation_checks.load(.monotonic));

    // Cache-admission OOM falls back to full validation without losing the value.
    var failing_cache_allocator = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var failing_cache = BlockCache.init(failing_cache_allocator.allocator(), io, 4 << 20);
    defer failing_cache.deinit();
    checks = holder.data.validation_checks.load(.monotonic);
    try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueToForScan(
        pointers[2].offset,
        "key",
        payload.len,
        .{ .buffer = &output },
        &failing_cache,
        8192,
    ));
    try std.testing.expect(failing_cache_allocator.has_induced_failure);
    try std.testing.expectEqual(checks + 2, holder.data.validation_checks.load(.monotonic));
}

test "reader scan cache: raw promotion survives pinned eviction and invalidation" {
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 110, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x6b);
    for (0..32) |i| {
        _ = try w.append(io, i + 1, 0, "key", &payload, null);
    }
    const holder = try Reader.open(a, tmp.dir, io, 110);
    defer holder.release();
    const record_len = entry.header_len + 3 + payload.len + entry.crc_len;
    var record: [record_len]u8 = undefined;
    try disk.preadAll(w.file, io, &record, 0);
    var cache = BlockCache.init(a, io, Reader.page_bytes);
    defer cache.deinit();
    const key = @import("../cache/block_cache.zig").Key{ .file_id = 110, .offset = 0 };
    var output: [payload.len]u8 = undefined;

    {
        var raw = try cache.insertCopy(key, &record);
        defer raw.release();
        const checks = holder.data.validation_checks.load(.monotonic);
        try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueToForScan(
            0,
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
        try std.testing.expectEqual(checks + 1, holder.data.validation_checks.load(.monotonic));
        var promoted = cache.acquireVlog(key, null).?;
        defer promoted.release();
        try std.testing.expect(promoted == .verified);

        // Both source and promoted records stay pinned while unrelated entries churn.
        for (0..32) |i| {
            var pressure = try cache.insertCopy(.{
                .file_id = 111,
                .offset = i * payload.len,
            }, &payload);
            pressure.release();
        }
        try std.testing.expect(cache.stats().evictions > 0);
        cache.invalidateFile(110);
        try std.testing.expectEqualSlices(u8, &record, raw.bytes());
        try std.testing.expectEqualSlices(u8, &payload, promoted.verified.value());
        try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueToForScan(
            0,
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
        try std.testing.expectEqual(checks + 1, holder.data.validation_checks.load(.monotonic));
    }
    cache.invalidateFile(110);
    cache.invalidateFile(111);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
}

test "reader scan cache: corrupt raw records and pages reject before result allocation" {
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 112, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x39);
    for (0..32) |i| {
        _ = try w.append(io, i + 1, 0, "key", &payload, null);
    }
    const holder = try Reader.open(a, tmp.dir, io, 112);
    defer holder.release();
    var original: [Reader.page_bytes]u8 = undefined;
    try disk.preadAll(w.file, io, &original, 0);
    const record_len = entry.header_len + 3 + payload.len + entry.crc_len;
    const Damage = enum { header_crc, lengths, payload_crc };

    for ([_]bool{ false, true }) |page_source| {
        for (std.enums.values(Damage)) |damage| {
            var cache = BlockCache.init(a, io, 2 * Reader.page_bytes);
            defer cache.deinit();
            var damaged = original;
            switch (damage) {
                .header_crc => damaged[32] ^= 1,
                .lengths => entry.encodeHeader(damaged[0..entry.header_len], 1, 0, 4, 4095),
                .payload_crc => damaged[entry.header_len + 3] ^= 1,
            }
            var raw = try cache.insertCopy(.{
                .file_id = 112,
                .offset = if (page_source) Reader.page_namespace else 0,
            }, damaged[0..if (page_source) Reader.page_bytes else record_len]);
            raw.release();
            var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
            try std.testing.expectError(error.VLogCorrupted, holder.data.readValueToForScan(
                0,
                "key",
                payload.len,
                .{ .allocator = failing.allocator() },
                &cache,
                8192,
            ));
            try std.testing.expect(!failing.has_induced_failure);
            cache.invalidateFile(112);
            try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
        }
    }
}

test "reader scan cache: failed output releases promoted record and source pins" {
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 113, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x7d);
    for (0..32) |i| {
        _ = try w.append(io, i + 1, 0, "key", &payload, null);
    }
    const holder = try Reader.open(a, tmp.dir, io, 113);
    defer holder.release();
    var page: [Reader.page_bytes]u8 = undefined;
    try disk.preadAll(w.file, io, &page, 0);
    const record_len = entry.header_len + 3 + payload.len + entry.crc_len;

    for ([_]bool{ false, true }) |page_source| {
        for ([_]bool{ false, true }) |output_oom| {
            var cache = BlockCache.init(a, io, 2 * Reader.page_bytes);
            defer cache.deinit();
            var raw = try cache.insertCopy(.{
                .file_id = 113,
                .offset = if (page_source) Reader.page_namespace else 0,
            }, page[0..if (page_source) Reader.page_bytes else record_len]);
            raw.release();
            var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
            var short: [payload.len - 1]u8 = @splat(0xa5);
            const target = if (output_oom)
                Target{ .allocator = failing.allocator() }
            else
                Target{ .buffer = &short };
            try std.testing.expectError(
                if (output_oom) error.OutOfMemory else error.BufferTooSmall,
                holder.data.readValueToForScan(0, "key", payload.len, target, &cache, 8192),
            );
            try std.testing.expectEqual(output_oom, failing.has_induced_failure);
            try std.testing.expectEqualSlices(u8, &(@as([payload.len - 1]u8, @splat(0xa5))), &short);
            var promoted = cache.acquireVlog(.{ .file_id = 113, .offset = 0 }, null).?;
            try std.testing.expect(promoted == .verified);
            try std.testing.expectEqualSlices(u8, &payload, promoted.verified.value());
            promoted.release();
            cache.invalidateFile(113);
            try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
        }
    }
}

test "reader scan cache: size boundary point reads and disabled admission preserve policy" {
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 114, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x2e);
    var offsets: [2]u64 = undefined;
    for ([_]usize{ 4095, 4096 }, 0..) |len, i| {
        offsets[i] = (try w.append(io, i + 1, 0, "key", payload[0..len], null)).offset;
    }
    for (0..32) |i| {
        _ = try w.append(io, i + 3, 0, "key", &payload, null);
    }
    const holder = try Reader.open(a, tmp.dir, io, 114);
    defer holder.release();
    var page: [Reader.page_bytes]u8 = undefined;
    try disk.preadAll(w.file, io, &page, 0);
    var output: [payload.len]u8 = undefined;
    const Case = struct {
        value_len: usize = 4096,
        scan: bool = true,
        max_record_bytes: usize = 8192,
        use_cache: bool = true,
        budget: usize = 2 * Reader.page_bytes,
        promoted: bool = false,
    };
    const cases = [_]Case{
        .{ .value_len = 4095 },
        .{ .promoted = true },
        .{ .scan = false },
        .{ .max_record_bytes = 0 },
        .{ .max_record_bytes = entry.header_len + 3 + 4096 + entry.crc_len - 1 },
        .{ .use_cache = false },
        .{ .budget = 0 },
        .{ .budget = entry.header_len + 3 + 4096 + entry.crc_len - 1 },
    };

    for (cases) |case| {
        for ([_]bool{ false, true }) |page_source| {
            var cache = BlockCache.init(a, io, case.budget);
            defer cache.deinit();
            const offset = offsets[@intFromBool(case.value_len == 4096)];
            const record_len = entry.header_len + 3 + case.value_len + entry.crc_len;
            const key = @import("../cache/block_cache.zig").Key{
                .file_id = 114,
                .offset = offset,
            };
            if (case.budget >= Reader.page_bytes) {
                const start: usize = @intCast(offset);
                var raw = try cache.insertCopy(.{
                    .file_id = 114,
                    .offset = if (page_source) Reader.page_namespace else offset,
                }, if (page_source) &page else page[start..][0..record_len]);
                raw.release();
            }
            const checks = holder.data.validation_checks.load(.monotonic);
            for (0..2) |_| {
                const target = Target{ .buffer = &output };
                const selected_cache: ?*BlockCache = if (case.use_cache) &cache else null;
                const result = if (case.scan)
                    try holder.data.readValueToForScan(
                        offset,
                        "key",
                        case.value_len,
                        target,
                        selected_cache,
                        case.max_record_bytes,
                    )
                else
                    try holder.data.readValueTo(
                        offset,
                        "key",
                        case.value_len,
                        target,
                        selected_cache,
                        case.max_record_bytes,
                    );
                try std.testing.expectEqualSlices(u8, payload[0..case.value_len], result);
            }
            try std.testing.expectEqual(
                checks + @as(usize, if (case.promoted) 1 else 2),
                holder.data.validation_checks.load(.monotonic),
            );
            if (cache.acquireVlog(key, null)) |cached| {
                var held = cached;
                defer held.release();
                try std.testing.expectEqual(case.promoted, held == .verified);
            } else {
                try std.testing.expect(!case.promoted);
            }
        }
    }
}

test "reader pages: combined lookup prioritizes records and counts only page attempts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 93, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x4d);
    const pointer = try w.append(io, 1, 0, "key", &payload, null);
    for (0..31) |i| _ = try w.append(io, i + 2, 0, "key", &payload, null);
    const holder = try Reader.open(a, tmp.dir, io, 93);
    defer holder.release();
    var cache = BlockCache.init(a, io, 1 << 20);
    defer cache.deinit();
    cache.enableProfiling(true);
    var page: [Reader.page_bytes]u8 = undefined;
    try disk.preadAll(w.file, io, &page, 0);
    const record_len = entry.header_len + 3 + payload.len + entry.crc_len;
    const record_key = @import("../cache/block_cache.zig").Key{
        .file_id = 93,
        .offset = pointer.offset,
    };
    const page_key = @import("../cache/block_cache.zig").Key{
        .file_id = 93,
        .offset = Reader.page_namespace,
    };
    var record = try cache.insertCopy(record_key, page[0..record_len]);
    record.release();
    // A corrupt page must not be consulted when the primary record is present.
    page[entry.header_len + 3] ^= 1;
    var cached_page = try cache.insertCopy(page_key, &page);
    cached_page.release();
    var output: [payload.len]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueTo(
        pointer.offset,
        "key",
        payload.len,
        .{ .buffer = &output },
        &cache,
        8192,
    ));
    try std.testing.expectEqual(@as(usize, 0), holder.data.page_lookups.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), cache.stats().hits);
    try std.testing.expectEqual(@as(u64, 0), cache.stats().misses);
    try std.testing.expectEqual(@as(u64, 1), cache.profiles().lookup.acquisitions);

    // Conversely, a malformed primary record cannot hide behind a valid page.
    cache.invalidateFile(93);
    page[entry.header_len + 3] ^= 1;
    cached_page = try cache.insertCopy(page_key, &page);
    cached_page.release();
    page[entry.header_len + 3] ^= 1;
    record = try cache.insertCopy(record_key, page[0..record_len]);
    record.release();
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        pointer.offset,
        "key",
        payload.len,
        .{ .allocator = failing.allocator() },
        &cache,
        8192,
    ));
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), holder.data.page_lookups.load(.monotonic));

    cache.invalidateFile(93);
    var last_lookups = cache.profiles().lookup.acquisitions;
    _ = try holder.data.readValueTo(0, "key", payload.len, .{ .buffer = &output }, &cache, 8192);
    try std.testing.expectEqual(@as(u64, 1), cache.profiles().lookup.acquisitions - last_lookups);
    try std.testing.expectEqual(@as(usize, 1), holder.data.page_lookups.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), holder.data.page_hits.load(.monotonic));
    last_lookups = cache.profiles().lookup.acquisitions;
    _ = try holder.data.readValueTo(0, "key", payload.len, .{ .buffer = &output }, &cache, 8192);
    try std.testing.expectEqual(@as(u64, 1), cache.profiles().lookup.acquisitions - last_lookups);
    try std.testing.expectEqual(@as(usize, 2), holder.data.page_lookups.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), holder.data.page_hits.load(.monotonic));

    // A disabled page policy retains the ordinary record-cache lookup path.
    holder.data.page_disabled.store(true, .monotonic);
    cache.invalidateFile(93);
    const before = cache.stats();
    _ = try holder.data.readValueTo(0, "key", payload.len, .{ .buffer = &output }, &cache, 8192);
    _ = try holder.data.readValueTo(0, "key", payload.len, .{ .buffer = &output }, &cache, 8192);
    try std.testing.expectEqual(@as(u64, 1), cache.stats().hits - before.hits);
    try std.testing.expectEqual(@as(u64, 1), cache.stats().misses - before.misses);
    try std.testing.expectEqual(@as(usize, 2), holder.data.page_lookups.load(.monotonic));
}

test "reader pages: disabled low reuse permits only bounded contiguous streaks" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 94, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x4e);
    var offsets: [80]u64 = undefined;
    for (&offsets, 0..) |*offset, i| {
        offset.* = (try w.append(io, i, 0, "key", &payload, null)).offset;
    }
    const holder = try Reader.open(a, tmp.dir, io, 94);
    defer holder.release();
    var cache = BlockCache.init(a, io, 1 << 20);
    defer cache.deinit();
    var output: [payload.len]u8 = undefined;
    // Model the existing low-reuse observations without 1024 extra disk reads.
    holder.data.page_lookups.store(1024, .monotonic);
    for (0..64) |i| {
        const offset = offsets[(i * 17) % 64];
        try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueTo(
            offset,
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
    }
    try std.testing.expect(holder.data.page_disabled.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1024), holder.data.page_lookups.load(.monotonic));
    cache.invalidateFile(94);

    for (offsets[0..64], 0..) |offset, i| {
        try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueTo(
            offset,
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
        if (i < 7) {
            try std.testing.expectEqual(@as(usize, 1024), holder.data.page_lookups.load(.monotonic));
        }
    }
    try std.testing.expect(holder.data.page_disabled.load(.monotonic));
    // Crossing records stay in the streak, leaving at most the page-crossing
    // records themselves on the exact-read path after the initial seven reads.
    try std.testing.expect(holder.data.page_lookups.load(.monotonic) >= 1024 + 50);
    try std.testing.expect(holder.data.page_hits.load(.monotonic) >= 45);
    const after_sequential = holder.data.page_lookups.load(.monotonic);
    for (0..64) |i| {
        _ = try holder.data.readValueTo(
            offsets[(i * 17) % 64],
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        );
    }
    try std.testing.expectEqual(after_sequential, holder.data.page_lookups.load(.monotonic));
}

test "reader pages: sequential exception retains validation and allocation failure fallback" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 95, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x4f);
    for (0..32) |i| _ = try w.append(io, i, 0, "key", &payload, null);
    const holder = try Reader.open(a, tmp.dir, io, 95);
    defer holder.release();
    const offset = entry.entryTotal(3, payload.len) * 7;
    const key = @import("../cache/block_cache.zig").Key{
        .file_id = 95,
        .offset = Reader.page_namespace,
    };
    const Damage = enum { header_crc, lengths, payload_crc, key, none };
    for (std.enums.values(Damage)) |damage| {
        var cache = BlockCache.init(a, io, 1 << 20);
        defer cache.deinit();
        var page: [Reader.page_bytes]u8 = undefined;
        try disk.preadAll(w.file, io, &page, 0);
        const start: usize = @intCast(offset);
        switch (damage) {
            .header_crc => page[start + 32] ^= 1,
            .lengths => entry.encodeHeader(page[start..][0..entry.header_len], 7, 0, 4, 4095),
            .payload_crc => page[start + entry.header_len + 3] ^= 1,
            .key, .none => {},
        }
        var held = try cache.insertCopy(key, &page);
        held.release();
        holder.data.page_disabled.store(true, .monotonic);
        holder.data.sequential_hint.store((@as(u64, 7) << 48) | offset, .monotonic);
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        const result = holder.data.readValueTo(
            offset,
            if (damage == .key) "bad" else "key",
            payload.len,
            .{ .allocator = failing.allocator() },
            &cache,
            8192,
        );
        try std.testing.expectError(
            if (damage == .none) error.OutOfMemory else error.VLogCorrupted,
            result,
        );
        try std.testing.expectEqual(damage == .none, failing.has_induced_failure);
        try std.testing.expect(holder.data.page_disabled.load(.monotonic));
    }

    // Both speculative-page OOM and cache-entry OOM retain the exact validated
    // record read. The caller's output does not depend on successful admission.
    for ([_]bool{ false, true }) |fail_page| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        var cache = BlockCache.init(failing.allocator(), io, 1 << 20);
        defer cache.deinit();
        holder.data.allocator = if (fail_page) std.testing.failing_allocator else a;
        defer holder.data.allocator = a;
        holder.data.sequential_hint.store((@as(u64, 7) << 48) | offset, .monotonic);
        var output: [payload.len]u8 = undefined;
        try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueTo(
            offset,
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
        try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    }

    // Invalid pointer arithmetic never updates the policy state, and saturation
    // cannot wrap a long sequential streak back into the cold state.
    var cache = BlockCache.init(a, io, 1 << 20);
    defer cache.deinit();
    const initial_hint = holder.data.sequential_hint.load(.monotonic);
    var output: [payload.len]u8 = undefined;
    for ([_]u64{ 1, @as(u64, std.math.maxInt(u32)) + 1, std.math.maxInt(u64) }) |bad| {
        try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
            bad,
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
        try std.testing.expectEqual(initial_hint, holder.data.sequential_hint.load(.monotonic));
    }
    holder.data.sequential_hint.store((@as(u64, 65535) << 48) | offset, .monotonic);
    try std.testing.expect(try holder.data.observeSequential(offset, 4140));
    try std.testing.expectEqual(@as(u64, 65535), holder.data.sequential_hint.load(.monotonic) >> 48);
}

test "reader pages: neighboring records share reads and appends retain the record path" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 91, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x4b);
    var offsets: [40]u64 = undefined;
    for (&offsets, 0..) |*offset, i| {
        offset.* = (try w.append(io, i, 0, "key", &payload, null)).offset;
    }
    const holder = try Reader.open(a, tmp.dir, io, 91);
    defer holder.release();
    var cache = BlockCache.init(a, io, 1 << 20);
    defer cache.deinit();
    faults.read.arm(holder.data.file.handle, std.math.maxInt(usize));
    defer faults.read.disarm();
    var output: [payload.len]u8 = undefined;
    for (offsets[0..15]) |offset| {
        try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueTo(
            offset,
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
    }
    try std.testing.expectEqual(@as(usize, 1), faults.read.callCount());
    try std.testing.expectEqual(@as(usize, Reader.page_bytes), cache.stats().bytes);

    // The crossing record falls back to its exact extent; the tail was never cached.
    _ = try holder.data.readValueTo(offsets[15], "key", payload.len, .{ .buffer = &output }, &cache, 8192);
    const appended = try w.append(io, 41, 0, "key", &payload, null);
    _ = try holder.data.readValueTo(appended.offset, "key", payload.len, .{ .buffer = &output }, &cache, 8192);
    try std.testing.expectEqual(@as(usize, 3), faults.read.callCount());

    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, holder.data.readValueTo(
        offsets[1],
        "key",
        payload.len,
        .{ .allocator = failing.allocator() },
        &cache,
        8192,
    ));
    try std.testing.expectEqual(@as(usize, 3), faults.read.callCount());
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        offsets[1],
        "bad",
        payload.len,
        .{ .allocator = failing.allocator() },
        &cache,
        8192,
    ));
    cache.invalidateFile(91);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
}

test "reader pages: every requested record validates before result allocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 92, 1 << 20);
    defer w.close(io);
    const payload: [4096]u8 = @splat(0x4c);
    var offsets: [32]u64 = undefined;
    for (&offsets, 0..) |*offset, i| {
        offset.* = (try w.append(io, i, 0, "key", &payload, null)).offset;
    }
    const holder = try Reader.open(a, tmp.dir, io, 92);
    defer holder.release();
    const Damage = enum { header_crc, lengths, payload_crc };
    for (std.enums.values(Damage)) |damage| {
        var cache = BlockCache.init(a, io, 1 << 20);
        defer cache.deinit();
        var page: [Reader.page_bytes]u8 = undefined;
        try disk.preadAll(w.file, io, &page, 0);
        const start: usize = @intCast(offsets[1]);
        switch (damage) {
            .header_crc => page[start + 32] ^= 1,
            .lengths => entry.encodeHeader(page[start..][0..entry.header_len], 1, 0, 4, 4095),
            .payload_crc => page[start + entry.header_len + 3] ^= 1,
        }
        var held = try cache.insertCopy(.{ .file_id = 92, .offset = Reader.page_namespace }, &page);
        held.release();
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
            offsets[1],
            "key",
            payload.len,
            .{ .allocator = failing.allocator() },
            &cache,
            8192,
        ));
        try std.testing.expect(!failing.has_induced_failure);
    }

    // Cache and page allocation failures never replace a valid record read.
    var output: [payload.len]u8 = undefined;
    for ([_]usize{ 0, Reader.page_bytes - 1, Reader.page_bytes }) |budget| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        var cache = BlockCache.init(failing.allocator(), io, budget);
        defer cache.deinit();
        try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueTo(
            offsets[0],
            "key",
            payload.len,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
    }
    var cache = BlockCache.init(a, io, 1 << 20);
    defer cache.deinit();
    holder.data.allocator = std.testing.failing_allocator;
    try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueTo(
        offsets[0],
        "key",
        payload.len,
        .{ .buffer = &output },
        &cache,
        8192,
    ));
    holder.data.allocator = a;
}

test "reader value: bounded reads and cached snapshots validate before target allocation" {
    const NoStat = struct {
        fn length(_: ?*anyopaque, _: disk.File) disk.File.LengthError!u64 {
            return error.Unexpected;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var faults: disk.TestFaults = .{};
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 61, 1 << 20);
    defer w.close(io);
    const payload: [8192 - entry.header_len - 3 - entry.crc_len]u8 = @splat(0x5a);
    const p = try w.append(io, 1, 0, "key", &payload, null);
    const holder = try Reader.open(a, tmp.dir, io, 61);
    defer holder.release();
    var vtable = std.testing.io.vtable.*;
    vtable.fileLength = NoStat.length;
    holder.data.io.backend.vtable = &vtable;
    var cache = BlockCache.init(a, io, 32 * 1024);
    defer cache.deinit();

    // The first read succeeds without stat, the next disk read would fail.
    faults.read.arm(holder.data.file.handle, 1);
    defer faults.read.disarm();
    const owned = try holder.data.readValueTo(
        p.offset,
        "key",
        payload.len,
        .{ .allocator = a },
        &cache,
        8192,
    );
    defer a.free(owned);
    try std.testing.expectEqualSlices(u8, &payload, owned);
    try std.testing.expectEqual(@as(usize, 1), faults.read.callCount());

    var out: [payload.len]u8 = undefined;
    const borrowed = try holder.data.readValueTo(
        p.offset,
        "key",
        payload.len,
        .{ .buffer = &out },
        &cache,
        8192,
    );
    try std.testing.expectEqual(out[0..].ptr, borrowed.ptr);
    try std.testing.expectEqualSlices(u8, &payload, borrowed);
    try std.testing.expectEqual(@as(usize, 1), faults.read.callCount());
    try std.testing.expectError(error.InputOutput, holder.data.readValueTo(
        p.offset,
        "key",
        payload.len,
        .{ .buffer = &out },
        &cache,
        0,
    ));
    faults.read.disarm();

    try w.file.setLength(io.backend, 0);
    try std.testing.expectEqualSlices(u8, &payload, try holder.data.readValueTo(
        p.offset,
        "key",
        payload.len,
        .{ .buffer = &out },
        &cache,
        8192,
    ));
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        p.offset,
        "key",
        payload.len,
        .{ .buffer = &out },
        &cache,
        0,
    ));
}

test "reader value: corrupt complete records and truncated reads never allocate a result" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "000062.vlog", .{ .read = true });
    defer file.close(io.backend);
    const holder = try Reader.open(a, tmp.dir, io, 62);
    defer holder.release();
    var original: [entry.header_len + 3 + 5 + entry.crc_len]u8 = undefined;
    entry.encodeHeader(original[0..entry.header_len], 1, 0, 3, 5);
    @memcpy(original[entry.header_len..][0..8], "keyvalue");
    std.mem.writeInt(
        u32,
        original[original.len - entry.crc_len ..],
        entry.entryCrc("key", "value"),
        .little,
    );
    const Damage = enum {
        header_crc,
        lengths,
        payload_crc,
        key,
        version,
        truncated_header,
        truncated_crc,
    };
    for (std.enums.values(Damage)) |damage| {
        var record = original;
        var length: usize = record.len;
        var expected_key: []const u8 = "key";
        const expected_error = if (damage == .version)
            error.UnsupportedFormatVersion
        else
            error.VLogCorrupted;
        switch (damage) {
            .header_crc => record[32] ^= 1,
            .lengths => entry.encodeHeader(record[0..entry.header_len], 1, 0, 4, 4),
            .payload_crc => record[entry.header_len + 3] ^= 1,
            .key => expected_key = "bad",
            .version => {
                record[4] = 2;
                std.mem.writeInt(u32, record[32..36], crc.crc32(record[0..32]), .little);
            },
            .truncated_header => length = entry.header_len - 1,
            .truncated_crc => length -= 1,
        }
        try disk.pwriteAll(file, io, record[0..length], 0);
        try file.setLength(io.backend, length);
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        try std.testing.expectError(expected_error, holder.data.readValueTo(
            0,
            expected_key,
            5,
            .{ .allocator = failing.allocator() },
            null,
            0,
        ));
        try std.testing.expect(!failing.has_induced_failure);

        var cache = BlockCache.init(a, io, 4096);
        defer cache.deinit();
        var held = try cache.insertCopy(.{ .file_id = 62, .offset = 0 }, record[0..length]);
        held.release();
        try std.testing.expectError(expected_error, holder.data.readValueTo(
            0,
            expected_key,
            5,
            .{ .allocator = failing.allocator() },
            &cache,
            8192,
        ));
        try std.testing.expect(!failing.has_induced_failure);
        var output: [5]u8 = @splat(0xa5);
        try std.testing.expectError(expected_error, holder.data.readValueTo(
            0,
            expected_key,
            5,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
        try std.testing.expectEqualSlices(u8, &@as([5]u8, @splat(0xa5)), &output);
    }
}

test "reader value: allocation failures and admission limits preserve valid reads" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 63, 1 << 20);
    defer w.close(io);
    const p = try w.append(io, 1, 0, "key", "value", null);
    const empty = try w.append(io, 2, 0, "", "", null);
    const holder = try Reader.open(a, tmp.dir, io, 63);
    defer holder.release();

    for (0..4) |fail_index| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        var cache = BlockCache.init(failing.allocator(), io, 4096);
        defer cache.deinit();
        var output: [5]u8 = undefined;
        try std.testing.expectEqualStrings("value", try holder.data.readValueTo(
            p.offset,
            "key",
            5,
            .{ .buffer = &output },
            &cache,
            8192,
        ));
    }
    for ([_]usize{ 0, 47, 48, 8192 }) |limit| {
        var cache = BlockCache.init(a, io, 4096);
        defer cache.deinit();
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        try std.testing.expectError(error.OutOfMemory, holder.data.readValueTo(
            p.offset,
            "key",
            5,
            .{ .allocator = failing.allocator() },
            &cache,
            limit,
        ));
        var output: [5]u8 = undefined;
        _ = try holder.data.readValueTo(p.offset, "key", 5, .{ .buffer = &output }, &cache, limit);
        try std.testing.expectEqual(limit >= 48, cache.stats().bytes != 0);
        try std.testing.expectError(error.OutOfMemory, holder.data.readValueTo(
            p.offset,
            "key",
            5,
            .{ .allocator = failing.allocator() },
            &cache,
            limit,
        ));
        try std.testing.expectError(error.BufferTooSmall, holder.data.readValueTo(
            p.offset,
            "key",
            5,
            .{ .buffer = output[0..4] },
            &cache,
            limit,
        ));
    }
    var output: [0]u8 = .{};
    try std.testing.expectEqual(@as(usize, 0), (try holder.data.readValueTo(
        empty.offset,
        "",
        0,
        .{ .buffer = &output },
        null,
        0,
    )).len);
}

test "reader value: large records preflight and verify keys before allocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 64, 1 << 20);
    defer w.close(io);
    const key: [300]u8 = @splat('k');
    const bad_key: [300]u8 = @splat('b');
    const value: [9000]u8 = @splat('v');
    const p = try w.append(io, 1, 0, &key, &value, null);
    const holder = try Reader.open(a, tmp.dir, io, 64);
    defer holder.release();
    var cache = BlockCache.init(a, io, 64 * 1024);
    defer cache.deinit();
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        p.offset,
        &bad_key,
        value.len,
        .{ .allocator = failing.allocator() },
        &cache,
        32 * 1024,
    ));
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectError(error.OutOfMemory, holder.data.readValueTo(
        p.offset,
        &key,
        value.len,
        .{ .allocator = failing.allocator() },
        &cache,
        32 * 1024,
    ));
    var streaming: [value.len]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &value, try holder.data.readValueTo(
        p.offset,
        &key,
        value.len,
        .{ .buffer = &streaming },
        &cache,
        0,
    ));
    try std.testing.expectEqual(@as(usize, 0), cache.stats().bytes);
    var failing_key_reader = holder.data;
    failing_key_reader.allocator = std.testing.failing_allocator;
    try std.testing.expectError(error.OutOfMemory, failing_key_reader.readValueTo(
        p.offset,
        &key,
        value.len,
        .{ .buffer = &streaming },
        &cache,
        0,
    ));

    try disk.pwriteAll(w.file, io, "!", p.offset + entry.header_len + key.len);
    var tracking = std.testing.FailingAllocator.init(a, .{});
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        p.offset,
        &key,
        value.len,
        .{ .allocator = tracking.allocator() },
        &cache,
        0,
    ));
    try std.testing.expectEqual(tracking.allocated_bytes, tracking.freed_bytes);
    try disk.pwriteAll(w.file, io, value[0..1], p.offset + entry.header_len + key.len);

    const result = try holder.data.readValueTo(
        p.offset,
        &key,
        value.len,
        .{ .allocator = a },
        &cache,
        32 * 1024,
    );
    defer a.free(result);
    try std.testing.expectEqualSlices(u8, &value, result);
    var output: [value.len]u8 = undefined;
    try w.file.setLength(io.backend, 0);
    try std.testing.expectEqualSlices(u8, &value, try holder.data.readValueTo(
        p.offset,
        &key,
        value.len,
        .{ .buffer = &output },
        &cache,
        32 * 1024,
    ));
    failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.VLogCorrupted, holder.data.readValueTo(
        p.offset,
        &key,
        value.len,
        .{ .allocator = failing.allocator() },
        &cache,
        0,
    ));
    try std.testing.expect(!failing.has_induced_failure);
}

test "reader value: oversized record extents remain valid without speculative value allocation" {
    const Source = struct {
        header: [entry.header_len]u8 = undefined,
        size: u64,

        fn read(
            context: ?*anyopaque,
            _: disk.File,
            buffers: []const []u8,
            offset: u64,
        ) Io.file.ReadPositionalError!usize {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const bytes: []const u8 = if (offset == 0)
                &self.header
            else if (offset == entry.header_len)
                "k"
            else
                return error.InputOutput;
            var copied: usize = 0;
            for (buffers) |buffer| {
                if (buffer.len > bytes.len - copied) return error.InputOutput;
                @memcpy(buffer, bytes[copied..][0..buffer.len]);
                copied += buffer.len;
            }
            return copied;
        }

        fn length(context: ?*anyopaque, _: disk.File) disk.File.LengthError!u64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            return self.size;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "oversized-value", .{});
    defer file.close(std.testing.io);
    const value_len = std.math.maxInt(u32);
    var source = Source{ .size = @as(u64, value_len) + entry.header_len + 1 + entry.crc_len };
    entry.encodeHeader(&source.header, 1, 0, 1, value_len);
    var vtable = std.testing.io.vtable.*;
    vtable.fileReadPositional = Source.read;
    vtable.fileLength = Source.length;
    var reader = Reader{
        .allocator = std.testing.failing_allocator,
        .io = .{ .backend = .{ .userdata = &source, .vtable = &vtable } },
        .file = file,
        .file_id = 65,
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, reader.readValueTo(
        0,
        "k",
        value_len,
        .{ .allocator = failing.allocator() },
        null,
        0,
    ));
    try std.testing.expect(failing.has_induced_failure);
    failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    source.size -= 1;
    try std.testing.expectError(error.VLogCorrupted, reader.readValueTo(
        0,
        "k",
        value_len,
        .{ .allocator = failing.allocator() },
        null,
        0,
    ));
    try std.testing.expect(!failing.has_induced_failure);
    for ([_]u64{ 1, @as(u64, std.math.maxInt(u32)) + 1, std.math.maxInt(u64) - 7 }) |offset| {
        try std.testing.expectError(error.VLogCorrupted, reader.readValueTo(
            offset,
            "k",
            value_len,
            .{ .allocator = failing.allocator() },
            null,
            0,
        ));
    }
    try std.testing.expect(!failing.has_induced_failure);
}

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

test "reader preflight: exact lengths, aligned pointers, and complete unpadded records" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 51, 1 << 20);
    defer w.close(io);
    const p = try w.append(io, 7, 0, "key", "val", null);
    const holder = try Reader.open(std.testing.allocator, tmp.dir, io, p.file_id);
    defer holder.release();

    try holder.data.validateReadAt(p.offset, 3, 3);
    for ([_][2]usize{
        .{ 2, 3 },
        .{ 4, 3 },
        .{ 3, 2 },
        .{ 3, 4 },
        .{ 3, std.math.maxInt(u32) },
    }) |lengths| {
        try std.testing.expectError(
            error.VLogCorrupted,
            holder.data.validateReadAt(p.offset, lengths[0], lengths[1]),
        );
    }
    for ([_]u64{
        1,
        w.size,
        @as(u64, std.math.maxInt(u32)) + 1,
        std.math.maxInt(u64) - 7,
    }) |offset| {
        try std.testing.expectError(error.VLogCorrupted, holder.data.validateReadAt(offset, 3, 3));
    }
    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.validateReadAt(0, std.math.maxInt(usize), std.math.maxInt(usize)),
    );

    const record_len = entry.header_len + 3 + 3 + entry.crc_len;
    try std.testing.expect(record_len < w.size);
    try w.file.setLength(io.backend, record_len);
    try holder.data.validateReadAt(0, 3, 3);
    var key: [3]u8 = undefined;
    var value: [3]u8 = undefined;
    try std.testing.expectEqualStrings("val", (try holder.data.readAt(0, &key, &value)).value);

    for ([_]u64{
        record_len - 1,
        entry.header_len + 3,
        entry.header_len,
        entry.header_len - 1,
        0,
    }) |len| {
        try w.file.setLength(io.backend, len);
        try std.testing.expectError(error.VLogCorrupted, holder.data.validateReadAt(0, 3, 3));
    }
}

test "reader preflight: matching forged huge lengths still require the full record" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    const file = try tmp.dir.createFile(io.backend, "000052.vlog", .{ .read = true });
    defer file.close(io.backend);
    var hdr: [entry.header_len]u8 = undefined;
    entry.encodeHeader(&hdr, 1, 0, 3, std.math.maxInt(u32));
    try disk.pwriteAll(file, io, &hdr, 0);
    const holder = try Reader.open(std.testing.allocator, tmp.dir, io, 52);
    defer holder.release();

    try std.testing.expectError(
        error.VLogCorrupted,
        holder.data.validateReadAt(0, 3, std.math.maxInt(u32)),
    );
}

test "reader preflight: header integrity, format version, and injected read errors" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 53, 1 << 20);
    defer w.close(io);
    _ = try w.append(io, 1, 0, "key", "value", null);
    const holder = try Reader.open(std.testing.allocator, tmp.dir, io, 53);
    defer holder.release();

    faults.read.arm(holder.data.file.handle, 0);
    defer faults.read.disarm();
    try std.testing.expectError(error.InputOutput, holder.data.validateReadAt(0, 3, 5));
    try holder.data.validateReadAt(0, 3, 5);
    try std.testing.expectEqual(@as(usize, 2), faults.read.callCount());

    var hdr: [entry.header_len]u8 = undefined;
    entry.encodeHeader(&hdr, 1, 0, 3, 5);
    hdr[4] = 2;
    try disk.pwriteAll(w.file, io, &hdr, 0);
    try std.testing.expectError(error.VLogCorrupted, holder.data.validateReadAt(0, 3, 5));
    std.mem.writeInt(u32, hdr[32..36], crc.crc32(hdr[0..32]), .little);
    try disk.pwriteAll(w.file, io, &hdr, 0);
    try std.testing.expectError(
        error.UnsupportedFormatVersion,
        holder.data.validateReadAt(0, 3, 5),
    );

    entry.encodeHeader(&hdr, 1, 0, 3, 5);
    try disk.pwriteAll(w.file, io, &hdr, 0);
    try disk.pwriteAll(w.file, io, "!", entry.header_len + 3);
    try holder.data.validateReadAt(0, 3, 5);
    var key: [3]u8 = undefined;
    var value: [5]u8 = undefined;
    try std.testing.expectError(error.VLogCorrupted, holder.data.readAt(0, &key, &value));
}

test "reader preflight: large records preserve streaming and cache read behavior" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var w = try @import("writer.zig").Writer.create(tmp.dir, io, 54, 1024);
    defer w.close(io);
    const value = try a.alloc(u8, 65537);
    defer a.free(value);
    @memset(value, 'v');
    const p = try w.append(io, 9, 0, "key", value, null);
    const holder = try Reader.open(a, tmp.dir, io, p.file_id);
    defer holder.release();
    var cache = BlockCache.init(a, io, 128 * 1024);
    defer cache.deinit();
    const out = try a.alloc(u8, value.len);
    defer a.free(out);
    var key: [3]u8 = undefined;

    try holder.data.validateReadAt(p.offset, key.len, value.len);
    const streamed = try holder.data.readAt(p.offset, &key, out);
    try std.testing.expectEqualSlices(u8, value, streamed.value);
    _ = try holder.data.readAtCachedLimit(p.offset, &key, out, &cache, 128 * 1024);
    try holder.data.validateReadAt(p.offset, key.len, value.len);
    @memset(out, 0);
    const cached = try holder.data.readAtCachedLimit(p.offset, &key, out, &cache, 128 * 1024);
    try std.testing.expectEqualSlices(u8, value, cached.value);
    try std.testing.expectEqual(@as(u64, 1), cache.stats().hits);
}

test "reader preflight: complete records may extend beyond u32 without allocation" {
    // Model large file extents without allocating or writing multi-GiB payloads.
    const Source = struct {
        header: [entry.header_len]u8 = undefined,
        offset: u64,
        size: u64,
        read_bytes: usize = 0,
        fail_length: bool = false,

        fn read(
            context: ?*anyopaque,
            _: disk.File,
            buffers: []const []u8,
            offset: u64,
        ) Io.file.ReadPositionalError!usize {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (offset != self.offset) return error.InputOutput;
            var copied: usize = 0;
            for (buffers) |buffer| {
                if (buffer.len > self.header.len - copied) return error.InputOutput;
                @memcpy(buffer, self.header[copied..][0..buffer.len]);
                copied += buffer.len;
            }
            self.read_bytes += copied;
            return copied;
        }

        fn length(context: ?*anyopaque, _: disk.File) disk.File.LengthError!u64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.fail_length) return error.Unexpected;
            return self.size;
        }
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "large-layout", .{});
    defer file.close(std.testing.io);
    var vtable = std.testing.io.vtable.*;
    vtable.fileReadPositional = Source.read;
    vtable.fileLength = Source.length;
    const max_u32 = std.math.maxInt(u32);
    const Case = struct { offset: u64, key_len: u32, value_len: u32, valid: bool };
    for ([_]Case{
        .{ .offset = 0, .key_len = 1, .value_len = max_u32, .valid = true },
        .{ .offset = 0, .key_len = max_u32, .value_len = max_u32, .valid = true },
        .{ .offset = 8, .key_len = 1, .value_len = max_u32, .valid = true },
        .{ .offset = max_u32 - 55, .key_len = 1, .value_len = 1, .valid = true },
        .{ .offset = max_u32 - 47, .key_len = 1, .value_len = 1, .valid = true },
        .{ .offset = max_u32 - 7, .key_len = 1, .value_len = max_u32, .valid = true },
        .{ .offset = 0, .key_len = 1, .value_len = max_u32, .valid = false },
        .{ .offset = 8, .key_len = 1, .value_len = max_u32, .valid = false },
    }) |case| {
        var source = Source{
            .offset = case.offset,
            .size = case.offset + entry.header_len + case.key_len + case.value_len + entry.crc_len,
        };
        if (!case.valid) {
            source.size -= 1;
        }
        entry.encodeHeader(&source.header, 1, 0, case.key_len, case.value_len);
        var r = Reader{
            .allocator = std.testing.failing_allocator,
            .io = .{ .backend = .{ .userdata = &source, .vtable = &vtable } },
            .file = file,
            .file_id = 0,
        };
        if (case.valid) {
            try r.validateReadAt(case.offset, case.key_len, case.value_len);
            source.fail_length = true;
            try std.testing.expectError(error.Unexpected, r.validateReadAt(
                case.offset,
                case.key_len,
                case.value_len,
            ));
        } else {
            try std.testing.expectError(error.VLogCorrupted, r.validateReadAt(
                case.offset,
                case.key_len,
                case.value_len,
            ));
        }
        try std.testing.expectEqual(
            @as(usize, entry.header_len) * @as(usize, if (case.valid) 2 else 1),
            source.read_bytes,
        );
    }
}
