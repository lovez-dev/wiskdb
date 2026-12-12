//! Append-only WAL file: frame append, fsync, and rollback-to-offset.

const std = @import("std");
const builtin = @import("builtin");

const disk = @import("../io/io.zig");
const Io = @import("../io/io.zig").Io;
const crc = @import("../util/crc.zig");
const coding = @import("../util/coding.zig");
const wf = @import("format.zig");
const FrameType = wf.FrameType;
const frame_header_len = wf.frame_header_len;
const max_payload_len = wf.max_payload_len;
const encodeHeader = wf.encodeHeader;

// Extending EOF amortizes metadata changes on synchronous appends. This is
// logical length reservation, not disk-block allocation or a durability barrier.
const reservation_chunk: u64 = 32 * 1024 * 1024;

/// One WAL file. After an append error, callers must stop writing or truncate
/// to a known batch boundary before appending again.
pub const Wal = struct {
    file: disk.File,
    end: u64,
    /// Largest logical EOF established by reservation, independent of written end.
    reserved_length: u64 = 0,
    reservation_disabled: bool = false,
    directory_dirty: bool,

    /// Fresh file for a new generation; `exclusive` refuses to clobber an
    /// existing one (generation numbers must make that impossible anyway).
    pub fn create(dir: disk.Dir, io: Io, name: []const u8) disk.File.OpenError!Wal {
        const file = try dir.createFile(io.backend, name, .{ .read = true, .exclusive = true });
        return .{
            .file = file,
            .end = 0,
            .directory_dirty = true,
        };
    }

    /// Recovery validates frame checksums and discards incomplete batch tails.
    pub fn append(
        self: *Wal,
        io: Io,
        frame_type: FrameType,
        payload: []const u8,
    ) Io.file.WritePositionalError!void {
        std.debug.assert(payload.len > 0 and payload.len <= max_payload_len);
        const next_end = std.math.add(u64, self.end, frame_header_len + payload.len) catch
            return error.FileTooBig;
        var hdr: [frame_header_len]u8 = undefined;
        encodeHeader(&hdr, frame_type, @intCast(payload.len), crc.crc32(payload));
        // POSIX backends gather borrowed slices in one call. Windows writes one
        // slice at a time, so keep its bounded contiguous copy and call count.
        var record: [8192]u8 = undefined;
        if (payload.len <= record.len - frame_header_len) {
            if (builtin.os.tag == .windows) {
                @memcpy(record[0..frame_header_len], &hdr);
                @memcpy(record[frame_header_len..][0..payload.len], payload);
                try disk.pwriteAll(
                    self.file,
                    io,
                    record[0 .. frame_header_len + payload.len],
                    self.end,
                );
            } else {
                try disk.pwritevAll(self.file, io, &.{ &hdr, payload }, self.end);
            }
        } else {
            try disk.pwriteAll(self.file, io, &hdr, self.end);
            try disk.pwriteAll(self.file, io, payload, self.end + frame_header_len);
        }
        self.end = next_end;
    }

    /// Append a fragmented batch with up to four frames per vector write.
    /// Payload must exceed max_payload_len; smaller batches use append/appendWithSynced.
    /// Payload bytes are borrowed for this call; no payload copying or allocation
    /// is needed. The optional watermark requires the same durable-value contract
    /// as appendWithSynced. This method does not reserve EOF or perform barriers.
    /// Logical end advances only after the entire batch succeeds. On any error,
    /// the caller must stop writes or truncate the physical tail to the old end.
    pub fn appendBatch(
        self: *Wal,
        io: Io,
        payload: []const u8,
        synced_seq: ?u64,
    ) Io.file.WritePositionalError!void {
        std.debug.assert(payload.len > max_payload_len);
        const frame_count = 1 + (payload.len - 1) / max_payload_len;
        const headers_len = std.math.mul(u64, frame_count, frame_header_len) catch
            return error.FileTooBig;
        var encoded_len = std.math.add(u64, payload.len, headers_len) catch
            return error.FileTooBig;
        if (synced_seq != null) {
            encoded_len = std.math.add(u64, encoded_len, frame_header_len + 8) catch
                return error.FileTooBig;
        }
        const next_end = std.math.add(u64, self.end, encoded_len) catch
            return error.FileTooBig;

        var sequence: [8]u8 = undefined;
        if (synced_seq) |seq| coding.putU64(&sequence, seq);
        var marker_pending = synced_seq != null;
        var pos: usize = 0;
        var offset = self.end;
        while (pos < payload.len or marker_pending) {
            var headers: [4][frame_header_len]u8 = undefined;
            var slices: [8][]const u8 = undefined;
            var count: usize = 0;
            var group_len: u64 = 0;
            while (count < headers.len and pos < payload.len) {
                const len = @min(payload.len - pos, max_payload_len);
                const end = pos + len;
                const kind: FrameType = if (pos == 0) .first else if (end == payload.len)
                    .last
                else
                    .middle;
                const fragment = payload[pos..end];
                encodeHeader(&headers[count], kind, @intCast(len), crc.crc32(fragment));
                slices[count * 2] = &headers[count];
                slices[count * 2 + 1] = fragment;
                group_len += frame_header_len + len;
                count += 1;
                pos = end;
            }
            if (pos == payload.len and marker_pending and count < headers.len) {
                encodeHeader(&headers[count], .synced, 8, crc.crc32(&sequence));
                slices[count * 2] = &headers[count];
                slices[count * 2 + 1] = &sequence;
                group_len += frame_header_len + sequence.len;
                count += 1;
                marker_pending = false;
            }
            try disk.pwritevAll(self.file, io, slices[0 .. count * 2], offset);
            offset += group_len;
        }
        self.end = next_end;
    }

    /// Append a complete batch and its watermark using the normal frame format.
    /// The batch must contain full values or reference already synced VLogs.
    /// The caller must fsync the WAL and its directory before acknowledging.
    pub fn appendWithSynced(
        self: *Wal,
        io: Io,
        payload: []const u8,
        synced_seq: u64,
    ) Io.file.WritePositionalError!void {
        std.debug.assert(payload.len > 0 and payload.len <= max_payload_len);
        var record: [8192]u8 = undefined;
        const overhead = 2 * frame_header_len + 8;
        const next_end = std.math.add(u64, self.end, payload.len + overhead) catch
            return error.FileTooBig;
        self.reserveThrough(io, next_end);
        if (payload.len > record.len - overhead) {
            try self.append(io, .full, payload);
            return self.appendSynced(io, synced_seq);
        }

        if (builtin.os.tag != .windows) {
            var header: [frame_header_len]u8 = undefined;
            var marker_header: [frame_header_len]u8 = undefined;
            var sequence: [8]u8 = undefined;
            encodeHeader(&header, .full, @intCast(payload.len), crc.crc32(payload));
            coding.putU64(&sequence, synced_seq);
            encodeHeader(&marker_header, .synced, 8, crc.crc32(&sequence));
            try disk.pwritevAll(
                self.file,
                io,
                &.{ &header, payload, &marker_header, &sequence },
                self.end,
            );
            self.end = next_end;
            return;
        }

        // Preserve a single backend write on Windows, which cannot gather slices.
        encodeHeader(record[0..frame_header_len], .full, @intCast(payload.len), crc.crc32(payload));
        @memcpy(record[frame_header_len..][0..payload.len], payload);
        const marker = frame_header_len + payload.len;
        const sequence = record[marker + frame_header_len ..][0..8];
        coding.putU64(sequence, synced_seq);
        encodeHeader(
            record[marker..][0..frame_header_len],
            .synced,
            8,
            crc.crc32(sequence),
        );
        const len = payload.len + overhead;
        try disk.pwriteAll(self.file, io, record[0..len], self.end);
        self.end = next_end;
    }

    /// Best-effort length hint: failures must not reject otherwise valid writes.
    /// Recovery ignores unused zero tails. A crash can leave a chunk plus the
    /// interrupted append to scan; the normal append offset never follows EOF.
    fn reserveThrough(self: *Wal, io: Io, required_end: u64) void {
        if (self.reservation_disabled or required_end <= self.reserved_length) return;
        const length = reservationLength(required_end) orelse return;
        self.file.setLength(io.backend, length) catch {
            self.reservation_disabled = true;
            return;
        };
        self.reserved_length = length;
    }

    pub fn appendSynced(self: *Wal, io: Io, synced_seq: u64) Io.file.WritePositionalError!void {
        var buf: [8]u8 = undefined;
        coding.putU64(&buf, synced_seq);
        try self.append(io, .synced, &buf);
    }

    pub fn sync(self: *Wal, io: Io) Io.file.SyncError!void {
        try disk.fsync(self.file, io);
    }

    pub fn syncDirectoryIfDirty(self: *Wal, dir: disk.Dir, io: Io) disk.DirectorySyncError!void {
        if (!self.directory_dirty) {
            return;
        }
        _ = try disk.syncDirectory(dir, io);
        self.directory_dirty = false;
    }

    /// Rollback point for a failed append; runs under `write_mutex`, so no
    /// other batch can slip in between the failure and the truncation.
    pub fn truncateTo(self: *Wal, io: Io, new_end: u64) Io.file.SetLengthError!void {
        try self.file.setLength(io.backend, new_end);
        self.end = new_end;
        self.reserved_length = new_end;
    }

    pub fn close(self: *Wal, io: Io) void {
        // Cleanup is optional: replay must remain safe if trimming fails or a
        // crash bypasses close. Do not extend a file shortened by recovery.
        if (self.reserved_length > self.end) {
            const length = self.file.length(io.backend) catch 0;
            if (length > self.end) self.file.setLength(io.backend, self.end) catch {};
        }
        self.file.close(io.backend);
    }
};

fn reservationLength(required_end: u64) ?u64 {
    const rounded = std.math.add(u64, required_end, reservation_chunk - 1) catch return null;
    return rounded / reservation_chunk * reservation_chunk;
}

test "writer: WAL directory sync is one-shot until a new file is created" {
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var wal = try Wal.create(tmp.dir, io, "000001.wal");
    defer wal.close(io);
    faults.directory_sync.arm(tmp.dir.handle, std.math.maxInt(usize));
    defer faults.directory_sync.disarm();
    try wal.syncDirectoryIfDirty(tmp.dir, io);
    try std.testing.expectEqual(@as(usize, 1), faults.directory_sync.callCount());
    try wal.syncDirectoryIfDirty(tmp.dir, io);
    try std.testing.expectEqual(@as(usize, 1), faults.directory_sync.callCount());
}

test "writer: combined batch and watermark preserve replay boundaries and torn tails" {
    const reader = @import("reader.zig");
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    for ([_]usize{ 1, 4096, 8154, 8155, max_payload_len }) |len| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try Wal.create(tmp.dir, io, "combined.wal");
        defer wal.close(io);
        const payload = try std.testing.allocator.alloc(u8, len);
        defer std.testing.allocator.free(payload);
        @memset(payload, 0x5a);
        faults.write.arm(wal.file.handle, std.math.maxInt(usize));
        try wal.appendWithSynced(io, payload, 7);
        if (len <= 8192 - 2 * frame_header_len - 8) {
            try std.testing.expectEqual(@as(usize, 1), faults.write.callCount());
        }
        faults.write.disarm();
        const first_end = wal.end;
        try wal.appendWithSynced(io, "next", 8);
        var buf: [max_payload_len]u8 = undefined;
        var replay = reader.Replay.init(wal.file, &buf);
        try std.testing.expectEqualSlices(u8, payload, (try replay.next(io)).?.batch);
        try std.testing.expectEqual(@as(u64, 7), (try replay.next(io)).?.synced);
        try std.testing.expectEqualStrings("next", (try replay.next(io)).?.batch);
        try std.testing.expectEqual(@as(u64, 8), (try replay.next(io)).?.synced);
        try std.testing.expect((try replay.next(io)) == null);
        try std.testing.expectEqual(wal.end, replay.truncate_at);

        // A torn watermark retains its complete batch, but never its sequence.
        const full_end = frame_header_len + len;
        try wal.truncateTo(io, first_end - 1);
        replay = reader.Replay.init(wal.file, &buf);
        try std.testing.expectEqualSlices(u8, payload, (try replay.next(io)).?.batch);
        try std.testing.expect((try replay.next(io)) == null);
        try std.testing.expectEqual(@as(u64, 0), replay.synced_seq);
        try std.testing.expectEqual(full_end, replay.truncate_at);

        try wal.truncateTo(io, full_end - 1);
        replay = reader.Replay.init(wal.file, &buf);
        try std.testing.expect((try replay.next(io)) == null);
        try std.testing.expectEqual(@as(u64, 0), replay.truncate_at);
    }
}

test "writer: combined append failure retains its previous end and can roll back" {
    var faults: disk.TestFaults = .{};
    const io = Io{ .backend = std.testing.io, .test_faults = &faults };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var wal = try Wal.create(tmp.dir, io, "failure.wal");
    defer wal.close(io);
    try wal.appendWithSynced(io, "before", 1);
    const before = wal.end;
    faults.write.arm(wal.file.handle, 0);
    try std.testing.expectError(error.InputOutput, wal.appendWithSynced(io, "failed", 2));
    try std.testing.expectEqual(before, wal.end);
    faults.write.disarm();
    try wal.truncateTo(io, before);
    try wal.appendWithSynced(io, "after", 3);
    var buf: [64]u8 = undefined;
    var replay = @import("reader.zig").Replay.init(wal.file, &buf);
    try std.testing.expectEqualStrings("before", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
    try std.testing.expectEqualStrings("after", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 3), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
}

// Local resize fault injection delegates real file operations to their original
// userdata. It is used only for append, rollback, and close in these tests.
const LengthProbe = struct {
    calls: usize = 0,
    fail_at: ?usize = null,

    fn setLength(raw: ?*anyopaque, file: disk.File, length: u64) disk.File.SetLengthError!void {
        const self: *@This() = @ptrCast(@alignCast(raw.?));
        const call = self.calls;
        self.calls += 1;
        if (self.fail_at == call) return error.InputOutput;
        try std.testing.io.vtable.fileSetLength(std.testing.io.userdata, file, length);
    }

    fn write(
        _: ?*anyopaque,
        file: disk.File,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        offset: u64,
    ) disk.File.WritePositionalError!usize {
        return std.testing.io.vtable.fileWritePositional(
            std.testing.io.userdata,
            file,
            header,
            data,
            splat,
            offset,
        );
    }

    fn fileLength(_: ?*anyopaque, file: disk.File) disk.File.LengthError!u64 {
        return std.testing.io.vtable.fileLength(std.testing.io.userdata, file);
    }

    fn close(_: ?*anyopaque, files: []const disk.File) void {
        std.testing.io.vtable.fileClose(std.testing.io.userdata, files);
    }

    fn io(self: *@This(), vtable: *std.Io.VTable) Io {
        vtable.* = std.testing.io.vtable.*;
        vtable.fileSetLength = setLength;
        vtable.fileWritePositional = write;
        vtable.fileLength = fileLength;
        vtable.fileClose = close;
        return .{ .backend = .{ .userdata = self, .vtable = vtable } };
    }
};

test "writer: reservation failure falls back to writes without retrying the hint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "fallback.wal");
    defer wal.close(io);
    var probe = LengthProbe{ .fail_at = 0 };
    var vtable: std.Io.VTable = undefined;
    const fault_io = probe.io(&vtable);
    try wal.appendWithSynced(fault_io, "first", 1);
    try wal.appendWithSynced(fault_io, "second", 2);
    try wal.sync(io);
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expectEqual(wal.end, try wal.file.length(io.backend));

    var buf: [64]u8 = undefined;
    var replay = @import("reader.zig").Replay.init(wal.file, &buf);
    try std.testing.expectEqualStrings("first", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
    try std.testing.expectEqualStrings("second", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 2), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(wal.end, replay.truncate_at);
}

test "writer: rollback clears reservation and reappend restores it" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "rollback.wal");
    defer wal.close(io);
    try wal.appendWithSynced(io, "first", 1);
    const first_end = wal.end;
    try wal.appendWithSynced(io, "discarded", 2);
    try std.testing.expectEqual(reservation_chunk, try wal.file.length(io.backend));

    var probe = LengthProbe{ .fail_at = 0 };
    var vtable: std.Io.VTable = undefined;
    const fault_io = probe.io(&vtable);
    const old_end = wal.end;
    try std.testing.expectError(error.InputOutput, wal.truncateTo(fault_io, first_end));
    try std.testing.expectEqual(old_end, wal.end);
    try std.testing.expectEqual(reservation_chunk, wal.reserved_length);
    try wal.truncateTo(io, first_end);
    try std.testing.expectEqual(first_end, try wal.file.length(io.backend));
    try wal.appendWithSynced(io, "replacement", 3);
    try std.testing.expectEqual(reservation_chunk, try wal.file.length(io.backend));

    var buf: [64]u8 = undefined;
    var replay = @import("reader.zig").Replay.init(wal.file, &buf);
    try std.testing.expectEqualStrings("first", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
    try std.testing.expectEqualStrings("replacement", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 3), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(wal.end, replay.truncate_at);
}

test "writer: old unreserved frames remain readable after reserved append and close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "old.wal");
    var closed = false;
    defer if (!closed) wal.close(io);
    try wal.append(io, .full, "old");
    try wal.appendSynced(io, 1);
    try std.testing.expectEqual(wal.end, try wal.file.length(io.backend));
    try wal.appendWithSynced(io, "new", 2);
    const end = wal.end;
    wal.close(io);
    closed = true;

    const file = try tmp.dir.openFile(io.backend, "old.wal", .{});
    defer file.close(io.backend);
    try std.testing.expectEqual(end, try file.length(io.backend));
    var buf: [64]u8 = undefined;
    var replay = @import("reader.zig").Replay.init(file, &buf);
    try std.testing.expectEqualStrings("old", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
    try std.testing.expectEqualStrings("new", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 2), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(end, replay.truncate_at);
}

test "writer: reserved zero tail cannot commit a torn record with embedded frames" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "torn.wal");
    defer wal.close(io);
    try wal.appendWithSynced(io, "confirmed", 1);
    const confirmed_end = wal.end;

    // Simulate a crash after a valid header and partial payload reached disk.
    // Payload includes an entire checksum-valid frame to exercise tail scanning.
    var payload: [256]u8 = @splat(0x5a);
    encodeHeader(payload[0..frame_header_len], .full, 4, crc.crc32("fake"));
    @memcpy(payload[frame_header_len..][0..4], "fake");
    var header: [frame_header_len]u8 = undefined;
    encodeHeader(&header, .full, payload.len, crc.crc32(&payload));
    try disk.pwriteAll(wal.file, io, &header, confirmed_end);
    try disk.pwriteAll(wal.file, io, payload[0..128], confirmed_end + frame_header_len);
    try wal.sync(io);

    var buf: [512]u8 = undefined;
    var replay = @import("reader.zig").Replay.init(wal.file, &buf);
    try std.testing.expectEqualStrings("confirmed", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(confirmed_end, replay.truncate_at);
    try std.testing.expectEqual(@as(u64, 1), replay.synced_seq);
}

test "writer: reservation rounding and append offsets reject overflow without I/O" {
    try std.testing.expectEqual(reservation_chunk, reservationLength(1).?);
    try std.testing.expectEqual(reservation_chunk, reservationLength(reservation_chunk).?);
    try std.testing.expectEqual(2 * reservation_chunk, reservationLength(reservation_chunk + 1).?);
    try std.testing.expect(reservationLength(std.math.maxInt(u64)) == null);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "overflow.wal");
    defer wal.close(io);
    wal.end = std.math.maxInt(u64) - 1;
    try std.testing.expectError(error.FileTooBig, wal.append(io, .full, "x"));
    try std.testing.expectError(error.FileTooBig, wal.appendWithSynced(io, "x", 1));
    try std.testing.expectEqual(@as(u64, 0), try wal.file.length(io.backend));
    wal.end = 0;
}

test "writer: failed close trim leaves only confirmed frames before the zero suffix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "untrimmed.wal");
    var closed = false;
    defer if (!closed) wal.close(io);
    try wal.appendWithSynced(io, "durable", 9);
    try wal.sync(io);
    const end = wal.end;
    var probe = LengthProbe{ .fail_at = 0 };
    var vtable: std.Io.VTable = undefined;
    const fault_io = probe.io(&vtable);
    wal.close(fault_io);
    closed = true;
    try std.testing.expectEqual(@as(usize, 1), probe.calls);

    const file = try tmp.dir.openFile(io.backend, "untrimmed.wal", .{});
    defer file.close(io.backend);
    try std.testing.expectEqual(reservation_chunk, try file.length(io.backend));
    var buf: [64]u8 = undefined;
    var replay = @import("reader.zig").Replay.init(file, &buf);
    try std.testing.expectEqualStrings("durable", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 9), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(end, replay.truncate_at);
    try std.testing.expectEqual(@as(u64, 9), replay.synced_seq);
}

// Delegate actual writes with the original backend userdata. Only the positional
// write callback is intercepted, so tests can model short writes on every OS.
const VectorWriteProbe = struct {
    calls: usize = 0,
    max_bytes: usize = std.math.maxInt(usize),
    fail_at: ?usize = null,
    cancel_at: ?usize = null,
    borrowed_payload: ?[]const u8 = null,
    saw_borrowed_payload: bool = false,
    zero_at: ?usize = null,
    fail_from_offset: ?u64 = null,

    fn write(
        raw: ?*anyopaque,
        file: disk.File,
        header: []const u8,
        buffers: []const []const u8,
        splat: usize,
        offset: u64,
    ) disk.File.WritePositionalError!usize {
        const self: *@This() = @ptrCast(@alignCast(raw.?));
        const call = self.calls;
        self.calls += 1;
        std.debug.assert(header.len == 0 and splat == 1 and buffers.len <= 8);
        if (self.cancel_at == call) return error.Canceled;
        if (self.borrowed_payload) |expected| {
            for (buffers) |bytes| {
                if (bytes.ptr == expected.ptr and bytes.len == expected.len) {
                    self.saw_borrowed_payload = true;
                }
            }
        }
        if (self.fail_at == call) return error.InputOutput;
        if (self.fail_from_offset) |limit| {
            if (offset >= limit) return error.InputOutput;
        }
        if (self.zero_at == call) return 0;
        var clipped: [8][]const u8 = undefined;
        var remaining = self.max_bytes;
        var count: usize = 0;
        for (buffers) |bytes| {
            if (remaining == 0) break;
            const len = @min(bytes.len, remaining);
            if (len == 0) continue;
            clipped[count] = bytes[0..len];
            count += 1;
            remaining -= len;
        }
        return std.testing.io.vtable.fileWritePositional(
            std.testing.io.userdata,
            file,
            &.{},
            clipped[0..count],
            1,
            offset,
        );
    }

    fn io(self: *@This(), vtable: *std.Io.VTable, faults: ?*disk.TestFaults) Io {
        vtable.* = std.testing.io.vtable.*;
        vtable.fileWritePositional = write;
        return .{
            .backend = .{ .userdata = self, .vtable = vtable },
            .test_faults = faults,
        };
    }
};

test "writer: small append paths preserve exact bytes and borrow POSIX payloads" {
    const io = Io{ .backend = std.testing.io };
    const combined_limit: usize = 8192 - 2 * frame_header_len - 8;
    const plain_limit: usize = 8192 - frame_header_len;
    for ([_]usize{ 1, 4096, combined_limit, combined_limit + 1, plain_limit, plain_limit + 1 }) |len| {
        for ([_]bool{ false, true }) |synced| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var wal = try Wal.create(tmp.dir, io, "small.wal");
            defer wal.close(io);
            const payload = try std.testing.allocator.alloc(u8, len);
            defer std.testing.allocator.free(payload);
            for (payload, 0..) |*byte, index| byte.* = @truncate(index *% 31);
            const encoded_len = frame_header_len + len +
                @as(usize, if (synced) frame_header_len + 8 else 0);
            // Resize uses its original userdata; only writes use the probe.
            if (synced) wal.reserveThrough(io, encoded_len);
            var probe = VectorWriteProbe{ .borrowed_payload = payload };
            var vtable: std.Io.VTable = undefined;
            const probe_io = probe.io(&vtable, null);
            if (synced) {
                try wal.appendWithSynced(probe_io, payload, 0x1020304050607080);
            } else {
                try wal.append(probe_io, .full, payload);
            }
            try std.testing.expectEqual(encoded_len, wal.end);
            const small = len <= if (synced) combined_limit else plain_limit;
            if (small) {
                try std.testing.expectEqual(@as(usize, 1), probe.calls);
                try std.testing.expectEqual(builtin.os.tag != .windows, probe.saw_borrowed_payload);
            }
            const expected = try std.testing.allocator.alloc(u8, encoded_len);
            defer std.testing.allocator.free(expected);
            encodeHeader(expected[0..frame_header_len], .full, @intCast(len), crc.crc32(payload));
            @memcpy(expected[frame_header_len..][0..len], payload);
            if (synced) {
                const marker = frame_header_len + len;
                const sequence = expected[marker + frame_header_len ..][0..8];
                coding.putU64(sequence, 0x1020304050607080);
                encodeHeader(expected[marker..][0..frame_header_len], .synced, 8, crc.crc32(sequence));
            }
            const actual = try std.testing.allocator.alloc(u8, encoded_len);
            defer std.testing.allocator.free(actual);
            try disk.preadAll(wal.file, io, actual, 0);
            try std.testing.expectEqualSlices(u8, expected, actual);
            const replay_buffer = try std.testing.allocator.alloc(u8, @max(len, 8));
            defer std.testing.allocator.free(replay_buffer);
            var replay = @import("reader.zig").Replay.init(wal.file, replay_buffer);
            try std.testing.expectEqualSlices(u8, payload, (try replay.next(io)).?.batch);
            if (synced) {
                try std.testing.expectEqual(@as(u64, 0x1020304050607080), (try replay.next(io)).?.synced);
            }
            try std.testing.expect((try replay.next(io)) == null);
            try std.testing.expectEqual(wal.end, replay.truncate_at);
        }
    }
}

test "writer: small append partial errors and cancellation retain rollback boundary" {
    const io = Io{ .backend = std.testing.io };
    for ([_]bool{ false, true }) |synced| {
        for ([_]bool{ false, true }) |cancel| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var wal = try Wal.create(tmp.dir, io, "small-failure.wal");
            defer wal.close(io);
            try wal.appendWithSynced(io, "before", 1);
            const before = wal.end;
            // Fail in a header, payload, watermark header, or watermark sequence.
            const failed_payload = "payload";
            const full_end = frame_header_len + failed_payload.len;
            const cuts = [_]usize{ 1, frame_header_len + 1, full_end + 1, full_end + frame_header_len + 1 };
            for (cuts) |cut| {
                if (!synced and cut >= full_end) continue;
                var probe = VectorWriteProbe{
                    .max_bytes = cut,
                    .fail_at = if (cancel) null else 1,
                    .cancel_at = if (cancel) 1 else null,
                };
                var vtable: std.Io.VTable = undefined;
                const probe_io = probe.io(&vtable, null);
                const result = if (synced)
                    wal.appendWithSynced(probe_io, failed_payload, 0x1020304050607080)
                else
                    wal.append(probe_io, .full, failed_payload);
                if (cancel) {
                    try std.testing.expectError(error.Canceled, result);
                } else {
                    try std.testing.expectError(error.InputOutput, result);
                }
                try std.testing.expectEqual(before, wal.end);
                var replay_buffer: [64]u8 = undefined;
                var replay = @import("reader.zig").Replay.init(wal.file, &replay_buffer);
                try std.testing.expectEqualStrings("before", (try replay.next(io)).?.batch);
                try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
                if (synced and cut >= full_end) {
                    try std.testing.expectEqualStrings(failed_payload, (try replay.next(io)).?.batch);
                }
                try std.testing.expect((try replay.next(io)) == null);
                try std.testing.expectEqual(@as(u64, 1), replay.synced_seq);
                const recovered_end = before + @as(u64, if (synced and cut >= full_end) full_end else 0);
                try std.testing.expectEqual(recovered_end, replay.truncate_at);
                try wal.truncateTo(io, before);
                // The combined path may reserve length through the unmodified backend.
                if (synced) wal.reserveThrough(io, before + 8192);
            }
            try wal.appendWithSynced(io, "after", 3);
            var replay_buffer: [64]u8 = undefined;
            var replay = @import("reader.zig").Replay.init(wal.file, &replay_buffer);
            try std.testing.expectEqualStrings("before", (try replay.next(io)).?.batch);
            try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
            try std.testing.expectEqualStrings("after", (try replay.next(io)).?.batch);
            try std.testing.expectEqual(@as(u64, 3), (try replay.next(io)).?.synced);
            try std.testing.expect((try replay.next(io)) == null);
        }
    }
}

test "writer: small append short writes succeed and overflow precedes backend calls" {
    const io = Io{ .backend = std.testing.io };
    for ([_]bool{ false, true }) |synced| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try Wal.create(tmp.dir, io, "small-short.wal");
        defer wal.close(io);
        const payload: [4096]u8 = @splat(0x5a);
        // Avoid invoking unrelated backend callbacks with probe userdata.
        if (synced) wal.reserveThrough(io, 8192);
        var probe = VectorWriteProbe{ .max_bytes = 19 };
        var vtable: std.Io.VTable = undefined;
        const probe_io = probe.io(&vtable, null);
        if (synced) {
            try wal.appendWithSynced(probe_io, &payload, 9);
        } else {
            try wal.append(probe_io, .full, &payload);
        }
        var replay_buffer: [4096]u8 = undefined;
        var replay = @import("reader.zig").Replay.init(wal.file, &replay_buffer);
        try std.testing.expectEqualSlices(u8, &payload, (try replay.next(io)).?.batch);
        if (synced) try std.testing.expectEqual(@as(u64, 9), (try replay.next(io)).?.synced);
        try std.testing.expect((try replay.next(io)) == null);
        try std.testing.expectEqual(wal.end, replay.truncate_at);

        const before = wal.end;
        const calls = probe.calls;
        wal.end = std.math.maxInt(u64) - payload.len;
        try std.testing.expectError(error.FileTooBig, wal.append(probe_io, .full, &payload));
        try std.testing.expectError(error.FileTooBig, wal.appendWithSynced(probe_io, &payload, 10));
        try std.testing.expectEqual(calls, probe.calls);
        wal.end = before;

        // The vector helper rejects zero progress. Windows keeps its original
        // writePositionalAll path, whose short-write behavior is tested above.
        if (builtin.os.tag != .windows) {
            probe.zero_at = probe.calls;
            const result = if (synced)
                wal.appendWithSynced(probe_io, &payload, 10)
            else
                wal.append(probe_io, .full, &payload);
            try std.testing.expectError(error.InputOutput, result);
            try std.testing.expectEqual(before, wal.end);
        }
    }
}

test "writer: vector helper handles empty slices and short writes across boundaries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "short.wal");
    defer wal.close(io);
    var probe = VectorWriteProbe{ .max_bytes = 1 };
    var vtable: std.Io.VTable = undefined;
    var faults: disk.TestFaults = .{};
    const short_io = probe.io(&vtable, &faults);
    faults.write.arm(wal.file.handle, std.math.maxInt(usize));
    const slices: []const []const u8 = &.{ "", "header", "", "payload", "", "sequence", "" };
    try disk.pwritevAll(wal.file, short_io, slices, 3);
    var actual: [21]u8 = undefined;
    try disk.preadAll(wal.file, io, &actual, 3);
    try std.testing.expectEqualStrings("headerpayloadsequence", &actual);
    try std.testing.expectEqual(actual.len, probe.calls);
    try std.testing.expectEqual(probe.calls, faults.write.callCount());
    try disk.pwritevAll(wal.file, short_io, &.{ "", "" }, 0);
    try std.testing.expectEqual(actual.len, probe.calls);

    // Splitting a returned count across several segments also leaves the caller's
    // borrowed descriptors unchanged, including empty segments.
    probe.max_bytes = 9;
    try disk.pwritevAll(wal.file, short_io, slices, 0);
    try disk.preadAll(wal.file, io, &actual, 0);
    try std.testing.expectEqualStrings("headerpayloadsequence", &actual);
    try std.testing.expectEqualStrings("header", slices[1]);
    try std.testing.expectEqualStrings("payload", slices[3]);
}

test "writer: vector helper rejects overflow and zero progress and counts physical faults" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "errors.wal");
    defer wal.close(io);
    var probe = VectorWriteProbe{ .max_bytes = 1 };
    var vtable: std.Io.VTable = undefined;
    var faults: disk.TestFaults = .{};
    const short_io = probe.io(&vtable, &faults);
    faults.write.arm(wal.file.handle, 1);
    try std.testing.expectError(error.FileTooBig, disk.pwritevAll(
        wal.file,
        short_io,
        &.{ "x", "y" },
        std.math.maxInt(u64) - 1,
    ));
    try std.testing.expectEqual(@as(usize, 0), probe.calls);
    try std.testing.expectEqual(@as(usize, 0), faults.write.callCount());
    try std.testing.expectError(error.InputOutput, disk.pwritevAll(
        wal.file,
        short_io,
        &.{ "ab", "cd" },
        0,
    ));
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expectEqual(@as(usize, 2), faults.write.callCount());
    try std.testing.expectEqual(@as(u64, 1), try wal.file.length(io.backend));
    faults.write.disarm();

    probe.zero_at = probe.calls;
    try std.testing.expectError(error.InputOutput, disk.pwritevAll(
        wal.file,
        short_io,
        &.{"more"},
        1,
    ));
    try std.testing.expectEqual(@as(u64, 1), try wal.file.length(io.backend));
    probe.zero_at = null;
    probe.fail_at = probe.calls + 1;
    try std.testing.expectError(error.InputOutput, disk.pwritevAll(
        wal.file,
        short_io,
        &.{ "ab", "cd" },
        1,
    ));
    try std.testing.expectEqual(@as(u64, 2), try wal.file.length(io.backend));
}

test "writer: vector batches preserve legacy bytes at fragment and group boundaries" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    for ([_]usize{
        max_payload_len + 1,
        2 * @as(usize, max_payload_len),
        3 * @as(usize, max_payload_len),
        4 * @as(usize, max_payload_len),
        4 * @as(usize, max_payload_len) + 1,
        8 * @as(usize, max_payload_len),
        1024 * 1024 + 13,
    }) |len| {
        for ([_]?u64{ null, 0, 0x1122334455667788 }) |sequence| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var legacy = try Wal.create(tmp.dir, io, "legacy.wal");
            defer legacy.close(io);
            var vector = try Wal.create(tmp.dir, io, "vector.wal");
            defer vector.close(io);
            const payload = try allocator.alloc(u8, len);
            defer allocator.free(payload);
            for (payload, 0..) |*byte, index| byte.* = @truncate(index *% 37);
            var pos: usize = 0;
            while (pos < len) {
                const end = pos + @min(len - pos, max_payload_len);
                const kind: FrameType = if (pos == 0) .first else if (end == len)
                    .last
                else
                    .middle;
                try legacy.append(io, kind, payload[pos..end]);
                pos = end;
            }
            if (sequence) |seq| try legacy.appendSynced(io, seq);
            try vector.appendBatch(io, payload, sequence);
            try std.testing.expectEqual(legacy.end, vector.end);
            try std.testing.expectEqual(@as(u64, 0), vector.reserved_length);
            try std.testing.expectEqual(vector.end, try vector.file.length(io.backend));
            const expected = try allocator.alloc(u8, @intCast(legacy.end));
            defer allocator.free(expected);
            const actual = try allocator.alloc(u8, expected.len);
            defer allocator.free(actual);
            try disk.preadAll(legacy.file, io, expected, 0);
            try disk.preadAll(vector.file, io, actual, 0);
            try std.testing.expectEqualSlices(u8, expected, actual);

            const replay_buffer = try allocator.alloc(u8, len);
            defer allocator.free(replay_buffer);
            var replay = @import("reader.zig").Replay.init(vector.file, replay_buffer);
            try std.testing.expectEqualSlices(u8, payload, (try replay.next(io)).?.batch);
            if (sequence) |seq| {
                try std.testing.expectEqual(seq, (try replay.next(io)).?.synced);
            }
            try std.testing.expect((try replay.next(io)) == null);
            try std.testing.expectEqual(vector.end, replay.truncate_at);
        }
    }
}

test "writer: vector batch short writes and failed tails retain rollback boundary" {
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var wal = try Wal.create(tmp.dir, io, "rollback-vector.wal");
    defer wal.close(io);
    try wal.append(io, .full, "before");
    const before = wal.end;
    const payload = try std.testing.allocator.alloc(u8, 5 * @as(usize, max_payload_len) + 19);
    defer std.testing.allocator.free(payload);
    @memset(payload, 0x5a);
    var probe = VectorWriteProbe{ .max_bytes = 19, .fail_at = 5 };
    var vtable: std.Io.VTable = undefined;
    const short_io = probe.io(&vtable, null);
    try std.testing.expectError(error.InputOutput, wal.appendBatch(short_io, payload, 7));
    try std.testing.expectEqual(before, wal.end);
    try std.testing.expect(try wal.file.length(io.backend) > before);
    try wal.truncateTo(io, before);
    probe.fail_at = null;
    probe.max_bytes = std.math.maxInt(usize);
    probe.fail_from_offset = before + 4 * (frame_header_len + @as(u64, max_payload_len));
    try std.testing.expectError(error.InputOutput, wal.appendBatch(short_io, payload, 7));
    try std.testing.expectEqual(before, wal.end);
    try std.testing.expectEqual(probe.fail_from_offset.?, try wal.file.length(io.backend));
    try wal.truncateTo(io, before);
    probe.fail_from_offset = null;
    // Cross headers, payloads, group boundaries, and the final sequence payload.
    probe.max_bytes = 8193;
    try wal.appendBatch(short_io, payload, 7);
    const replay_buffer = try std.testing.allocator.alloc(u8, payload.len);
    defer std.testing.allocator.free(replay_buffer);
    var replay = @import("reader.zig").Replay.init(wal.file, replay_buffer);
    try std.testing.expectEqualStrings("before", (try replay.next(io)).?.batch);
    try std.testing.expectEqualSlices(u8, payload, (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 7), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(wal.end, replay.truncate_at);

    const end = wal.end;
    probe.zero_at = probe.calls;
    try std.testing.expectError(error.InputOutput, wal.appendBatch(short_io, payload, null));
    try std.testing.expectEqual(end, wal.end);
    try wal.truncateTo(io, end);
    probe.zero_at = null;

    wal.end = std.math.maxInt(u64) - payload.len;
    const calls = probe.calls;
    try std.testing.expectError(error.FileTooBig, wal.appendBatch(short_io, payload, null));
    try std.testing.expectError(error.FileTooBig, wal.appendBatch(short_io, payload, 7));
    try std.testing.expectEqual(calls, probe.calls);
    wal.end = end;
}

test "writer: truncated vector batch tails retain only complete replay boundaries" {
    const io = Io{ .backend = std.testing.io };
    const payload = try std.testing.allocator.alloc(u8, 5 * @as(usize, max_payload_len) + 19);
    defer std.testing.allocator.free(payload);
    @memset(payload, 0x6b);
    const replay_buffer = try std.testing.allocator.alloc(u8, payload.len);
    defer std.testing.allocator.free(replay_buffer);
    const batch_len = payload.len + 6 * frame_header_len;
    for ([_]usize{
        1,
        frame_header_len + 7,
        4 * (frame_header_len + @as(usize, max_payload_len)),
        batch_len - 1,
        batch_len,
        batch_len + frame_header_len + 7,
    }) |tail_len| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try Wal.create(tmp.dir, io, "torn-vector.wal");
        defer wal.close(io);
        try wal.append(io, .full, "before");
        const before = wal.end;
        try wal.appendBatch(io, payload, 9);
        try wal.truncateTo(io, before + tail_len);
        var replay = @import("reader.zig").Replay.init(wal.file, replay_buffer);
        try std.testing.expectEqualStrings("before", (try replay.next(io)).?.batch);
        if (tail_len >= batch_len) {
            try std.testing.expectEqualSlices(u8, payload, (try replay.next(io)).?.batch);
        }
        try std.testing.expect((try replay.next(io)) == null);
        try std.testing.expectEqual(@as(u64, 0), replay.synced_seq);
        const expected = before + if (tail_len >= batch_len) batch_len else @as(usize, 0);
        try std.testing.expectEqual(expected, replay.truncate_at);
    }
}
