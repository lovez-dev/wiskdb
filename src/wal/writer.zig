//! Append-only WAL file: frame append, fsync, and rollback-to-offset.

const std = @import("std");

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
        // Small frames trade a bounded copy for one fewer file call.
        // Keep large payloads streaming so stack usage stays bounded.
        var record: [8192]u8 = undefined;
        if (payload.len <= record.len - frame_header_len) {
            @memcpy(record[0..frame_header_len], &hdr);
            @memcpy(record[frame_header_len..][0..payload.len], payload);
            try disk.pwriteAll(
                self.file,
                io,
                record[0 .. frame_header_len + payload.len],
                self.end,
            );
        } else {
            try disk.pwriteAll(self.file, io, &hdr, self.end);
            try disk.pwriteAll(self.file, io, payload, self.end + frame_header_len);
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
