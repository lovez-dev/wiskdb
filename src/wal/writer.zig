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

/// One WAL file. After an append error, callers must stop writing or truncate
/// to a known batch boundary before appending again.
pub const Wal = struct {
    file: disk.File,
    end: u64,
    reserved_length: u64 = 0,
    reserve_disabled: bool = false,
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
        self.end += frame_header_len + payload.len;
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
        self.reserve(io, payload.len + overhead);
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
        self.end += len;
    }

    // Diagnostic only: grow logical EOF in bounded chunks without changing the
    // frame format or logical append offset. This does not allocate disk extents.
    fn reserve(self: *Wal, io: Io, additional: usize) void {
        if (self.reserve_disabled) return;
        const required = std.math.add(u64, self.end, additional) catch return;
        if (required <= self.reserved_length) return;
        const chunk = 32 * 1024 * 1024;
        const rounded = std.math.add(u64, required, chunk - 1) catch return;
        const capacity = rounded / chunk * chunk;
        self.file.setLength(io.backend, capacity) catch {
            self.reserve_disabled = true;
            return;
        };
        self.reserved_length = capacity;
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
        if (self.reserved_length > self.end) {
            const actual_length = self.file.length(io.backend) catch 0;
            if (actual_length > self.end) {
                self.file.setLength(io.backend, self.end) catch {};
            }
        }
        self.file.close(io.backend);
    }
};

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

test "writer: diagnostic reserved zero tail replays and trims at close" {
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var wal = try Wal.create(tmp.dir, io, "reserved.wal");
    var closed = false;
    defer if (!closed) wal.close(io);
    try wal.appendWithSynced(io, "before", 1);
    try wal.sync(io);
    try std.testing.expectEqual(@as(u64, 32 * 1024 * 1024), try wal.file.length(io.backend));
    var scratch: [64]u8 = undefined;
    var replay = @import("reader.zig").Replay.init(wal.file, &scratch);
    try std.testing.expectEqualStrings("before", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(wal.end, replay.truncate_at);

    const boundary = wal.end;
    try wal.appendWithSynced(io, "rollback", 2);
    try wal.truncateTo(io, boundary);
    try std.testing.expectEqual(boundary, try wal.file.length(io.backend));
    try wal.appendWithSynced(io, "after", 3);
    const logical_end = wal.end;
    wal.close(io);
    closed = true;
    const reopened = try tmp.dir.openFile(io.backend, "reserved.wal", .{});
    defer reopened.close(io.backend);
    try std.testing.expectEqual(logical_end, try reopened.length(io.backend));
    replay = @import("reader.zig").Replay.init(reopened, &scratch);
    try std.testing.expectEqualStrings("before", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 1), (try replay.next(io)).?.synced);
    try std.testing.expectEqualStrings("after", (try replay.next(io)).?.batch);
    try std.testing.expectEqual(@as(u64, 3), (try replay.next(io)).?.synced);
    try std.testing.expect((try replay.next(io)) == null);
}
