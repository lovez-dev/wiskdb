//! WAL read path: frame validation, the tail-vs-mid scan, and batch
//! reassembly for recovery.

const std = @import("std");

const disk = @import("../io/io.zig");
const Io = @import("../io/io.zig").Io;
const crc = @import("../util/crc.zig");
const coding = @import("../util/coding.zig");
const wf = @import("format.zig");
const magic = wf.magic;
const frame_header_len = wf.frame_header_len;
const decodeHeader = wf.decodeHeader;
const FrameType = wf.FrameType;
const wtr = @import("writer.zig");
const Wal = wtr.Wal;

pub const Frame = struct {
    frame_type: FrameType,
    /// Slice into the caller's scratch buffer; valid until the next readFrame.
    payload: []const u8,
    offset: u64,
    next: u64,
};

/// Validate one frame at `at`. Short reads return `UnexpectedEof`; insufficient
/// scratch returns `BatchTooLarge`. I/O errors propagate unchanged.
pub fn readFrame(
    file: disk.File,
    io: Io,
    at: u64,
    scratch: []u8,
) (error{ WalCorrupted, BatchTooLarge } || disk.ReadError)!Frame {
    var hdr: [frame_header_len]u8 = undefined;
    try disk.preadAll(file, io, &hdr, at);
    const h = try decodeHeader(&hdr);
    if (scratch.len < h.payload_len) {
        return error.BatchTooLarge;
    }
    try disk.preadAll(file, io, scratch[0..h.payload_len], at + frame_header_len);
    if (crc.crc32(scratch[0..h.payload_len]) != h.payload_crc) {
        return error.WalCorrupted;
    }
    return .{
        .frame_type = h.frame_type,
        .payload = scratch[0..h.payload_len],
        .offset = at,
        .next = at + frame_header_len + h.payload_len,
    };
}

/// A complete, checksum-valid frame after `from` distinguishes mid-file
/// corruption from a torn tail. Callers must skip any payload whose enclosing
/// header still validates: application data may contain entire encoded frames.
pub fn hasValidFrameAfter(
    file: disk.File,
    io: Io,
    from: u64,
) (error{WalCorrupted} || disk.ReadError || disk.File.LengthError)!bool {
    const size = try file.length(io.backend);
    var pos = from;
    var buf: [4096]u8 = undefined;
    var payload: [wf.max_payload_len]u8 = undefined;
    while (pos < size) {
        const want: usize = @min(buf.len, size - pos);
        try disk.preadAll(file, io, buf[0..want], pos);
        var scan: usize = 0;
        while (std.mem.indexOfPos(u8, buf[0..want], scan, magic)) |m| {
            scan = m + 1;
            const candidate = pos + m;
            if (size - candidate < frame_header_len) {
                return false;
            }
            var hdr: [frame_header_len]u8 = undefined;
            try disk.preadAll(file, io, &hdr, candidate);
            const h = decodeHeader(&hdr) catch continue;
            if (h.payload_len > size - candidate - frame_header_len) {
                continue;
            }
            if (h.frame_type == .synced and h.payload_len != 8) {
                continue;
            }
            const bytes = payload[0..h.payload_len];
            try disk.preadAll(file, io, bytes, candidate + frame_header_len);
            if (crc.crc32(bytes) == h.payload_crc) {
                return true;
            }
        }
        // Keep the last 3 bytes — a magic can straddle the block boundary.
        pos += if (want > 3) want - 3 else want;
    }
    return false;
}

pub const Item = union(enum) { batch: []const u8, synced: u64 };

pub const ReplayError = error{
    WalCorrupted,
    BatchTooLarge,
} || disk.ReadError || disk.File.LengthError;

/// Pull-style replay: complete WriteBatches in order plus SYNCED watermarks.
/// A structural break or a CRC failure stops the stream the same way — if a
/// valid frame follows, that is mid-file corruption (`WalCorrupted`, refuse to
/// start); otherwise it is a torn tail and `truncate_at` marks where recovery
/// cuts back, always a complete-batch boundary.
pub const Replay = struct {
    file: disk.File,
    /// Caller-owned reassembly buffer: one whole batch must fit in it.
    buf: []u8,
    pos: u64 = 0,
    synced_seq: u64 = 0,
    truncate_at: u64 = 0,
    have: usize = 0,
    pending: bool = false,
    batch_start: u64 = 0,

    pub fn init(file: disk.File, buf: []u8) Replay {
        return .{ .file = file, .buf = buf };
    }

    /// Next item, or null at a clean end (check `truncate_at` then).
    pub fn next(self: *Replay, io: Io) ReplayError!?Item {
        while (true) {
            // Payloads land right after the bytes already assembled, so a
            // full buffer turns into BatchTooLarge inside readFrame.
            const f = readFrame(
                self.file,
                io,
                self.pos,
                self.buf[self.have..],
            ) catch |e| switch (e) {
                error.UnexpectedEof, error.WalCorrupted => return self.cleanEnd(io),
                else => return e,
            };

            switch (f.frame_type) {
                .synced => {
                    if (self.pending) {
                        return self.cleanEnd(io);
                    }
                    if (f.payload.len != 8) {
                        return error.WalCorrupted; // contract, not a limit
                    }
                    self.synced_seq = coding.getU64(f.payload[0..8]); // len==8 checked above
                    self.pos = f.next;
                    self.truncate_at = f.next;
                    return .{ .synced = self.synced_seq };
                },
                .full => {
                    if (self.pending) {
                        return self.cleanEnd(io);
                    }
                    self.pos = f.next;
                    self.truncate_at = f.next;
                    return .{ .batch = f.payload };
                },
                .first => {
                    if (self.pending) {
                        return self.cleanEnd(io);
                    }
                    self.batch_start = f.offset;
                    self.have = f.payload.len;
                    self.pending = true;
                    self.pos = f.next;
                },
                .middle, .last => {
                    if (!self.pending) {
                        return self.cleanEnd(io);
                    }
                    self.have += f.payload.len;
                    self.pos = f.next;
                    if (f.frame_type == .last) {
                        self.pending = false;
                        const batch = self.buf[0..self.have];
                        self.have = 0;
                        self.truncate_at = f.next;
                        return .{ .batch = batch };
                    }
                },
            }
        }
    }

    /// A valid outer header identifies the next frame boundary even when its
    /// payload is torn or has a bad CRC. Never scan inside that payload: values
    /// can contain complete WAL frames, including valid payload checksums.
    /// If the header itself is corrupt, search bytewise for a later full frame.
    fn cleanEnd(self: *Replay, io: Io) ReplayError!?Item {
        var hdr: [frame_header_len]u8 = undefined;
        disk.preadAll(self.file, io, &hdr, self.pos) catch |e| switch (e) {
            error.UnexpectedEof => return null,
            else => return e,
        };
        const scan_from = if (decodeHeader(&hdr)) |h| blk: {
            const extent: u64 = frame_header_len + @as(u64, h.payload_len);
            break :blk std.math.add(u64, self.pos, extent) catch return error.WalCorrupted;
        } else |_| std.math.add(u64, self.pos, 1) catch return error.WalCorrupted;
        if (try hasValidFrameAfter(self.file, io, scan_from)) {
            return error.WalCorrupted;
        }
        return null;
    }
};

fn expectBatch(expected: []const u8, item: Item) !void {
    switch (item) {
        .batch => |b| try std.testing.expectEqualStrings(expected, b),
        .synced => try std.testing.expect(false),
    }
}

fn expectSynced(expected: u64, item: Item) !void {
    switch (item) {
        .synced => |s| try std.testing.expectEqual(expected, s),
        .batch => try std.testing.expect(false),
    }
}

test "replay: full and split batches plus the synced watermark" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "w0");
    defer wal.close(io);

    try wal.append(io, .full, "B0");
    try wal.append(io, .first, "B1-a");
    try wal.append(io, .middle, "B1-b");
    try wal.append(io, .last, "B1-c");
    try wal.appendSynced(io, 7);
    try wal.append(io, .full, "B2");

    var rbuf: [128]u8 = undefined;
    var rp = Replay.init(wal.file, &rbuf);
    try expectBatch("B0", (try rp.next(io)).?);
    try expectBatch("B1-aB1-bB1-c", (try rp.next(io)).?);
    try expectSynced(7, (try rp.next(io)).?);
    try expectBatch("B2", (try rp.next(io)).?);
    try std.testing.expect((try rp.next(io)) == null);
    try std.testing.expectEqual(@as(u64, 7), rp.synced_seq);
    try std.testing.expectEqual(wal.end, rp.truncate_at); // clean end sits at EOF
}

test "a torn tail ends clean; a mid-file break refuses to start" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };

    // Scenario 1: cut into the last batch's payload — clean end, cut back.
    var w0 = try Wal.create(tmp.dir, io, "w0");
    defer w0.close(io);
    try w0.append(io, .full, "A");
    const after_a = w0.end;
    try w0.append(io, .full, "BB");
    try w0.truncateTo(io, w0.end - 5);

    var rbuf: [64]u8 = undefined;
    var rp = Replay.init(w0.file, &rbuf);
    try expectBatch("A", (try rp.next(io)).?);
    try std.testing.expect((try rp.next(io)) == null);
    try std.testing.expectEqual(after_a, rp.truncate_at);

    // Scenario 2: corrupt A's payload while BB still validates after it.
    var w1 = try Wal.create(tmp.dir, io, "w1");
    defer w1.close(io);
    try w1.append(io, .full, "A");
    try w1.append(io, .full, "BB");
    try disk.pwriteAll(w1.file, io, &.{0xFF}, 15); // first payload byte
    var rp1 = Replay.init(w1.file, &rbuf);
    try std.testing.expectError(error.WalCorrupted, rp1.next(io));
}

test "structural break: corrupt only when a valid frame follows" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };

    // FIRST then FULL then FULL: the middle frame breaks the sequence and
    // the third proves it is mid-file — refuse to start.
    var w0 = try Wal.create(tmp.dir, io, "w0");
    defer w0.close(io);
    try w0.append(io, .first, "x");
    try w0.append(io, .full, "y");
    try w0.append(io, .full, "z");
    var rbuf: [64]u8 = undefined;
    var rp = Replay.init(w0.file, &rbuf);
    try std.testing.expectError(error.WalCorrupted, rp.next(io));

    // Same break with nothing after it is just a torn tail: truncate the
    // dangling FIRST away at the boundary before it.
    // Same break with nothing after it is just a torn tail: a complete batch
    // up front makes the cut point observable — the dangling FIRST (and the
    // FULL after it) all get truncated away.
    var w1 = try Wal.create(tmp.dir, io, "w1");
    defer w1.close(io);
    try w1.append(io, .full, "keep");
    const boundary = w1.end;
    try w1.append(io, .first, "dangle");
    try w1.append(io, .full, "y");
    var rp1 = Replay.init(w1.file, &rbuf);
    try expectBatch("keep", (try rp1.next(io)).?);
    try std.testing.expect((try rp1.next(io)) == null);
    try std.testing.expectEqual(boundary, rp1.truncate_at);
}

test "BatchTooLarge when a split batch outruns the reassembly buffer" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "w0");
    defer wal.close(io);

    const a: [100]u8 = @splat('a');
    const b: [50]u8 = @splat('b');
    try wal.append(io, .first, &a);
    try wal.append(io, .last, &b);

    var rbuf: [100]u8 = undefined; // fits the FIRST, not FIRST+LAST
    var rp = Replay.init(wal.file, &rbuf);
    try std.testing.expectError(error.BatchTooLarge, rp.next(io));
}

test "crash points: every truncation replays a strict batch prefix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "w0");
    defer wal.close(io);

    try wal.append(io, .full, "B0");
    try wal.append(io, .first, "B1a");
    try wal.append(io, .middle, "B1b");
    try wal.append(io, .last, "B1c");
    try wal.appendSynced(io, 5);
    try wal.append(io, .full, "B2");
    try wal.append(io, .first, "B3a");
    try wal.append(io, .last, "B3b");
    const total = wal.end;

    const expected = [_][]const u8{ "B0", "B1aB1bB1c", "B2", "B3aB3b" };
    var rbuf: [64]u8 = undefined;

    // Descending cuts only ever remove bytes, so each pass replays a shorter
    // prefix of the real file — the exact set of crash points.
    var cut: u64 = total + 1;
    while (cut > 0) {
        cut -= 1;
        try wal.truncateTo(io, cut);
        var rp = Replay.init(wal.file, &rbuf);
        var got: usize = 0;
        while ((try rp.next(io))) |item| {
            switch (item) {
                .batch => |b| {
                    try std.testing.expect(got < expected.len);
                    try std.testing.expectEqualStrings(expected[got], b);
                    got += 1;
                },
                .synced => |s| try std.testing.expectEqual(@as(u64, 5), s),
            }
        }
        try std.testing.expect(rp.truncate_at <= cut);
        if (rp.synced_seq != 0) {
            try std.testing.expect(got >= 2); // sits after B1
        }
    }
}

test "wal scan: torn payloads containing frame headers preserve the complete prefix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "embedded-tail");
    defer wal.close(io);

    try wal.append(io, .full, "keep");
    const boundary = wal.end;
    const nested_payload = "nested";
    var payload: [4 + frame_header_len + nested_payload.len + 4]u8 = undefined;
    @memcpy(payload[0..4], "head");
    wf.encodeHeader(
        payload[4..][0..frame_header_len],
        .full,
        nested_payload.len,
        crc.crc32(nested_payload),
    );
    @memcpy(payload[4 + frame_header_len ..][0..nested_payload.len], nested_payload);
    @memcpy(payload[payload.len - 4 ..], "tail");
    try wal.append(io, .first, &payload);
    const end = wal.end;

    // Include cuts after a whole nested header and after its checksum-valid
    // payload, as well as every earlier/later byte in the outer frame.
    var cut = end + 1;
    var scratch: [128]u8 = undefined;
    while (cut > boundary) {
        cut -= 1;
        try wal.truncateTo(io, cut);
        var replay = Replay.init(wal.file, &scratch);
        try expectBatch("keep", (try replay.next(io)).?);
        try std.testing.expect((try replay.next(io)) == null);
        try std.testing.expectEqual(boundary, replay.truncate_at);
    }
}

test "wal scan: bad outer payload CRC ignores nested frames but refuses later real frames" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "embedded-corruption");
    defer wal.close(io);

    try wal.append(io, .full, "keep");
    const boundary = wal.end;
    var payload: [frame_header_len + 1]u8 = undefined;
    wf.encodeHeader(payload[0..frame_header_len], .full, 1, crc.crc32("x"));
    payload[frame_header_len] = 'x';
    try wal.append(io, .full, &payload);
    // Damage only the outer payload checksum, keeping its header CRC valid.
    var bad_header: [frame_header_len]u8 = undefined;
    wf.encodeHeader(&bad_header, .full, payload.len, crc.crc32(&payload) ^ 1);
    try disk.pwriteAll(wal.file, io, &bad_header, boundary);

    var scratch: [128]u8 = undefined;
    var replay = Replay.init(wal.file, &scratch);
    try expectBatch("keep", (try replay.next(io)).?);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(boundary, replay.truncate_at);

    try wal.append(io, .full, "later");
    replay = Replay.init(wal.file, &scratch);
    try expectBatch("keep", (try replay.next(io)).?);
    try std.testing.expectError(error.WalCorrupted, replay.next(io));
    try std.testing.expectEqual(boundary, replay.truncate_at);
}

test "wal scan: candidates require complete payloads and valid payload CRCs" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "candidates");
    defer wal.close(io);

    // Place magic across the scan-buffer boundary, after a damaged header.
    const prefix: [4094]u8 = @splat(0);
    try disk.pwriteAll(wal.file, io, &prefix, 0);
    wal.end = prefix.len;
    const candidate_at = wal.end;
    try wal.append(io, .full, "candidate");
    try std.testing.expect(try hasValidFrameAfter(wal.file, io, 0));

    try disk.pwriteAll(wal.file, io, "!", candidate_at + frame_header_len);
    try std.testing.expect(!try hasValidFrameAfter(wal.file, io, 0));
    try wal.truncateTo(io, candidate_at + frame_header_len);
    try std.testing.expect(!try hasValidFrameAfter(wal.file, io, 0));

    // A corrupt header at the expected boundary still refuses a later real
    // frame, including one whose magic crosses a scan-buffer boundary.
    try wal.truncateTo(io, candidate_at);
    try wal.append(io, .full, "later");
    var scratch: [128]u8 = undefined;
    var replay = Replay.init(wal.file, &scratch);
    try std.testing.expectError(error.WalCorrupted, replay.next(io));
}

test "wal scan: a synced frame cannot publish an incomplete batch tail" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "synced-tail");
    defer wal.close(io);

    try wal.append(io, .full, "keep");
    try wal.appendSynced(io, 3);
    const boundary = wal.end;
    try wal.append(io, .first, "incomplete");
    try wal.appendSynced(io, 8);

    var scratch: [128]u8 = undefined;
    var replay = Replay.init(wal.file, &scratch);
    try expectBatch("keep", (try replay.next(io)).?);
    try expectSynced(3, (try replay.next(io)).?);
    try std.testing.expect((try replay.next(io)) == null);
    try std.testing.expectEqual(@as(u64, 3), replay.synced_seq);
    try std.testing.expectEqual(boundary, replay.truncate_at);
}

test "wal scan: a batch spanning a synced frame is mid-file corruption" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io{ .backend = std.testing.io };
    var wal = try Wal.create(tmp.dir, io, "synced-mid");
    defer wal.close(io);

    try wal.append(io, .full, "keep");
    const boundary = wal.end;
    try wal.append(io, .first, "first");
    try wal.appendSynced(io, 8);
    try wal.append(io, .last, "last");

    var scratch: [128]u8 = undefined;
    var replay = Replay.init(wal.file, &scratch);
    try expectBatch("keep", (try replay.next(io)).?);
    try std.testing.expectError(error.WalCorrupted, replay.next(io));
    try std.testing.expectEqual(@as(u64, 0), replay.synced_seq);
    try std.testing.expectEqual(boundary, replay.truncate_at);
}
