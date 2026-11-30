//! Replay the manifest named by CURRENT. Fall back to the largest MANIFEST-*
//! only when CURRENT is absent or malformed, or its named file is missing.
//! Ignore a torn suffix after a complete edit; reject mid-file damage and
//! invalid logical edits before the caller can append or retire files.

const std = @import("std");

const Io = @import("../io/io.zig").Io;
const mf = @import("format.zig");
const mw = @import("writer.zig");
const vs_mod = @import("version_set.zig");
const disk = @import("../io/io.zig");
const crc = @import("../util/crc.zig");

pub const VersionSet = vs_mod.VersionSet;

/// Recover without modifying files. The directory must support iteration for
/// fallback. Release the returned state with Recovery.deinit and the same allocator.
pub fn recover(allocator: std.mem.Allocator, io: Io, dir: disk.Dir) !Recovery {
    const name = readCurrent(allocator, dir, io) catch |err| switch (err) {
        error.NotFound => return recoverFallback(allocator, io, dir, error.NotFound),
        error.ManifestCorrupted => {
            return recoverFallback(allocator, io, dir, error.ManifestCorrupted);
        },
        else => return err,
    };

    return recoverNamed(allocator, io, dir, name, .current) catch |err| switch (err) {
        error.NotFound => recoverFallback(allocator, io, dir, error.ManifestCorrupted),
        else => err,
    };
}

fn recoverFallback(
    allocator: std.mem.Allocator,
    io: Io,
    dir: disk.Dir,
    missing: error{ NotFound, ManifestCorrupted },
) !Recovery {
    const number = (try largestManifestNumber(io, dir)) orelse return missing;
    var buffer: [64]u8 = undefined;
    const name = try allocator.dupe(u8, try mw.fileName(number, &buffer));

    return recoverNamed(allocator, io, dir, name, .fallback) catch |err| switch (err) {
        error.NotFound => error.ManifestCorrupted,
        else => err,
    };
}

const ManifestSource = enum { current, fallback };

/// Takes ownership of name, including on failure.
fn recoverNamed(
    allocator: std.mem.Allocator,
    io: Io,
    dir: disk.Dir,
    name: []u8,
    source: ManifestSource,
) !Recovery {
    errdefer allocator.free(name);
    var vs = VersionSet.init(allocator);
    errdefer vs.deinit();

    const tail = try replayFile(allocator, io, dir, name, &vs);
    return .{
        .vs = vs,
        .manifest_name = name,
        .used_fallback = source == .fallback,
        .tail = tail,
    };
}

pub const Recovery = struct {
    vs: VersionSet,
    manifest_name: []u8,
    used_fallback: bool,
    tail: mw.Tail,

    pub fn deinit(self: *Recovery, allocator: std.mem.Allocator) void {
        allocator.free(self.manifest_name);
        self.vs.deinit();
    }
};

/// Return an owned manifest name. Missing and malformed contents are separate
/// from filesystem errors, which propagate unchanged.
pub fn readCurrent(allocator: std.mem.Allocator, dir: disk.Dir, io: Io) ![]u8 {
    const f = dir.openFile(io.backend, mw.current_name, .{ .mode = .read_only }) catch |e| switch (e) {
        error.FileNotFound => return error.NotFound,
        else => return e,
    };
    defer f.close(io.backend);
    const size = try f.length(io.backend);
    if (size > 4096) {
        return error.ManifestCorrupted;
    }
    var buf: [4096]u8 = undefined;
    try disk.preadAll(f, io, buf[0..size], 0);
    const name = std.mem.trim(u8, buf[0..size], " \t\r\n");
    if (parseManifestName(name) == null) {
        return error.ManifestCorrupted;
    }
    return try allocator.dupe(u8, name);
}

fn parseManifestName(name: []const u8) ?u64 {
    if (!std.mem.startsWith(u8, name, mw.file_prefix)) {
        return null;
    }
    const rest = name[mw.file_prefix.len..];
    if (rest.len == 0) {
        return null;
    }
    return std.fmt.parseInt(u64, rest, 10) catch null;
}

fn largestManifestNumber(io: Io, dir: disk.Dir) !?u64 {
    var it = dir.iterate();
    var best: ?u64 = null;
    while (try it.next(io.backend)) |entry| {
        if (entry.kind != .file) {
            continue;
        }
        const num = parseManifestName(entry.name) orelse continue;
        if (best == null or num > best.?) {
            best = num;
        }
    }
    return best;
}

fn replayFile(
    allocator: std.mem.Allocator,
    io: Io,
    dir: disk.Dir,
    name: []const u8,
    vs: *VersionSet,
) !mw.Tail {
    const file = dir.openFile(io.backend, name, .{ .mode = .read_only }) catch |err| switch (err) {
        error.FileNotFound => return error.NotFound,
        else => return err,
    };
    defer file.close(io.backend);

    const size = try file.length(io.backend);
    const bytes = try allocator.alloc(u8, size);
    defer allocator.free(bytes);
    try disk.preadAll(file, io, bytes, 0);
    return replayBytes(allocator, bytes, vs);
}

const Frame = struct {
    kind: mf.FrameType,
    payload: []const u8,
};

fn decodeFrame(bytes: []const u8) error{ManifestCorrupted}!Frame {
    const header = try mf.decodeHeader(bytes);
    const remaining = bytes[mf.frame_header_len..];
    if (header.payload_len > remaining.len) {
        return error.ManifestCorrupted;
    }
    const payload = remaining[0..header.payload_len];
    if (crc.crc32(payload) != header.payload_crc) {
        return error.ManifestCorrupted;
    }
    return .{ .kind = header.frame_type, .payload = payload };
}

/// A later complete, checksummed frame is evidence of mid-file damage.
fn containsValidFrame(bytes: []const u8) bool {
    var start: usize = 0;
    while (std.mem.indexOfPos(u8, bytes, start, mf.magic)) |offset| {
        _ = decodeFrame(bytes[offset..]) catch {
            start = offset + 1;
            continue;
        };
        return true;
    }
    return false;
}

fn replayBytes(allocator: std.mem.Allocator, bytes: []const u8, vs: *VersionSet) !mw.Tail {
    var running: u32 = 0;
    var first = true;
    var pos: usize = 0;
    var committed_end: usize = 0;
    var fragments: std.ArrayListUnmanaged(u8) = .empty;
    defer fragments.deinit(allocator);

    while (pos < bytes.len) {
        const frame = decodeFrame(bytes[pos..]) catch |err| {
            if (containsValidFrame(bytes[pos + 1 ..])) {
                return err;
            }
            break; // No evidence of a frame past the torn suffix.
        };
        pos += mf.frame_header_len + frame.payload.len;

        switch (frame.kind) {
            .full, .first => {
                if (fragments.items.len != 0) {
                    return error.ManifestCorrupted;
                }
                if (frame.kind == .first) {
                    try fragments.appendSlice(allocator, frame.payload);
                    continue;
                }
                try consume(allocator, vs, frame.payload, &running, &first);
            },
            .middle, .last => {
                if (fragments.items.len == 0) {
                    return error.ManifestCorrupted;
                }
                try fragments.appendSlice(allocator, frame.payload);
                if (frame.kind == .middle) {
                    continue;
                }
                try consume(allocator, vs, fragments.items, &running, &first);
                fragments.clearRetainingCapacity();
            },
        }
        committed_end = pos;
    }

    // An incomplete first snapshot is not an empty database.
    if (first) {
        return error.ManifestCorrupted;
    }
    return .{ .offset = committed_end, .prev_crc = running };
}

fn consume(
    allocator: std.mem.Allocator,
    vs: *VersionSet,
    payload: []const u8,
    running: *u32,
    first: *bool,
) !void {
    var ed = try mf.decode(
        allocator,
        payload,
    ); // checksum passed: a decode failure is real corruption
    defer ed.deinit(allocator);
    if (ed.prev_edit_crc != running.*) {
        return error.ManifestCorrupted;
    }
    if (first.*) {
        first.* = false;
        const fv = ed.format_version orelse return error.ManifestCorrupted;
        if (fv > mf.current_version) {
            return error.UnsupportedFormatVersion;
        }
    }
    if (ed.comparator) |c| {
        if (!std.mem.eql(u8, c, mf.comparator_name)) {
            return error.InvalidOptions;
        }
    }
    try vs.apply(&ed);
    running.* = crc.crc32(payload);
}

fn writeManifestWith(
    alloc: std.mem.Allocator,
    io: Io,
    dir: disk.Dir,
    number: u64,
    edits: []const mf.Edit,
) !void {
    var w = try mw.Writer.create(alloc, io, dir, number);
    defer w.close();
    for (edits) |e| {
        try w.appendEdit(&e);
    }
}

test "manifest recovery: CURRENT names the file and replay rebuilds state" {
    const alloc = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const add = mf.FileMeta{
        .level = 0,
        .file_id = 8,
        .file_size = 4096,
        .smallest = "aaa",
        .largest = "zzz",
        .min_seq = 1,
        .max_seq = 9,
        .vlog_ids = &.{ 1, 2 },
    };
    const e1 = mf.Edit{
        .log_number = 4,
        .next_file_number = 9,
        .last_sequence = 9,
        .format_version = mf.current_version,
        .adds = &.{add},
    };
    const e2 = mf.Edit{
        .deletes = &.{.{ .level = 0, .file_id = 8 }},
        .last_sequence = 20,
    };
    try writeManifestWith(alloc, io, tmp.dir, 7, &.{ e1, e2 });
    try mw.publishCurrent(io, tmp.dir, "MANIFEST-000007");

    var rec = try recover(alloc, io, tmp.dir);
    defer rec.deinit(alloc);
    try std.testing.expectEqualStrings("MANIFEST-000007", rec.manifest_name);
    try std.testing.expect(!rec.used_fallback);
    try std.testing.expectEqual(@as(u64, 4), rec.vs.log_number);
    try std.testing.expectEqual(@as(u64, 20), rec.vs.last_sequence);
    try std.testing.expectEqual(@as(usize, 0), rec.vs.fileCount(0)); // delete applied
}

test "manifest recovery: a torn trailing frame keeps the effective prefix" {
    const alloc = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const e1 = mf.Edit{ .last_sequence = 11, .format_version = mf.current_version };
    try writeManifestWith(alloc, io, tmp.dir, 3, &.{e1});
    try mw.publishCurrent(io, tmp.dir, "MANIFEST-000003");

    // crash tore the file mid-header after the valid edit
    const f = try tmp.dir.openFile(std.testing.io, "MANIFEST-000003", .{ .mode = .read_write });
    const size = try f.length(std.testing.io);
    var torn: [8]u8 = @splat(0xFF);
    try disk.pwriteAll(f, io, &torn, size);
    f.close(std.testing.io);

    var rec = try recover(alloc, io, tmp.dir);
    defer rec.deinit(alloc);
    try std.testing.expectEqual(@as(u64, 11), rec.vs.last_sequence);
    try std.testing.expect(!rec.used_fallback);
}

test "manifest recovery: malformed CURRENT falls back to the largest manifest" {
    const alloc = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const e1 = mf.Edit{ .last_sequence = 55, .format_version = mf.current_version };
    try writeManifestWith(alloc, io, tmp.dir, 1, &.{e1});
    const e2 = mf.Edit{ .last_sequence = 66, .format_version = mf.current_version };
    try writeManifestWith(alloc, io, tmp.dir, 2, &.{e2});

    const cf = try tmp.dir.createFile(std.testing.io, mw.current_name, .{ .truncate = true });
    try disk.pwriteAll(cf, io, "BOGUS\n", 0);
    cf.close(std.testing.io);

    var rec = try recover(alloc, io, tmp.dir);
    defer rec.deinit(alloc);
    try std.testing.expect(rec.used_fallback);
    try std.testing.expectEqualStrings("MANIFEST-000002", rec.manifest_name);
    try std.testing.expectEqual(@as(u64, 66), rec.vs.last_sequence);
}

test "manifest recovery: a missing CURRENT target allows fallback" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const snapshot = mf.Edit{ .format_version = mf.current_version, .last_sequence = 12 };
    try writeManifestWith(allocator, io, tmp.dir, 2, &.{snapshot});
    try mw.publishCurrent(io, tmp.dir, "MANIFEST-000001");

    var recovered = try recover(allocator, io, tmp.dir);
    defer recovered.deinit(allocator);
    try std.testing.expect(recovered.used_fallback);
    try std.testing.expectEqualStrings("MANIFEST-000002", recovered.manifest_name);
    try std.testing.expectEqual(@as(u64, 12), recovered.vs.last_sequence);
}

test "manifest recovery: a valid frame with a broken prev-crc chain refuses to open" {
    const alloc = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const bad = mf.Edit{
        .prev_edit_crc = 999,
        .last_sequence = 1,
        .format_version = mf.current_version,
    };
    const payload = try mf.encode(alloc, &bad);
    defer alloc.free(payload);

    const f = try tmp.dir.createFile(std.testing.io, "MANIFEST-000009", .{});
    var hdr: [mf.frame_header_len]u8 = undefined;
    mf.encodeHeader(&hdr, .full, @intCast(payload.len), crc.crc32(payload));
    try disk.pwriteAll(f, io, &hdr, 0);
    try disk.pwriteAll(f, io, payload, mf.frame_header_len);
    f.close(std.testing.io);

    try std.testing.expectError(error.ManifestCorrupted, recover(alloc, io, tmp.dir));
}

test "manifest recovery: an empty first snapshot refuses to open" {
    const alloc = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var writer = try mw.Writer.create(alloc, io, tmp.dir, 1);
    writer.close();
    try mw.publishCurrent(io, tmp.dir, "MANIFEST-000001");
    try std.testing.expectError(error.ManifestCorrupted, recover(alloc, io, tmp.dir));
}

fn checkManifestRecoveryAllocations(allocator: std.mem.Allocator, dir: disk.Dir) !void {
    var recovered = try recover(allocator, Io{ .backend = std.testing.io }, dir);
    defer recovered.deinit(allocator);
    try std.testing.expectEqualStrings("MANIFEST-000001", recovered.manifest_name);
    try std.testing.expectEqual(@as(u64, 10), recovered.vs.last_sequence);
    try std.testing.expectEqual(@as(usize, 1), recovered.vs.fileCount(0));
}

test "manifest recovery: current and fallback allocation failures release all state" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const file = mf.FileMeta{
        .level = 0,
        .file_id = 2,
        .file_size = 4096,
        .smallest = "a",
        .largest = "z",
        .min_seq = 1,
        .max_seq = 10,
        .vlog_ids = &.{3},
    };
    const snapshot = mf.Edit{
        .format_version = mf.current_version,
        .last_sequence = 10,
        .adds = &.{file},
    };
    try writeManifestWith(allocator, io, tmp.dir, 1, &.{snapshot});

    const current_contents: []const []const u8 = &.{
        "MANIFEST-000001\n", // Read the target directly.
        "BOGUS\n", // Find the target after malformed CURRENT.
        "MANIFEST-000002\n", // Find the target after a missing named file.
    };
    for (current_contents) |contents| {
        {
            const current = try tmp.dir.createFile(std.testing.io, mw.current_name, .{});
            defer current.close(std.testing.io);
            try disk.pwriteAll(current, io, contents, 0);
        }
        try std.testing.checkAllAllocationFailures(
            allocator,
            checkManifestRecoveryAllocations,
            .{tmp.dir},
        );
    }
}

test "manifest recovery: complete fragmented edits advance the committed boundary" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var writer = try mw.Writer.create(allocator, io, tmp.dir, 1);
    defer writer.close();

    // The metadata exceeds two frame payloads, so the edit also needs a middle frame.
    const smallest: [mf.max_payload_len]u8 = @splat('a');
    const largest: [mf.max_payload_len]u8 = @splat('z');
    const file = mf.FileMeta{
        .level = 0,
        .file_id = 2,
        .file_size = 4096,
        .smallest = &smallest,
        .largest = &largest,
        .min_seq = 1,
        .max_seq = 10,
        .vlog_ids = &.{},
    };
    try writer.appendEdit(&.{
        .format_version = mf.current_version,
        .last_sequence = 10,
        .adds = &.{file},
    });
    try writer.appendEdit(&.{ .last_sequence = 11 });
    try mw.publishCurrent(io, tmp.dir, "MANIFEST-000001");

    var recovered = try recover(allocator, io, tmp.dir);
    defer recovered.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 11), recovered.vs.last_sequence);
    try std.testing.expectEqual(@as(usize, 1), recovered.vs.fileCount(0));
    try std.testing.expectEqual(writer.offset, recovered.tail.offset);
    try std.testing.expectEqual(writer.prev_crc, recovered.tail.prev_crc);
}

test "manifest recovery: every truncated trailing frame preserves committed state" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var writer = try mw.Writer.create(allocator, io, tmp.dir, 1);
    defer writer.close();
    try writer.appendEdit(&.{ .format_version = mf.current_version, .last_sequence = 7 });
    const committed = mw.Tail{ .offset = writer.offset, .prev_crc = writer.prev_crc };
    try writer.appendEdit(&.{ .last_sequence = 8 });

    const bytes = try tmp.dir.readFileAlloc(
        std.testing.io,
        "MANIFEST-000001",
        allocator,
        .limited(mf.max_payload_len),
    );
    defer allocator.free(bytes);
    for (@as(usize, @intCast(committed.offset))..bytes.len) |end| {
        var vs = VersionSet.init(allocator);
        defer vs.deinit();
        const tail = try replayBytes(allocator, bytes[0..end], &vs);
        try std.testing.expectEqualDeep(committed, tail);
        try std.testing.expectEqual(@as(u64, 7), vs.last_sequence);
    }

    // A complete trailing frame with a torn payload also keeps the same prefix.
    bytes[bytes.len - 1] ^= 1;
    var vs = VersionSet.init(allocator);
    defer vs.deinit();
    const tail = try replayBytes(allocator, bytes, &vs);
    try std.testing.expectEqualDeep(committed, tail);
    try std.testing.expectEqual(@as(u64, 7), vs.last_sequence);
}

test "manifest recovery: checksummed fragments in an invalid order refuse to open" {
    const allocator = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    const cases: []const []const mf.FrameType = &.{
        &.{.middle},
        &.{.last},
        &.{ .first, .full },
        &.{ .first, .first },
    };
    for (cases) |kinds| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        {
            var writer = try mw.Writer.create(allocator, io, tmp.dir, 1);
            defer writer.close();
            try writer.appendEdit(&.{ .format_version = mf.current_version, .last_sequence = 7 });
            var offset = writer.offset;
            const payload = "fragment";
            for (kinds) |kind| {
                var header: [mf.frame_header_len]u8 = undefined;
                mf.encodeHeader(&header, kind, payload.len, crc.crc32(payload));
                try disk.pwriteAll(writer.file, io, &header, offset);
                offset += header.len;
                try disk.pwriteAll(writer.file, io, payload, offset);
                offset += payload.len;
            }
        }
        try mw.publishCurrent(io, tmp.dir, "MANIFEST-000001");
        try std.testing.expectError(error.ManifestCorrupted, recover(allocator, io, tmp.dir));
    }
}

test "manifest recovery: incomplete fragmented edits are replaced at the committed boundary" {
    const alloc = std.testing.allocator;
    const io = Io{ .backend = std.testing.io };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var writer = try mw.Writer.create(alloc, io, tmp.dir, 1);
    try writer.appendEdit(&.{ .format_version = mf.current_version, .last_sequence = 7 });
    const committed = mw.Tail{ .offset = writer.offset, .prev_crc = writer.prev_crc };
    writer.close();
    try mw.publishCurrent(io, tmp.dir, "MANIFEST-000001");

    const file = try tmp.dir.openFile(std.testing.io, "MANIFEST-000001", .{ .mode = .read_write });
    var chunk: [2048]u8 = @splat(0x43);
    var header: [mf.frame_header_len]u8 = undefined;
    mf.encodeHeader(&header, .first, chunk.len, crc.crc32(&chunk));
    try disk.pwriteAll(file, io, &header, committed.offset);
    try disk.pwriteAll(file, io, &chunk, committed.offset + header.len);
    mf.encodeHeader(&header, .middle, chunk.len, crc.crc32(&chunk));
    try disk.pwriteAll(file, io, &header, committed.offset + header.len + chunk.len);
    try disk.pwriteAll(file, io, &chunk, committed.offset + 2 * header.len + chunk.len);
    file.close(std.testing.io);

    {
        var recovered = try recover(alloc, io, tmp.dir);
        defer recovered.deinit(alloc);
        try std.testing.expectEqual(committed.offset, recovered.tail.offset);
        try std.testing.expectEqual(committed.prev_crc, recovered.tail.prev_crc);
        var append = try mw.Writer.openAppend(
            alloc,
            io,
            tmp.dir,
            recovered.manifest_name,
            recovered.tail,
        );
        defer append.close();
        try append.appendEdit(&.{ .last_sequence = 8 });
        try std.testing.expectEqual(append.offset, try append.file.length(std.testing.io));
    }
    var recovered = try recover(alloc, io, tmp.dir);
    defer recovered.deinit(alloc);
    try std.testing.expectEqual(@as(u64, 8), recovered.vs.last_sequence);
}
