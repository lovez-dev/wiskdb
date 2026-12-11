//! Owned immutable metadata for point-read file selection. Publish under the
//! database write mutex; readers retain it there and search after unlocking.

const std = @import("std");

const VersionSet = @import("version_set.zig").VersionSet;
const refcount = @import("../util/refcount.zig");
const byte_order = @import("../util/byte_order.zig");

pub const ReadVersion = struct {
    vs: VersionSet,
    /// Slices borrow the owned clone; null distinguishes no files from an empty key.
    user_bounds: ?struct { smallest: []const u8, largest: []const u8 } = null,
    pub const Holder = refcount.RefCounted(ReadVersion, destroy);

    fn destroy(self: *ReadVersion) void {
        const holder: *Holder = @fieldParentPtr("data", self);
        const allocator = self.vs.allocator;
        self.vs.deinit();
        allocator.destroy(holder);
    }

    pub fn create(vs: *const VersionSet) !*Holder {
        var copy = try vs.cloneState();
        errdefer copy.deinit();
        var version = ReadVersion{ .vs = copy };
        for (copy.by_level.values()) |files| {
            for (files.items) |file| {
                if (version.user_bounds) |*bounds| {
                    if (byte_order.compare(file.smallest, bounds.smallest) == .lt) {
                        bounds.smallest = file.smallest;
                    }
                    if (byte_order.compare(file.largest, bounds.largest) == .gt) {
                        bounds.largest = file.largest;
                    }
                } else {
                    version.user_bounds = .{ .smallest = file.smallest, .largest = file.largest };
                }
            }
        }
        return Holder.create(vs.allocator, version);
    }

    /// Conservative across every level and sequence: only keys outside the
    /// immutable version's global user-key range can be rejected here.
    pub fn mayContain(self: *const ReadVersion, key: []const u8) bool {
        const bounds = self.user_bounds orelse return false;
        return byte_order.compare(key, bounds.smallest) != .lt and
            byte_order.compare(key, bounds.largest) != .gt;
    }
};

fn cloneWithFailures(allocator: std.mem.Allocator, original: *const VersionSet) !void {
    var source = original.*;
    source.allocator = allocator;
    const holder = try ReadVersion.create(&source);
    defer holder.release();
    holder.acquire();
    holder.release();
    try std.testing.expectEqual(@as(u64, 9), holder.data.vs.findRange(2, "key").?.file_id);
    try std.testing.expect(holder.data.mayContain("key"));
    try std.testing.expect(!holder.data.mayContain(""));
    try std.testing.expect(!holder.data.mayContain("key\x00"));
}

test "read version: owned metadata survives source destruction and failed clone allocations" {
    const alloc = std.testing.allocator;
    var source = VersionSet.init(alloc);
    defer source.deinit();

    const adds = [_]@import("format.zig").FileMeta{.{
        .level = 2,
        .file_id = 9,
        .file_size = 100,
        .smallest = "key",
        .largest = "key",
        .min_seq = 1,
        .max_seq = 1,
        .vlog_ids = "",
    }};
    try source.apply(&.{ .adds = &adds });

    try std.testing.checkAllAllocationFailures(alloc, cloneWithFailures, .{&source});
    const holder = try ReadVersion.create(&source);
    defer holder.release();

    try source.apply(&.{ .deletes = &.{.{ .level = 2, .file_id = 9 }} });
    try std.testing.expectEqualStrings("key", holder.data.vs.findRange(2, "key").?.smallest);
}

fn cloneBoundsWithFailures(allocator: std.mem.Allocator, original: *const VersionSet) !void {
    var source = original.*;
    source.allocator = allocator;
    const holder = try ReadVersion.create(&source);
    defer holder.release();

    for (original.by_level.values()) |files| {
        for (files.items) |file| {
            try std.testing.expect(holder.data.mayContain(file.smallest));
            try std.testing.expect(holder.data.mayContain(file.largest));
        }
    }
    try std.testing.expectEqualStrings("\x00\x80", holder.data.user_bounds.?.smallest);
    try std.testing.expectEqualStrings("\xff\x00", holder.data.user_bounds.?.largest);
    try std.testing.expect(holder.data.mayContain("gap"));
    try std.testing.expect(!holder.data.mayContain("\x00\x7f"));
    try std.testing.expect(!holder.data.mayContain("\xff\x00\x00"));
}

test "read version: global binary bounds span every level and survive clone failures and source free" {
    const alloc = std.testing.allocator;
    var source = VersionSet.init(alloc);
    var source_live = true;
    defer if (source_live) source.deinit();
    const mf = @import("format.zig");
    const ranges = .{
        .{ @as(u32, 2), "middle", "range" },
        .{ @as(u32, 0), "\x00\x80", "\x00\xff" },
        .{ @as(u32, 7), "\xfe", "\xff\x00" },
    };
    inline for (ranges, 0..) |range, i| {
        const adds = [_]mf.FileMeta{.{
            .level = range[0],
            .file_id = i + 1,
            .file_size = 100,
            .smallest = range[1],
            .largest = range[2],
            .min_seq = 100 + i,
            .max_seq = 100 + i,
            .vlog_ids = "",
        }};
        try source.apply(&.{ .adds = &adds });
    }

    try std.testing.checkAllAllocationFailures(alloc, cloneBoundsWithFailures, .{&source});
    const holder = try ReadVersion.create(&source);
    defer holder.release();
    source.deinit();
    source_live = false;

    try std.testing.expect(holder.data.mayContain("\x00\x80"));
    try std.testing.expect(holder.data.mayContain("middle"));
    try std.testing.expect(holder.data.mayContain("\xff\x00"));
    try std.testing.expect(holder.data.mayContain("gap"));
    try std.testing.expect(!holder.data.mayContain(""));
    try std.testing.expect(!holder.data.mayContain("\xff\x01"));
}

test "read version: an empty user key is distinct from no files" {
    const alloc = std.testing.allocator;
    var source = VersionSet.init(alloc);
    defer source.deinit();
    const empty = try ReadVersion.create(&source);
    defer empty.release();
    try std.testing.expect(!empty.data.mayContain(""));
    try std.testing.expect(!empty.data.mayContain("key"));

    const adds = [_]@import("format.zig").FileMeta{.{
        .level = 0,
        .file_id = 1,
        .file_size = 100,
        .smallest = "",
        .largest = "",
        .min_seq = 1,
        .max_seq = 1,
        .vlog_ids = "",
    }};
    try source.apply(&.{ .adds = &adds });
    const singleton = try ReadVersion.create(&source);
    defer singleton.release();
    try source.apply(&.{ .deletes = &.{.{ .level = 0, .file_id = 1 }} });
    const deleted = try ReadVersion.create(&source);
    defer deleted.release();

    try std.testing.expect(singleton.data.mayContain(""));
    try std.testing.expect(!singleton.data.mayContain("\x00"));
    try std.testing.expect(!deleted.data.mayContain(""));
}
