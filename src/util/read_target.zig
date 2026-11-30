//! Selects owned result allocation or a caller-owned, non-overlapping buffer.

const std = @import("std");

pub const Target = union(enum) {
    allocator: std.mem.Allocator,
    buffer: []u8,

    pub fn acquire(self: Target, length: usize) error{ OutOfMemory, BufferTooSmall }![]u8 {
        return switch (self) {
            .allocator => |allocator| try allocator.alloc(u8, length),
            .buffer => |buffer| if (length <= buffer.len)
                buffer[0..length]
            else
                error.BufferTooSmall,
        };
    }

    pub fn release(self: Target, bytes: []const u8) void {
        switch (self) {
            .allocator => |allocator| allocator.free(bytes),
            .buffer => {},
        }
    }

    pub fn copy(self: Target, bytes: []const u8) error{ OutOfMemory, BufferTooSmall }![]const u8 {
        const result = try self.acquire(bytes.len);
        @memcpy(result, bytes);
        return result;
    }
};

test "read target: empty results and insufficient buffers" {
    var buffer: [4]u8 = @splat(0xaa);
    const target = Target{ .buffer = &buffer };
    try std.testing.expectEqual(@as(usize, 0), (try target.copy("")).len);
    try std.testing.expectEqualStrings("test", try target.copy("test"));
    try std.testing.expectError(error.BufferTooSmall, target.copy("longer"));
    try std.testing.expectEqualStrings("test", &buffer);
}
