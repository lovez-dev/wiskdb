//! Bounds-checked binary lexicographic ordering without scalar prefix scans.

const std = @import("std");

pub inline fn compare(lhs: []const u8, rhs: []const u8) std.math.Order {
    const common = @min(lhs.len, rhs.len);
    if (lhs.ptr == rhs.ptr) {
        return std.math.order(lhs.len, rhs.len);
    }
    var offset: usize = 0;
    while (common - offset >= 8) : (offset += 8) {
        const left = std.mem.readInt(u64, lhs[offset..][0..8], .little);
        const right = std.mem.readInt(u64, rhs[offset..][0..8], .little);
        if (left != right) {
            return std.math.order(@byteSwap(left), @byteSwap(right));
        }
    }
    while (offset < common) : (offset += 1) {
        if (lhs[offset] != rhs[offset]) {
            return std.math.order(lhs[offset], rhs[offset]);
        }
    }
    return std.math.order(lhs.len, rhs.len);
}

test "byte order: unaligned and binary prefixes match the reference comparator" {
    var random = std.Random.DefaultPrng.init(0x7425ae390bc8);
    var left: [513]u8 = undefined;
    var right: [513]u8 = undefined;

    for (0..12000) |trial| {
        random.random().bytes(&left);
        @memcpy(&right, &left);
        const length = random.random().uintLessThan(usize, 512);
        const changed = if (length == 0) 0 else random.random().uintLessThan(usize, length);
        if (trial % 3 == 0 and length != 0) {
            right[changed] ^= 0xff;
        }
        const left_length = if (trial % 3 == 1) changed else length;
        const a = left[1 .. left_length + 1];
        const b = right[1 .. length + 1];
        try std.testing.expectEqual(std.mem.order(u8, a, b), compare(a, b));
        try std.testing.expectEqual(std.mem.order(u8, b, a), compare(b, a));
    }

    try std.testing.expectEqual(std.math.Order.lt, compare("a\x00", "a\xff"));
    try std.testing.expectEqual(std.math.Order.lt, compare("prefix", "prefix\x00"));
    try std.testing.expectEqual(std.math.Order.eq, compare("", ""));

    comptime {
        std.debug.assert(compare("prefix", "prefix\x00") == .lt);
    }
}

test "byte order: megabyte equal prefixes and final differing bytes" {
    const a = std.testing.allocator;
    const left = try a.alloc(u8, 1024 * 1024 + 1);
    defer a.free(left);
    const right = try a.alloc(u8, left.len);
    defer a.free(right);
    @memset(left, 0xff);
    @memset(right, 0xff);
    try std.testing.expectEqual(std.math.Order.eq, compare(left[1..], right[1..]));
    right[right.len - 1] = 0;
    try std.testing.expectEqual(std.math.Order.gt, compare(left[1..], right[1..]));
    try std.testing.expectEqual(std.math.Order.lt, compare(right[1..], left[1..]));
    try std.testing.expectEqual(std.math.Order.lt, compare(left[0 .. left.len - 1], left));
}
