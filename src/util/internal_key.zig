//! InternalKey layout: `user_key || BE(~seq): 8 || kind: 1`. Inverted sequences
//! sort newest first. Compare user keys separately so a shorter key's suffix
//! cannot affect user-key ordering.

const std = @import("std");

const coding = @import("coding.zig");
const byte_order = @import("byte_order.zig");

pub const suffix_len = 9;

pub const Kind = enum(u8) { put = 0, delete = 1 };

pub const View = struct {
    user: []const u8,
    seq: u64,
    kind: Kind,
};

/// Orders stored bytes against an encoded key or borrowed search components.
pub inline fn compareTarget(stored: []const u8, target: anytype) std.math.Order {
    if (comptime @TypeOf(target) == View) {
        return compareParts(stored, target.user, target.seq, target.kind);
    }
    return compare(stored, target);
}

pub const EncodeError = error{NoRoom};
pub const DecodeError = error{InvalidInternalKey};

pub inline fn encode(
    user: []const u8,
    seq: u64,
    kind: Kind,
    out: []u8,
) EncodeError!usize {
    const total = user.len + suffix_len;
    if (out.len < total) {
        return error.NoRoom;
    }
    @memcpy(out[0..user.len], user);
    coding.putBE64(out[user.len..][0..8], ~seq);
    out[user.len + 8] = @intFromEnum(kind);
    return total;
}

pub fn decode(key: []const u8) DecodeError!View {
    if (key.len < suffix_len) {
        return error.InvalidInternalKey;
    }
    const user = key[0 .. key.len - suffix_len];
    const suffix = key[user.len..];
    return .{
        .user = user,
        .seq = ~coding.getBE64(suffix[0..8]),
        .kind = switch (suffix[8]) {
            @intFromEnum(Kind.put) => .put,
            @intFromEnum(Kind.delete) => .delete,
            else => return error.InvalidInternalKey,
        },
    };
}

pub inline fn compare(a: []const u8, b: []const u8) std.math.Order {
    std.debug.assert(a.len >= suffix_len and b.len >= suffix_len);
    const a_user = a[0 .. a.len - suffix_len];
    const b_user = b[0 .. b.len - suffix_len];
    const user_order = byte_order.compare(a_user, b_user);
    if (user_order != .eq) {
        return user_order;
    }
    return byte_order.compare(a[a_user.len..], b[b_user.len..]);
}

/// Compare an encoded node key against a (user, seq, kind) target without
/// materializing the target's full bytes: a seek must not buffer a user key
/// (up to 64 KiB), and get() runs concurrently on many readers.
pub inline fn compareParts(
    a: []const u8,
    user: []const u8,
    seq: u64,
    kind: Kind,
) std.math.Order {
    std.debug.assert(a.len >= suffix_len);
    const a_user = a[0 .. a.len - suffix_len];
    const user_order = byte_order.compare(a_user, user);
    if (user_order != .eq) {
        return user_order;
    }
    var suffix: [suffix_len]u8 = undefined;
    coding.putBE64(suffix[0..8], ~seq);
    suffix[8] = @intFromEnum(kind);
    return byte_order.compare(a[a_user.len..], &suffix);
}

/// Shortens an index separator in place while preserving internal-key ordering.
/// next is the first key in the following block; null emits a final successor.
/// Storage and next must not overlap. An unchanged length retains original bytes.
pub fn shortenSeparator(storage: []u8, next: ?[]const u8) usize {
    std.debug.assert(storage.len >= suffix_len);
    const user = storage[0 .. storage.len - suffix_len];
    if (user.len == 0) {
        return storage.len;
    }

    var at: usize = 0;
    if (next) |limit| {
        std.debug.assert(limit.len >= suffix_len);
        const upper = limit[0 .. limit.len - suffix_len];
        const common = @min(user.len, upper.len);
        while (common - at >= 8 and std.mem.readInt(
            u64,
            user[at..][0..8],
            .little,
        ) == std.mem.readInt(u64, upper[at..][0..8], .little)) {
            at += 8;
        }
        while (at < common and user[at] == upper[at]) {
            at += 1;
        }
        if (at == common or at + 1 >= user.len or user[at] == 0xff) {
            return storage.len;
        }
        const incremented = user[at] + 1;
        if (incremented > upper[at] or (incremented == upper[at] and at + 1 == upper.len)) {
            return storage.len;
        }
    } else {
        while (at < user.len and user[at] == 0xff) {
            at += 1;
        }
        if (at + 1 >= user.len) {
            return storage.len;
        }
    }

    storage[at] += 1;
    // All-zero suffix encodes max sequence and put, the first key for this user.
    @memset(storage[at + 1 ..][0..suffix_len], 0);

    return at + 1 + suffix_len;
}

test "index separators: arbitrary binary bounds and version suffixes remain ordered" {
    var random = std.Random.DefaultPrng.init(0xaab44310);
    var first_user: [128]u8 = undefined;
    var next_user: [128]u8 = undefined;

    for (0..10000) |trial| {
        random.random().bytes(&first_user);
        @memcpy(&next_user, &first_user);
        const first_len = random.random().uintLessThan(usize, first_user.len + 1);
        const next_len = random.random().uintLessThan(usize, next_user.len + 1);
        if (trial % 2 == 0 and next_len > 0) {
            next_user[trial % next_len] ^= 0xff;
        }
        const a = first_user[0..first_len];
        const b = next_user[0..next_len];
        const ordered = byte_order.compare(a, b) != .gt;
        var first: [137]u8 = undefined;
        var next: [137]u8 = undefined;
        const first_size = try encode(if (ordered) a else b, 7, .put, &first);
        const next_size = try encode(if (ordered) b else a, 6, .delete, &next);
        var shortened = first;
        const size = shortenSeparator(shortened[0..first_size], next[0..next_size]);
        try std.testing.expect(size <= first_size);
        try std.testing.expect(compare(first[0..first_size], shortened[0..size]) != .gt);
        try std.testing.expect(compare(shortened[0..size], next[0..next_size]) == .lt);
        _ = try decode(shortened[0..size]);
        shortened = first;
        const successor = shortenSeparator(shortened[0..first_size], null);
        try std.testing.expect(compare(first[0..first_size], shortened[0..successor]) != .gt);
    }

    for ([_][]const u8{ "", "\xff", "\xff\xff", "a", "a\x00", "a\xff" }) |user| {
        var encoded: [32]u8 = undefined;
        var next: [32]u8 = undefined;
        const size = try encode(user, 10, .put, &encoded);
        const next_size = try encode(user, 9, .delete, &next);
        const shortened = shortenSeparator(encoded[0..size], next[0..next_size]);
        try std.testing.expectEqual(size, shortened);
    }
}

test "exact suffix bytes, round-trip, and rejection" {
    var buf: [64]u8 = undefined;

    // seq 0 -> ~seq all-ones; kind put -> 0. Layout proof, not just round-trip.
    const n = try encode("ab", 0, .put, &buf);
    try std.testing.expectEqual(@as(usize, 11), n);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 'a', 'b', 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 },
        buf[0..n],
    );

    const m = try encode("hello", 0x123456789ABCDEF0, .delete, &buf);
    const v = try decode(buf[0..m]);
    try std.testing.expectEqualStrings("hello", v.user);
    try std.testing.expectEqual(@as(u64, 0x123456789ABCDEF0), v.seq);
    try std.testing.expectEqual(Kind.delete, v.kind);

    try std.testing.expectError(error.NoRoom, encode("hello", 1, .put, buf[0..3]));
    try std.testing.expectError(error.InvalidInternalKey, decode(&.{ 1, 2, 3 }));
    buf[m - 1] = 2; // kind outside {put, delete}
    try std.testing.expectError(error.InvalidInternalKey, decode(buf[0..m]));
}

test "order: newest first, user boundary wins, kind breaks ties" {
    var a: [64]u8 = undefined;
    var b: [64]u8 = undefined;

    const n5 = try encode("k", 5, .put, &a);
    const n10 = try encode("k", 10, .put, &b);
    try std.testing.expectEqual(std.math.Order.gt, compare(a[0..n5], b[0..n10]));

    // "ab" carries the largest possible suffix, "abc" the smallest — a naive
    // whole-key memcmp would order them by suffix; the boundary rule must not.
    const ns = try encode("ab", 0, .put, &a);
    const nl = try encode("abc", std.math.maxInt(u64), .put, &b);
    try std.testing.expectEqual(std.math.Order.lt, compare(a[0..ns], b[0..nl]));

    const np = try encode("k", 7, .put, &a);
    const nd = try encode("k", 7, .delete, &b);
    try std.testing.expectEqual(std.math.Order.lt, compare(a[0..np], b[0..nd]));
}

test "compareParts matches compare for every ordering dimension" {
    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    const k1 = try encode("k", 10, .put, &b1);
    try std.testing.expectEqual(std.math.Order.eq, compareParts(b1[0..k1], "k", 10, .put));

    const k2 = try encode("kk", 1, .delete, &b2);
    try std.testing.expectEqual(std.math.Order.gt, compareParts(b2[0..k2], "k", 10, .delete));

    // same user, descending seq: seq 10 sorts before seq 5
    try std.testing.expectEqual(std.math.Order.lt, compareParts(b1[0..k1], "k", 5, .put));
    // same user and seq, kind breaks the tie: put < delete
    try std.testing.expectEqual(std.math.Order.lt, compareParts(b1[0..k1], "k", 10, .delete));
}
