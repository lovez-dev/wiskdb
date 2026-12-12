//! IEEE CRC-32 acceleration selected by the compilation target's CPU features.
//! The portable path remains in crc.zig; no runtime CPU requirements are added.
//!
//! Polynomial folding adapted from Chromium crc32_simd.c,
//! revision 2983181ccb26.
//! https://chromium.googlesource.com/chromium/src/+/2983181ccb26/third_party/zlib/crc32_simd.c
//!
//! Copyright 2017 The Chromium Authors. All rights reserved.
//!
//! Redistribution and use in source and binary forms, with or without
//! modification, are permitted provided that the following conditions are met:
//! * Redistributions of source code must retain the above copyright notice,
//!   this list of conditions and the following disclaimer.
//! * Redistributions in binary form must reproduce the above copyright notice,
//!   this list of conditions and the following disclaimer in the documentation
//!   and/or other materials provided with the distribution.
//! * Neither the name of Google Inc. nor the names of its contributors may be
//!   used to endorse or promote products derived from this software without
//!   specific prior written permission.
//!
//! THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
//! AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
//! IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
//! ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
//! LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
//! CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
//! SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
//! INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
//! CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
//! ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
//! POSSIBILITY OF SUCH DAMAGE.

const std = @import("std");
const builtin = @import("builtin");

pub const available = builtin.zig_backend != .stage2_c and switch (builtin.cpu.arch) {
    .x86_64 => std.Target.x86.featureSetHas(builtin.cpu.features, .pclmul),
    .aarch64 => std.Target.aarch64.featureSetHas(builtin.cpu.features, .crc),
    else => false,
};
const Vector = @Vector(2, u64);

inline fn multiply(a: Vector, b: Vector, comptime selector: u8) Vector {
    const immediate = std.fmt.comptimePrint("0x{x}", .{selector});
    if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx)) {
        return asm ("vpclmulqdq $" ++ immediate ++ ", %[right], %[left], %[out]"
            : [out] "=x" (-> Vector),
            : [left] "x" (a),
              [right] "x" (b),
        );
    }
    return asm ("pclmulqdq $" ++ immediate ++ ", %[right], %[out]"
        : [out] "=x" (-> Vector),
        : [left] "0" (a),
          [right] "x" (b),
    );
}

inline fn load(bytes: []const u8) Vector {
    // Keep the load in vector form: byte-array bitcasts can lower to scalar
    // byte assembly instead of one unaligned SIMD load.
    const vector: *align(1) const Vector = @ptrCast(bytes.ptr);
    return vector.*;
}

inline fn fold(a: Vector, b: Vector, constants: Vector) Vector {
    return multiply(a, constants, 0x00) ^ multiply(a, constants, 0x11) ^ b;
}

/// Raw reflected state in/out: the caller applies the initial/final complement.
/// Input must contain at least 64 bytes and be a multiple of 16; unaligned is OK.
/// Only call when available is true for the configured target.
pub fn update(state: u32, bytes: []const u8) u32 {
    std.debug.assert(available and bytes.len >= 64 and bytes.len % 16 == 0);
    if (comptime builtin.cpu.arch == .aarch64) {
        var result = state;
        var offset: usize = 0;
        while (offset < bytes.len) : (offset += 8) {
            const word = std.mem.readInt(u64, bytes[offset..][0..8], .little);
            // Keep W/X aliases explicit. Zig 0.14 ARM Debug miscompiles a
            // numeric "0" input tie here; bind the accumulator to x0 directly.
            result = asm ("crc32x w0, w0, x1"
                : [out] "={x0}" (-> u32),
                : [state] "{x0}" (result),
                  [word] "{x1}" (word),
            );
        }
        return result;
    }

    if (bytes.len >= 256) return updateEight(state, bytes);

    const wide: Vector = .{ 0x0154442bd4, 0x01c6e41596 };
    const narrow: Vector = .{ 0x01751997d0, 0x00ccaa009e };

    var a = load(bytes) ^ Vector{ state, 0 };
    var b = load(bytes[16..]);
    var c = load(bytes[32..]);
    var d = load(bytes[48..]);
    var offset: usize = 64;

    while (bytes.len - offset >= 64) : (offset += 64) {
        a = fold(a, load(bytes[offset..]), wide);
        b = fold(b, load(bytes[offset + 16 ..]), wide);
        c = fold(c, load(bytes[offset + 32 ..]), wide);
        d = fold(d, load(bytes[offset + 48 ..]), wide);
    }

    a = fold(a, b, narrow);
    a = fold(a, c, narrow);
    a = fold(a, d, narrow);

    while (offset < bytes.len) : (offset += 16) {
        a = fold(a, load(bytes[offset..]), narrow);
    }

    return reduce(a, false);
}

fn updateEight(state: u32, bytes: []const u8) u32 {
    @setEvalBranchQuota(100000);
    const wide: Vector = .{ 0x0154442bd4, 0x01c6e41596 };
    // For stride S bits, the reflected fold constants are reverse32(x^(S+32)
    // mod P) << 1 and reverse32(x^(S-32) mod P) << 1, with P = 0x104c11db7.
    // S = 1024 gives x^1056 and x^992 for eight independent 128-bit lanes.
    const eight: Vector = .{ 0x01e88ef372, 0x014a7fe880 };
    const narrow: Vector = .{ 0x01751997d0, 0x00ccaa009e };

    var a = load(bytes) ^ Vector{ state, 0 };
    var b = load(bytes[16..]);
    var c = load(bytes[32..]);
    var d = load(bytes[48..]);
    var e = load(bytes[64..]);
    var f = load(bytes[80..]);
    var g = load(bytes[96..]);
    var h = load(bytes[112..]);
    var offset: usize = 128;

    while (bytes.len - offset >= 128) : (offset += 128) {
        a = fold(a, load(bytes[offset..]), eight);
        b = fold(b, load(bytes[offset + 16 ..]), eight);
        c = fold(c, load(bytes[offset + 32 ..]), eight);
        d = fold(d, load(bytes[offset + 48 ..]), eight);
        e = fold(e, load(bytes[offset + 64 ..]), eight);
        f = fold(f, load(bytes[offset + 80 ..]), eight);
        g = fold(g, load(bytes[offset + 96 ..]), eight);
        h = fold(h, load(bytes[offset + 112 ..]), eight);
    }

    // Pair the first and second groups 64 bytes apart, then collapse the
    // remaining four adjacent lanes with the original 16-byte operator.
    a = fold(a, e, wide);
    b = fold(b, f, wide);
    c = fold(c, g, wide);
    d = fold(d, h, wide);

    a = fold(a, b, narrow);
    a = fold(a, c, narrow);
    a = fold(a, d, narrow);

    while (offset < bytes.len) : (offset += 16) {
        a = fold(a, load(bytes[offset..]), narrow);
    }

    return reduce(a, true);
}

// Keep the short-input reduction unchanged; only the eight-lane path uses
// explicit SIMD shifts to avoid scalar extraction and vector reconstruction.
inline fn reduce(input: Vector, comptime vector_shift: bool) u32 {
    const narrow: Vector = .{ 0x01751997d0, 0x00ccaa009e };
    var a = multiply(input, narrow, 0x10) ^ Vector{ input[1], 0 };
    const mask: Vector = .{ 0xffffffff, 0xffffffff };
    const shifted: Vector = if (vector_shift)
        shiftRight4(a)
    else
        @bitCast(@as(u128, @bitCast(a)) >> 32);
    a = multiply(a & mask, .{ 0x0163cd6124, 0 }, 0x00) ^ shifted;

    const polynomial: Vector = .{ 0x01db710641, 0x01f7011641 };
    const reduced = multiply(multiply(a & mask, polynomial, 0x10) & mask, polynomial, 0x00) ^ a;
    return @truncate(reduced[0] >> 32);
}

inline fn shiftRight4(a: Vector) Vector {
    if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx)) {
        return asm ("vpsrldq $4, %[source], %[out]"
            : [out] "=x" (-> Vector),
            : [source] "x" (a),
        );
    }
    return asm ("psrldq $4, %[out]"
        : [out] "=x" (-> Vector),
        : [source] "0" (a),
    );
}

test "accelerated IEEE CRC: unaligned raw states agree with bitwise polynomial" {
    if (comptime !available) {
        return;
    }
    var random = std.Random.DefaultPrng.init(0x11ee0982);
    var input: [2048 + 31]u8 = undefined;
    random.random().bytes(&input);

    for (0..32) |offset| {
        var size: usize = 64;
        while (size <= 2048) : (size += 16) {
            const seed = random.random().int(u32);
            const bytes = input[offset..][0..size];
            var reference = seed;
            for (bytes) |byte| {
                reference ^= byte;
                for (0..8) |_| {
                    reference = (reference >> 1) ^ (if (reference & 1 != 0)
                        @as(u32, 0xedb88320)
                    else
                        0);
                }
            }

            try std.testing.expectEqual(reference, update(seed, bytes));
        }
    }
}

test "accelerated IEEE CRC: eight-lane loop and remainder boundaries preserve raw states" {
    if (comptime !available) return;
    var prng = std.Random.DefaultPrng.init(0x98e16b37);
    const random = prng.random();
    var storage: [65536 + 31]u8 = undefined;
    random.bytes(&storage);

    for (0..32) |offset| {
        for ([_]usize{
            240,  256,  272,  368,  384,  496,   512,   528,
            1008, 1024, 1040, 4096, 4112, 65520, 65536,
        }) |len| {
            const bytes = storage[offset..][0..len];
            const seed = random.int(u32);
            var expected = seed;
            for (bytes) |byte| {
                expected ^= byte;
                for (0..8) |_| {
                    expected = (expected >> 1) ^
                        (if (expected & 1 != 0) @as(u32, 0xedb88320) else 0);
                }
            }
            try std.testing.expectEqual(expected, update(seed, bytes));
            const prefix = update(seed, bytes[0..128]);
            try std.testing.expectEqual(expected, update(prefix, bytes[128..]));
        }
    }
}

test "accelerated IEEE CRC: 128-byte fold constants match polynomial zero advance" {
    // Exhausting the 128 basis vectors proves this linear fold operator for
    // every lane, independently of hardware instructions or initial CRC state.
    const reference = struct {
        fn raw(bytes: []const u8) u32 {
            var state: u32 = 0;
            for (bytes) |byte| {
                state ^= byte;
                for (0..8) |_| {
                    state = (state >> 1) ^
                        (if (state & 1 != 0) @as(u32, 0xedb88320) else 0);
                }
            }
            return state;
        }

        fn multiply(a: u64, b: u64) u128 {
            var product: u128 = 0;
            for (0..64) |bit| {
                if ((b >> @intCast(bit)) & 1 != 0) {
                    product ^= @as(u128, a) << @intCast(bit);
                }
            }
            return product;
        }
    };
    const constants: Vector = .{ 0x01e88ef372, 0x014a7fe880 };
    for (0..128) |bit| {
        const lane = @as(u128, 1) << @intCast(bit);
        const folded = reference.multiply(@truncate(lane), constants[0]) ^
            reference.multiply(@truncate(lane >> 64), constants[1]);
        var advanced: [144]u8 = @splat(0);
        var folded_bytes: [16]u8 = undefined;
        std.mem.writeInt(u128, advanced[0..16], lane, .little);
        std.mem.writeInt(u128, &folded_bytes, folded, .little);
        try std.testing.expectEqual(reference.raw(&advanced), reference.raw(&folded_bytes));
    }
}
