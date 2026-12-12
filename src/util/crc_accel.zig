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

    a = multiply(a, narrow, 0x10) ^ Vector{ a[1], 0 };
    const mask: Vector = .{ 0xffffffff, 0xffffffff };
    const shifted: Vector = @bitCast(@as(u128, @bitCast(a)) >> 32);
    a = multiply(a & mask, .{ 0x0163cd6124, 0 }, 0x00) ^ shifted;

    const polynomial: Vector = .{ 0x01db710641, 0x01f7011641 };
    const reduced = multiply(multiply(a & mask, polynomial, 0x10) & mask, polynomial, 0x00) ^ a;

    return @truncate(reduced[0] >> 32);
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
