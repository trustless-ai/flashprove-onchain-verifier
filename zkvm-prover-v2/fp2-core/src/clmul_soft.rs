// Copyright (c) 2019, Google Inc. (gcm_nohw.c)
// Copyright (c) 2016 Thomas Pornin (ghash_ctmul.c)
//! The carry-less product of two words, by integer products.
//! Adapted from the 32-bit form of gcm_nohw.c in BoringSSL (Android 14) and from ghash_ctmul.c in BearSSL 0.6.
//! Licences: ISC and MIT, see LICENSE. Modified by Anthropic, December 2026 (in Rust). Changes are under this file's licences.

/// The carry-less product of the low 32 bits, from integer products of every fourth bit, whose carries stay in the gaps.
#[inline(always)]
fn half(a: u64, b: u64) -> u64 {
    let (a0, a1, a2, a3) = (a & 0x11111111, a & 0x22222222, a & 0x44444444, a & 0x88888888);
    let (b0, b1, b2, b3) = (b & 0x11111111, b & 0x22222222, b & 0x44444444, b & 0x88888888);
    ((a0.wrapping_mul(b0) ^ a1.wrapping_mul(b3) ^ a2.wrapping_mul(b2) ^ a3.wrapping_mul(b1)) & 0x1111111111111111)
        ^ ((a0.wrapping_mul(b1) ^ a1.wrapping_mul(b0) ^ a2.wrapping_mul(b3) ^ a3.wrapping_mul(b2)) & 0x2222222222222222)
        ^ ((a0.wrapping_mul(b2) ^ a1.wrapping_mul(b1) ^ a2.wrapping_mul(b0) ^ a3.wrapping_mul(b3)) & 0x4444444444444444)
        ^ ((a0.wrapping_mul(b3) ^ a1.wrapping_mul(b2) ^ a2.wrapping_mul(b1) ^ a3.wrapping_mul(b0)) & 0x8888888888888888)
}

/// The low and the high word of the product, by Karatsuba's method.
#[inline(always)]
pub fn product(a: u64, b: u64) -> (u64, u64) {
    let (c, d) = (a >> 32u32, b >> 32u32);
    let (low, high) = (half(a, b), half(c, d));
    let middle = half(a ^ c, b ^ d) ^ low ^ high;
    (low ^ (middle << 32u32), high ^ (middle >> 32u32))
}
