// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Vectors of eight, four and two words, and two steps of the noise. fast/simd.rs has the same functions on vectors.
use crate::byte_io::{put, take_word, word_bytes};

#[derive(Clone, Copy)]
pub struct V { l0: u64, l1: u64, l2: u64, l3: u64, l4: u64, l5: u64, l6: u64, l7: u64 }

/// Lane l is x[l].
#[inline(always)]
pub fn load(x: [u64; 8]) -> V {
    V { l0: x[0], l1: x[1], l2: x[2], l3: x[3], l4: x[4], l5: x[5], l6: x[6], l7: x[7] }
}

#[inline(always)]
pub fn store(a: V) -> [u64; 8] {
    [a.l0, a.l1, a.l2, a.l3, a.l4, a.l5, a.l6, a.l7]
}

/// Lane l is bytes 8 l to 8 l + 7, the lowest first.
#[inline(always)]
pub fn load_bytes(x: [u8; 64]) -> V {
    V {
        l0: take_word(&x, 0), l1: take_word(&x, 8), l2: take_word(&x, 16), l3: take_word(&x, 24),
        l4: take_word(&x, 32), l5: take_word(&x, 40), l6: take_word(&x, 48), l7: take_word(&x, 56),
    }
}

#[inline(always)]
pub fn store_bytes(a: V) -> [u8; 64] {
    let (x, mut out) = (store(a), [0; 64]);
    for l in 0..8 {
        put(&mut out, 8 * l, &word_bytes(x[l]));
    }
    out
}

#[inline(always)]
pub fn splat(x: u64) -> V {
    V { l0: x, l1: x, l2: x, l3: x, l4: x, l5: x, l6: x, l7: x }
}

#[inline(always)]
pub fn add(a: V, b: V) -> V {
    V {
        l0: a.l0.wrapping_add(b.l0), l1: a.l1.wrapping_add(b.l1), l2: a.l2.wrapping_add(b.l2), l3: a.l3.wrapping_add(b.l3),
        l4: a.l4.wrapping_add(b.l4), l5: a.l5.wrapping_add(b.l5), l6: a.l6.wrapping_add(b.l6), l7: a.l7.wrapping_add(b.l7),
    }
}

#[inline(always)]
pub fn xor(a: V, b: V) -> V {
    V { l0: a.l0 ^ b.l0, l1: a.l1 ^ b.l1, l2: a.l2 ^ b.l2, l3: a.l3 ^ b.l3, l4: a.l4 ^ b.l4, l5: a.l5 ^ b.l5, l6: a.l6 ^ b.l6, l7: a.l7 ^ b.l7 }
}

/// To the right.
#[inline(always)]
pub fn rotate<const R: i32>(a: V) -> V {
    let r = R as u32;
    V {
        l0: a.l0.rotate_right(r), l1: a.l1.rotate_right(r), l2: a.l2.rotate_right(r), l3: a.l3.rotate_right(r),
        l4: a.l4.rotate_right(r), l5: a.l5.rotate_right(r), l6: a.l6.rotate_right(r), l7: a.l7.rotate_right(r),
    }
}

#[inline(always)]
fn pick(a: V, k: u64, b: V) -> u64 {
    store(if k / 8 % 2 == 0 { a } else { b })[(k % 8) as usize]
}

/// Lane l is lane which[l] mod 16 of the lanes of a followed by those of b.
#[inline(always)]
pub fn permute2(a: V, which: V, b: V) -> V {
    V {
        l0: pick(a, which.l0, b), l1: pick(a, which.l1, b), l2: pick(a, which.l2, b), l3: pick(a, which.l3, b),
        l4: pick(a, which.l4, b), l5: pick(a, which.l5, b), l6: pick(a, which.l6, b), l7: pick(a, which.l7, b),
    }
}

/// Two words.
#[derive(Clone, Copy)]
pub struct P { a: u64, b: u64 }

#[inline(always)]
pub fn pair(a: u64, b: u64) -> P { P { a, b } }

#[inline(always)]
pub fn both(x: P) -> [u64; 2] { [x.a, x.b] }

#[inline(always)]
pub fn add2(x: P, y: P) -> P { P { a: x.a.wrapping_add(y.a), b: x.b.wrapping_add(y.b) } }

#[inline(always)]
pub fn xor2(x: P, y: P) -> P { P { a: x.a ^ y.a, b: x.b ^ y.b } }

#[inline(always)]
pub fn rotate2<const R: i32>(x: P) -> P { P { a: x.a.rotate_right(R as u32), b: x.b.rotate_right(R as u32) } }

#[inline(always)]
pub fn pair_of(x: u128) -> P { P { a: x as u64, b: (x >> 64u32) as u64 } }

#[inline(always)]
fn half(x: u64, i: usize) -> u64 { if i % 2 == 0 { x % 0x1_0000_0000 } else { x / 0x1_0000_0000 } }

/// Half I of each word of x, times half word J of y.
#[inline(always)]
pub fn cross<const I: usize, const J: usize>(x: P, y: P) -> P {
    let k = half(if J < 2 { y.a } else { y.b }, J);
    P { a: half(x.a, I) * k, b: half(x.b, I) * k }
}

#[inline(always)]
pub fn upper2(x: P) -> P { P { a: x.a / 0x1_0000_0000, b: x.b / 0x1_0000_0000 } }

/// x - 2^32 y
#[inline(always)]
pub fn lower2(x: P, y: P) -> P { P { a: x.a.wrapping_sub(y.a << 32u32), b: x.b.wrapping_sub(y.b << 32u32) } }

/// Four words.
#[derive(Clone, Copy)]
#[repr(align(32))]
pub struct Q { a: u64, b: u64, c: u64, d: u64 }

#[inline(always)]
pub fn four(a: u64, b: u64, c: u64, d: u64) -> Q { Q { a, b, c, d } }

#[inline(always)]
pub fn all_four(x: Q) -> (u64, u64, u64, u64) { (x.a, x.b, x.c, x.d) }

#[inline(always)]
pub fn add4(x: Q, y: Q) -> Q { Q { a: x.a.wrapping_add(y.a), b: x.b.wrapping_add(y.b), c: x.c.wrapping_add(y.c), d: x.d.wrapping_add(y.d) } }

/// HashCore.Md.noiseSlot.
#[inline(always)]
pub fn slot(word: u32) -> u32 {
    let x = if word < 0x8000_0000 { word } else { 0xffff_ffff - word };
    let k = if x < 0x4000_0000 { x } else { 0x7fff_ffffu32.wrapping_sub(x) };
    let zeros = k.leading_zeros();
    (x / 0x4000_0000 * 32 + 32).wrapping_sub(zeros).wrapping_mul(1024).wrapping_add(k.wrapping_shl(zeros) / 0x20_0000 % 1024)
}

pub type Table = [u16; 65536];
pub struct Weights([u128; 128]);

pub fn lay(w: &[u128; 128]) -> Weights { Weights(*w) }

#[inline(always)]
fn more(sum: u64, x: u64, w: u128, shift: u32) -> u64 { sum.wrapping_add(x * ((w >> shift) as u32 as u64)) }

/// For each digit of 32 bits, the lowest first, the sum of 15 bits of table[slots[i]] times that digit of weight i.
#[inline(never)]
pub fn weigh(table: &Table, slots: &[u32; 128], w: &Weights) -> [u64; 4] {
    let (mut a, mut b, mut c, mut d) = (0, 0, 0, 0);
    for i in 0..128 {
        let (x, y) = ((table[slots[i] as u16 as usize] % 32768) as u64, w.0[i]);
        (a, b, c, d) = (more(a, x, y, 0), more(b, x, y, 32), more(c, x, y, 64), more(d, x, y, 96));
    }
    [a, b, c, d]
}
