// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Moves words between eight messages, each in its own lane, and their bytes.
use crate::blake_core::Eight;
use crate::byte_io::{put, take_word};
use crate::simd::{P, V, both, load, pair, permute2, store_bytes};

/// a0 b0 a1 b1 a2 b2 a3 b3.
#[inline(always)]
fn low(a: V, b: V) -> V {
    permute2(a, load([0, 8, 1, 9, 2, 10, 3, 11]), b)
}

/// a4 b4 a5 b5 a6 b6 a7 b7.
#[inline(always)]
fn high(a: V, b: V) -> V {
    permute2(a, load([4, 12, 5, 13, 6, 14, 7, 15]), b)
}

#[inline(always)]
fn riffle(x: Eight<V>) -> Eight<V> {
    Eight {
        w0: low(x.w0, x.w4), w1: high(x.w0, x.w4), w2: low(x.w1, x.w5), w3: high(x.w1, x.w5),
        w4: low(x.w2, x.w6), w5: high(x.w2, x.w6), w6: low(x.w3, x.w7), w7: high(x.w3, x.w7),
    }
}

#[inline(always)]
pub fn transpose(x: Eight<V>) -> Eight<V> {
    riffle(riffle(riffle(x)))
}

/// The first 32 bytes of each lane's chaining value.
#[inline(always)]
pub fn digests(h: &Eight<V>) -> [u8; 256] {
    let (a, b, c, d) = (low(h.w0, h.w2), low(h.w1, h.w3), high(h.w0, h.w2), high(h.w1, h.w3));
    let mut out = [0; 256];
    put(&mut out, 0, &store_bytes(low(a, b)));
    put(&mut out, 64, &store_bytes(high(a, b)));
    put(&mut out, 128, &store_bytes(low(c, d)));
    put(&mut out, 192, &store_bytes(high(c, d)));
    out
}

/// Lane l of eight pairs.
#[inline(always)]
pub fn side(h: &Eight<P>, l: usize) -> Eight<u64> {
    Eight { w0: both(h.w0)[l], w1: both(h.w1)[l], w2: both(h.w2)[l], w3: both(h.w3)[l], w4: both(h.w4)[l], w5: both(h.w5)[l], w6: both(h.w6)[l], w7: both(h.w7)[l] }
}

#[inline(always)]
pub fn paired(a: &[u8; 64], b: &[u8; 64]) -> Eight<P> {
    Eight {
        w0: pair(take_word(a, 0), take_word(b, 0)), w1: pair(take_word(a, 8), take_word(b, 8)), w2: pair(take_word(a, 16), take_word(b, 16)),
        w3: pair(take_word(a, 24), take_word(b, 24)), w4: pair(take_word(a, 32), take_word(b, 32)), w5: pair(take_word(a, 40), take_word(b, 40)),
        w6: pair(take_word(a, 48), take_word(b, 48)), w7: pair(take_word(a, 56), take_word(b, 56)),
    }
}

#[inline(always)]
pub fn two_digests(h: &Eight<P>) -> [u8; 64] {
    let (a, b) = (side(h, 0), side(h, 1));
    store_bytes(load([a.w0, a.w1, a.w2, a.w3, b.w0, b.w1, b.w2, b.w3]))
}
