// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The Gumbel noise of one row for a run of 128 tokens, and its sum under weights.
//! A run takes eight hashes side by side, so place 16 j + 2 l + h of its arrays stands for token 16 l + 2 j + h of the run.
//! The compiler turns the loops into vector code.
use crate::byte_io::{put, take};
use crate::field::{F, high, join, low};
use crate::hash::Digest;
use crate::hash_coins::wide;
use crate::simd::{Table, V, Weights, add, lay, load, slot, splat, store_bytes, weigh};

/// An entry for each place. No vector of it straddles two lines of the cache.
#[repr(align(64))]
pub struct Places<T>([T; 128]);

/// Four random bytes for each place.
#[repr(align(64))]
struct Words([u8; 512]);

#[inline(always)]
fn run_of<T: Copy>(zero: T, f: impl Fn(usize) -> T) -> Places<T> {
    let mut out = Places([zero; 128]);
    for i in 0..128 {
        out.0[i] = f(i);
    }
    out
}

/// The token of the run that a place stands for, and also the place of a token.
#[inline(always)]
fn token(place: usize) -> usize {
    16 * (place / 2 % 8) + 2 * (place / 16 % 8) + place % 2
}

/// The random words of row t.
#[inline(always)]
fn words(seed: &Digest, t: usize, run: usize) -> Words {
    assert!(t as u64 <= 0xffff_ffff && run < 0x2000_0000);
    let blocks = load([0, 0x1_0000_0000, 0x2_0000_0000, 0x3_0000_0000, 0x4_0000_0000, 0x5_0000_0000, 0x6_0000_0000, 0x7_0000_0000]);
    let h = wide(seed, add(splat(t as u64 + 0x8_0000_0000 * run as u64), blocks), 64);
    joined(&[h.w0, h.w1, h.w2, h.w3, h.w4, h.w5, h.w6, h.w7])
}

#[inline(always)]
fn joined(h: &[V; 8]) -> Words {
    let mut out = Words([0; 512]);
    for j in 0..8 {
        put(&mut out.0, 64 * j, &store_bytes(h[j]));
    }
    out
}

#[inline(always)]
fn word(x: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(take(x, at))
}

#[inline(never)]
fn slots(words: &Words) -> Places<u32> {
    run_of(0, move |i| slot(word(&words.0, 4 * i)))
}

/// The noise of one token.
pub fn noise_at(table: &Table, seed: &Digest, t: usize, v: usize) -> u64 {
    table[slot(word(&words(seed, t, v / 128).0, 4 * token(v))) as usize] as u64
}

#[inline(always)]
fn weight(w: &[F], v: usize) -> u128 {
    if v < w.len() { w[v].0 } else { 0 }
}

pub fn weights(w: &[F], run: usize) -> Weights {
    lay(&run_of(0, move |i| weight(w, 128 * run + token(i))).0)
}

#[inline(always)]
pub fn weighed(table: &Table, seed: &Digest, t: usize, run: usize, w: &Weights) -> F {
    let x = weigh(table, &slots(&words(seed, t, run)).0, w);
    let below = x[0] as u128 + 0x1_0000_0000 * x[1] as u128;
    let above = x[2] as u128 + 0x1_0000_0000 * x[3] as u128 + high(below) as u128;
    F::of_192(join(low(below), low(above)), high(above))
}
