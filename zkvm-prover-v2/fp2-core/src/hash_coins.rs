// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The strings of a toss (KL.Hash.drawn): string i is the hash of seed | u64 i | 8.
use crate::blake_core::{Eight, Word, zeros};
use crate::blake_ref::{compress, digest, first};
use crate::byte_io::take_word;
use crate::hash::Digest;
use crate::hash_lanes::{digests, side};
use crate::kind::{lanes, pairs};
use crate::simd::{V, add, load, pair, splat, store};

/// BLAKE2b-512 of seed | counter | tag.
#[inline(always)]
fn short<W: Word>(seed: &Digest, counter: W, tag: u8) -> Eight<W> {
    let a = Eight {
        w0: W::of(take_word(seed, 0)), w1: W::of(take_word(seed, 8)), w2: W::of(take_word(seed, 16)), w3: W::of(take_word(seed, 24)),
        w4: counter, w5: W::of(tag as u64), w6: W::of(0), w7: W::of(0),
    };
    let mut h = first();
    compress(&mut h, &a, &zeros(), 41, 0xffff_ffff_ffff_ffff);
    h
}

type Rows = Eight<[u64; 8]>;

#[inline(always)]
fn set(out: &mut Rows, l: usize, h: Eight<u64>) {
    out.w0[l] = h.w0;
    out.w1[l] = h.w1;
    out.w2[l] = h.w2;
    out.w3[l] = h.w3;
    out.w4[l] = h.w4;
    out.w5[l] = h.w5;
    out.w6[l] = h.w6;
    out.w7[l] = h.w7;
}

/// The compiler turns this loop into vector code.
#[inline(always)]
fn singly(out: &mut Rows, seed: &Digest, c: [u64; 8], tag: u8) {
    for l in 0..8 {
        set(out, l, short(seed, c[l], tag));
    }
}

#[inline(always)]
fn in_pairs(out: &mut Rows, seed: &Digest, c: [u64; 8], tag: u8) {
    for k in 0..4 {
        let h = short(seed, pair(c[2 * k], c[2 * k + 1]), tag);
        set(out, 2 * k, side(&h, 0));
        set(out, 2 * k + 1, side(&h, 1));
    }
}

/// The same for the counter in each lane.
#[inline(always)]
pub fn wide(seed: &Digest, counters: V, tag: u8) -> Eight<V> {
    let c = store(counters);
    let mut x = Eight { w0: c, w1: c, w2: c, w3: c, w4: c, w5: c, w6: c, w7: c };
    if pairs() { in_pairs(&mut x, seed, c, tag) } else { singly(&mut x, seed, c, tag) }
    Eight { w0: load(x.w0), w1: load(x.w1), w2: load(x.w2), w3: load(x.w3), w4: load(x.w4), w5: load(x.w5), w6: load(x.w6), w7: load(x.w7) }
}

/// For a hot loop, where the steps that depend on the seed alone move out of the loop. It is 8 KB of code.
#[inline(always)]
pub fn eight(seed: &Digest, from: u64) -> [u8; 256] {
    digests(&wide(seed, add(splat(from), load([0, 1, 2, 3, 4, 5, 6, 7])), 8))
}

#[inline(never)]
pub fn string(seed: &Digest, i: u64) -> Digest {
    digest(&short(seed, i, 8))
}

#[inline(never)]
fn eights(out: &mut Vec<u8>, seed: &Digest, from: u64, groups: usize) {
    for k in 0..groups {
        out.extend_from_slice(&eight(seed, from + 8 * k as u64));
    }
}

fn ones(out: &mut Vec<u8>, seed: &Digest, from: u64, n: usize) {
    for k in 0..n {
        out.extend_from_slice(&string(seed, from + k as u64));
    }
}

#[inline(never)]
fn few(out: &mut Vec<u8>, seed: &Digest, from: u64, n: usize) {
    out.extend_from_slice(&eight(seed, from)[0..32 * n])
}

/// n strings, one after the other.
pub fn strings(seed: &Digest, from: u64, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * n);
    eights(&mut out, seed, from, n / 8);
    let (next, rest) = (from + 8 * (n / 8) as u64, n % 8);
    if lanes() | (rest <= 2) { ones(&mut out, seed, next, rest) } else { few(&mut out, seed, next, rest) }
    out
}

#[cfg(test)] #[path = "../tests/hash_coins.rs"] mod tests;
