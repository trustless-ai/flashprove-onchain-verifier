// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A drawn prime and its coins. The functions follow those of the same names in KL/Prime.lean.
use crate::coin_lists::listed;
use crate::field::{F, widening};
use crate::field_bytes::take_128;
use crate::residue::{Modulus, Q};

/// lateCoin of string j.
#[inline(always)]
pub fn late_coin(strings: &[u8], j: usize) -> F {
    F(2 + take_128(strings, 32 * j) % 0x2000_0000_0000_0000_0000_0000_0000_0000)
}

fn mended(mut k: u128, mut r: u128, m: u128) -> (u128, u128) {
    while r >= m {
        (k, r) = (k + 1, r - m);
    }
    (k, r)
}

/// Divides low + 2^128 high, where high < m and m is long. Nothing is proved of this, as the result is tested.
fn divided(low: u128, high: u128, m: u128) -> (u128, u128) {
    let (mut k, mut r) = (0, high);
    for j in 0..4u32 {
        let guess = (r >> 32u32) / ((m >> 64u32) + 1);
        (k, r) = mended((k << 32u32) + guess, (r << 32u32 | low << (32 * j) >> 96u32).wrapping_sub(guess.wrapping_mul(m)), m);
    }
    (k, r)
}

/// The number of the seed's string i, modulo m.
fn remainder(seed: &[u8; 32], i: u64, m: u128) -> u128 {
    let s = crate::hash_coins::string(seed, i);
    let (low, high) = (take_128(&s, 0), take_128(&s, 16) % m);
    let (k, r) = divided(low, high, m);
    let (x, y) = widening(k, m, r);
    assert!((r < m) & (x == low) & (y == high));
    r
}

fn twos(n: u128) -> u32 {
    if n % 2 == 0 && n != 0 { twos(n / 2) + 1 } else { 0 }
}

fn climbs(m: &Modulus, s: u32, x: Q) -> bool {
    s != 0 && (m.value(x) == m.q - 1 || climbs(m, s - 1, m.times(x, x)))
}

fn products(m: &Modulus, a: &[Q], b: &[Q], n: usize) -> Vec<Q> {
    listed(n, move |k| m.times(a[k], b[k]))
}

/// Powers of n numbers in step, so that no product waits for another.
fn powers(m: &Modulus, a: &[Q], n: usize, e: u128) -> Vec<Q> {
    if e == 0 {
        return listed(n, move |_| m.of(1));
    }
    let root = powers(m, a, n, e / 2);
    let even = products(m, &root, &root, n);
    if e % 2 == 0 { even } else { products(m, &even, a, n) }
}

fn ends(m: &Modulus, s: u32, x: Q) -> bool {
    m.value(x) == 1 || climbs(m, s, x)
}

fn all_end(m: &Modulus, s: u32, x: &[Q], n: usize) -> bool {
    n == 0 || ends(m, s, x[n - 1]) && all_end(m, s, x, n - 1)
}

/// The test passes at the bases of the n strings from string i on.
fn all_strong(m: &Modulus, seed: &[u8; 32], i: u64, n: usize) -> bool {
    let s = twos(m.q - 1);
    all_end(m, s, &powers(m, &listed(n, move |k| m.of(1 + remainder(seed, i + k as u64, m.q - 1))), n, (m.q - 1) >> s), n)
}

fn tested(m: &Modulus, seed: &[u8; 32], i: u64) -> bool {
    all_strong(m, seed, i + 1, 1) && all_strong(m, seed, i + 2, 207)
}

fn candidate(seed: &[u8; 32], i: u64) -> u128 {
    0x2000_0000_0000_0000_0000_0000_0000_0001 + 2 * remainder(seed, i, 0xe00_0000_0000_0000_0000_0000_0000_0000)
}

/// c is the candidate of string i.
fn passes_at(seed: &[u8; 32], i: u64, c: u128) -> bool {
    c != 0x2000_0000_0000_0000_0000_0000_0000_0001 && tested(&Modulus::new(c), seed, i)
}

pub fn prime_from(seed: &[u8; 32], left: usize, i: u64) -> u128 {
    if left == 0 {
        0x2000_0000_0000_0000_0000_0000_0000_001b
    } else {
        let c = candidate(seed, i);
        if passes_at(seed, i, c) { c } else { prime_from(seed, left - 1, i + 209) }
    }
}
