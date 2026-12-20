// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The places that a draw's strings pick (KL.Made.spots and cells).
use crate::byte_io::take_word;
use crate::coin_lists::listed;
use crate::field::join;

#[inline(always)]
fn carried(word: u64, rest: u64, d: usize) -> u64 {
    (join(word, rest) % d as u128) as u64
}

/// The number of string j, modulo d.
fn remainder(strings: &[u8], j: usize, d: usize) -> usize {
    let at = 32 * j;
    let a = carried(take_word(strings, at + 24), 0, d);
    let b = carried(take_word(strings, at + 16), a, d);
    let c = carried(take_word(strings, at + 8), b, d);
    carried(take_word(strings, at), c, d) as usize
}

pub fn spots(strings: &[u8], t: usize, n: usize) -> Vec<usize> {
    listed(t, move |q| remainder(strings, q, n))
}

#[inline(always)]
fn swap(a: usize, b: usize, i: usize) -> usize {
    if i == a { b } else if i == b { a } else { i }
}

/// Entry q of the list 0, 1, .. once entry k has been swapped with entry partners[k], for k = 0, .., q.
fn swapped(partners: &[usize], q: usize) -> usize {
    let (mut k, mut i) = (q + 1, q);
    while k > 0 {
        k -= 1;
        i = swap(k, partners[k], i);
    }
    i
}

/// t of n places, in different cells (KL.cellPlace). t is a few hundred.
pub fn cells(strings: &[u8], t: usize, n: usize, cell: usize) -> Vec<usize> {
    let drawn: &[usize] = &listed(t, move |q| remainder(strings, q, n - q * cell));
    let partners: &[usize] = &listed(t, move |q| q + drawn[q] / cell);
    listed(t, move |q| cell * swapped(partners, q) + drawn[q] % cell)
}
