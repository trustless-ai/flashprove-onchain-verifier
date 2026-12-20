// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Elements of the prime field from a proof's bytes and from coin strings.
use crate::byte_io::{take, take_word};
use crate::field::{F, GAP, P, join, reduce};
use crate::field_loop::update;

#[inline(always)]
pub fn take_128(bytes: &[u8], place: usize) -> u128 {
    let x = take::<16>(bytes, place);
    join(take_word(&x, 0), take_word(&x, 8))
}

/// Element j, of 16 bytes.
#[inline(always)]
pub fn element(bytes: &[u8], j: usize) -> F {
    F(take_128(bytes, 16 * j))
}

/// Entry j, of 16 bytes if plain and otherwise of 8.
#[inline(always)]
pub fn entry(plain: bool, bytes: &[u8], j: usize) -> F {
    if plain { element(bytes, j) } else { F::of_u64(take_word(bytes, 8 * j)) }
}

/// The coin of the number a + 2^128 b: 2 more than its remainder modulo p - 2.
#[inline(always)]
pub fn coin_of(a: u128, b: u128) -> F {
    let x = reduce(a, b, GAP + 2);
    F(if x < P - 2 { x + 2 } else { x - (P - 4) })
}

/// The coin of string j, of 32 bytes.
#[inline(always)]
pub fn coin(strings: &[u8], j: usize) -> F {
    let x = take::<32>(strings, 32 * j);
    coin_of(take_128(&x, 0), take_128(&x, 16))
}

/// out[to + j] = entry j, for j < n.
pub fn entries(out: &mut [F], to: usize, n: usize, plain: bool, bytes: &[u8]) {
    update(out, to, n, move |j, _| entry(plain, bytes, j))
}
