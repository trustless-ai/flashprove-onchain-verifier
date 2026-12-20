// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Additive maps from G to E, each given by the images of the 128 bits (FV.Op.Far.image).
use crate::coin_lists::listed;
use crate::ext::E;
use crate::field::{high, low};
use crate::third::G;
use crate::third_scalar::{power, times};

#[inline(always)]
fn if_set(bit: usize, x: E) -> E {
    if bit == 1 { x } else { E::zero() }
}

/// The image of the value j mod 256 of byte j / 256.
#[inline(always)]
fn of_byte(map: &[E], j: usize) -> E {
    let mut sum = E::zero();
    for k in 0..8 {
        sum = sum + if_set((j >> k) % 2, map[8 * (j / 256) + k]);
    }
    sum
}

fn by_bytes(map: &[E]) -> Vec<E> {
    listed(4096, move |j| of_byte(map, j))
}

#[inline(always)]
fn of_word(bytes: &[E], first: usize, word: u64) -> E {
    let mut sum = E::zero();
    for b in 0..8 {
        sum = sum + bytes[256 * (first + b) + (word >> (8 * b)) as usize % 256];
    }
    sum
}

#[inline(always)]
fn image(bytes: &[E], a: G) -> E {
    assert!(bytes.len() == 4096);
    let number = a.number();
    of_word(bytes, 0, low(number)) + of_word(bytes, 8, high(number))
}

fn all_images(bytes: &[E], table: &[G], n: usize) -> Vec<E> {
    listed(n, move |i| image(bytes, table[i]))
}

pub fn images(map: &[E], table: &[G], n: usize) -> Vec<E> {
    all_images(&by_bytes(map), table, n)
}

fn weighed(bytes: &[E], table: &[G], weights: &[E], n: usize, a: G) -> E {
    let mut sum = E::zero();
    for i in 0..n {
        sum = sum + weights[i] * image(bytes, times::<_, _, G>(table[i], a));
    }
    sum
}

fn all_weighed(bytes: &[E], table: &[G], weights: &[E], n: usize) -> Vec<E> {
    listed(128, move |k| weighed(bytes, table, weights, n, power::<_, _, G>(G::of(2), k as u128)))
}

/// The map that takes a to the sum of weights[i] times the image of table[i] a.
pub fn composed(map: &[E], table: &[G], weights: &[E], n: usize) -> Vec<E> {
    all_weighed(&by_bytes(map), table, weights, n)
}
