// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! What is made from a draw's seed. FV/Op/Coin.lean says what each instruction means.
use crate::coin_lists::{append, inverses, listed};
use crate::field::F;
use crate::field_bytes::take_128;
use crate::third::G;
use crate::value::{Args, Val};

/// n strings of the seed in argument 0, from string w[0] on.
fn drawn(x: Args, w: &[usize], n: usize) -> Vec<u8> {
    let seed = x.get(0).bytes();
    assert!(seed.len() == 32);
    crate::hash_coins::strings(&crate::byte_io::take::<32>(seed, 0), w[0] as u64, n)
}

fn coins(strings: &[u8], n: usize) -> Vec<F> {
    listed(n, move |j| crate::field_bytes::coin(strings, j))
}

fn far(strings: &[u8], n: usize, g: usize) -> Vec<F> {
    listed(n, move |j| {
        let c = crate::field_bytes::coin(strings, j);
        F::of_usize(g) * (c * c)
    })
}

fn binary(strings: &[u8], n: usize) -> Vec<crate::ext::E> {
    listed(n, move |j| crate::ext_bytes::coin(strings, j))
}

fn late(strings: &[u8], n: usize) -> Vec<F> {
    listed(n, move |j| crate::coin_prime::late_coin(strings, j))
}

#[inline(always)]
fn third_coin(low: u128, high: u128) -> u128 {
    let (a, b) = (low % 0x8000_0000_0000_0000_0000_0000_0000_0000, high % 0x8000_0000_0000_0000_0000_0000_0000_0000);
    if a > 1 { a } else if b > 1 { b } else { 2 }
}

fn thirds(strings: &[u8], n: usize) -> Vec<G> {
    listed(n, move |j| G::of(third_coin(take_128(strings, 32 * j), take_128(strings, 32 * j + 16))))
}

/// 1 + (low + 2^128 high) mod m, where m = 2^127 - 2 and so 2^128 = 4.
#[inline(always)]
fn exponent(low: u128, high: u128) -> u128 {
    let m = 0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_fffe;
    1 + (low % m + high % m * 2 % m * 2 % m) % m
}

/// An exponent has 127 bits, and is held as the element with these bits.
fn exponents(strings: &[u8], n: usize) -> Vec<G> {
    listed(n, move |j| G::of(exponent(take_128(strings, 32 * j), take_128(strings, 32 * j + 16))))
}

/// It hashes only the few of its n strings that it reads.
fn prime(x: Args, w: &[usize], n: usize) -> F {
    let seed = x.get(0).bytes();
    assert!(seed.len() == 32);
    F(crate::coin_prime::prime_from(&crate::byte_io::take::<32>(seed, 0), n / 209, w[0] as u64))
}

fn picked(x: Args, w: &[usize]) -> Vec<F> {
    listed(w.len(), move |j| x.get(j).fs()[w[j]])
}

fn both(out: &mut Vec<F>, strings: &[u8], n: usize, k: usize) {
    append(out, n, move |j| crate::field_bytes::coin(strings, j));
    append(out, k, move |j| crate::coin_prime::late_coin(strings, j))
}

fn larger(n: usize, k: usize) -> usize {
    if n < k { k } else { n }
}

/// Adds what the turn x gives, whose bytes come first, and gives their number.
fn piece(out: &mut Vec<F>, bytes: &[u8], x: usize, n: usize, k: usize) -> usize {
    if x % 2 == 0 {
        append(out, n, move |j| F(take_128(bytes, 16 * j)));
        x / 2
    } else {
        both(out, &crate::hash_coins::strings(&crate::byte_io::take::<32>(bytes, 0), 0, larger(n, k)), n, k);
        32
    }
}

fn heard(bytes: &[u8], w: &[usize]) -> Vec<F> {
    let (mut out, mut first) = (Vec::new(), 0);
    for i in 0..w.len() / 3 {
        first += piece(&mut out, &bytes[first..bytes.len()], w[3 * i], w[3 * i + 1], w[3 * i + 2]);
    }
    out
}

fn made(code: usize, strings: Vec<u8>, n: usize, w: &[usize]) -> Val {
    match code {
        1 => Val::Prime(coins(&strings, n)),
        2 => Val::Prime(far(&strings, n, w[2])),
        3 => Val::Binary(binary(&strings, n)),
        4 => Val::Bytes(strings),
        5 => Val::Bytes(crate::coin_sixes::sixes(&strings, n / 3)),
        6 => Val::Numbers(crate::coin_places::spots(&strings, n, w[2])),
        7 => Val::Numbers(crate::coin_places::cells(&strings, n, w[2], w[3])),
        8 => Val::Prime(late(&strings, n)),
        10 => Val::Third(thirds(&strings, n)),
        11 => Val::Third(exponents(&strings, n)),
        _ => panic!("no such instruction"),
    }
}

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code == 0 {
        Val::Prime(inverses(&picked(x, w)))
    } else if code == 12 {
        Val::Prime(heard(x.get(0).bytes(), w))
    } else {
        let n = w[1];
        if code == 9 { Val::Prime(vec![prime(x, w, n); 1]) } else { made(code, drawn(x, w, n), n, w) }
    }
}

#[cfg(test)] #[path = "../tests/op_coin.rs"] mod tests;
