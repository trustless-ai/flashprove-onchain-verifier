// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Sums of up to 2^28 products, for targets that multiply only half words, two at a time. Carries wait till the end.
use crate::field::join;
use crate::simd::{P, add2, both, cross, lower2, pair, pair_of, upper2};

const HALF: u64 = 4294967296;

/// Two sums of words: modulo 2^64, and of the words' upper halves.
#[derive(Clone, Copy)]
struct Pile {
    all: P,
    up: P,
}

#[inline(always)]
fn put(t: Pile, x: P) -> Pile {
    Pile { all: add2(t.all, x), up: add2(t.up, upper2(x)) }
}

/// The sums in ck weigh 2^(32 k) and 2^(32 k + 64).
#[derive(Clone, Copy)]
pub struct Columns {
    c0: Pile,
    c1: Pile,
    c2: Pile,
    c3: Pile,
    c4: Pile,
}

#[inline(always)]
pub fn empty() -> Columns {
    let c0 = Pile { all: pair(0, 0), up: pair(0, 0) };
    Columns { c0, c1: c0, c2: c0, c3: c0, c4: c0 }
}

#[inline(always)]
pub fn add_product(t: Columns, a: u128, b: u128) -> Columns {
    let (x, y) = (pair_of(a), pair_of(b));
    Columns {
        c0: put(t.c0, cross::<0, 0>(x, y)),
        c1: put(put(t.c1, cross::<1, 0>(x, y)), cross::<0, 1>(x, y)),
        c2: put(put(t.c2, cross::<1, 1>(x, y)), cross::<0, 2>(x, y)),
        c3: put(put(t.c3, cross::<1, 2>(x, y)), cross::<0, 3>(x, y)),
        c4: put(t.c4, cross::<1, 3>(x, y)),
    }
}

/// The sums of lower halves, with the upper halves from below.
#[inline(always)]
fn digits(t: Pile, below: P) -> (u64, u64) {
    let x = both(add2(lower2(t.all, t.up), below));
    (x[0], x[1])
}

/// The words of a + b + k + 2^32 (c + d).
#[inline(always)]
fn word(a: u64, b: u64, c: u64, d: u64, k: u64) -> (u64, u64) {
    let x = a.wrapping_add(b).wrapping_add(k);
    let y = c.wrapping_add(d).wrapping_add(x / HALF);
    (x % HALF + y % HALF * HALF, y / HALF)
}

/// The sum's digits to the base 2^128.
#[inline(always)]
pub fn number(t: Columns) -> (u128, u128, u64) {
    let ((d0, e2), (d1, e3), (d2, e4)) = (digits(t.c0, pair(0, 0)), digits(t.c1, t.c0.up), digits(t.c2, t.c1.up));
    let ((d3, e5), (d4, e6), last) = (digits(t.c3, t.c2.up), digits(t.c4, t.c3.up), both(t.c4.up));
    let (w0, k) = word(d0, 0, d1, 0, 0);
    let (w1, l) = word(d2, e2, d3, e3, k);
    let (w2, m) = word(d4, e4, last[0], e5, l);
    let (w3, n) = word(0, e6, 0, last[1], m);
    (join(w0, w1), join(w2, w3), n)
}
