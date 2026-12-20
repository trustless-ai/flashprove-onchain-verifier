// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! G and L for the nested loops and for tables.
use crate::halves;
use crate::scalar::Scalar;
use crate::third::{G, L, Sum};
use crate::value::Val;
use crate::windows::Factor;

#[inline(always)]
pub fn times<S, P, T: Scalar<S, P, ()>>(a: T, b: T) -> T {
    T::times_plus(&(), a, b, T::of(&(), 0))
}

pub fn power<S, P, T: Scalar<S, P, ()>>(a: T, e: u128) -> T {
    let (mut result, mut base, mut rest) = (T::of(&(), 1), a, e);
    while rest > 0 {
        if rest % 2 == 1 {
            result = times::<S, P, T>(result, base);
        }
        base = times::<S, P, T>(base, base);
        rest /= 2;
    }
    result
}

impl Scalar<Sum, Factor, ()> for G {
    #[inline(always)] fn of(_m: &(), word: u128) -> G { G::of(word) }
    #[inline(always)] fn entries<'a>(_m: &(), v: &'a Val) -> &'a [G] { v.gs() }
    #[inline(always)] fn plus(_m: &(), a: G, c: G) -> G { a.plus(c) }
    #[inline(always)] fn times_plus(_m: &(), a: G, b: G, c: G) -> G { a.times_plus(b, c) }
    #[inline(always)] fn begin(c: G) -> Sum { Sum::of(c) }
    #[inline(always)] fn more(_m: &(), t: Sum, a: G, b: G) -> Sum { t.plus(a, b) }
    #[inline(always)] fn finish(_m: &(), t: Sum, _c: G) -> G { t.value() }
    #[inline(always)] fn prepare(_m: &(), a: G, n: usize) -> Factor { a.factor(n) }
    #[inline(always)] fn scaled(_m: &(), f: &Factor, b: G, c: G) -> G { b.scaled(f).plus(c) }
    #[inline(always)] fn tables(_m: &()) -> bool { crate::kind::carryless() }
}

impl halves::Scalar<()> for G {
    #[inline(always)] fn plus(_ring: &(), a: G, c: G) -> G { a.plus(c) }
    #[inline(always)] fn minus(_ring: &(), a: G, c: G) -> G { a.plus(c) }
    #[inline(always)] fn times(_ring: &(), a: G, b: G) -> G { times::<_, _, G>(a, b) }
    #[inline(always)] fn power(_ring: &(), a: G, e: u128) -> G { power::<_, _, G>(a, e) }
}

impl Scalar<L, L, ()> for L {
    #[inline(always)] fn of(_m: &(), word: u128) -> L { L { word } }
    #[inline(always)] fn entries<'a>(_m: &(), v: &'a Val) -> &'a [L] { v.ls() }
    #[inline(always)] fn plus(_m: &(), a: L, c: L) -> L { a.times_plus(L { word: 1 }, c) }
    #[inline(always)] fn times_plus(_m: &(), a: L, b: L, c: L) -> L { a.times_plus(b, c) }
    #[inline(always)] fn begin(c: L) -> L { c }
    #[inline(always)] fn more(_m: &(), t: L, a: L, b: L) -> L { a.times_plus(b, t) }
    #[inline(always)] fn finish(_m: &(), t: L, _c: L) -> L { t }
    #[inline(always)] fn prepare(_m: &(), a: L, _n: usize) -> L { a }
    #[inline(always)] fn tables(_m: &()) -> bool { false }
    #[inline(always)] fn scaled(_m: &(), f: &L, b: L, c: L) -> L { f.times_plus(b, c) }
}

impl halves::Scalar<()> for L {
    #[inline(always)] fn plus(_ring: &(), a: L, c: L) -> L { a.times_plus(L { word: 1 }, c) }
    #[inline(always)] fn minus(_ring: &(), a: L, c: L) -> L { a.minus(c) }
    #[inline(always)] fn times(_ring: &(), a: L, b: L) -> L { times::<_, _, L>(a, b) }
    #[inline(always)] fn power(_ring: &(), a: L, e: u128) -> L { power::<_, _, L>(a, e) }
}
