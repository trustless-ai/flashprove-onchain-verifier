// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! What the nested loops need of a field.
use crate::ext::{self, E};
use crate::field::{F, high, join, low, widening};
use crate::columns::{Columns, add_product, empty, number};
use crate::kind::narrow;
use crate::limbs::{Limbs, NONE, Weights, ZERO, cut, more, upper, weigh};
use crate::residue::{self, Modulus, Q};
use crate::value::Val;
use crate::windows;

/// Total is a sum of products that is reduced only at its end, and Factor an element that is prepared for many products.
/// C is what is known of the field only at run time.
pub trait Scalar<Total, Factor, C>: Copy {
    fn of(m: &C, word: u128) -> Self;
    fn entries<'a>(m: &C, v: &'a Val) -> &'a [Self];
    fn plus(m: &C, a: Self, c: Self) -> Self;
    /// self b + c
    fn times_plus(m: &C, a: Self, b: Self, c: Self) -> Self;
    /// A total is begun and ended with the same c, which it then includes.
    fn begin(c: Self) -> Total;
    fn more(m: &C, t: Total, a: Self, b: Self) -> Total;
    fn finish(m: &C, t: Total, c: Self) -> Self;
    /// For about n products.
    fn prepare(m: &C, a: Self, n: usize) -> Factor;
    /// Whether a prepared factor is much the faster.
    fn tables(m: &C) -> bool;
    /// f b + c
    fn scaled(m: &C, f: &Factor, b: Self, c: Self) -> Self;
}

/// below + 2^128 above + 2^256 top, or else the piles.
pub struct Wide {
    piles: Columns,
    below: u128,
    above: u128,
    top: u64,
}

pub struct Factor {
    whole: F,
    weighs: bool,
    weights: Weights,
}

#[inline(always)]
fn closed(t: Limbs) -> F {
    let x = upper::<32>(t);
    F::of_192((x << 32u32) + (t.a % 4294967296) as u128, high(x) / 4294967296)
}

#[inline(always)]
fn shifted(x: &Limbs, k: u64) -> Limbs {
    cut::<32>(closed(more(ZERO, k, x)).0)
}

#[inline(always)]
fn carried_word(a: u64, b: u64, carry: bool) -> (u64, bool) {
    let (x, c) = a.overflowing_add(b);
    let (y, d) = x.overflowing_add(carry as u64);
    (y, c | d)
}

/// a + b + carry, in the form that compiles to a chain of additions.
#[inline(always)]
fn carried(a: u128, b: u128, carry: bool) -> (u128, bool) {
    let (x, c) = carried_word(low(a), low(b), carry);
    let (y, d) = carried_word(high(a), high(b), c);
    (join(x, y), d)
}

impl Scalar<Wide, Factor, ()> for F {
    #[inline(always)]
    fn of(_m: &(), word: u128) -> F {
        F(word)
    }
    #[inline(always)]
    fn entries<'a>(_m: &(), v: &'a Val) -> &'a [F] {
        v.fs()
    }
    #[inline(always)]
    fn plus(_m: &(), a: F, c: F) -> F {
        a + c
    }
    #[inline(always)]
    fn times_plus(_m: &(), a: F, b: F, c: F) -> F {
        a.mul_add(b, c)
    }
    #[inline(always)]
    fn begin(c: F) -> Wide {
        Wide { piles: empty(), below: c.0, above: 0, top: 0 }
    }
    #[inline(always)]
    fn more(_m: &(), t: Wide, a: F, b: F) -> Wide {
        if narrow() {
            return Wide { piles: add_product(t.piles, a.0, b.0), ..t };
        }
        let (x, y) = widening(a.0, b.0, 0);
        let (below, c) = carried(t.below, x, false);
        let (above, carry) = carried(t.above, y, c);
        Wide { piles: t.piles, below, above, top: t.top.wrapping_add(carry as u64) }
    }
    #[inline(always)]
    fn finish(_m: &(), t: Wide, c: F) -> F {
        if narrow() {
            let (below, above, top) = number(t.piles);
            return F::of_256(below, F::of_192(above, top).0) + c;
        }
        F::of_256(t.below, F::of_192(t.above, t.top).0)
    }
    #[inline(always)]
    fn tables(_m: &()) -> bool {
        false
    }
    #[inline(always)]
    fn prepare(_m: &(), a: F, n: usize) -> Factor {
        if narrow() & (n > 4) & (a.0 != 0) {
            let w0 = cut::<32>(a.0);
            let w24 = shifted(&w0, 0x100_0000);
            let w48 = shifted(&w24, 0x100_0000);
            let w73 = shifted(&w48, 0x200_0000);
            Factor { whole: a, weighs: true, weights: Weights { w0, w24, w48, w73, w98: shifted(&w73, 0x200_0000) } }
        } else {
            Factor { whole: a, weighs: false, weights: NONE }
        }
    }
    #[inline(always)]
    fn scaled(_m: &(), f: &Factor, b: F, c: F) -> F {
        if (f.whole.0 == 0) | (b.0 == 0) { c } else if f.weighs { closed(weigh(cut::<32>(c.0), b.0, &f.weights)) } else { f.whole.mul_add(b, c) }
    }
}

impl Scalar<ext::Total, windows::Factor, ()> for E {
    #[inline(always)]
    fn of(_m: &(), word: u128) -> E {
        E::of(word)
    }
    #[inline(always)]
    fn entries<'a>(_m: &(), v: &'a Val) -> &'a [E] {
        v.es()
    }
    #[inline(always)]
    fn plus(_m: &(), a: E, c: E) -> E {
        a + c
    }
    #[inline(always)]
    fn times_plus(_m: &(), a: E, b: E, c: E) -> E {
        a * b + c
    }
    #[inline(always)]
    fn begin(_c: E) -> ext::Total {
        ext::Total::zero()
    }
    #[inline(always)]
    fn more(_m: &(), t: ext::Total, a: E, b: E) -> ext::Total {
        t.plus(a, b)
    }
    #[inline(always)]
    fn finish(_m: &(), t: ext::Total, c: E) -> E {
        t.value() + c
    }
    #[inline(always)]
    fn tables(_m: &()) -> bool {
        crate::kind::carryless()
    }
    #[inline(always)]
    fn prepare(_m: &(), a: E, n: usize) -> windows::Factor {
        a.factor(n)
    }
    #[inline(always)]
    fn scaled(_m: &(), f: &windows::Factor, b: E, c: E) -> E {
        b.scaled(f) + c
    }
}

impl Scalar<Wide, residue::Factor, Modulus> for Q {
    #[inline(always)]
    fn of(m: &Modulus, word: u128) -> Q {
        m.of(word)
    }
    #[inline(always)]
    fn entries<'a>(m: &Modulus, v: &'a Val) -> &'a [Q] {
        v.rs(m.q)
    }
    #[inline(always)]
    fn plus(m: &Modulus, a: Q, c: Q) -> Q {
        m.plus(a, c)
    }
    #[inline(always)]
    fn times_plus(m: &Modulus, a: Q, b: Q, c: Q) -> Q {
        m.times_plus(a, b, c)
    }
    #[inline(always)]
    fn begin(_c: Q) -> Wide {
        Wide { piles: empty(), below: 0, above: 0, top: 0 }
    }
    #[inline(always)]
    fn more(_m: &Modulus, t: Wide, a: Q, b: Q) -> Wide {
        if narrow() & ((a.0 == 0) | (b.0 == 0)) { t } else { F::more(&(), t, F(a.0), F(b.0)) }
    }
    #[inline(always)]
    fn finish(m: &Modulus, t: Wide, c: Q) -> Q {
        if narrow() {
            let (low, above, top) = number(t.piles);
            m.settle(low, above, top, c)
        } else {
            m.settle(t.below, t.above, t.top, c)
        }
    }
    #[inline(always)]
    fn tables(_m: &Modulus) -> bool {
        false
    }
    #[inline(always)]
    fn prepare(m: &Modulus, a: Q, n: usize) -> residue::Factor {
        m.prepare(a, n)
    }
    #[inline(always)]
    fn scaled(m: &Modulus, f: &residue::Factor, b: Q, c: Q) -> Q {
        m.scaled(f, b, c)
    }
}
