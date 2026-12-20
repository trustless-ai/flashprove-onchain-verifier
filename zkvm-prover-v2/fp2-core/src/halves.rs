// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Tables of products over the bits of an index, made one bit at a time, in any of the fields.
use crate::ext::E;
use crate::field::F;
use crate::residue::{Modulus, Q};
use crate::scalar::Scalar as Sums;

/// C is what is known of the field only at run time.
pub trait Scalar<C>: Copy {
    fn plus(ring: &C, a: Self, b: Self) -> Self;
    fn minus(ring: &C, a: Self, b: Self) -> Self;
    fn times(ring: &C, a: Self, b: Self) -> Self;
    fn power(ring: &C, a: Self, e: u128) -> Self;
}

impl Scalar<()> for F {
    #[inline(always)]
    fn plus(_ring: &(), a: F, b: F) -> F {
        a + b
    }
    #[inline(always)]
    fn minus(_ring: &(), a: F, b: F) -> F {
        a - b
    }
    #[inline(always)]
    fn times(_ring: &(), a: F, b: F) -> F {
        a * b
    }
    #[inline(always)]
    fn power(_ring: &(), a: F, e: u128) -> F {
        a.pow(e)
    }
}

impl Scalar<()> for E {
    #[inline(always)]
    fn plus(_ring: &(), a: E, b: E) -> E {
        a + b
    }
    #[inline(always)]
    fn minus(_ring: &(), a: E, b: E) -> E {
        a - b
    }
    #[inline(always)]
    fn times(_ring: &(), a: E, b: E) -> E {
        a * b
    }
    #[inline(always)]
    fn power(_ring: &(), a: E, e: u128) -> E {
        a.pow(e)
    }
}

impl Scalar<Modulus> for Q {
    #[inline(always)]
    fn plus(ring: &Modulus, a: Q, b: Q) -> Q {
        ring.plus(a, b)
    }
    #[inline(always)]
    fn minus(ring: &Modulus, a: Q, b: Q) -> Q {
        ring.minus(a, b)
    }
    #[inline(always)]
    fn times(ring: &Modulus, a: Q, b: Q) -> Q {
        ring.times(a, b)
    }
    #[inline(always)]
    fn power(ring: &Modulus, a: Q, e: u128) -> Q {
        ring.pow(a, e)
    }
}

#[inline(always)]
fn lower<C, T: Scalar<C>, const EQ: bool>(ring: &C, whole: T, upper: T) -> T {
    if EQ { T::minus(ring, whole, upper) } else { whole }
}

#[inline(always)]
fn row<S, P, C, T: Scalar<C> + Sums<S, P, C>, const EQ: bool>(ring: &C, out: &mut Vec<T>, table: &[T], first: usize, m: usize, c: P, zero: T) {
    for j in 0..m {
        let whole = table[first + j];
        let upper = T::scaled(ring, &c, whole, zero);
        out.push(lower::<C, T, EQ>(ring, whole, upper));
        out.push(upper);
    }
}

/// Row d has the m entries y from table[first + stride d] on, and the coin c = coins[place + step d].
/// Each y becomes two entries: y (1 - c) if EQ and otherwise y, and then y c.
fn parted<S, P, C, T: Scalar<C> + Sums<S, P, C>, const EQ: bool>(ring: &C, table: &[T], coins: &[T], rows: usize, m: usize, first: usize, stride: usize, place: usize, step: usize) -> Vec<T> {
    let mut out = Vec::with_capacity(2 * m * rows);
    for d in 0..rows {
        row::<S, P, C, T, EQ>(ring, &mut out, table, first + stride * d, m, T::prepare(ring, coins[place + step * d], m), T::of(ring, 0));
    }
    out
}

/// FV.Op.Table.halve
pub fn halve<S, P, C, T: Scalar<C> + Sums<S, P, C>>(ring: &C, table: &[T], coins: &[T], w: &[usize]) -> Vec<T> {
    let (rows, m, first, stride, place, step) = (w[0], w[1], w[2], w[3], w[4], w[5]);
    if w[6] == 0 {
        parted::<S, P, C, T, false>(ring, table, coins, rows, m, first, stride, place, step)
    } else {
        parted::<S, P, C, T, true>(ring, table, coins, rows, m, first, stride, place, step)
    }
}

#[inline(always)]
fn raised<C, T: Scalar<C>>(ring: &C, y: T, e: u128) -> T {
    if e == 2 { T::times(ring, y, y) } else { T::power(ring, y, e) }
}

#[inline(always)]
fn added<C, T: Scalar<C>>(ring: &C, a: T, y: T, add: usize) -> T {
    if add == 0 { a } else { T::plus(ring, a, y) }
}

/// FV.Op.Table.raise
pub fn raise<C, T: Scalar<C>>(ring: &C, table: &[T], w: &[usize]) -> Vec<T> {
    let (rows, place, add) = (w[0], w[1], w[2]);
    let e = crate::field::join(w[3] as u64, w[4] as u64);
    let mut out = Vec::with_capacity(rows);
    for d in 0..rows {
        let y = table[place + d];
        out.push(added(ring, raised(ring, y, e), y, add));
    }
    out
}

#[cfg(test)] #[path = "../tests/halves.rs"] mod tests;
