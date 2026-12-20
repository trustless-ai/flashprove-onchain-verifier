// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Sums of products of single entries, many in one instruction (FV.Op.Polys).
use crate::scalar::Scalar;
use crate::value::Args;

/// An entry of an argument, or an earlier one of the result.
#[inline(always)]
fn cell<S, P, C, T: Scalar<S, P, C>>(m: &C, x: Args, out: &[T], t: usize) -> T {
    if t % 16384 == 16383 { out[t / 16384] } else { T::entries(m, x.get(t % 16384))[t / 16384] }
}

/// The sum and the product after the word t. The product is 1 unless the word before names a factor.
#[inline(always)]
fn step<S, P, C, T: Scalar<S, P, C>>(m: &C, x: Args, out: &mut Vec<T>, zero: T, one: T, sum: T, product: T, t: usize, before: usize) -> (T, T) {
    if t >= 2 {
        let y = cell::<S, P, C, T>(m, x, out, t - 2);
        (sum, if before < 2 { y } else { T::times_plus(m, product, y, zero) })
    } else if t == 0 {
        (T::plus(m, sum, product), one)
    } else {
        out.push(sum);
        (zero, one)
    }
}

#[inline(never)]
pub fn polys<S, P, C, T: Scalar<S, P, C>>(m: &C, x: Args, w: &[usize]) -> Vec<T> {
    let (zero, one) = (T::of(m, 0), T::of(m, 1));
    let (mut out, mut now, mut before) = (Vec::with_capacity(w.len() / 3), (zero, one), 0);
    for k in 0..w.len() {
        now = step::<S, P, C, T>(m, x, &mut out, zero, one, now.0, now.1, w[k], before);
        before = w[k];
    }
    out
}
