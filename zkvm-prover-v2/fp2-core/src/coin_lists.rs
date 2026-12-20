// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Lists that are made entry by entry, and the inverses of many elements at once.
use crate::field::F;

/// f(0), .., f(n - 1).
#[inline(always)]
pub fn listed<T>(n: usize, f: impl Fn(usize) -> T) -> Vec<T> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(f(i));
    }
    out
}

/// The same, behind what is there.
#[inline(always)]
pub fn append<T>(out: &mut Vec<T>, n: usize, f: impl Fn(usize) -> T) {
    for i in 0..n {
        out.push(f(i));
    }
}

/// Entry j <= n is start f(0) .. f(j - 1).
#[inline(always)]
fn running(start: F, n: usize, f: impl Fn(usize) -> F) -> Vec<F> {
    let (mut out, mut last) = (Vec::with_capacity(n + 1), start);
    for i in 0..n {
        out.push(last);
        last = last * f(i);
    }
    out.push(last);
    out
}

/// With one inversion. It panics if an entry is 0, which no coin is.
pub fn inverses(a: &[F]) -> Vec<F> {
    let n = a.len();
    let left: &[F] = &running(F(1), n, move |i| a[i]);
    assert!(!left[n].is_zero());
    let right: &[F] = &running(left[n].inverse(), n, move |i| a[n - 1 - i]);
    listed(n, move |j| left[j] * right[n - 1 - j])
}

#[cfg(test)] #[path = "../tests/coin_lists.rs"] mod tests;
