// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The loops that the bulk routines in E are made of, as in field_loop.rs. A new routine is one closure.
use crate::ext::E;

pub fn zeros(n: usize) -> Vec<E> {
    vec![E::zero(); n]
}

/// The sum of f(i), for i < n.
#[inline(always)]
pub fn sum_of(n: usize, f: impl Fn(usize) -> E) -> E {
    let mut total = E::zero();
    for i in 0..n {
        total = total + f(i);
    }
    total
}

/// out[to + i] = f(i, out[to + i]), for i < n.
#[inline(always)]
pub fn update(out: &mut [E], to: usize, n: usize, f: impl Fn(usize, E) -> E) {
    assert!(to + n <= out.len());
    for i in 0..n {
        let place = to.wrapping_add(i);
        out[place] = f(i, out[place]);
    }
}
