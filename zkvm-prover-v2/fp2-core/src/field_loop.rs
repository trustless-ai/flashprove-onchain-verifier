// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Views of arrays in the prime field, and the loops that the bulk routines are made of. A new routine is one closure.
use crate::field::F;

/// Checks once that n places don't wrap around, for 'place'.
#[inline(always)]
pub fn check_places(first: usize, stride: usize, n: usize) {
    assert!(first + stride * n >= first);
}

#[inline(always)]
pub fn place(first: usize, stride: usize, i: usize) -> usize {
    first.wrapping_add(stride.wrapping_mul(i))
}

/// Entry i is data[first + stride i]. A stride of 0 repeats one element.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub data: &'a [F],
    pub first: usize,
    pub stride: usize,
}

#[inline(always)]
pub fn view<'a>(data: &'a [F], first: usize, stride: usize) -> View<'a> {
    View { data, first, stride }
}

impl<'a> View<'a> {
    #[inline(always)]
    pub fn entry(self, i: usize) -> F {
        self.data[self.first + self.stride * i]
    }
}

/// out[to + step i] = f(i, out[to + step i]) for each i < n in turn, where f adds something. The step may be 0.
#[inline(always)]
pub fn accumulate(out: &mut [F], to: usize, step: usize, n: usize, f: impl Fn(usize, F) -> F) {
    check_places(to, step, n);
    for i in 0..n {
        let k = place(to, step, i);
        out[k] = f(i, out[k]);
    }
}

/// out[to + i] = f(i, out[to + i]), for i < n.
#[inline(always)]
pub fn update(out: &mut [F], to: usize, n: usize, f: impl Fn(usize, F) -> F) {
    assert!(to + n <= out.len());
    for i in 0..n {
        let k = to.wrapping_add(i);
        out[k] = f(i, out[k]);
    }
}
