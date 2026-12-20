// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Constants, and sums of products over nested loops. FV/Op/Sum.lean says what each instruction means.
use crate::ext::E;
use crate::field::{F, join};
use crate::nest_loops::{At, Loop, ORIGIN, check_summed, listed, read_at, read_loop};
use crate::nest_sums::{Factors, block, blocks, one};
use crate::polys::polys;
use crate::scalar::Scalar;
use crate::value::{Args, Val};

pub fn constants<S, P, C, T: Scalar<S, P, C>>(m: &C, w: &[usize]) -> Vec<T> {
    let n = w.len() / 2;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(T::of(m, join(w[2 * i] as u64, w[2 * i + 1] as u64)));
    }
    out
}

/// The loops begin at word k. They are some outer ones, the rows, the columns, and 'inner' that are listed.
#[inline(never)]
fn deep<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, first: At, w: &[usize], k: usize, loops: usize, inner: usize) {
    let outer = loops - inner - 2;
    let list = if inner == 0 { Vec::new() } else { listed::<W>(w, k, outer + 2, inner, ORIGIN) };
    assert!((inner == 0) == (list.len() == 0), "an empty loop");
    check_summed(&list);
    blocks::<S, P, C, T, W>(m, out, x, &listed::<W>(w, k, 0, outer, first), read_loop::<W>(w, k, outer), read_loop::<W>(w, k, outer + 1), &list)
}

/// The nest with this head, whose first places begin at word 'start'. Gives the next word's number.
#[inline(always)]
fn nest_of<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, head: usize, w: &[usize], start: usize) -> usize {
    let (first, k, loops) = (read_at::<W>(w, start), start + W, head / 4 % 64);
    if loops == 0 {
        one::<S, P, C, T, W>(m, out, x, first)
    } else if loops <= 2 {
        let row = if loops == 1 { Loop { n: 1, d: ORIGIN } } else { read_loop::<W>(w, k, 0) };
        block::<S, P, C, T, W>(m, out, x, first, row, read_loop::<W>(w, k, loops - 1), &Vec::new())
    } else {
        deep::<S, P, C, T, W>(m, out, x, first, w, k, loops, head / 256)
    }
    k + (W + 1) * loops
}

/// The nest at word k, whose arguments begin at j. Gives the next k and j.
#[inline(always)]
fn nest<S, P, C, T: Scalar<S, P, C>>(m: &C, out: &mut [T], x: Args, w: &[usize], k: usize, j: usize) -> (usize, usize) {
    let (head, a, none) = (w[k], T::entries(m, x.get(j)), Vec::new());
    let kind = head % 4;
    if kind == 1 {
        let y = Factors { a, b: T::entries(m, x.get(j + 1)), bytes: &none, step: 0, mask: 0 };
        (nest_of::<S, P, C, T, 3>(m, out, y, head, w, k + 1), j + 2)
    } else if kind == 0 {
        let y = Factors { a, b: a, bytes: &none, step: 0, mask: 0 };
        (nest_of::<S, P, C, T, 2>(m, out, y, head, w, k + 1), j + 1)
    } else {
        assert!(kind == 2, "no such nest");
        let y = Factors { a, b: T::entries(m, x.get(j + 1)), bytes: x.get(j + 2).bytes(), step: w[k + 1] as u32, mask: w[k + 2] as u8 };
        (nest_of::<S, P, C, T, 4>(m, out, y, head, w, k + 3), j + 3)
    }
}

#[inline(always)]
fn add_nests<S, P, C, T: Scalar<S, P, C>>(m: &C, out: &mut [T], x: Args, w: &[usize], count: usize) {
    let mut next = (2, 0);
    for _ in 0..count {
        next = nest::<S, P, C, T>(m, out, x, w, next.0, next.1);
    }
}

#[inline(never)]
pub fn nests<S, P, C, T: Scalar<S, P, C>>(m: &C, x: Args, w: &[usize]) -> Vec<T> {
    let mut out = vec![T::of(m, 0); w[0]];
    add_nests::<S, P, C, T>(m, &mut out, x, w, w[1]);
    out
}

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code == 3 {
        Val::Binary(nests::<_, _, _, E>(&(), x, w))
    } else if code == 2 {
        Val::Prime(nests::<_, _, _, F>(&(), x, w))
    } else if code == 4 {
        Val::Prime(polys::<_, _, _, F>(&(), x, w))
    } else if code == 5 {
        Val::Binary(polys::<_, _, _, E>(&(), x, w))
    } else if code == 1 {
        Val::Binary(constants::<_, _, _, E>(&(), w))
    } else {
        assert!(code == 0, "no such instruction");
        Val::Prime(constants::<_, _, _, F>(&(), w))
    }
}

#[cfg(test)] #[path = "../tests/op_sum.rs"] mod tests;
