// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The inner loops of a nest: rows, columns, and within them perhaps a list of places that is summed over.
use crate::nest_loops::{At, Loop, moved};
use crate::scalar::Scalar;

#[derive(Clone, Copy)]
pub struct Factors<'a, T> {
    pub a: &'a [T],
    pub b: &'a [T],
    pub bytes: &'a [u8],
    pub step: u32,
    pub mask: u8,
}

#[inline(always)]
fn second<T: Copy, const W: usize>(x: Factors<T>, p: At) -> T {
    if W > 3 { x.b[p.b + x.step as usize * (x.bytes[p.g] & x.mask) as usize] } else { x.b[p.b] }
}

/// Adds the term at p.
#[inline(always)]
pub fn one<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, p: At) {
    let (a, c) = (x.a[p.a], out[p.out]);
    let y = if W > 2 { T::times_plus(m, a, second::<T, W>(x, p), c) } else { T::plus(m, a, c) };
    out[p.out] = y;
}

/// Adds the terms at the listed distances from p, with one reduction.
#[inline(always)]
fn some_of<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, p: At, list: &[At]) {
    let c = out[p.out];
    let y = T::finish(m, list_total::<S, P, C, T, W>(m, T::begin(c), x, p, list), c);
    out[p.out] = y;
}

#[inline(always)]
fn list_total<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, start: S, x: Factors<T>, p: At, list: &[At]) -> S {
    assert!(list.len() < 268435456);
    let mut t = start;
    for i in 0..list.len() {
        let q = moved::<W>(p, At { out: 0, ..list[i] });
        t = T::more(m, t, x.a[q.a], second::<T, W>(x, q));
    }
    t
}

#[inline(always)]
fn line_total<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, start: S, x: Factors<T>, first: At, col: Loop) -> S {
    assert!(col.n < 268435456);
    let (mut t, mut p) = (start, first);
    for _ in 0..col.n {
        t = T::more(m, t, x.a[p.a], second::<T, W>(x, p));
        p = moved::<W>(p, col.d);
    }
    t
}

#[inline(always)]
fn near_total<S, P, C, T: Scalar<S, P, C>>(m: &C, start: S, a: &[T], first: usize, step: usize, b: &[T]) -> S {
    let (mut t, mut i) = (start, first);
    for j in 0..b.len() {
        t = T::more(m, t, a[i], b[j]);
        i += step;
    }
    t
}

/// c and the sum of a[first + step j] b[j]. Alone, the loop fits in the registers.
#[inline(never)]
fn near<S, P, C, T: Scalar<S, P, C>>(m: &C, a: &[T], first: usize, step: usize, b: &[T], c: T) -> T {
    assert!(b.len() < 268435456);
    T::finish(m, near_total::<S, P, C, T>(m, T::begin(c), a, first, step, b), c)
}

#[inline(always)]
fn dot<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, x: Factors<T>, p: At, col: Loop, c: T) -> T {
    if !crate::kind::narrow() & (W == 3) & (col.d.b == 1) {
        near::<S, P, C, T>(m, x.a, p.a, col.d.a, &x.b[p.b..p.b + col.n], c)
    } else {
        T::finish(m, line_total::<S, P, C, T, W>(m, T::begin(c), x, p, col), c)
    }
}

/// A line along which the output stays.
#[inline(always)]
fn dot_line<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, p: At, col: Loop) {
    let y = dot::<S, P, C, T, W>(m, x, p, col, out[p.out]);
    out[p.out] = y;
}

/// A line along which the first factor stays, and is f.
#[inline(always)]
fn scaled_line<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, first: At, col: Loop, f: P) {
    let mut p = first;
    for _ in 0..col.n {
        let y = T::scaled(m, &f, second::<T, W>(x, p), out[p.out]);
        out[p.out] = y;
        p = moved::<W>(p, col.d);
    }
}

/// How a line is done.
pub const PLAIN: usize = 0;
pub const LISTED: usize = 1;
pub const DOT: usize = 2;
pub const SCALED: usize = 3;

#[inline(always)]
fn each_line<S, P, C, T: Scalar<S, P, C>, const W: usize, const HOW: usize>(m: &C, out: &mut [T], x: Factors<T>, first: At, col: Loop, list: &[At]) {
    let mut p = first;
    for _ in 0..col.n {
        entry::<S, P, C, T, W, HOW>(m, out, x, p, list);
        p = moved::<W>(p, col.d);
    }
}

#[inline(always)]
fn entry<S, P, C, T: Scalar<S, P, C>, const W: usize, const HOW: usize>(m: &C, out: &mut [T], x: Factors<T>, p: At, list: &[At]) {
    if HOW == LISTED { some_of::<S, P, C, T, W>(m, out, x, p, list) } else { one::<S, P, C, T, W>(m, out, x, p) }
}

#[inline(always)]
fn line<S, P, C, T: Scalar<S, P, C>, const W: usize, const HOW: usize>(m: &C, out: &mut [T], x: Factors<T>, p: At, col: Loop, list: &[At]) {
    if HOW == DOT {
        assert!(col.d.out == 0);
        dot_line::<S, P, C, T, W>(m, out, x, p, col)
    } else if HOW == SCALED {
        assert!(col.d.a == 0);
        scaled_line::<S, P, C, T, W>(m, out, x, p, col, T::prepare(m, x.a[p.a], col.n))
    } else {
        each_line::<S, P, C, T, W, HOW>(m, out, x, p, col, list)
    }
}

#[inline(never)]
pub fn rows<S, P, C, T: Scalar<S, P, C>, const W: usize, const HOW: usize>(m: &C, out: &mut [T], x: Factors<T>, first: At, row: Loop, col: Loop, list: &[At]) {
    let mut p = first;
    for _ in 0..row.n {
        line::<S, P, C, T, W, HOW>(m, out, x, p, col, list);
        p = moved::<W>(p, row.d);
    }
}

/// An empty list stands for no list.
#[inline(always)]
fn upright<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, p: At, row: Loop, col: Loop, list: &[At]) {
    if list.len() != 0 {
        assert!(W > 2, "a list needs two factors");
        rows::<S, P, C, T, W, LISTED>(m, out, x, p, row, col, list)
    } else if (W > 2) & (col.d.out == 0) & (col.d.a != 0) {
        rows::<S, P, C, T, W, DOT>(m, out, x, p, row, col, list)
    } else if (W > 2) & (col.d.a == 0) {
        rows::<S, P, C, T, W, SCALED>(m, out, x, p, row, col, list)
    } else {
        rows::<S, P, C, T, W, PLAIN>(m, out, x, p, row, col, list)
    }
}

#[inline(always)]
fn turned(p: At) -> At {
    At { a: p.b, b: p.a, ..p }
}

/// The length of a loop, if a factor stays along it.
#[inline(always)]
fn fixed<const W: usize>(l: Loop) -> usize {
    if (l.d.a == 0) | (W == 3) & (l.d.b == 0) { l.n.min(64) } else { 0 }
}

#[inline(always)]
fn ordered(swap: bool, row: Loop, col: Loop) -> (Loop, Loop) {
    if swap { (col, row) } else { (row, col) }
}

/// Where it pays, loops and factors change places so that the first factor stays along a line.
#[inline(always)]
pub fn block<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, p: At, outer: Loop, inner: Loop, list: &[At]) {
    let pays = T::tables(m) & (list.len() == 0);
    let (row, col) = ordered(pays & (W > 2) & (fixed::<W>(outer) > fixed::<W>(inner) + 1), outer, inner);
    if pays & (W == 3) & (col.d.b == 0) {
        let y = Factors { a: x.b, b: x.a, ..x };
        upright::<S, P, C, T, W>(m, out, y, turned(p), Loop { d: turned(row.d), ..row }, Loop { d: turned(col.d), ..col }, list)
    } else {
        upright::<S, P, C, T, W>(m, out, x, p, row, col, list)
    }
}

pub fn blocks<S, P, C, T: Scalar<S, P, C>, const W: usize>(m: &C, out: &mut [T], x: Factors<T>, firsts: &[At], row: Loop, col: Loop, list: &[At]) {
    for i in 0..firsts.len() {
        block::<S, P, C, T, W>(m, out, x, firsts[i], row, col, list);
    }
}
