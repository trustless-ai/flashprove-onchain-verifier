// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The loops of a nest, as its words give them (FV.Op.Sum). The width W counts the arrays that a nest goes through:
//! the output and a table (2), a second table (3), and the bytes that move the second table's index (4).

/// A place in each array. Those beyond the width mean nothing.
#[derive(Clone, Copy)]
pub struct At {
    pub out: usize,
    pub a: usize,
    pub b: usize,
    pub g: usize,
}

pub const ORIGIN: At = At { out: 0, a: 0, b: 0, g: 0 };

/// n turns, each of which moves the places by d.
#[derive(Clone, Copy)]
pub struct Loop {
    pub n: usize,
    pub d: At,
}

#[inline(always)]
pub fn moved<const W: usize>(p: At, d: At) -> At {
    let b = if W > 2 { p.b + d.b } else { 0 };
    let g = if W > 3 { p.g + d.g } else { 0 };
    At { out: p.out + d.out, a: p.a + d.a, b, g }
}

#[inline(always)]
pub fn read_at<const W: usize>(w: &[usize], k: usize) -> At {
    let b = if W > 2 { w[k + 2] } else { 0 };
    let g = if W > 3 { w[k + 3] } else { 0 };
    At { out: w[k], a: w[k + 1], b, g }
}

/// Loop j of those that begin at word k.
#[inline(always)]
pub fn read_loop<const W: usize>(w: &[usize], k: usize, j: usize) -> Loop {
    let first = k + (W + 1) * j;
    Loop { n: w[first], d: read_at::<W>(w, first + 1) }
}

#[inline(always)]
fn push_line<const W: usize>(list: &mut Vec<At>, first: At, l: Loop) {
    let mut p = first;
    for _ in 0..l.n {
        list.push(p);
        p = moved::<W>(p, l.d);
    }
}

fn widened<const W: usize>(old: &[At], l: Loop) -> Vec<At> {
    let mut list = Vec::with_capacity(old.len() * l.n);
    for i in 0..old.len() {
        push_line::<W>(&mut list, old[i], l);
    }
    list
}

/// The places that loops lo..lo + n go through.
#[inline(never)]
pub fn listed<const W: usize>(w: &[usize], k: usize, lo: usize, n: usize, first: At) -> Vec<At> {
    let mut list = Vec::with_capacity(1);
    list.push(first);
    for j in 0..n {
        list = widened::<W>(&list, read_loop::<W>(w, k, lo + j));
    }
    list
}

/// The places stay at one entry of the output.
pub fn check_summed(list: &[At]) {
    for i in 0..list.len() {
        assert!(list[i].out == 0, "a listed loop isn't summed over");
    }
}
