// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Where requests begin when they share slots (KL.Klv.Papers.Fits and under).
use crate::field::F;

pub fn entry(b: &[u8], o: usize) -> usize {
    b[o] as usize + 256 * (b[o + 1] as usize + 256 * (b[o + 2] as usize + 256 * b[o + 3] as usize))
}

/// The numbers of four bytes each (Papers.entries).
pub fn entries(b: &[u8]) -> Vec<usize> {
    let n = b.len() / 4;
    let mut out = Vec::with_capacity(n);
    for j in 0..n {
        out.push(entry(b, 4 * j));
    }
    out
}

fn check_entry(e: &[usize], j: usize, spans: usize, least: &[usize]) {
    let span = j % spans;
    let x = e[j];
    assert!(least[span] <= x, "a request is too long for its place");
    if x != span {
        assert!(span > 0, "a slot doesn't begin with a request");
        assert!(x == e[j - 1], "a span belongs to no request");
    }
}

fn check_entries(e: &[usize], spans: usize, least: &[usize]) {
    for j in 0..e.len() {
        check_entry(e, j, spans, least);
    }
}

/// The entries of a layout that fits. With no spans it is empty.
pub fn checked(b: &[u8], slots: usize, spans: usize, least: &[usize]) -> Vec<usize> {
    let e = entries(b);
    check_entries(&e, spans, least);
    if spans == 0 {
        assert!(b.len() == 0, "the layout should be empty");
    } else {
        assert!(b.len() == 4 * slots, "the layout has the wrong length");
    }
    e
}

fn place(e: &[usize], j: usize, spans: usize, depth: bool) -> usize {
    if depth { j % spans - e[j] } else { e[j] }
}

/// A row of spans entries for each of e, with a 1 at the request's first span, or at the distance from it.
pub fn table(e: &[usize], spans: usize, depth: bool) -> Vec<F> {
    let mut out = vec![F(0); e.len() * spans];
    for j in 0..e.len() {
        let s = place(e, j, spans, depth);
        assert!(s < spans);
        out[j * spans + s] = F(1);
    }
    out
}

#[cfg(test)] #[path = "../tests/layout.rs"] mod tests;
