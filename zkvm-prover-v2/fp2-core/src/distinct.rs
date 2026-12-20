// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Lists of places without their repeats. A table of chains, by the low bits of a place, stands in for sorting.

/// Follows a chain from entry e, counted from 1, to the one that holds the key. Gives 0 at the chain's end.
#[inline(always)]
fn seek(seen: &[usize], next: &[usize], mut e: usize, key: usize) -> usize {
    while e != 0 && seen[e - 1] != key {
        e = next[e - 1];
    }
    e
}

/// Any mask would be right. This one leaves three chains in four empty.
#[inline(always)]
fn mask_for(n: usize) -> usize {
    (u64::MAX >> (4 * n as u64 + 1).leading_zeros()) as usize
}

/// The different values of place / K in the order in which they first come, and the rank of each place's among them.
#[inline(always)]
pub fn firsts<const K: usize>(places: &[usize]) -> (Vec<usize>, Vec<usize>) {
    let n = places.len();
    let mask = mask_for(n);
    let mut heads = vec![0usize; mask + 1];
    let (mut seen, mut next, mut ranks) = (Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n));
    for i in 0..n {
        let key = places[i] / K;
        let head = heads[key & mask];
        let e = seek(&seen, &next, head, key);
        if e == 0 {
            ranks.push(seen.len());
            seen.push(key);
            next.push(head);
            let count = seen.len();
            heads[key & mask] = count;
        } else {
            ranks.push(e - 1);
        }
    }
    (seen, ranks)
}

/// The different places in the order in which they last come, and the rank of each place among them.
pub fn lasts(all: &[usize]) -> (Vec<usize>, Vec<usize>) {
    let (seen, turned) = firsts::<1>(&reversed(all));
    let mut ranks = Vec::with_capacity(turned.len());
    for i in 0..turned.len() {
        ranks.push(seen.len() - 1 - turned[turned.len() - 1 - i]);
    }
    (reversed(&seen), ranks)
}

fn reversed(list: &[usize]) -> Vec<usize> {
    let mut out = Vec::with_capacity(list.len());
    for i in 0..list.len() {
        out.push(list[list.len() - 1 - i]);
    }
    out
}
