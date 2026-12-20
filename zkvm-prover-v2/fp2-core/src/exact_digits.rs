// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The digits of the integers that elements stand for (KL.digitOf). An integer n is held as n + 2^127.
use crate::field::F;

/// The odd number under 2^126 that a stands for (KL.oddPart), or else the integer nearest to 0.
fn raised(a: F, odd: bool) -> u128 {
    let v = a.value();
    if odd {
        v % 0x4000_0000_0000_0000_0000_0000_0000_0000 / 2 * 2 + 0x8000_0000_0000_0000_0000_0000_0000_0001
    } else if v <= 170141183460469231731687303696556752896 {
        v + 0x8000_0000_0000_0000_0000_0000_0000_0000
    } else {
        v - 170141183460469231731687303677229400065 // p - 2^127
    }
}

/// The digits of one integer, which lie from -offset on. 'refill' is 2^127 - 2^127 / base.
#[inline(always)]
fn spell(out: &mut Vec<F>, first: u128, base: u128, offset: u128, refill: u128, count: usize) {
    let mut u = first;
    for _ in 0..count {
        let x = u + offset;
        out.push(F(x % base) - F(offset));
        u = x / base + refill;
    }
}

#[inline(always)]
fn spelled(table: &[F], n: usize, base: u128, offset: u128, refill: u128, count: usize, odd: bool) -> Vec<F> {
    let mut out = Vec::with_capacity(n * count);
    for i in 0..n {
        spell(&mut out, raised(table[i], odd), base, offset, refill, count);
    }
    out
}

fn offset_of(base: u128, signed: bool) -> u128 {
    if signed { base / 2 } else { 0 }
}

/// Entry count i + j is digit j of entry i < n.
pub fn digits(table: &[F], n: usize, width: usize, count: usize, signed: bool, odd: bool) -> Vec<F> {
    assert!(0 < width, "digits without bits");
    assert!(width < 128, "digits of too many bits");
    let base = 1u128 << width;
    let top = 0x8000_0000_0000_0000_0000_0000_0000_0000;
    spelled(table, n, base, offset_of(base, signed), top - top / base, count, odd)
}

#[cfg(test)] #[path = "../tests/exact_digits.rs"] mod tests;
