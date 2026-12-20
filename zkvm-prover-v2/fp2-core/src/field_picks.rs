// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The sums of field_digits.rs in the prime field.
use crate::field::F;
use crate::field_digits::{Digits, Rows, pick_totals, subset_totals};
use crate::field_loop::{View, accumulate};

#[inline(always)]
fn residue(x: Digits) -> F {
    let (a, b) = x.number();
    F::of_192(a, b)
}

fn add_totals(out: &mut [F], to: usize, step: usize, rows: usize, totals: &[Digits]) {
    accumulate(out, to, step, rows, move |i, x| x + residue(totals[i]))
}

/// out[to + step i] += the sum over k < len of tables[from + size k + (byte k of row i) % size], for i < rows.
pub fn add_picks(out: &mut [F], to: usize, step: usize, rows: usize, len: usize, size: usize, tables: &[F], from: usize, bytes: Rows) {
    add_totals(out, to, step, rows, &pick_totals(rows, len, size, tables, from, bytes))
}

/// A matrix of bits times a vector: out[to + step i] += the sum of w_b over the set bits b < 8 len of row i, for i < rows.
pub fn add_subsets(out: &mut [F], to: usize, step: usize, rows: usize, len: usize, w: View, bytes: Rows) {
    add_totals(out, to, step, rows, &subset_totals(rows, len, w, bytes))
}
