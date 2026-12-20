// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Exact sums of 128-bit words that bytes or bits pick. No modulus comes in, so they serve any prime.
use crate::field::{F, high, join, low};
use crate::field_loop::{View, place};
use crate::simd::{Q, add4, all_four, four};

/// A number in four digits of 32 bits, which are added without carries, by one vector instruction.
#[derive(Clone, Copy)]
pub struct Digits {
    x: Q,
}

const BASE: u64 = 4294967296;

impl Digits {
    #[inline(always)]
    fn of(x: u128) -> Digits {
        Digits { x: four(low(x) % BASE, low(x) / BASE, high(x) % BASE, high(x) / BASE) }
    }

    #[inline(always)]
    fn plus(self, x: Digits) -> Digits {
        Digits { x: add4(self.x, x.x) }
    }

    /// The number's low 128 bits, and the rest.
    #[inline(always)]
    pub fn number(self) -> (u128, u64) {
        let (a, b, c, d) = all_four(self.x);
        let b = b.wrapping_add(a / BASE);
        let c = c.wrapping_add(b / BASE);
        let d = d.wrapping_add(c / BASE);
        (join(a % BASE + b % BASE * BASE, c % BASE + d % BASE * BASE), d / BASE)
    }
}

fn zeros(n: usize) -> Vec<Digits> {
    vec![Digits { x: four(0, 0, 0, 0) }; n]
}

/// Byte k of row i is data[first + stride i + k].
#[derive(Clone, Copy)]
pub struct Rows<'a> {
    pub data: &'a [u8],
    pub first: usize,
    pub stride: usize,
}

/// Each of the row's bytes has its own table, and a byte x picks entry x / unit % size.
#[inline(always)]
fn row_picks(mut total: Digits, n: usize, unit: usize, size: usize, tables: &[Digits], row: &[u8]) -> Digits {
    for k in 0..n {
        total = total.plus(tables[place(row[k] as usize / unit % size, size, k)]);
    }
    total
}

/// For n bytes of each row, from its byte 'skip' on.
#[inline(always)]
fn rows_picks(totals: &mut [Digits], n: usize, unit: usize, size: usize, tables: &[Digits], bytes: Rows, skip: usize) {
    assert!(size * n <= tables.len());
    let mut first = bytes.first + skip;
    for i in 0..totals.len() {
        totals[i] = row_picks(totals[i], n, unit, size, tables, &bytes.data[first..first + n]);
        first += bytes.stride;
    }
}

/// The same, but that the loop for 16 bytes is unrolled.
#[inline(always)]
fn some_picks(totals: &mut [Digits], n: usize, unit: usize, size: usize, tables: &[Digits], bytes: Rows, skip: usize) {
    if n == 16 { rows_picks(totals, 16, unit, size, tables, bytes, skip) } else { rows_picks(totals, n, unit, size, tables, bytes, skip) }
}

/// The same, compiled for each of the common sizes.
#[inline(never)]
fn picks(totals: &mut [Digits], n: usize, unit: usize, size: usize, tables: &[Digits], bytes: Rows, skip: usize) {
    if (unit == 1) & (size == 256) {
        some_picks(totals, n, 1, 256, tables, bytes, skip)
    } else if (unit == 1) & (size == 64) {
        some_picks(totals, n, 1, 64, tables, bytes, skip)
    } else if (unit == 1) & (size == 16) {
        some_picks(totals, n, 1, 16, tables, bytes, skip)
    } else if (unit == 16) & (size == 16) {
        some_picks(totals, n, 16, 16, tables, bytes, skip)
    } else {
        rows_picks(totals, n, unit, size, tables, bytes, skip)
    }
}

fn spread(tables: &mut [Digits], words: &[F]) {
    for i in 0..words.len() {
        tables[i] = Digits::of(words[i].0);
    }
}

/// 16 tables at a time, for the cache.
fn all_picks(totals: &mut [Digits], len: usize, size: usize, words: &[F], from: usize, bytes: Rows, tables: &mut [Digits]) {
    let mut done = 0;
    while done < len {
        let n = (len - done).min(16);
        let first = from + size * done;
        spread(tables, &words[first..first + size * n]);
        picks(totals, n, 1, size, tables, bytes, done);
        done += n;
    }
}

/// For each i < rows, the sum over k < len of words[from + size k + (byte k of row i) % size]. It is fast for the
/// sizes 16, 64 and 256.
pub fn pick_totals(rows: usize, len: usize, size: usize, words: &[F], from: usize, bytes: Rows) -> Vec<Digits> {
    assert!(len <= 268435456);
    let mut totals = zeros(rows);
    all_picks(&mut totals, len, size, words, from, bytes, &mut zeros(size * len.min(16)));
    totals
}

/// tables[to + n + i] = tables[to + i] + c, for i < n.
#[inline(always)]
fn extend(tables: &mut [Digits], to: usize, n: usize, c: Digits) {
    let above = to + n;
    for i in 0..n {
        tables[above + i] = tables[to + i].plus(c);
    }
}

/// 2^bits entries from tables[to] on. Entry i is the sum of w_(skip + b) over the bits b that i has.
fn subset_table(tables: &mut [Digits], to: usize, bits: usize, w: View, skip: usize) {
    tables[to] = Digits::of(0);
    let mut n = 1;
    for b in 0..bits {
        extend(tables, to, n, Digits::of(w.entry(skip + b).0));
        n *= 2;
    }
}

#[inline(never)]
fn subset_tables(tables: &mut [Digits], n: usize, bits: usize, size: usize, w: View, skip: usize) {
    for k in 0..n {
        subset_table(tables, size * k, bits, w, skip + 8 * k);
    }
}

/// For so many bits of each byte, from bit 'lowest' on. unit is 2^lowest and size is 2^bits.
fn add_part(totals: &mut [Digits], len: usize, w: View, bytes: Rows, lowest: usize, unit: usize, bits: usize, size: usize, tables: &mut [Digits]) {
    let mut done = 0;
    while done < len {
        let n = (len - done).min(16);
        subset_tables(tables, n, bits, size, w, 8 * done + lowest);
        picks(totals, n, unit, size, tables, bytes, done);
        done += n;
    }
}

/// Few rows take four bits at a time, many eight.
fn add_parts(totals: &mut [Digits], len: usize, w: View, bytes: Rows) {
    if totals.len() < 200 {
        add_part(totals, len, w, bytes, 0, 1, 4, 16, &mut zeros(256));
        add_part(totals, len, w, bytes, 4, 16, 4, 16, &mut zeros(256))
    } else {
        add_part(totals, len, w, bytes, 0, 1, 8, 256, &mut zeros(256 * len.min(16)))
    }
}

/// For each i < rows, the sum of the words w_b over the set bits b < 8 len of row i.
pub fn subset_totals(rows: usize, len: usize, w: View, bytes: Rows) -> Vec<Digits> {
    assert!(len <= 268435456);
    let mut totals = zeros(rows);
    add_parts(&mut totals, len, w, bytes);
    totals
}
