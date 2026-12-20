// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Numbers in as few bytes as they need (FV.Low.Encode.digits): digits in base 64 from 192 on, then a last one in base 192.

fn long_number(code: &[u8], start: usize) -> (usize, usize) {
    let mut high = 0;
    let mut pos = start;
    loop {
        let b = code[pos] as usize;
        pos += 1;
        if b < 192 {
            return (192 * high + b, pos);
        }
        high = 64 * high + (b - 192);
    }
}

/// The number at pos, and the position behind it.
#[inline(always)]
pub fn number(code: &[u8], pos: usize) -> (usize, usize) {
    let b = code[pos] as usize;
    if b < 192 { (b, pos + 1) } else { long_number(code, pos) }
}

/// Reads n numbers into the start of the buffer, and gives the position behind them.
#[inline(always)]
pub fn fill(buffer: &mut [usize], n: usize, code: &[u8], start: usize) -> usize {
    let mut pos = start;
    for i in 0..n {
        let (x, next) = number(code, pos);
        buffer[i] = x;
        pos = next;
    }
    pos
}

/// The same, with each number's entry of the table.
#[inline(always)]
pub fn look_up(buffer: &mut [usize], n: usize, code: &[u8], start: usize, table: &[usize]) -> usize {
    let mut pos = start;
    for i in 0..n {
        let (x, next) = number(code, pos);
        buffer[i] = table[x];
        pos = next;
    }
    pos
}

fn push_run(all: &mut Vec<usize>, first: usize, n: usize) {
    for i in 0..n {
        all.push(first + i);
    }
}

/// A run has the place of its base, the distance from it, and its length.
pub fn spread(bases: &[usize], runs: &[usize]) -> Vec<usize> {
    let mut all = Vec::new();
    for r in 0..runs.len() / 3 {
        push_run(&mut all, bases[runs[3 * r]] + runs[3 * r + 1], runs[3 * r + 2]);
    }
    all
}

/// A length, and so many numbers.
pub fn list(code: &[u8], start: usize) -> (Vec<usize>, usize) {
    let (n, pos) = number(code, start);
    let mut all = vec![0; n];
    let next = fill(&mut all, n, code, pos);
    (all, next)
}

#[cfg(test)] #[path = "../tests/numbers.rs"] mod tests;
