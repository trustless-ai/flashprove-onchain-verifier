// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Sums of the entries that bits or bytes pick. FV/Op/Bits.lean says what each instruction means.
use crate::ext::E;
use crate::field::F;
use crate::field_digits::Rows;
use crate::field_loop::view;
use crate::field_picks::{add_picks, add_subsets};
use crate::field_small::bit;
use crate::value::{Args, Val};

fn weigh(data: &[u8], weights: &[F], first: usize, stride: usize, rows: usize, len: usize) -> Val {
    let mut out = vec![F(0); rows];
    add_subsets(&mut out, 0, 1, rows, len, view(weights, 0, 1), Rows { data, first, stride });
    Val::Prime(out)
}

fn picks(data: &[u8], tables: &[F], first: usize, stride: usize, rows: usize, len: usize, size: usize, start: usize) -> Val {
    let mut out = vec![F(0); rows];
    add_picks(&mut out, 0, 1, rows, len, size, tables, start, Rows { data, first, stride });
    Val::Prime(out)
}

fn prime_bits(data: &[u8], first: usize, n: usize) -> Val {
    let mut out = vec![F(0); n];
    crate::field_loop::update(&mut out, 0, n, move |i, _| F(bit(data, first + i) as u128));
    Val::Prime(out)
}

fn binary_bits(data: &[u8], first: usize, n: usize) -> Val {
    let mut out = vec![E::zero(); n];
    crate::ext_loop::update(&mut out, 0, n, move |i, _| E::count(bit(data, first + i)));
    Val::Binary(out)
}

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    let data = x.get(0).bytes();
    if code == 0 {
        weigh(data, x.get(1).fs(), w[0], w[1], w[2], w[3])
    } else if code == 1 {
        picks(data, x.get(1).fs(), w[0], w[1], w[2], w[3], w[4], w[5])
    } else if code == 2 {
        prime_bits(data, w[0], w[1])
    } else {
        binary_bits(data, w[0], w[1])
    }
}

#[cfg(test)] #[path = "../tests/op_bits.rs"] mod tests;
