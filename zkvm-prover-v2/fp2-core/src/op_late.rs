// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Arithmetic modulo a late prime. FV/Op/Late.lean says what each instruction means.
use crate::coin_lists::listed;
use crate::field::{F, P};
use crate::field_digits::{Digits, Rows, pick_totals};
use crate::field_small::bit;
use crate::halves::{halve, raise};
use crate::op_sum::{constants, nests};
use crate::polys::polys;
use crate::residue::{Factor, Modulus, Q, Total, begin};
use crate::value::{Args, Val};

#[inline(always)]
fn whole(m: &Modulus, radix: &Factor, x: u128) -> Q {
    if x < P / 4 { m.scaled(radix, Q(x), Q(0)) } else { m.of(x) }
}

/// The integer of least absolute value that a stands for.
#[inline(always)]
fn signed(m: &Modulus, radix: &Factor, a: F) -> Q {
    let x = a.value();
    if x <= P / 2 { whole(m, radix, x) } else { m.minus(Q(0), whole(m, radix, P - x)) }
}

/// Adds the same times weight / 2^128. Most limbs are 0.
#[inline(always)]
fn add_limb(m: &Modulus, total: Total, limb: F, weight: Q) -> Total {
    if limb.0 == 0 {
        return total;
    }
    let x = limb.value();
    if x <= P / 2 { m.more(total, Q(x), weight) } else { m.more(total, Q(P - x), m.minus(Q(0), weight)) }
}

fn joined(m: &Modulus, table: &[F], first: usize, weights: &[Q]) -> Total {
    let mut total = begin(Q(0));
    for j in 0..weights.len() {
        total = add_limb(m, total, table[first + j], weights[j]);
    }
    total
}

fn all_joined(m: &Modulus, table: &[F], rows: usize, stride: usize, weights: &[Q]) -> Vec<Q> {
    listed(rows, move |i| m.finish(joined(m, table, stride * i, weights)))
}

fn weights(m: &Modulus, first: Q, base: Q, n: usize) -> Vec<Q> {
    let (mut out, mut x) = (Vec::with_capacity(n), first);
    for _ in 0..n {
        out.push(x);
        x = m.times(x, base);
    }
    out
}

fn limbs(m: &Modulus, table: &[F], rows: usize, stride: usize, n: usize) -> Vec<Q> {
    if n == 1 {
        let radix = &m.prepare(m.radix(), rows);
        listed(rows, move |i| signed(m, radix, table[stride * i]))
    } else {
        all_joined(m, table, rows, stride, &weights(m, m.radix(), m.of(0x1_0000_0000_0000_0000), n))
    }
}

/// x / 2^128, which has the word x.
#[inline(always)]
fn word(m: &Modulus, x: u128) -> Q {
    if x / 2 < m.q { m.plus(Q(x), Q(0)) } else { Q(m.value(m.of(x))) }
}

#[inline(always)]
fn signed_word(m: &Modulus, a: F) -> Q {
    let x = a.value();
    if x <= P / 2 { word(m, x) } else { m.minus(Q(0), word(m, P - x)) }
}

fn shrunk(m: &Modulus, table: &[F], n: usize) -> Vec<Q> {
    listed(n, move |i| signed_word(m, table[i]))
}

fn scales(m: &Modulus) -> Vec<Q> {
    listed(2, move |i| if i == 0 { Q(1) } else { m.radix() })
}

fn spread(m: &Modulus, data: &[u8], first: usize, n: usize) -> Vec<Q> {
    let one = m.of(1);
    listed(n, move |i| Q(one.0 * bit(data, first + i) as u128))
}

/// The residue that an exact sum of words stands for.
#[inline(always)]
fn reduced(m: &Modulus, radix: &Factor, x: Digits) -> Q {
    let (low, top) = x.number();
    m.product(radix, Q(m.value(Q(low)) + top as u128))
}

fn all_reduced(m: &Modulus, totals: &[Digits], rows: usize) -> Vec<Q> {
    let radix = &m.prepare(m.radix(), rows);
    listed(rows, move |i| reduced(m, radix, totals[i]))
}

fn words(table: &[Q]) -> Vec<F> {
    listed(table.len(), move |i| F(table[i].0))
}

fn picks(m: &Modulus, data: &[u8], tables: &[Q], w: &[usize]) -> Vec<Q> {
    let (first, stride, rows, len, size, start) = (w[0], w[1], w[2], w[3], w[4], w[5]);
    all_reduced(m, &pick_totals(rows, len, size, &words(tables), start, Rows { data, first, stride }), rows)
}

/// The number of a, or of 2^128 a.
#[inline(always)]
fn number(m: &Modulus, a: Q, grown: bool) -> u128 {
    if grown {
        assert!(a.0 < m.q, "not a residue");
        a.0
    } else {
        m.value(a)
    }
}

fn lifted(m: &Modulus, table: &[Q], n: usize, grown: bool) -> Vec<F> {
    listed(n, move |i| F(number(m, table[i], grown)))
}

fn half(m: &Modulus) -> Vec<Q> {
    listed(1, move |_| m.of(m.q / 2 + 1))
}

/// The instructions that give residues.
#[inline(always)]
fn residues(m: &Modulus, code: usize, x: Args, w: &[usize]) -> Vec<Q> {
    if code == 1 {
        nests::<_, _, _, Q>(m, x, w)
    } else if code == 9 {
        polys::<_, _, _, Q>(m, x, w)
    } else if code == 2 {
        halve(m, x.get(0).rs(m.q), x.get(1).rs(m.q), w)
    } else if code == 5 {
        limbs(m, x.get(0).fs(), w[0], w[1], w[2])
    } else if code == 3 {
        raise(m, x.get(0).rs(m.q), w)
    } else if code == 0 {
        constants::<_, _, _, Q>(m, w)
    } else if code == 4 {
        spread(m, x.get(0).bytes(), w[0], w[1])
    } else if code == 10 {
        picks(m, x.get(0).bytes(), x.get(1).rs(m.q), w)
    } else if code == 11 {
        shrunk(m, x.get(0).fs(), w[0])
    } else if code == 12 {
        scales(m)
    } else {
        assert!(code == 7, "no such instruction");
        half(m)
    }
}

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code == 8 {
        let odd = 2 * (x.get(0).fs()[0].value() % 0x4000_0000_0000_0000_0000_0000_0000_0000 / 2) + 1;
        Val::Late(Modulus::new(odd), Vec::new())
    } else {
        let m = x.get(0).modulus();
        let rest = Args { registers: x.registers, shared: x.shared, which: &x.which[1..x.which.len()] };
        if code == 6 { Val::Prime(lifted(m, rest.get(0).rs(m.q), w[0], w[1] == 1)) } else { Val::Late(*m, residues(m, code, rest, w)) }
    }
}

#[cfg(test)] #[path = "../tests/op_late.rs"] mod tests;
