// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! What only long requests in bf16 use. FV/Op/Far.lean says what each instruction means.
use crate::coin_lists::listed;
use crate::ext::E;
use crate::field::{F, P, high, join, low};
use crate::field_small::bit;
use crate::halves::{self, halve, raise};
use crate::op_sum::{constants, nests};
use crate::polys::polys;
use crate::scalar::Scalar;
use crate::third::{G, L};
use crate::third_scalar::{power, times};
use crate::value::{Args, Val};

fn spread<S, R, T: Scalar<S, R, ()>>(data: &[u8], first: usize, n: usize) -> Vec<T> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(T::of(&(), bit(data, first + i) as u128));
    }
    out
}

fn taken<T: Copy>(table: &[T], places: &[usize], first: usize, count: usize, size: usize) -> Vec<T> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let place = places[first + i];
        assert!(place < size);
        out.push(table[place]);
    }
    out
}

/// The instructions that G and L share.
fn within<S, R, T: Scalar<S, R, ()> + halves::Scalar<()>>(code: usize, x: Args, w: &[usize]) -> Vec<T> {
    if code == 1 {
        nests::<S, R, (), T>(&(), x, w)
    } else if code == 9 {
        polys::<S, R, (), T>(&(), x, w)
    } else if code == 2 {
        halve::<S, R, (), T>(&(), T::entries(&(), x.get(0)), T::entries(&(), x.get(1)), w)
    } else if code == 3 {
        raise(&(), T::entries(&(), x.get(0)), w)
    } else if code == 0 {
        constants::<S, R, (), T>(&(), w)
    } else {
        assert!(code == 4, "no such instruction");
        spread::<S, R, T>(x.get(0).bytes(), w[0], w[1])
    }
}

fn pairs(table: &[F], n: usize) -> Vec<G> {
    listed(n, move |i| G::of(join(low(table[2 * i].value()), low(table[2 * i + 1].value()))))
}

fn binary(table: &[G], n: usize) -> Vec<E> {
    listed(n, move |i| E::of(table[i].number()))
}

#[inline(always)]
fn word(number: u128, which: usize) -> u64 {
    if which == 0 { low(number) } else { high(number) }
}

fn words(table: &[G], n: usize) -> Vec<F> {
    listed(n, move |i| F::of_u64(word(table[i / 2].number(), i % 2)))
}

/// That of the integer of least absolute value that a stands for.
#[inline(always)]
fn parity(a: F) -> G {
    let x = a.value();
    if x <= P / 2 { G::of(x % 2) } else { G::of((P - x) % 2) }
}

fn parities(table: &[F], n: usize) -> Vec<G> {
    listed(n, move |i| parity(table[i]))
}

/// That integer.
#[inline(always)]
fn signed(a: F) -> L {
    let x = a.value();
    if x <= P / 2 { L { word: x } } else { L { word: x }.minus(L { word: P }) }
}

fn integers(table: &[F], n: usize) -> Vec<L> {
    listed(n, move |i| signed(table[i]))
}

fn counted(n: usize) -> Vec<L> {
    listed(n, move |i| L { word: i as u128 })
}

fn joined(table: &[F], n: usize) -> Vec<L> {
    listed(n, move |i| signed(table[2 * i + 1]).times_plus(L { word: 0x1_0000_0000_0000_0000 }, signed(table[2 * i])))
}

/// Entry 256 b + d is T^(256^b d).
fn steps() -> Vec<G> {
    let (mut out, mut y) = (Vec::with_capacity(4096), G::of(2));
    for _ in 0..16usize {
        y = push_powers(&mut out, y, 256);
    }
    out
}

fn exp(table: &[G], e: u128) -> G {
    let mut product = table[(e % 256) as usize];
    for b in 1..16 {
        product = times::<_, _, G>(product, table[256 * b + ((e >> (8 * b)) % 256) as usize]);
    }
    product
}

/// A number that takes a to b, modulo 2^127 - 1.
#[inline(always)]
fn gap(a: u128, b: u128) -> u128 {
    if a <= b { b - a } else { b + 0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff - a }
}

/// Most tables go in equal steps, so each power is the one before times that of the step.
fn exps(logs: &[L], table: &[G], n: usize) -> Vec<G> {
    let (mut out, mut last, mut step) = (Vec::with_capacity(n), 0, 0);
    let mut y = G::of(1);
    let mut f = y.factor(1);
    for i in 0..n {
        let e = logs[i].number();
        let d = gap(last, e);
        if d != step {
            f = exp(table, d).factor(64);
        }
        (y, last, step) = (y.scaled(&f), e, d);
        out.push(y);
    }
    out
}

/// Appends y^0, .., y^(n - 1), and gives y^n.
fn push_powers(out: &mut Vec<G>, y: G, n: usize) -> G {
    let (f, mut next) = (y.factor(n), G::of(1));
    for _ in 0..n {
        out.push(next);
        next = next.scaled(&f);
    }
    next
}

/// y^0, .., y^64
fn powers(y: G) -> Vec<G> {
    let mut out = Vec::with_capacity(65);
    push_powers(&mut out, y, 65);
    out
}

#[inline(always)]
fn raised(y: G, ones: &[G], sixty_fours: &[G], e: u128) -> G {
    if e < 4096 { times::<_, _, G>(ones[e as usize % 64], sixty_fours[e as usize / 64]) } else { power::<_, _, G>(y, e) }
}

fn push_raised(out: &mut Vec<G>, y: G, ones: &[G], sixty_fours: &[G], logs: &[L], first: usize, n: usize) {
    for x in 0..n {
        out.push(raised(y, ones, sixty_fours, logs[first + x].word));
    }
}

/// Row r has T^b[r] to the n powers in row r mod period of c.
fn exp_products(b: &[L], c: &[L], table: &[G], rows: usize, n: usize, period: usize) -> Vec<G> {
    let mut out = Vec::with_capacity(rows * n);
    for r in 0..rows {
        let y = exp(table, b[r].number());
        let ones = powers(y);
        push_raised(&mut out, y, &ones, &powers(ones[64]), c, r % period * n, n);
    }
    out
}

fn scaled(logs: &[L], factor: L) -> Vec<L> {
    listed(logs.len(), move |i| L { word: logs[i].times_plus(factor, L { word: 0 }).number() })
}

/// Only a choice: whether the entries seem to be short negative numbers.
fn negative(logs: &[L]) -> bool {
    let mut sum = L { word: 0 };
    for i in 0..logs.len() {
        sum = logs[i].times_plus(L { word: 1 }, sum);
    }
    sum.number() >> 126u32 == 1
}

fn sign(minus: bool) -> L {
    if minus { L { word: 0 }.minus(L { word: 1 }) } else { L { word: 1 } }
}

/// The same, with the sign of c moved to b.
fn signed_products(b: &[L], c: &[L], rows: usize, n: usize, period: usize) -> Vec<G> {
    let factor = sign(negative(c));
    exp_products(&scaled(b, factor), &scaled(c, factor), &steps(), rows, n, period)
}

fn wires(shifts: &[usize], n: usize, q: usize) -> Vec<usize> {
    listed(n, move |s| (s % (q - 1) + shifts[s / (q - 1)]) % q)
}

fn shifted(places: &[usize], n: usize, size: usize, shift: usize) -> Vec<usize> {
    listed(n, move |s| shift + places[s] % size)
}

fn between(code: usize, x: Args, w: &[usize]) -> Val {
    let (source, n) = (x.get(0), w[0]);
    match code {
        32 => Val::Third(pairs(source.fs(), n)),
        33 => Val::Binary(binary(source.gs(), n)),
        34 => Val::Prime(words(source.gs(), n)),
        35 => Val::Third(parities(source.fs(), n)),
        36 => Val::Logs(integers(source.fs(), n)),
        37 => Val::Logs(joined(source.fs(), n)),
        38 => Val::Third(exps(source.ls(), &steps(), n)),
        39 => Val::Numbers(wires(source.nats(), n, w[1])),
        40 => Val::Prime(taken(source.fs(), x.get(1).nats(), w[1], n, w[2])),
        41 => Val::Third(taken(source.gs(), x.get(1).nats(), w[1], n, w[2])),
        42 => Val::Numbers(shifted(source.nats(), n, w[1], w[2])),
        43 => Val::Binary(crate::switch::images(source.es(), x.get(1).gs(), n)),
        44 => Val::Binary(crate::switch::composed(source.es(), x.get(1).gs(), x.get(2).es(), n)),
        45 => Val::Third(signed_products(source.ls(), x.get(1).ls(), n, w[1], w[2])),
        46 => Val::Logs(counted(n)),
        _ => panic!("no such instruction"),
    }
}

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code < 16 {
        Val::Third(within::<_, _, G>(code, x, w))
    } else if code < 32 {
        Val::Logs(within::<_, _, L>(code - 16, x, w))
    } else {
        between(code, x, w)
    }
}

#[cfg(test)] #[path = "../tests/op_far.rs"] mod tests;
