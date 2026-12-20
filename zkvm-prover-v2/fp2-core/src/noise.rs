// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A client's leaf D times a vector (FV.Op.Noise). The vector comes in two factors: weight v is high[v / low.len()] low[v % low.len()].
use crate::coin_lists::listed;
use crate::field::F;
use crate::field_loop::accumulate;
use crate::field_vec::zeros;
use crate::hash::Digest;
use crate::noise_run::{noise_at, weighed, weights};
use crate::par::map;
use crate::simd::{Table, Weights};
use crate::value::{Args, Val};

fn scaled(values: &[usize], from: usize, temperature: usize) -> Table {
    let mut table = [0u16; 65536];
    for i in 0..65536 {
        let x = values[from + i] * temperature / 256;
        assert!(x < 32768, "noise past 15 bits");
        table[i] = x as u16;
    }
    table
}

/// The bytes of the prompt's words 1 to 8.
fn seed_of(prompt: &[usize]) -> Digest {
    let mut seed = [0u8; 32];
    for i in 0..32 {
        let word = prompt[1 + i / 4] as u64;
        assert!(word <= 0xffff_ffff);
        seed[i] = (word >> (8 * (i % 4))) as u8;
    }
    seed
}

fn vanishes(w: &[F]) -> bool {
    for v in 0..w.len() {
        if !w[v].is_zero() {
            return false;
        }
    }
    true
}

/// Entry k is the sum of the first k weights.
fn running(w: &[F]) -> Vec<F> {
    let (mut sums, mut sum) = (Vec::with_capacity(w.len() + 1), F(0));
    sums.push(sum);
    for v in 0..w.len() {
        sum = sum + w[v];
        sums.push(sum);
    }
    sums
}

/// The rows first, .., first + n - 1 of a reply's noise.
#[derive(Clone, Copy)]
struct Rows<'a> { table: &'a Table, seed: &'a Digest, first: usize, n: usize }

/// out[i] += f times the weighed noise of row i in this run of tokens.
#[inline(never)]
fn add_run(out: &mut [F], r: Rows, digits: &Weights, f: F, run: usize) {
    accumulate(out, 0, 1, r.n, move |i, x| f.mul_add(weighed(r.table, r.seed, r.first + i, run, digits), x))
}

/// The same for the runs from + step h, with the factors high[h], where 16 k <= h < 16 k + 16.
fn share(r: Rows, digits: &Weights, high: &[F], from: usize, step: usize, k: usize) -> Vec<F> {
    let mut out = zeros(r.n);
    for h in 16 * k..least(16 * k + 16, high.len()) {
        add_run(&mut out, r, digits, high[h], from + step * h);
    }
    out
}

fn add_table(out: &mut [F], to: usize, n: usize, table: &[F]) {
    accumulate(out, to, 1, n, move |i, x| x + table[i])
}

/// For all h, from out[to] on.
fn add_part(out: &mut [F], to: usize, r: Rows, digits: &Weights, high: &[F], from: usize, step: usize) {
    let shares = map((high.len() + 15) / 16, move |k| share(r, digits, high, from, step, k));
    for k in 0..shares.len() {
        add_table(out, to, r.n, &shares[k]);
    }
}

/// Token 128 (from + parts h) + l has the weight high[h] low[l].
fn add_blocks(out: &mut [F], to: usize, r: Rows, high: &[F], low: &[F], from: usize) {
    let parts = (low.len() + 127) / 128;
    for part in 0..parts {
        if !vanishes(&low[128 * part..least(128 * part + 128, low.len())]) {
            add_part(out, to, r, &weights(low, part), high, from + part, parts);
        }
    }
}

/// out[to + i] += the sum of weight v times the noise of row i at v, over v < n.
fn add_noise(out: &mut [F], to: usize, r: Rows, high: &[F], low: &[F], n: usize) {
    if low.len() % 128 == 0 {
        let (h, l) = (n / low.len(), n % low.len());
        add_blocks(out, to, r, &high[0..h], low, 0);
        add_blocks(out, to, r, &high[h..least(h + 1, high.len())], &low[0..l], low.len() / 128 * h)
    } else {
        add_blocks(out, to, r, &[F(1)], &laid(high, low, n), 0)
    }
}

fn least(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

/// The sum of the first n weights, from the running sums of their two factors.
fn before(high_sums: &[F], low_sums: &[F], width: usize, n: usize) -> F {
    let (h, l) = (n / width, n % width);
    let whole = high_sums[h] * low_sums[width];
    if l == 0 { whole } else { whole + (high_sums[h + 1] - high_sums[h]) * low_sums[l] }
}

/// The weights before the row's next token, which win a tie.
fn add_ties(out: &mut [F], to: usize, high_sums: &[F], low_sums: &[F], width: usize, n: usize, output: &[usize]) {
    accumulate(out, to, 1, output.len(), move |i, x| x + before(high_sums, low_sums, width, least(output[i], n)))
}

/// Takes off that token's own noise times all weights.
fn add_own(out: &mut [F], to: usize, r: Rows, all: F, output: &[usize]) {
    accumulate(out, to, 1, r.n, move |i, x| x - F::of_u64(noise_at(r.table, r.seed, r.first + i, output[i])) * all)
}

/// The first n weights.
fn laid(high: &[F], low: &[F], n: usize) -> Vec<F> {
    listed(n, move |v| high[v / low.len()] * low[v % low.len()])
}

/// For the rows from 'first' on, whose next tokens these are.
fn add_leads(out: &mut [F], to: usize, first: usize, words: &[usize], prompt: &[usize], output: &[usize], high: &[F], low: &[F], n: usize) {
    let temperature = prompt[9];
    let (high_sums, low_sums): (&[F], &[F]) = (&running(high), &running(low));
    add_ties(out, to, high_sums, low_sums, low.len(), n, output);
    if temperature != 0 {
        let r = Rows { table: &scaled(words, 5, temperature), seed: &seed_of(prompt), first, n: output.len() };
        add_own(out, to, r, before(high_sums, low_sums, low.len(), n), output);
        add_noise(out, to, r, high, low, n);
    }
}

/// How many of n entries from 'to' on lie under this place.
fn under(place: usize, to: usize, n: usize) -> usize {
    least(place - least(place, to), n)
}

/// For those that lie in out, from the place on that the last word names.
fn add_some(out: &mut [F], start: usize, words: &[usize], prompt: &[usize], output: &[usize], high: &[F], low: &[F], n: usize) {
    let first = prompt.len() - 11;
    let to = start + first;
    let from = if words.len() > 65541 { words[65541] } else { 0 };
    let (skip, end) = (under(from, to, output.len()), under(out.len(), to, output.len()));
    if skip < end {
        add_leads(out, to + skip, first + skip, words, prompt, &output[skip..end], high, low, n)
    }
}

pub fn times(x: Args, w: &[usize]) -> Val {
    let (columns, vocabulary) = (w[1], w[2]);
    assert!(vocabulary <= columns);
    let high = x.get(3).fs();
    let width = w[4];
    assert!(width > 0);
    let low = &x.get(4).fs()[0..width];
    let mut out = zeros(w[0]);
    if !vanishes(high) {
        add_some(&mut out, 32 * (x.get(0).nats()[0] % w[3]), w, x.get(1).nats(), x.get(2).nats(), high, low, vocabulary);
    }
    Val::Prime(out)
}

#[cfg(test)] #[path = "../tests/noise.rs"] mod tests;
