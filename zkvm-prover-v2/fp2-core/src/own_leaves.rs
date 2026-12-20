// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The instructions of op_client.rs, but for the noise.
use crate::field::F;
use crate::request::{check_text, check_words, clipped, entry, gaps, length};
use crate::value::{Args, Val};

fn all_zero(x: Args, v: usize) -> bool {
    let mut all = true;
    for k in 0..x.which.len() {
        all &= x.get(k).fs()[v].is_zero();
    }
    all
}

fn passes(x: Args, n: usize, v: usize) -> bool {
    assert!(v < n, "a client's claim fails");
    all_zero(x, v)
}

fn first_zero(x: Args, n: usize) -> usize {
    let mut v = 0;
    while !passes(x, n, v) {
        v += 1;
    }
    v
}

fn first(x: Args, n: usize) -> Val {
    let mut out = Vec::new();
    out.push(first_zero(x, n));
    Val::Numbers(out)
}

fn single(n: usize) -> Val {
    let mut out = Vec::new();
    out.push(F::of_usize(n));
    Val::Prime(out)
}

fn same(a: usize, b: usize) -> usize {
    if a == b { 1 } else { 0 }
}

fn spot(slot: usize, n: usize) -> Vec<F> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(F::of_usize(same(i, slot)));
    }
    out
}

fn block(slot: usize, width: usize) -> Val {
    let mut out = Vec::new();
    out.push(slot / width);
    Val::Numbers(out)
}

fn low_byte(slot: usize) -> Val {
    let mut out = Vec::new();
    out.push(slot as u8);
    Val::Bytes(out)
}

fn valid(slot: usize, prompt: &[usize], output: &[usize], w: &[usize]) {
    check_words(prompt, output, w[0]);
    check_text(prompt, output, w[1], w[2]);
    let n = length(prompt, output);
    assert!(n <= w[3], "the text is too long");
    assert!(32 * (slot % w[4]) + n <= w[5], "the text is too long for its slot");
    assert!(slot < w[6], "the slot is no client's");
}

fn shifted(slot: usize, prompt: &[usize], output: &[usize], w: &[usize], t: usize) -> usize {
    let o = 32 * (slot % w[1]);
    if o <= t { entry(prompt, output, w[2], w[3], w[4], t - o) } else { 0 }
}

fn rows(slot: usize, prompt: &[usize], output: &[usize], w: &[usize], n: usize) -> Vec<F> {
    let mut out = Vec::with_capacity(n);
    for t in 0..n {
        out.push(F::of_usize(shifted(slot, prompt, output, w, t)));
    }
    out
}

fn of_request(code: usize, slot: usize, prompt: &[usize], output: &[usize], w: &[usize]) -> Val {
    if code == 2 {
        Val::Prime(spot(slot, w[0]))
    } else if code == 3 {
        valid(slot, prompt, output, w);
        single(0)
    } else if code == 4 {
        single(gaps(prompt[0], output.len()))
    } else if code == 5 {
        single(clipped(prompt[0], output.len()))
    } else if code == 7 {
        block(slot, w[0])
    } else if code == 8 {
        low_byte(slot)
    } else {
        Val::Prime(rows(slot, prompt, output, w, w[0]))
    }
}

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code == 1 { first(x, w[0]) } else { of_request(code, x.get(0).nats()[0], x.get(1).nats(), x.get(2).nats(), w) }
}
