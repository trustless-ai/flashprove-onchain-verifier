// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The claims on a client's reply and on its bits (KL.File.Tests). 'kept' is what the batch's program gave for them.
use crate::sections::section;
use crate::value::{Transcript, Val};

fn widened(words: &[u32]) -> Vec<usize> {
    let mut out = Vec::with_capacity(words.len());
    for i in 0..words.len() {
        out.push(words[i] as usize);
    }
    out
}

fn copy(v: &Val) -> Val {
    match v {
        Val::Prime(a) => Val::Prime(a.to_vec()),
        Val::Bytes(a) => Val::Bytes(a.to_vec()),
        Val::Transcript(t) => Val::Transcript(Box::new(Transcript { state: t.state, from: t.from, pos: t.pos, got: t.got.to_vec() })),
        _ => panic!("neither a table nor a seed"),
    }
}

fn with_copies(mut inputs: Vec<Val>, kept: &[Val], n: usize) -> Vec<Val> {
    for i in 0..n {
        inputs.push(copy(&kept[i]));
    }
    inputs
}

/// The first value that passes the program's claims. The code's first section has a byte for each kept value that it reads.
fn answer(code: &[u8], kept: &[Val], slot: usize, masks: &[u8], prompt: Vec<usize>, output: Vec<usize>) -> usize {
    let mut number = Vec::new();
    number.push(slot);
    let mut inputs = Vec::new();
    inputs.push(Val::Numbers(number));
    inputs.push(Val::Numbers(prompt));
    inputs.push(Val::Numbers(output));
    inputs.push(Val::Bytes(masks.to_vec()));
    let outputs = crate::machine::run(section(code, 1), with_copies(inputs, kept, section(code, 0).len()));
    outputs[0].nats()[0]
}

pub fn holds(code: &[u8], kept: &[Val], slot: usize, masks: &[u8], prompt: &[u32], output: &[u32]) {
    answer(code, kept, slot, masks, widened(prompt), widened(output));
}

pub fn bits(code: &[u8], kept: &[Val], slot: usize, masks: &[u8]) -> usize {
    answer(code, kept, slot, masks, Vec::new(), Vec::new())
}
