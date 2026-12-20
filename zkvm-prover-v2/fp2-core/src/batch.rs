// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A batch with its requests (KL.Klv.verifyKept). FV.Low.batchProgram lists the program's sections and inputs.
use crate::byte_io::take;
use crate::files::{Batch, Client};
use crate::hash::Digest;
use crate::sections::section;
use crate::value::Val;
use crate::{desk, layout, machine, transcript};

/// The layout's bytes. Only a plan with shared slots takes any, and one with a classifier's prompt has the empty layout.
fn places(given: Option<Vec<u8>>, shared: usize) -> Vec<u8> {
    match given {
        Some(b) => {
            assert!(shared == 1, "this plan takes no layout");
            b
        }
        None => Vec::new(),
    }
}

/// The transcript's first state. The proof begins with 2 bytes of options, the slots' root and 32 free bytes.
fn first_state(describe: &[u8], places: &[u8], weights: &[u8], safeguard: &[u8], proof: &[u8]) -> Digest {
    let mut x = Vec::new();
    x.extend_from_slice(describe);
    x.extend_from_slice(places);
    x.extend_from_slice(&weights[0..96]);
    x.extend_from_slice(&proof[0..66]);
    x.extend_from_slice(&safeguard[0..96]);
    transcript::chain(&[0; 32], b"batch", &x)
}

fn part(x: &[u8], from: usize, to: usize) -> Val {
    let mut v = Vec::new();
    v.extend_from_slice(&x[from..to]);
    Val::Bytes(v)
}

/// A head's root, index and answers.
fn push_head(inputs: &mut Vec<Val>, head: &[u8]) {
    inputs.push(part(head, 96, 128));
    inputs.push(part(head, 128, head.len()));
    inputs.push(part(head, 160, head.len()));
}

fn inputs(proof: Vec<u8>, state: &[u8], weights: &[u8], safeguard: &[u8], entries: &[usize], spans: usize) -> Vec<Val> {
    let mut pos = Vec::new();
    pos.push(66);
    let mut all = Vec::new();
    all.push(Val::Bytes(proof));
    all.push(part(state, 0, state.len()));
    all.push(Val::Numbers(pos));
    push_head(&mut all, weights);
    push_head(&mut all, safeguard);
    all.push(Val::Prime(layout::table(entries, spans, false)));
    all.push(Val::Prime(layout::table(entries, spans, true)));
    all
}

/// The part that all clients share (KL.File.batch). Gives the slots' root, and the program's outputs.
fn shared(program: &[u8], sizes: &[usize], weights: &[u8], safeguard: &[u8], places: &[u8], proof: Vec<u8>) -> (Digest, Vec<Val>) {
    let entries = layout::checked(places, sizes[0], sizes[2], &layout::entries(section(program, 1)));
    let state = first_state(section(program, 2), places, weights, safeguard, &proof);
    assert!(proof[1] != 1, "second attempts aren't supported");
    let root = take::<32>(&proof, 2);
    let length = proof.len();
    let outputs = machine::run(section(program, 3), inputs(proof, &state, weights, safeguard, &entries, sizes[2]));
    let end = outputs[0].transcript();
    assert!(end.pos == length, "the proof has bytes left over");
    assert!(end.from == length, "the last message isn't hashed");
    (root, outputs)
}

fn allowed(sizes: &[usize], c: &Client) {
    assert!(c.prompt[9] as usize <= sizes[4], "the decoding rule doesn't take this temperature");
    assert!(sizes[5 + c.prompt[0] as usize] == 1, "the decoding rule doesn't list this score");
}

fn all_allowed(sizes: &[usize], all: &[Client]) {
    for i in 0..all.len() {
        allowed(sizes, &all[i])
    }
}

/// All but the test of scores and temperatures, which twins do without.
pub fn unlisted(program: &[u8], weights: &[u8], safeguard: &[u8], given: Batch) -> Digest {
    assert!(given.clients.len() + given.veiled.len() > 0, "there is no request");
    let sizes = layout::entries(section(program, 0));
    let (root, outputs) = shared(program, &sizes, weights, safeguard, &places(given.layout, sizes[3]), given.proof);
    let kept = &outputs[1..outputs.len()];
    let (slots, masks, opener) = (sizes[0], sizes[1], section(program, 5));
    desk::clients(slots, masks, &root, section(program, 4), opener, kept, &given.clients);
    desk::veiled(slots, masks, &root, opener, kept, &given.veiled);
    outputs[0].transcript().state
}

/// 'weights' and 'safeguard' are the heads that once::check gave. Gives the batch's name, the transcript's last state.
pub fn check(program: &[u8], weights: &[u8], safeguard: &[u8], given: Batch) -> Digest {
    all_allowed(&layout::entries(section(program, 0)), &given.clients);
    unlisted(program, weights, safeguard, given)
}
