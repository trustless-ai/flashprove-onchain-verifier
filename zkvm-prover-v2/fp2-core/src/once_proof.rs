// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A one-time proof or a link (KL.File.first).
use crate::byte_io::take;
use crate::field::F;
use crate::field_bytes::take_128;
use crate::hash::{Digest, tagged};
use crate::sections::section;
use crate::transcript::start;
use crate::tree_leaves::Rule;
use crate::trees::{Shape, opening};
use crate::value::Val;

pub fn single<T>(x: T) -> Vec<T> {
    let mut v = Vec::new();
    v.push(x);
    v
}

pub fn joined(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

pub fn part(a: &[u8], place: usize, n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&a[place..place + n]);
    v
}

/// KL.File.unsealed. Gives the seal's leaf (the anchor's root, the sample and the answers) and the position behind it.
fn unsealed(proof: &[u8], pos: usize, rows: usize, seal: &Digest, label: &[u8], frame: &[u8]) -> (Vec<u8>, usize) {
    let leaf_length = 64 + 32 * rows;
    let end = opening(proof, pos, &Shape { leaves: 1, leaf_length, rule: Rule::Salted(0, false), fours: false }, seal, single(0));
    let leaf = part(proof, pos + 32, leaf_length);
    let state = start(label, &joined(&part(&leaf, 0, 32), frame));
    let sample: Digest = take(&leaf, 32);
    assert!(tagged(&joined(&state, &[0; 8]), 3) == sample, "the seal has the wrong sample");
    (leaf, end)
}

/// The n elements at this place are the table's, each as its least residue.
fn written(front: &[u8], place: usize, n: usize, table: &[F]) {
    for j in 0..n {
        assert!(take_128(front, place + 16 * j) == table[j].value(), "the index isn't the one that the proof gives");
    }
}

fn inputs(proof: Vec<u8>, state: &Digest, pos: usize, seal: &Digest, leaf: &[u8]) -> Vec<Val> {
    let mut v = Vec::new();
    v.push(Val::Bytes(proof));
    v.push(Val::Bytes(part(state, 0, 32)));
    v.push(Val::Numbers(single(pos)));
    v.push(Val::Bytes(part(leaf, 0, 32)));
    v.push(Val::Bytes(part(seal, 0, 32)));
    v.push(Val::Bytes(part(leaf, 32, 32)));
    v.push(Val::Bytes(part(leaf, 64, leaf.len() - 64)));
    v
}

/// The rounds have ended at the end of the proof, with the index that stands in its front.
fn ended(outputs: &[Val], size: usize, rows: usize, front: &[u8]) {
    assert!(outputs[0].transcript().pos == size, "the proof is too long");
    written(front, 66, 2, outputs[1].fs());
    written(front, 98, 2 * rows, outputs[2].fs());
}

/// kind is 0 for a one-time proof and 1 for a link. Gives the proof's front: options, the seal's root, the copies' root, the index.
/// The plan's sections are the code and the label for each kind, the frame, the configuration, the sample's label, and a byte for each row.
pub fn first(plan: &[u8], kind: u8, id: &Digest, proof: Vec<u8>) -> Vec<u8> {
    let rows = section(plan, 7).len();
    let frame = section(plan, 4);
    let front = part(&proof, 0, 98 + 32 * rows);
    let options: [u8; 2] = take(&proof, 0);
    assert!(options == [kind, 0], "a proof of another kind, or a second attempt");
    let seal: Digest = take(&proof, 2);
    assert!(tagged(&joined(frame, &seal), 7) == *id, "the proof is about other commitments");
    let (leaf, pos) = unsealed(&proof, front.len(), rows, &seal, section(plan, 6), frame);
    let state = start(section(plan, 2 + kind as usize), &joined(section(plan, 5), &part(&proof, 0, 66)));
    let size = proof.len();
    let outputs = crate::machine::run(section(plan, kind as usize), inputs(proof, &state, pos, &seal, &leaf));
    ended(&outputs, size, rows, &front);
    front
}
