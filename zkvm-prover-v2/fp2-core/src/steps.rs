// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The steps of KL.File.Q.run. Each gives the next transcript, or panics.
use crate::byte_io::take_word;
use crate::hash::{Digest, Hasher};
use crate::transcript::chain;
use crate::trees::Shape;
use crate::value::Transcript;

fn copy(x: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(x.len());
    out.extend_from_slice(x);
    out
}

/// The state, behind the messages that are not yet hashed.
fn flushed(proof: &[u8], t: &Transcript) -> Digest {
    let pending = &proof[t.from..t.pos];
    if pending.len() == 0 { t.state } else { chain(&t.state, b"m", pending) }
}

/// Gives a message of n bytes.
pub fn send(proof: &[u8], n: usize, t: &Transcript) -> Transcript {
    assert!(t.from <= t.pos);
    let pos = t.pos + n;
    assert!(pos <= proof.len(), "the proof ends too early");
    Transcript { state: t.state, from: t.from, pos, got: copy(&proof[t.pos..pos]) }
}

/// Gives a tree's root.
pub fn commit(proof: &[u8], t: &Transcript) -> Transcript {
    let pos = t.pos + 32;
    let root = &proof[t.pos..pos];
    Transcript { state: chain(&flushed(proof, t), b"root", root), from: pos, pos, got: copy(root) }
}

/// Gives the seed of a draw.
pub fn draw(proof: &[u8], t: &Transcript) -> Transcript {
    let seed = flushed(proof, t);
    Transcript { state: chain(&seed, b"drawn", &[]), from: t.pos, pos: t.pos, got: copy(&seed) }
}

/// Implies KL.File.worked, for a nonce of 8 bytes. It leaves out the rule for a search that found nothing: testing it repeats the search.
fn worked(state: &Digest, nonce: &[u8], bits: usize) -> bool {
    if take_word(nonce, 0) >> (bits + 9) != 0 {
        return false;
    }
    let mut s = Hasher::new();
    s.update(state);
    s.update(nonce);
    s.tag(44);
    take_word(&s.finish_plain(), 0) % (1u64 << bits) == 0
}

/// Reads a proof of work.
pub fn work(proof: &[u8], bits: usize, t: &Transcript) -> Transcript {
    let state = flushed(proof, t);
    let pos = t.pos + 8;
    let nonce = &proof[t.pos..pos];
    assert!(worked(&state, nonce, bits), "a proof of work fails");
    Transcript { state: chain(&state, b"c", nonce), from: pos, pos, got: Vec::new() }
}

fn worked_if(proof: &[u8], bits: usize, t: &Transcript) -> Transcript {
    if bits == 0 { draw(proof, t) } else { draw(proof, &work(proof, bits, t)) }
}

fn turn(proof: &[u8], x: usize, t: &Transcript) -> Transcript {
    if x % 2 == 0 { send(proof, x / 2, t) } else { worked_if(proof, x / 2, t) }
}

/// Gives the messages and seeds of these turns, one after the other.
pub fn turns(proof: &[u8], w: &[usize], first: &Transcript) -> Transcript {
    let mut t = Transcript { state: first.state, from: first.from, pos: first.pos, got: Vec::new() };
    for i in 0..w.len() {
        let u = turn(proof, w[i], &t);
        let mut got = t.got;
        got.extend_from_slice(&u.got);
        t = Transcript { state: u.state, from: u.from, pos: u.pos, got };
    }
    t
}

fn gathered(proof: &[u8], starts: &[usize], size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size * starts.len());
    for q in 0..starts.len() {
        let first = starts[q];
        out.extend_from_slice(&proof[first..first + size]);
    }
    out
}

/// Opens a tree. Gives the first 'size' bytes of the leaf at each place, and places may repeat.
pub fn query(proof: &[u8], shape: &Shape, root: &Digest, places: &[usize], size: usize, t: &Transcript) -> Transcript {
    assert!(size <= shape.leaf_length);
    let (starts, pos) = crate::trees::query(proof, t.pos, shape, root, places);
    Transcript { state: flushed(proof, t), from: pos, pos, got: gathered(proof, &starts, size) }
}

#[cfg(test)] #[path = "../tests/steps.rs"] mod tests;
