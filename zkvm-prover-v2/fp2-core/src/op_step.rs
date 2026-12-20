// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The transcript. FV/Op/Step.lean says what each instruction means.
use crate::byte_io::take;
use crate::field::F;
use crate::hash::Digest;
use crate::steps::{commit, query, turns};
use crate::tree_leaves::Rule;
use crate::trees::Shape;
use crate::value::{Args, Transcript, Val};

fn digest(x: &[u8]) -> Digest {
    assert!(x.len() == 32);
    take::<32>(x, 0)
}

fn rule(kind: usize, n: usize) -> Rule {
    if kind == 0 {
        Rule::Whole
    } else if kind == 1 {
        Rule::Parts(n)
    } else {
        assert!(n < 256);
        Rule::Salted(n as u8, kind == 3)
    }
}

fn opened(proof: &[u8], x: Args, w: &[usize], t: &Transcript) -> Transcript {
    let shape = Shape { leaves: w[0], leaf_length: w[1], rule: rule(w[2], w[3]), fours: w[4] == 1 };
    query(proof, &shape, &digest(x.get(2).bytes()), &x.get(3).nats()[0..w[5]], w[6], t)
}

fn all_zero(table: &[F], n: usize) {
    for i in 0..n {
        assert!(table[i].is_zero(), "a claim fails");
    }
}

fn next(code: usize, x: Args, w: &[usize], t: &Transcript) -> Transcript {
    let proof = x.get(1).bytes();
    if code == 2 {
        turns(proof, w, t)
    } else if code == 5 {
        commit(proof, t)
    } else if code == 6 {
        opened(proof, x, w, t)
    } else {
        all_zero(x.get(2).fs(), w[0]);
        Transcript { state: t.state, from: t.from, pos: t.pos, got: Vec::new() }
    }
}

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code == 0 {
        let state = digest(x.get(0).bytes());
        let pos = x.get(1).nats()[0];
        Val::Transcript(Box::new(Transcript { state, from: pos, pos, got: Vec::new() }))
    } else {
        let t = x.get(0).transcript();
        if code == 1 {
            Val::Transcript(Box::new(Transcript { state: t.state, from: t.from, pos: t.pos, got: Vec::new() }))
        } else {
            Val::Transcript(Box::new(next(code, x, w, t)))
        }
    }
}
